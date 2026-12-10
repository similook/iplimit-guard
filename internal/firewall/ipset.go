package firewall

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"iplimit-guard/internal/limiter"
)

const (
	chainName   = "IPLIMIT_GUARD"
	wlSetV4Name = "iplimit_wl_v4"
	wlSetV6Name = "iplimit_wl_v6"
)

// IPSetEnforcer manages O(1) Linux kernel hash sets (`ipset`) hooked into `iptables -t raw PREROUTING`.
// Why `raw PREROUTING` + `ipset`?
//  1. Zero CPU/RAM spikes even under DDoS or tens of thousands of bans (hash table in kernel, pre-conntrack).
//  2. Works identically for local Xray inbounds (Model 1), userspace tunnels (Backhaul/Rathole/HAProxy),
//     AND kernel NAT/GRE tunnels (Model 2 Iran servers).
//  3. Kernel handles expiration (`timeout 600`) natively — zero cron polling needed to unban after 10m!
//  4. Ironclad safety: Loopback, SSH ports, Panel/Hub ports, Cloudflare CIDRs, and all Tunnel/Server IPs
//     are bypassed via `RETURN` rules BEFORE the `DROP` rule is ever evaluated.
type IPSetEnforcer struct {
	mu          sync.Mutex
	setV4       string
	setV6       string
	exemptPorts []int
	killSockets bool
	dryRun      bool
	allowlist   *limiter.Allowlist
	protected   map[string]struct{}
	activeMock  map[string]int64 // Used in dry-run / non-Linux environments
}

func NewIPSetEnforcer(setV4, setV6 string, exemptPorts []int, protectedIPs []string, killSockets, dryRun bool) *IPSetEnforcer {
	if runtime.GOOS != "linux" {
		dryRun = true
	}
	if setV4 == "" {
		setV4 = "iplimit_v4"
	}
	if setV6 == "" {
		setV6 = "iplimit_v6"
	}

	ports := mergeExemptPorts(exemptPorts)
	protMap := make(map[string]struct{})
	for _, p := range protectedIPs {
		if strings.TrimSpace(p) != "" {
			protMap[strings.TrimSpace(p)] = struct{}{}
		}
	}

	e := &IPSetEnforcer{
		setV4:       setV4,
		setV6:       setV6,
		exemptPorts: ports,
		killSockets: killSockets,
		dryRun:      dryRun,
		allowlist:   limiter.NewAllowlist(protectedIPs...),
		protected:   protMap,
		activeMock:  make(map[string]int64),
	}
	return e
}

// Setup creates the kernel ipsets and installs the surgical `IPLIMIT_GUARD` chain in `iptables -t raw`.
func (e *IPSetEnforcer) Setup() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.dryRun {
		log.Printf("[Enforcer][DRY-RUN] Initialized ipset(%s, %s) with exempt ports %v", e.setV4, e.setV6, e.exemptPorts)
		return nil
	}

	if _, err := exec.LookPath("ipset"); err != nil {
		return fmt.Errorf("ipset binary not found (run install.sh or apt install ipset iptables): %w", err)
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables binary not found: %w", err)
	}

	// 1. Create whitelist & ban sets (idempotent `-exist`)
	cmds := [][]string{
		{"ipset", "create", wlSetV4Name, "hash:net", "family", "inet", "maxelem", "65536", "-exist"},
		{"ipset", "create", e.setV4, "hash:ip", "family", "inet", "timeout", "600", "maxelem", "131072", "-exist"},
	}
	hasIP6 := hasIP6Tables()
	if hasIP6 {
		cmds = append(cmds,
			[]string{"ipset", "create", wlSetV6Name, "hash:net", "family", "inet6", "maxelem", "65536", "-exist"},
			[]string{"ipset", "create", e.setV6, "hash:ip", "family", "inet6", "timeout", "600", "maxelem", "131072", "-exist"},
		)
	}

	for _, c := range cmds {
		if out, err := runCmd(5*time.Second, c[0], c[1:]...); err != nil {
			return fmt.Errorf("cmd %v failed: %v (%s)", c, err, out)
		}
	}

	// 2. Populate kernel whitelist sets with built-in safe CIDRs + protected tunnel/server IPs
	e.syncWhitelistSetsLocked(hasIP6)

	// 3. Configure IPv4 `iptables -t raw` chain
	if err := e.ensureRawChainLocked("iptables", wlSetV4Name, e.setV4); err != nil {
		return err
	}

	// 4. Configure IPv6 `ip6tables -t raw` chain (best-effort if IPv6 netfilter is enabled on host)
	if hasIP6 {
		if err := e.ensureRawChainLocked("ip6tables", wlSetV6Name, e.setV6); err != nil {
			log.Printf("[Enforcer] Warning: IPv6 raw table setup skipped: %v", err)
		}
	}

	log.Printf("[Enforcer] Kernel ipset + raw PREROUTING active (exempt ports: %v)", e.exemptPorts)
	return nil
}

func (e *IPSetEnforcer) syncWhitelistSetsLocked(hasIP6 bool) {
	allSafe := make([]string, 0, len(limiter.BuiltInSafeCIDRs)+len(e.protected)+8)
	allSafe = append(allSafe, limiter.BuiltInSafeCIDRs...)
	for p := range e.protected {
		allSafe = append(allSafe, p)
	}
	// Also protect active SSH client IP if invoked over SSH
	if sshConn := os.Getenv("SSH_CONNECTION"); sshConn != "" {
		fields := strings.Fields(sshConn)
		if len(fields) > 0 {
			allSafe = append(allSafe, fields[0])
		}
	}

	for _, entry := range allSafe {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		isV6 := strings.Contains(entry, ":")
		if isV6 {
			if hasIP6 {
				_, _ = runCmd(3*time.Second, "ipset", "add", wlSetV6Name, entry, "-exist")
			}
		} else {
			_, _ = runCmd(3*time.Second, "ipset", "add", wlSetV4Name, entry, "-exist")
		}
	}
}

func (e *IPSetEnforcer) ensureRawChainLocked(iptBin, wlSet, banSet string) error {
	// Create chain if missing, then flush its internal rules so they match exact desired order
	_, _ = runCmd(4*time.Second, iptBin, "-t", "raw", "-N", chainName)
	if out, err := runCmd(4*time.Second, iptBin, "-t", "raw", "-F", chainName); err != nil {
		return fmt.Errorf("%s flush %s: %v (%s)", iptBin, chainName, err, out)
	}

	portList := intsToCSV(e.exemptPorts)

	rules := [][]string{
		// Rule 1: Never inspect loopback
		{"-t", "raw", "-A", chainName, "-i", "lo", "-j", "RETURN"},
		// Rule 2: Never block SSH, Panel, or Hub destination/source ports (prevents admin lockout & return-packet drops)
		{"-t", "raw", "-A", chainName, "-p", "tcp", "-m", "multiport", "--dports", portList, "-j", "RETURN"},
		{"-t", "raw", "-A", chainName, "-p", "tcp", "-m", "multiport", "--sports", portList, "-j", "RETURN"},
		// Rule 3: Never block whitelisted tunnel / outbound / CDN / private IPs
		{"-t", "raw", "-A", chainName, "-m", "set", "--match-set", wlSet, "src", "-j", "RETURN"},
		// Rule 4: Drop packets from offending IPs in O(1) before conntrack (covers both TCP & UDP!)
		{"-t", "raw", "-A", chainName, "-m", "set", "--match-set", banSet, "src", "-j", "DROP"},
	}

	for _, r := range rules {
		if out, err := runCmd(4*time.Second, iptBin, r...); err != nil {
			return fmt.Errorf("%s %v failed: %v (%s)", iptBin, r, err, out)
		}
	}

	// Ensure PREROUTING jumps to IPLIMIT_GUARD at position 1
	if _, err := runCmd(4*time.Second, iptBin, "-t", "raw", "-C", "PREROUTING", "-j", chainName); err != nil {
		if out, insErr := runCmd(4*time.Second, iptBin, "-t", "raw", "-I", "PREROUTING", "1", "-j", chainName); insErr != nil {
			return fmt.Errorf("%s insert PREROUTING jump: %v (%s)", iptBin, insErr, out)
		}
	}
	return nil
}

// AddProtectedIPs dynamically adds newly discovered tunnel/outbound/whitelist IPs into both
// in-memory guard and kernel whitelist sets, and immediately unbans them just in case.
func (e *IPSetEnforcer) AddProtectedIPs(ips []string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	added := false
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, exists := e.protected[s]; !exists {
			e.protected[s] = struct{}{}
			e.allowlist.Add(s)
			added = true
		}
	}
	if !added || e.dryRun {
		return
	}

	hasIP6 := hasIP6Tables()
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, ":") {
			if hasIP6 {
				_, _ = runCmd(3*time.Second, "ipset", "add", wlSetV6Name, s, "-exist")
				_, _ = runCmd(3*time.Second, "ipset", "del", e.setV6, s, "-exist")
			}
		} else {
			_, _ = runCmd(3*time.Second, "ipset", "add", wlSetV4Name, s, "-exist")
			_, _ = runCmd(3*time.Second, "ipset", "del", e.setV4, s, "-exist")
		}
	}
}

// BanIPs adds offending client IPs to kernel ipset with automatic kernel timeout (`durationSec`),
// and terminates their already-open sockets immediately.
func (e *IPSetEnforcer) BanIPs(ips []string, durationSec int) int {
	e.mu.Lock()
	defer e.mu.Unlock()

	if durationSec < 10 {
		durationSec = 600
	}
	durStr := strconv.Itoa(durationSec)
	applied := 0
	now := time.Now().Unix()

	for _, raw := range ips {
		ipObj := net.ParseIP(strings.Trim(strings.TrimSpace(raw), "[]"))
		if ipObj == nil {
			continue
		}
		canon := ipObj.String()

		// Ironclad safety check: NEVER ban any protected/whitelisted/private/CDN IP!
		if e.allowlist.Contains(canon) {
			log.Printf("[Enforcer] SAFETY SKIP: refused to ban protected/whitelisted IP %s", canon)
			continue
		}

		if e.dryRun {
			e.activeMock[canon] = now + int64(durationSec)
			log.Printf("[Enforcer][DRY-RUN] Banned IP %s for %ds", canon, durationSec)
			applied++
			continue
		}

		setName := e.setV4
		if ipObj.To4() == nil {
			setName = e.setV6
		}

		if out, err := runCmd(3*time.Second, "ipset", "add", setName, canon, "timeout", durStr, "-exist"); err != nil {
			log.Printf("[Enforcer] ipset add %s failed: %v (%s)", canon, err, out)
			continue
		}
		applied++

		if e.killSockets {
			// Immediately sever open TCP sockets & NAT conntrack entries for this IP
			go terminateActiveFlows(canon)
		}
	}

	return applied
}

// UnbanIPs immediately removes specific IPs from the kernel ipset.
func (e *IPSetEnforcer) UnbanIPs(ips []string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, raw := range ips {
		ipObj := net.ParseIP(strings.Trim(strings.TrimSpace(raw), "[]"))
		if ipObj == nil {
			continue
		}
		canon := ipObj.String()
		if e.dryRun {
			delete(e.activeMock, canon)
			log.Printf("[Enforcer][DRY-RUN] Unbanned IP %s", canon)
			continue
		}
		setName := e.setV4
		if ipObj.To4() == nil {
			setName = e.setV6
		}
		_, _ = runCmd(3*time.Second, "ipset", "del", setName, canon, "-exist")
	}
}

// UnbanAll flushes all banned IPs from the kernel ipsets while keeping whitelist & chains intact.
func (e *IPSetEnforcer) UnbanAll() {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.dryRun {
		e.activeMock = make(map[string]int64)
		log.Printf("[Enforcer][DRY-RUN] Flushed all banned IPs")
		return
	}
	_, _ = runCmd(4*time.Second, "ipset", "flush", e.setV4)
	if hasIP6Tables() {
		_, _ = runCmd(4*time.Second, "ipset", "flush", e.setV6)
	}
}

// CleanupAll Firewall rules and ipsets completely (used during uninstall).
func CleanupFirewallRules(setV4, setV6 string) {
	if runtime.GOOS != "linux" {
		return
	}
	if setV4 == "" {
		setV4 = "iplimit_v4"
	}
	if setV6 == "" {
		setV6 = "iplimit_v6"
	}

	for _, ipt := range []string{"iptables", "ip6tables"} {
		if _, err := exec.LookPath(ipt); err != nil {
			continue
		}
		for i := 0; i < 5; i++ {
			if _, err := runCmd(3*time.Second, ipt, "-t", "raw", "-D", "PREROUTING", "-j", chainName); err != nil {
				break
			}
		}
		_, _ = runCmd(3*time.Second, ipt, "-t", "raw", "-F", chainName)
		_, _ = runCmd(3*time.Second, ipt, "-t", "raw", "-X", chainName)
	}

	if _, err := exec.LookPath("ipset"); err == nil {
		for _, s := range []string{setV4, setV6, wlSetV4Name, wlSetV6Name} {
			_, _ = runCmd(3*time.Second, "ipset", "flush", s)
			_, _ = runCmd(3*time.Second, "ipset", "destroy", s)
		}
	}
}

// ActiveCount returns the current number of banned IPs in the kernel ipset.
func (e *IPSetEnforcer) ActiveCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.dryRun {
		now := time.Now().Unix()
		c := 0
		for ip, exp := range e.activeMock {
			if now >= exp {
				delete(e.activeMock, ip)
			} else {
				c++
			}
		}
		return c
	}

	countSet := func(name string) int {
		// Use full `ipset list <name>` (not `-t`) because kernel `-t` returns `set->elements`
		// which lags behind actual entry expiration until kernel GC sweeps the hash table,
		// whereas iterating `Members:` skips expired entries immediately.
		out, err := runCmd(3*time.Second, "ipset", "list", name)
		if err != nil {
			return 0
		}
		inMembers := false
		count := 0
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if !inMembers {
				if line == "Members:" {
					inMembers = true
				}
				continue
			}
			if line != "" {
				count++
			}
		}
		return count
	}

	total := countSet(e.setV4)
	if hasIP6Tables() {
		total += countSet(e.setV6)
	}
	return total
}

func terminateActiveFlows(ip string) {
	// 1. Destroy established TCP sockets connected to offending client IP
	if _, err := exec.LookPath("ss"); err == nil {
		_, _ = runCmd(2*time.Second, "ss", "-K", "dst", ip)
	}
	// 2. Delete conntrack states if server uses iptables DNAT/MASQUERADE forwarding
	if _, err := exec.LookPath("conntrack"); err == nil {
		_, _ = runCmd(2*time.Second, "conntrack", "-D", "-s", ip)
	}
}

func mergeExemptPorts(configured []int) []int {
	portMap := map[int]struct{}{
		22: {}, // Always exempt standard SSH
	}
	for _, p := range configured {
		if p > 0 && p <= 65535 {
			portMap[p] = struct{}{}
		}
	}
	for _, p := range detectSSHDPorts() {
		portMap[p] = struct{}{}
	}

	out := make([]int, 0, len(portMap))
	for p := range portMap {
		out = append(out, p)
	}
	sort.Ints(out)
	// iptables multiport accepts up to 15 ports per rule
	if len(out) > 15 {
		out = out[:15]
	}
	return out
}

func detectSSHDPorts() []int {
	var files []string
	files = append(files, "/etc/ssh/sshd_config")
	if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		files = append(files, matches...)
	}

	var ports []int
	for _, fpath := range files {
		f, err := os.Open(fpath)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
				if p, convErr := strconv.Atoi(fields[1]); convErr == nil && p > 0 && p <= 65535 {
					ports = append(ports, p)
				}
			}
		}
		f.Close()
	}
	return ports
}

func hasIP6Tables() bool {
	if _, err := exec.LookPath("ip6tables"); err != nil {
		return false
	}
	_, err := runCmd(2*time.Second, "ip6tables", "-t", "raw", "-L", "-n")
	return err == nil
}

func intsToCSV(nums []int) string {
	parts := make([]string, 0, len(nums))
	for _, n := range nums {
		parts = append(parts, strconv.Itoa(n))
	}
	return strings.Join(parts, ",")
}

func runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
