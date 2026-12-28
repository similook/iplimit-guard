package limiter

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"iplimit-guard/internal/models"
)

// BuiltInSafeCIDRs contains loopback, RFC1918/CGNAT private networks, and Cloudflare edge CIDRs
// so internal traffic, tunnels, and CDN edge proxies can NEVER be banned under any circumstance.
var BuiltInSafeCIDRs = []string{
	// Loopback & Private IPv4
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	// Loopback & Private IPv6
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	// Cloudflare Official IPv4 Edge Ranges (protects CDN-tunneled WS/TLS inbounds)
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	// Cloudflare Official IPv6 Edge Ranges
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

type ipSession struct {
	IP        string
	FirstSeen int64
	LastSeen  int64
}

type banEntry struct {
	BannedAt  int64
	ExpiresAt int64
	Email     string
	UID       string
}

// Allowlist evaluates whether an IP is protected/whitelisted.
type Allowlist struct {
	exact map[string]struct{}
	nets  []*net.IPNet
}

func NewAllowlist(entries ...string) *Allowlist {
	al := &Allowlist{
		exact: make(map[string]struct{}),
	}
	al.Add(BuiltInSafeCIDRs...)
	al.Add(entries...)
	al.Add(discoverLocalInterfaceIPs()...)
	return al
}

func (a *Allowlist) Add(entries ...string) {
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipNet, err := net.ParseCIDR(s); err == nil {
				a.nets = append(a.nets, ipNet)
				continue
			}
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		s = strings.Trim(s, "[]")
		if ip := net.ParseIP(s); ip != nil {
			a.exact[ip.String()] = struct{}{}
		}
	}
}

func (a *Allowlist) Contains(ipStr string) bool {
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(ipStr), "[]"))
	if ip == nil {
		return true // Never attempt to ban malformed strings
	}
	canon := ip.String()
	if _, ok := a.exact[canon]; ok {
		return true
	}
	for _, n := range a.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func discoverLocalInterfaceIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, addr := range addrs {
		switch v := addr.(type) {
		case *net.IPNet:
			if v.IP != nil {
				out = append(out, v.IP.String())
			}
		case *net.IPAddr:
			if v.IP != nil {
				out = append(out, v.IP.String())
			}
		}
	}
	return out
}

type verifyState struct {
	StartedAt int64
	SnapLast  map[string]int64
}

type strikeEntry struct {
	Email        string `json:"email"`
	IP           string `json:"ip"`
	Count        int    `json:"count"`
	LastStrikeAt int64  `json:"last_strike_at"`
	ExpiresAt    int64  `json:"expires_at"`
}

// Engine tracks live per-client IP slots, verifies true concurrent activity across a short
// confirmation window (eliminating false bans when a single user switches WiFi <-> 4G/5G),
// optionally requires multi-round confirmation persisted in strikes.json (ConfirmRounds >= 2)
// so transient mobile/ISP overlaps never cause false bans, selects excess IPs according to policy,
// enforces timed bans (e.g. 10 minutes), and automatically resets after expiry.
type Engine struct {
	mu              sync.Mutex
	panelID         string
	panelName       string
	targetGroup     string
	activeWindowSec int64
	slotHoldSec     int64
	strikesFile     string

	// email -> ip -> session
	sessions map[string]map[string]*ipSession
	// ip -> active ban window
	activeBans map[string]banEntry
	// email -> pending concurrency verification snapshot (anti WiFi<->4G false-positive guard)
	pendingVerify map[string]*verifyState
	// groupKey|ip -> multi-round suspect strike record (persisted to strikes.json)
	strikes map[string]strikeEntry
}

func NewEngine(panelID, panelName, targetGroup string, activeWindowSec, slotHoldSec int) *Engine {
	// Keep live freshness tight (45s) so disconnected IPs (e.g. WiFi->4G switch) never linger for minutes,
	// while still accommodating 3x-ui v3.x remote node_client_ips sync intervals (~5-30s).
	if activeWindowSec <= 0 || activeWindowSec > 45 {
		activeWindowSec = 45
	}
	if activeWindowSec < 15 {
		activeWindowSec = 15
	}
	if slotHoldSec < activeWindowSec+10 || slotHoldSec > 60 {
		slotHoldSec = activeWindowSec + 15
	}
	return &Engine{
		panelID:         panelID,
		panelName:       panelName,
		targetGroup:     targetGroup,
		activeWindowSec: int64(activeWindowSec),
		slotHoldSec:     int64(slotHoldSec),
		sessions:        make(map[string]map[string]*ipSession),
		activeBans:      make(map[string]banEntry),
		pendingVerify:   make(map[string]*verifyState),
		strikes:         make(map[string]strikeEntry),
	}
}

// SetStrikesFile enables persistent storage of Round-1 suspect IPs (e.g. /etc/iplimit-guard/strikes.json)
// so multi-round confirmation survives service restarts without false alerts.
func (e *Engine) SetStrikesFile(path string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.strikesFile = strings.TrimSpace(path)
	e.loadStrikesLocked()
}

// EvaluateParams passes current snapshot configuration into a single Engine scan tick.
type EvaluateParams struct {
	NowUnix           int64
	Observed          map[string]map[string]int64 // email -> ip -> lastSeenUnix
	Clients           map[string]models.ClientInfo
	DefaultLimitIP    int
	BanMinutes        int
	ScanIntervalSec   int    // Current scan interval (seconds), used to space multi-round strikes
	ConfirmRounds     int    // 1 = ban after 1st 15s confirmation; 2+ = must re-appear in N consecutive rounds
	SelectionStrategy string // "ban_newest" (default) or "ban_oldest"
	Allowlist         *Allowlist
	ExemptClients     []models.ClientExemption // Temporary per-client/config grace periods
}

// Evaluate processes one scan tick and returns any newly triggered ViolationEvents.
func (e *Engine) Evaluate(p EvaluateParams) []models.ViolationEvent {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := p.NowUnix
	if now <= 0 {
		now = time.Now().Unix()
	}
	banMinutes := p.BanMinutes
	if banMinutes < 1 {
		banMinutes = 10
	}
	banSeconds := int64(banMinutes * 60)

	// 1. Automatically expire finished bans ("ریست بعد از اتمام زمان مسدودی") and old strikes
	for ip, b := range e.activeBans {
		if now >= b.ExpiresAt {
			delete(e.activeBans, ip)
		}
	}
	strikesDirty := false
	for k, st := range e.strikes {
		if now >= st.ExpiresAt {
			delete(e.strikes, k)
			strikesDirty = true
		}
	}
	confirmRounds := p.ConfirmRounds
	if confirmRounds < 1 {
		confirmRounds = 1
	}
	scanSec := int64(p.ScanIntervalSec)
	if scanSec < 30 {
		scanSec = 60
	}
	minGapSec := scanSec / 2
	if minGapSec < 20 {
		minGapSec = 20
	}
	cleanGapSec := scanSec - 20
	if cleanGapSec < minGapSec {
		cleanGapSec = minGapSec
	}
	strikeTTL := scanSec*2 + 180
	if strikeTTL < 900 {
		strikeTTL = 900
	}

	// Build fast lookup set of active temporary client exemptions (email / uid / sub_id)
	var exemptSet map[string]struct{}
	if len(p.ExemptClients) > 0 {
		exemptSet = make(map[string]struct{}, len(p.ExemptClients)*2)
		for _, ex := range p.ExemptClients {
			if ex.ExpiresAt <= now {
				continue
			}
			for _, k := range []string{ex.Key, ex.Email, ex.UID} {
				if kl := strings.ToLower(strings.TrimSpace(k)); kl != "" {
					exemptSet[kl] = struct{}{}
				}
			}
		}
	}

	// Aggregate all observed configs belonging to the SAME subscription (`sub_id`) into a single
	// unified bucket so that 2 users connecting to 2 DIFFERENT configs inside the same sub
	// (even with different emails across multiple inbounds) are enforced together as 1 subscription!
	type subBucket struct {
		groupKey string
		client   models.ClientInfo
		limit    int
		exempt   bool
		obsIPs   map[string]int64
	}
	buckets := make(map[string]*subBucket, len(p.Observed))
	obsEmails := make([]string, 0, len(p.Observed))
	for em := range p.Observed {
		obsEmails = append(obsEmails, em)
	}
	sort.Strings(obsEmails)

	for _, em := range obsEmails {
		obsIPs := p.Observed[em]
		if len(obsIPs) == 0 {
			continue
		}
		client, exists := p.Clients[em]
		if !exists || !client.Enable {
			continue
		}

		subKey := strings.ToLower(strings.TrimSpace(client.SubID))
		groupKey := em
		if subKey != "" {
			groupKey = "sub:" + subKey
		}

		b := buckets[groupKey]
		if b == nil {
			b = &subBucket{
				groupKey: groupKey,
				client:   client,
				obsIPs:   make(map[string]int64, len(obsIPs)),
			}
			buckets[groupKey] = b
		}
		// Pick the tightest positive LimitIP across all configs in this subscription
		if client.LimitIP > 0 && (b.limit <= 0 || client.LimitIP < b.limit) {
			b.limit = client.LimitIP
		}
		if len(exemptSet) > 0 {
			_, emEx := exemptSet[strings.ToLower(strings.TrimSpace(client.Email))]
			_, uidEx := exemptSet[strings.ToLower(strings.TrimSpace(client.UID))]
			_, subEx := exemptSet[subKey]
			if emEx || (client.UID != "" && uidEx) || (subKey != "" && subEx) {
				b.exempt = true
			}
		}
		for rawIP, ts := range obsIPs {
			if prev, ok := b.obsIPs[rawIP]; !ok || ts > prev {
				b.obsIPs[rawIP] = ts
			}
		}
	}

	// Prune stale pending verifications (e.g. subscription went completely offline)
	for gk, pv := range e.pendingVerify {
		if now-pv.StartedAt > 90 || buckets[gk] == nil {
			delete(e.pendingVerify, gk)
		}
	}

	var violations []models.ViolationEvent

	// Deterministic order across subscription/client buckets
	groupKeys := make([]string, 0, len(buckets))
	for gk := range buckets {
		groupKeys = append(groupKeys, gk)
	}
	sort.Strings(groupKeys)

	for _, email := range groupKeys {
		b := buckets[email]
		obsIPs := b.obsIPs
		client := b.client

		// Skip IP-limit enforcement while this subscription/config has an active temporary grace period
		if b.exempt {
			delete(e.sessions, email)
			delete(e.pendingVerify, email)
			prefix := email + "|"
			for k := range e.strikes {
				if strings.HasPrefix(k, prefix) {
					delete(e.strikes, k)
					strikesDirty = true
				}
			}
			continue
		}

		limit := b.limit
		if limit <= 0 {
			limit = p.DefaultLimitIP
		}

		userSessions := e.sessions[email]
		if userSessions == nil {
			userSessions = make(map[string]*ipSession)
			e.sessions[email] = userSessions
		}

		// Update observed IPs into session map (ignoring whitelisted IPs and already-banned IPs)
		for rawIP, lastSeen := range obsIPs {
			ip := normalizeIP(rawIP)
			if ip == "" {
				continue
			}
			if p.Allowlist != nil && p.Allowlist.Contains(ip) {
				continue
			}
			// Ignore stale Xray OnlineMap leftovers older than activeWindowSec
			if lastSeen > 0 && now-lastSeen > e.activeWindowSec {
				continue
			}
			if lastSeen <= 0 {
				lastSeen = now
			}

			// If this IP is currently serving an active ban, skip re-counting stale packets
			// during its ban window so we don't spam duplicate Telegram notifications.
			if b, banned := e.activeBans[ip]; banned && now < b.ExpiresAt {
				continue
			}

			if sess, ok := userSessions[ip]; ok {
				if lastSeen > sess.LastSeen {
					sess.LastSeen = lastSeen
				}
			} else {
				userSessions[ip] = &ipSession{
					IP:        ip,
					FirstSeen: lastSeen,
					LastSeen:  lastSeen,
				}
			}
		}

		// Prune idle/disconnected IPs for this subscription AFTER refreshing live obsIPs
		// so long-connected users keep their original FirstSeen across 60s/120s/300s scan intervals!
		for ip, sess := range userSessions {
			if now-sess.LastSeen > e.slotHoldSec {
				delete(userSessions, ip)
			}
		}

		// If client has no IP limit configured, we only tracked sessions — no enforcement needed
		if limit <= 0 {
			continue
		}

		// Collect concurrently active IPs for this client:
		// Protected slot holders stay in contention for slotHoldSec (so brief silence between HTTP requests
		// doesn't let a 2nd user steal the 1st user's slot), while newly seen IPs are within activeWindowSec.
		candidates := make([]*ipSession, 0, len(userSessions))
		for _, sess := range userSessions {
			if now-sess.LastSeen <= e.slotHoldSec {
				candidates = append(candidates, sess)
			}
		}

		if len(collapseCGNATSlots(candidates)) <= limit {
			delete(e.pendingVerify, email)
			// If user is cleanly within limit on the next full scan round, reset any prior Round-1 strike
			// so only CONSECUTIVE violating rounds trigger a ban.
			prefix := email + "|"
			for k, st := range e.strikes {
				if strings.HasPrefix(k, prefix) && now-st.LastStrikeAt >= cleanGapSec {
					delete(e.strikes, k)
					strikesDirty = true
				}
			}
			continue
		}

		// Two-step concurrency verification (Anti WiFi <-> 4G false-positive guard):
		// A single user switching WiFi -> 4G leaves their old IP frozen in Xray's OnlineMap for ~20-60s.
		// Before banning, snapshot each IP's LastSeen and wait >=10s (re-checked in 15s) to prove that
		// MORE THAN `limit` IPs are actively pushing new traffic at the exact same time!
		pv, hasPV := e.pendingVerify[email]
		if !hasPV || now-pv.StartedAt > 90 {
			snap := make(map[string]int64, len(candidates))
			for _, c := range candidates {
				snap[c.IP] = c.LastSeen
			}
			e.pendingVerify[email] = &verifyState{
				StartedAt: now,
				SnapLast:  snap,
			}
			continue
		}
		if now-pv.StartedAt < 10 {
			continue
		}

		// Check which candidates actively advanced their Xray LastSeen timestamp since snapshot
		provenLive := make([]*ipSession, 0, len(candidates))
		staleIPs := make([]string, 0)
		for _, c := range candidates {
			prevTS, existed := pv.SnapLast[c.IP]
			if existed {
				if c.LastSeen > prevTS {
					provenLive = append(provenLive, c)
				} else if now-c.LastSeen >= 25 || now-pv.StartedAt >= 35 {
					staleIPs = append(staleIPs, c.IP)
				}
			} else if now-c.LastSeen <= 20 {
				// Brand-new live IP appeared during verification window
				provenLive = append(provenLive, c)
			}
		}

		// Evict clearly dead/frozen IPs (e.g. old WiFi IP after switching to mobile data)
		for _, sip := range staleIPs {
			delete(userSessions, sip)
		}

		provenSlots := collapseCGNATSlots(provenLive)
		if len(provenSlots) <= limit {
			if len(collapseCGNATSlots(collectActiveSessions(userSessions, now, e.slotHoldSec))) <= limit || now-pv.StartedAt >= 35 {
				delete(e.pendingVerify, email)
				prefix := email + "|"
				for k, st := range e.strikes {
					if strings.HasPrefix(k, prefix) && now-st.LastStrikeAt >= cleanGapSec {
						delete(e.strikes, k)
						strikesDirty = true
					}
				}
			}
			continue
		}

		// Confirmed: > limit logical users/slots are genuinely active simultaneously!
		delete(e.pendingVerify, email)

		// Sort ascending by FirstSeen (oldest connection first, newest connection last)
		sort.Slice(provenSlots, func(i, j int) bool {
			if provenSlots[i].FirstSeen != provenSlots[j].FirstSeen {
				return provenSlots[i].FirstSeen < provenSlots[j].FirstSeen
			}
			if provenSlots[i].LastSeen != provenSlots[j].LastSeen {
				return provenSlots[i].LastSeen < provenSlots[j].LastSeen
			}
			return provenSlots[i].Key < provenSlots[j].Key
		})

		var kept []*userSlot
		var toBan []*userSlot

		if p.SelectionStrategy == "ban_oldest" {
			// Keep newest `limit` slots, ban older ones
			cutoff := len(provenSlots) - limit
			toBan = provenSlots[:cutoff]
			kept = provenSlots[cutoff:]
		} else {
			// Default ("ban_newest"): Keep first `limit` slots (original user), ban newer excess slots!
			kept = provenSlots[:limit]
			toBan = provenSlots[limit:]
		}

		allowedStrs := make([]string, 0, len(kept))
		for _, s := range kept {
			if s.IsCGNAT {
				allowedStrs = append(allowedStrs, s.Key)
			} else {
				allowedStrs = append(allowedStrs, s.IPs...)
			}
		}

		bannedStrs := make([]string, 0, len(toBan))
		for _, s := range toBan {
			for _, ip := range s.IPs {
				if confirmRounds <= 1 {
					bannedStrs = append(bannedStrs, ip)
					e.activeBans[ip] = banEntry{
						BannedAt:  now,
						ExpiresAt: now + banSeconds,
						Email:     client.Email,
						UID:       client.UID,
					}
					delete(userSessions, ip)
					continue
				}

				// Multi-round confirmation (e.g. ConfirmRounds=2):
				// Round 1 records the offending IP into strikes.json without banning or alerting.
				// On the next scan round (>= minGapSec later, after 15s live check), if the EXACT
				// same IP is still violating, it reaches ConfirmRounds and is banned immediately!
				sKey := email + "|" + ip
				prev, hasStrike := e.strikes[sKey]
				if !hasStrike || now >= prev.ExpiresAt {
					e.strikes[sKey] = strikeEntry{
						Email:        client.Email,
						IP:           ip,
						Count:        1,
						LastStrikeAt: now,
						ExpiresAt:    now + strikeTTL,
					}
					strikesDirty = true
					log.Printf("[STRIKE 1/%d] Panel=%s User=%q IP=%s saved (will ban if still violating on next round)",
						confirmRounds, e.panelName, client.Email, ip)
					continue
				}
				if now-prev.LastStrikeAt < minGapSec {
					// Still inside the same scan cycle (e.g. another user triggered a 15s tick) — wait for next round
					continue
				}
				prev.Count++
				prev.LastStrikeAt = now
				prev.ExpiresAt = now + strikeTTL
				if prev.Count >= confirmRounds {
					delete(e.strikes, sKey)
					strikesDirty = true
					bannedStrs = append(bannedStrs, ip)
					e.activeBans[ip] = banEntry{
						BannedAt:  now,
						ExpiresAt: now + banSeconds,
						Email:     client.Email,
						UID:       client.UID,
					}
					delete(userSessions, ip)
				} else {
					e.strikes[sKey] = prev
					strikesDirty = true
					log.Printf("[STRIKE %d/%d] Panel=%s User=%q IP=%s updated (awaiting final confirmation round)",
						prev.Count, confirmRounds, e.panelName, client.Email, ip)
				}
			}
		}

		if len(bannedStrs) > 0 {
			violations = append(violations, models.ViolationEvent{
				EventID:      newEventID(),
				PanelID:      e.panelID,
				PanelName:    e.panelName,
				TargetGroup:  e.targetGroup,
				Email:        client.Email,
				UID:          client.UID,
				SubID:        client.SubID,
				InboundTag:   client.InboundTag,
				LimitIP:      limit,
				TotalLiveIPs: len(kept) + len(toBan),
				AllowedIPs:   allowedStrs,
				BannedIPs:    bannedStrs,
				BanMinutes:   banMinutes,
				BanSeconds:   int(banSeconds),
				Timestamp:    now,
			})
		}
	}

	// Prune idle sessions for subscriptions that were not observed at all in this tick
	for gk, ipMap := range e.sessions {
		if buckets[gk] != nil {
			continue
		}
		for ip, sess := range ipMap {
			if now-sess.LastSeen > e.slotHoldSec {
				delete(ipMap, ip)
			}
		}
		if len(ipMap) == 0 {
			delete(e.sessions, gk)
		}
	}

	if strikesDirty {
		e.saveStrikesLocked(now)
	}

	return violations
}

// ClearBans removes specific IPs from the engine's active ban suppression map
// (called when an admin clicks "آنبن فوری" in Telegram).
func (e *Engine) ClearBans(ips []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	changed := false
	for _, raw := range ips {
		ip := normalizeIP(raw)
		delete(e.activeBans, ip)
		for k, st := range e.strikes {
			if st.IP == ip {
				delete(e.strikes, k)
				changed = true
			}
		}
	}
	if changed {
		e.saveStrikesLocked(time.Now().Unix())
	}
}

// ClearAllBans clears all active ban suppression entries and resets session & strike tracking.
func (e *Engine) ClearAllBans() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.activeBans = make(map[string]banEntry)
	e.sessions = make(map[string]map[string]*ipSession)
	e.pendingVerify = make(map[string]*verifyState)
	e.strikes = make(map[string]strikeEntry)
	e.saveStrikesLocked(time.Now().Unix())
}

func (e *Engine) loadStrikesLocked() {
	if e.strikesFile == "" {
		return
	}
	data, err := os.ReadFile(e.strikesFile)
	if err != nil {
		return
	}
	var loaded map[string]strikeEntry
	if err := json.Unmarshal(data, &loaded); err != nil {
		return
	}
	for k, st := range loaded {
		if st.IP != "" && st.ExpiresAt > 0 {
			e.strikes[k] = st
		}
	}
}

func (e *Engine) saveStrikesLocked(now int64) {
	if e.strikesFile == "" {
		return
	}
	clean := make(map[string]strikeEntry, len(e.strikes))
	for k, st := range e.strikes {
		if now < st.ExpiresAt {
			clean[k] = st
		}
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(e.strikesFile), 0o750)
	tmp := e.strikesFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, e.strikesFile)
	}
}

// HasPendingVerifications reports whether any client is awaiting fast 15s concurrency confirmation.
func (e *Engine) HasPendingVerifications() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.pendingVerify) > 0
}

// ActiveBans returns all currently non-expired bans tracked by this Panel engine.
func (e *Engine) ActiveBans() []models.ActiveBan {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().Unix()
	out := make([]models.ActiveBan, 0, len(e.activeBans))
	for ip, b := range e.activeBans {
		if now >= b.ExpiresAt {
			delete(e.activeBans, ip)
			continue
		}
		out = append(out, models.ActiveBan{
			IP:          ip,
			Email:       b.Email,
			UID:         b.UID,
			PanelID:     e.panelID,
			PanelName:   e.panelName,
			TargetGroup: e.targetGroup,
			BannedAt:    time.Unix(b.BannedAt, 0),
			ExpiresAt:   time.Unix(b.ExpiresAt, 0),
		})
	}
	return out
}

// SyncScanInterval keeps live IP freshness tightly decoupled from ScanIntervalSec so that
// choosing a longer scan interval (e.g. 2m or 5m) never causes disconnected IPs to linger for minutes.
func (e *Engine) SyncScanInterval(_ int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.activeWindowSec = 45
	e.slotHoldSec = 55
}

func (e *Engine) ActiveBanCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now().Unix()
	count := 0
	for ip, b := range e.activeBans {
		if now >= b.ExpiresAt {
			delete(e.activeBans, ip)
			continue
		}
		count++
	}
	return count
}

func normalizeIP(raw string) string {
	s := strings.Trim(strings.TrimSpace(raw), "[]")
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}

func newEventID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type userSlot struct {
	Key       string
	IPs       []string
	FirstSeen int64
	LastSeen  int64
	IsCGNAT   bool
}

func collectActiveSessions(userSessions map[string]*ipSession, now, slotHoldSec int64) []*ipSession {
	out := make([]*ipSession, 0, len(userSessions))
	for _, sess := range userSessions {
		if now-sess.LastSeen <= slotHoldSec {
			out = append(out, sess)
		}
	}
	return out
}

// collapseCGNATSlots protects legitimate single users behind Iranian ISP/mobile Carrier-Grade NAT
// pools (e.g. 91.106.40.0/24 spraying every TCP socket across 10-50 IPs in the exact same /24).
// Whenever >= 3 simultaneous IPs for a client share the exact same IPv4 /24 prefix, they are
// consolidated into 1 logical user slot. Pairs of 2 IPs in a /24 stay separate so 2-user sharing
// on the same ISP is still detected normally.
func collapseCGNATSlots(sessions []*ipSession) []*userSlot {
	if len(sessions) == 0 {
		return nil
	}
	by24 := make(map[string][]*ipSession)
	var nonV4 []*ipSession
	for _, s := range sessions {
		p := net.ParseIP(s.IP)
		if p != nil {
			if v4 := p.To4(); v4 != nil {
				prefix := fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
				by24[prefix] = append(by24[prefix], s)
				continue
			}
		}
		nonV4 = append(nonV4, s)
	}

	slots := make([]*userSlot, 0, len(sessions))
	for prefix, grp := range by24 {
		if len(grp) >= 3 {
			first := grp[0].FirstSeen
			last := grp[0].LastSeen
			ips := make([]string, 0, len(grp))
			for _, s := range grp {
				ips = append(ips, s.IP)
				if s.FirstSeen < first {
					first = s.FirstSeen
				}
				if s.LastSeen > last {
					last = s.LastSeen
				}
			}
			sort.Strings(ips)
			slots = append(slots, &userSlot{
				Key:       prefix,
				IPs:       ips,
				FirstSeen: first,
				LastSeen:  last,
				IsCGNAT:   true,
			})
		} else {
			for _, s := range grp {
				slots = append(slots, &userSlot{
					Key:       s.IP,
					IPs:       []string{s.IP},
					FirstSeen: s.FirstSeen,
					LastSeen:  s.LastSeen,
				})
			}
		}
	}
	for _, s := range nonV4 {
		slots = append(slots, &userSlot{
			Key:       s.IP,
			IPs:       []string{s.IP},
			FirstSeen: s.FirstSeen,
			LastSeen:  s.LastSeen,
		})
	}
	return slots
}
