package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"iplimit-guard/internal/models"
)

// Config defines the complete configuration for iplimit-guard.
// A single binary can run any combination of Hub, Web Panel, Panel Monitor, and Kernel Enforcer.
type Config struct {
	AgentID     string `yaml:"agent_id" json:"agent_id"`         // Unique ID, e.g. "iran-panel-1", "kharej-master", "iran-tun-v1"
	AgentName   string `yaml:"agent_name" json:"agent_name"`     // Human-readable Persian/English name shown in Telegram Bot & Web UI
	TargetGroup string `yaml:"target_group" json:"target_group"` // Group linking a Panel to its Enforcer(s), e.g. "kharej-cluster" or "iran-panel-1"

	Roles RolesConfig `yaml:"roles" json:"roles"`

	Hub      HubConfig      `yaml:"hub" json:"hub"`
	Web      WebPanelConfig `yaml:"web" json:"web"`
	HubConn  HubConnConfig  `yaml:"hub_client" json:"hub_client"`
	Panel    PanelConfig    `yaml:"panel" json:"panel"`
	Enforcer EnforcerConfig `yaml:"enforcer" json:"enforcer"`

	StateFile string `yaml:"state_file" json:"state_file"` // Path to persist dynamic bot/web settings
}

type WebPanelConfig struct {
	Enabled      bool   `yaml:"enabled" json:"enabled"`             // Enable built-in 3x-ui-style HTTP Web Dashboard on Hub server
	ListenAddr   string `yaml:"listen_addr" json:"listen_addr"`     // e.g. "0.0.0.0:2096"
	BasePath     string `yaml:"base_path" json:"base_path"`         // e.g. "/" or "/guard"
	Username     string `yaml:"username" json:"username"`           // Login username (default: "admin")
	PasswordHash string `yaml:"password_hash" json:"password_hash"` // Salted SHA-256 hash ("salt$hex")
}

type RolesConfig struct {
	Hub      bool `yaml:"hub" json:"hub"`           // Run Central Multi-Panel Hub + Telegram Bot (on Kharej server)
	Panel    bool `yaml:"panel" json:"panel"`       // Monitor local 3x-ui panel (x-ui.db + Xray API / log)
	Enforcer bool `yaml:"enforcer" json:"enforcer"` // Enforce IP blocks in Linux kernel via ipset + raw PREROUTING (on Iran servers)
}

type HubConfig struct {
	ListenAddr   string  `yaml:"listen_addr" json:"listen_addr"`     // e.g. "0.0.0.0:18080"
	SecretToken  string  `yaml:"secret_token" json:"secret_token"`   // Shared authentication token for agents
	BotToken     string  `yaml:"bot_token" json:"bot_token"`         // Telegram Bot Token from @BotFather
	AdminChatIDs []int64 `yaml:"admin_chat_ids" json:"admin_chat_ids"` // Telegram numeric User/Group IDs allowed to use bot & receive alerts
	BotProxyURL  string  `yaml:"bot_proxy_url" json:"bot_proxy_url"` // Optional SOCKS5/HTTP proxy URL if needed
}

type HubConnConfig struct {
	HubURL      string `yaml:"hub_url" json:"hub_url"`           // e.g. "http://KHAREJ_IP:18080"
	SecretToken string `yaml:"secret_token" json:"secret_token"` // Must match HubConfig.SecretToken
	ProxyURL    string `yaml:"proxy_url" json:"proxy_url"`       // Optional outbound proxy (e.g. socks5://127.0.0.1:10808)
}

type PanelConfig struct {
	DBPath              string `yaml:"db_path" json:"db_path"`                             // Default: "/etc/x-ui/x-ui.db"
	XrayConfigPath      string `yaml:"xray_config_path" json:"xray_config_path"`           // Default: "/usr/local/x-ui/bin/config.json"
	XrayAPIServer       string `yaml:"xray_api_server" json:"xray_api_server"`             // Default: auto-detected or "127.0.0.1:62789"
	AccessLogPath       string `yaml:"access_log_path" json:"access_log_path"`             // Optional fallback if Xray core lacks online API
	ScanIntervalSec     int    `yaml:"scan_interval_sec" json:"scan_interval_sec"`         // Default: 5 seconds
	ActiveWindowSec     int    `yaml:"active_window_sec" json:"active_window_sec"`         // Consider IP concurrently live if seen within last N seconds (default: 50)
	SlotHoldSec         int    `yaml:"slot_hold_sec" json:"slot_hold_sec"`                 // Hold allowed IP's slot for N seconds of silence before freeing (default: 75)
	DefaultLimitIP      int    `yaml:"default_limit_ip" json:"default_limit_ip"`           // 0 = only enforce clients with limitIp > 0 in Sanaei
	BanMinutes          int    `yaml:"ban_minutes" json:"ban_minutes"`                     // Default: 10 minutes
	SelectionStrategy   string `yaml:"selection_strategy" json:"selection_strategy"`       // "ban_newest" (default) or "ban_oldest"
}

type EnforcerConfig struct {
	IPSetV4Name   string   `yaml:"ipset_v4_name" json:"ipset_v4_name"`     // Default: "iplimit_v4"
	IPSetV6Name   string   `yaml:"ipset_v6_name" json:"ipset_v6_name"`     // Default: "iplimit_v6"
	ExemptPorts   []int    `yaml:"exempt_ports" json:"exempt_ports"`       // SSH & panel ports NEVER blocked (auto-detects sshd port + 22 + Hub port)
	ProtectedIPs  []string `yaml:"protected_ips" json:"protected_ips"`     // Tunnel/Server IPs or CIDRs that can NEVER be banned
	KillSockets   bool     `yaml:"kill_sockets" json:"kill_sockets"`       // Use ss -K & conntrack -D for instant session termination (default: true)
	DryRun        bool     `yaml:"dry_run" json:"dry_run"`                 // Log actions without executing ipset/iptables (for testing on Windows/dev)
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}
	cfg.applyDefaults()
	return cfg, nil
}

func DefaultConfig() *Config {
	return &Config{
		AgentID:     "node-1",
		AgentName:   "پنل ۱",
		TargetGroup: "default",
		Hub: HubConfig{
			ListenAddr: "0.0.0.0:18080",
		},
		Web: WebPanelConfig{
			Enabled:    false,
			ListenAddr: "0.0.0.0:2096",
			BasePath:   "/",
			Username:   "admin",
		},
		Panel: PanelConfig{
			DBPath:            "/etc/x-ui/x-ui.db",
			XrayConfigPath:    "/usr/local/x-ui/bin/config.json",
			XrayAPIServer:     "",
			ScanIntervalSec:   60,
			ActiveWindowSec:   70,
			SlotHoldSec:       95,
			DefaultLimitIP:    0,
			BanMinutes:        10,
			SelectionStrategy: "ban_newest",
		},
		Enforcer: EnforcerConfig{
			IPSetV4Name: "iplimit_v4",
			IPSetV6Name: "iplimit_v6",
			ExemptPorts: []int{22},
			KillSockets: true,
		},
		StateFile: "/etc/iplimit-guard/state.json",
	}
}

func (c *Config) applyDefaults() {
	if c.Panel.DBPath == "" {
		c.Panel.DBPath = "/etc/x-ui/x-ui.db"
	}
	if c.Panel.XrayConfigPath == "" {
		c.Panel.XrayConfigPath = "/usr/local/x-ui/bin/config.json"
	}
	if c.Panel.ScanIntervalSec < 5 {
		c.Panel.ScanIntervalSec = 60
	}
	if c.Panel.ActiveWindowSec < c.Panel.ScanIntervalSec+10 {
		c.Panel.ActiveWindowSec = c.Panel.ScanIntervalSec + 10
	}
	if c.Panel.SlotHoldSec < c.Panel.ActiveWindowSec+25 {
		c.Panel.SlotHoldSec = c.Panel.ActiveWindowSec + 25
	}
	if c.Panel.BanMinutes < 1 {
		c.Panel.BanMinutes = 10
	}
	if c.Panel.SelectionStrategy != "ban_oldest" {
		c.Panel.SelectionStrategy = "ban_newest"
	}
	if c.Enforcer.IPSetV4Name == "" {
		c.Enforcer.IPSetV4Name = "iplimit_v4"
	}
	if c.Enforcer.IPSetV6Name == "" {
		c.Enforcer.IPSetV6Name = "iplimit_v6"
	}
	if c.Web.ListenAddr == "" {
		c.Web.ListenAddr = "0.0.0.0:2096"
	}
	c.Web.BasePath = NormalizeBasePath(c.Web.BasePath)
	if c.Web.Username == "" {
		c.Web.Username = "admin"
	}
	if c.StateFile == "" {
		c.StateFile = "/etc/iplimit-guard/state.json"
	}
}

func NormalizeBasePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

// HashPassword produces a salted iterated SHA-256 password hash ("saltHex$digestHex").
func HashPassword(plain string) string {
	var salt [16]byte
	_, _ = rand.Read(salt[:])
	saltHex := hex.EncodeToString(salt[:])
	return saltHex + "$" + deriveDigest(saltHex, plain)
}

// VerifyPassword compares a plaintext password against a stored HashPassword string (or legacy plain value).
func VerifyPassword(stored, plain string) bool {
	if stored == "" || plain == "" {
		return false
	}
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return subtle.ConstantTimeCompare([]byte(stored), []byte(plain)) == 1
	}
	expected := deriveDigest(parts[0], plain)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(parts[1])) == 1
}

func deriveDigest(saltHex, plain string) string {
	buf := []byte(saltHex + ":" + plain)
	sum := sha256.Sum256(buf)
	for i := 0; i < 10000; i++ {
		next := make([]byte, 0, len(sum)+len(saltHex))
		next = append(next, sum[:]...)
		next = append(next, saltHex...)
		sum = sha256.Sum256(next)
	}
	return hex.EncodeToString(sum[:])
}

// RuntimeState manages thread-safe mutable settings controlled via the Telegram Bot.
type RuntimeState struct {
	mu       sync.RWMutex
	path     string
	settings models.DynamicSettings
}

func NewRuntimeState(path string, initialBanMin int, initialStrategy string, initialWhitelist []string) *RuntimeState {
	rs := &RuntimeState{
		path: path,
		settings: models.DynamicSettings{
			BanMinutes:          initialBanMin,
			ScanIntervalSec:     60,
			ConfirmRounds:       2,
			SelectionStrategy:   initialStrategy,
			AlertTitle:          "محدودیت کاربر",
			ExtraWhitelist:      append([]string{}, initialWhitelist...),
			PanelDefaultLimitIP: make(map[string]int),
			PanelBanMinutes:     make(map[string]int),
			PanelScanInterval:   make(map[string]int),
			RegisteredServers:   []models.RegisteredServer{},
		},
	}
	rs.load()
	return rs
}

func (rs *RuntimeState) load() {
	data, err := os.ReadFile(rs.path)
	if err != nil {
		return
	}
	var loaded models.DynamicSettings
	if err := json.Unmarshal(data, &loaded); err != nil {
		return
	}
	if loaded.BanMinutes >= 1 {
		rs.settings.BanMinutes = loaded.BanMinutes
	}
	if loaded.ScanIntervalSec >= 5 {
		rs.settings.ScanIntervalSec = loaded.ScanIntervalSec
	}
	if loaded.ConfirmRounds >= 1 && loaded.ConfirmRounds <= 5 {
		rs.settings.ConfirmRounds = loaded.ConfirmRounds
	}
	if loaded.SelectionStrategy == "ban_newest" || loaded.SelectionStrategy == "ban_oldest" {
		rs.settings.SelectionStrategy = loaded.SelectionStrategy
	}
	if strings.TrimSpace(loaded.AlertTitle) != "" {
		rs.settings.AlertTitle = strings.TrimSpace(loaded.AlertTitle)
	}
	if loaded.ExtraWhitelist != nil {
		rs.settings.ExtraWhitelist = loaded.ExtraWhitelist
	}
	if loaded.PanelDefaultLimitIP != nil {
		rs.settings.PanelDefaultLimitIP = loaded.PanelDefaultLimitIP
	}
	if loaded.PanelBanMinutes != nil {
		rs.settings.PanelBanMinutes = loaded.PanelBanMinutes
	}
	if loaded.PanelScanInterval != nil {
		rs.settings.PanelScanInterval = loaded.PanelScanInterval
	}
	if loaded.RegisteredServers != nil {
		rs.settings.RegisteredServers = loaded.RegisteredServers
	}
	if loaded.ClientExemptions != nil {
		now := time.Now().Unix()
		for _, ex := range loaded.ClientExemptions {
			if ex.ExpiresAt > now && (strings.TrimSpace(ex.Key) != "" || strings.TrimSpace(ex.Email) != "" || strings.TrimSpace(ex.UID) != "") {
				rs.settings.ClientExemptions = append(rs.settings.ClientExemptions, ex)
			}
		}
	}
}

func (rs *RuntimeState) saveLocked() error {
	if rs.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(rs.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rs.settings, "", "  ")
	if err != nil {
		return err
	}
	tmp := rs.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, rs.path)
}

func (rs *RuntimeState) Path() string {
	return rs.path
}

func (rs *RuntimeState) Get() models.DynamicSettings {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	scanSec := rs.settings.ScanIntervalSec
	if scanSec < 5 {
		scanSec = 60
	}
	confirmRounds := rs.settings.ConfirmRounds
	if confirmRounds < 1 || confirmRounds > 5 {
		confirmRounds = 2
	}
	alertTitle := strings.TrimSpace(rs.settings.AlertTitle)
	if alertTitle == "" {
		alertTitle = "محدودیت کاربر"
	}
	now := time.Now().Unix()
	activeExempts := make([]models.ClientExemption, 0, len(rs.settings.ClientExemptions))
	for _, ex := range rs.settings.ClientExemptions {
		if ex.ExpiresAt > now {
			activeExempts = append(activeExempts, ex)
		}
	}
	cp := models.DynamicSettings{
		BanMinutes:          rs.settings.BanMinutes,
		ScanIntervalSec:     scanSec,
		ConfirmRounds:       confirmRounds,
		SelectionStrategy:   rs.settings.SelectionStrategy,
		AlertTitle:          alertTitle,
		ExtraWhitelist:      append([]string{}, rs.settings.ExtraWhitelist...),
		ClientExemptions:    activeExempts,
		PanelDefaultLimitIP: make(map[string]int, len(rs.settings.PanelDefaultLimitIP)),
		PanelBanMinutes:     make(map[string]int, len(rs.settings.PanelBanMinutes)),
		PanelScanInterval:   make(map[string]int, len(rs.settings.PanelScanInterval)),
		RegisteredServers:   append([]models.RegisteredServer{}, rs.settings.RegisteredServers...),
	}
	for k, v := range rs.settings.PanelDefaultLimitIP {
		cp.PanelDefaultLimitIP[k] = v
	}
	for k, v := range rs.settings.PanelBanMinutes {
		cp.PanelBanMinutes[k] = v
	}
	for k, v := range rs.settings.PanelScanInterval {
		cp.PanelScanInterval[k] = v
	}
	return cp
}

func (rs *RuntimeState) SetBanMinutes(minutes int) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.settings.BanMinutes = minutes
	return rs.saveLocked()
}

func (rs *RuntimeState) SetScanIntervalSec(sec int) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if sec < 5 {
		sec = 5
	}
	rs.settings.ScanIntervalSec = sec
	return rs.saveLocked()
}

func (rs *RuntimeState) SetConfirmRounds(rounds int) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rounds < 1 {
		rounds = 1
	}
	if rounds > 5 {
		rounds = 5
	}
	rs.settings.ConfirmRounds = rounds
	return rs.saveLocked()
}

func (rs *RuntimeState) SetStrategy(strategy string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.settings.SelectionStrategy = strategy
	return rs.saveLocked()
}

// AddClientExemption grants a temporary IP-limit grace period for a config (by Email and/or UID).
func (rs *RuntimeState) AddClientExemption(email, uid, reason string, minutes int) (models.ClientExemption, error) {
	email = strings.TrimSpace(email)
	uid = strings.TrimSpace(uid)
	reason = strings.TrimSpace(reason)
	if email == "" && uid == "" {
		return models.ClientExemption{}, fmt.Errorf("email or uid is required")
	}
	if minutes < 1 {
		minutes = 10
	}
	if minutes > 1440 {
		minutes = 1440
	}
	key := strings.ToLower(email)
	if key == "" {
		key = strings.ToLower(uid)
	}
	now := time.Now().Unix()
	ex := models.ClientExemption{
		Key:       key,
		Email:     email,
		UID:       uid,
		Reason:    reason,
		CreatedAt: now,
		ExpiresAt: now + int64(minutes*60),
	}

	rs.mu.Lock()
	defer rs.mu.Unlock()
	kept := make([]models.ClientExemption, 0, len(rs.settings.ClientExemptions)+1)
	for _, cur := range rs.settings.ClientExemptions {
		if cur.ExpiresAt <= now {
			continue
		}
		if strings.EqualFold(cur.Key, key) ||
			(email != "" && strings.EqualFold(cur.Email, email)) ||
			(uid != "" && strings.EqualFold(cur.UID, uid)) {
			continue
		}
		kept = append(kept, cur)
	}
	kept = append(kept, ex)
	rs.settings.ClientExemptions = kept
	return ex, rs.saveLocked()
}

// RemoveClientExemption immediately revokes a client's temporary IP-limit exemption.
func (rs *RuntimeState) RemoveClientExemption(keyOrID string) error {
	target := strings.TrimSpace(keyOrID)
	if target == "" {
		return nil
	}
	now := time.Now().Unix()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	kept := make([]models.ClientExemption, 0, len(rs.settings.ClientExemptions))
	for _, cur := range rs.settings.ClientExemptions {
		if cur.ExpiresAt <= now {
			continue
		}
		if strings.EqualFold(cur.Key, target) ||
			strings.EqualFold(cur.Email, target) ||
			strings.EqualFold(cur.UID, target) {
			continue
		}
		kept = append(kept, cur)
	}
	rs.settings.ClientExemptions = kept
	return rs.saveLocked()
}

func (rs *RuntimeState) SetAlertTitle(title string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	title = strings.TrimSpace(title)
	if title == "" {
		title = "محدودیت کاربر"
	}
	rs.settings.AlertTitle = title
	return rs.saveLocked()
}

func (rs *RuntimeState) AddWhitelist(ipOrCIDR string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for _, existing := range rs.settings.ExtraWhitelist {
		if existing == ipOrCIDR {
			return nil
		}
	}
	rs.settings.ExtraWhitelist = append(rs.settings.ExtraWhitelist, ipOrCIDR)
	return rs.saveLocked()
}

func (rs *RuntimeState) RemoveWhitelist(ipOrCIDR string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	filtered := make([]string, 0, len(rs.settings.ExtraWhitelist))
	for _, existing := range rs.settings.ExtraWhitelist {
		if existing != ipOrCIDR {
			filtered = append(filtered, existing)
		}
	}
	rs.settings.ExtraWhitelist = filtered
	return rs.saveLocked()
}

func (rs *RuntimeState) SetPanelDefaultLimit(panelID string, limit int) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.settings.PanelDefaultLimitIP == nil {
		rs.settings.PanelDefaultLimitIP = make(map[string]int)
	}
	if limit <= 0 {
		delete(rs.settings.PanelDefaultLimitIP, panelID)
	} else {
		rs.settings.PanelDefaultLimitIP[panelID] = limit
	}
	return rs.saveLocked()
}

func (rs *RuntimeState) SetPanelOverrides(panelID string, defaultLimit, banMinutes, scanInterval int) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.settings.PanelDefaultLimitIP == nil {
		rs.settings.PanelDefaultLimitIP = make(map[string]int)
	}
	if rs.settings.PanelBanMinutes == nil {
		rs.settings.PanelBanMinutes = make(map[string]int)
	}
	if rs.settings.PanelScanInterval == nil {
		rs.settings.PanelScanInterval = make(map[string]int)
	}
	if defaultLimit <= 0 {
		delete(rs.settings.PanelDefaultLimitIP, panelID)
	} else {
		rs.settings.PanelDefaultLimitIP[panelID] = defaultLimit
	}
	if banMinutes <= 0 {
		delete(rs.settings.PanelBanMinutes, panelID)
	} else {
		rs.settings.PanelBanMinutes[panelID] = banMinutes
	}
	if scanInterval < 5 {
		delete(rs.settings.PanelScanInterval, panelID)
	} else {
		rs.settings.PanelScanInterval[panelID] = scanInterval
	}
	return rs.saveLocked()
}

func (rs *RuntimeState) UpsertRegisteredServer(srv models.RegisteredServer) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for i := range rs.settings.RegisteredServers {
		if rs.settings.RegisteredServers[i].AgentID == srv.AgentID {
			rs.settings.RegisteredServers[i].AgentName = srv.AgentName
			rs.settings.RegisteredServers[i].ServerType = srv.ServerType
			rs.settings.RegisteredServers[i].TargetGroup = srv.TargetGroup
			rs.settings.RegisteredServers[i].Notes = srv.Notes
			return rs.saveLocked()
		}
	}
	rs.settings.RegisteredServers = append(rs.settings.RegisteredServers, srv)
	return rs.saveLocked()
}

func (rs *RuntimeState) DeleteRegisteredServer(agentID string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]models.RegisteredServer, 0, len(rs.settings.RegisteredServers))
	for _, s := range rs.settings.RegisteredServers {
		if s.AgentID != agentID {
			out = append(out, s)
		}
	}
	rs.settings.RegisteredServers = out
	delete(rs.settings.PanelDefaultLimitIP, agentID)
	delete(rs.settings.PanelBanMinutes, agentID)
	delete(rs.settings.PanelScanInterval, agentID)
	return rs.saveLocked()
}
