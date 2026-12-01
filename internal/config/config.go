package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"gopkg.in/yaml.v3"
	"iplimit-guard/internal/models"
)

// Config defines the complete configuration for iplimit-guard.
// A single binary can run any combination of Hub, Panel Monitor, and Kernel Enforcer.
type Config struct {
	AgentID     string `yaml:"agent_id" json:"agent_id"`         // Unique ID, e.g. "iran-panel-1", "kharej-master", "iran-tun-v1"
	AgentName   string `yaml:"agent_name" json:"agent_name"`     // Human-readable Persian/English name shown in Telegram Bot
	TargetGroup string `yaml:"target_group" json:"target_group"` // Group linking a Panel to its Enforcer(s), e.g. "cluster-main" or "iran-panel-1"

	Roles RolesConfig `yaml:"roles" json:"roles"`

	Hub      HubConfig      `yaml:"hub" json:"hub"`
	HubConn  HubConnConfig  `yaml:"hub_client" json:"hub_client"`
	Panel    PanelConfig    `yaml:"panel" json:"panel"`
	Enforcer EnforcerConfig `yaml:"enforcer" json:"enforcer"`

	StateFile string `yaml:"state_file" json:"state_file"` // Path to persist dynamic bot settings (ban_minutes, whitelist, etc.)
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
	if c.StateFile == "" {
		c.StateFile = "/etc/iplimit-guard/state.json"
	}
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
			SelectionStrategy:   initialStrategy,
			ExtraWhitelist:      append([]string{}, initialWhitelist...),
			PanelDefaultLimitIP: make(map[string]int),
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
	if loaded.SelectionStrategy == "ban_newest" || loaded.SelectionStrategy == "ban_oldest" {
		rs.settings.SelectionStrategy = loaded.SelectionStrategy
	}
	if loaded.ExtraWhitelist != nil {
		rs.settings.ExtraWhitelist = loaded.ExtraWhitelist
	}
	if loaded.PanelDefaultLimitIP != nil {
		rs.settings.PanelDefaultLimitIP = loaded.PanelDefaultLimitIP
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

func (rs *RuntimeState) Get() models.DynamicSettings {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	cp := models.DynamicSettings{
		BanMinutes:          rs.settings.BanMinutes,
		SelectionStrategy:   rs.settings.SelectionStrategy,
		ExtraWhitelist:      append([]string{}, rs.settings.ExtraWhitelist...),
		PanelDefaultLimitIP: make(map[string]int, len(rs.settings.PanelDefaultLimitIP)),
	}
	for k, v := range rs.settings.PanelDefaultLimitIP {
		cp.PanelDefaultLimitIP[k] = v
	}
	return cp
}

func (rs *RuntimeState) SetBanMinutes(minutes int) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.settings.BanMinutes = minutes
	return rs.saveLocked()
}

func (rs *RuntimeState) SetStrategy(strategy string) error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.settings.SelectionStrategy = strategy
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
