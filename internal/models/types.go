package models

import "time"

// ClientInfo holds normalized user metadata read from Sanaei's x-ui.db
// (compatible with both v2.x inbounds.settings JSON and v3.x schemas).
type ClientInfo struct {
	Email       string `json:"email"`
	UID         string `json:"uid"`         // UUID (vless/vmess) or password (trojan/ss)
	SubID       string `json:"sub_id"`      // Subscription ID if configured
	LimitIP     int    `json:"limit_ip"`    // Configured limitIp in Sanaei (0 = unlimited unless panel default set)
	Enable      bool   `json:"enable"`      // Whether client is enabled
	InboundID   int    `json:"inbound_id"`  // Owning inbound ID
	InboundTag  string `json:"inbound_tag"` // Owning inbound tag
	InboundPort int    `json:"inbound_port"`
	Protocol    string `json:"protocol"`
}

// LiveIP represents an active client IP observed from Xray Stats API or access log.
type LiveIP struct {
	IP        string `json:"ip"`
	LastSeen  int64  `json:"last_seen"`  // Unix timestamp (seconds) from Xray
	FirstSeen int64  `json:"first_seen"` // Unix timestamp when our tracker first saw this active session
}

// ViolationEvent is emitted when a client exceeds their allowed IP count.
type ViolationEvent struct {
	EventID       string   `json:"event_id"`
	PanelID       string   `json:"panel_id"`
	PanelName     string   `json:"panel_name"`
	TargetGroup   string   `json:"target_group"` // Which enforcer group should block these IPs (e.g. "kharej-cluster" or local panel ID)
	Email         string   `json:"email"`
	UID           string   `json:"uid"`
	SubID         string   `json:"sub_id,omitempty"`
	InboundTag    string   `json:"inbound_tag,omitempty"`
	LimitIP       int      `json:"limit_ip"`
	TotalLiveIPs  int      `json:"total_live_ips"`
	AllowedIPs    []string `json:"allowed_ips"`
	BannedIPs     []string `json:"banned_ips"`
	BanMinutes    int      `json:"ban_minutes"`
	BanSeconds    int      `json:"ban_seconds"`
	Timestamp     int64    `json:"timestamp"`
}

// ActiveBan tracks a currently active IP ban in the central hub / local engine.
type ActiveBan struct {
	IP          string    `json:"ip"`
	Email       string    `json:"email"`
	UID         string    `json:"uid"`
	PanelID     string    `json:"panel_id"`
	PanelName   string    `json:"panel_name"`
	TargetGroup string    `json:"target_group"`
	BannedAt    time.Time `json:"banned_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	EventID     string    `json:"event_id"`
}

// EnforcerCommand is dispatched to Iran Enforcers (or Standalone Iran Panels)
// via instant Long-Polling or local execution.
type EnforcerCommand struct {
	Seq           uint64   `json:"seq"`
	Action        string   `json:"action"` // "ban", "unban", "unban_all", "sync_whitelist"
	IPs           []string `json:"ips,omitempty"`
	DurationSec   int      `json:"duration_sec,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	TargetGroup   string   `json:"target_group,omitempty"`
	SourceAgentID string   `json:"source_agent_id,omitempty"` // Skips duplicate local re-ban on originating panel+enforcer
	CreatedAt     int64    `json:"created_at"`
}

// AgentHeartbeat reports status of each connected Panel or Iran Tunnel Enforcer to the Hub.
type AgentHeartbeat struct {
	AgentID       string      `json:"agent_id"`
	AgentName     string      `json:"agent_name"`
	Role          string      `json:"role"` // "panel+enforcer", "hub+panel", "enforcer"
	TargetGroup   string      `json:"target_group"`
	PanelVersion  string      `json:"panel_version,omitempty"`
	OnlineUsers   int         `json:"online_users"`
	ActiveBans    int         `json:"active_bans"`
	ActiveBanList []ActiveBan `json:"active_ban_list,omitempty"` // Live non-expired bans on this panel (keeps Hub Bans list 100% in sync!)
	XrayAPIOK     bool        `json:"xray_api_ok"`
	ProtectedIPs  []string    `json:"protected_ips,omitempty"` // Auto-discovered server/outbound IPs to merge into global whitelist
	LastSeenUnix  int64       `json:"last_seen_unix"`
}

// RegisteredServer represents a server/panel explicitly added or managed from the Web Panel.
type RegisteredServer struct {
	AgentID     string `json:"agent_id"`
	AgentName   string `json:"agent_name"`
	ServerType  string `json:"server_type"`  // "foreign-master", "iran-outbound", "iran-node"
	TargetGroup string `json:"target_group"` // e.g. "kharej-cluster" or agent_id
	Notes       string `json:"notes,omitempty"`
	CreatedAt   int64  `json:"created_at"`
}

// ClientExemption grants a temporary IP-limit grace period to a specific client/config
// (matched by Email or UID) so admins can test a user's config without triggering a ban.
type ClientExemption struct {
	Key       string `json:"key"`
	Email     string `json:"email,omitempty"`
	UID       string `json:"uid,omitempty"`
	Reason    string `json:"reason,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

// DynamicSettings holds settings changeable live from the Telegram Bot or Web Panel.
type DynamicSettings struct {
	BanMinutes          int                `json:"ban_minutes"`
	ScanIntervalSec     int                `json:"scan_interval_sec"`           // Global test/scan interval in seconds (synced to all panels!)
	ConfirmRounds       int                `json:"confirm_rounds"`              // Consecutive scan rounds required before banning (default: 2)
	SelectionStrategy   string             `json:"selection_strategy"`          // "ban_newest" (default) or "ban_oldest"
	AlertTitle          string             `json:"alert_title"`                 // Custom Telegram Bot title (default: "محدودیت کاربر")
	ExtraWhitelist      []string           `json:"extra_whitelist"`
	ClientExemptions    []ClientExemption  `json:"client_exemptions,omitempty"` // Temporary per-client/config grace periods
	PanelDefaultLimitIP map[string]int     `json:"panel_default_limit_ip"`      // Optional fallback limitIp per panel_id when client's limitIp == 0
	PanelBanMinutes     map[string]int     `json:"panel_ban_minutes"`           // Optional per-panel ban duration override (minutes)
	PanelScanInterval   map[string]int     `json:"panel_scan_interval"`         // Optional per-panel scan interval override (seconds)
	RegisteredServers   []RegisteredServer `json:"registered_servers"`          // Servers defined in Web Panel
}
