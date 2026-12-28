package web

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"iplimit-guard/internal/bot"
	"iplimit-guard/internal/config"
	"iplimit-guard/internal/hub"
	"iplimit-guard/internal/models"
)

//go:embed ui/*
var uiFS embed.FS

const sessionCookieName = "iplimit_session"

type sessionEntry struct {
	Username  string
	ExpiresAt time.Time
}

// Server hosts the embedded bilingual (FA/EN) 3x-ui-style HTTP Web Control Panel.
type Server struct {
	cfgPath string
	cfgMu   sync.RWMutex
	cfg     *config.Config

	state   *config.RuntimeState
	hubSrv  *hub.Server
	tgBot   *bot.Bot
	onUnban func(ips []string, all bool)

	sessMu   sync.Mutex
	sessions map[string]sessionEntry
	httpSrv  *http.Server
}

func NewServer(cfgPath string, cfg *config.Config, state *config.RuntimeState, hubSrv *hub.Server, tgBot *bot.Bot) *Server {
	return &Server{
		cfgPath:  cfgPath,
		cfg:      cfg,
		state:    state,
		hubSrv:   hubSrv,
		tgBot:    tgBot,
		sessions: make(map[string]sessionEntry),
	}
}

func (s *Server) SetLocalUnbanHook(fn func(ips []string, all bool)) {
	s.onUnban = fn
}

func (s *Server) Start(ctx context.Context) error {
	basePath := config.NormalizeBasePath(s.cfg.Web.BasePath)
	prefix := ""
	if basePath != "/" {
		prefix = basePath
	}

	subUI, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return err
	}
	fileServer := http.FileServer(http.FS(subUI))

	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc(prefix+"/api/auth/login", s.handleLogin)
	mux.HandleFunc(prefix+"/api/auth/logout", s.handleLogout)
	mux.HandleFunc(prefix+"/api/auth/me", s.handleAuthMe)

	// Protected API endpoints
	mux.HandleFunc(prefix+"/api/overview", s.requireAuth(s.handleOverview))
	mux.HandleFunc(prefix+"/api/servers", s.requireAuth(s.handleServers))
	mux.HandleFunc(prefix+"/api/servers/", s.requireAuth(s.handleServerByID))
	mux.HandleFunc(prefix+"/api/bans", s.requireAuth(s.handleBans))
	mux.HandleFunc(prefix+"/api/bans/unban", s.requireAuth(s.handleUnban))
	mux.HandleFunc(prefix+"/api/bans/manual", s.requireAuth(s.handleManualBan))
	mux.HandleFunc(prefix+"/api/whitelist", s.requireAuth(s.handleWhitelist))
	mux.HandleFunc(prefix+"/api/exemptions", s.requireAuth(s.handleExemptions))
	mux.HandleFunc(prefix+"/api/settings", s.requireAuth(s.handleSettings))
	mux.HandleFunc(prefix+"/api/bot/test", s.requireAuth(s.handleBotTest))
	mux.HandleFunc(prefix+"/api/reset", s.requireAuth(s.handleReset))

	// Static SPA UI serving (with no-cache so browser always loads latest UI after updates)
	uiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		if prefix != "" {
			if r.URL.Path == prefix {
				http.Redirect(w, r, prefix+"/", http.StatusMovedPermanently)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
			if r2.URL.Path == "" {
				r2.URL.Path = "/"
			}
			fileServer.ServeHTTP(w, r2)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
	if prefix != "" {
		mux.Handle(prefix, uiHandler)
		mux.Handle(prefix+"/", uiHandler)
	} else {
		mux.Handle("/", uiHandler)
	}

	s.httpSrv = &http.Server{
		Addr:              s.cfg.Web.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = s.httpSrv.Shutdown(context.Background())
				return
			case <-ticker.C:
				s.pruneSessions()
			}
		}
	}()

	log.Printf("[WebPanel] Dashboard listening on http://%s%s", s.cfg.Web.ListenAddr, basePath)
	err = s.httpSrv.ListenAndServe()
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// ======================== Authentication ========================

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid request"})
		return
	}

	s.cfgMu.RLock()
	wantUser := s.cfg.Web.Username
	wantHash := s.cfg.Web.PasswordHash
	s.cfgMu.RUnlock()

	if strings.TrimSpace(req.Username) != wantUser || !config.VerifyPassword(wantHash, req.Password) {
		time.Sleep(350 * time.Millisecond)
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "invalid username or password"})
		return
	}

	token := randomHex(32)
	expires := time.Now().Add(24 * time.Hour)
	s.sessMu.Lock()
	s.sessions[token] = sessionEntry{Username: wantUser, ExpiresAt: expires}
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  expires,
	})
	writeJSON(w, map[string]any{"ok": true, "username": wantUser})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	user, ok := s.checkSession(r)
	if !ok {
		writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "username": user})
}

func (s *Server) checkSession(r *http.Request) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	entry, ok := s.sessions[c.Value]
	if !ok || time.Now().After(entry.ExpiresAt) {
		delete(s.sessions, c.Value)
		return "", false
	}
	return entry.Username, true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.checkSession(r); !ok {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *Server) pruneSessions() {
	now := time.Now()
	s.sessMu.Lock()
	for k, v := range s.sessions {
		if now.After(v.ExpiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessMu.Unlock()
}

// ======================== Dashboard APIs ========================

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	agents := s.hubSrv.ListAgents()
	bans := s.hubSrv.ListActiveBans()
	violations := s.hubSrv.ListRecentViolations()
	dyn := s.state.Get()
	now := time.Now().Unix()

	onlineServers := 0
	totalOnlineUsers := 0
	for _, a := range agents {
		if now-a.LastSeenUnix <= 45 {
			onlineServers++
		}
		totalOnlineUsers += a.OnlineUsers
	}

	s.cfgMu.RLock()
	hubPort := extractPortStr(s.cfg.Hub.ListenAddr, "18080")
	secret := s.cfg.Hub.SecretToken
	botConfigured := strings.TrimSpace(s.cfg.Hub.BotToken) != ""
	s.cfgMu.RUnlock()

	host := r.Host
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		host = host[:idx]
	}

	writeJSON(w, map[string]any{
		"ok":                 true,
		"total_servers":      maxInt(len(agents), len(dyn.RegisteredServers)),
		"online_servers":     onlineServers,
		"total_online_users": totalOnlineUsers,
		"active_bans":        len(bans),
		"recent_violations":  violations,
		"hub_url":            "http://" + host + ":" + hubPort,
		"secret_token":       secret,
		"bot_configured":     botConfigured,
		"ban_minutes":        dyn.BanMinutes,
		"scan_interval_sec":  dyn.ScanIntervalSec,
		"confirm_rounds":     dyn.ConfirmRounds,
		"selection_strategy": dyn.SelectionStrategy,
	})
}

type mergedServerView struct {
	AgentID         string `json:"agent_id"`
	AgentName       string `json:"agent_name"`
	ServerType      string `json:"server_type"`
	Role            string `json:"role"`
	TargetGroup     string `json:"target_group"`
	PanelVersion    string `json:"panel_version"`
	Online          bool   `json:"online"`
	LastSeenAgoSec  int64  `json:"last_seen_ago_sec"`
	OnlineUsers     int    `json:"online_users"`
	ActiveBans      int    `json:"active_bans"`
	XrayAPIOK       bool   `json:"xray_api_ok"`
	DefaultLimitIP  int    `json:"default_limit_ip"`
	BanMinutes      int    `json:"ban_minutes"`
	ScanIntervalSec int    `json:"scan_interval_sec"`
	Notes           string `json:"notes"`
	Registered      bool   `json:"registered"`
}

func (s *Server) handleServers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		agents := s.hubSrv.ListAgents()
		dyn := s.state.Get()
		now := time.Now().Unix()

		byID := make(map[string]*mergedServerView)
		for _, reg := range dyn.RegisteredServers {
			byID[reg.AgentID] = &mergedServerView{
				AgentID:         reg.AgentID,
				AgentName:       reg.AgentName,
				ServerType:      reg.ServerType,
				TargetGroup:     reg.TargetGroup,
				Notes:           reg.Notes,
				Registered:      true,
				LastSeenAgoSec:  -1,
				DefaultLimitIP:  dyn.PanelDefaultLimitIP[reg.AgentID],
				BanMinutes:      dyn.PanelBanMinutes[reg.AgentID],
				ScanIntervalSec: dyn.PanelScanInterval[reg.AgentID],
			}
		}

		for _, a := range agents {
			v, exists := byID[a.AgentID]
			if !exists {
				stype := "iran-outbound"
				if strings.Contains(a.Role, "hub") {
					stype = "foreign-master"
				} else if a.Role == "enforcer" {
					stype = "iran-node"
				}
				v = &mergedServerView{
					AgentID:         a.AgentID,
					AgentName:       a.AgentName,
					ServerType:      stype,
					TargetGroup:     a.TargetGroup,
					DefaultLimitIP:  dyn.PanelDefaultLimitIP[a.AgentID],
					BanMinutes:      dyn.PanelBanMinutes[a.AgentID],
					ScanIntervalSec: dyn.PanelScanInterval[a.AgentID],
				}
				byID[a.AgentID] = v
			}
			if a.AgentName != "" && !v.Registered {
				v.AgentName = a.AgentName
			}
			v.Role = a.Role
			if a.TargetGroup != "" {
				v.TargetGroup = a.TargetGroup
			}
			v.PanelVersion = a.PanelVersion
			v.OnlineUsers = a.OnlineUsers
			v.ActiveBans = a.ActiveBans
			v.XrayAPIOK = a.XrayAPIOK
			age := now - a.LastSeenUnix
			if age < 0 {
				age = 0
			}
			v.LastSeenAgoSec = age
			v.Online = age <= 45
		}

		list := make([]*mergedServerView, 0, len(byID))
		for _, v := range byID {
			list = append(list, v)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].OnlineUsers != list[j].OnlineUsers {
				return list[i].OnlineUsers > list[j].OnlineUsers
			}
			if list[i].Online != list[j].Online {
				return list[i].Online
			}
			ni := strings.ToLower(list[i].AgentName)
			nj := strings.ToLower(list[j].AgentName)
			if ni != nj {
				return ni < nj
			}
			return list[i].AgentID < list[j].AgentID
		})
		writeJSON(w, map[string]any{"ok": true, "servers": list})

	case http.MethodPost:
		var req struct {
			AgentName  string `json:"agent_name"`
			AgentID    string `json:"agent_id"`
			ServerType string `json:"server_type"` // "iran-outbound" or "iran-node"
			Notes      string `json:"notes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		name := strings.TrimSpace(req.AgentName)
		if name == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "server name is required"})
			return
		}
		id := sanitizeSlug(req.AgentID)
		if id == "" {
			id = sanitizeSlug(name)
		}
		if id == "" {
			id = "srv-" + randomHex(3)
		}
		stype := req.ServerType
		targetGroup := id
		if stype == "iran-node" {
			targetGroup = "kharej-cluster"
		} else {
			stype = "iran-outbound"
		}

		srv := models.RegisteredServer{
			AgentID:     id,
			AgentName:   name,
			ServerType:  stype,
			TargetGroup: targetGroup,
			Notes:       strings.TrimSpace(req.Notes),
			CreatedAt:   time.Now().Unix(),
		}
		if err := s.state.UpsertRegisteredServer(srv); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}

		s.cfgMu.RLock()
		hubPort := extractPortStr(s.cfg.Hub.ListenAddr, "18080")
		secret := s.cfg.Hub.SecretToken
		s.cfgMu.RUnlock()
		host := r.Host
		if idx := strings.LastIndex(host, ":"); idx > 0 {
			host = host[:idx]
		}

		writeJSON(w, map[string]any{
			"ok":           true,
			"server":       srv,
			"hub_url":      "http://" + host + ":" + hubPort,
			"secret_token": secret,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleServerByID(w http.ResponseWriter, r *http.Request) {
	idx := strings.LastIndex(r.URL.Path, "/api/servers/")
	if idx < 0 {
		http.NotFound(w, r)
		return
	}
	agentID := strings.TrimSpace(r.URL.Path[idx+len("/api/servers/"):])
	if agentID == "" {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req struct {
			AgentName       string `json:"agent_name"`
			DefaultLimitIP  int    `json:"default_limit_ip"`
			BanMinutes      int    `json:"ban_minutes"`
			ScanIntervalSec int    `json:"scan_interval_sec"`
			Notes           string `json:"notes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if err := s.state.SetPanelOverrides(agentID, req.DefaultLimitIP, req.BanMinutes, req.ScanIntervalSec); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if strings.TrimSpace(req.AgentName) != "" {
			// Update display name in registered list if present
			dyn := s.state.Get()
			for _, reg := range dyn.RegisteredServers {
				if reg.AgentID == agentID {
					reg.AgentName = strings.TrimSpace(req.AgentName)
					reg.Notes = strings.TrimSpace(req.Notes)
					_ = s.state.UpsertRegisteredServer(reg)
					break
				}
			}
		}
		writeJSON(w, map[string]any{"ok": true})

	case http.MethodDelete:
		_ = s.state.DeleteRegisteredServer(agentID)
		s.hubSrv.RemoveAgent(agentID)
		writeJSON(w, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleBans(w http.ResponseWriter, _ *http.Request) {
	bans := s.hubSrv.ListActiveBans()
	now := time.Now()

	type banDTO struct {
		models.ActiveBan
		RemainingSec int `json:"remaining_sec"`
	}
	items := make([]banDTO, 0, len(bans))
	for _, b := range bans {
		rem := int(b.ExpiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		items = append(items, banDTO{ActiveBan: b, RemainingSec: rem})
	}
	writeJSON(w, map[string]any{
		"ok":   true,
		"bans": items,
	})
}

func (s *Server) handleUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IP      string `json:"ip"`
		EventID string `json:"event_id"`
		All     bool   `json:"all"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}

	if req.All {
		n := s.hubSrv.UnbanAll()
		if s.onUnban != nil {
			s.onUnban(nil, true)
		}
		if s.tgBot != nil {
			s.tgBot.NotifyAdminHTML("🔓 <b>آزادسازی کامل از پنل وب</b>\nتمامی آی‌پی‌های مسدود روی همه سرورها آزاد شدند.")
		}
		writeJSON(w, map[string]any{"ok": true, "unbanned": n})
		return
	}
	if req.EventID != "" {
		ips, email, panelName, ok := s.hubSrv.UnbanByEvent(req.EventID)
		if ok && s.onUnban != nil {
			s.onUnban(ips, false)
		}
		if ok && s.tgBot != nil {
			s.tgBot.NotifyAdminHTML("🔓 <b>آزادسازی از پنل وب</b>\nپنل: <b>" + panelName + "</b>\nکاربر: <code>" + email + "</code>\nآی‌پی‌ها: <code>" + strings.Join(ips, ", ") + "</code>")
		}
		writeJSON(w, map[string]any{"ok": ok, "ips": ips})
		return
	}
	if req.IP != "" {
		ipClean := strings.TrimSpace(req.IP)
		s.hubSrv.UnbanIP(ipClean)
		if s.onUnban != nil {
			s.onUnban([]string{ipClean}, false)
		}
		if s.tgBot != nil {
			s.tgBot.NotifyAdminHTML("🔓 <b>آزادسازی آی‌پی از پنل وب</b>\nآی‌پی <code>" + ipClean + "</code> روی تمام سرورها آزاد شد.")
		}
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "specify ip, event_id, or all"})
}

func (s *Server) handleManualBan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IP          string `json:"ip"`
		TargetGroup string `json:"target_group"`
		Minutes     int    `json:"minutes"`
		Reason      string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	if strings.TrimSpace(req.IP) == "" {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "ip is required"})
		return
	}
	s.hubSrv.ManualBan(req.IP, req.TargetGroup, req.Minutes, req.Reason)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	bansCleared, violationsCleared := s.hubSrv.FullReset()
	if s.onUnban != nil {
		s.onUnban(nil, true)
	}
	if s.tgBot != nil {
		s.tgBot.NotifyAdminHTML("🔄 <b>ریست کامل برنامه از پنل وب</b>\nتمام مسدودی‌ها، گزارش‌های موقت و وضعیت فایروال تمام سرورها و نودها ریست شد.")
	}
	writeJSON(w, map[string]any{
		"ok":                 true,
		"bans_cleared":       bansCleared,
		"violations_cleared": violationsCleared,
	})
}

func (s *Server) handleExemptions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		dyn := s.state.Get()
		now := time.Now().Unix()
		type exemptDTO struct {
			models.ClientExemption
			RemainingSec int64 `json:"remaining_sec"`
		}
		items := make([]exemptDTO, 0, len(dyn.ClientExemptions))
		for _, ex := range dyn.ClientExemptions {
			rem := ex.ExpiresAt - now
			if rem < 0 {
				rem = 0
			}
			items = append(items, exemptDTO{ClientExemption: ex, RemainingSec: rem})
		}
		writeJSON(w, map[string]any{"ok": true, "exemptions": items})

	case http.MethodPost:
		var req struct {
			Action  string `json:"action"` // "add" or "remove"
			Key     string `json:"key"`
			Email   string `json:"email"`
			UID     string `json:"uid"`
			Minutes int    `json:"minutes"`
			Reason  string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if req.Action == "remove" {
			target := strings.TrimSpace(req.Key)
			if target == "" {
				target = strings.TrimSpace(req.Email)
			}
			if err := s.hubSrv.RemoveClientExemption(target); err != nil {
				writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, map[string]any{"ok": true})
			return
		}
		email := strings.TrimSpace(req.Email)
		uid := strings.TrimSpace(req.UID)
		if email == "" && uid == "" {
			email = strings.TrimSpace(req.Key)
		}
		if email == "" && uid == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "email or uid is required"})
			return
		}
		mins := req.Minutes
		if mins < 1 {
			mins = 10
		}
		ex, unbannedIPs, err := s.hubSrv.AddClientExemption(email, uid, req.Reason, mins)
		if err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if len(unbannedIPs) > 0 && s.onUnban != nil {
			s.onUnban(unbannedIPs, false)
		}
		writeJSON(w, map[string]any{"ok": true, "exemption": ex, "unbanned_ips": unbannedIPs})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleWhitelist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		dyn := s.state.Get()
		writeJSON(w, map[string]any{
			"ok":             true,
			"manual":         dyn.ExtraWhitelist,
			"auto_protected": s.hubSrv.GetProtectedIPs(),
		})
	case http.MethodPost:
		var req struct {
			Action string `json:"action"` // "add" or "remove"
			IP     string `json:"ip"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		ip := strings.TrimSpace(req.IP)
		if ip == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "ip is required"})
			return
		}
		if req.Action == "remove" {
			_ = s.state.RemoveWhitelist(ip)
		} else {
			_ = s.state.AddWhitelist(ip)
			s.hubSrv.PublishCommand(models.EnforcerCommand{
				Action:      "sync_whitelist",
				IPs:         []string{ip},
				TargetGroup: "*",
			})
		}
		writeJSON(w, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		dyn := s.state.Get()
		s.cfgMu.RLock()
		scanSec := dyn.ScanIntervalSec
		if scanSec < 5 {
			scanSec = s.cfg.Panel.ScanIntervalSec
		}
		resp := map[string]any{
			"ok":                 true,
			"ban_minutes":        dyn.BanMinutes,
			"selection_strategy": dyn.SelectionStrategy,
			"alert_title":        dyn.AlertTitle,
			"scan_interval_sec":  scanSec,
			"confirm_rounds":     dyn.ConfirmRounds,
			"default_limit_ip":   s.cfg.Panel.DefaultLimitIP,
			"bot_token":          s.cfg.Hub.BotToken,
			"admin_chat_ids":     joinInt64(s.cfg.Hub.AdminChatIDs),
			"bot_proxy_url":      s.cfg.Hub.BotProxyURL,
			"hub_listen_addr":    s.cfg.Hub.ListenAddr,
			"secret_token":       s.cfg.Hub.SecretToken,
			"web_username":       s.cfg.Web.Username,
			"web_listen_addr":    s.cfg.Web.ListenAddr,
			"web_base_path":      s.cfg.Web.BasePath,
		}
		s.cfgMu.RUnlock()
		writeJSON(w, resp)

	case http.MethodPut:
		var req struct {
			BanMinutes        int    `json:"ban_minutes"`
			SelectionStrategy string `json:"selection_strategy"`
			AlertTitle        string `json:"alert_title"`
			ScanIntervalSec   int    `json:"scan_interval_sec"`
			ConfirmRounds     int    `json:"confirm_rounds"`
			DefaultLimitIP    int    `json:"default_limit_ip"`
			BotToken          string `json:"bot_token"`
			AdminChatIDs      string `json:"admin_chat_ids"`
			BotProxyURL       string `json:"bot_proxy_url"`
			WebUsername       string `json:"web_username"`
			WebNewPassword    string `json:"web_new_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}

		if req.BanMinutes >= 1 && req.BanMinutes <= 10080 {
			_ = s.state.SetBanMinutes(req.BanMinutes)
		}
		if req.ScanIntervalSec >= 5 && req.ScanIntervalSec <= 3600 {
			_ = s.state.SetScanIntervalSec(req.ScanIntervalSec)
		}
		if req.ConfirmRounds >= 1 && req.ConfirmRounds <= 5 {
			_ = s.state.SetConfirmRounds(req.ConfirmRounds)
		}
		if req.SelectionStrategy == "ban_newest" || req.SelectionStrategy == "ban_oldest" {
			_ = s.state.SetStrategy(req.SelectionStrategy)
		}
		if strings.TrimSpace(req.AlertTitle) != "" {
			_ = s.state.SetAlertTitle(req.AlertTitle)
		}

		adminIDs := parseCSVInt64(req.AdminChatIDs)

		s.cfgMu.Lock()
		if req.BanMinutes >= 1 && req.BanMinutes <= 10080 {
			s.cfg.Panel.BanMinutes = req.BanMinutes
		}
		if req.SelectionStrategy == "ban_newest" || req.SelectionStrategy == "ban_oldest" {
			s.cfg.Panel.SelectionStrategy = req.SelectionStrategy
		}
		if req.ScanIntervalSec >= 5 && req.ScanIntervalSec <= 3600 {
			s.cfg.Panel.ScanIntervalSec = req.ScanIntervalSec
		}
		if req.DefaultLimitIP >= 0 && req.DefaultLimitIP <= 100 {
			s.cfg.Panel.DefaultLimitIP = req.DefaultLimitIP
		}
		s.cfg.Hub.BotToken = strings.TrimSpace(req.BotToken)
		if len(adminIDs) > 0 {
			s.cfg.Hub.AdminChatIDs = adminIDs
		}
		s.cfg.Hub.BotProxyURL = strings.TrimSpace(req.BotProxyURL)
		if strings.TrimSpace(req.WebUsername) != "" {
			s.cfg.Web.Username = strings.TrimSpace(req.WebUsername)
		}
		if strings.TrimSpace(req.WebNewPassword) != "" {
			s.cfg.Web.PasswordHash = config.HashPassword(strings.TrimSpace(req.WebNewPassword))
		}
		saveErr := config.Save(s.cfgPath, s.cfg)
		botTok := s.cfg.Hub.BotToken
		botAdmins := append([]int64{}, s.cfg.Hub.AdminChatIDs...)
		botProxy := s.cfg.Hub.BotProxyURL
		s.cfgMu.Unlock()

		if saveErr != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "failed to save config: " + saveErr.Error()})
			return
		}
		if s.hubSrv != nil {
			s.hubSrv.BroadcastSettingsUpdate()
		}
		if s.tgBot != nil {
			if bErr := s.tgBot.UpdateCredentials(botTok, botAdmins, botProxy); bErr != nil {
				writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "saved, but proxy/bot error: " + bErr.Error()})
				return
			}
		}
		writeJSON(w, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleBotTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.tgBot == nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "bot engine not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	username, err := s.tgBot.SendTestMessage(ctx)
	if err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "bot_username": username})
}

// ======================== Helpers ========================

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func extractPortStr(addr, fallback string) string {
	if idx := strings.LastIndex(addr, ":"); idx >= 0 && idx+1 < len(addr) {
		return addr[idx+1:]
	}
	return fallback
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func joinInt64(nums []int64) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.FormatInt(n, 10)
	}
	return strings.Join(parts, ",")
}

func parseCSVInt64(raw string) []int64 {
	parts := strings.Split(raw, ",")
	var out []int64
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if v, err := strconv.ParseInt(p, 10, 64); err == nil && v != 0 {
			out = append(out, v)
		}
	}
	return out
}
