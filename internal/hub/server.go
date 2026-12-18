package hub

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"iplimit-guard/internal/config"
	"iplimit-guard/internal/models"
)

const maxCommandHistory = 512

// Server is the Central Multi-Panel Hub.
// It receives violation reports & heartbeats from all old/new Sanaei panels,
// tracks active bans across the whole infrastructure, dispatches instant <50ms
// ban/unban commands to Iran Enforcers via HTTP Long-Polling, and drives the Telegram Bot.
type Server struct {
	listenAddr  string
	secretToken string
	bootID      string
	bansFile    string
	state       *config.RuntimeState

	mu               sync.Mutex
	agents           map[string]models.AgentHeartbeat // agent_id -> heartbeat
	activeBans       map[string]models.ActiveBan      // ip -> ActiveBan
	recentlyUnbanned map[string]time.Time             // ip -> unban timestamp (prevents stale heartbeat re-add)
	lastUnbanAllAt   time.Time                        // prevents stale heartbeat re-add after UnbanAll/Reset
	eventIPs         map[string]eventBanRef           // event_id -> group + ips (for 1-click Telegram unban)
	recentViolations []models.ViolationEvent          // Ring buffer of last 100 violations for Web UI
	protectedIPs     map[string]struct{}              // Union of all discovered server/tunnel IPs across agents

	seq      uint64
	commands []models.EnforcerCommand
	waiters  map[chan struct{}]struct{}

	onViolation func(models.ViolationEvent)
	localExec   func(models.EnforcerCommand) // Optional local hook if Hub server also runs local panel/enforcer
	httpSrv     *http.Server
}

type eventBanRef struct {
	TargetGroup string
	PanelName   string
	Email       string
	IPs         []string
	CreatedAt   time.Time
}

type PollResponse struct {
	BootID    string                   `json:"boot_id,omitempty"`
	LatestSeq uint64                   `json:"latest_seq"`
	Commands  []models.EnforcerCommand `json:"commands"`
	Settings  models.DynamicSettings   `json:"settings"`
}

func NewServer(listenAddr, secretToken string, state *config.RuntimeState) *Server {
	bansFile := ""
	if state != nil && strings.TrimSpace(state.Path()) != "" {
		bansFile = filepath.Join(filepath.Dir(state.Path()), "active_bans.json")
	}
	// Monotonic UnixMilli sequence ensures that even after a Hub restart, s.seq is ALWAYS strictly
	// greater than every connected client's previous `since` cursor (even older v2.1.0/v2.1.1 clients!),
	// so no panel or enforcer node can ever miss an `unban` / `unban_all` / `ban` command after restart.
	initSeq := uint64(time.Now().UnixMilli())
	if initSeq < 1 {
		initSeq = 1
	}
	s := &Server{
		listenAddr:       listenAddr,
		secretToken:      secretToken,
		bootID:           fmt.Sprintf("%d", time.Now().UnixNano()),
		bansFile:         bansFile,
		state:            state,
		agents:           make(map[string]models.AgentHeartbeat),
		activeBans:       make(map[string]models.ActiveBan),
		recentlyUnbanned: make(map[string]time.Time),
		eventIPs:         make(map[string]eventBanRef),
		protectedIPs:     make(map[string]struct{}),
		seq:              initSeq,
		waiters:          make(map[chan struct{}]struct{}),
	}
	s.loadActiveBans()
	return s
}

func (s *Server) SetViolationHandler(fn func(models.ViolationEvent)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onViolation = fn
}

func (s *Server) SetLocalCommandHook(fn func(models.EnforcerCommand)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localExec = fn
}

func (s *Server) Start(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health", s.handleHealth)
	mux.HandleFunc("/api/v1/heartbeat", s.authMiddleware(s.handleHeartbeat))
	mux.HandleFunc("/api/v1/violation", s.authMiddleware(s.handleViolation))
	mux.HandleFunc("/api/v1/poll", s.authMiddleware(s.handlePoll))
	mux.HandleFunc("/api/v1/exempt", s.authMiddleware(s.handleExempt))

	s.httpSrv = &http.Server{
		Addr:              s.listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Periodic house-keeping for expired bans & old event references
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = s.httpSrv.Shutdown(context.Background())
				return
			case <-ticker.C:
				s.pruneExpired()
			}
		}
	}()

	log.Printf("[Hub] Central Multi-Panel API listening on %s", s.listenAddr)
	err := s.httpSrv.ListenAndServe()
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.secretToken != "" {
			got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
			if got == "" {
				got = strings.TrimSpace(r.Header.Get("X-API-Key"))
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.secretToken)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var hb models.AgentHeartbeat
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&hb); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	s.RegisterHeartbeat(hb)

	resp := struct {
		OK           bool                   `json:"ok"`
		Settings     models.DynamicSettings `json:"settings"`
		ProtectedIPs []string               `json:"protected_ips"`
	}{
		OK:           true,
		Settings:     s.state.Get(),
		ProtectedIPs: s.GetProtectedIPs(),
	}
	writeJSON(w, resp)
}

func (s *Server) handleViolation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var ev models.ViolationEvent
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&ev); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	alreadyEnforcedLocally := r.URL.Query().Get("local_enforced") == "1"
	s.ProcessViolation(ev, alreadyEnforcedLocally)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	sinceStr := strings.TrimSpace(r.URL.Query().Get("since"))
	since, _ := strconv.ParseUint(sinceStr, 10, 64)
	clientBoot := strings.TrimSpace(r.URL.Query().Get("boot"))

	// On initial Enforcer startup (since == 0) or after Hub restart (boot mismatch),
	// NEVER replay expired historical commands from s.commands; instead return a clean
	// live snapshot built strictly from currently active bans (with exact remaining TTL)
	// and current protected whitelist IPs.
	if since == 0 || (clientBoot != "" && clientBoot != s.bootID) {
		cmds, latest := s.buildInitialSnapshot(group)
		writeJSON(w, PollResponse{
			BootID:    s.bootID,
			LatestSeq: latest,
			Commands:  cmds,
			Settings:  s.state.Get(),
		})
		return
	}

	cmds, latest := s.collectCommandsSince(group, since)
	if len(cmds) == 0 {
		waitCh := s.addWaiter()
		timer := time.NewTimer(25 * time.Second)
		select {
		case <-r.Context().Done():
			timer.Stop()
			s.removeWaiter(waitCh)
			return
		case <-timer.C:
			s.removeWaiter(waitCh)
		case <-waitCh:
			timer.Stop()
		}
		cmds, latest = s.collectCommandsSince(group, since)
	}

	writeJSON(w, PollResponse{
		BootID:    s.bootID,
		LatestSeq: latest,
		Commands:  cmds,
		Settings:  s.state.Get(),
	})
}

// handleExempt provides an authenticated Hub API for external bots (e.g. UserRenew CRM)
// to grant or revoke temporary IP-limit exemptions for a config during admin testing.
func (s *Server) handleExempt(w http.ResponseWriter, r *http.Request) {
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
			Action  string `json:"action"` // optional "add" (default) or "remove"
			Key     string `json:"key"`
			Email   string `json:"email"`
			UID     string `json:"uid"`
			Minutes int    `json:"minutes"`
			Reason  string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.EqualFold(strings.TrimSpace(req.Action), "remove") {
			target := strings.TrimSpace(req.Key)
			if target == "" {
				target = strings.TrimSpace(req.Email)
			}
			if target == "" {
				target = strings.TrimSpace(req.UID)
			}
			if err := s.RemoveClientExemption(target); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, map[string]any{"ok": true})
			return
		}
		email := strings.TrimSpace(req.Email)
		uid := strings.TrimSpace(req.UID)
		if email == "" && uid == "" && strings.TrimSpace(req.Key) != "" {
			email = strings.TrimSpace(req.Key)
		}
		if email == "" && uid == "" {
			http.Error(w, "email or uid is required", http.StatusBadRequest)
			return
		}
		mins := req.Minutes
		if mins < 1 {
			mins = 10
		}
		ex, unbannedIPs, err := s.AddClientExemption(email, uid, req.Reason, mins)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{
			"ok":           true,
			"exemption":    ex,
			"unbanned_ips": unbannedIPs,
		})

	case http.MethodDelete:
		target := strings.TrimSpace(r.URL.Query().Get("key"))
		if target == "" {
			target = strings.TrimSpace(r.URL.Query().Get("email"))
		}
		if target == "" {
			target = strings.TrimSpace(r.URL.Query().Get("uid"))
		}
		if err := s.RemoveClientExemption(target); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// AddClientExemption saves a temporary grace period for a client, immediately unbans any
// currently banned IPs of that client across all panels/enforcers, and pushes updated
// settings to all long-polling panels in <50ms.
func (s *Server) AddClientExemption(email, uid, reason string, minutes int) (models.ClientExemption, []string, error) {
	ex, err := s.state.AddClientExemption(email, uid, reason, minutes)
	if err != nil {
		return models.ClientExemption{}, nil, err
	}

	// Immediately release any currently active bans belonging to this client
	var ipsToUnban []string
	now := time.Now()
	s.mu.Lock()
	for ip, b := range s.activeBans {
		matchEmail := email != "" && strings.EqualFold(strings.TrimSpace(b.Email), strings.TrimSpace(email))
		matchUID := uid != "" && strings.EqualFold(strings.TrimSpace(b.UID), strings.TrimSpace(uid))
		if matchEmail || matchUID {
			ipsToUnban = append(ipsToUnban, ip)
			delete(s.activeBans, ip)
			s.recentlyUnbanned[ip] = now
		}
	}
	if len(ipsToUnban) > 0 {
		s.saveActiveBansLocked()
	}
	s.mu.Unlock()

	if len(ipsToUnban) > 0 {
		s.PublishCommand(models.EnforcerCommand{
			Action:      "unban",
			IPs:         ipsToUnban,
			TargetGroup: "*",
			Reason:      "client_exemption",
		})
	} else {
		// Wake all long-poll waiters so every panel receives the new ClientExemptions immediately!
		s.BroadcastSettingsUpdate()
	}
	log.Printf("[Hub] Granted %dm temporary IP-limit exemption for email=%q uid=%q reason=%q (unbanned=%v)",
		minutes, email, uid, reason, ipsToUnban)
	return ex, ipsToUnban, nil
}

// RemoveClientExemption revokes a client's temporary grace period and notifies panels immediately.
func (s *Server) RemoveClientExemption(keyOrID string) error {
	if err := s.state.RemoveClientExemption(keyOrID); err != nil {
		return err
	}
	s.BroadcastSettingsUpdate()
	return nil
}

// BroadcastSettingsUpdate wakes all connected long-poll clients so they immediately receive fresh DynamicSettings.
func (s *Server) BroadcastSettingsUpdate() {
	s.mu.Lock()
	waiters := make([]chan struct{}, 0, len(s.waiters))
	for ch := range s.waiters {
		waiters = append(waiters, ch)
		delete(s.waiters, ch)
	}
	s.mu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// RegisterHeartbeat records status of a local or remote agent and merges discovered tunnel/outbound IPs
// as well as any live non-expired panel bans so the Hub Bans list never falls out of sync after restarts.
func (s *Server) RegisterHeartbeat(hb models.AgentHeartbeat) {
	if hb.AgentID == "" {
		return
	}
	now := time.Now()
	hb.LastSeenUnix = now.Unix()

	s.mu.Lock()
	s.agents[hb.AgentID] = hb
	bansChanged := false
	for _, b := range hb.ActiveBanList {
		ip := strings.TrimSpace(b.IP)
		if ip == "" || now.After(b.ExpiresAt) {
			continue
		}
		if !s.lastUnbanAllAt.IsZero() && !b.BannedAt.After(s.lastUnbanAllAt) {
			continue
		}
		if unbanAt, ok := s.recentlyUnbanned[ip]; ok && now.Sub(unbanAt) < 30*time.Second {
			continue
		}
		if existing, exists := s.activeBans[ip]; !exists || b.ExpiresAt.After(existing.ExpiresAt) {
			if b.PanelID == "" {
				b.PanelID = hb.AgentID
			}
			if b.PanelName == "" {
				b.PanelName = hb.AgentName
			}
			if b.TargetGroup == "" {
				b.TargetGroup = hb.TargetGroup
			}
			s.activeBans[ip] = b
			bansChanged = true
		}
	}
	if bansChanged {
		s.saveActiveBansLocked()
	}
	newProtected := false
	for _, ip := range hb.ProtectedIPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if _, exists := s.protectedIPs[ip]; !exists {
			s.protectedIPs[ip] = struct{}{}
			newProtected = true
		}
	}
	var allProt []string
	if newProtected {
		allProt = make([]string, 0, len(s.protectedIPs))
		for ip := range s.protectedIPs {
			allProt = append(allProt, ip)
		}
	}
	s.mu.Unlock()

	if newProtected && len(allProt) > 0 {
		s.PublishCommand(models.EnforcerCommand{
			Action:      "sync_whitelist",
			IPs:         allProt,
			TargetGroup: "*",
		})
	}
}

// ProcessViolation records active bans, dispatches kernel ban commands to matching Iran Enforcers,
// and triggers the Telegram Bot alert.
func (s *Server) ProcessViolation(ev models.ViolationEvent, alreadyEnforcedLocally bool) {
	if len(ev.BannedIPs) == 0 {
		return
	}
	now := time.Now()
	durSec := ev.BanSeconds
	if durSec <= 0 {
		durSec = ev.BanMinutes * 60
	}
	if durSec <= 0 {
		durSec = 600
	}
	expires := now.Add(time.Duration(durSec) * time.Second)

	s.mu.Lock()
	for _, ip := range ev.BannedIPs {
		delete(s.recentlyUnbanned, ip)
		s.activeBans[ip] = models.ActiveBan{
			IP:          ip,
			Email:       ev.Email,
			UID:         ev.UID,
			PanelID:     ev.PanelID,
			PanelName:   ev.PanelName,
			TargetGroup: ev.TargetGroup,
			BannedAt:    now,
			ExpiresAt:   expires,
			EventID:     ev.EventID,
		}
	}
	s.saveActiveBansLocked()
	if ev.EventID != "" {
		s.eventIPs[ev.EventID] = eventBanRef{
			TargetGroup: ev.TargetGroup,
			PanelName:   ev.PanelName,
			Email:       ev.Email,
			IPs:         append([]string{}, ev.BannedIPs...),
			CreatedAt:   now,
		}
	}
	s.recentViolations = append(s.recentViolations, ev)
	if len(s.recentViolations) > 100 {
		s.recentViolations = s.recentViolations[len(s.recentViolations)-100:]
	}
	cb := s.onViolation
	s.mu.Unlock()

	// Always dispatch ban command to matching Enforcers in ev.TargetGroup (e.g. Iran tunnel nodes sharing
	// the group with a hybrid Iran Master Panel+Enforcer). When alreadyEnforcedLocally is true, SourceAgentID
	// lets the originating Panel+Enforcer skip duplicate local enforcement while peer Enforcers apply it immediately!
	srcAgent := ""
	if alreadyEnforcedLocally {
		srcAgent = ev.PanelID
	}
	s.PublishCommand(models.EnforcerCommand{
		Action:        "ban",
		IPs:           ev.BannedIPs,
		DurationSec:   durSec,
		Reason:        ev.PanelName + ":" + ev.Email,
		TargetGroup:   ev.TargetGroup,
		SourceAgentID: srcAgent,
	})

	if cb != nil {
		go cb(ev)
	}
}

// UnbanByEvent unbans all IPs associated with a specific ViolationEvent ID (triggered by Telegram inline button).
func (s *Server) UnbanByEvent(eventID string) (ips []string, email, panelName string, ok bool) {
	s.mu.Lock()
	ref, exists := s.eventIPs[eventID]
	if !exists || len(ref.IPs) == 0 {
		s.mu.Unlock()
		return nil, "", "", false
	}
	now := time.Now()
	for _, ip := range ref.IPs {
		delete(s.activeBans, ip)
		s.recentlyUnbanned[ip] = now
	}
	s.saveActiveBansLocked()
	s.mu.Unlock()

	s.PublishCommand(models.EnforcerCommand{
		Action:      "unban",
		IPs:         ref.IPs,
		TargetGroup: ref.TargetGroup,
	})
	return ref.IPs, ref.Email, ref.PanelName, true
}

// UnbanIP unbans a single IP across all Enforcer groups.
func (s *Server) UnbanIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}
	s.mu.Lock()
	ban, existed := s.activeBans[ip]
	delete(s.activeBans, ip)
	s.recentlyUnbanned[ip] = time.Now()
	s.saveActiveBansLocked()
	s.mu.Unlock()

	group := "*"
	if existed && ban.TargetGroup != "" {
		group = ban.TargetGroup
	}
	s.PublishCommand(models.EnforcerCommand{
		Action:      "unban",
		IPs:         []string{ip},
		TargetGroup: group,
	})
	return true
}

// UnbanAll clears all active bans across every Panel and Iran Enforcer.
func (s *Server) UnbanAll() int {
	s.mu.Lock()
	count := len(s.activeBans)
	s.activeBans = make(map[string]models.ActiveBan)
	s.lastUnbanAllAt = time.Now()
	for id, a := range s.agents {
		a.ActiveBans = 0
		a.ActiveBanList = nil
		s.agents[id] = a
	}
	s.saveActiveBansLocked()
	s.mu.Unlock()

	s.PublishCommand(models.EnforcerCommand{
		Action:      "unban_all",
		TargetGroup: "*",
	})
	return count
}

// FullReset cleanly resets all runtime state (active bans, violation logs, cached counters,
// command buffer, and ipset/engine state across every connected server) while preserving
// all configuration, registered servers, whitelist, bot credentials, and panel login.
func (s *Server) FullReset() (bansCleared int, violationsCleared int) {
	s.mu.Lock()
	bansCleared = len(s.activeBans)
	violationsCleared = len(s.recentViolations)
	s.activeBans = make(map[string]models.ActiveBan)
	s.eventIPs = make(map[string]eventBanRef)
	s.recentViolations = nil
	s.commands = nil
	s.recentlyUnbanned = make(map[string]time.Time)
	s.lastUnbanAllAt = time.Now()
	for id, a := range s.agents {
		a.ActiveBans = 0
		a.ActiveBanList = nil
		s.agents[id] = a
	}
	s.saveActiveBansLocked()
	s.mu.Unlock()

	// Dispatch unban_all (understood by ALL agent versions v2.0+) so every Panel and Iran Enforcer
	// flushes its kernel ipset and resets its session/ban tracker immediately.
	s.PublishCommand(models.EnforcerCommand{
		Action:      "unban_all",
		TargetGroup: "*",
	})
	return bansCleared, violationsCleared
}

func (s *Server) PublishCommand(cmd models.EnforcerCommand) {
	s.mu.Lock()
	s.seq++
	cmd.Seq = s.seq
	cmd.CreatedAt = time.Now().Unix()
	s.commands = append(s.commands, cmd)
	if len(s.commands) > maxCommandHistory {
		s.commands = s.commands[len(s.commands)-maxCommandHistory:]
	}

	waiters := make([]chan struct{}, 0, len(s.waiters))
	for ch := range s.waiters {
		waiters = append(waiters, ch)
		delete(s.waiters, ch)
	}
	localHook := s.localExec
	s.mu.Unlock()

	for _, ch := range waiters {
		close(ch)
	}
	if localHook != nil {
		localHook(cmd)
	}
}

func (s *Server) CurrentSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq
}

func (s *Server) ListAgents() []models.AgentHeartbeat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]models.AgentHeartbeat, 0, len(s.agents))
	for _, a := range s.agents {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].AgentID < out[j].AgentID
	})
	return out
}

func (s *Server) ListActiveBans() []models.ActiveBan {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]models.ActiveBan, 0, len(s.activeBans))
	for ip, b := range s.activeBans {
		if now.After(b.ExpiresAt) {
			delete(s.activeBans, ip)
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ExpiresAt.Before(out[j].ExpiresAt)
	})
	return out
}

func (s *Server) GetProtectedIPs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.protectedIPs))
	for ip := range s.protectedIPs {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func (s *Server) ListRecentViolations() []models.ViolationEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.recentViolations)
	out := make([]models.ViolationEvent, n)
	// Return newest first
	for i := 0; i < n; i++ {
		out[i] = s.recentViolations[n-1-i]
	}
	return out
}

func (s *Server) RemoveAgent(agentID string) {
	s.mu.Lock()
	delete(s.agents, agentID)
	s.mu.Unlock()
}

func (s *Server) ManualBan(ip, targetGroup string, minutes int, reason string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	if minutes < 1 {
		minutes = 10
	}
	if targetGroup == "" {
		targetGroup = "*"
	}
	if reason == "" {
		reason = "Manual Web Panel Ban"
	}
	now := time.Now()
	durSec := minutes * 60
	s.mu.Lock()
	delete(s.recentlyUnbanned, ip)
	s.activeBans[ip] = models.ActiveBan{
		IP:          ip,
		Email:       reason,
		UID:         "manual",
		PanelID:     "web-panel",
		PanelName:   "Web Panel",
		TargetGroup: targetGroup,
		BannedAt:    now,
		ExpiresAt:   now.Add(time.Duration(durSec) * time.Second),
	}
	s.saveActiveBansLocked()
	s.mu.Unlock()

	s.PublishCommand(models.EnforcerCommand{
		Action:      "ban",
		IPs:         []string{ip},
		DurationSec: durSec,
		Reason:      reason,
		TargetGroup: targetGroup,
	})
}

func (s *Server) SecretToken() string { return s.secretToken }
func (s *Server) ListenAddr() string  { return s.listenAddr }

func (s *Server) buildInitialSnapshot(group string) ([]models.EnforcerCommand, uint64) {
	dyn := s.state.Get()

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	nowUnix := now.Unix()
	var cmds []models.EnforcerCommand

	// 1. Sync current protected IPs (auto-discovered + manual whitelist)
	protSet := make(map[string]struct{}, len(s.protectedIPs)+len(dyn.ExtraWhitelist))
	for ip := range s.protectedIPs {
		if ip != "" {
			protSet[ip] = struct{}{}
		}
	}
	for _, ip := range dyn.ExtraWhitelist {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			protSet[ip] = struct{}{}
		}
	}
	if len(protSet) > 0 {
		protList := make([]string, 0, len(protSet))
		for ip := range protSet {
			protList = append(protList, ip)
		}
		sort.Strings(protList)
		cmds = append(cmds, models.EnforcerCommand{
			Seq:         s.seq,
			Action:      "sync_whitelist",
			IPs:         protList,
			TargetGroup: "*",
			CreatedAt:   nowUnix,
		})
	}

	// 2. Send ONLY currently active, non-expired bans matching this group with exact remaining TTL
	for ip, b := range s.activeBans {
		if now.After(b.ExpiresAt) {
			delete(s.activeBans, ip)
			continue
		}
		if b.TargetGroup != "" && b.TargetGroup != "*" && group != "" && b.TargetGroup != group {
			continue
		}
		rem := int(math.Ceil(b.ExpiresAt.Sub(now).Seconds()))
		if rem < 5 {
			continue
		}
		cmds = append(cmds, models.EnforcerCommand{
			Seq:         s.seq,
			Action:      "ban",
			IPs:         []string{b.IP},
			DurationSec: rem,
			Reason:      b.PanelName + ":" + b.Email,
			TargetGroup: b.TargetGroup,
			CreatedAt:   nowUnix,
		})
	}

	return cmds, s.seq
}

func (s *Server) collectCommandsSince(group string, since uint64) ([]models.EnforcerCommand, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	nowUnix := now.Unix()
	var matched []models.EnforcerCommand
	for _, c := range s.commands {
		if c.Seq <= since {
			continue
		}
		if c.TargetGroup != "" && c.TargetGroup != "*" && group != "" && c.TargetGroup != group {
			continue
		}
		if c.Action == "ban" {
			// Skip already-expired bans and filter out IPs that were already unbanned
			if c.CreatedAt+int64(c.DurationSec)-nowUnix < 5 {
				continue
			}
			liveIPs := make([]string, 0, len(c.IPs))
			minRem := c.DurationSec
			for _, ip := range c.IPs {
				if ab, ok := s.activeBans[ip]; ok && now.Before(ab.ExpiresAt) {
					rem := int(math.Ceil(ab.ExpiresAt.Sub(now).Seconds()))
					if rem >= 5 {
						liveIPs = append(liveIPs, ip)
						if rem < minRem {
							minRem = rem
						}
					}
				}
			}
			if len(liveIPs) == 0 {
				continue
			}
			cp := c
			cp.IPs = liveIPs
			cp.DurationSec = minRem
			matched = append(matched, cp)
			continue
		}
		matched = append(matched, c)
	}
	return matched, s.seq
}

func (s *Server) addWaiter() chan struct{} {
	ch := make(chan struct{})
	s.mu.Lock()
	s.waiters[ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

func (s *Server) removeWaiter(ch chan struct{}) {
	s.mu.Lock()
	delete(s.waiters, ch)
	s.mu.Unlock()
}

func (s *Server) pruneExpired() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	nowUnix := now.Unix()
	changed := false
	for ip, b := range s.activeBans {
		if now.After(b.ExpiresAt) {
			delete(s.activeBans, ip)
			changed = true
		}
	}
	if changed {
		s.saveActiveBansLocked()
	}
	for ip, ts := range s.recentlyUnbanned {
		if now.Sub(ts) > 2*time.Minute {
			delete(s.recentlyUnbanned, ip)
		}
	}
	for id, ref := range s.eventIPs {
		if now.Sub(ref.CreatedAt) > 24*time.Hour {
			delete(s.eventIPs, id)
		}
	}
	// Also prune expired "ban" commands from history so stale bans never accumulate
	if len(s.commands) > 0 {
		kept := s.commands[:0]
		for _, c := range s.commands {
			if c.Action == "ban" && c.CreatedAt+int64(c.DurationSec) <= nowUnix {
				continue
			}
			kept = append(kept, c)
		}
		s.commands = kept
	}
}

func (s *Server) loadActiveBans() {
	if s.bansFile == "" {
		return
	}
	data, err := os.ReadFile(s.bansFile)
	if err != nil {
		return
	}
	var list []models.ActiveBan
	if err := json.Unmarshal(data, &list); err != nil {
		return
	}
	now := time.Now()
	for _, b := range list {
		if b.IP != "" && now.Before(b.ExpiresAt) {
			s.activeBans[b.IP] = b
		}
	}
}

func (s *Server) saveActiveBansLocked() {
	if s.bansFile == "" {
		return
	}
	now := time.Now()
	list := make([]models.ActiveBan, 0, len(s.activeBans))
	for _, b := range s.activeBans {
		if now.Before(b.ExpiresAt) {
			list = append(list, b)
		}
	}
	data, err := json.Marshal(list)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.bansFile), 0o750)
	tmp := s.bansFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, s.bansFile)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}
