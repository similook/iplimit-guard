package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"iplimit-guard/internal/bot"
	"iplimit-guard/internal/config"
	"iplimit-guard/internal/hub"
)

func TestWebPanelAuthServersBansAndSettings(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	statePath := filepath.Join(dir, "state.json")

	cfg := config.DefaultConfig()
	cfg.Roles.Hub = true
	cfg.Hub.SecretToken = "secret123"
	cfg.Web.Enabled = true
	cfg.Web.Username = "admin"
	cfg.Web.PasswordHash = config.HashPassword("StrongPass!2026")
	cfg.StateFile = statePath
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	state := config.NewRuntimeState(statePath, 10, "ban_newest", nil)
	hubSrv := hub.NewServer("127.0.0.1:0", "secret123", state)
	tgBot, _ := bot.NewBot("", nil, "", hubSrv, state)
	srv := NewServer(cfgPath, cfg, state, hubSrv, tgBot)

	// 1. Unauthenticated overview must return 401
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	srv.requireAuth(srv.handleOverview)(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// 2. Login with valid credentials sets session cookie
	loginBody := `{"username":"admin","password":"StrongPass!2026"}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(loginBody))
	srv.handleLogin(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d (%s)", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}
	sessCookie := cookies[0]

	// 3. Register a new Iran server from Web Panel
	addSrvBody := `{"agent_name":"Iran-Panel-1","server_type":"iran-outbound","notes":"Tehran"}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/servers", bytes.NewBufferString(addSrvBody))
	req.AddCookie(sessCookie)
	srv.requireAuth(srv.handleServers)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 add server, got %d (%s)", rec.Code, rec.Body.String())
	}
	var addResp struct {
		OK     bool   `json:"ok"`
		HubURL string `json:"hub_url"`
		Secret string `json:"secret_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &addResp)
	if !addResp.OK || addResp.Secret != "secret123" {
		t.Fatalf("unexpected add server resp: %+v", addResp)
	}

	// 4. Manual Ban & Unban via Web Panel API
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/bans/manual", bytes.NewBufferString(`{"ip":"5.200.1.9","target_group":"*","minutes":10}`))
	req.AddCookie(sessCookie)
	srv.requireAuth(srv.handleManualBan)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 manual ban, got %d", rec.Code)
	}
	if len(hubSrv.ListActiveBans()) != 1 {
		t.Fatalf("expected 1 active ban, got %d", len(hubSrv.ListActiveBans()))
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/bans/unban", bytes.NewBufferString(`{"ip":"5.200.1.9"}`))
	req.AddCookie(sessCookie)
	srv.requireAuth(srv.handleUnban)(rec, req)
	if rec.Code != http.StatusOK || len(hubSrv.ListActiveBans()) != 0 {
		t.Fatalf("unban failed: code=%d remaining=%d", rec.Code, len(hubSrv.ListActiveBans()))
	}

	// 5. Update Settings via Web Panel (including Ban Minutes & Strategy)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"ban_minutes":15,"selection_strategy":"ban_oldest","scan_interval_sec":45,"default_limit_ip":2,"bot_token":"","admin_chat_ids":"123456","web_username":"admin"}`))
	req.AddCookie(sessCookie)
	srv.requireAuth(srv.handleSettings)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("update settings failed: %d (%s)", rec.Code, rec.Body.String())
	}
	if state.Get().BanMinutes != 15 || state.Get().SelectionStrategy != "ban_oldest" {
		t.Fatalf("state not updated: %+v", state.Get())
	}
}
