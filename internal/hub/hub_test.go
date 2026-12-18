package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"iplimit-guard/internal/config"
	"iplimit-guard/internal/models"
)

func TestHubEndToEndViolationAndLongPoll(t *testing.T) {
	tmpState := filepath.Join(t.TempDir(), "state.json")
	state := config.NewRuntimeState(tmpState, 10, "ban_newest", nil)
	srv := NewServer("127.0.0.1:0", "super-secret-token", state)

	alertCh := make(chan models.ViolationEvent, 1)
	srv.SetViolationHandler(func(ev models.ViolationEvent) {
		alertCh <- ev
	})

	ts := httptest.NewServer(srv.authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/heartbeat":
			srv.handleHeartbeat(w, r)
		case "/api/v1/violation":
			srv.handleViolation(w, r)
		case "/api/v1/poll":
			srv.handlePoll(w, r)
		}
	}))
	defer ts.Close()

	// Connect an Iran Tunnel Enforcer (v1) in group "kharej-cluster"
	enforcerCli, err := NewClient(ts.URL, "super-secret-token", "", "kharej-cluster")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmdCh := make(chan models.EnforcerCommand, 4)
	go enforcerCli.RunPollLoop(ctx, func(cmd models.EnforcerCommand) {
		cmdCh <- cmd
	})

	// Give poll goroutine 50ms to enter long-poll wait
	time.Sleep(50 * time.Millisecond)

	// Kharej Master Panel (v3.7.0) detects 2 unauthorized IPs on Vase.test
	srv.ProcessViolation(models.ViolationEvent{
		EventID:      "ev123",
		PanelID:      "kharej-master",
		PanelName:    "پنل مادر خارج",
		TargetGroup:  "kharej-cluster",
		Email:        "Vase.test",
		UID:          "09fa8e9e-fefd-4ea9-9e25-b2f240822574",
		LimitIP:      1,
		TotalLiveIPs: 3,
		AllowedIPs:   []string{"5.120.1.1"},
		BannedIPs:    []string{"91.98.2.2", "37.98.3.3"},
		BanMinutes:   10,
		BanSeconds:   600,
	}, false)

	// Verify instant (<500ms) wakeup on Iran Tunnel Enforcer
	select {
	case cmd := <-cmdCh:
		if cmd.Action != "ban" || len(cmd.IPs) != 2 || cmd.DurationSec != 600 {
			t.Fatalf("unexpected enforcer command: %+v", cmd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instant long-poll ban command")
	}

	// Verify Telegram Bot alert callback fired
	select {
	case ev := <-alertCh:
		if ev.Email != "Vase.test" || len(ev.BannedIPs) != 2 {
			t.Fatalf("unexpected alert event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Telegram violation alert")
	}

	// Verify 1-click Unban from Telegram dispatches instant unban command to Iran Enforcer
	ips, email, _, ok := srv.UnbanByEvent("ev123")
	if !ok || email != "Vase.test" || len(ips) != 2 {
		t.Fatalf("UnbanByEvent failed: ok=%v email=%s ips=%v", ok, email, ips)
	}
	select {
	case cmd := <-cmdCh:
		if cmd.Action != "unban" || len(cmd.IPs) != 2 {
			t.Fatalf("expected unban command, got %+v", cmd)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for instant unban command")
	}
}

func TestInitialPollDoesNotReplayExpiredBans(t *testing.T) {
	tmpState := filepath.Join(t.TempDir(), "state.json")
	state := config.NewRuntimeState(tmpState, 10, "ban_newest", nil)
	srv := NewServer("127.0.0.1:0", "secret", state)

	// Simulate 50 historical violations that already expired hours ago
	past := time.Now().Add(-2 * time.Hour)
	for i := 1; i <= 50; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		srv.ProcessViolation(models.ViolationEvent{
			EventID:     fmt.Sprintf("old-%d", i),
			PanelID:     "v12",
			PanelName:   "v12",
			TargetGroup: "kharej",
			Email:       fmt.Sprintf("user-%d", i),
			BannedIPs:   []string{ip},
			BanMinutes:  10,
			BanSeconds:  600,
		}, false)
		// Backdate both activeBans and s.commands so they are expired
		srv.mu.Lock()
		b := srv.activeBans[ip]
		b.BannedAt = past
		b.ExpiresAt = past.Add(10 * time.Minute)
		srv.activeBans[ip] = b
		srv.commands[len(srv.commands)-1].CreatedAt = past.Unix()
		srv.mu.Unlock()
	}

	// Add 1 currently active violation with ~120s left
	srv.ProcessViolation(models.ViolationEvent{
		EventID:     "live-1",
		PanelID:     "v12",
		PanelName:   "v12",
		TargetGroup: "kharej",
		Email:       "active-user",
		BannedIPs:   []string{"203.0.113.77"},
		BanMinutes:  2,
		BanSeconds:  120,
	}, false)

	// Add 1 active violation in a DIFFERENT group ("podev") that must NOT be sent to "kharej"
	srv.ProcessViolation(models.ViolationEvent{
		EventID:     "other-group",
		PanelID:     "podev",
		PanelName:   "podev",
		TargetGroup: "podev",
		Email:       "podev-user",
		BannedIPs:   []string{"203.0.113.88"},
		BanMinutes:  10,
		BanSeconds:  600,
	}, false)

	// Fresh Enforcer connects with since=0 (exact scenario that caused 86 phantom bans on Iran-node-1/2!)
	ts := httptest.NewServer(srv.authMiddleware(srv.handlePoll))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"?group=kharej&since=0", nil)
	req.Header.Set("Authorization", "Bearer secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	var pr PollResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		t.Fatal(err)
	}

	if pr.BootID == "" {
		t.Fatalf("expected non-empty boot_id")
	}
	if pr.LatestSeq < 1 {
		t.Fatalf("expected LatestSeq >= 1, got %d", pr.LatestSeq)
	}

	var banCmds []models.EnforcerCommand
	for _, c := range pr.Commands {
		if c.Action == "ban" {
			banCmds = append(banCmds, c)
		}
	}
	if len(banCmds) != 1 {
		t.Fatalf("expected exactly 1 live ban in initial snapshot, got %d: %+v", len(banCmds), banCmds)
	}
	if len(banCmds[0].IPs) != 1 || banCmds[0].IPs[0] != "203.0.113.77" {
		t.Fatalf("unexpected banned IP in snapshot: %+v", banCmds[0].IPs)
	}
	if banCmds[0].DurationSec < 110 || banCmds[0].DurationSec > 120 {
		t.Fatalf("expected remaining TTL ~120s, got %d", banCmds[0].DurationSec)
	}

	// Verify incremental collectCommandsSince also skips expired bans
	incCmds, _ := srv.collectCommandsSince("kharej", 1)
	incBans := 0
	for _, c := range incCmds {
		if c.Action == "ban" {
			incBans++
		}
	}
	if incBans != 1 {
		t.Fatalf("expected collectCommandsSince to skip all 50 expired bans and return 1, got %d", incBans)
	}

	// Verify Hub restart (mismatched boot ID with high since) immediately resets cursor cleanly
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"?group=kharej&since=99999&boot=old-boot-id", nil)
	req2.Header.Set("Authorization", "Bearer secret")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var pr2 PollResponse
	if err := json.NewDecoder(resp2.Body).Decode(&pr2); err != nil {
		t.Fatal(err)
	}
	if pr2.BootID != pr.BootID || pr2.LatestSeq != pr.LatestSeq {
		t.Fatalf("expected boot mismatch resync to return latest seq %d & boot %s, got %+v", pr.LatestSeq, pr.BootID, pr2)
	}

	// Verify pruneExpired cleans dead ban commands out of s.commands
	srv.pruneExpired()
	srv.mu.Lock()
	remainingCmds := len(srv.commands)
	srv.mu.Unlock()
	if remainingCmds != 2 {
		t.Fatalf("expected pruneExpired to keep only 2 non-expired ban commands, got %d", remainingCmds)
	}
}

func TestBanPersistenceHeartbeatSyncAndFullReset(t *testing.T) {
	tmpState := filepath.Join(t.TempDir(), "state.json")
	state := config.NewRuntimeState(tmpState, 10, "ban_newest", nil)

	srv1 := NewServer("127.0.0.1:0", "secret", state)
	srv1.ProcessViolation(models.ViolationEvent{
		EventID:     "ev-persist",
		PanelID:     "podev",
		PanelName:   "podev",
		TargetGroup: "podev",
		Email:       "ali",
		BannedIPs:   []string{"198.51.100.99"},
		BanMinutes:  10,
		BanSeconds:  600,
	}, true)

	// Simulate Hub restart (new Server instance pointing to same state dir)
	time.Sleep(5 * time.Millisecond)
	srv2 := NewServer("127.0.0.1:0", "secret", state)
	if srv2.CurrentSeq() <= srv1.CurrentSeq() {
		t.Fatalf("expected monotonic seq across Hub restart: srv1=%d srv2=%d", srv1.CurrentSeq(), srv2.CurrentSeq())
	}

	bans := srv2.ListActiveBans()
	if len(bans) != 1 || bans[0].IP != "198.51.100.99" {
		t.Fatalf("expected persisted ban to survive Hub restart, got %+v", bans)
	}

	// Simulate a panel heartbeat reporting an active ban not yet on Hub
	now := time.Now()
	srv2.RegisterHeartbeat(models.AgentHeartbeat{
		AgentID:     "v12",
		AgentName:   "v12",
		Role:        "panel",
		TargetGroup: "kharej",
		ActiveBans:  1,
		ActiveBanList: []models.ActiveBan{
			{
				IP:          "203.0.113.55",
				Email:       "reza",
				PanelID:     "v12",
				PanelName:   "v12",
				TargetGroup: "kharej",
				BannedAt:    now,
				ExpiresAt:   now.Add(5 * time.Minute),
			},
		},
	})
	if got := srv2.ListActiveBans(); len(got) != 2 {
		t.Fatalf("expected 2 bans after heartbeat sync, got %d: %+v", len(got), got)
	}

	// FullReset should wipe all active bans, recent violations, agent counters, and publish unban_all
	prevSeq := srv2.CurrentSeq()
	bc, _ := srv2.FullReset()
	if bc != 2 {
		t.Fatalf("expected FullReset to clear 2 bans, got %d", bc)
	}
	if got := srv2.ListActiveBans(); len(got) != 0 {
		t.Fatalf("expected 0 active bans after FullReset, got %+v", got)
	}
	for _, a := range srv2.ListAgents() {
		if a.ActiveBans != 0 {
			t.Fatalf("expected agent %s ActiveBans=0 after FullReset, got %d", a.AgentID, a.ActiveBans)
		}
	}
	cmds, _ := srv2.collectCommandsSince("podev", prevSeq)
	if len(cmds) != 1 || cmds[0].Action != "unban_all" {
		t.Fatalf("expected unban_all command after FullReset, got %+v", cmds)
	}

	// Stale heartbeat carrying pre-reset ban must NOT re-add it after FullReset
	srv2.RegisterHeartbeat(models.AgentHeartbeat{
		AgentID:     "v12",
		AgentName:   "v12",
		Role:        "panel",
		TargetGroup: "kharej",
		ActiveBans:  1,
		ActiveBanList: []models.ActiveBan{
			{
				IP:          "203.0.113.55",
				Email:       "reza",
				PanelID:     "v12",
				PanelName:   "v12",
				TargetGroup: "kharej",
				BannedAt:    now.Add(-10 * time.Second),
				ExpiresAt:   now.Add(5 * time.Minute),
			},
		},
	})
	if got := srv2.ListActiveBans(); len(got) != 0 {
		t.Fatalf("expected stale pre-reset heartbeat NOT to re-add ban, got %+v", got)
	}
}

func TestHubExemptEndpointUnbansAndSyncsInstantly(t *testing.T) {
	tmpState := filepath.Join(t.TempDir(), "state.json")
	state := config.NewRuntimeState(tmpState, 10, "ban_newest", nil)
	srv := NewServer("127.0.0.1:0", "secret", state)

	// Client currently has a banned IP
	srv.ProcessViolation(models.ViolationEvent{
		EventID:     "ev-ex1",
		PanelID:     "v12",
		PanelName:   "v12",
		TargetGroup: "kharej",
		Email:       "Ali.test",
		UID:         "uid-ali-1",
		BannedIPs:   []string{"198.51.100.44"},
		BanMinutes:  10,
		BanSeconds:  600,
	}, false)

	ts := httptest.NewServer(srv.authMiddleware(srv.handleExempt))
	defer ts.Close()

	// Grant 10-minute exemption via HTTP POST /api/v1/exempt (same call UserRenew makes)
	body := `{"email":"Ali.test","uid":"uid-ali-1","minutes":10,"reason":"UserRenew Admin Test"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
	}

	// Verify active ban for Ali.test was immediately released
	if bans := srv.ListActiveBans(); len(bans) != 0 {
		t.Fatalf("expected active ban for exempt client to be cleared, got %+v", bans)
	}

	// Verify exemption is saved in DynamicSettings
	dyn := state.Get()
	if len(dyn.ClientExemptions) != 1 || dyn.ClientExemptions[0].Email != "Ali.test" {
		t.Fatalf("expected 1 active client exemption in state, got %+v", dyn.ClientExemptions)
	}
}

func TestHybridPanelEnforcerBroadcastsToPeerIranNodes(t *testing.T) {
	tmpState := filepath.Join(t.TempDir(), "state.json")
	state := config.NewRuntimeState(tmpState, 10, "ban_newest", nil)
	srv := NewServer("127.0.0.1:0", "secret", state)

	prevSeq := srv.CurrentSeq()
	// Hybrid Iran Master Panel (Panel+Enforcer) enforces locally (alreadyEnforcedLocally=true),
	// AND must STILL broadcast the ban to peer Iran Tunnel Nodes in the same TargetGroup ("v34-master")!
	srv.ProcessViolation(models.ViolationEvent{
		EventID:     "ev-hybrid",
		PanelID:     "v34-master",
		PanelName:   "V34 Master",
		TargetGroup: "v34-master",
		Email:       "Maryampoiu",
		BannedIPs:   []string{"86.55.30.54"},
		BanMinutes:  10,
		BanSeconds:  600,
	}, true)

	cmds, _ := srv.collectCommandsSince("v34-master", prevSeq)
	if len(cmds) != 1 || cmds[0].Action != "ban" || cmds[0].SourceAgentID != "v34-master" {
		t.Fatalf("expected ban broadcast with SourceAgentID=v34-master for peer nodes, got %+v", cmds)
	}
}

