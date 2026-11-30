package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

