package config

import (
	"bufio"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditSettingsSaveAndSync(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	statePath := filepath.Join(dir, "state.json")

	cfg := DefaultConfig()
	cfg.AgentID = "iran-1"
	cfg.AgentName = "Iran-1"
	cfg.TargetGroup = "iran-1"
	cfg.Roles = RolesConfig{Hub: true, Panel: true, Enforcer: true}
	cfg.Hub.BotToken = "111111:OLD_TOKEN"
	cfg.Hub.AdminChatIDs = []int64{12345}
	cfg.Hub.BotProxyURL = "vmess://oldlink"
	cfg.StateFile = statePath

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	state := NewRuntimeState(statePath, loaded.Panel.BanMinutes, loaded.Panel.SelectionStrategy, nil)
	items := buildEditItems(loaded, state)

	// Find and edit Telegram Proxy / Config Link + Ban Duration
	foundProxy := false
	foundBan := false
	for _, it := range items {
		switch it.label {
		case "Telegram Proxy / Config Link":
			foundProxy = true
			ok, err := it.apply(bufio.NewReader(strings.NewReader("vless://new-uuid@1.2.3.4:443?type=ws&security=tls#Test\n")))
			if err != nil || !ok {
				t.Fatalf("proxy edit failed: ok=%v err=%v", ok, err)
			}
		case "Ban Duration (minutes)":
			foundBan = true
			ok, err := it.apply(bufio.NewReader(strings.NewReader("15\n")))
			if err != nil || !ok {
				t.Fatalf("ban duration edit failed: ok=%v err=%v", ok, err)
			}
		}
	}
	if !foundProxy || !foundBan {
		t.Fatalf("expected both proxy and ban duration items, foundProxy=%v foundBan=%v", foundProxy, foundBan)
	}

	if err := Save(cfgPath, loaded); err != nil {
		t.Fatalf("Save updated failed: %v", err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if reloaded.Hub.BotProxyURL != "vless://new-uuid@1.2.3.4:443?type=ws&security=tls#Test" {
		t.Fatalf("unexpected saved proxy url: %q", reloaded.Hub.BotProxyURL)
	}
	if reloaded.Panel.BanMinutes != 15 || state.Get().BanMinutes != 15 {
		t.Fatalf("expected ban duration 15 synced in both config and state, got cfg=%d state=%d",
			reloaded.Panel.BanMinutes, state.Get().BanMinutes)
	}
}
