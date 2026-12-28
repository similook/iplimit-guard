package limiter

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"iplimit-guard/internal/models"
)

func TestBanNewestAndTenMinuteResetCycle(t *testing.T) {
	eng := NewEngine("iran-1", "ایران ۱", "iran-1", 50, 75)
	allow := NewAllowlist("185.155.8.205") // Outbound tunnel IP

	clients := map[string]models.ClientInfo{
		"Meti mmdzade": {
			Email:   "Meti mmdzade",
			UID:     "ee109fbc-0e72-49af-80f7-0f9b737a1a6b",
			LimitIP: 1,
			Enable:  true,
		},
	}

	t0 := int64(1700000000)

	// Step 1: Original legitimate user connects first (5.120.1.1) + tunnel/CDN IPs appear -> 0 violations
	evs := eng.Evaluate(EvaluateParams{
		NowUnix: t0,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1":     t0,
				"185.155.8.205": t0, // Tunnel IP -> must be ignored!
				"104.16.10.25":  t0, // Cloudflare IP -> must be ignored!
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 0 {
		t.Fatalf("expected 0 violations when 1 real user + whitelisted tunnel/CDN IPs connect, got %+v", evs)
	}

	// Step 2: 5 seconds later, 3 unauthorized extra IPs connect simultaneously!
	// First sighting records pending verification (anti WiFi<->4G false-positive guard).
	t1 := t0 + 5
	evs = eng.Evaluate(EvaluateParams{
		NowUnix: t1,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1": t1,
				"91.98.1.2": t1,
				"2.180.1.3": t1,
				"37.98.1.4": t1,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 0 || !eng.HasPendingVerifications() {
		t.Fatalf("expected 0 violations on initial suspect tick with pending verification, got evs=%+v pending=%v", evs, eng.HasPendingVerifications())
	}

	// 15 seconds later: ALL 4 IPs actively advance their LastSeen -> 100% confirmed simultaneous abuse!
	t1Confirm := t1 + 15
	evs = eng.Evaluate(EvaluateParams{
		NowUnix: t1Confirm,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1": t1Confirm,
				"91.98.1.2": t1Confirm,
				"2.180.1.3": t1Confirm,
				"37.98.1.4": t1Confirm,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 1 {
		t.Fatalf("expected 1 consolidated violation event after 15s confirmation, got %d", len(evs))
	}
	ev := evs[0]
	if ev.LimitIP != 1 || ev.TotalLiveIPs != 4 || len(ev.BannedIPs) != 3 {
		t.Fatalf("unexpected violation counts: %+v", ev)
	}
	if len(ev.AllowedIPs) != 1 || ev.AllowedIPs[0] != "5.120.1.1" {
		t.Fatalf("expected original IP 5.120.1.1 to stay allowed, got %v", ev.AllowedIPs)
	}
	gotBanned := append([]string{}, ev.BannedIPs...)
	sort.Strings(gotBanned)
	wantBanned := []string{"2.180.1.3", "37.98.1.4", "91.98.1.2"}
	if !reflect.DeepEqual(gotBanned, wantBanned) {
		t.Fatalf("expected banned IPs %v, got %v", wantBanned, gotBanned)
	}

	// Step 3: During the 10-minute ban window (e.g. T+20s), leftover Xray OnlineMap sightings do NOT spam duplicate alerts
	t2 := t1Confirm + 20
	evs = eng.Evaluate(EvaluateParams{
		NowUnix: t2,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1": t2,
				"91.98.1.2": t1Confirm,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 0 {
		t.Fatalf("expected duplicate alert suppression during active 10m ban, got %+v", evs)
	}

	// Step 4: After 10 minutes (601s later), ban automatically resets!
	// Original user 5.120.1.1 is still online, and 91.98.1.2 tests its luck again -> confirmed & re-banned for 10m!
	t3 := t1Confirm + 601
	evs = eng.Evaluate(EvaluateParams{
		NowUnix: t3,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1": t3 - 5, // Kept alive
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	// Refresh 5.120.1.1 first, then at t3+2 91.98.1.2 reconnects, and 15s later both are still actively sending traffic
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t3 + 2,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1": t3 + 2,
				"91.98.1.2": t3 + 2,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	evs = eng.Evaluate(EvaluateParams{
		NowUnix: t3 + 17,
		Observed: map[string]map[string]int64{
			"Meti mmdzade": {
				"5.120.1.1": t3 + 17,
				"91.98.1.2": t3 + 17,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 1 || len(evs[0].BannedIPs) != 1 || evs[0].BannedIPs[0] != "91.98.1.2" {
		t.Fatalf("expected returning abuser 91.98.1.2 to be re-banned after 10m reset, got %+v", evs)
	}
}

func TestTemporaryClientExemptionSkipsAdminTest(t *testing.T) {
	eng := NewEngine("v12", "v12", "kharej", 50, 75)
	allow := NewAllowlist()
	clients := map[string]models.ClientInfo{
		"Ali.test": {
			Email:   "Ali.test",
			UID:     "uuid-ali-1234",
			LimitIP: 1,
			Enable:  true,
		},
	}

	t0 := int64(2000000)
	exemptions := []models.ClientExemption{
		{
			Key:       "ali.test",
			Email:     "Ali.test",
			UID:       "uuid-ali-1234",
			ExpiresAt: t0 + 600,
		},
	}

	// During 10-minute grace period, user + admin testing simultaneously must produce ZERO violations
	evs := eng.Evaluate(EvaluateParams{
		NowUnix: t0 + 30,
		Observed: map[string]map[string]int64{
			"Ali.test": {
				"5.120.1.1": t0 + 30,
				"91.98.1.2": t0 + 30,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
		ExemptClients:     exemptions,
	})
	if len(evs) != 0 {
		t.Fatalf("expected 0 violations during active client exemption, got %+v", evs)
	}

	// After grace period expires (t0 + 605), 2 simultaneous live IPs must confirm and trigger a violation again
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t0 + 605,
		Observed: map[string]map[string]int64{
			"Ali.test": {
				"5.120.1.1": t0 + 605,
				"91.98.1.2": t0 + 605,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
		ExemptClients:     exemptions,
	})
	evs = eng.Evaluate(EvaluateParams{
		NowUnix: t0 + 620,
		Observed: map[string]map[string]int64{
			"Ali.test": {
				"5.120.1.1": t0 + 620,
				"91.98.1.2": t0 + 620,
			},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
		ExemptClients:     exemptions,
	})
	if len(evs) != 1 || len(evs[0].BannedIPs) != 1 {
		t.Fatalf("expected IP limit to resume after exemption expires, got %+v", evs)
	}
}

func TestWiFiTo4GSwitchNeverFalseBans(t *testing.T) {
	for _, strategy := range []string{"ban_newest", "ban_oldest"} {
		t.Run(strategy, func(t *testing.T) {
			eng := NewEngine("v12", "v12", "kharej", 30, 45)
			eng.SyncScanInterval(300) // Even with a 5-minute scan interval!
			allow := NewAllowlist()
			clients := map[string]models.ClientInfo{
				"MobileUser": {Email: "MobileUser", UID: "u-mob", LimitIP: 1, Enable: true},
			}

			t0 := int64(3000000)
			// User is on WiFi (5.120.1.1) at t0, then switches to 4G (91.98.1.2) at t0+8.
			// WiFi IP stops sending packets (lastSeen frozen at t0), while 4G IP sends live traffic.
			evs1 := eng.Evaluate(EvaluateParams{
				NowUnix: t0 + 10,
				Observed: map[string]map[string]int64{
					"MobileUser": {
						"5.120.1.1": t0,      // Frozen dead WiFi IP still in Xray OnlineMap
						"91.98.1.2": t0 + 10, // New live 4G IP
					},
				},
				Clients:           clients,
				BanMinutes:        10,
				SelectionStrategy: strategy,
				Allowlist:         allow,
			})
			if len(evs1) != 0 {
				t.Fatalf("[%s] expected 0 violations on initial WiFi->4G switch, got %+v", strategy, evs1)
			}

			// 15 seconds later (t0+25): WiFi IP is STILL frozen at t0; 4G IP advanced to t0+25!
			evs2 := eng.Evaluate(EvaluateParams{
				NowUnix: t0 + 25,
				Observed: map[string]map[string]int64{
					"MobileUser": {
						"5.120.1.1": t0,      // Still frozen!
						"91.98.1.2": t0 + 25, // Actively advancing!
					},
				},
				Clients:           clients,
				BanMinutes:        10,
				SelectionStrategy: strategy,
				Allowlist:         allow,
			})
			if len(evs2) != 0 {
				t.Fatalf("[%s] expected 0 false bans when old WiFi IP is dead and only 4G is live, got %+v", strategy, evs2)
			}
			if eng.ActiveBanCount() != 0 {
				t.Fatalf("[%s] expected 0 active bans after WiFi->4G switch, got %d", strategy, eng.ActiveBanCount())
			}
		})
	}
}

func TestTwoConcurrentUsersConfirmedBanOldest(t *testing.T) {
	eng := NewEngine("v12", "v12", "kharej", 30, 45)
	allow := NewAllowlist()
	clients := map[string]models.ClientInfo{
		"SharedUser": {Email: "SharedUser", UID: "u-sh", LimitIP: 1, Enable: true},
	}

	t0 := int64(4000000)
	// User 1 connects first
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t0,
		Observed: map[string]map[string]int64{
			"SharedUser": {"5.120.1.1": t0},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_oldest",
		Allowlist:         allow,
	})
	// User 2 joins at t0+10 -> starts verification
	evs1 := eng.Evaluate(EvaluateParams{
		NowUnix: t0 + 10,
		Observed: map[string]map[string]int64{
			"SharedUser": {"5.120.1.1": t0 + 10, "91.98.1.2": t0 + 10},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_oldest",
		Allowlist:         allow,
	})
	if len(evs1) != 0 {
		t.Fatalf("expected verification tick first, got %+v", evs1)
	}
	// 15 seconds later: BOTH users are still actively sending traffic -> confirmed!
	// Under ban_oldest, newest IP (91.98.1.2) stays connected and oldest IP (5.120.1.1) is banned!
	evs2 := eng.Evaluate(EvaluateParams{
		NowUnix: t0 + 25,
		Observed: map[string]map[string]int64{
			"SharedUser": {"5.120.1.1": t0 + 25, "91.98.1.2": t0 + 25},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_oldest",
		Allowlist:         allow,
	})
	if len(evs2) != 1 || len(evs2[0].BannedIPs) != 1 || evs2[0].BannedIPs[0] != "5.120.1.1" {
		t.Fatalf("expected ban_oldest to ban 5.120.1.1 and keep 91.98.1.2, got %+v", evs2)
	}
	if len(evs2[0].AllowedIPs) != 1 || evs2[0].AllowedIPs[0] != "91.98.1.2" {
		t.Fatalf("expected 91.98.1.2 to stay allowed, got %+v", evs2[0].AllowedIPs)
	}
}

func TestCGNATSame24PoolCountedAsSingleUser(t *testing.T) {
	eng := NewEngine("v12", "v12", "kharej", 45, 55)
	allow := NewAllowlist()
	clients := map[string]models.ClientInfo{
		"Ali..20": {Email: "Ali..20", UID: "u-ali20", LimitIP: 1, Enable: true},
	}

	t0 := int64(5000000)
	// Single user behind Iranian CGNAT spraying 15 simultaneous IPs inside 91.106.40.0/24 -> 0 violations!
	cgnatObs := map[string]int64{}
	for _, lastOctet := range []string{"4", "6", "15", "16", "20", "22", "27", "29", "30", "31", "34", "35", "36", "40", "58"} {
		cgnatObs["91.106.40."+lastOctet] = t0
	}
	evs := eng.Evaluate(EvaluateParams{
		NowUnix:           t0,
		Observed:          map[string]map[string]int64{"Ali..20": cgnatObs},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 0 || eng.HasPendingVerifications() {
		t.Fatalf("expected 0 violations and no pending verify for single-user /24 CGNAT pool, got evs=%+v pending=%v", evs, eng.HasPendingVerifications())
	}

	// Now a 2nd real person connects from a DIFFERENT subnet (37.98.12.5) alongside the CGNAT user -> caught & banned!
	t1 := t0 + 10
	obs1 := map[string]int64{"37.98.12.5": t1}
	for ip := range cgnatObs {
		obs1[ip] = t1
	}
	_ = eng.Evaluate(EvaluateParams{
		NowUnix:           t1,
		Observed:          map[string]map[string]int64{"Ali..20": obs1},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	t2 := t1 + 15
	obs2 := map[string]int64{"37.98.12.5": t2}
	for ip := range cgnatObs {
		obs2[ip] = t2
	}
	evs2 := eng.Evaluate(EvaluateParams{
		NowUnix:           t2,
		Observed:          map[string]map[string]int64{"Ali..20": obs2},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs2) != 1 || len(evs2[0].BannedIPs) != 1 || evs2[0].BannedIPs[0] != "37.98.12.5" {
		t.Fatalf("expected 2nd user 37.98.12.5 to be banned while CGNAT pool stays allowed, got %+v", evs2)
	}
	if len(evs2[0].AllowedIPs) != 1 || evs2[0].AllowedIPs[0] != "91.106.40.0/24" {
		t.Fatalf("expected CGNAT pool 91.106.40.0/24 to stay allowed, got %+v", evs2[0].AllowedIPs)
	}
}

func TestMultiConfigSameSubIDEnforcedTogether(t *testing.T) {
	eng := NewEngine("podev", "podev", "podev", 45, 55)
	allow := NewAllowlist()
	// One subscription (`sub_shared_1`) has 3 separate configs with different emails on 3 inbounds!
	clients := map[string]models.ClientInfo{
		"ali-cfg1": {Email: "ali-cfg1", UID: "u1", SubID: "sub_shared_1", LimitIP: 1, Enable: true},
		"ali-cfg2": {Email: "ali-cfg2", UID: "u2", SubID: "sub_shared_1", LimitIP: 1, Enable: true},
		"ali-cfg3": {Email: "ali-cfg3", UID: "u3", SubID: "sub_shared_1", LimitIP: 0, Enable: true},
	}

	t0 := int64(6000000)
	// Person 1 uses Config 1 (5.120.1.1)
	_ = eng.Evaluate(EvaluateParams{
		NowUnix:           t0,
		Observed:          map[string]map[string]int64{"ali-cfg1": {"5.120.1.1": t0}},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	// Person 2 connects simultaneously using Config 3 (91.98.2.2) from the SAME subscription!
	t1 := t0 + 5
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t1,
		Observed: map[string]map[string]int64{
			"ali-cfg1": {"5.120.1.1": t1},
			"ali-cfg3": {"91.98.2.2": t1},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	// 15s later: both actively pushing traffic on 2 different configs of the SAME sub -> caught & banned!
	t2 := t1 + 15
	evs := eng.Evaluate(EvaluateParams{
		NowUnix: t2,
		Observed: map[string]map[string]int64{
			"ali-cfg1": {"5.120.1.1": t2},
			"ali-cfg3": {"91.98.2.2": t2},
		},
		Clients:           clients,
		BanMinutes:        10,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs) != 1 || len(evs[0].BannedIPs) != 1 || evs[0].BannedIPs[0] != "91.98.2.2" {
		t.Fatalf("expected cross-config same-sub_id violation to ban 91.98.2.2, got %+v", evs)
	}
	if len(evs[0].AllowedIPs) != 1 || evs[0].AllowedIPs[0] != "5.120.1.1" {
		t.Fatalf("expected original user 5.120.1.1 to stay allowed, got %+v", evs[0].AllowedIPs)
	}
}

func TestFirstSeenPreservedAcross60sScanInterval(t *testing.T) {
	for _, tc := range []struct {
		strategy   string
		wantBanned string
		wantKept   string
	}{
		// Notice IP string ordering: "5.120.1.1" > "2.180.9.9" alphabetically — proves FirstSeen decides, NOT IP string!
		{strategy: "ban_oldest", wantBanned: "5.120.1.1", wantKept: "2.180.9.9"},
		{strategy: "ban_newest", wantBanned: "2.180.9.9", wantKept: "5.120.1.1"},
	} {
		t.Run(tc.strategy, func(t *testing.T) {
			eng := NewEngine("v34", "v34", "v34", 45, 55)
			allow := NewAllowlist()
			clients := map[string]models.ClientInfo{
				"testlimit": {Email: "testlimit", UID: "u-tl", SubID: "sub-tl", LimitIP: 1, Enable: true},
			}

			t0 := int64(7000000)
			// Scan 1 (t=0): Device 1 (5.120.1.1) connects first
			_ = eng.Evaluate(EvaluateParams{
				NowUnix:           t0,
				Observed:          map[string]map[string]int64{"testlimit": {"5.120.1.1": t0}},
				Clients:           clients,
				BanMinutes:        10,
				SelectionStrategy: tc.strategy,
				Allowlist:         allow,
			})

			// Scan 2 (t=60, strictly > slotHoldSec 55s!): Device 1 is STILL active AND Device 2 (2.180.9.9) joins!
			t1 := t0 + 60
			_ = eng.Evaluate(EvaluateParams{
				NowUnix: t1,
				Observed: map[string]map[string]int64{
					"testlimit": {"5.120.1.1": t1, "2.180.9.9": t1},
				},
				Clients:           clients,
				BanMinutes:        10,
				SelectionStrategy: tc.strategy,
				Allowlist:         allow,
			})

			// Scan 3 (t=75, +15s confirmation): both active
			t2 := t1 + 15
			evs := eng.Evaluate(EvaluateParams{
				NowUnix: t2,
				Observed: map[string]map[string]int64{
					"testlimit": {"5.120.1.1": t2, "2.180.9.9": t2},
				},
				Clients:           clients,
				BanMinutes:        10,
				SelectionStrategy: tc.strategy,
				Allowlist:         allow,
			})
			if len(evs) != 1 || len(evs[0].BannedIPs) != 1 || evs[0].BannedIPs[0] != tc.wantBanned {
				t.Fatalf("[%s] expected banned=%s, got %+v", tc.strategy, tc.wantBanned, evs)
			}
			if len(evs[0].AllowedIPs) != 1 || evs[0].AllowedIPs[0] != tc.wantKept {
				t.Fatalf("[%s] expected kept=%s, got %+v", tc.strategy, tc.wantKept, evs)
			}
		})
	}
}

func TestTwoRoundPersistentStrikeConfirmation(t *testing.T) {
	strikesPath := filepath.Join(t.TempDir(), "strikes.json")
	eng := NewEngine("v12", "v12", "kharej", 45, 55)
	eng.SyncScanInterval(300)
	eng.SetStrikesFile(strikesPath)
	allow := NewAllowlist()
	clients := map[string]models.ClientInfo{
		"AliUser": {Email: "AliUser", UID: "u-ali", SubID: "sub-ali", LimitIP: 1, Enable: true},
	}

	t0 := int64(8000000)
	// Round 1 (00:00): 2 live IPs -> enters 15s live check
	_ = eng.Evaluate(EvaluateParams{
		NowUnix:           t0,
		Observed:          map[string]map[string]int64{"AliUser": {"5.120.1.1": t0, "91.98.2.2": t0}},
		Clients:           clients,
		BanMinutes:        10,
		ScanIntervalSec:   300,
		ConfirmRounds:     2,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	// Round 1 (+15s): both still live -> MUST save 91.98.2.2 to strikes.json, 0 bans!
	evs1 := eng.Evaluate(EvaluateParams{
		NowUnix:           t0 + 15,
		Observed:          map[string]map[string]int64{"AliUser": {"5.120.1.1": t0 + 15, "91.98.2.2": t0 + 15}},
		Clients:           clients,
		BanMinutes:        10,
		ScanIntervalSec:   300,
		ConfirmRounds:     2,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs1) != 0 {
		t.Fatalf("Round 1 must save strike without banning, got %+v", evs1)
	}
	raw, err := os.ReadFile(strikesPath)
	if err != nil || !strings.Contains(string(raw), "91.98.2.2") {
		t.Fatalf("expected 91.98.2.2 saved in %s, err=%v content=%s", strikesPath, err, string(raw))
	}

	// Premature extra tick (+30s & +45s, e.g. triggered by another user) must NOT count as Round 2!
	_ = eng.Evaluate(EvaluateParams{
		NowUnix:           t0 + 30,
		Observed:          map[string]map[string]int64{"AliUser": {"5.120.1.1": t0 + 30, "91.98.2.2": t0 + 30}},
		Clients:           clients,
		BanMinutes:        10,
		ScanIntervalSec:   300,
		ConfirmRounds:     2,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	evsEarly := eng.Evaluate(EvaluateParams{
		NowUnix:           t0 + 45,
		Observed:          map[string]map[string]int64{"AliUser": {"5.120.1.1": t0 + 45, "91.98.2.2": t0 + 45}},
		Clients:           clients,
		BanMinutes:        10,
		ScanIntervalSec:   300,
		ConfirmRounds:     2,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evsEarly) != 0 {
		t.Fatalf("premature tick inside same 5m cycle must NOT ban, got %+v", evsEarly)
	}

	// Round 2 (05:15 -> +315s): still violating -> enters 15s live check
	t2 := t0 + 315
	_ = eng.Evaluate(EvaluateParams{
		NowUnix:           t2,
		Observed:          map[string]map[string]int64{"AliUser": {"5.120.1.1": t2, "91.98.2.2": t2}},
		Clients:           clients,
		BanMinutes:        10,
		ScanIntervalSec:   300,
		ConfirmRounds:     2,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	// Round 2 (+15s): both still live AND 91.98.2.2 is in strikes.json -> BAN NOW!
	evs2 := eng.Evaluate(EvaluateParams{
		NowUnix:           t2 + 15,
		Observed:          map[string]map[string]int64{"AliUser": {"5.120.1.1": t2 + 15, "91.98.2.2": t2 + 15}},
		Clients:           clients,
		BanMinutes:        10,
		ScanIntervalSec:   300,
		ConfirmRounds:     2,
		SelectionStrategy: "ban_newest",
		Allowlist:         allow,
	})
	if len(evs2) != 1 || len(evs2[0].BannedIPs) != 1 || evs2[0].BannedIPs[0] != "91.98.2.2" {
		t.Fatalf("Round 2 must ban 91.98.2.2, got %+v", evs2)
	}
	rawAfter, _ := os.ReadFile(strikesPath)
	if strings.Contains(string(rawAfter), "91.98.2.2") {
		t.Fatalf("expected 91.98.2.2 to be cleared from strikes.json after ban, got %s", string(rawAfter))
	}
}

func TestTwoRoundStrikePersistsAcrossRestart(t *testing.T) {
	strikesPath := filepath.Join(t.TempDir(), "strikes.json")
	allow := NewAllowlist()
	clients := map[string]models.ClientInfo{
		"RestartUser": {Email: "RestartUser", UID: "u-rst", LimitIP: 1, Enable: true},
	}

	t0 := int64(8500000)
	eng1 := NewEngine("v34", "v34", "v34", 45, 55)
	eng1.SyncScanInterval(300)
	eng1.SetStrikesFile(strikesPath)
	_ = eng1.Evaluate(EvaluateParams{
		NowUnix: t0, Observed: map[string]map[string]int64{"RestartUser": {"5.120.1.1": t0, "91.98.2.2": t0}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	evs1 := eng1.Evaluate(EvaluateParams{
		NowUnix: t0 + 15, Observed: map[string]map[string]int64{"RestartUser": {"5.120.1.1": t0 + 15, "91.98.2.2": t0 + 15}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	if len(evs1) != 0 {
		t.Fatalf("expected 0 bans on Round 1, got %+v", evs1)
	}

	// Simulate service restart: brand-new Engine reading the same strikes.json
	eng2 := NewEngine("v34", "v34", "v34", 45, 55)
	eng2.SyncScanInterval(300)
	eng2.SetStrikesFile(strikesPath)
	t2 := t0 + 315
	_ = eng2.Evaluate(EvaluateParams{
		NowUnix: t2, Observed: map[string]map[string]int64{"RestartUser": {"5.120.1.1": t2, "91.98.2.2": t2}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	evs2 := eng2.Evaluate(EvaluateParams{
		NowUnix: t2 + 15, Observed: map[string]map[string]int64{"RestartUser": {"5.120.1.1": t2 + 15, "91.98.2.2": t2 + 15}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	if len(evs2) != 1 || len(evs2[0].BannedIPs) != 1 || evs2[0].BannedIPs[0] != "91.98.2.2" {
		t.Fatalf("expected Round 2 after restart to ban 91.98.2.2, got %+v", evs2)
	}
}

func TestTwoRoundCleanMiddleRoundResetsStrike(t *testing.T) {
	strikesPath := filepath.Join(t.TempDir(), "strikes.json")
	eng := NewEngine("v12", "v12", "kharej", 45, 55)
	eng.SyncScanInterval(300)
	eng.SetStrikesFile(strikesPath)
	allow := NewAllowlist()
	clients := map[string]models.ClientInfo{
		"TransientUser": {Email: "TransientUser", UID: "u-tr", LimitIP: 1, Enable: true},
	}

	t0 := int64(9000000)
	// Round 1 (00:00 + 15s): brief overlap saved as Strike 1
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t0, Observed: map[string]map[string]int64{"TransientUser": {"5.120.1.1": t0, "91.98.2.2": t0}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t0 + 15, Observed: map[string]map[string]int64{"TransientUser": {"5.120.1.1": t0 + 15, "91.98.2.2": t0 + 15}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})

	// Round 2 (05:15): user is CLEAN (only 1 IP) -> must clear the Round 1 strike!
	tClean := t0 + 315
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: tClean, Observed: map[string]map[string]int64{"TransientUser": {"5.120.1.1": tClean}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})

	// Round 3 (10:15 + 15s): another brief overlap -> must be treated as fresh Strike 1 (0 bans)!
	t3 := t0 + 615
	_ = eng.Evaluate(EvaluateParams{
		NowUnix: t3, Observed: map[string]map[string]int64{"TransientUser": {"5.120.1.1": t3, "91.98.2.2": t3}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	evs3 := eng.Evaluate(EvaluateParams{
		NowUnix: t3 + 15, Observed: map[string]map[string]int64{"TransientUser": {"5.120.1.1": t3 + 15, "91.98.2.2": t3 + 15}},
		Clients: clients, BanMinutes: 10, ScanIntervalSec: 300, ConfirmRounds: 2, SelectionStrategy: "ban_newest", Allowlist: allow,
	})
	if len(evs3) != 0 {
		t.Fatalf("clean middle round must reset strike so Round 3 is fresh Strike 1 (0 bans), got %+v", evs3)
	}
}
