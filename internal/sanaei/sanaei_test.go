package sanaei

import (
	"database/sql"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	_ "modernc.org/sqlite"
)

const sampleV2ConfigJSON = `{
  "api": {
    "services": ["HandlerService", "LoggerService", "StatsService"],
    "tag": "api"
  },
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": 62789,
      "protocol": "tunnel",
      "settings": { "address": "127.0.0.1" },
      "tag": "api"
    }
  ],
  "log": {
    "access": "none",
    "loglevel": "warning"
  },
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    {
      "protocol": "vless",
      "settings": {
        "address": "198.51.100.10",
        "port": 30190,
        "id": "00000000-0000-0000-0000-000000000001"
      },
      "tag": "TunOut1"
    },
    {
      "protocol": "vmess",
      "settings": {
        "vnext": [
          {
            "address": "203.0.113.20",
            "port": 10935
          }
        ]
      },
      "tag": "TunOut2"
    }
  ],
  "policy": {
    "levels": {
      "0": {
        "statsUserDownlink": true,
        "statsUserUplink": true
      }
    }
  },
  "stats": {}
}`

const sampleV3ConfigJSON = `{
  "inbounds": [
    {
      "listen": "127.0.0.1",
      "port": 62789,
      "protocol": "tunnel",
      "settings": { "rewriteAddress": "127.0.0.1" },
      "tag": "api"
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    {
      "tag": "ForeignOut",
      "protocol": "vmess",
      "settings": {
        "vnext": [
          { "address": "198.51.100.55", "port": 14205 }
        ]
      }
    }
  ],
  "api": {
    "services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"],
    "tag": "api"
  },
  "stats": {}
}`

func TestInspectXrayConfigSchemas(t *testing.T) {
	portOld, ipsOld := inspectXrayConfigJSON([]byte(sampleV2ConfigJSON))
	if portOld != 62789 {
		t.Fatalf("expected apiPort 62789 on v2 config, got %d", portOld)
	}
	gotMap := make(map[string]bool)
	for _, ip := range ipsOld {
		gotMap[ip] = true
	}
	for _, exp := range []string{"198.51.100.10", "203.0.113.20"} {
		if !gotMap[exp] {
			t.Errorf("expected outbound tunnel IP %s to be auto-extracted, got %v", exp, ipsOld)
		}
	}

	portNew, ipsNew := inspectXrayConfigJSON([]byte(sampleV3ConfigJSON))
	if portNew != 62789 {
		t.Fatalf("expected apiPort 62789 on v3 config, got %d", portNew)
	}
	if len(ipsNew) != 1 || ipsNew[0] != "198.51.100.55" {
		t.Errorf("expected outbound IP 198.51.100.55 in v3 config, got %v", ipsNew)
	}
}

func TestDBReaderAndEnableOnlineStats(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "x-ui.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE inbounds (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tag TEXT,
			port INTEGER,
			protocol TEXT,
			enable NUMERIC,
			settings TEXT
		);
		CREATE TABLE settings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			key TEXT,
			value TEXT
		);
	`)
	if err != nil {
		t.Fatal(err)
	}

	_, err = db.Exec(`INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)`, sampleV2ConfigJSON)
	if err != nil {
		t.Fatal(err)
	}

	sampleInboundSettings := `{
		"clients": [
			{
				"id": "11111111-2222-3333-4444-555555555555",
				"email": "test_user_1",
				"limitIp": 1,
				"subId": "sub123",
				"enable": true
			}
		]
	}`
	_, err = db.Exec(`INSERT INTO inbounds (tag, port, protocol, enable, settings) VALUES ('inbound-2086', 2086, 'vless', 1, ?)`, sampleInboundSettings)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	reader := NewDBReader(dbPath, "")
	clients, apiAddr, protIPs, panelVer, err := reader.LoadSnapshot()
	if err != nil {
		t.Fatalf("LoadSnapshot failed: %v", err)
	}
	if apiAddr != "127.0.0.1:62789" {
		t.Errorf("unexpected apiAddr: %s", apiAddr)
	}
	if panelVer != "3x-ui v2.x" {
		t.Errorf("unexpected panelVer: %s", panelVer)
	}
	c, ok := clients["test_user_1"]
	if !ok {
		t.Fatalf("client test_user_1 not found")
	}
	if c.UID != "11111111-2222-3333-4444-555555555555" || c.LimitIP != 1 || c.InboundPort != 2086 {
		t.Errorf("unexpected client info: %+v", c)
	}
	if len(protIPs) < 2 {
		t.Errorf("expected >= 2 protected outbound IPs, got %v", protIPs)
	}

	// Test EnableStatsUserOnline on v2 template
	changed, bak, err := EnableStatsUserOnline(dbPath)
	if err != nil {
		t.Fatalf("EnableStatsUserOnline failed: %v", err)
	}
	if !changed || bak == "" {
		t.Fatalf("expected changed=true and backup created")
	}
	changed2, _, err := EnableStatsUserOnline(dbPath)
	if err != nil || changed2 {
		t.Fatalf("expected second EnableStatsUserOnline to be no-op, got changed=%v err=%v", changed2, err)
	}
}

func TestXrayProtobufDecoders(t *testing.T) {
	var ip1 []byte
	ip1 = protowire.AppendTag(ip1, 1, protowire.BytesType)
	ip1 = protowire.AppendString(ip1, "5.200.10.1")
	ip1 = protowire.AppendTag(ip1, 2, protowire.VarintType)
	ip1 = protowire.AppendVarint(ip1, 1700000100)

	var ip2 []byte
	ip2 = protowire.AppendTag(ip2, 1, protowire.BytesType)
	ip2 = protowire.AppendString(ip2, "91.98.20.2")
	ip2 = protowire.AppendTag(ip2, 2, protowire.VarintType)
	ip2 = protowire.AppendVarint(ip2, 1700000105)

	var userMsg []byte
	userMsg = protowire.AppendTag(userMsg, 1, protowire.BytesType)
	userMsg = protowire.AppendString(userMsg, "sample.user")
	userMsg = protowire.AppendTag(userMsg, 2, protowire.BytesType)
	userMsg = protowire.AppendBytes(userMsg, ip1)
	userMsg = protowire.AppendTag(userMsg, 2, protowire.BytesType)
	userMsg = protowire.AppendBytes(userMsg, ip2)

	var respMsg []byte
	respMsg = protowire.AppendTag(respMsg, 1, protowire.BytesType)
	respMsg = protowire.AppendBytes(respMsg, userMsg)

	parsed := decodeGetUsersStatsResponse(respMsg)
	if len(parsed["sample.user"]) != 2 {
		t.Fatalf("expected 2 decoded IPs, got %+v", parsed)
	}
	if parsed["sample.user"]["5.200.10.1"] != 1700000100 || parsed["sample.user"]["91.98.20.2"] != 1700000105 {
		t.Errorf("unexpected timestamps: %+v", parsed["sample.user"])
	}
}
