package sanaei

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"iplimit-guard/internal/models"
)

// DBReader reads client limits, UIDs, and outbound server IPs from 3x-ui's SQLite DB
// in strict read-only mode so it never locks or interferes with the running Sanaei panel.
type DBReader struct {
	dbPath         string
	xrayConfigPath string
}

func NewDBReader(dbPath, xrayConfigPath string) *DBReader {
	return &DBReader{
		dbPath:         dbPath,
		xrayConfigPath: xrayConfigPath,
	}
}

func (r *DBReader) openRO() (*sql.DB, error) {
	if _, err := os.Stat(r.dbPath); err != nil {
		return nil, fmt.Errorf("x-ui db not found at %s: %w", r.dbPath, err)
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)", r.dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	return db, nil
}

type rawInboundSettings struct {
	Clients []rawClient `json:"clients"`
}

type rawClient struct {
	ID       string `json:"id"`       // VLESS / VMess UUID
	Password string `json:"password"` // Trojan / Shadowsocks password
	Auth     string `json:"auth"`     // Hysteria auth
	Email    string `json:"email"`
	SubID    string `json:"subId"`
	LimitIP  int    `json:"limitIp"`
	Enable   *bool  `json:"enable"`
}

// LoadSnapshot reads all active clients (keyed by email), auto-discovers Xray API address,
// and extracts all outbound server IPs for automatic tunnel protection.
func (r *DBReader) LoadSnapshot() (clients map[string]models.ClientInfo, apiAddr string, protectedIPs []string, panelHint string, err error) {
	db, err := r.openRO()
	if err != nil {
		return nil, "", nil, "", err
	}
	defer db.Close()

	clients = make(map[string]models.ClientInfo)

	// Detect whether normalized `clients` table exists (3x-ui v3.10+)
	hasClientsTable := tableExists(db, "clients")
	hasNodesTable := tableExists(db, "nodes")
	if hasClientsTable {
		panelHint = "3x-ui v3.10+"
	} else if hasNodesTable {
		panelHint = "3x-ui v3.x"
	} else {
		panelHint = "3x-ui v2.x"
	}

	// 1. Parse inbounds.settings JSON (works on v2.x, v3.0..v3.9, and fallback for v3.10+)
	rows, qErr := db.Query(`SELECT id, tag, port, protocol, enable, settings FROM inbounds`)
	if qErr != nil {
		return nil, "", nil, panelHint, fmt.Errorf("query inbounds: %w", qErr)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id       int
			tag      sql.NullString
			port     int
			protocol sql.NullString
			ibEnable bool
			settings sql.NullString
		)
		if scanErr := rows.Scan(&id, &tag, &port, &protocol, &ibEnable, &settings); scanErr != nil {
			continue
		}
		if !ibEnable || !settings.Valid || strings.TrimSpace(settings.String) == "" {
			continue
		}
		var parsed rawInboundSettings
		if jErr := json.Unmarshal([]byte(settings.String), &parsed); jErr != nil {
			continue
		}
		for _, rc := range parsed.Clients {
			email := strings.TrimSpace(rc.Email)
			if email == "" {
				continue
			}
			enabled := true
			if rc.Enable != nil {
				enabled = *rc.Enable
			}
			uid := firstNonEmpty(rc.ID, rc.Password, rc.Auth)
			clients[email] = models.ClientInfo{
				Email:       email,
				UID:         uid,
				SubID:       rc.SubID,
				LimitIP:     rc.LimitIP,
				Enable:      enabled,
				InboundID:   id,
				InboundTag:  tag.String,
				InboundPort: port,
				Protocol:    protocol.String,
			}
		}
	}

	// 2. Overlay from normalized `clients` table if present (3x-ui v3.10+ / v3.12+)
	// Dynamically inspect columns via PRAGMA table_info because 3x-ui v3.10–v3.12 uses `uuid` (not `uid`)
	// and may include/omit `password`, `auth`, `sub_id`, etc. across versions.
	if hasClientsTable {
		colSet := tableColumns(db, "clients")
		if colSet["email"] && colSet["limit_ip"] && colSet["enable"] {
			uidExpr := "''"
			if colSet["uuid"] {
				uidExpr = "COALESCE(uuid, '')"
			} else if colSet["uid"] {
				uidExpr = "COALESCE(uid, '')"
			}
			pwdExpr := "''"
			if colSet["password"] {
				pwdExpr = "COALESCE(password, '')"
			}
			authExpr := "''"
			if colSet["auth"] {
				authExpr = "COALESCE(auth, '')"
			}
			subExpr := "''"
			if colSet["sub_id"] {
				subExpr = "COALESCE(sub_id, '')"
			}
			q := fmt.Sprintf(
				`SELECT COALESCE(email, ''), %s, %s, %s, %s, COALESCE(limit_ip, 0), COALESCE(enable, 1) FROM clients`,
				uidExpr, pwdExpr, authExpr, subExpr,
			)
			cRows, cErr := db.Query(q)
			if cErr == nil {
				defer cRows.Close()
				for cRows.Next() {
					var (
						email, uid, pwd, auth, subID string
						limitIP                      int
						cEnable                      bool
					)
					if err := cRows.Scan(&email, &uid, &pwd, &auth, &subID, &limitIP, &cEnable); err != nil {
						continue
					}
					em := strings.TrimSpace(email)
					if em == "" {
						continue
					}
					info := clients[em]
					info.Email = em
					if resolvedUID := firstNonEmpty(uid, pwd, auth); resolvedUID != "" {
						info.UID = resolvedUID
					}
					if subID != "" {
						info.SubID = subID
					}
					info.LimitIP = limitIP
					info.Enable = cEnable
					clients[em] = info
				}
			}
		}
	}

	// 3. Extract Xray API port & Outbound tunnel IPs from runtime config + template config
	ipSet := make(map[string]struct{})
	apiPort := 0

	if r.xrayConfigPath != "" {
		if rawCfg, readErr := os.ReadFile(r.xrayConfigPath); readErr == nil {
			p, ips := inspectXrayConfigJSON(rawCfg)
			if p > 0 {
				apiPort = p
			}
			for _, ip := range ips {
				ipSet[ip] = struct{}{}
			}
		}
	}

	var tplValue sql.NullString
	if err := db.QueryRow(`SELECT value FROM settings WHERE key = 'xrayTemplateConfig' LIMIT 1`).Scan(&tplValue); err == nil && tplValue.Valid {
		p, ips := inspectXrayConfigJSON([]byte(tplValue.String))
		if apiPort == 0 && p > 0 {
			apiPort = p
		}
		for _, ip := range ips {
			ipSet[ip] = struct{}{}
		}
	}

	// Also protect any remote node addresses in v3.x `nodes` table
	if hasNodesTable {
		nRows, nErr := db.Query(`SELECT address FROM nodes`)
		if nErr == nil {
			defer nRows.Close()
			for nRows.Next() {
				var addr sql.NullString
				if nRows.Scan(&addr) == nil && addr.Valid {
					addResolvedHostIPs(addr.String, ipSet)
				}
			}
		}
	}

	if apiPort == 0 {
		apiPort = 62789
	}
	apiAddr = fmt.Sprintf("127.0.0.1:%d", apiPort)

	protectedIPs = make([]string, 0, len(ipSet))
	for ip := range ipSet {
		protectedIPs = append(protectedIPs, ip)
	}

	return clients, apiAddr, protectedIPs, panelHint, nil
}

// ReadNodeClientIPs reads live remote-node client IPs synced by 3x-ui v3.x+ into `node_client_ips`
// (e.g. when an Iran Master Panel manages a remote 3x-ui Node whose users arrive through a tunnel).
// Returns map[email]map[ip]lastSeenUnix. Safe & no-op on 3x-ui v2.x or panels without nodes.
func (r *DBReader) ReadNodeClientIPs() map[string]map[string]int64 {
	db, err := r.openRO()
	if err != nil {
		return nil
	}
	defer db.Close()

	if !tableExists(db, "node_client_ips") {
		return nil
	}

	// Discover exact column names across 3x-ui v3.10 / v3.11 / v3.12+ schemas
	emailCol := ""
	ipsCol := ""
	pRows, pErr := db.Query(`PRAGMA table_info(node_client_ips)`)
	if pErr != nil {
		return nil
	}
	for pRows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if pRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil {
			nl := strings.ToLower(strings.TrimSpace(name))
			switch nl {
			case "client_email", "email":
				if emailCol == "" || nl == "client_email" {
					emailCol = name
				}
			case "ips":
				ipsCol = name
			}
		}
	}
	pRows.Close()
	if emailCol == "" || ipsCol == "" {
		return nil
	}

	rows, qErr := db.Query(fmt.Sprintf(`SELECT %s, %s FROM node_client_ips`, emailCol, ipsCol))
	if qErr != nil {
		return nil
	}
	defer rows.Close()

	now := time.Now().Unix()
	out := make(map[string]map[string]int64)
	for rows.Next() {
		var em, rawIPs sql.NullString
		if rows.Scan(&em, &rawIPs) != nil || !em.Valid || !rawIPs.Valid {
			continue
		}
		email := strings.TrimSpace(em.String)
		body := strings.TrimSpace(rawIPs.String)
		if email == "" || body == "" || body == "[]" || body == "{}" {
			continue
		}
		parsed := parseNodeClientIPsJSON(body, now)
		if len(parsed) == 0 {
			continue
		}
		dst := out[email]
		if dst == nil {
			dst = make(map[string]int64, len(parsed))
			out[email] = dst
		}
		for ip, ts := range parsed {
			if prev, ok := dst[ip]; !ok || ts > prev {
				dst[ip] = ts
			}
		}
	}
	return out
}

func parseNodeClientIPsJSON(raw string, now int64) map[string]int64 {
	res := make(map[string]int64)
	normTS := func(ts int64) int64 {
		if ts <= 0 {
			return now
		}
		if ts > 1_000_000_000_000 { // milliseconds -> seconds
			return ts / 1000
		}
		return ts
	}
	add := func(rawIP string, ts int64) {
		s := strings.Trim(strings.TrimSpace(rawIP), "[]")
		if s == "" || s == "127.0.0.1" || s == "::1" {
			return
		}
		if p := net.ParseIP(s); p != nil {
			canon := p.String()
			t := normTS(ts)
			if prev, ok := res[canon]; !ok || t > prev {
				res[canon] = t
			}
		}
	}

	// Format 1 (3x-ui v3.10–v3.12+): [{"ip":"86.55.30.54","timestamp":1797594237}]
	var entries []struct {
		IP        string `json:"ip"`
		Timestamp int64  `json:"timestamp"`
		LastSeen  int64  `json:"last_seen"`
	}
	if err := json.Unmarshal([]byte(raw), &entries); err == nil && len(entries) > 0 {
		for _, e := range entries {
			ts := e.Timestamp
			if ts <= 0 {
				ts = e.LastSeen
			}
			add(e.IP, ts)
		}
		if len(res) > 0 {
			return res
		}
	}

	// Format 2: ["86.55.30.54", ...]
	var strList []string
	if err := json.Unmarshal([]byte(raw), &strList); err == nil && len(strList) > 0 {
		for _, ip := range strList {
			add(ip, now)
		}
		return res
	}

	// Format 3: {"86.55.30.54": 1797594237}
	var ipMap map[string]int64
	if err := json.Unmarshal([]byte(raw), &ipMap); err == nil && len(ipMap) > 0 {
		for ip, ts := range ipMap {
			add(ip, ts)
		}
		return res
	}

	return res
}

func tableExists(db *sql.DB, name string) bool {
	var found string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&found)
	return err == nil && found == name
}

func tableColumns(db *sql.DB, table string) map[string]bool {
	cols := make(map[string]bool)
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return cols
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk) == nil {
			cols[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	return cols
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// inspectXrayConfigJSON extracts the API inbound port and all outbound target IPs
// (VLESS, VMess, Trojan, Shadowsocks, WireGuard, Freedom redirect, etc.) so tunnel IPs are never banned.
func inspectXrayConfigJSON(raw []byte) (apiPort int, outboundIPs []string) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return 0, nil
	}

	if inbounds, ok := root["inbounds"].([]any); ok {
		for _, item := range inbounds {
			ib, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := ib["tag"].(string)
			if tag == "api" {
				if p, ok := ib["port"].(float64); ok && p > 0 {
					apiPort = int(p)
				}
			}
		}
	}

	ipMap := make(map[string]struct{})
	if outbounds, ok := root["outbounds"].([]any); ok {
		for _, item := range outbounds {
			extractAddressesRecursive(item, ipMap)
		}
	}

	out := make([]string, 0, len(ipMap))
	for ip := range ipMap {
		out = append(out, ip)
	}
	return apiPort, out
}

func extractAddressesRecursive(node any, ipMap map[string]struct{}) {
	switch v := node.(type) {
	case map[string]any:
		for key, val := range v {
			kl := strings.ToLower(key)
			if kl == "address" || kl == "endpoint" || kl == "server" {
				if s, ok := val.(string); ok {
					addResolvedHostIPs(s, ipMap)
				}
			} else {
				extractAddressesRecursive(val, ipMap)
			}
		}
	case []any:
		for _, elem := range v {
			extractAddressesRecursive(elem, ipMap)
		}
	}
}

func addResolvedHostIPs(hostOrEndpoint string, ipMap map[string]struct{}) {
	h := strings.TrimSpace(hostOrEndpoint)
	if h == "" {
		return
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if parsed := net.ParseIP(h); parsed != nil {
		ipMap[parsed.String()] = struct{}{}
	}
}

// EnableStatsUserOnline safely updates `xrayTemplateConfig` inside x-ui.db on older v2.x panels
// (such as v2.8.11 and v2.9.2) to include `"statsUserOnline": true` under `policy.levels.0`,
// allowing 100% RAM-based live IP tracking via Xray gRPC API with `access: "none"` (zero disk logs!).
func EnableStatsUserOnline(dbPath string) (changed bool, backupPath string, err error) {
	if _, statErr := os.Stat(dbPath); statErr != nil {
		return false, "", fmt.Errorf("database not found at %s: %w", dbPath, statErr)
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return false, "", err
	}
	defer db.Close()

	var id int
	var rawTpl string
	err = db.QueryRow(`SELECT id, value FROM settings WHERE key = 'xrayTemplateConfig' LIMIT 1`).Scan(&id, &rawTpl)
	if err != nil {
		return false, "", fmt.Errorf("read xrayTemplateConfig from settings: %w", err)
	}

	var root map[string]any
	if err := json.Unmarshal([]byte(rawTpl), &root); err != nil {
		return false, "", fmt.Errorf("parse xrayTemplateConfig JSON: %w", err)
	}

	policy, _ := root["policy"].(map[string]any)
	if policy == nil {
		policy = make(map[string]any)
		root["policy"] = policy
	}
	levels, _ := policy["levels"].(map[string]any)
	if levels == nil {
		levels = make(map[string]any)
		policy["levels"] = levels
	}
	level0, _ := levels["0"].(map[string]any)
	if level0 == nil {
		level0 = map[string]any{
			"statsUserDownlink": true,
			"statsUserUplink":   true,
		}
		levels["0"] = level0
	}

	if cur, ok := level0["statsUserOnline"].(bool); ok && cur {
		return false, "", nil
	}

	// Create timestamped backup before touching x-ui.db
	backupPath = fmt.Sprintf("%s.bak-%d", dbPath, time.Now().Unix())
	if copyErr := copyFile(dbPath, backupPath); copyErr != nil {
		return false, "", fmt.Errorf("create db backup %s: %w", backupPath, copyErr)
	}

	level0["statsUserOnline"] = true

	// Ensure StatsService is in api.services
	if apiObj, ok := root["api"].(map[string]any); ok {
		if svcs, ok := apiObj["services"].([]any); ok {
			hasStats := false
			for _, s := range svcs {
				if s == "StatsService" {
					hasStats = true
					break
				}
			}
			if !hasStats {
				apiObj["services"] = append(svcs, "StatsService")
			}
		}
	}
	if _, ok := root["stats"]; !ok {
		root["stats"] = map[string]any{}
	}

	updatedBytes, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return false, backupPath, err
	}

	_, err = db.Exec(`UPDATE settings SET value = ? WHERE id = ?`, string(updatedBytes), id)
	if err != nil {
		return false, backupPath, fmt.Errorf("update xrayTemplateConfig: %w", err)
	}
	return true, backupPath, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, in)
	return err
}
