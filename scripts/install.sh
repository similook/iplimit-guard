#!/usr/bin/env bash
set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

GITHUB_REPO="${GITHUB_REPO:-similook/iplimit-guard}"

ARCH=$(uname -m)
ARCH_TAG="amd64"
if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
    ARCH_TAG="arm64"
fi
BIN_NAME="iplimit-guard-linux-${ARCH_TAG}"
XRAY_NAME="iplimit-xray-linux-${ARCH_TAG}"

BIN_DST="/usr/local/bin/iplimit-guard"
XRAY_DST="/usr/local/bin/iplimit-xray"
MENU_DST="/usr/local/bin/iplimit-menu"
CFG_DIR="/etc/iplimit-guard"
CFG_FILE="${CFG_DIR}/config.yaml"
SERVICE_FILE="/etc/systemd/system/iplimit-guard.service"

TEMP_XRAY_PID=""
TEMP_XRAY_CFG=""
CURL_PROXY_ARGS=()

cleanup_temp_proxy() {
    if [[ -n "${TEMP_XRAY_PID}" ]]; then
        kill "${TEMP_XRAY_PID}" 2>/dev/null || true
        wait "${TEMP_XRAY_PID}" 2>/dev/null || true
        TEMP_XRAY_PID=""
    fi
    if [[ -n "${TEMP_XRAY_CFG}" && -f "${TEMP_XRAY_CFG}" ]]; then
        rm -f "${TEMP_XRAY_CFG}"
        TEMP_XRAY_CFG=""
    fi
    CURL_PROXY_ARGS=()
}
trap cleanup_temp_proxy EXIT

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[ERROR] Please run as root: sudo bash install.sh${NC}"
        exit 1
    fi
}

find_local_xray() {
    local xbin=""
    for candidate in "$XRAY_DST" "./${XRAY_NAME}" "./dist/${XRAY_NAME}" "./xray"; do
        if [[ -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    for f in /usr/local/x-ui/bin/xray-linux-*; do
        if [[ -x "$f" ]]; then
            xbin="$f"
            break
        fi
    done
    if [[ -z "$xbin" ]] && command -v xray &>/dev/null; then
        xbin=$(command -v xray)
    fi
    echo "$xbin"
}

# Starts a temporary local SOCKS5 proxy (127.0.0.1:18999) from a vmess://, vless://, or trojan:// link
# so curl can download the binary from GitHub even when GitHub is blocked on the Iran server.
start_temp_download_proxy() {
    local link="$1"
    CURL_PROXY_ARGS=()
    [[ -z "$link" ]] && return 0

    local lower="${link,,}"
    if [[ "$lower" == socks5://* || "$lower" == socks5h://* || "$lower" == http://* || "$lower" == https://* ]]; then
        CURL_PROXY_ARGS=(--proxy "$link")
        return 0
    fi

    if [[ "$lower" != vmess://* && "$lower" != vless://* && "$lower" != trojan://* ]]; then
        echo -e "${YELLOW}[WARN] Unknown proxy scheme; trying direct GitHub download...${NC}"
        return 0
    fi

    local xray_bin
    xray_bin=$(find_local_xray)
    if [[ -z "$xray_bin" ]]; then
        echo -e "${YELLOW}[WARN] Local xray binary not found for temporary GitHub proxy; trying direct download...${NC}"
        return 0
    fi
    if ! command -v python3 &>/dev/null; then
        echo -e "${YELLOW}[WARN] python3 not found for temporary GitHub proxy; trying direct download...${NC}"
        return 0
    fi

    local port=18999
    TEMP_XRAY_CFG=$(mktemp /tmp/iplimit-dl-xray.XXXXXX.json)

    if ! python3 - "$link" "$port" "$TEMP_XRAY_CFG" <<'PYEOF'
import sys, json, base64
from urllib.parse import urlparse, parse_qs

link, port, out_path = sys.argv[1].strip(), int(sys.argv[2]), sys.argv[3]
low = link.lower()

def b64dec(s):
    s = s.split('#', 1)[0].strip().replace('-', '+').replace('_', '/')
    s += '=' * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s).decode('utf-8', 'ignore')

def make_stream(net, sec, sni, host, path, hdr_type, pbk='', sid='', fp='', spx='', insecure=False):
    st = {"network": net or "tcp", "security": sec or "none"}
    if net == "ws":
        st["wsSettings"] = {"path": path or "/", "headers": {"Host": host} if host else {}}
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": path.lstrip('/') if path else ""}
    elif net == "tcp" and hdr_type == "http":
        st["tcpSettings"] = {"header": {"type": "http", "request": {"path": [path or "/"], "headers": {"Host": [host] if host else []}}}}
    if sec == "tls":
        st["tlsSettings"] = {"serverName": sni or host, "allowInsecure": bool(insecure)}
    elif sec == "reality":
        st["realitySettings"] = {"serverName": sni, "fingerprint": fp or "chrome", "publicKey": pbk, "shortId": sid, "spiderX": spx}
    return st

if low.startswith("vmess://"):
    j = json.loads(b64dec(link[8:]))
    sec = "tls" if str(j.get("tls", "")).lower() in ("tls", "1", "true") else "none"
    stream = make_stream(
        j.get("net", "tcp").lower(), sec, j.get("sni", ""), j.get("host", ""),
        j.get("path", "/"), j.get("type", "none").lower(),
        insecure=str(j.get("allowInsecure", "")).lower() in ("1", "true")
    )
    outbound = {
        "protocol": "vmess",
        "settings": {"vnext": [{"address": j["add"], "port": int(j["port"]), "users": [{"id": j["id"], "security": "auto"}]}]},
        "streamSettings": stream
    }
elif low.startswith("vless://"):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    stream = make_stream(
        q.get("type", "tcp").lower(), q.get("security", "none").lower(),
        q.get("sni", ""), q.get("host", ""), q.get("path", "/"), q.get("headerType", "none").lower(),
        q.get("pbk", ""), q.get("sid", ""), q.get("fp", ""), q.get("spx", ""),
        insecure=q.get("allowInsecure", "").lower() in ("1", "true")
    )
    user_obj = {"id": u.username, "encryption": "none"}
    if q.get("flow"):
        user_obj["flow"] = q["flow"]
    outbound = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": u.hostname, "port": int(u.port), "users": [user_obj]}]},
        "streamSettings": stream
    }
elif low.startswith("trojan://"):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    stream = make_stream(
        q.get("type", "tcp").lower(), q.get("security", "tls").lower(),
        q.get("sni", ""), q.get("host", ""), q.get("path", "/"), q.get("headerType", "none").lower(),
        q.get("pbk", ""), q.get("sid", ""), q.get("fp", ""), q.get("spx", ""),
        insecure=q.get("allowInsecure", "").lower() in ("1", "true")
    )
    outbound = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": u.hostname, "port": int(u.port), "password": u.username}]},
        "streamSettings": stream
    }
else:
    sys.exit(1)

cfg = {
    "log": {"loglevel": "none"},
    "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
    "outbounds": [outbound]
}
with open(out_path, "w") as f:
    json.dump(cfg, f)
PYEOF
    then
        echo -e "${YELLOW}[WARN] Could not parse proxy link for download; trying direct GitHub download...${NC}"
        cleanup_temp_proxy
        return 0
    fi

    echo -e "${CYAN}[*] Starting temporary proxy bridge for GitHub download...${NC}"
    "$xray_bin" run -c "$TEMP_XRAY_CFG" >/dev/null 2>&1 &
    TEMP_XRAY_PID=$!
    sleep 1
    if kill -0 "$TEMP_XRAY_PID" 2>/dev/null; then
        CURL_PROXY_ARGS=(--proxy "socks5h://127.0.0.1:${port}")
    else
        echo -e "${YELLOW}[WARN] Temporary proxy failed to start; trying direct GitHub download...${NC}"
        cleanup_temp_proxy
    fi
}

install_firewall_deps() {
    echo -e "${CYAN}[*] Checking kernel firewall dependencies (ipset, iptables, conntrack)...${NC}"
    if command -v apt-get &>/dev/null; then
        apt-get update -qq || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ipset iptables conntrack iproute2 curl
    elif command -v dnf &>/dev/null; then
        dnf install -y ipset iptables conntrack-tools iproute curl
    elif command -v yum &>/dev/null; then
        yum install -y ipset iptables conntrack-tools iproute curl
    elif command -v apk &>/dev/null; then
        apk add --no-cache ipset iptables conntrack-tools iproute2 curl
    fi
}

install_binary() {
    local proxy_link="${1:-}"
    local tmp_bin="${BIN_DST}.tmp"
    mkdir -p "$CFG_DIR"

    if [[ -f "./${BIN_NAME}" ]]; then
        cp -f "./${BIN_NAME}" "$tmp_bin"
    elif [[ -f "./dist/${BIN_NAME}" ]]; then
        cp -f "./dist/${BIN_NAME}" "$tmp_bin"
    elif [[ -f "./iplimit-guard" ]]; then
        cp -f "./iplimit-guard" "$tmp_bin"
    else
        start_temp_download_proxy "$proxy_link"
        echo -e "${CYAN}[*] Downloading ${BIN_NAME} from GitHub (${GITHUB_REPO})...${NC}"
        local url_raw="https://raw.githubusercontent.com/${GITHUB_REPO}/main/dist/${BIN_NAME}"
        local url_rel="https://github.com/${GITHUB_REPO}/releases/latest/download/${BIN_NAME}"
        if ! curl -fL --connect-timeout 15 --max-time 180 "${CURL_PROXY_ARGS[@]}" "$url_raw" -o "$tmp_bin" 2>/dev/null; then
            curl -fL --connect-timeout 15 --max-time 180 "${CURL_PROXY_ARGS[@]}" "$url_rel" -o "$tmp_bin"
        fi
        cleanup_temp_proxy
    fi
    chmod +x "$tmp_bin"
    mv -f "$tmp_bin" "$BIN_DST"

    # Install bundled standalone Xray if present (Offline Bundle — enables vmess/vless/reality even without 3x-ui!)
    for xsrc in "./${XRAY_NAME}" "./dist/${XRAY_NAME}" "./xray"; do
        if [[ -f "$xsrc" ]]; then
            cp -f "$xsrc" "${XRAY_DST}.tmp" && chmod +x "${XRAY_DST}.tmp" && mv -f "${XRAY_DST}.tmp" "$XRAY_DST"
            echo -e "${GREEN}[OK] Installed bundled Xray binary to ${XRAY_DST}${NC}"
            break
        fi
    done

    # Also save menu shortcut (`iplimit-menu`) so the user can reopen this menu anytime
    if [[ -f "$0" && "$0" != /dev/fd/* && "$0" != /proc/* ]]; then
        cp -f "$0" "${MENU_DST}.tmp" && chmod +x "${MENU_DST}.tmp" && mv -f "${MENU_DST}.tmp" "$MENU_DST"
    else
        start_temp_download_proxy "$proxy_link"
        if curl -fLs --connect-timeout 10 --max-time 30 "${CURL_PROXY_ARGS[@]}" \
            "https://raw.githubusercontent.com/${GITHUB_REPO}/main/scripts/install.sh" -o "${MENU_DST}.tmp" 2>/dev/null; then
            chmod +x "${MENU_DST}.tmp" && mv -f "${MENU_DST}.tmp" "$MENU_DST"
        fi
        cleanup_temp_proxy
    fi
}

detect_xui_panel_port() {
    local p=""
    if [[ -x /usr/local/x-ui/x-ui ]]; then
        p=$(/usr/local/x-ui/x-ui setting -show true 2>/dev/null | grep -Eo 'port:[[:space:]]*[0-9]+' | awk '{print $2}' | head -n1 || true)
    fi
    echo "$p"
}

enable_xui_online_stats() {
    if [[ -f "/etc/x-ui/x-ui.db" ]]; then
        echo -e "${CYAN}[*] Checking Xray RAM online-stats policy (keeps access.log = none)...${NC}"
        local out
        out=$("$BIN_DST" enable-online-stats -db "/etc/x-ui/x-ui.db" || true)
        echo "$out"
        if [[ "$out" == *"backup saved"* ]]; then
            read -erp "Restart x-ui now to apply the change? [Y/n]: " do_restart
            do_restart="${do_restart:-Y}"
            if [[ "$do_restart" == "y" || "$do_restart" == "Y" ]]; then
                systemctl restart x-ui || x-ui restart || true
                sleep 2
            fi
        fi
    fi
}

setup_systemd() {
    cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=IPLimit-Guard Lightweight Multi-Panel Enforcer & Hub
After=network.target x-ui.service

[Service]
Type=simple
ExecStart=${BIN_DST} run -config ${CFG_FILE}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable iplimit-guard.service >/dev/null 2>&1
    systemctl restart iplimit-guard.service
    sleep 1
    echo -e "${GREEN}[OK] iplimit-guard service installed and running!${NC}"
}

sanitize_id() {
    echo "$1" | tr '[:upper:] ' '[:lower:]-' | tr -cd 'a-z0-9_-'
}

# ======================== FLOW 1: OUTBOUND SERVER (OLD 3x-ui v2.x IN IRAN) ========================
flow_install_outbound() {
    echo ""
    echo -e "${CYAN}--- Outbound Server Setup (Iran 3x-ui v2.x) ---${NC}"
    echo -e "${YELLOW}Can this server connect to GitHub directly?${NC}"
    echo -e "  - If YES: just press ${BOLD}Enter${NC}"
    echo -e "  - If NO:  paste a config link (${CYAN}vmess://, vless://, trojan://, socks5://${NC}) for free internet (GitHub & Telegram)"
    read -erp "Config link [Enter = direct GitHub]: " FREE_NET_LINK

    install_firewall_deps
    install_binary "$FREE_NET_LINK"

    echo ""
    echo -e "${CYAN}How should this Outbound panel report to Telegram?${NC}"
    echo -e "  ${GREEN}1.${NC} Standalone Bot on this server (Great for single server / testing)"
    echo -e "  ${GREEN}2.${NC} Connect to an existing Central Hub (Multi-Panel Foreign Bot)"
    read -erp "Choose [1-2, default 1]: " OUT_MODE
    OUT_MODE="${OUT_MODE:-1}"

    read -erp "Panel Display Name (shown in Telegram) [Iran-Panel-1]: " PANEL_NAME
    PANEL_NAME="${PANEL_NAME:-Iran-Panel-1}"
    AGENT_ID=$(sanitize_id "$PANEL_NAME")
    [[ -z "$AGENT_ID" ]] && AGENT_ID="iran-panel-1"

    read -erp "Ban Duration in minutes [10]: " BAN_MIN
    BAN_MIN="${BAN_MIN:-10}"

    XUI_PORT=$(detect_xui_panel_port)
    EXEMPT_BLOCK="    - 22"
    if [[ -n "$XUI_PORT" ]]; then
        EXEMPT_BLOCK="${EXEMPT_BLOCK}"$'\n'"    - ${XUI_PORT}"
    fi

    enable_xui_online_stats

    if [[ "$OUT_MODE" == "1" ]]; then
        read -erp "Telegram Bot Token (from @BotFather): " BOT_TOKEN
        read -erp "Admin Numeric Telegram Chat ID: " ADMIN_ID
        local bot_proxy="$FREE_NET_LINK"
        if [[ -z "$bot_proxy" ]]; then
            echo -e "${YELLOW}Telegram is filtered in Iran. Paste a config link (vmess:// / vless:// / trojan:// / socks5://) for Telegram:${NC}"
            read -erp "Telegram proxy config link [Enter = direct]: " bot_proxy
        fi
        SECRET_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 28)

        cat > "$CFG_FILE" <<EOF
agent_id: "${AGENT_ID}"
agent_name: "${PANEL_NAME}"
target_group: "${AGENT_ID}"

roles:
  hub: true
  panel: true
  enforcer: true

hub:
  listen_addr: "127.0.0.1:18080"
  secret_token: "${SECRET_TOKEN}"
  bot_token: "${BOT_TOKEN}"
  admin_chat_ids:
    - ${ADMIN_ID}
  bot_proxy_url: '${bot_proxy}'

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 60
  active_window_sec: 70
  slot_hold_sec: 95
  default_limit_ip: 0
  ban_minutes: ${BAN_MIN}
  selection_strategy: "ban_newest"

enforcer:
  ipset_v4_name: "iplimit_v4"
  ipset_v6_name: "iplimit_v6"
  exempt_ports:
${EXEMPT_BLOCK}
  kill_sockets: true

state_file: "/etc/iplimit-guard/state.json"
EOF
    else
        read -erp "Foreign Hub URL (e.g. http://1.2.3.4:18080): " HUB_URL
        read -erp "Hub Secret Token: " SECRET_TOKEN

        cat > "$CFG_FILE" <<EOF
agent_id: "${AGENT_ID}"
agent_name: "${PANEL_NAME}"
target_group: "${AGENT_ID}"

roles:
  hub: false
  panel: true
  enforcer: true

hub_client:
  hub_url: "${HUB_URL}"
  secret_token: "${SECRET_TOKEN}"
  proxy_url: '${FREE_NET_LINK}'

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 60
  active_window_sec: 70
  slot_hold_sec: 95
  default_limit_ip: 0
  ban_minutes: ${BAN_MIN}
  selection_strategy: "ban_newest"

enforcer:
  ipset_v4_name: "iplimit_v4"
  ipset_v6_name: "iplimit_v6"
  exempt_ports:
${EXEMPT_BLOCK}
  kill_sockets: true

state_file: "/etc/iplimit-guard/state.json"
EOF
    fi

    chmod 600 "$CFG_FILE"
    prompt_sanaei_iplimit_ui_unlock
    setup_systemd
    echo ""
    "$BIN_DST" check -config "$CFG_FILE" || true
}

# ======================== FLOW 2A: NEW VERSION - FOREIGN MASTER PANEL (3x-ui v3.x) ========================
flow_install_foreign_master() {
    echo ""
    echo -e "${CYAN}--- Foreign Master Panel Setup (Central Hub + Telegram Bot / Web Panel) ---${NC}"
    echo -e "Select Foreign Master interface mode:"
    echo -e "  ${GREEN}1.${NC} Bot + CLI Only (Lightweight Hub + Telegram Bot)"
    echo -e "  ${GREEN}2.${NC} Web Panel + Bot (Full 3x-ui-style Bilingual Web Dashboard + Telegram Bot)"
    read -erp "Choose [1-2, default 2]: " MASTER_MODE
    MASTER_MODE="${MASTER_MODE:-2}"

    install_binary ""

    read -erp "Panel Display Name [Foreign-Master]: " PANEL_NAME
    PANEL_NAME="${PANEL_NAME:-Foreign-Master}"

    local web_enabled="false"
    local web_port="2096"
    local web_base="/"
    local web_user="admin"
    local web_pass_hash=""

    if [[ "$MASTER_MODE" == "2" ]]; then
        web_enabled="true"
        read -erp "Web Panel HTTP Port [2096]: " web_port
        web_port="${web_port:-2096}"
        read -erp "Web Panel URL Path (e.g. / or /guard) [/]: " web_base
        web_base=$(echo "${web_base:-/}" | tr -d '[:space:]')
        [[ -z "$web_base" ]] && web_base="/"
        [[ "$web_base" != /* ]] && web_base="/${web_base}"
        web_base="${web_base%/}"
        [[ -z "$web_base" ]] && web_base="/"
        read -erp "Web Panel Username [admin]: " web_user
        web_user="${web_user:-admin}"
        local web_pass=""
        while [[ -z "$web_pass" ]]; do
            read -rsp "Web Panel Password (required): " web_pass
            echo ""
        done
        web_pass_hash=$("$BIN_DST" hash-password "$web_pass")
    fi

    if [[ "$web_enabled" == "true" ]]; then
        echo -e "${YELLOW}(Optional: you can enter Telegram Bot Token now or configure it later inside the Web Panel)${NC}"
        read -erp "Telegram Bot Token [Enter to skip for now]: " BOT_TOKEN
        read -erp "Admin Numeric Telegram Chat ID [Enter to skip]: " ADMIN_ID
    else
        read -erp "Telegram Bot Token (from @BotFather): " BOT_TOKEN
        read -erp "Admin Numeric Telegram Chat ID: " ADMIN_ID
    fi

    read -erp "Hub API Listen Port (for Iran nodes/panels) [18080]: " HUB_PORT
    HUB_PORT="${HUB_PORT:-18080}"
    read -erp "Ban Duration in minutes [10]: " BAN_MIN
    BAN_MIN="${BAN_MIN:-10}"
    read -erp "Is 3x-ui installed on this Foreign server? [Y/n]: " HAS_PANEL
    HAS_PANEL="${HAS_PANEL:-Y}"
    ROLE_PANEL="true"
    if [[ "$HAS_PANEL" == "n" || "$HAS_PANEL" == "N" ]]; then
        ROLE_PANEL="false"
    fi

    SECRET_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 28)

    local admin_block="  admin_chat_ids: []"
    if [[ -n "$ADMIN_ID" && "$ADMIN_ID" =~ ^-?[0-9]+$ ]]; then
        admin_block="  admin_chat_ids:"$'\n'"    - ${ADMIN_ID}"
    fi

    cat > "$CFG_FILE" <<EOF
agent_id: "kharej-master"
agent_name: "${PANEL_NAME}"
target_group: "kharej-cluster"

roles:
  hub: true
  panel: ${ROLE_PANEL}
  enforcer: false

hub:
  listen_addr: "0.0.0.0:${HUB_PORT}"
  secret_token: "${SECRET_TOKEN}"
  bot_token: "${BOT_TOKEN}"
${admin_block}

web:
  enabled: ${web_enabled}
  listen_addr: "0.0.0.0:${web_port}"
  base_path: "${web_base}"
  username: "${web_user}"
  password_hash: "${web_pass_hash}"

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 60
  active_window_sec: 70
  slot_hold_sec: 95
  default_limit_ip: 0
  ban_minutes: ${BAN_MIN}
  selection_strategy: "ban_newest"

state_file: "/etc/iplimit-guard/state.json"
EOF
    chmod 600 "$CFG_FILE"

    if command -v ufw &>/dev/null && ufw status | grep -q "Status: active"; then
        ufw allow "${HUB_PORT}/tcp" >/dev/null 2>&1 || true
        if [[ "$web_enabled" == "true" ]]; then
            ufw allow "${web_port}/tcp" >/dev/null 2>&1 || true
        fi
    fi

    if [[ "$ROLE_PANEL" == "true" ]]; then
        prompt_sanaei_iplimit_ui_unlock
    fi

    setup_systemd
    echo ""
    "$BIN_DST" check -config "$CFG_FILE" || true

    SERVER_IP=$(curl -4 -s --max-time 4 https://api.ipify.org 2>/dev/null || true)
    if [[ ! "$SERVER_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        SERVER_IP=$(curl -4 -s --max-time 4 https://ifconfig.me 2>/dev/null || true)
    fi
    if [[ ! "$SERVER_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        SERVER_IP=$(hostname -I | awk '{print $1}')
    fi

    local display_url="http://${SERVER_IP}:${web_port}/"
    if [[ "$web_base" != "/" ]]; then
        display_url="http://${SERVER_IP}:${web_port}${web_base}/"
    fi

    echo ""
    echo -e "${GREEN}============================================================${NC}"
    echo -e "${GREEN}  Foreign Master Installed Successfully!${NC}"
    if [[ "$web_enabled" == "true" ]]; then
        echo -e "  Web Panel URL: ${CYAN}${display_url}${NC}"
        echo -e "  Username:      ${CYAN}${web_user}${NC}"
    fi
    echo -e "${YELLOW}  Credentials to connect your Iran nodes & outbound panels:${NC}"
    echo -e "  Hub URL:       ${CYAN}http://${SERVER_IP}:${HUB_PORT}${NC}"
    echo -e "  Secret Token:  ${CYAN}${SECRET_TOKEN}${NC}"
    echo -e "${GREEN}============================================================${NC}"
}

# ======================== FLOW 2B: NEW VERSION - REMOTE FOREIGN PANEL (CONNECTS TO EXISTING HUB) ========================
flow_install_remote_foreign_panel() {
    echo ""
    echo -e "${CYAN}--- Remote Foreign Panel v3.x (Connects to Existing Central Hub) ---${NC}"
    install_binary ""

    read -erp "Panel Display Name (e.g. Foreign-v3-Panel) [Foreign-v3]: " PANEL_NAME
    PANEL_NAME="${PANEL_NAME:-Foreign-v3}"
    AGENT_ID=$(sanitize_id "$PANEL_NAME")
    [[ -z "$AGENT_ID" ]] && AGENT_ID="foreign-v3"

    read -erp "Cluster Group Name (must match its Iran Nodes) [kharej-cluster]: " CLUSTER_GROUP
    CLUSTER_GROUP="${CLUSTER_GROUP:-kharej-cluster}"
    read -erp "Central Hub URL (e.g. http://172.105.87.62:18080): " HUB_URL
    read -erp "Central Hub Secret Token: " SECRET_TOKEN
    read -erp "Ban Duration in minutes [10]: " BAN_MIN
    BAN_MIN="${BAN_MIN:-10}"

    cat > "$CFG_FILE" <<EOF
agent_id: "${AGENT_ID}"
agent_name: "${PANEL_NAME}"
target_group: "${CLUSTER_GROUP}"

roles:
  hub: false
  panel: true
  enforcer: false

hub_client:
  hub_url: "${HUB_URL}"
  secret_token: "${SECRET_TOKEN}"

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 60
  active_window_sec: 70
  slot_hold_sec: 95
  default_limit_ip: 0
  ban_minutes: ${BAN_MIN}
  selection_strategy: "ban_newest"

state_file: "/etc/iplimit-guard/state.json"
EOF
    chmod 600 "$CFG_FILE"
    prompt_sanaei_iplimit_ui_unlock

    setup_systemd
    echo ""
    "$BIN_DST" check -config "$CFG_FILE" || true
}

# ======================== FLOW 2C: NEW VERSION - IRAN TUNNEL NODE ========================
flow_install_iran_node() {
    echo ""
    echo -e "${CYAN}--- Iran Tunnel Node Setup (Enforcer for Foreign Master Panel) ---${NC}"
    echo -e "${YELLOW}Can this Iran node reach GitHub directly?${NC}"
    read -erp "Press Enter if YES, or paste a config link (vmess/vless/trojan/socks5): " FREE_NET_LINK

    install_firewall_deps
    install_binary "$FREE_NET_LINK"

    read -erp "Node Display Name (e.g. Iran-v1, Iran-v2) [Iran-Node-1]: " NODE_NAME
    NODE_NAME="${NODE_NAME:-Iran-Node-1}"
    AGENT_ID=$(sanitize_id "$NODE_NAME")
    [[ -z "$AGENT_ID" ]] && AGENT_ID="iran-node-1"

    read -erp "Cluster Group Name (must match its Foreign v3.x Panel) [kharej-cluster]: " CLUSTER_GROUP
    CLUSTER_GROUP="${CLUSTER_GROUP:-kharej-cluster}"
    read -erp "Central Hub URL (e.g. http://172.105.87.62:18080): " HUB_URL
    read -erp "Central Hub Secret Token: " SECRET_TOKEN
    read -erp "Tunnel port to exempt [Enter to skip]: " TUN_PORT
    read -erp "Extra Foreign Server IP to whitelist [Enter to skip]: " EXTRA_IP

    EXEMPT_BLOCK="    - 22"
    if [[ -n "$TUN_PORT" && "$TUN_PORT" =~ ^[0-9]+$ ]]; then
        EXEMPT_BLOCK="${EXEMPT_BLOCK}"$'\n'"    - ${TUN_PORT}"
    fi

    PROT_BLOCK=""
    if [[ -n "$EXTRA_IP" ]]; then
        PROT_BLOCK="  protected_ips:"$'\n'"    - \"${EXTRA_IP}\""
    fi

    cat > "$CFG_FILE" <<EOF
agent_id: "${AGENT_ID}"
agent_name: "${NODE_NAME}"
target_group: "${CLUSTER_GROUP}"

roles:
  hub: false
  panel: false
  enforcer: true

hub_client:
  hub_url: "${HUB_URL}"
  secret_token: "${SECRET_TOKEN}"
  proxy_url: '${FREE_NET_LINK}'

enforcer:
  ipset_v4_name: "iplimit_v4"
  ipset_v6_name: "iplimit_v6"
  exempt_ports:
${EXEMPT_BLOCK}
${PROT_BLOCK}
  kill_sockets: true

state_file: "/etc/iplimit-guard/state.json"
EOF
    chmod 600 "$CFG_FILE"
    prompt_sanaei_iplimit_ui_unlock

    setup_systemd
    echo ""
    "$BIN_DST" check -config "$CFG_FILE" || true
}

# ======================== SUBMENUS ========================
menu_install() {
    echo ""
    echo -e "${GREEN}==========================================${NC}"
    echo -e "${BOLD}         Select Panel Architecture${NC}"
    echo -e "${GREEN}==========================================${NC}"
    echo -e "  ${CYAN}1.${NC} Outbound (Iran 3x-ui v2.x)"
    echo -e "  ${CYAN}2.${NC} New Version (3x-ui v3.x Master / Iran Node)"
    echo -e "  ${CYAN}0.${NC} Back"
    echo -e "${GREEN}==========================================${NC}"
    read -erp "Choose [0-2]: " sub_choice

    case "$sub_choice" in
        1) flow_install_outbound ;;
        2) menu_new_version ;;
        0) menu_main ;;
        *) echo -e "${RED}Invalid option.${NC}"; menu_install ;;
    esac
}

menu_new_version() {
    echo ""
    echo -e "${GREEN}==========================================${NC}"
    echo -e "${BOLD}        Select Server Role (v3.x)${NC}"
    echo -e "${GREEN}==========================================${NC}"
    echo -e "  ${CYAN}1.${NC} Central Hub / Web Panel (Runs Bot & Web UI)"
    echo -e "  ${CYAN}2.${NC} Remote Foreign Panel v3.x (Connects to existing Hub)"
    echo -e "  ${CYAN}3.${NC} Iran Tunnel Node (Enforcer for a v3.x Panel)"
    echo -e "  ${CYAN}0.${NC} Back"
    echo -e "${GREEN}==========================================${NC}"
    read -erp "Choose [0-3]: " role_choice

    case "$role_choice" in
        1) flow_install_foreign_master ;;
        2) flow_install_remote_foreign_panel ;;
        3) flow_install_iran_node ;;
        0) menu_install ;;
        *) echo -e "${RED}Invalid option.${NC}"; menu_new_version ;;
    esac
}

uninstall_all() {
    echo -e "${YELLOW}[*] Stopping service, cleaning firewall rules, and removing all files...${NC}"
    systemctl stop iplimit-guard.service 2>/dev/null || true
    systemctl disable iplimit-guard.service 2>/dev/null || true
    rm -f "$SERVICE_FILE"
    systemctl daemon-reload 2>/dev/null || true

    if [[ -x "$BIN_DST" ]]; then
        "$BIN_DST" uninstall -config "$CFG_FILE" 2>/dev/null || true
    fi

    iptables -t raw -D PREROUTING -j IPLIMIT_GUARD 2>/dev/null || true
    iptables -t raw -F IPLIMIT_GUARD 2>/dev/null || true
    iptables -t raw -X IPLIMIT_GUARD 2>/dev/null || true

    ip6tables -t raw -D PREROUTING -j IPLIMIT_GUARD 2>/dev/null || true
    ip6tables -t raw -F IPLIMIT_GUARD 2>/dev/null || true
    ip6tables -t raw -X IPLIMIT_GUARD 2>/dev/null || true

    ipset destroy iplimit_v4 2>/dev/null || true
    ipset destroy iplimit_v6 2>/dev/null || true
    ipset destroy iplimit_wl_v4 2>/dev/null || true
    ipset destroy iplimit_wl_v6 2>/dev/null || true

    rm -f "$BIN_DST"
    rm -f "$XRAY_DST"
    rm -f "$MENU_DST"
    rm -rf "$CFG_DIR"
    echo -e "${GREEN}[OK] IPLimit-Guard completely uninstalled and firewall restored.${NC}"
}

update_script_and_binary() {
    if [[ ! -f "$CFG_FILE" || ! -x "$BIN_DST" ]]; then
        echo ""
        echo -e "${YELLOW}[WARN] IPLimit-Guard is not installed on this server!${NC}"
        echo -e "${YELLOW}       Please go back to the Main Menu and choose '1. Install' first.${NC}"
        echo ""
        read -erp "Press Enter to return to Main Menu..." _
        menu_main
        return
    fi

    local old_ver
    old_ver=$("$BIN_DST" version 2>/dev/null || echo "unknown")
    echo ""
    echo -e "${CYAN}--- Update IPLimit-Guard & Installer Script ---${NC}"
    echo -e "Current version: ${YELLOW}${old_ver}${NC}"

    local saved_proxy=""
    saved_proxy=$(grep -E '^[[:space:]]*(bot_proxy_url|proxy_url):' "$CFG_FILE" | head -n1 | sed -E "s/^[^:]+:[[:space:]]*['\"]?//; s/['\"]?[[:space:]]*$//" || true)

    echo -e "${YELLOW}Press Enter to download directly (or via saved proxy), or paste a config link (vmess/vless/trojan/socks5):${NC}"
    read -erp "Proxy link for update [Enter = auto]: " upd_proxy
    if [[ -z "$upd_proxy" ]]; then
        upd_proxy="$saved_proxy"
    fi

    # 1. Force-download latest core binary from GitHub (always fresh, never reusing stale local file)
    start_temp_download_proxy "$upd_proxy"
    echo -e "${CYAN}[1/2] Updating core binary (${BIN_NAME}) from GitHub...${NC}"
    local tmp_bin="${BIN_DST}.tmp"
    local url_raw="https://raw.githubusercontent.com/${GITHUB_REPO}/main/dist/${BIN_NAME}"
    local url_rel="https://github.com/${GITHUB_REPO}/releases/latest/download/${BIN_NAME}"
    if ! curl -fL --connect-timeout 15 --max-time 180 "${CURL_PROXY_ARGS[@]}" "$url_raw" -o "$tmp_bin" 2>/dev/null; then
        curl -fL --connect-timeout 15 --max-time 180 "${CURL_PROXY_ARGS[@]}" "$url_rel" -o "$tmp_bin"
    fi
    chmod +x "$tmp_bin"
    mv -f "$tmp_bin" "$BIN_DST"

    # 2. Force-download latest menu script (iplimit-menu) from GitHub
    echo -e "${CYAN}[2/2] Updating menu script (${MENU_DST}) from GitHub...${NC}"
    if curl -fLs --connect-timeout 15 --max-time 45 "${CURL_PROXY_ARGS[@]}" \
        "https://raw.githubusercontent.com/${GITHUB_REPO}/main/scripts/install.sh" -o "${MENU_DST}.tmp"; then
        chmod +x "${MENU_DST}.tmp"
        mv -f "${MENU_DST}.tmp" "$MENU_DST"
    fi
    cleanup_temp_proxy

    local new_ver
    new_ver=$("$BIN_DST" version 2>/dev/null || echo "unknown")
    echo -e "${GREEN}[OK] Core updated: ${old_ver} -> ${new_ver}${NC}"
    echo -e "${GREEN}[OK] Menu script updated: ${MENU_DST} (your config.yaml was kept intact)${NC}"

    systemctl restart iplimit-guard.service || true
    sleep 1
    echo ""
    "$BIN_DST" check -config "$CFG_FILE" || true
    echo ""
    read -erp "Press Enter to reload the updated menu..." _
    exec "$MENU_DST"
}

edit_settings() {
    if [[ ! -f "$CFG_FILE" || ! -x "$BIN_DST" ]]; then
        echo ""
        echo -e "${YELLOW}[WARN] IPLimit-Guard is not installed on this server!${NC}"
        echo -e "${YELLOW}       Please go back to the Main Menu and choose '1. Install' first.${NC}"
        echo ""
        read -erp "Press Enter to return to Main Menu..." _
        menu_main
        return
    fi

    # Upgrade older v1.0.x binary automatically if it doesn't include the built-in `edit` command yet
    if ! "$BIN_DST" version 2>/dev/null | grep -Eq 'v1\.[1-9]|v[2-9]'; then
        echo -e "${CYAN}[*] Updating binary to support Edit Settings...${NC}"
        local existing_proxy=""
        existing_proxy=$(grep -E '^[[:space:]]*(bot_proxy_url|proxy_url):' "$CFG_FILE" | head -n1 | sed -E "s/^[^:]+:[[:space:]]*['\"]?//; s/['\"]?[[:space:]]*$//" || true)
        install_binary "$existing_proxy"
    fi

    local rc=0
    "$BIN_DST" edit -config "$CFG_FILE" || rc=$?

    if [[ "$rc" -eq 10 ]]; then
        echo -e "${CYAN}[*] Applying changes and restarting iplimit-guard service...${NC}"
        systemctl restart iplimit-guard.service || true
        sleep 1
        echo ""
        "$BIN_DST" check -config "$CFG_FILE" || true
        echo ""
        read -erp "Press Enter to return to Main Menu..." _
    fi
    menu_main
}

# ======================== 3x-ui IP LIMIT UI UNLOCK (ZERO CPU/RAM/DISK MODE) ========================
setup_sanaei_iplimit_ui_unlock() {
    if [[ ! -f "/etc/x-ui/x-ui.db" ]]; then
        echo -e "${YELLOW}[WARN] /etc/x-ui/x-ui.db not found — skipping 3x-ui IP Limit UI unlock.${NC}"
        return 0
    fi

    echo ""
    echo -e "${CYAN}[*] Unlocking 3x-ui IP Limit UI (Zero-CPU / Zero-Disk mode)...${NC}"

    # 1. Install fail2ban if missing (3x-ui checks fail2ban presence to enable the Limit IP field in its Web UI)
    if ! command -v fail2ban-client &>/dev/null; then
        echo -e "${CYAN}[*] Installing fail2ban package...${NC}"
        if command -v apt-get &>/dev/null; then
            apt-get update -qq || true
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban || true
        elif command -v dnf &>/dev/null; then
            dnf install -y -q fail2ban || true
        elif command -v yum &>/dev/null; then
            yum install -y -q fail2ban || true
        fi
    fi

    # 2. Ensure 3x-ui's fail2ban jail is DISABLED so fail2ban uses 0% CPU and NEVER conflicts with IPLimit-Guard/tunnels
    mkdir -p /etc/fail2ban/jail.d /var/log/x-ui
    touch /var/log/x-ui/3xipl.log /var/log/x-ui/3xipl-banned.log 2>/dev/null || true
    if [[ -f "/etc/fail2ban/jail.d/3x-ipl.conf" ]]; then
        sed -i 's/^enabled[[:space:]]*=[[:space:]]*true/enabled = false/g' /etc/fail2ban/jail.d/3x-ipl.conf 2>/dev/null || true
    else
        cat > /etc/fail2ban/jail.d/3x-ipl.conf <<'F2BEOF'
[3x-ipl]
enabled = false
backend = auto
filter = 3x-ipl
logpath = /var/log/x-ui/3xipl.log
F2BEOF
    fi
    systemctl enable --now fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban >/dev/null 2>&1 || true

    # 3. Point 3x-ui access.log to /dev/null (0 bytes written to disk, zero SSD wear!)
    mkdir -p /usr/local/x-ui
    rm -f /usr/local/x-ui/access.log
    ln -sf /dev/null /usr/local/x-ui/access.log

    # 4. Safely unlock access log + ipLimitEnable inside x-ui.db (with backup first)
    if command -v python3 &>/dev/null; then
        cp -a /etc/x-ui/x-ui.db "/etc/x-ui/x-ui.db.bak.$(date +%Y%m%d_%H%M%S)" 2>/dev/null || true
        python3 - <<'PYEOF' || true
import json, sqlite3

db_path = "/etc/x-ui/x-ui.db"
conn = sqlite3.connect(db_path, timeout=10)
cur = conn.cursor()

# Ensure access log is not "none" so 3x-ui shows the Limit IP input field (writes go to /dev/null)
row = cur.execute("SELECT value FROM settings WHERE key='xrayTemplateConfig' LIMIT 1").fetchone()
if row and row[0]:
    try:
        tpl = json.loads(row[0])
        log_cfg = tpl.setdefault("log", {})
        if not log_cfg.get("access") or str(log_cfg.get("access")).strip().lower() == "none":
            log_cfg["access"] = "./access.log"
            cur.execute("UPDATE settings SET value=? WHERE key='xrayTemplateConfig'", (json.dumps(tpl, indent=2),))
    except Exception:
        pass

# Enable ipLimitEnable flag in 3x-ui v3.x settings if present or supported
row_ip = cur.execute("SELECT value FROM settings WHERE key='ipLimitEnable' LIMIT 1").fetchone()
if row_ip is not None:
    cur.execute("UPDATE settings SET value='true' WHERE key='ipLimitEnable'")
else:
    cur.execute("INSERT INTO settings (key, value) VALUES ('ipLimitEnable', 'true')")

conn.commit()
conn.close()
PYEOF
    fi

    if [[ -x "$BIN_DST" ]]; then
        "$BIN_DST" enable-online-stats -db /etc/x-ui/x-ui.db >/dev/null 2>&1 || true
    fi

    systemctl restart x-ui >/dev/null 2>&1 || true
    echo -e "${GREEN}[OK] 3x-ui IP Limit UI unlocked! (fail2ban jail disabled + access.log -> /dev/null = zero CPU/disk impact)${NC}"
}

prompt_sanaei_iplimit_ui_unlock() {
    if [[ ! -f "/etc/x-ui/x-ui.db" ]]; then
        return 0
    fi
    echo ""
    read -erp "Unlock 3x-ui IP Limit UI (installs fail2ban in zero-CPU/zero-disk mode)? [Y/n]: " ans
    ans="${ans:-Y}"
    if [[ "$ans" == "y" || "$ans" == "Y" ]]; then
        setup_sanaei_iplimit_ui_unlock
    fi
}

confirm_uninstall() {
    echo ""
    read -erp "Are you sure you want to completely uninstall IPLimit-Guard? [y/N]: " ans
    if [[ "$ans" == "y" || "$ans" == "Y" ]]; then
        uninstall_all
    else
        echo -e "${CYAN}[*] Uninstall cancelled.${NC}"
        menu_main
    fi
}

menu_main() {
    echo ""
    echo -e "${GREEN}==========================================${NC}"
    echo -e "${BOLD}         IPLimit-Guard Installer${NC}"
    echo -e "${GREEN}==========================================${NC}"
    echo -e "  ${CYAN}1.${NC} Install"
    echo -e "  ${CYAN}2.${NC} Edit Settings"
    echo -e "  ${CYAN}3.${NC} Update"
    echo -e "  ${CYAN}4.${NC} Uninstall"
    echo -e "  ${CYAN}5.${NC} Unlock 3x-ui IP Limit UI (Zero CPU/Disk)"
    echo -e "  ${CYAN}6.${NC} Exit"
    echo -e "${GREEN}==========================================${NC}"
    read -erp "Choose [1-6]: " main_choice

    case "$main_choice" in
        1) menu_install ;;
        2) edit_settings ;;
        3) update_script_and_binary ;;
        4) confirm_uninstall ;;
        5) setup_sanaei_iplimit_ui_unlock; read -erp "Press Enter to return to Main Menu..." _; menu_main ;;
        6) exit 0 ;;
        *) echo -e "${RED}Invalid option.${NC}"; menu_main ;;
    esac
}

require_root

if [[ "${1:-}" == "uninstall" || "${1:-}" == "remove" ]]; then
    uninstall_all
    exit 0
fi

menu_main
