#!/usr/bin/env bash
set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

GITHUB_REPO="${GITHUB_REPO:-similook/iplimit-guard}"

ARCH=$(uname -m)
BIN_NAME="iplimit-guard-linux-amd64"
if [[ "$ARCH" == "aarch64" || "$ARCH" == "arm64" ]]; then
    BIN_NAME="iplimit-guard-linux-arm64"
fi

BIN_DST="/usr/local/bin/iplimit-guard"
CFG_DIR="/etc/iplimit-guard"
CFG_FILE="${CFG_DIR}/config.yaml"
SERVICE_FILE="/etc/systemd/system/iplimit-guard.service"

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}خطا: لطفاً اسکریپت را با دسترسی root اجرا کنید (sudo bash install.sh)${NC}"
        exit 1
    fi
}

install_firewall_deps() {
    echo -e "${CYAN}[*] بررسی و نصب پیش‌نیازهای سبک کرنل (ipset, iptables, conntrack)...${NC}"
    if command -v apt-get &>/dev/null; then
        apt-get update -qq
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
    mkdir -p "$CFG_DIR"
    if [[ -f "./${BIN_NAME}" ]]; then
        cp -f "./${BIN_NAME}" "$BIN_DST"
    elif [[ -f "./dist/${BIN_NAME}" ]]; then
        cp -f "./dist/${BIN_NAME}" "$BIN_DST"
    elif [[ -f "./iplimit-guard" ]]; then
        cp -f "./iplimit-guard" "$BIN_DST"
    else
        echo -e "${CYAN}[*] در حال دانلود خودکار ${BIN_NAME} از گیتهاب (${GITHUB_REPO})...${NC}"
        DL_URL_RAW="https://raw.githubusercontent.com/${GITHUB_REPO}/main/dist/${BIN_NAME}"
        DL_URL_REL="https://github.com/${GITHUB_REPO}/releases/latest/download/${BIN_NAME}"
        if ! curl -fL --connect-timeout 10 --max-time 120 "$DL_URL_REL" -o "$BIN_DST" 2>/dev/null; then
            curl -fL --connect-timeout 10 --max-time 120 "$DL_URL_RAW" -o "$BIN_DST"
        fi
    fi
    chmod +x "$BIN_DST"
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
        echo -e "${CYAN}[*] بررسی و فعال‌سازی ردیابی آنلاین در حافظه رم (بدون نیاز به access.log)...${NC}"
        local out
        out=$("$BIN_DST" enable-online-stats -db "/etc/x-ui/x-ui.db" || true)
        echo "$out"
        if [[ "$out" == *"backup saved"* ]]; then
            read -rp "آیا سرویس x-ui الان یک‌بار ریستارت شود تا تغییر اعمال گردد؟ [y/n پیش‌فرض y]: " DO_RESTART
            DO_RESTART="${DO_RESTART:-y}"
            if [[ "$DO_RESTART" == "y" || "$DO_RESTART" == "Y" ]]; then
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
    systemctl enable iplimit-guard.service
    systemctl restart iplimit-guard.service
    sleep 1
    echo -e "${GREEN}[✓] سرویس iplimit-guard با موفقیت فعال و اجرا شد!${NC}"
}

# گزینه ۱: نصب تک‌سرور مستقیم روی سرور ایران اوت‌باندی (با لینک معمولی vmess / vless / trojan برای تلگرام!)
install_iran_all_in_one() {
    install_firewall_deps
    install_binary

    echo -e "\n${CYAN}=== نصب تک‌سرور / تستی روی سرور ایران اوت‌باندی (اتصال مستقیم ربات با vmess/vless/trojan) ===${NC}"
    read -rp "نام نمایشی این پنل در ربات [پیش‌فرض: پنل تست ایران]: " PANEL_NAME
    PANEL_NAME="${PANEL_NAME:-پنل تست ایران}"
    read -rp "توکن ربات تلگرام (از @BotFather): " BOT_TOKEN
    read -rp "آیدی عددی اکانت تلگرام ادمین (مثلاً 123456789): " ADMIN_ID
    echo -e "${YELLOW}حالا یک لینک کانفیگ سالم (vmess:// یا vless:// یا trojan:// یا socks5://) بدهید تا ربات از ایران مستقیم به تلگرام وصل شود:${NC}"
    read -rp "لینک کانفیگ (vmess:// / vless:// / trojan://): " BOT_PROXY
    read -rp "مدت مسدودی پیش‌فرض به دقیقه [پیش‌فرض: 10]: " BAN_MIN
    BAN_MIN="${BAN_MIN:-10}"

    XUI_PORT=$(detect_xui_panel_port)
    EXEMPT_BLOCK="    - 22"
    if [[ -n "$XUI_PORT" ]]; then
        EXEMPT_BLOCK="${EXEMPT_BLOCK}"$'\n'"    - ${XUI_PORT}"
    fi

    SECRET_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 28)

    enable_xui_online_stats

    cat > "$CFG_FILE" <<EOF
agent_id: "iran-standalone"
agent_name: "${PANEL_NAME}"
target_group: "iran-standalone"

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
  bot_proxy_url: '${BOT_PROXY}'

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 5
  active_window_sec: 50
  slot_hold_sec: 75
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
    chmod 600 "$CFG_FILE"

    setup_systemd
    echo -e "\n${CYAN}[*] در حال تست اتصال به دیتابیس، Xray و ربات تلگرام از طریق لینک کانفیگ شما...${NC}"
    "$BIN_DST" check -config "$CFG_FILE" || true
}

# گزینه ۲: نصب هاب مرکزی چندپنله روی سرور خارج
install_kharej_hub() {
    install_binary
    echo -e "\n${CYAN}=== نصب هاب مرکزی چندپنله روی سرور خارج (ربات تلگرام + پنل مادر خارج v3.7.0) ===${NC}"
    read -rp "نام نمایشی این پنل در ربات [پیش‌فرض: پنل مادر خارج]: " PANEL_NAME
    PANEL_NAME="${PANEL_NAME:-پنل مادر خارج}"

    read -rp "توکن ربات تلگرام (از @BotFather): " BOT_TOKEN
    read -rp "آیدی عددی اکانت تلگرام ادمین (مثلاً 123456789): " ADMIN_ID
    read -rp "پورت ارتباطی هاب برای اتصال سرورهای ایران [پیش‌فرض: 18080]: " HUB_PORT
    HUB_PORT="${HUB_PORT:-18080}"

    read -rp "آیا روی همین سرور خارج پنل سنایی نصب است؟ [y/n پیش‌فرض y]: " HAS_PANEL
    HAS_PANEL="${HAS_PANEL:-y}"
    ROLE_PANEL="true"
    if [[ "$HAS_PANEL" == "n" || "$HAS_PANEL" == "N" ]]; then
        ROLE_PANEL="false"
    fi

    SECRET_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 28)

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
  admin_chat_ids:
    - ${ADMIN_ID}

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 5
  active_window_sec: 50
  slot_hold_sec: 75
  default_limit_ip: 0
  ban_minutes: 10
  selection_strategy: "ban_newest"

state_file: "/etc/iplimit-guard/state.json"
EOF
    chmod 600 "$CFG_FILE"

    if command -v ufw &>/dev/null && ufw status | grep -q "Status: active"; then
        ufw allow "${HUB_PORT}/tcp" >/dev/null 2>&1 || true
    fi

    setup_systemd
    "$BIN_DST" check -config "$CFG_FILE" || true

    SERVER_IP=$(curl -4 -s --max-time 4 https://api.ipify.org || hostname -I | awk '{print $1}')
    echo -e "\n${GREEN}============================================================${NC}"
    echo -e "${GREEN}✅ نصب هاب مرکزی با موفقیت کامل شد!${NC}"
    echo -e "${YELLOW}اطلاعات زیر را هنگام نصب روی سرورهای ایران وارد کنید:${NC}"
    echo -e "🔗 آدرس هاب (Hub URL):  ${CYAN}http://${SERVER_IP}:${HUB_PORT}${NC}"
    echo -e "🔑 توکن امنیتی (Secret): ${CYAN}${SECRET_TOKEN}${NC}"
    echo -e "${GREEN}============================================================${NC}"
}

# گزینه ۳: اتصال پنل مستقل ایران به هاب مرکزی سرور خارج
install_iran_standalone_panel() {
    install_firewall_deps
    install_binary

    echo -e "\n${CYAN}=== اتصال پنل مستقل ایران (v2.8.11 / v2.9.2) به هاب مرکزی سرور خارج ===${NC}"
    read -rp "شناسه انگلیسی یکتا برای این پنل (مثلاً iran-1 یا iran-2): " AGENT_ID
    AGENT_ID="${AGENT_ID:-iran-1}"
    read -rp "نام فارسی پنل در ربات تلگرام (مثلاً پنل ایران ۱): " AGENT_NAME
    AGENT_NAME="${AGENT_NAME:-پنل ایران ۱}"
    read -rp "آدرس هاب سرور خارج (مثلاً http://1.2.3.4:18080): " HUB_URL
    read -rp "توکن امنیتی هاب (Secret Token): " SECRET_TOKEN
    echo -e "${YELLOW}(اختیاری: اگر مستقیم به آی‌پی هاب وصل می‌شود خالی بگذارید؛ وگرنه هر لینک vmess:// یا vless:// یا trojan:// بدهید کار می‌کند!)${NC}"
    read -rp "لینک کانفیگ عبوری اختیاری [پیش‌فرض: خالی = مستقیم]: " PROXY_URL
    read -rp "مدت مسدودی پیش‌فرض به دقیقه [پیش‌فرض: 10]: " BAN_MIN
    BAN_MIN="${BAN_MIN:-10}"

    XUI_PORT=$(detect_xui_panel_port)
    EXEMPT_BLOCK="    - 22"
    if [[ -n "$XUI_PORT" ]]; then
        EXEMPT_BLOCK="${EXEMPT_BLOCK}"$'\n'"    - ${XUI_PORT}"
    fi

    enable_xui_online_stats

    cat > "$CFG_FILE" <<EOF
agent_id: "${AGENT_ID}"
agent_name: "${AGENT_NAME}"
target_group: "${AGENT_ID}"

roles:
  hub: false
  panel: true
  enforcer: true

hub_client:
  hub_url: "${HUB_URL}"
  secret_token: "${SECRET_TOKEN}"
  proxy_url: '${PROXY_URL}'

panel:
  db_path: "/etc/x-ui/x-ui.db"
  xray_config_path: "/usr/local/x-ui/bin/config.json"
  scan_interval_sec: 5
  active_window_sec: 50
  slot_hold_sec: 75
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
    chmod 600 "$CFG_FILE"

    setup_systemd
    "$BIN_DST" check -config "$CFG_FILE" || true
}

# گزینه ۴: اتصال سرور تانل ایران بدون پنل (v1 / v2) به هاب مرکزی سرور خارج
install_iran_tunnel_enforcer() {
    install_firewall_deps
    install_binary

    echo -e "\n${CYAN}=== نصب روی سرور تانل ایران بدون پنل (متصل به پنل مادر خارج v3.7.0) ===${NC}"
    read -rp "شناسه انگلیسی یکتا برای این سرور تانل (مثلاً tun-v1 یا tun-v2): " AGENT_ID
    AGENT_ID="${AGENT_ID:-tun-v1}"
    read -rp "نام نمایشی در ربات تلگرام (مثلاً تانل ایران v1): " AGENT_NAME
    AGENT_NAME="${AGENT_NAME:-تانل ایران v1}"
    read -rp "آدرس هاب سرور خارج (مثلاً http://1.2.3.4:18080): " HUB_URL
    read -rp "توکن امنیتی هاب (Secret Token): " SECRET_TOKEN
    read -rp "لینک کانفیگ اختیاری vmess/vless [پیش‌فرض: خالی = اتصال مستقیم به سرور خارج]: " PROXY_URL
    read -rp "پورت اختصاصی تانل بین ایران و خارج (برای معافیت کامل، اگر دارد وارد کنید وگرنه Enter بزنید): " TUN_PORT
    read -rp "آی‌پی سرور خارج تانل (اختیاری - آی‌پی هاب خودکار در لیست سفید است): " EXTRA_IP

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
agent_name: "${AGENT_NAME}"
target_group: "kharej-cluster"

roles:
  hub: false
  panel: false
  enforcer: true

hub_client:
  hub_url: "${HUB_URL}"
  secret_token: "${SECRET_TOKEN}"
  proxy_url: '${PROXY_URL}'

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

    setup_systemd
    "$BIN_DST" check -config "$CFG_FILE" || true
}

uninstall_all() {
    echo -e "${YELLOW}[*] در حال توقف سرویس، پاکسازی فایروال و حذف کامل فایل‌ها...${NC}"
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
    rm -rf "$CFG_DIR"
    echo -e "${GREEN}[✓] برنامه، تنظیمات، سرویس و قوانین فایروال به‌طور ۱۰۰٪ پاکسازی و آن‌اینستال شدند!${NC}"
}

require_root

if [[ "${1:-}" == "uninstall" || "${1:-}" == "remove" ]]; then
    uninstall_all
    exit 0
fi

echo -e "${GREEN}╔════════════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║       نصب و مدیریت IPLimit-Guard (مخصوص پنل‌های سنایی و تانل)     ║${NC}"
echo -e "${GREEN}╠════════════════════════════════════════════════════════════════════╣${NC}"
echo -e "║  ${CYAN}1.${NC} نصب تک‌سرور روی ایران اوت‌باندی (با لینک vmess/vless/trojan)  ║"
echo -e "║  ${CYAN}2.${NC} نصب هاب مرکزی چندپنله روی سرور خارج (+ پنل مادر v3.7.0)       ║"
echo -e "║  ${CYAN}3.${NC} اتصال پنل مستقل ایران (v2.8 / v2.9) به هاب سرور خارج          ║"
echo -e "║  ${CYAN}4.${NC} اتصال سرور تانل ایران بدون پنل (v1 / v2) به هاب سرور خارج     ║"
echo -e "║  ${CYAN}5.${NC} تست سلامت اتصال به Xray و تلگرام (iplimit-guard check)        ║"
echo -e "║  ${CYAN}6.${NC} مشاهده لاگ زنده (journalctl)                                  ║"
echo -e "║  ${CYAN}7.${NC} آن‌اینستال کامل (حذف ۱۰۰٪ سرویس، فایروال و فایل‌ها)           ║"
echo -e "║  ${CYAN}0.${NC} خروج                                                          ║"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════════════╝${NC}"
read -rp "گزینه مورد نظر را وارد کنید [0-7]: " CHOICE

case "$CHOICE" in
    1) install_iran_all_in_one ;;
    2) install_kharej_hub ;;
    3) install_iran_standalone_panel ;;
    4) install_iran_tunnel_enforcer ;;
    5) "$BIN_DST" check -config "$CFG_FILE" ;;
    6) journalctl -u iplimit-guard -f -n 50 ;;
    7) uninstall_all ;;
    0) exit 0 ;;
    *) echo -e "${RED}گزینه نامعتبر است.${NC}" ;;
esac
