#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# IPLimit-Guard <-> UserRenew CRM Bridge Patcher (Manual Admin Test Exemption)
# Safely adds 1-click "10m / 30m Test Exemption" buttons to /root/UserRenew/xray_bot.py
# ==============================================================================

BOT_FILE="/root/UserRenew/xray_bot.py"
BRIDGE_CFG="/root/UserRenew/iplimit_bridge.json"

if [[ $EUID -ne 0 ]]; then
  echo "[!] Please run as root (sudo su)"
  exit 1
fi

if [[ ! -f "$BOT_FILE" ]]; then
  echo "[!] Could not find $BOT_FILE — run this script on the server where UserRenew is installed."
  exit 1
fi

echo "============================================================"
echo "  IPLimit-Guard <-> UserRenew Manual Test Exemption Bridge  "
echo "============================================================"
echo ""

CUR_URL=""
CUR_TOK=""
if [[ -f "$BRIDGE_CFG" ]]; then
  CUR_URL=$(python3 -c 'import json; d=json.load(open("'"$BRIDGE_CFG"'")); print(d.get("hub_url",""))' 2>/dev/null || true)
  CUR_TOK=$(python3 -c 'import json; d=json.load(open("'"$BRIDGE_CFG"'")); print(d.get("secret_token",""))' 2>/dev/null || true)
fi

read -erp "IPLimit-Guard Hub URL [${CUR_URL:-http://172.105.87.62:18080}]: " HUB_URL
HUB_URL="${HUB_URL:-${CUR_URL:-http://172.105.87.62:18080}}"
HUB_URL="${HUB_URL%/}"

read -erp "IPLimit-Guard Secret Token [${CUR_TOK:+saved}]: " SECRET_TOKEN
SECRET_TOKEN="${SECRET_TOKEN:-$CUR_TOK}"

if [[ -z "$HUB_URL" || -z "$SECRET_TOKEN" ]]; then
  echo "[!] Hub URL and Secret Token are both required."
  exit 1
fi

export IPG_HUB_URL="$HUB_URL"
export IPG_SECRET="$SECRET_TOKEN"
export IPG_CFG="$BRIDGE_CFG"
export IPG_BOT="$BOT_FILE"

python3 - << 'PYEOF'
import json, os

cfg_path = os.environ["IPG_CFG"]
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump({
        "hub_url": os.environ["IPG_HUB_URL"].rstrip("/"),
        "secret_token": os.environ["IPG_SECRET"].strip(),
    }, f, indent=2)
os.chmod(cfg_path, 0o600)
print(f"[OK] Saved bridge config to {cfg_path}")
PYEOF

echo "[*] Testing connection to IPLimit-Guard Hub ($HUB_URL)..."
HTTP_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 6 \
  -H "Authorization: Bearer $SECRET_TOKEN" \
  "$HUB_URL/api/v1/exempt" || echo "000")

if [[ "$HTTP_CODE" == "200" ]]; then
  echo "[OK] Connected & authenticated to IPLimit-Guard Hub!"
else
  echo "[WARN] Hub returned HTTP $HTTP_CODE (make sure IPLimit-Guard Hub is updated to v2.2.0+ and token matches)."
fi

BACKUP_FILE="${BOT_FILE}.bak.$(date +%Y%m%d_%H%M%S)"
cp -a "$BOT_FILE" "$BACKUP_FILE"
echo "[OK] Backup created: $BACKUP_FILE"

python3 - << 'PYEOF'
import os, sys

bot_path = os.environ["IPG_BOT"]
with open(bot_path, "r", encoding="utf-8") as f:
    src = f.read()

MARKER = "# === IPLIMIT_GUARD_BRIDGE ==="
if MARKER in src:
    print("[OK] xray_bot.py is already patched — config updated cleanly.")
    sys.exit(0)

# 1. Include email in active_targets[chat_id]
old_target = "active_targets[chat_id] = {'sid': cl['server_id'], 'uuid': cl['uuid']}"
new_target = "active_targets[chat_id] = {'sid': cl['server_id'], 'uuid': cl['uuid'], 'email': cl.get('email', '')}"
if old_target not in src:
    print("[FAIL] Could not locate active_targets assignment in xray_bot.py")
    sys.exit(1)
src = src.replace(old_target, new_target, 1)

# 2. Add 1-click inline buttons right on the client info card
old_btn = 'markup.add(types.InlineKeyboardButton(f"📱 محدودیت آی‌پی: {limit_str}", callback_data="ign"))'
new_btn = (
    'markup.add(types.InlineKeyboardButton(f"📱 محدودیت آی‌پی: {limit_str}", callback_data="ign"))\n'
    '    markup.add(\n'
    '        types.InlineKeyboardButton("🛡 معافیت تست ۱۰ دقیقه", callback_data="iplim_ex_10"),\n'
    '        types.InlineKeyboardButton("🛡 معافیت ۳۰ دقیقه", callback_data="iplim_ex_30"),\n'
    '    )'
)
if old_btn not in src:
    print("[FAIL] Could not locate client card markup in xray_bot.py")
    sys.exit(1)
src = src.replace(old_btn, new_btn, 1)

# 3. Append bridge helper + callback handler right before the polling loop
anchor = "while True:\n    try:\n        bot.infinity_polling("
if anchor not in src:
    print("[FAIL] Could not locate polling loop in xray_bot.py")
    sys.exit(1)

bridge_code = '''# === IPLIMIT_GUARD_BRIDGE ===
def iplimit_grant_exemption(email, uid, minutes=10):
    try:
        with open("/root/UserRenew/iplimit_bridge.json", "r", encoding="utf-8") as f:
            bcfg = json.load(f)
        hub_url = str(bcfg.get("hub_url", "")).rstrip("/")
        token = str(bcfg.get("secret_token", "")).strip()
        if not hub_url or not token:
            return False, "تنظیمات اتصال به IPLimit-Guard ثبت نشده است."
        resp = requests.post(
            f"{hub_url}/api/v1/exempt",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json={"email": str(email or ""), "uid": str(uid or ""), "minutes": int(minutes), "reason": "UserRenew Admin Test"},
            timeout=5,
        )
        if resp.status_code == 200 and resp.json().get("ok"):
            return True, f"🛡 معافیت تست *{int(minutes)} دقیقه‌ای* برای `{email or uid}` فعال شد!\\n✅ الان می‌توانید بدون قطع شدن کاربر تست کنید."
        return False, f"❌ خطا از سرور لیمیت (HTTP {resp.status_code})"
    except Exception as ex:
        return False, f"❌ خطا در ارتباط با سرور لیمیت: `{ex}`"

@bot.callback_query_handler(func=lambda c: c.data.startswith('iplim_ex_'))
def handle_iplimit_exempt_cb(call):
    try:
        if call.message.chat.id not in get_admin_ids():
            safe_answer_callback(call.id, "⛔️ دسترسی غیرمجاز", show_alert=True)
            return
        mins = int(call.data.split('_')[-1])
        target = active_targets.get(call.message.chat.id)
        if not target:
            safe_answer_callback(call.id, "⚠️ ابتدا اکانت را جستجو کنید.", show_alert=True)
            return
        ok, msg = iplimit_grant_exemption(target.get('email', ''), target.get('uuid', ''), mins)
        safe_answer_callback(call.id, "✅ معافیت فعال شد!" if ok else "❌ خطا در فعال‌سازی")
        safe_send(call.message.chat.id, msg, reply_markup=get_main_reply_keyboard())
    except Exception as ex:
        print("handle_iplimit_exempt_cb error:", ex)
        safe_answer_callback(call.id, "❌ خطا", show_alert=True)
# === END IPLIMIT_GUARD_BRIDGE ===

'''

src = src.replace(anchor, bridge_code + anchor, 1)

with open(bot_path, "w", encoding="utf-8") as f:
    f.write(src)
print("[OK] Patched xray_bot.py cleanly!")
PYEOF

if ! python3 -m py_compile "$BOT_FILE"; then
  echo "[!] Syntax check failed! Restoring backup..."
  cp -a "$BACKUP_FILE" "$BOT_FILE"
  exit 1
fi

systemctl restart userrenew-bot
sleep 1
if systemctl is-active --quiet userrenew-bot; then
  echo "[OK] userrenew-bot restarted and is ACTIVE!"
  echo "[OK] Done! Search any config in UserRenew and tap '🛡 معافیت تست ۱۰ دقیقه'."
else
  echo "[!] userrenew-bot failed to start — restoring backup!"
  cp -a "$BACKUP_FILE" "$BOT_FILE"
  systemctl restart userrenew-bot
  exit 1
fi
