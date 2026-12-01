# IPLimit-Guard

Lightweight, zero-disk-wear, kernel-level (`ipset` + `iptables -t raw`) IP Limiter & Multi-Panel Telegram Bot for **3x-ui (Sanaei)** old (`v2.8` / `v2.9`) and new (`v3.x`) panels.

## One-Line Install

```bash
bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh)
```

### Menu Flow
1. **Main Menu:**
   - `1. Install`
   - `2. Edit Settings` *(Lists all current settings — Bot Token, Admin ID, Proxy/Config link, Hub URL, Secret Token, Ban Duration, Default IP Limit, Exempt Ports, Whitelist — to edit any field directly; if not installed yet, tells you to install first)*
   - `3. Uninstall`
   - `4. Exit`
2. **If `1` (Install):**
   - `1. Outbound (Iran 3x-ui v2.x)`
     - Asks if the server reaches GitHub directly (press **Enter** if yes, or paste any `vmess://` / `vless://` / `trojan://` / `socks5://` link to route both GitHub download & Telegram!).
     - Choose Standalone Bot on this server or connect to a Foreign Central Hub.
   - `2. New Version (3x-ui v3.x)`
     - `1. Foreign Master Panel (Central Hub + Telegram Bot)`
     - `2. Iran Node (Tunnel Enforcer)`

## One-Line Uninstall

```bash
bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh) uninstall
```
