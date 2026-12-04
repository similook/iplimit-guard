# IPLimit-Guard

<p align="center">
  <b>English</b> | <a href="README.fa.md">فارسی (توضیحات فارسی)</a>
</p>

**Lightweight, zero-disk-wear, kernel-level IP Limiter and Multi-Panel Telegram Bot for [3x-ui (Sanaei)](https://github.com/MHSanaei/3x-ui) — built for both standalone outbound servers (`v2.x`) and tunneled multi-node clusters (`v3.x`).**

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Linux](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-FCC624?logo=linux&logoColor=black)](https://github.com/similook/iplimit-guard/releases)
[![3x-ui](https://img.shields.io/badge/3x--ui-v2.8%20%7C%20v2.9%20%7C%20v3.x-2ea44f)](https://github.com/MHSanaei/3x-ui)

---

## Why IPLimit-Guard?

Built-in IP limiting in 3x-ui relies on **Fail2Ban** (Python) and host-local `iptables` rules, which runs into three major real-world problems:

1. **Broken on Iran ↔ Foreign Tunnels:** When users connect through an Iran tunnel server to a Foreign 3x-ui panel, Fail2Ban on the Foreign server cannot drop the user's real IP at the network edge — and blocking the tunnel IP kills every user at once.
2. **Disk I/O & CPU Spikes:** Older 3x-ui versions (`v2.8` / `v2.9`) require enabling `access.log`, which constantly hammers disk I/O and CPU on busy servers.
3. **No Multi-Panel Visibility:** Managing 4–10 separate panels means checking multiple dashboards with no unified alert or 1-click unban flow.

**IPLimit-Guard solves all three** with a single static Go binary (~10–15 MB RAM, ~0% CPU):

- **Zero Disk Logs (`access: "none"`):** Reads live connected client IPs directly from Xray-core's in-memory gRPC `StatsService` (`GetUsersStats` on `v3.x`, and `GetAllOnlineUsers` + `GetStatsOnlineIpList` on `v2.8` / `v2.9`). Includes a safe 1-click `enable-online-stats` helper for `v2.x` panels.
- **O(1) Kernel Blocking (`ipset` + `iptables -t raw PREROUTING`):** Drops offending TCP & UDP packets before `conntrack` with zero CPU spike, and terminates existing sockets immediately via `ss -K` and `conntrack -D`. Works identically for local Xray inbounds, userspace tunnels (Backhaul, Rathole, HAProxy, Gost), and kernel NAT/GRE tunnels.
- **Timed Ban → Auto Reset → Re-Test Cycle:** Bans excess IPs for a configurable duration (default **10 minutes**) using native kernel `ipset timeout`. When the timer expires, the kernel automatically releases the IP; if the excess device reconnects while the allowed slot is still active, it is immediately re-detected, re-banned, and reported again.
- **Ironclad Tunnel & Admin Protection:** Automatically extracts and whitelists all outbound server IPs from Xray configs, Hub/Node IPs, loopback/private CIDRs, official Cloudflare IPv4/IPv6 ranges, and SSH/Panel/Tunnel ports so your tunnel or SSH can never be locked out.
- **Multi-Panel Unified Telegram Bot & Built-in Bilingual Web Panel (v2.0):** On your Foreign Master server, choose between **Bot + CLI Only** or the full **3x-ui-style Bilingual Web Dashboard (FA/EN)** with Username/Password login to register servers, view live online counts, manage bans/whitelists, override per-server limits, and configure/test your Telegram Bot directly from your browser.
- **Native Share-Link Proxy + Offline Xray Bundles (amd64 & arm64):** Paste any standard `vmess://`, `vless://` (TCP, WS, HTTP-obfs, TLS, Vision, Reality), `trojan://`, `socks5://`, or `http://` link directly into the installer. For restricted servers with **no international internet and no 3x-ui installed**, grab the ready-made **Offline Bundle** (`iplimit-guard-offline-amd64.tar.gz` or `arm64.tar.gz`) from [GitHub Releases](https://github.com/similook/iplimit-guard/releases) — it includes the official `Xray-core` binary (`/usr/local/bin/iplimit-xray`) inside!

---

## Supported Topologies

### Mode A — Standalone Outbound Panel (Single Iran Server, `3x-ui v2.x`)
```text
[Users] ──▶ [Iran VPS: 3x-ui v2.x + IPLimit-Guard (Panel + ipset + Bot)] ──(vmess/vless)──▶ [Telegram]
                  │
                  └──(Xray Outbounds)──▶ [Foreign Exit Servers] (auto-whitelisted)
```

### Mode B — Multi-Panel Central Hub (Foreign `v3.x` Master + Iran Nodes + Multiple Outbound Panels)
```text
                                 ┌──────────────────────────────┐
                                 │  Foreign Master Server (v3.x)│
                                 │  Hub API (:18080) + TG Bot   │
                                 └───────▲──────────────▲───────┘
                Long-Poll (Outbound)     │              │     Long-Poll (Outbound)
              ┌──────────────────────────┘              └──────────────────────────┐
              │                                                                    │
┌─────────────┴────────────────┐                                  ┌────────────────┴─────────────────┐
│ Iran Tunnel Nodes (v1, v2)   │                                  │ Iran Outbound Panels (v2.8/v2.9) │
│ Role: Enforcer (ipset only)  │                                  │ Role: Panel + Enforcer (ipset)   │
│ Enforces Foreign Master bans │                                  │ Enforces locally, reports to Hub │
└──────────────────────────────┘                                  └──────────────────────────────────┘
```

---

## Quick Start

### Requirements
- Linux VPS (`amd64` or `arm64`) with root access (`systemd`, `iptables`, `ipset`, `conntrack`, `iproute2` — installed automatically by the script).
- Existing **3x-ui (Sanaei)** installation on panel servers (`v2.8+`, `v2.9+`, or `v3.x`).
- A Telegram Bot Token from [@BotFather](https://t.me/BotFather) and your numeric Telegram Chat ID (e.g. from `@userinfobot`).
  > **Note:** Open your bot in Telegram and send `/start` at least once so Telegram allows the bot to message you.

### One-Line Install / Manage
```bash
bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh)
```

### One-Line Complete Uninstall
Removes the `systemd` service, binary, bundled `iplimit-xray`, `/etc/iplimit-guard`, `iptables -t raw` chain, and all `ipset` tables cleanly:
```bash
bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh) uninstall
```

### Offline Install (Servers Without International Internet & Without 3x-ui)
Download `iplimit-guard-offline-amd64.tar.gz` (or `arm64.tar.gz`) from [GitHub Releases](https://github.com/similook/iplimit-guard/releases), upload it to your server via SCP/WinSCP, and run:
```bash
tar -xzf iplimit-guard-offline-amd64.tar.gz
cd iplimit-guard-offline
sudo bash install.sh
```
The script automatically installs both `iplimit-guard` and the bundled `Xray-core` binary (`/usr/local/bin/iplimit-xray`) completely offline, allowing any pasted `vmess://` / `vless://` / `trojan://` / `reality` link to work immediately even if 3x-ui is not installed on that server.

---

## Interactive Menu Overview

Running `install.sh` (or typing `iplimit-menu` anytime after install) opens a clean 5-option menu:

```text
==========================================
         IPLimit-Guard Installer
==========================================
  1. Install
  2. Edit Settings
  3. Update
  4. Uninstall
  5. Exit
==========================================
```

### 1. Install
Choose your server architecture:
- **`1. Outbound (Iran 3x-ui v2.x)`**
  - First asks whether the server can reach GitHub directly: press **Enter** if yes, or paste a `vmess://`, `vless://`, `trojan://`, or `socks5://` link to route both the GitHub binary download (via a temporary local Xray bridge) and Telegram/Hub traffic.
  - Choose **Standalone Bot** (runs the bot directly on this server — ideal for quick testing or single-server deployments) or **Connect to an existing Central Hub** (reports to your Foreign Master Bot).
  - Automatically enables `statsUserOnline` in `/etc/x-ui/x-ui.db` (creating a backup first) while keeping `access: "none"`.
- **`2. New Version (3x-ui v3.x)`**
  - **`1. Foreign Master Panel`**: Choose between **`1. Bot + CLI Only`** or **`2. Web Panel + Bot`** (prompts for HTTP Port, Base Path, Username, Password), installs the Central Hub API + Telegram Bot + optional v3.x panel monitor, and prints your `Web Panel URL`, `Hub URL`, and `Secret Token`.
  - **`2. Iran Node`**: Installs the lightweight kernel `ipset` enforcer on your Iran tunnel servers (`v1`, `v2`, ...) and links them to your Foreign Master Panel (`target_group: "kharej-cluster"`).

### 2. Edit Settings
- If IPLimit-Guard is **not installed**, it notifies you and returns to the Main Menu.
- If **installed**, it displays a numbered list of every current setting (Display Name, Target Group, Bot Token, Admin Chat IDs, Proxy/Config Link, Hub URL, Secret Token, Ban Duration, Default IP Limit, Selection Strategy, Scan Interval, Exempt Ports, and Whitelist IPs). Edit only what you need, press `0` to save, and the script automatically restarts the service and runs a live health check.

---

## Telegram Bot Features & Commands

Whenever a client exceeds their `limitIp`, the bot sends a consolidated alert showing:
- **Panel Name**, **Client Name (`email`)**, **UID**, **Allowed Limit vs. Live IP Count**, **Unauthorized IP Count**, **Kept Allowed IPs**, **Banned IPs**, and **Ban Duration**.
- Inline buttons directly under each alert for **1-click immediate Unban**, **Active Bans List**, and **Server Status**.

### Available Commands
| Command | Description |
| :--- | :--- |
| `/start` or `/menu` | Open the main interactive control panel |
| `/status` | Live health, online users, Xray API status, and active bans across all connected panels & nodes |
| `/bans` | List all currently banned IPs with countdown timers until automatic reset |
| `/unban <IP>` | Immediately unban a specific IP across the target panel/nodes |
| `/unban all` | Flush all active bans across all servers |
| `/setban <minutes>` | Change ban duration globally across all panels (e.g. `/setban 15`) |
| `/setlimit <panel_id> <N>` | Set a fallback default IP limit for a panel whose clients have `limitIp = 0` (`0` disables fallback) |
| `/wl_add <IP/CIDR>` | Add an IP or CIDR range to the global whitelist |
| `/wl_del <IP/CIDR>` | Remove an IP or CIDR range from the manual whitelist |

---

## CLI & Troubleshooting

Useful commands directly on your Linux server:

```bash
# Run full diagnostics (DB, Xray API, Telegram Bot / Hub auth)
iplimit-guard check -config /etc/iplimit-guard/config.yaml

# Open the interactive settings editor directly
iplimit-guard edit -config /etc/iplimit-guard/config.yaml

# Watch live service logs
journalctl -u iplimit-guard -f -n 50

# Inspect currently banned IPs and remaining kernel timeouts
ipset list iplimit_v4

# Inspect auto-whitelisted tunnel/CDN/server IPs
ipset list iplimit_wl_v4
```

### Important Operational Notes
- **CGNAT Shared Mobile IPs:** Because kernel `ipset` bans operate at the IP level (`raw PREROUTING`), if two independent users happen to share the exact same carrier CGNAT public IP at the exact same moment and one is banned, the other user behind that shared IP will also be blocked on that entry server until the 10-minute timeout expires.
- **Hub Firewall Port:** On the Foreign Master server, ensure the Hub API port (default `18080/tcp`) is reachable from your Iran servers (the installer automatically adds a UFW allow rule if UFW is active).
- **Example Configs:** Ready-to-inspect YAML templates are provided in [`configs/`](configs/).

---

## Building From Source

```bash
go test ./...

# Static Linux amd64 binary (CGO_ENABLED=0, pure-Go SQLite & gRPC)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/iplimit-guard-linux-amd64 ./cmd/iplimit-guard

# Static Linux arm64 binary
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/iplimit-guard-linux-arm64 ./cmd/iplimit-guard
```

## License

MIT License.
