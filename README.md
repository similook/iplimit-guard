# IPLimit-Guard

<p align="center">
  <b>English</b> | <a href="README.fa.md">فارسی (توضیحات فارسی)</a>
</p>

**Lightweight, zero-disk-wear, kernel-level Multi-Panel IP Limiter, Bilingual Web Dashboard, and Telegram Bot for [3x-ui (Sanaei)](https://github.com/MHSanaei/3x-ui) — built for standalone outbound servers (`v2.x`), tunneled foreign clusters (`v3.x`), and hybrid Master + Node panels (`v3.10–v3.12+`).**

[![Release](https://img.shields.io/badge/Version-v2.5.0-2ea44f)](https://github.com/similook/iplimit-guard/releases)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Linux](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-FCC624?logo=linux&logoColor=black)](https://github.com/similook/iplimit-guard/releases)
[![3x-ui](https://img.shields.io/badge/3x--ui-v2.8%20%7C%20v2.9%20%7C%20v3.10--v3.12+-blueviolet)](https://github.com/MHSanaei/3x-ui)

---

## Why IPLimit-Guard?

Built-in IP limiting in 3x-ui relies on **Fail2Ban** (Python) and host-local `iptables` rules, which runs into major real-world problems:

1. **Broken on Iran ↔ Foreign Tunnels:** When users connect through an Iran tunnel server (Kariz, Backhaul, Rathole, HAProxy, etc.) to a Foreign 3x-ui panel, Fail2Ban on the Foreign server cannot drop the user's real IP at the network edge — and blocking the tunnel IP kills every user at once.
2. **Disk I/O & CPU Spikes:** Traditional log-based IP limiters constantly hammer disk I/O and CPU on busy servers.
3. **False Bans on Mobile Networks:** Switching WiFi ↔ 4G/5G or connecting behind an ISP **CGNAT** rotating IP pool frequently causes false disconnects.
4. **No Multi-Panel or Whole-Subscription Control:** Managing multiple panels or enforcing a single limit across all configs inside one subscription (`sub_id`) is not possible out of the box.

**IPLimit-Guard solves all of these** with a single static Go binary (~8–20 MB RAM, ~0% CPU):

- **Zero Disk Wear:** Reads live connected client IPs directly from Xray-core's in-memory gRPC `StatsService` (`GetUsersStats` on `v3.x`, `GetAllOnlineUsers` + `GetStatsOnlineIpList` on `v2.8` / `v2.9`) **and** merges live remote-node IPs from 3x-ui `v3.x` `node_client_ips` (read-only SQLite). Includes a 1-click **Unlock 3x-ui IP Limit UI (Zero CPU/Disk)** helper that unlocks 3x-ui's `Limit IP` field while keeping Fail2Ban's jail disabled and routing `access.log -> /dev/null`.
- **Whole-Subscription (`sub_id`) Enforcement:** Aggregates all configs belonging to the same subscription across every inbound and remote node on a panel into **one unified user slot**, so 2 people using 2 different configs of the same subscription are caught together.
- **Two-Round Persistent Strike Confirmation (`strikes.json`, Anti-Spam Default):** To eliminate noisy transient overlaps and Telegram bot spam, Round 1 (scan interval + 15s live check) saves the offending IP to `/etc/iplimit-guard/strikes.json` silently without banning or alerting. Only if that exact IP is **still violating on the next consecutive scan round (+15s live check)** is it banned and alerted — configurable between `1` (strict), `2` (balanced/default), or `3` (relaxed) rounds live from the Web Panel.
- **Smart WiFi ↔ 4G Switch Guard (15s Live Concurrency Verification):** Before banning, IPLimit-Guard verifies over a fast 15-second confirmation tick that excess IPs are *genuinely pushing live traffic simultaneously*, eliminating false bans when a single user switches between WiFi and mobile data. Preserves true `FirstSeen` across scan intervals so both **Keep Original (`ban_newest`)** and **Keep Newest (`ban_oldest`)** strategies pick the exact right device.
- **Automatic Carrier CGNAT `/24` Protection:** If a single user behind an Iranian mobile/ISP CGNAT pool opens `3+` simultaneous connections from IPs inside the exact same `/24` subnet, IPLimit-Guard automatically consolidates that `/24` burst into **1 logical user slot** — preventing false 50-IP bans while still catching a second user on any other network.
- **O(1) Kernel Blocking (`ipset` + `iptables -t raw PREROUTING`):** Drops offending TCP & UDP packets before `conntrack` with zero CPU spike, and terminates existing sockets immediately via `ss -K` and `conntrack -D`.
- **Timed Ban → Auto Reset → Re-Test Cycle:** Bans excess IPs for a configurable duration (default **10 minutes**) using native kernel `ipset timeout`, persisted across Hub restarts (`active_bans.json`) with monotonic sequence sync.
- **Ironclad Tunnel & Admin Protection:** Auto-whitelists all Xray outbound server IPs, 3x-ui `nodes` table IPs, Hub/Proxy IPs, loopback/private CIDRs, Cloudflare IPv4/IPv6 ranges, and SSH/Panel/Hub/Tunnel ports.
- **Built-in Bilingual Web Panel (FA/EN) + Multi-Panel Telegram Bot:**
  - 3x-ui-style Dashboard with Quick Unban bar, 1-click **Reset System** button, deterministic server sorting (highest online users first), live bans/whitelist management, per-server overrides, customizable Telegram alert title, and live Bot test button.
  - **Temporary Config Test Exemptions:** Grant a 10-minute (or custom) grace period to any config by `email`, `UUID`, or `sub_id` via Web Panel, Telegram Bot (`/exempt`), or authenticated Hub REST API (`POST /api/v1/exempt`) so admins can test configs without disconnecting the customer (includes ready-to-run `UserRenew` CRM bot bridge script).
- **Native Share-Link Proxy + Offline Xray Bundles (`amd64` & `arm64`):** Paste any `vmess://`, `vless://` (TCP, WS, HTTP-obfs, TLS, Vision, Reality), `trojan://`, `socks5://`, or `http://` link directly into the installer. Ready-made **Offline Bundles** (including official `Xray-core` at `/usr/local/bin/iplimit-xray`) are published on [GitHub Releases](https://github.com/similook/iplimit-guard/releases).

---

## Supported Topologies

### Mode A — Standalone Outbound Panel (Single Iran Server, `3x-ui v2.x` or `v3.x`)
```text
[Users] ──▶ [Iran VPS: 3x-ui + IPLimit-Guard (Panel + ipset + Bot)] ──(vmess/vless)──▶ [Telegram]
                  │
                  └──(Xray Outbounds)──▶ [Foreign Exit Servers] (auto-whitelisted)
```

### Mode B — Multi-Panel Central Hub (Dedicated Hub + Foreign `v3.x` Panels + Iran Tunnel Nodes + Hybrid Iran Master/Node Panels)
```text
                         ┌─────────────────────────────────────────┐
                         │  Central Hub Server (Foreign VPS)       │
                         │  Hub API (:18080) + Web Panel + TG Bot  │
                         └───────▲────────────▲────────────▲───────┘
                                 │            │            │  Outbound Long-Poll (<50ms)
         ┌───────────────────────┘            │            └────────────────────────┐
         │                                    │                                     │
┌────────┴───────────────────┐  ┌─────────────┴──────────────┐  ┌───────────────────┴──────────────────┐
│ Foreign Panels (3x-ui v3.x)│  │ Iran Tunnel Nodes (v1, v2) │  │ Iran Outbound / Hybrid Master Panels │
│ Role: Panel (read-only DB) │  │ Role: Enforcer (ipset)     │  │ Role: Panel + Enforcer (ipset)       │
│ Reads Xray API + Nodes DB  │  │ Drops banned IPs at edge   │  │ Enforces locally + broadcasts group  │
└────────────────────────────┘  └────────────────────────────┘  └──────────────────────────────────────┘
```

> **Important for Tunneled Panels (Kariz, Backhaul, Rathole, etc.):** Enable **PROXY protocol (`v2`)** on your reverse tunnel **and** enable **`Accept Proxy Protocol`** on the corresponding tunneled inbounds in 3x-ui so Xray receives real client IPs instead of `127.0.0.1` (keep `Accept Proxy Protocol` OFF on direct non-tunneled inbounds).

---

## Quick Start

### Requirements
- Linux VPS (`amd64` or `arm64`) with root access (`systemd`, `iptables`, `ipset`, `conntrack`, `iproute2` — installed automatically).
- Existing **3x-ui (Sanaei)** installation on panel servers (`v2.8+`, `v2.9+`, or `v3.x` / `v3.12+`).
- Telegram Bot Token from [@BotFather](https://t.me/BotFather) and your numeric Telegram Chat ID (send `/start` to your bot once first).

### One-Line Install / Manage
```bash
bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh)
```

### Offline Install (Servers Without International Internet & Without 3x-ui)
Download `iplimit-guard-offline-amd64.tar.gz` (or `arm64.tar.gz`) from [GitHub Releases](https://github.com/similook/iplimit-guard/releases), upload it to your server, and run:
```bash
tar -xzf iplimit-guard-offline-amd64.tar.gz
cd iplimit-guard-offline
sudo bash install.sh
```
Installs both `iplimit-guard` and the bundled official `Xray-core` (`/usr/local/bin/iplimit-xray`) 100% offline.

### One-Line Complete Uninstall
Removes the `systemd` service, binary, bundled `iplimit-xray`, `/etc/iplimit-guard`, `iptables -t raw` chain, and all `ipset` tables cleanly:
```bash
bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh) uninstall
```

---

## Interactive Menu Overview

Running `install.sh` (or typing `iplimit-menu` anytime after install) opens the 6-option management menu:

```text
==========================================
         IPLimit-Guard Installer
==========================================
  1. Install
  2. Edit Settings
  3. Update
  4. Uninstall
  5. Unlock 3x-ui IP Limit UI (Zero CPU/Disk)
  6. Exit
==========================================
```

- **`1. Install`**
  - **`1. Outbound (Iran 3x-ui Panel)`** — Standalone or connected to Central Hub; enforces locally and broadcasts to any peer Iran Tunnel Nodes sharing its `TargetGroup` (ideal for hybrid Master + Node setups).
  - **`2. New Version (Multi-Panel / 3x-ui v3.x)`**:
    - **`1. Central Hub / Foreign Master`** (Web Panel + Bot or Bot + CLI Only; works with or without 3x-ui installed).
    - **`2. Remote Foreign Panel (3x-ui v3.x)`** (connects an additional Foreign v3.x panel to your existing Central Hub).
    - **`3. Iran Tunnel Node (Enforcer)`** (lightweight kernel `ipset` enforcer matching its panel's `TargetGroup`).
- **`2. Edit Settings`** — Interactive editor for all parameters; automatically restarts and runs a live health check upon save.
- **`3. Update`** — Atomically updates both the core binary and `iplimit-menu` from GitHub while preserving `config.yaml` and `state.json`.
- **`4. Uninstall`** — Safe confirmation prompt + complete cleanup of service and firewall rules.
- **`5. Unlock 3x-ui IP Limit UI (Zero CPU/Disk)`** — Unlocks 3x-ui's `IP Limit` input box by installing `fail2ban` with `3x-ipl` jail disabled (`enabled = false`), symlinking `/usr/local/x-ui/access.log -> /dev/null`, and enabling `ipLimitEnable` + `statsUserOnline` with zero CPU/disk overhead.

---

## Telegram Bot Commands

| Command | Description |
| :--- | :--- |
| `/start` or `/menu` | Open the main interactive control panel |
| `/status` | Live health, online users, Xray API status, and active bans across all connected panels & nodes |
| `/bans` | List all currently banned IPs with countdown timers until automatic reset |
| `/unban <IP>` / `/unban all` | Immediately unban a specific IP or flush all active bans across all servers |
| `/exempt <email_or_uid> [min]` | Grant a temporary IP-limit grace period (default 10m) for admin testing without disconnecting the user |
| `/unexempt <email_or_uid>` | Immediately revoke a temporary exemption |
| `/setban <minutes>` | Change ban duration globally across all panels (e.g. `/setban 15`) |
| `/setlimit <panel_id> <N>` | Set a fallback default IP limit for a panel whose clients have `limitIp = 0` |
| `/wl_add <IP/CIDR>` / `/wl_del` | Add or remove an IP/CIDR from the global manual whitelist |

---

## External CRM Bot Integration (Temporary Exemption API)

External Telegram sales/CRM bots can grant a temporary grace period via the Central Hub API:

- **Endpoint:** `POST http://<HUB_IP>:18080/api/v1/exempt`
- **Header:** `Authorization: Bearer <SECRET_TOKEN>`
- **Body:**
  ```json
  {
    "email": "client_name",
    "uid": "client_uuid",
    "minutes": 10,
    "reason": "Admin Test"
  }
  ```
- For **UserRenew CRM**, a 1-command safe bridge patcher (adds a manual `🛡 معافیت تست ۱۰ دقیقه` button with automatic backup) is included:
  ```bash
  bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/patch-userrenew.sh)
  ```

---

## CLI & Diagnostics

```bash
# Run full health check (DB, Xray API, Remote Nodes DB, Hub/Bot connectivity)
iplimit-guard check -config /etc/iplimit-guard/config.yaml

# Live-inspect a specific client/subscription (shows Local Xray + Node DB IPs & ages)
iplimit-guard inspect <email_or_subid>

# Open the interactive settings editor directly
iplimit-guard edit -config /etc/iplimit-guard/config.yaml

# Watch live service logs
journalctl -u iplimit-guard -f -n 50

# Verify kernel raw PREROUTING packet drops and active ipset entries
iptables -t raw -L IPLIMIT_GUARD -n -v
ipset list iplimit_v4
ipset list iplimit_wl_v4
```

---

## Building From Source

```bash
go test ./...

# Static Linux amd64 binary (CGO_ENABLED=0, pure-Go SQLite & gRPC)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/iplimit-guard-linux-amd64 ./cmd/iplimit-guard

# Static Linux arm64 binary
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/iplimit-guard-linux-arm64 ./cmd/iplimit-guard

# Build self-contained Offline Bundles (Windows PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/build-offline.ps1
```

## License

MIT License.
