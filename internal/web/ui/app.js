const I18N = {
  fa: {
    login_sub: "پنل مدیریت مرکزی آی‌پی لیمیت",
    username: "نام کاربری",
    password: "رمز عبور",
    login_btn: "ورود به پنل",
    nav_overview: "داشبورد",
    nav_servers: "سرورها و پنل‌ها",
    nav_bans: "مسدودی‌ها و لیست سفید",
    nav_settings: "تنظیمات و ربات",
    logout: "خروج",
    refresh: "بروزرسانی",
    reset_system: "🔄 ریست برنامه",
    reset_confirm: "آیا مطمئن هستید؟ تمام مسدودی‌های فعال، فایروال نودها و گزارش تخلف‌های اخیر روی همه سرورها ریست می‌شوند (تنظیمات و سرورها حفظ می‌شوند).",
    reset_ok: "ریست کامل با موفقیت انجام شد و به تمام سرورها ارسال شد.",
    kpi_servers: "سرورهای آنلاین",
    kpi_users: "کاربران آنلاین",
    kpi_bans: "آی‌پی‌های مسدود فعال",
    kpi_policy: "زمان مسدودی / سیاست",
    hub_conn_title: "اطلاعات اتصال سرورهای ایران به این پنل",
    hub_url: "آدرس هاب (Hub URL)",
    secret_token: "توکن امنیتی (Secret Token)",
    copy: "کپی",
    show: "نمایش",
    hide: "مخفی",
    recent_violations: "گزارش تخلف‌های اخیر",
    col_time: "زمان",
    col_panel: "پنل",
    col_user: "نام کانفیگ / UID",
    col_limit: "سقف / متصل",
    col_banned_ips: "آی‌پی‌های مسدودشده",
    col_action: "عملیات",
    servers_list: "لیست سرورها و پنل‌های متصل",
    add_server: "+ افزودن سرور جدید",
    col_status: "وضعیت",
    col_name: "نام و شناسه",
    col_type: "نوع / گروه",
    col_xray: "پنل / Xray API",
    col_online_bans: "آنلاین / مسدود",
    col_overrides: "تنظیمات اختصاصی",
    active_bans: "آی‌پی‌های در حال حاضر مسدود",
    unban_all: "آزادسازی همه",
    col_ip: "آی‌پی",
    col_remaining: "زمان باقی‌مانده",
    manual_ban_title: "مسدودسازی دستی آی‌پی",
    target_group: "گروه هدف (* = همه)",
    ban_minutes: "مدت (دقیقه)",
    reason: "دلیل (اختیاری)",
    ban_btn: "مسدود کردن",
    whitelist_title: "لیست سفید (Whitelist)",
    add: "افزودن",
    wl_manual: "لیست سفید دستی:",
    wl_auto: "آی‌پی‌های تانل و سرور محافظت‌شده خودکار:",
    exempt_title: "🛡 معافیت موقت تست کانفیگ (بدون اثر لیمیت برای مدت مشخص)",
    exempt_add_btn: "فعال‌سازی معافیت",
    exempt_active: "کانفیگ‌های دارای معافیت فعال:",
    exempt_ok: "معافیت موقت برای این کانفیگ روی همه پنل‌ها فعال شد.",
    tg_settings: "تنظیمات ربات تلگرام",
    test_bot: "تست ارسال پیام",
    bot_token: "توکن ربات تلگرام (@BotFather)",
    admin_ids: "آیدی عددی ادمین‌ها (با کاما جدا کنید)",
    alert_title: "عنوان پیام‌های ربات (مثلاً محدودیت کاربر)",
    bot_proxy: "پروکسی / لینک کانفیگ ربات (اختیاری)",
    global_rules: "تنظیمات کلی آی‌پی لیمیت و پنل",
    rules_card_title: "⏱ قوانین تست، مدت قطعی و انتخاب آی‌پی (اعمال خودکار روی همه پنل‌ها)",
    scan_interval_min: "هر چند دقیقه تست بگیرد؟ (دقیقه)",
    ban_duration_min: "آی‌پی غیرمجاز چند دقیقه قطع باشد؟ (دقیقه)",
    which_ip_cut: "کدام آی‌پی قطع شود؟ (جدید یا قدیمی)",
    confirm_rounds_label: "سخت‌گیری تشخیص (تعداد نوبت تایید قبل از بن)",
    rounds_1: "⚡ سخت‌گیر (۱ نوبت + ۱۵ ثانیه — بن فوری)",
    rounds_2: "🛡 متعادل / پیشنهادی (۲ نوبت متوالی — نوبت اول ذخیره، نوبت دوم بن)",
    rounds_3: "🕊 ملایم (۳ نوبت متوالی قبل از بن)",
    web_creds_title: "امنیت و ورود پنل وب",
    quick_unban_title: "🔓 آزادسازی فوری آی‌پی (هم‌زمان با ربات روی تمام سرورها)",
    unban_this_ip: "آزادسازی این آی‌پی",
    scan_interval: "بازه تست (ثانیه)",
    default_limit: "سقف پیش‌فرض (0 = از سنایی)",
    strategy: "سیاست انتخاب آی‌پی",
    strat_newest: "🆕 آی‌پی جدیدتر (اضافه) قطع شود — نفر اول وصل بماند",
    strat_oldest: "🕰 آی‌پی قدیمی‌تر قطع شود — نت جدید وصل بماند",
    web_user: "نام کاربری پنل وب",
    web_pass: "رمز عبور جدید (خالی = بدون تغییر)",
    save_settings: "💾 ذخیره و اعمال فوری تمام تنظیمات",
    add_server_title: "تعریف سرور جدید",
    server_name: "نام سرور (مثلاً Iran-1 یا Iran-v1)",
    server_type: "نوع سرور",
    type_outbound: "پنل اوت‌باند ایران (سنایی v2.x)",
    type_node: "نود تانل ایران بدون پنل (متصل به پنل مادر v3.x)",
    notes: "توضیحات (اختیاری)",
    create_server: "ثبت و دریافت اطلاعات اتصال",
    connect_hint: "روی سرور جدید اسکریپت را اجرا کرده و این مشخصات را وارد کنید:",
    edit_server_title: "تنظیمات اختصاصی سرور",
    save: "ذخیره",
    unban: "آزادسازی",
    edit: "ویرایش",
    delete: "حذف",
    online: "آنلاین",
    offline: "آفلاین",
    waiting: "منتظر اتصال",
    empty_violations: "هنوز هیچ تخلفی ثبت نشده است.",
    empty_servers: "هیچ سروری متصل یا تعریف نشده است.",
    empty_bans: "در حال حاضر هیچ آی‌پی مسدودی وجود ندارد.",
    copied: "کپی شد!",
    saved_ok: "تنظیمات با موفقیت ذخیره شد.",
    unban_ok: "فرمان آزادسازی ارسال شد.",
    bot_ok: "اتصال به ربات موفق بود: ",
    bot_on: "ربات تلگرام متصل",
    bot_off: "ربات تنظیم نشده",
  },
  en: {
    login_sub: "Central Multi-Panel IP Limit Manager",
    username: "Username",
    password: "Password",
    login_btn: "Sign In",
    nav_overview: "Dashboard",
    nav_servers: "Servers & Panels",
    nav_bans: "Bans & Whitelist",
    nav_settings: "Settings & Bot",
    logout: "Sign Out",
    refresh: "Refresh",
    reset_system: "🔄 Reset System",
    reset_confirm: "Are you sure? This will clear all active bans, flush firewall ipsets on all servers/nodes, and clear recent violation logs (settings and servers are preserved).",
    reset_ok: "Full system reset completed across all servers.",
    kpi_servers: "Online Servers",
    kpi_users: "Online Users",
    kpi_bans: "Active Banned IPs",
    kpi_policy: "Ban Duration / Policy",
    hub_conn_title: "Hub Connection Credentials for Iran Servers",
    hub_url: "Hub URL",
    secret_token: "Secret Token",
    copy: "Copy",
    show: "Show",
    hide: "Hide",
    recent_violations: "Recent IP-Limit Violations",
    col_time: "Time",
    col_panel: "Panel",
    col_user: "Client / UID",
    col_limit: "Limit / Live",
    col_banned_ips: "Banned IPs",
    col_action: "Action",
    servers_list: "Connected & Registered Servers",
    add_server: "+ Add Server",
    col_status: "Status",
    col_name: "Name & ID",
    col_type: "Type / Group",
    col_xray: "Panel / Xray API",
    col_online_bans: "Online / Banned",
    col_overrides: "Overrides",
    active_bans: "Currently Banned IPs",
    unban_all: "Unban All",
    col_ip: "IP Address",
    col_remaining: "Time Left",
    manual_ban_title: "Manual IP Ban",
    target_group: "Target Group (* = All)",
    ban_minutes: "Duration (min)",
    reason: "Reason (optional)",
    ban_btn: "Ban IP",
    whitelist_title: "Global Whitelist",
    add: "Add",
    wl_manual: "Manual Whitelist:",
    wl_auto: "Auto-Protected Tunnel / Server IPs:",
    exempt_title: "🛡 Temporary Config Exemption (Admin Test Grace Period)",
    exempt_add_btn: "Grant Exemption",
    exempt_active: "Currently Exempted Configs:",
    exempt_ok: "Temporary exemption enabled across all panels.",
    tg_settings: "Telegram Bot Settings",
    test_bot: "Send Test Message",
    bot_token: "Telegram Bot Token (@BotFather)",
    admin_ids: "Admin Numeric Chat IDs (comma-separated)",
    alert_title: "Bot Alert Title (e.g. محدودیت کاربر)",
    bot_proxy: "Bot Proxy / Config Link (optional)",
    global_rules: "Global IP Limit & Panel Credentials",
    rules_card_title: "⏱ Test Interval, Ban Duration & IP Selection Policy (Syncs to All Panels)",
    scan_interval_min: "Check / Test Every (minutes)",
    ban_duration_min: "Disconnect / Ban Duration (minutes)",
    which_ip_cut: "Which IP Should Be Disconnected?",
    confirm_rounds_label: "Confirmation Rounds Before Ban (Anti-Spam)",
    rounds_1: "⚡ Strict (1 round + 15s — instant ban)",
    rounds_2: "🛡 Balanced / Recommended (2 consecutive rounds — save 1st, ban 2nd)",
    rounds_3: "🕊 Relaxed (3 consecutive rounds before ban)",
    web_creds_title: "Web Panel Access & Security",
    quick_unban_title: "🔓 Quick IP Unban (Instant Across All Servers & Synced with Bot)",
    unban_this_ip: "Unban This IP",
    scan_interval: "Scan Interval (sec)",
    default_limit: "Default Limit (0 = from 3x-ui)",
    strategy: "Selection Strategy",
    strat_newest: "🆕 Disconnect Newer (Extra) IP — Keep First User",
    strat_oldest: "🕰 Disconnect Older IP — Keep Newest Connection",
    web_user: "Web Panel Username",
    web_pass: "New Password (empty = unchanged)",
    save_settings: "💾 Save & Apply All Settings",
    add_server_title: "Register New Server",
    server_name: "Server Name (e.g. Iran-1 or Iran-v1)",
    server_type: "Server Role",
    type_outbound: "Iran Outbound Panel (3x-ui v2.x)",
    type_node: "Iran Tunnel Node (Enforcer for v3.x Master)",
    notes: "Notes (optional)",
    create_server: "Save & Generate Connection Info",
    connect_hint: "Run the installer on the server and enter these details:",
    edit_server_title: "Per-Server Overrides",
    save: "Save",
    unban: "Unban",
    edit: "Edit",
    delete: "Delete",
    online: "Online",
    offline: "Offline",
    waiting: "Waiting",
    empty_violations: "No violations recorded yet.",
    empty_servers: "No servers connected or registered yet.",
    empty_bans: "No active IP bans right now.",
    copied: "Copied!",
    saved_ok: "Settings saved successfully.",
    unban_ok: "Unban command dispatched.",
    bot_ok: "Telegram Bot connected: ",
    bot_on: "Bot Active",
    bot_off: "Bot Not Set",
  },
};

let currentLang = localStorage.getItem("iplimit_lang") || "fa";
let currentTab = "overview";
let secretVisible = false;
let pollTimer = null;

const $ = (id) => document.getElementById(id);
const t = (key) => (I18N[currentLang] && I18N[currentLang][key]) || key;

function applyLang() {
  document.documentElement.lang = currentLang;
  document.documentElement.dir = currentLang === "fa" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (I18N[currentLang][key]) el.textContent = I18N[currentLang][key];
  });
  $("login-lang-btn").textContent = currentLang === "fa" ? "EN" : "FA";
  $("page-title").textContent = t("nav_" + currentTab);
}

function toggleLang() {
  currentLang = currentLang === "fa" ? "en" : "fa";
  localStorage.setItem("iplimit_lang", currentLang);
  applyLang();
  loadCurrentTab();
}

function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.className = "toast" + (isErr ? " err" : "");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(path, opts = {}) {
  const res = await fetch("api/" + path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401 && path !== "auth/login" && path !== "auth/me") {
    showLogin();
    throw new Error("unauthorized");
  }
  const data = await res.json().catch(() => ({ ok: false, error: "bad response" }));
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || "HTTP " + res.status);
  }
  return data;
}

function showLogin() {
  clearInterval(pollTimer);
  $("app-view").classList.add("hidden");
  $("login-view").classList.remove("hidden");
}

function showApp() {
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  loadCurrentTab();
  clearInterval(pollTimer);
  pollTimer = setInterval(() => {
    if (currentTab !== "settings") loadCurrentTab();
  }, 8000);
}

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".tab-panel").forEach((s) => s.classList.add("hidden"));
  $("tab-" + tab).classList.remove("hidden");
  $("page-title").textContent = t("nav_" + tab);
  loadCurrentTab();
}

async function loadCurrentTab() {
  try {
    if (currentTab === "overview") await loadOverview();
    else if (currentTab === "servers") await loadServers();
    else if (currentTab === "bans") await loadBansAndWhitelist();
    else if (currentTab === "settings") await loadSettings();
  } catch (e) {
    if (e.message !== "unauthorized") toast(e.message, true);
  }
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtTime(unixSec) {
  if (!unixSec) return "-";
  return new Date(unixSec * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtCountdown(sec) {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

async function loadOverview() {
  const d = await api("overview");
  $("kpi-servers-val").textContent = `${d.online_servers} / ${d.total_servers}`;
  $("kpi-users-val").textContent = d.total_online_users;
  $("kpi-bans-val").textContent = d.active_bans;
  const scanMin = ((d.scan_interval_sec || 60) / 60).toFixed(1).replace(/\.0$/, "");
  const rounds = d.confirm_rounds || 2;
  const stratShort =
    d.selection_strategy === "ban_oldest"
      ? currentLang === "fa" ? "قطع قدیمی" : "Oldest"
      : currentLang === "fa" ? "قطع جدید" : "Newest";
  $("kpi-policy-val").textContent = `Test: ${scanMin}m ×${rounds} · Ban: ${d.ban_minutes}m · ${stratShort}`;

  $("ov-hub-url").textContent = d.hub_url;
  const secEl = $("ov-secret");
  secEl.dataset.raw = d.secret_token || "";
  secEl.textContent = secretVisible ? secEl.dataset.raw : "••••••••••••••••";

  const badge = $("bot-badge");
  badge.className = "pill " + (d.bot_configured ? "pill-ok" : "pill-warn");
  badge.textContent = d.bot_configured ? t("bot_on") : t("bot_off");

  const tb = $("violations-tbody");
  const list = d.recent_violations || [];
  if (!list.length) {
    tb.innerHTML = `<tr><td colspan="6" class="empty-cell">${esc(t("empty_violations"))}</td></tr>`;
    return;
  }
  tb.innerHTML = list
    .map(
      (v) => `
    <tr>
      <td>${esc(fmtTime(v.timestamp))}</td>
      <td><b>${esc(v.panel_name)}</b></td>
      <td><div><code>${esc(v.email)}</code></div><div style="font-size:11px;color:var(--muted)"><code>${esc(v.uid || "-")}</code></div></td>
      <td>${v.limit_ip} / <b>${v.total_live_ips}</b></td>
      <td>${(v.banned_ips || []).map((ip) => `<code>${esc(ip)}</code>`).join(", ")}</td>
      <td><button class="btn btn-ghost btn-xs" onclick="unbanEvent('${esc(v.event_id)}')">${esc(t("unban"))}</button></td>
    </tr>`
    )
    .join("");
}

async function loadServers() {
  const d = await api("servers");
  const list = d.servers || [];
  const tb = $("servers-tbody");
  if (!list.length) {
    tb.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(t("empty_servers"))}</td></tr>`;
    return;
  }
  tb.innerHTML = list
    .map((s) => {
      let pill = `<span class="pill pill-off">${esc(t("offline"))}</span>`;
      if (s.online) pill = `<span class="pill pill-ok">${esc(t("online"))}</span>`;
      else if (s.last_seen_ago_sec < 0) pill = `<span class="pill pill-warn">${esc(t("waiting"))}</span>`;

      const apiText = s.panel_version
        ? `${esc(s.panel_version)} · ${s.xray_api_ok ? "✅" : "⚠️"}`
        : s.server_type === "iran-node"
        ? "Enforcer"
        : "-";

      const ovs = [];
      if (s.default_limit_ip > 0) ovs.push(`Limit:${s.default_limit_ip}`);
      if (s.ban_minutes > 0) ovs.push(`Ban:${s.ban_minutes}m`);
      if (s.scan_interval_sec > 0) ovs.push(`Scan:${s.scan_interval_sec}s`);

      return `
      <tr>
        <td>${pill}</td>
        <td><b>${esc(s.agent_name)}</b><div style="font-size:11px;color:var(--muted)"><code>${esc(s.agent_id)}</code></div></td>
        <td><div>${esc(s.server_type)}</div><div style="font-size:11px;color:var(--muted)"><code>${esc(s.target_group)}</code></div></td>
        <td>${apiText}</td>
        <td>${s.online_users} / <span class="text-red">${s.active_bans}</span></td>
        <td>${ovs.length ? ovs.map((x) => `<code>${esc(x)}</code>`).join(" ") : "-"}</td>
        <td style="white-space:nowrap">
          <button class="btn btn-ghost btn-xs" onclick='openEditServer(${JSON.stringify(s).replace(/'/g, "&#39;")})'>${esc(t("edit"))}</button>
          <button class="btn btn-danger-ghost btn-xs" onclick="deleteServer('${esc(s.agent_id)}')">${esc(t("delete"))}</button>
        </td>
      </tr>`;
    })
    .join("");
}

async function loadBansAndWhitelist() {
  const [bd, wd, ed] = await Promise.all([api("bans"), api("whitelist"), api("exemptions")]);
  const bans = bd.bans || [];
  const tb = $("bans-tbody");
  if (!bans.length) {
    tb.innerHTML = `<tr><td colspan="5" class="empty-cell">${esc(t("empty_bans"))}</td></tr>`;
  } else {
    tb.innerHTML = bans
      .map(
        (b) => `
      <tr>
        <td><code>${esc(b.ip)}</code></td>
        <td>${esc(b.panel_name)}</td>
        <td><code>${esc(b.email)}</code></td>
        <td><span class="pill pill-off">${fmtCountdown(b.remaining_sec)}</span></td>
        <td><button class="btn btn-ghost btn-xs" onclick="unbanIP('${esc(b.ip)}')">${esc(t("unban"))}</button></td>
      </tr>`
      )
      .join("");
  }

  const manual = wd.manual || [];
  $("wl-manual-list").innerHTML = manual.length
    ? manual
        .map(
          (ip) =>
            `<span class="chip"><code>${esc(ip)}</code><button type="button" onclick="removeWL('${esc(ip)}')">×</button></span>`
        )
        .join("")
    : `<span class="pill pill-muted">—</span>`;

  const auto = wd.auto_protected || [];
  $("wl-auto-list").innerHTML = auto.length
    ? auto.map((ip) => `<span class="chip"><code>${esc(ip)}</code></span>`).join("")
    : `<span class="pill pill-muted">—</span>`;

  const exList = (ed && ed.exemptions) || [];
  $("exempt-list").innerHTML = exList.length
    ? exList
        .map((ex) => {
          const label = ex.email || ex.uid || ex.key;
          return `<span class="chip"><code>${esc(label)}</code> <span style="opacity:.75;font-size:11px">⏳ ${fmtCountdown(ex.remaining_sec || 0)}</span><button type="button" onclick="removeExempt('${esc(ex.key)}')">×</button></span>`;
        })
        .join("")
    : `<span class="pill pill-muted">—</span>`;
}

async function loadSettings() {
  const d = await api("settings");
  $("set-bot-token").value = d.bot_token || "";
  $("set-admin-ids").value = d.admin_chat_ids || "";
  $("set-alert-title").value = d.alert_title || "محدودیت کاربر";
  $("set-bot-proxy").value = d.bot_proxy_url || "";
  $("set-ban-mins").value = d.ban_minutes || 10;
  const mins = Math.max(0.5, Math.round(((d.scan_interval_sec || 60) / 60) * 10) / 10);
  $("set-scan-min").value = mins;
  $("set-def-limit").value = d.default_limit_ip || 0;
  $("set-strategy").value = d.selection_strategy || "ban_newest";
  $("set-confirm-rounds").value = String(d.confirm_rounds || 2);
  $("set-web-user").value = d.web_username || "admin";
  $("set-web-pass").value = "";
}

// Actions exposed to inline onclick handlers
window.unbanEvent = async (evID) => {
  await api("bans/unban", { method: "POST", body: JSON.stringify({ event_id: evID }) });
  toast(t("unban_ok"));
  loadCurrentTab();
};

window.unbanIP = async (ip) => {
  await api("bans/unban", { method: "POST", body: JSON.stringify({ ip }) });
  toast(t("unban_ok"));
  loadCurrentTab();
};

window.removeWL = async (ip) => {
  await api("whitelist", { method: "POST", body: JSON.stringify({ action: "remove", ip }) });
  toast(t("saved_ok"));
  loadBansAndWhitelist();
};

window.removeExempt = async (key) => {
  await api("exemptions", { method: "POST", body: JSON.stringify({ action: "remove", key }) });
  toast(t("saved_ok"));
  loadBansAndWhitelist();
};

window.openEditServer = (s) => {
  $("esrv-id").value = s.agent_id;
  $("esrv-name").value = s.agent_name || "";
  $("esrv-limit").value = s.default_limit_ip || 0;
  $("esrv-ban").value = s.ban_minutes || 0;
  $("esrv-scan").value = s.scan_interval_sec || 0;
  $("modal-edit-server").classList.remove("hidden");
};

window.deleteServer = async (id) => {
  if (!confirm("Delete " + id + "?")) return;
  await api("servers/" + encodeURIComponent(id), { method: "DELETE" });
  toast(t("saved_ok"));
  loadServers();
};

// Event Wiring
document.addEventListener("DOMContentLoaded", async () => {
  applyLang();

  $("login-lang-btn").onclick = toggleLang;
  $("lang-btn").onclick = toggleLang;
  $("refresh-btn").onclick = loadCurrentTab;

  document.querySelectorAll(".nav-item").forEach((b) => {
    b.onclick = () => switchTab(b.dataset.tab);
  });

  $("toggle-secret-btn").onclick = () => {
    secretVisible = !secretVisible;
    const secEl = $("ov-secret");
    secEl.textContent = secretVisible ? secEl.dataset.raw : "••••••••••••••••";
    $("toggle-secret-btn").textContent = secretVisible ? t("hide") : t("show");
  };

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.onclick = async () => {
      const target = $(btn.dataset.copy);
      const val = target.dataset.raw || target.textContent;
      try {
        await navigator.clipboard.writeText(val);
        toast(t("copied"));
      } catch {
        toast(val);
      }
    };
  });

  $("login-form").onsubmit = async (e) => {
    e.preventDefault();
    $("login-err").classList.add("hidden");
    try {
      await api("auth/login", {
        method: "POST",
        body: JSON.stringify({ username: $("login-user").value, password: $("login-pass").value }),
      });
      showApp();
    } catch (err) {
      $("login-err").textContent = err.message;
      $("login-err").classList.remove("hidden");
    }
  };

  $("logout-btn").onclick = async () => {
    await api("auth/logout", { method: "POST" }).catch(() => {});
    showLogin();
  };

  const doUnbanAll = async () => {
    await api("bans/unban", { method: "POST", body: JSON.stringify({ all: true }) });
    toast(t("unban_ok"));
    loadCurrentTab();
  };
  $("unban-all-btn").onclick = doUnbanAll;
  $("ov-unban-all-btn").onclick = doUnbanAll;

  $("reset-system-btn").onclick = async () => {
    if (!confirm(t("reset_confirm"))) return;
    try {
      await api("reset", { method: "POST" });
      toast(t("reset_ok"));
      loadCurrentTab();
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("ov-unban-form").onsubmit = async (e) => {
    e.preventDefault();
    const ip = $("ov-unban-ip").value.trim();
    if (!ip) return;
    try {
      await api("bans/unban", { method: "POST", body: JSON.stringify({ ip }) });
      $("ov-unban-ip").value = "";
      toast(t("unban_ok"));
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("bans-quick-unban-form").onsubmit = async (e) => {
    e.preventDefault();
    const ip = $("bans-unban-ip").value.trim();
    if (!ip) return;
    try {
      await api("bans/unban", { method: "POST", body: JSON.stringify({ ip }) });
      $("bans-unban-ip").value = "";
      toast(t("unban_ok"));
      loadBansAndWhitelist();
    } catch (err) {
      toast(err.message, true);
    }
  };

  document.querySelectorAll(".preset-scan").forEach((btn) => {
    btn.onclick = () => { $("set-scan-min").value = btn.dataset.val; };
  });
  document.querySelectorAll(".preset-ban").forEach((btn) => {
    btn.onclick = () => { $("set-ban-mins").value = btn.dataset.val; };
  });
  document.querySelectorAll(".preset-exempt").forEach((btn) => {
    btn.onclick = () => { $("exempt-mins-input").value = btn.dataset.val; };
  });

  $("exempt-add-form").onsubmit = async (e) => {
    e.preventDefault();
    const key = $("exempt-key-input").value.trim();
    const mins = parseInt($("exempt-mins-input").value, 10) || 10;
    if (!key) return;
    try {
      await api("exemptions", {
        method: "POST",
        body: JSON.stringify({ action: "add", key, email: key, uid: key, minutes: mins, reason: "Web Panel" }),
      });
      $("exempt-key-input").value = "";
      toast(t("exempt_ok"));
      loadBansAndWhitelist();
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("manual-ban-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("bans/manual", {
        method: "POST",
        body: JSON.stringify({
          ip: $("mban-ip").value,
          target_group: $("mban-group").value,
          minutes: parseInt($("mban-mins").value, 10) || 10,
          reason: $("mban-reason").value,
        }),
      });
      $("mban-ip").value = "";
      toast(t("saved_ok"));
      loadBansAndWhitelist();
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("wl-add-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("whitelist", {
        method: "POST",
        body: JSON.stringify({ action: "add", ip: $("wl-ip-input").value }),
      });
      $("wl-ip-input").value = "";
      toast(t("saved_ok"));
      loadBansAndWhitelist();
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("settings-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const scanMins = parseFloat($("set-scan-min").value) || 1;
      const scanSec = Math.max(5, Math.min(3600, Math.round(scanMins * 60)));
      await api("settings", {
        method: "PUT",
        body: JSON.stringify({
          bot_token: $("set-bot-token").value,
          admin_chat_ids: $("set-admin-ids").value,
          alert_title: $("set-alert-title").value,
          bot_proxy_url: $("set-bot-proxy").value,
          ban_minutes: parseInt($("set-ban-mins").value, 10) || 10,
          scan_interval_sec: scanSec,
          confirm_rounds: parseInt($("set-confirm-rounds").value, 10) || 2,
          default_limit_ip: parseInt($("set-def-limit").value, 10) || 0,
          selection_strategy: $("set-strategy").value,
          web_username: $("set-web-user").value,
          web_new_password: $("set-web-pass").value,
        }),
      });
      $("set-web-pass").value = "";
      toast(t("saved_ok"));
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("test-bot-btn").onclick = async () => {
    try {
      const r = await api("bot/test", { method: "POST" });
      toast(t("bot_ok") + r.bot_username);
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Modals
  $("open-add-server-btn").onclick = () => {
    $("add-srv-name").value = "";
    $("add-srv-notes").value = "";
    $("add-srv-result").classList.add("hidden");
    $("modal-add-server").classList.remove("hidden");
  };

  document.querySelectorAll(".close-modal").forEach((b) => {
    b.onclick = () => b.closest(".modal").classList.add("hidden");
  });

  $("add-server-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("servers", {
        method: "POST",
        body: JSON.stringify({
          agent_name: $("add-srv-name").value,
          server_type: $("add-srv-type").value,
          notes: $("add-srv-notes").value,
        }),
      });
      const menuPath =
        r.server.server_type === "iran-node"
          ? "1. Install -> 2. New Version -> 2. Iran Node"
          : "1. Install -> 1. Outbound -> 2. Connect to Central Hub";
      $("add-srv-cmd").textContent =
        `bash <(curl -Ls https://raw.githubusercontent.com/similook/iplimit-guard/main/scripts/install.sh)\n\n` +
        `Menu Path:    ${menuPath}\n` +
        `Server Name:  ${r.server.agent_name}\n` +
        `Hub URL:      ${r.hub_url}\n` +
        `Secret Token: ${r.secret_token}`;
      $("add-srv-result").classList.remove("hidden");
      loadServers();
    } catch (err) {
      toast(err.message, true);
    }
  };

  $("edit-server-form").onsubmit = async (e) => {
    e.preventDefault();
    const id = $("esrv-id").value;
    try {
      await api("servers/" + encodeURIComponent(id), {
        method: "PUT",
        body: JSON.stringify({
          agent_name: $("esrv-name").value,
          default_limit_ip: parseInt($("esrv-limit").value, 10) || 0,
          ban_minutes: parseInt($("esrv-ban").value, 10) || 0,
          scan_interval_sec: parseInt($("esrv-scan").value, 10) || 0,
        }),
      });
      $("modal-edit-server").classList.add("hidden");
      toast(t("saved_ok"));
      loadServers();
    } catch (err) {
      toast(err.message, true);
    }
  };

  // Check initial auth session
  try {
    await api("auth/me");
    showApp();
  } catch {
    showLogin();
  }
});
