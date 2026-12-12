package bot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"iplimit-guard/internal/config"
	"iplimit-guard/internal/hub"
	"iplimit-guard/internal/models"
)

// Bot manages the Central Multi-Panel Persian Telegram Bot.
type Bot struct {
	mu         sync.RWMutex
	token      string
	admins     map[int64]struct{}
	adminSlice []int64
	hubSrv     *hub.Server
	state      *config.RuntimeState
	httpPoll   *http.Client
	httpSend   *http.Client
	onUnban    func(ips []string, all bool) // Local engine cleanup hook if Hub runs a local panel too
}

func NewBot(token string, adminIDs []int64, proxyURL string, hubSrv *hub.Server, state *config.RuntimeState) (*Bot, error) {
	pollCli, err := hub.BuildHTTPClient(proxyURL, 40*time.Second)
	if err != nil {
		return nil, err
	}
	sendCli, err := hub.BuildHTTPClient(proxyURL, 15*time.Second)
	if err != nil {
		return nil, err
	}
	admMap := make(map[int64]struct{}, len(adminIDs))
	for _, id := range adminIDs {
		if id != 0 {
			admMap[id] = struct{}{}
		}
	}
	return &Bot{
		token:      strings.TrimSpace(token),
		admins:     admMap,
		adminSlice: adminIDs,
		hubSrv:     hubSrv,
		state:      state,
		httpPoll:   pollCli,
		httpSend:   sendCli,
	}, nil
}

func (b *Bot) SetLocalUnbanHook(fn func(ips []string, all bool)) {
	b.mu.Lock()
	b.onUnban = fn
	b.mu.Unlock()
}

// UpdateCredentials hot-reloads Bot Token, Admin Chat IDs, and Proxy URL live from the Web Panel.
func (b *Bot) UpdateCredentials(token string, adminIDs []int64, proxyURL string) error {
	pollCli, err := hub.BuildHTTPClient(proxyURL, 40*time.Second)
	if err != nil {
		return err
	}
	sendCli, err := hub.BuildHTTPClient(proxyURL, 15*time.Second)
	if err != nil {
		return err
	}
	admMap := make(map[int64]struct{}, len(adminIDs))
	for _, id := range adminIDs {
		if id != 0 {
			admMap[id] = struct{}{}
		}
	}
	b.mu.Lock()
	b.token = strings.TrimSpace(token)
	b.admins = admMap
	b.adminSlice = append([]int64{}, adminIDs...)
	b.httpPoll = pollCli
	b.httpSend = sendCli
	b.mu.Unlock()
	return nil
}

// SendTestMessage verifies connection and sends a Persian/English confirmation message to all admins.
func (b *Bot) SendTestMessage(ctx context.Context) (string, error) {
	botUser, err := b.CheckConnection(ctx)
	if err != nil {
		return "", err
	}
	b.mu.RLock()
	admins := append([]int64{}, b.adminSlice...)
	b.mu.RUnlock()
	msg := "✅ <b>تست اتصال ربات تلگرام از پنل وب موفق بود!</b>\n🤖 ربات: <code>" + html.EscapeString(botUser) + "</code>"
	for _, id := range admins {
		_ = b.sendMessage(ctx, id, msg, nil)
	}
	return botUser, nil
}

// NotifyAdminHTML sends a short informational HTML notice (e.g. Web Panel unban sync) to all admins.
func (b *Bot) NotifyAdminHTML(htmlText string) {
	b.mu.RLock()
	tok := b.token
	admins := append([]int64{}, b.adminSlice...)
	b.mu.RUnlock()
	if tok == "" || len(admins) == 0 {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, id := range admins {
			_ = b.sendMessage(ctx, id, htmlText, nil)
		}
	}()
}

// CheckConnection verifies that the Bot can reach api.telegram.org (including over a vmess:// or vless:// link)
// and returns the bot's @username.
func (b *Bot) CheckConnection(ctx context.Context) (string, error) {
	b.mu.RLock()
	tok := b.token
	cli := b.httpSend
	b.mu.RUnlock()

	if tok == "" {
		return "", fmt.Errorf("bot_token is empty")
	}
	u := fmt.Sprintf("https://api.telegram.org/bot%s/getMe", tok)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return "", fmt.Errorf("telegram getMe HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		OK     bool `json:"ok"`
		Result struct {
			Username string `json:"username"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	return "@" + parsed.Result.Username, nil
}

type tgUpdateResponse struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message,omitempty"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Chat      tgChat `json:"chat"`
	From      tgUser `json:"from"`
	Text      string `json:"text"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

type tgUser struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message,omitempty"`
	Data    string     `json:"data"`
}

type inlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type inlineMarkup struct {
	InlineKeyboard [][]inlineButton `json:"inline_keyboard"`
}

// Run starts Telegram getUpdates Long-Polling (waits cleanly if token is configured later via Web Panel).
func (b *Bot) Run(ctx context.Context) {
	log.Printf("[TelegramBot] Bot loop started (ready for alerts & commands)")

	var offset int64 = 0
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		b.mu.RLock()
		hasToken := b.token != ""
		b.mu.RUnlock()
		if !hasToken {
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}

		updates, err := b.getUpdates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[TelegramBot] getUpdates error (retrying in 4s): %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(4 * time.Second):
			}
			continue
		}

		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			b.handleUpdate(ctx, upd)
		}
	}
}

// NotifyViolation sends a rich Persian violation report to all configured AdminChatIDs.
func (b *Bot) NotifyViolation(ev models.ViolationEvent) {
	b.mu.RLock()
	tok := b.token
	admins := append([]int64{}, b.adminSlice...)
	b.mu.RUnlock()

	if tok == "" || len(admins) == 0 {
		return
	}

	uidDisplay := ev.UID
	if uidDisplay == "" {
		uidDisplay = "—"
	}

	var allowedBuf strings.Builder
	if len(ev.AllowedIPs) == 0 {
		allowedBuf.WriteString("• —\n")
	} else {
		for _, ip := range ev.AllowedIPs {
			fmt.Fprintf(&allowedBuf, "• <code>%s</code>\n", html.EscapeString(ip))
		}
	}

	var bannedBuf strings.Builder
	for _, ip := range ev.BannedIPs {
		fmt.Fprintf(&bannedBuf, "• <code>%s</code>\n", html.EscapeString(ip))
	}

	title := "محدودیت کاربر"
	if b.state != nil {
		if custom := strings.TrimSpace(b.state.Get().AlertTitle); custom != "" {
			title = custom
		}
	}

	text := fmt.Sprintf(
		"🚨 <b>گزارش تخلف %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━\n"+
			"🖥 <b>پنل:</b> %s\n"+
			"👤 <b>نام کانفیگ:</b> <code>%s</code>\n"+
			"🆔 <b>شناسه (UID):</b>\n<code>%s</code>\n"+
			"📊 <b>سقف مجاز:</b> %d کاربر | <b>متصل:</b> %d کاربر\n"+
			"⚠️ <b>تعداد غیرمجاز:</b> <b>%d</b>\n\n"+
			"✅ <b>آی‌پی مجاز (متصل ماند):</b>\n%s\n"+
			"🚫 <b>آی‌پی‌های مسدودشده:</b>\n%s\n"+
			"⏱ <b>مدت مسدودی:</b> %d دقیقه\n"+
			"🔄 <i>پس از اتمام زمان، خودکار ریست و مجدداً تست می‌شود.</i>",
		html.EscapeString(title),
		html.EscapeString(ev.PanelName),
		html.EscapeString(ev.Email),
		html.EscapeString(uidDisplay),
		ev.LimitIP,
		ev.TotalLiveIPs,
		len(ev.BannedIPs),
		allowedBuf.String(),
		bannedBuf.String(),
		ev.BanMinutes,
	)

	markup := &inlineMarkup{
		InlineKeyboard: [][]inlineButton{
			{
				{Text: "🔓 آزادسازی فوری این آی‌پی‌ها", CallbackData: "unban_ev:" + ev.EventID},
			},
			{
				{Text: "📋 لیست مسدودی‌ها", CallbackData: "menu:bans"},
				{Text: "📡 وضعیت سرورها", CallbackData: "menu:status"},
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	for _, chatID := range admins {
		_ = b.sendMessage(ctx, chatID, text, markup)
	}
}

func (b *Bot) isAuthorized(chatID, userID int64) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if _, ok := b.admins[chatID]; ok {
		return true
	}
	if _, ok := b.admins[userID]; ok {
		return true
	}
	return false
}

func (b *Bot) handleUpdate(ctx context.Context, upd tgUpdate) {
	if upd.Message != nil {
		msg := upd.Message
		if !b.isAuthorized(msg.Chat.ID, msg.From.ID) {
			log.Printf("[TelegramBot] Ignored message from unauthorized chat_id=%d user_id=%d (@%s)", msg.Chat.ID, msg.From.ID, msg.From.Username)
			return
		}
		b.handleCommand(ctx, msg.Chat.ID, strings.TrimSpace(msg.Text))
		return
	}

	if upd.CallbackQuery != nil {
		cq := upd.CallbackQuery
		var chatID int64
		if cq.Message != nil {
			chatID = cq.Message.Chat.ID
		}
		if !b.isAuthorized(chatID, cq.From.ID) {
			_ = b.answerCallback(ctx, cq.ID, "⛔️ دسترسی غیرمجاز")
			return
		}
		b.handleCallback(ctx, chatID, cq)
	}
}

func (b *Bot) handleCommand(ctx context.Context, chatID int64, text string) {
	if text == "" {
		return
	}
	parts := strings.Fields(text)
	cmd := strings.ToLower(strings.Split(parts[0], "@")[0])

	switch cmd {
	case "/start", "/menu", "/help":
		b.sendMainMenu(ctx, chatID)

	case "/status":
		b.sendStatusReport(ctx, chatID)

	case "/bans":
		b.sendBansReport(ctx, chatID)

	case "/unban":
		if len(parts) < 2 {
			_ = b.sendMessage(ctx, chatID, "💡 فرمت دستور:\n<code>/unban 5.200.10.20</code>\nیا برای آزادسازی همه:\n<code>/unban all</code>", nil)
			return
		}
		target := strings.TrimSpace(parts[1])
		if strings.EqualFold(target, "all") {
			count := b.hubSrv.UnbanAll()
			if b.onUnban != nil {
				b.onUnban(nil, true)
			}
			_ = b.sendMessage(ctx, chatID, fmt.Sprintf("✅ تمام آی‌پی‌های مسدود (%d مورد) روی همه سرورها آزاد شدند.", count), b.backMarkup())
			return
		}
		b.hubSrv.UnbanIP(target)
		if b.onUnban != nil {
			b.onUnban([]string{target}, false)
		}
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("✅ فرمان آزادسازی آی‌پی <code>%s</code> به سرورها ارسال شد.", html.EscapeString(target)), b.backMarkup())

	case "/setban":
		if len(parts) < 2 {
			_ = b.sendMessage(ctx, chatID, "💡 فرمت دستور (به دقیقه):\n<code>/setban 10</code>", nil)
			return
		}
		mins, err := strconv.Atoi(parts[1])
		if err != nil || mins < 1 || mins > 10080 {
			_ = b.sendMessage(ctx, chatID, "❌ لطفاً عددی بین 1 تا 10080 دقیقه وارد کنید.", nil)
			return
		}
		_ = b.state.SetBanMinutes(mins)
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("✅ مدت مسدودی روی همه پنل‌ها به <b>%d دقیقه</b> تغییر یافت.", mins), b.backMarkup())

	case "/setlimit":
		if len(parts) < 3 {
			_ = b.sendMessage(ctx, chatID, "💡 تنظیم سقف پیش‌فرض برای پنلی که روی کانفیگ‌هایش عدد صفر خورده:\n<code>/setlimit panel_id 2</code>\n(برای غیرفعال کردن سقف پیش‌فرض عدد <code>0</code> بدهید تا فقط کانفیگ‌های دارای لیمیت در سنایی چک شوند)", nil)
			return
		}
		panelID := parts[1]
		lim, err := strconv.Atoi(parts[2])
		if err != nil || lim < 0 || lim > 100 {
			_ = b.sendMessage(ctx, chatID, "❌ عدد سقف مجاز نامعتبر است.", nil)
			return
		}
		_ = b.state.SetPanelDefaultLimit(panelID, lim)
		if lim == 0 {
			_ = b.sendMessage(ctx, chatID, fmt.Sprintf("✅ سقف پیش‌فرض پنل <code>%s</code> برداشته شد (فقط عدد داخل خود پنل سنایی ملاک است).", html.EscapeString(panelID)), b.backMarkup())
		} else {
			_ = b.sendMessage(ctx, chatID, fmt.Sprintf("✅ سقف پیش‌فرض پنل <code>%s</code> روی <b>%d آی‌پی</b> تنظیم شد.", html.EscapeString(panelID), lim), b.backMarkup())
		}

	case "/wl_add":
		if len(parts) < 2 {
			_ = b.sendMessage(ctx, chatID, "💡 افزودن آی‌پی یا رنج به لیست سفید:\n<code>/wl_add 1.2.3.4</code>", nil)
			return
		}
		ip := strings.TrimSpace(parts[1])
		_ = b.state.AddWhitelist(ip)
		b.hubSrv.PublishCommand(models.EnforcerCommand{
			Action:      "sync_whitelist",
			IPs:         []string{ip},
			TargetGroup: "*",
		})
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("🛡 آی‌پی <code>%s</code> به لیست سفید سراسری اضافه شد و هرگز مسدود نخواهد شد.", html.EscapeString(ip)), b.backMarkup())

	case "/wl_del":
		if len(parts) < 2 {
			_ = b.sendMessage(ctx, chatID, "💡 حذف آی‌پی از لیست سفید دستی:\n<code>/wl_del 1.2.3.4</code>", nil)
			return
		}
		ip := strings.TrimSpace(parts[1])
		_ = b.state.RemoveWhitelist(ip)
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("🗑 آی‌پی <code>%s</code> از لیست سفید دستی حذف شد.", html.EscapeString(ip)), b.backMarkup())

	case "/exempt":
		if len(parts) < 2 {
			_ = b.sendMessage(ctx, chatID, "💡 معافیت موقت یک کانفیگ برای تست (پیش‌فرض ۱۰ دقیقه):\n<code>/exempt نام_کانفیگ 10</code>\nیا با UUID:\n<code>/exempt UUID 10</code>", nil)
			return
		}
		target := strings.TrimSpace(parts[1])
		mins := 10
		if len(parts) >= 3 {
			if m, err := strconv.Atoi(parts[2]); err == nil && m >= 1 && m <= 1440 {
				mins = m
			}
		}
		_, unbanned, err := b.hubSrv.AddClientExemption(target, target, "Telegram Bot", mins)
		if err != nil {
			_ = b.sendMessage(ctx, chatID, "❌ خطا: "+html.EscapeString(err.Error()), b.backMarkup())
			return
		}
		if len(unbanned) > 0 && b.onUnban != nil {
			b.onUnban(unbanned, false)
		}
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("🛡 کانفیگ <code>%s</code> به مدت <b>%d دقیقه</b> از محدودیت کاربر معاف شد.\n✅ با خیال راحت تست کنید؛ پس از %d دقیقه خودکار مجدد فعال می‌شود.", html.EscapeString(target), mins, mins), b.backMarkup())

	case "/unexempt":
		if len(parts) < 2 {
			_ = b.sendMessage(ctx, chatID, "💡 لغو معافیت موقت کانفیگ:\n<code>/unexempt نام_کانفیگ</code>", nil)
			return
		}
		target := strings.TrimSpace(parts[1])
		_ = b.hubSrv.RemoveClientExemption(target)
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("🗑 معافیت موقت کانفیگ <code>%s</code> لغو شد.", html.EscapeString(target)), b.backMarkup())

	default:
		b.sendMainMenu(ctx, chatID)
	}
}

func (b *Bot) handleCallback(ctx context.Context, chatID int64, cq *tgCallbackQuery) {
	data := cq.Data

	switch {
	case data == "menu:main":
		_ = b.answerCallback(ctx, cq.ID, "")
		b.sendMainMenu(ctx, chatID)

	case data == "menu:status":
		_ = b.answerCallback(ctx, cq.ID, "در حال دریافت وضعیت...")
		b.sendStatusReport(ctx, chatID)

	case data == "menu:bans":
		_ = b.answerCallback(ctx, cq.ID, "در حال دریافت لیست...")
		b.sendBansReport(ctx, chatID)

	case data == "menu:bantime":
		_ = b.answerCallback(ctx, cq.ID, "")
		cur := b.state.Get().BanMinutes
		text := fmt.Sprintf("⏱ <b>تنظیم مدت زمان مسدودی</b>\n\nزمان فعلی: <b>%d دقیقه</b>\nیکی از زمان‌های زیر را انتخاب کنید یا دستور <code>/setban دقیقه</code> بفرستید:", cur)
		markup := &inlineMarkup{
			InlineKeyboard: [][]inlineButton{
				{
					{Text: "5 دقیقه", CallbackData: "setban:5"},
					{Text: "10 دقیقه", CallbackData: "setban:10"},
					{Text: "15 دقیقه", CallbackData: "setban:15"},
				},
				{
					{Text: "30 دقیقه", CallbackData: "setban:30"},
					{Text: "60 دقیقه", CallbackData: "setban:60"},
				},
				{
					{Text: "🔙 بازگشت به منو", CallbackData: "menu:main"},
				},
			},
		}
		_ = b.sendMessage(ctx, chatID, text, markup)

	case strings.HasPrefix(data, "setban:"):
		minsStr := strings.TrimPrefix(data, "setban:")
		if mins, err := strconv.Atoi(minsStr); err == nil && mins >= 1 {
			_ = b.state.SetBanMinutes(mins)
			_ = b.answerCallback(ctx, cq.ID, fmt.Sprintf("✅ روی %d دقیقه تنظیم شد", mins))
			_ = b.sendMessage(ctx, chatID, fmt.Sprintf("✅ مدت مسدودی تمامی پنل‌ها به <b>%d دقیقه</b> تغییر یافت.", mins), b.backMarkup())
		}

	case data == "menu:strategy":
		_ = b.answerCallback(ctx, cq.ID, "")
		st := b.state.Get().SelectionStrategy
		curLabel := "مسدودسازی آی‌پی‌های جدیدتر (حفظ نفر اول)"
		if st == "ban_oldest" {
			curLabel = "مسدودسازی آی‌پی‌های قدیمی‌تر (حفظ اتصال جدید)"
		}
		text := fmt.Sprintf("🔀 <b>سیاست انتخاب آی‌پی غیرمجاز</b>\n\nحالت فعلی:\n<b>%s</b>\n\nکدام حالت فعال باشد؟", curLabel)
		markup := &inlineMarkup{
			InlineKeyboard: [][]inlineButton{
				{{Text: "🆕 بن شدن آی‌پی‌های جدیدتر (پیشنهادی شما)", CallbackData: "setstrat:ban_newest"}},
				{{Text: "🕰 بن شدن آی‌پی‌های قدیمی‌تر", CallbackData: "setstrat:ban_oldest"}},
				{{Text: "🔙 بازگشت به منو", CallbackData: "menu:main"}},
			},
		}
		_ = b.sendMessage(ctx, chatID, text, markup)

	case strings.HasPrefix(data, "setstrat:"):
		strat := strings.TrimPrefix(data, "setstrat:")
		if strat == "ban_newest" || strat == "ban_oldest" {
			_ = b.state.SetStrategy(strat)
			_ = b.answerCallback(ctx, cq.ID, "✅ سیاست به‌روزرسانی شد")
			b.sendMainMenu(ctx, chatID)
		}

	case data == "menu:whitelist":
		_ = b.answerCallback(ctx, cq.ID, "")
		dyn := b.state.Get()
		autoProt := b.hubSrv.GetProtectedIPs()
		var sb strings.Builder
		sb.WriteString("🛡 <b>لیست سفید و محافظت تانل</b>\n━━━━━━━━━━━━━━━━━━\n")
		sb.WriteString("🔒 <b>محافظت خودکار (سرورها/تانل‌ها/کلودفلر):</b> فعال\n")
		if len(autoProt) > 0 {
			sb.WriteString("آی‌پی‌های اوت‌باند/سرور شناسایی‌شده خودکار:\n")
			limit := len(autoProt)
			if limit > 15 {
				limit = 15
			}
			for i := 0; i < limit; i++ {
				fmt.Fprintf(&sb, "• <code>%s</code>\n", html.EscapeString(autoProt[i]))
			}
			if len(autoProt) > 15 {
				fmt.Fprintf(&sb, "<i>... و %d مورد دیگر</i>\n", len(autoProt)-15)
			}
		}
		sb.WriteString("\n📝 <b>لیست سفید دستی ادمین:</b>\n")
		if len(dyn.ExtraWhitelist) == 0 {
			sb.WriteString("• <i>خالی</i>\n")
		} else {
			for _, ip := range dyn.ExtraWhitelist {
				fmt.Fprintf(&sb, "• <code>%s</code>\n", html.EscapeString(ip))
			}
		}
		sb.WriteString("\n💡 افزودن: <code>/wl_add IP</code>\n💡 حذف: <code>/wl_del IP</code>")
		_ = b.sendMessage(ctx, chatID, sb.String(), b.backMarkup())

	case data == "act:unban_all":
		count := b.hubSrv.UnbanAll()
		if b.onUnban != nil {
			b.onUnban(nil, true)
		}
		_ = b.answerCallback(ctx, cq.ID, "✅ همه آزاد شدند")
		_ = b.sendMessage(ctx, chatID, fmt.Sprintf("🔓 تمام آی‌پی‌های مسدود (%d مورد) بلافاصله آزاد شدند.", count), b.backMarkup())

	case strings.HasPrefix(data, "unban_ev:"):
		evID := strings.TrimPrefix(data, "unban_ev:")
		ips, email, panelName, ok := b.hubSrv.UnbanByEvent(evID)
		if !ok {
			_ = b.answerCallback(ctx, cq.ID, "این مورد قبلاً آزاد یا منقضی شده است.")
			return
		}
		if b.onUnban != nil {
			b.onUnban(ips, false)
		}
		_ = b.answerCallback(ctx, cq.ID, "🔓 آی‌پی‌ها آزاد شدند!")
		_ = b.sendMessage(
			ctx,
			chatID,
			fmt.Sprintf("🔓 آی‌پی‌های کاربر <code>%s</code> در پنل <b>%s</b> به صورت دستی آزاد شدند:\n<code>%s</code>",
				html.EscapeString(email),
				html.EscapeString(panelName),
				html.EscapeString(strings.Join(ips, ", ")),
			),
			b.backMarkup(),
		)
	}
}

func (b *Bot) sendMainMenu(ctx context.Context, chatID int64) {
	dyn := b.state.Get()
	bans := b.hubSrv.ListActiveBans()
	agents := b.hubSrv.ListAgents()

	stratText := "بن شدن آی‌پی‌های جدیدتر"
	if dyn.SelectionStrategy == "ban_oldest" {
		stratText = "بن شدن آی‌پی‌های قدیمی‌تر"
	}

	menuTitle := strings.TrimSpace(dyn.AlertTitle)
	if menuTitle == "" {
		menuTitle = "محدودیت کاربر"
	}

	text := fmt.Sprintf(
		"🛡 <b>پنل مدیریت مرکزی %s</b>\n"+
			"━━━━━━━━━━━━━━━━━━\n"+
			"📡 <b>سرورها و پنل‌های متصل:</b> %d سرور\n"+
			"🚫 <b>آی‌پی‌های مسدود فعلی:</b> %d آی‌پی\n"+
			"⏱ <b>مدت مسدودی:</b> %d دقیقه\n"+
			"🔀 <b>سیاست:</b> %s\n\n"+
			"از دکمه‌های زیر برای مدیریت استفاده کنید:",
		html.EscapeString(menuTitle),
		len(agents),
		len(bans),
		dyn.BanMinutes,
		stratText,
	)

	markup := &inlineMarkup{
		InlineKeyboard: [][]inlineButton{
			{
				{Text: "📡 وضعیت پنل‌ها و نودها", CallbackData: "menu:status"},
				{Text: "🚫 لیست آی‌پی‌های مسدود", CallbackData: "menu:bans"},
			},
			{
				{Text: "⏱ تغییر زمان مسدودی", CallbackData: "menu:bantime"},
				{Text: "🔀 سیاست انتخاب آی‌پی", CallbackData: "menu:strategy"},
			},
			{
				{Text: "🛡 لیست سفید و امنیت تانل", CallbackData: "menu:whitelist"},
			},
		},
	}
	_ = b.sendMessage(ctx, chatID, text, markup)
}

func (b *Bot) sendStatusReport(ctx context.Context, chatID int64) {
	agents := b.hubSrv.ListAgents()
	dyn := b.state.Get()
	now := time.Now().Unix()

	var sb strings.Builder
	sb.WriteString("📡 <b>وضعیت لحظه‌ای پنل‌ها و سرورهای تانل</b>\n━━━━━━━━━━━━━━━━━━\n")
	if len(agents) == 0 {
		sb.WriteString("<i>هنوز هیچ ایجنتی گزارش ارسال نکرده است.</i>\n")
	} else {
		for _, a := range agents {
			age := now - a.LastSeenUnix
			statusIcon := "🟢 آنلاین"
			if age > 45 {
				statusIcon = fmt.Sprintf("🔴 آفلاین (%ds قبل)", age)
			}
			defLim := dyn.PanelDefaultLimitIP[a.AgentID]
			defLimStr := "مطابق سنایی"
			if defLim > 0 {
				defLimStr = fmt.Sprintf("%d آی‌پی", defLim)
			}

			fmt.Fprintf(&sb,
				"\n🖥 <b>%s</b> (<code>%s</code>)\n"+
					"├ وضعیت: %s | نقش: <code>%s</code>\n"+
					"├ گروه تانل: <code>%s</code>\n",
				html.EscapeString(a.AgentName),
				html.EscapeString(a.AgentID),
				statusIcon,
				html.EscapeString(a.Role),
				html.EscapeString(a.TargetGroup),
			)
			if strings.Contains(a.Role, "panel") {
				apiBadge := "✅ متصل"
				if !a.XrayAPIOK {
					apiBadge = "⚠️ در انتظار"
				}
				fmt.Fprintf(&sb,
					"├ هسته/پنل: %s | Xray API: %s\n"+
						"├ کاربران آنلاین: <b>%d</b> | سقف پیش‌فرض: %s\n",
					html.EscapeString(a.PanelVersion),
					apiBadge,
					a.OnlineUsers,
					defLimStr,
				)
			}
			fmt.Fprintf(&sb, "└ مسدودی فعال: <b>%d آی‌پی</b>\n", a.ActiveBans)
		}
	}
	sb.WriteString("\n💡 <i>تنظیم سقف پیش‌فرض پنل:</i> <code>/setlimit panel_id 2</code>")

	markup := &inlineMarkup{
		InlineKeyboard: [][]inlineButton{
			{
				{Text: "🔄 بروزرسانی", CallbackData: "menu:status"},
				{Text: "🔙 منوی اصلی", CallbackData: "menu:main"},
			},
		},
	}
	_ = b.sendMessage(ctx, chatID, sb.String(), markup)
}

func (b *Bot) sendBansReport(ctx context.Context, chatID int64) {
	bans := b.hubSrv.ListActiveBans()
	now := time.Now()

	var sb strings.Builder
	sb.WriteString("🚫 <b>لیست آی‌پی‌های در حال حاضر مسدود</b>\n━━━━━━━━━━━━━━━━━━\n")
	if len(bans) == 0 {
		sb.WriteString("✅ در حال حاضر هیچ آی‌پی مسدودی وجود ندارد.")
	} else {
		limit := len(bans)
		if limit > 25 {
			limit = 25
		}
		for i := 0; i < limit; i++ {
			item := bans[i]
			rem := item.ExpiresAt.Sub(now)
			mins := int(rem.Minutes())
			secs := int(rem.Seconds()) % 60
			fmt.Fprintf(&sb,
				"• <code>%s</code> — 👤 <code>%s</code> (%s) ⏳ %d:%02d\n",
				html.EscapeString(item.IP),
				html.EscapeString(item.Email),
				html.EscapeString(item.PanelName),
				mins,
				secs,
			)
		}
		if len(bans) > 25 {
			fmt.Fprintf(&sb, "\n<i>... و %d آی‌پی دیگر</i>\n", len(bans)-25)
		}
		sb.WriteString("\n💡 آزادسازی تکی: <code>/unban IP</code>")
	}

	var rows [][]inlineButton
	if len(bans) > 0 {
		rows = append(rows, []inlineButton{
			{Text: "🔓 آزادسازی فوری همه آی‌پی‌ها", CallbackData: "act:unban_all"},
		})
	}
	rows = append(rows, []inlineButton{
		{Text: "🔄 بروزرسانی", CallbackData: "menu:bans"},
		{Text: "🔙 منوی اصلی", CallbackData: "menu:main"},
	})
	_ = b.sendMessage(ctx, chatID, sb.String(), &inlineMarkup{InlineKeyboard: rows})
}

func (b *Bot) backMarkup() *inlineMarkup {
	return &inlineMarkup{
		InlineKeyboard: [][]inlineButton{
			{{Text: "🔙 بازگشت به منوی اصلی", CallbackData: "menu:main"}},
		},
	}
}

func (b *Bot) getUpdates(ctx context.Context, offset int64) ([]tgUpdate, error) {
	b.mu.RLock()
	tok := b.token
	cli := b.httpPoll
	b.mu.RUnlock()

	u := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates?timeout=25&offset=%d", tok, offset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed tgUpdateResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed.Result, nil
}

func (b *Bot) sendMessage(ctx context.Context, chatID int64, htmlText string, markup *inlineMarkup) error {
	b.mu.RLock()
	tok := b.token
	cli := b.httpSend
	b.mu.RUnlock()
	if tok == "" {
		return nil
	}
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	body, _ := json.Marshal(payload)
	u := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", tok)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		log.Printf("[TelegramBot] sendMessage chat=%d HTTP %d: %s", chatID, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (b *Bot) answerCallback(ctx context.Context, callbackID, text string) error {
	b.mu.RLock()
	tok := b.token
	cli := b.httpSend
	b.mu.RUnlock()
	if tok == "" {
		return nil
	}
	payload := map[string]any{
		"callback_query_id": callbackID,
	}
	if text != "" {
		payload["text"] = text
	}
	body, _ := json.Marshal(payload)
	u := fmt.Sprintf("https://api.telegram.org/bot%s/answerCallbackQuery", tok)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}
