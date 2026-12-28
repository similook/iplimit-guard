package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"iplimit-guard/internal/bot"
	"iplimit-guard/internal/config"
	"iplimit-guard/internal/firewall"
	"iplimit-guard/internal/hub"
	"iplimit-guard/internal/limiter"
	"iplimit-guard/internal/models"
	xrayproxy "iplimit-guard/internal/proxy"
	"iplimit-guard/internal/sanaei"
	"iplimit-guard/internal/web"
)

const version = "2.5.0"

func main() {
	log.SetFlags(log.LstdFlags)

	if len(os.Args) < 2 {
		runDaemon([]string{})
		return
	}

	switch os.Args[1] {
	case "run":
		runDaemon(os.Args[2:])
	case "edit":
		runEdit(os.Args[2:])
	case "hash-password":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: iplimit-guard hash-password <password>")
			os.Exit(1)
		}
		fmt.Println(config.HashPassword(os.Args[2]))
	case "enable-online-stats":
		runEnableOnlineStats(os.Args[2:])
	case "check":
		runCheck(os.Args[2:])
	case "inspect":
		runInspect(os.Args[2:])
	case "uninstall":
		runUninstall(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("iplimit-guard v%s\n", version)
	default:
		// Allow passing flags directly, e.g. `iplimit-guard -config /etc/iplimit-guard/config.yaml`
		if strings.HasPrefix(os.Args[1], "-") {
			runDaemon(os.Args[1:])
		} else {
			printUsage()
			os.Exit(1)
		}
	}
}

func printUsage() {
	fmt.Printf(`iplimit-guard v%s — Lightweight Multi-Panel IP Limiter for 3x-ui (Sanaei)

Usage:
  iplimit-guard run -config /etc/iplimit-guard/config.yaml
  iplimit-guard edit -config /etc/iplimit-guard/config.yaml
  iplimit-guard check -config /etc/iplimit-guard/config.yaml
  iplimit-guard enable-online-stats -db /etc/x-ui/x-ui.db
  iplimit-guard uninstall
  iplimit-guard version
`, version)
}

func runEdit(args []string) {
	fs := flag.NewFlagSet("edit", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/iplimit-guard/config.yaml", "Path to config.yaml")
	_ = fs.Parse(args)

	if _, err := os.Stat(*cfgPath); err != nil {
		fmt.Println("[WARN] IPLimit-Guard is not installed on this server! Please install it first.")
		os.Exit(2)
	}
	changed, err := config.RunInteractiveEditor(*cfgPath)
	if err != nil {
		log.Fatalf("[ERROR] %v", err)
	}
	if changed {
		// Exit code 10 signals install.sh to restart systemd service & run health check
		os.Exit(10)
	}
}

func runUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/iplimit-guard/config.yaml", "Path to config.yaml")
	_ = fs.Parse(args)

	setV4, setV6 := "iplimit_v4", "iplimit_v6"
	if cfg, err := config.Load(*cfgPath); err == nil {
		setV4 = cfg.Enforcer.IPSetV4Name
		setV6 = cfg.Enforcer.IPSetV6Name
	}

	fmt.Println("[*] Cleaning up iptables rules and ipset tables...")
	firewall.CleanupFirewallRules(setV4, setV6)
	fmt.Println("[OK] Firewall rules and ipset tables removed.")
}

func runEnableOnlineStats(args []string) {
	fs := flag.NewFlagSet("enable-online-stats", flag.ExitOnError)
	dbPath := fs.String("db", "/etc/x-ui/x-ui.db", "Path to 3x-ui SQLite database")
	_ = fs.Parse(args)

	changed, backupPath, err := sanaei.EnableStatsUserOnline(*dbPath)
	if err != nil {
		log.Fatalf("[ERROR] Failed to update %s: %v", *dbPath, err)
	}
	if !changed {
		fmt.Println("[OK] statsUserOnline is already enabled in xrayTemplateConfig (no changes needed).")
		return
	}
	fmt.Printf("[OK] Enabled statsUserOnline=true in %s (backup saved at: %s)\n", *dbPath, backupPath)
	fmt.Println("[INFO] Please restart x-ui once (`systemctl restart x-ui`) so Xray reloads the policy.")
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/iplimit-guard/config.yaml", "Path to config.yaml")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[ERROR] Failed to read config: %v", err)
	}

	fmt.Printf("[*] Health Check: %s (%s)\n", cfg.AgentName, cfg.AgentID)
	fmt.Printf("    Roles: Hub=%v | Panel=%v | Enforcer=%v | Group=%s\n",
		cfg.Roles.Hub, cfg.Roles.Panel, cfg.Roles.Enforcer, cfg.TargetGroup)

	if cfg.Roles.Panel {
		reader := sanaei.NewDBReader(cfg.Panel.DBPath, cfg.Panel.XrayConfigPath)
		clients, apiAddr, protIPs, panelVer, dbErr := reader.LoadSnapshot()
		if dbErr != nil {
			fmt.Printf("[FAIL] Sanaei DB (%s): %v\n", cfg.Panel.DBPath, dbErr)
		} else {
			limitedCount := 0
			for _, c := range clients {
				if c.Enable && (c.LimitIP > 0 || cfg.Panel.DefaultLimitIP > 0) {
					limitedCount++
				}
			}
			fmt.Printf("[OK]   Sanaei DB (%s): %d clients total | %d with active IP limit\n",
				panelVer, len(clients), limitedCount)
			fmt.Printf("[OK]   Auto-whitelisted tunnel/outbound IPs: %v\n", protIPs)

			if cfg.Panel.XrayAPIServer != "" {
				apiAddr = cfg.Panel.XrayAPIServer
			}
			xcli := sanaei.NewXrayStatsClient()
			defer xcli.Close()
			online, xErr := xcli.GetOnlineUserIPs(context.Background(), apiAddr)
			if xErr != nil {
				fmt.Printf("[WARN] Xray API (%s): %v\n", apiAddr, xErr)
				fmt.Println("       (On 3x-ui v2.8/v2.9 run `iplimit-guard enable-online-stats` then `systemctl restart x-ui`)")
			} else {
				fmt.Printf("[OK]   Xray API (%s): connected (%d users currently online)\n", apiAddr, len(online))
			}
			if nodeObs := reader.ReadNodeClientIPs(); len(nodeObs) > 0 {
				liveNodeUsers := countFreshUsers(nodeObs, time.Now().Unix(), 60)
				fmt.Printf("[OK]   Remote 3x-ui Nodes (node_client_ips): %d users tracked (%d active now)\n", len(nodeObs), liveNodeUsers)
			}
		}
	}

	if cfg.Roles.Hub && strings.TrimSpace(cfg.Hub.BotToken) != "" {
		tb, bErr := bot.NewBot(cfg.Hub.BotToken, cfg.Hub.AdminChatIDs, cfg.Hub.BotProxyURL, nil, nil)
		if bErr != nil {
			fmt.Printf("[FAIL] Telegram client setup (check proxy/config link): %v\n", bErr)
		} else {
			tCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			botUser, gErr := tb.CheckConnection(tCtx)
			cancel()
			if gErr != nil {
				fmt.Printf("[FAIL] Telegram connection: %v\n", gErr)
			} else {
				fmt.Printf("[OK]   Telegram Bot connected: %s\n", botUser)
			}
		}
	}

	if !cfg.Roles.Hub && cfg.HubConn.HubURL != "" {
		cli, cErr := hub.NewClient(cfg.HubConn.HubURL, cfg.HubConn.SecretToken, cfg.HubConn.ProxyURL, cfg.TargetGroup)
		if cErr != nil {
			fmt.Printf("[FAIL] Hub client setup: %v\n", cErr)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			_, hbErr := cli.SendHeartbeat(ctx, models.AgentHeartbeat{
				AgentID:     cfg.AgentID,
				AgentName:   cfg.AgentName,
				Role:        describeRoles(cfg.Roles),
				TargetGroup: cfg.TargetGroup,
			})
			if hbErr != nil {
				fmt.Printf("[FAIL] Central Hub (%s): %v\n", cfg.HubConn.HubURL, hbErr)
			} else {
				fmt.Printf("[OK]   Central Hub (%s): connected & authenticated\n", cfg.HubConn.HubURL)
			}
		}
	}
}

func runInspect(args []string) {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/iplimit-guard/config.yaml", "Path to config.yaml")
	_ = fs.Parse(args)
	query := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if query == "" {
		fmt.Println("Usage: iplimit-guard inspect [-config /etc/iplimit-guard/config.yaml] <email_or_subid>")
		os.Exit(1)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[ERROR] Failed to read config: %v", err)
	}
	reader := sanaei.NewDBReader(cfg.Panel.DBPath, cfg.Panel.XrayConfigPath)
	clients, apiAddr, protIPs, panelVer, err := reader.LoadSnapshot()
	if err != nil {
		log.Fatalf("[ERROR] DB read failed: %v", err)
	}
	if cfg.Panel.XrayAPIServer != "" {
		apiAddr = cfg.Panel.XrayAPIServer
	}
	xcli := sanaei.NewXrayStatsClient()
	defer xcli.Close()
	localObs, xErr := xcli.GetOnlineUserIPs(context.Background(), apiAddr)
	nodeObs := reader.ReadNodeClientIPs()
	allow := limiter.NewAllowlist(append(append([]string{}, cfg.Enforcer.ProtectedIPs...), protIPs...)...)

	qLow := strings.ToLower(query)
	now := time.Now().Unix()
	fmt.Printf("[*] Inspect %q on %s (%s)\n", query, cfg.AgentName, panelVer)
	if xErr != nil {
		fmt.Printf("[WARN] Local Xray API (%s): %v\n", apiAddr, xErr)
	}
	matched := 0
	for em, cl := range clients {
		if !strings.Contains(strings.ToLower(em), qLow) &&
			!strings.Contains(strings.ToLower(cl.SubID), qLow) &&
			!strings.Contains(strings.ToLower(cl.UID), qLow) {
			continue
		}
		matched++
		fmt.Printf("\nClient: %q | UID=%s | SubID=%q | LimitIP=%d | Enable=%v\n",
			cl.Email, cl.UID, cl.SubID, cl.LimitIP, cl.Enable)
		if lips := localObs[em]; len(lips) > 0 {
			for ip, ts := range lips {
				wl := ""
				if allow.Contains(ip) {
					wl = " [WHITELISTED]"
				}
				fmt.Printf("  [Local Xray] %s (age=%ds)%s\n", ip, now-ts, wl)
			}
		} else {
			fmt.Println("  [Local Xray] (none)")
		}
		if nips := nodeObs[em]; len(nips) > 0 {
			for ip, ts := range nips {
				wl := ""
				if allow.Contains(ip) {
					wl = " [WHITELISTED]"
				}
				fmt.Printf("  [Node DB]    %s (age=%ds)%s\n", ip, now-ts, wl)
			}
		} else {
			fmt.Println("  [Node DB]    (none)")
		}
	}
	if matched == 0 {
		fmt.Printf("No clients matched %q in %s\n", query, cfg.Panel.DBPath)
	}
}

func runDaemon(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/iplimit-guard/config.yaml", "Path to config.yaml")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[FATAL] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Collect automatic protected IPs & exempt ports (Hub host/port, ListenAddr port, configured ProtectedIPs)
	initialProtected := append([]string{}, cfg.Enforcer.ProtectedIPs...)
	exemptPorts := append([]int{}, cfg.Enforcer.ExemptPorts...)

	if port := extractPort(cfg.Hub.ListenAddr); port > 0 {
		exemptPorts = append(exemptPorts, port)
	}
	if cfg.Web.Enabled {
		if port := extractPort(cfg.Web.ListenAddr); port > 0 {
			exemptPorts = append(exemptPorts, port)
		}
	}
	if host, port := extractURLHostPort(cfg.HubConn.HubURL); host != "" {
		if ip := net.ParseIP(host); ip != nil {
			initialProtected = append(initialProtected, ip.String())
		} else if addrs, rErr := net.LookupHost(host); rErr == nil {
			initialProtected = append(initialProtected, addrs...)
		}
		if port > 0 {
			exemptPorts = append(exemptPorts, port)
		}
	}
	for _, pLink := range []string{cfg.Hub.BotProxyURL, cfg.HubConn.ProxyURL} {
		if pHost := xrayproxy.ExtractServerHost(pLink); pHost != "" {
			if ip := net.ParseIP(pHost); ip != nil {
				initialProtected = append(initialProtected, ip.String())
			} else if addrs, rErr := net.LookupHost(pHost); rErr == nil {
				initialProtected = append(initialProtected, addrs...)
			}
		}
	}

	state := config.NewRuntimeState(
		cfg.StateFile,
		cfg.Panel.BanMinutes,
		cfg.Panel.SelectionStrategy,
		initialProtected,
	)

	var enforcer *firewall.IPSetEnforcer
	if cfg.Roles.Enforcer {
		enforcer = firewall.NewIPSetEnforcer(
			cfg.Enforcer.IPSetV4Name,
			cfg.Enforcer.IPSetV6Name,
			exemptPorts,
			initialProtected,
			cfg.Enforcer.KillSockets,
			cfg.Enforcer.DryRun,
		)
		if err := enforcer.Setup(); err != nil {
			log.Fatalf("[FATAL] Enforcer setup failed: %v", err)
		}
		// Periodic self-healing check (every 60s) in case iptables/ufw was reloaded externally
		go func() {
			t := time.NewTicker(60 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if sErr := enforcer.Setup(); sErr != nil {
						log.Printf("[Enforcer] Self-check warning: %v", sErr)
					}
				}
			}
		}()
	}

	var engine *limiter.Engine
	if cfg.Roles.Panel {
		engine = limiter.NewEngine(
			cfg.AgentID,
			cfg.AgentName,
			cfg.TargetGroup,
			cfg.Panel.ActiveWindowSec,
			cfg.Panel.SlotHoldSec,
		)
		if strings.TrimSpace(cfg.StateFile) != "" {
			engine.SetStrikesFile(filepath.Join(filepath.Dir(cfg.StateFile), "strikes.json"))
		}
	}

	// Shared command executor for local Enforcer / Engine
	executeLocalCommand := func(cmd models.EnforcerCommand) {
		if cmd.TargetGroup != "" && cmd.TargetGroup != "*" && cmd.TargetGroup != cfg.TargetGroup {
			return
		}
		switch cmd.Action {
		case "ban":
			if cmd.SourceAgentID != "" && cmd.SourceAgentID == cfg.AgentID {
				return
			}
			if enforcer != nil {
				n := enforcer.BanIPs(cmd.IPs, cmd.DurationSec)
				log.Printf("[Enforcer] Applied kernel ban on %d IPs (%v) for %ds [reason: %s]", n, cmd.IPs, cmd.DurationSec, cmd.Reason)
			}
		case "unban":
			if enforcer != nil {
				enforcer.UnbanIPs(cmd.IPs)
			}
			if engine != nil {
				engine.ClearBans(cmd.IPs)
			}
			log.Printf("[Enforcer] Unbanned IPs: %v", cmd.IPs)
		case "unban_all":
			if enforcer != nil {
				enforcer.UnbanAll()
			}
			if engine != nil {
				engine.ClearAllBans()
			}
			log.Printf("[Enforcer] Flushed ALL active IP bans")
		case "sync_whitelist":
			if enforcer != nil && len(cmd.IPs) > 0 {
				enforcer.AddProtectedIPs(cmd.IPs)
			}
		}
	}

	var hubSrv *hub.Server
	var tgBot *bot.Bot
	if cfg.Roles.Hub {
		hubSrv = hub.NewServer(cfg.Hub.ListenAddr, cfg.Hub.SecretToken, state)
		hubSrv.SetLocalCommandHook(executeLocalCommand)

		var bErr error
		tgBot, bErr = bot.NewBot(cfg.Hub.BotToken, cfg.Hub.AdminChatIDs, cfg.Hub.BotProxyURL, hubSrv, state)
		if bErr != nil {
			log.Printf("[WARN] Telegram Bot init warning (can be fixed in Web Panel): %v", bErr)
			tgBot, _ = bot.NewBot("", cfg.Hub.AdminChatIDs, "", hubSrv, state)
		}
		if tgBot != nil {
			tgBot.SetLocalUnbanHook(func(ips []string, all bool) {
				if engine != nil {
					if all {
						engine.ClearAllBans()
					} else {
						engine.ClearBans(ips)
					}
				}
			})
			hubSrv.SetViolationHandler(tgBot.NotifyViolation)
			go tgBot.Run(ctx)
		}

		go func() {
			if sErr := hubSrv.Start(ctx); sErr != nil {
				log.Fatalf("[FATAL] Hub HTTP server failed: %v", sErr)
			}
		}()

		if cfg.Web.Enabled {
			webSrv := web.NewServer(*cfgPath, cfg, state, hubSrv, tgBot)
			webSrv.SetLocalUnbanHook(func(ips []string, all bool) {
				if engine != nil {
					if all {
						engine.ClearAllBans()
					} else {
						engine.ClearBans(ips)
					}
				}
			})
			go func() {
				if wErr := webSrv.Start(ctx); wErr != nil {
					log.Fatalf("[FATAL] Web Panel server failed: %v", wErr)
				}
			}()
		}
	}

	var hubCli *hub.Client
	if !cfg.Roles.Hub && strings.TrimSpace(cfg.HubConn.HubURL) != "" {
		var cErr error
		hubCli, cErr = hub.NewClient(cfg.HubConn.HubURL, cfg.HubConn.SecretToken, cfg.HubConn.ProxyURL, cfg.TargetGroup)
		if cErr != nil {
			log.Fatalf("[FATAL] Hub client init failed: %v", cErr)
		}
		go hubCli.RunPollLoop(ctx, executeLocalCommand)
	}

	// Telemetry atomics for heartbeats
	var lastOnlineUsers atomic.Int64
	var lastXrayOK atomic.Bool
	var lastPanelVer atomic.Value
	lastPanelVer.Store("")
	var latestProtected atomic.Value
	latestProtected.Store(initialProtected)

	// Heartbeat loop (only register local node in server list if it actually runs a Panel or Enforcer;
	// a pure Foreign Hub/Web/Bot server without 3x-ui won't clutter the Telegram Bot or Web Panel server list!)
	if cfg.Roles.Panel || cfg.Roles.Enforcer {
		go func() {
			sendHB := func() {
				activeBans := 0
				var activeBanList []models.ActiveBan
				if enforcer != nil {
					activeBans = enforcer.ActiveCount()
				}
				if engine != nil {
					activeBanList = engine.ActiveBans()
					if enforcer == nil {
						activeBans = len(activeBanList)
					}
				}
				pVer, _ := lastPanelVer.Load().(string)
				prot, _ := latestProtected.Load().([]string)

				hb := models.AgentHeartbeat{
					AgentID:       cfg.AgentID,
					AgentName:     cfg.AgentName,
					Role:          describeRoles(cfg.Roles),
					TargetGroup:   cfg.TargetGroup,
					PanelVersion:  pVer,
					OnlineUsers:   int(lastOnlineUsers.Load()),
					ActiveBans:    activeBans,
					ActiveBanList: activeBanList,
					XrayAPIOK:     lastXrayOK.Load(),
					ProtectedIPs:  prot,
				}

				if hubSrv != nil {
					hubSrv.RegisterHeartbeat(hb)
				} else if hubCli != nil {
					hbCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
					globalProt, err := hubCli.SendHeartbeat(hbCtx, hb)
					cancel()
					if err != nil {
						log.Printf("[HubClient] Heartbeat warning: %v", err)
					} else if enforcer != nil && len(globalProt) > 0 {
						enforcer.AddProtectedIPs(globalProt)
					}
				}
			}

			sendHB()
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					sendHB()
				}
			}
		}()
	}

	// Panel Scanner Loop (runs if Roles.Panel == true)
	if cfg.Roles.Panel {
		go func() {
			dbReader := sanaei.NewDBReader(cfg.Panel.DBPath, cfg.Panel.XrayConfigPath)
			xrayCli := sanaei.NewXrayStatsClient()
			defer xrayCli.Close()
			logTailer := sanaei.NewAccessLogTailer(cfg.Panel.AccessLogPath)

			currentIntervalSec := cfg.Panel.ScanIntervalSec
			scanOnce := func() int {
				clients, autoAPIAddr, dbProtIPs, panelVer, err := dbReader.LoadSnapshot()
				if err != nil {
					log.Printf("[Panel] DB read warning: %v", err)
					return currentIntervalSec
				}
				lastPanelVer.Store(panelVer)

				mergedProt := append([]string{}, initialProtected...)
				mergedProt = append(mergedProt, dbProtIPs...)

				// Pull latest dynamic settings (either from local Hub state or remote HubClient)
				dyn := state.Get()
				if hubCli != nil {
					if remoteDyn, ok := hubCli.LatestSettings(); ok {
						dyn = remoteDyn
					}
				}
				mergedProt = append(mergedProt, dyn.ExtraWhitelist...)
				latestProtected.Store(mergedProt)
				if enforcer != nil && len(dbProtIPs) > 0 {
					enforcer.AddProtectedIPs(dbProtIPs)
				}

				nextInterval := cfg.Panel.ScanIntervalSec
				if dyn.ScanIntervalSec >= 5 {
					nextInterval = dyn.ScanIntervalSec
				}
				if scanOv, ok := dyn.PanelScanInterval[cfg.AgentID]; ok && scanOv >= 5 {
					nextInterval = scanOv
				}
				currentIntervalSec = nextInterval
				engine.SyncScanInterval(nextInterval)

				apiAddr := cfg.Panel.XrayAPIServer
				if apiAddr == "" {
					apiAddr = autoAPIAddr
				}

				observed, apiErr := xrayCli.GetOnlineUserIPs(ctx, apiAddr)
				if apiErr == nil {
					lastXrayOK.Store(true)
				} else {
					lastXrayOK.Store(false)
					observed = make(map[string]map[string]int64)
					// Try optional access.log fallback if configured
					if logObs, lErr := logTailer.ReadNewObservations(); lErr == nil && len(logObs) > 0 {
						mergeObserved(observed, logObs)
					}
				}

				// Also merge live remote-node client IPs from 3x-ui v3.x `node_client_ips` table
				// (supports hybrid setups where an Iran Master Panel has both local Outbounds AND remote Nodes!)
				if nodeObs := dbReader.ReadNodeClientIPs(); len(nodeObs) > 0 {
					if observed == nil {
						observed = make(map[string]map[string]int64)
					}
					mergeObserved(observed, nodeObs)
				}

				if apiErr != nil && len(observed) == 0 {
					log.Printf("[Panel] Xray Stats API (%s) unavailable: %v", apiAddr, apiErr)
					return nextInterval
				}

				nowUnix := time.Now().Unix()
				lastOnlineUsers.Store(int64(countFreshUsers(observed, nowUnix, 60)))

				defLimit := cfg.Panel.DefaultLimitIP
				if panelOverride, ok := dyn.PanelDefaultLimitIP[cfg.AgentID]; ok && panelOverride > 0 {
					defLimit = panelOverride
				}
				banMins := dyn.BanMinutes
				if banOv, ok := dyn.PanelBanMinutes[cfg.AgentID]; ok && banOv > 0 {
					banMins = banOv
				}

				allow := limiter.NewAllowlist(mergedProt...)
				violations := engine.Evaluate(limiter.EvaluateParams{
					NowUnix:           time.Now().Unix(),
					Observed:          observed,
					Clients:           clients,
					DefaultLimitIP:    defLimit,
					BanMinutes:        banMins,
					ScanIntervalSec:   nextInterval,
					ConfirmRounds:     dyn.ConfirmRounds,
					SelectionStrategy: dyn.SelectionStrategy,
					Allowlist:         allow,
					ExemptClients:     dyn.ClientExemptions,
				})

				for _, ev := range violations {
					log.Printf("[LIMIT_IP] Panel=%s User=%q UID=%s Limit=%d Live=%d Banned=%v (%dm)",
						ev.PanelName, ev.Email, ev.UID, ev.LimitIP, ev.TotalLiveIPs, ev.BannedIPs, ev.BanMinutes)

					localApplied := false
					if enforcer != nil {
						enforcer.BanIPs(ev.BannedIPs, ev.BanSeconds)
						localApplied = true
					}

					if hubSrv != nil {
						hubSrv.ProcessViolation(ev, localApplied)
					} else if hubCli != nil {
						go func(event models.ViolationEvent, enforced bool) {
							rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
							defer cancel()
							if rErr := hubCli.ReportViolation(rCtx, event, enforced); rErr != nil {
								log.Printf("[HubClient] Failed to report violation to Hub: %v", rErr)
							}
						}(ev, localApplied)
					}
				}
				if engine.HasPendingVerifications() && nextInterval > 15 {
					return 15
				}
				return nextInterval
			}

			waitSec := scanOnce()
			timer := time.NewTimer(time.Duration(waitSec) * time.Second)
			defer timer.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
					waitSec = scanOnce()
					if waitSec < 5 {
						waitSec = 60
					}
					timer.Reset(time.Duration(waitSec) * time.Second)
				}
			}
		}()
	}

	log.Printf("[iplimit-guard v%s] Running agent=%q (%s) roles=%s group=%s",
		version, cfg.AgentName, cfg.AgentID, describeRoles(cfg.Roles), cfg.TargetGroup)

	<-ctx.Done()
	log.Println("[iplimit-guard] Shutting down cleanly...")
}

func describeRoles(r config.RolesConfig) string {
	var parts []string
	if r.Hub {
		parts = append(parts, "hub")
	}
	if r.Panel {
		parts = append(parts, "panel")
	}
	if r.Enforcer {
		parts = append(parts, "enforcer")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "+")
}

func extractPort(hostPort string) int {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(hostPort))
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(portStr)
	return p
}

func extractURLHostPort(rawURL string) (string, int) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "", 0
	}
	if h, pStr, splitErr := net.SplitHostPort(u.Host); splitErr == nil {
		p, _ := strconv.Atoi(pStr)
		return h, p
	}
	return u.Host, 0
}

func mergeObserved(dst, src map[string]map[string]int64) {
	for email, ips := range src {
		if len(ips) == 0 {
			continue
		}
		cur := dst[email]
		if cur == nil {
			cur = make(map[string]int64, len(ips))
			dst[email] = cur
		}
		for ip, ts := range ips {
			if prev, ok := cur[ip]; !ok || ts > prev {
				cur[ip] = ts
			}
		}
	}
}

func countFreshUsers(obs map[string]map[string]int64, nowUnix, maxAgeSec int64) int {
	n := 0
	for _, ips := range obs {
		for _, ts := range ips {
			if ts <= 0 || nowUnix-ts <= maxAgeSec {
				n++
				break
			}
		}
	}
	return n
}
