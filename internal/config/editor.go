package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Save writes the Config struct cleanly to disk in YAML format with 0600 permissions.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal yaml: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type editItem struct {
	label string
	value func() string
	apply func(reader *bufio.Reader) (bool, error)
}

// RunInteractiveEditor opens a clean numbered settings menu for /etc/iplimit-guard/config.yaml.
// Returns changed=true if any setting was modified so the caller can restart the systemd service.
func RunInteractiveEditor(cfgPath string) (changed bool, err error) {
	cfg, err := Load(cfgPath)
	if err != nil {
		return false, err
	}
	state := NewRuntimeState(cfg.StateFile, cfg.Panel.BanMinutes, cfg.Panel.SelectionStrategy, cfg.Enforcer.ProtectedIPs)
	reader := bufio.NewReader(os.Stdin)

	for {
		items := buildEditItems(cfg, state)

		fmt.Println()
		fmt.Println("==========================================================")
		fmt.Println("             IPLimit-Guard — Edit Settings")
		fmt.Println("==========================================================")
		for i, it := range items {
			fmt.Printf("  %2d. %-36s : %s\n", i+1, it.label, it.value())
		}
		fmt.Println("----------------------------------------------------------")
		fmt.Println("   0. Save & Back to Main Menu")
		fmt.Println("==========================================================")
		fmt.Printf("Select an item to edit [0-%d]: ", len(items))

		line, readErr := reader.ReadString('\n')
		if readErr != nil && len(line) == 0 {
			return changed, nil
		}
		choiceStr := strings.TrimSpace(line)
		if choiceStr == "0" || choiceStr == "" {
			return changed, nil
		}
		idx, convErr := strconv.Atoi(choiceStr)
		if convErr != nil || idx < 1 || idx > len(items) {
			fmt.Println("[WARN] Invalid choice. Please enter a valid number.")
			continue
		}

		updated, applyErr := items[idx-1].apply(reader)
		if applyErr != nil {
			fmt.Printf("[ERROR] %v\n", applyErr)
			continue
		}
		if updated {
			if saveErr := Save(cfgPath, cfg); saveErr != nil {
				fmt.Printf("[ERROR] Failed to save %s: %v\n", cfgPath, saveErr)
				continue
			}
			changed = true
			fmt.Println("[OK] Setting updated and saved.")
		}
	}
}

func buildEditItems(cfg *Config, state *RuntimeState) []editItem {
	var items []editItem

	// 1. Panel / Node Display Name
	items = append(items, editItem{
		label: "Panel / Node Display Name",
		value: func() string { return cfg.AgentName },
		apply: func(r *bufio.Reader) (bool, error) {
			val := promptLine(r, fmt.Sprintf("New Display Name [%s]: ", cfg.AgentName))
			if val == "" {
				return false, nil
			}
			cfg.AgentName = val
			return true, nil
		},
	})

	// 2. Target Group
	items = append(items, editItem{
		label: "Target Group",
		value: func() string { return cfg.TargetGroup },
		apply: func(r *bufio.Reader) (bool, error) {
			val := promptLine(r, fmt.Sprintf("New Target Group [%s]: ", cfg.TargetGroup))
			if val == "" {
				return false, nil
			}
			cfg.TargetGroup = val
			return true, nil
		},
	})

	// Hub / Telegram Bot settings (when Hub role is enabled)
	if cfg.Roles.Hub {
		items = append(items, editItem{
			label: "Telegram Bot Token",
			value: func() string { return maskSecret(cfg.Hub.BotToken) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "New Telegram Bot Token (Enter to cancel): ")
				if val == "" {
					return false, nil
				}
				cfg.Hub.BotToken = val
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Admin Telegram Chat IDs",
			value: func() string { return int64SliceToCSV(cfg.Hub.AdminChatIDs) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "Admin Chat IDs (comma-separated, e.g. 12345,67890): ")
				if val == "" {
					return false, nil
				}
				ids, err := parseInt64CSV(val)
				if err != nil || len(ids) == 0 {
					return false, fmt.Errorf("invalid numeric chat ID(s)")
				}
				cfg.Hub.AdminChatIDs = ids
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Telegram Proxy / Config Link",
			value: func() string { return previewLink(cfg.Hub.BotProxyURL) },
			apply: func(r *bufio.Reader) (bool, error) {
				fmt.Println("  Paste vmess://, vless://, trojan://, socks5://, or type 'clear' for direct:")
				val := promptLine(r, "New Bot Proxy Link (Enter to cancel): ")
				if val == "" {
					return false, nil
				}
				if strings.EqualFold(val, "clear") || strings.EqualFold(val, "none") {
					cfg.Hub.BotProxyURL = ""
				} else {
					cfg.Hub.BotProxyURL = val
				}
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Hub Listen Address",
			value: func() string { return cfg.Hub.ListenAddr },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, fmt.Sprintf("New Hub Listen Address [%s]: ", cfg.Hub.ListenAddr))
				if val == "" {
					return false, nil
				}
				cfg.Hub.ListenAddr = val
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Hub Secret Token",
			value: func() string { return maskSecret(cfg.Hub.SecretToken) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "New Hub Secret Token (Enter to cancel): ")
				if val == "" {
					return false, nil
				}
				cfg.Hub.SecretToken = val
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Web Panel Enabled",
			value: func() string {
				if cfg.Web.Enabled {
					return fmt.Sprintf("YES (http://%s%s)", cfg.Web.ListenAddr, cfg.Web.BasePath)
				}
				return "NO"
			},
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "Enable Web Panel? [y/n]: ")
				if strings.EqualFold(val, "y") || strings.EqualFold(val, "yes") {
					cfg.Web.Enabled = true
					if cfg.Web.PasswordHash == "" {
						pwd := promptLine(r, "Set Web Panel Password: ")
						if pwd != "" {
							cfg.Web.PasswordHash = HashPassword(pwd)
						}
					}
					return true, nil
				}
				if strings.EqualFold(val, "n") || strings.EqualFold(val, "no") {
					cfg.Web.Enabled = false
					return true, nil
				}
				return false, nil
			},
		})

		items = append(items, editItem{
			label: "Web Panel Listen Address",
			value: func() string { return cfg.Web.ListenAddr },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, fmt.Sprintf("New Web Panel Listen Address [%s]: ", cfg.Web.ListenAddr))
				if val == "" {
					return false, nil
				}
				cfg.Web.ListenAddr = val
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Web Panel Base Path",
			value: func() string { return cfg.Web.BasePath },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, fmt.Sprintf("New Base Path (e.g. / or /guard) [%s]: ", cfg.Web.BasePath))
				if val == "" {
					return false, nil
				}
				cfg.Web.BasePath = NormalizeBasePath(val)
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Web Panel Username / Password",
			value: func() string { return cfg.Web.Username + " / ********" },
			apply: func(r *bufio.Reader) (bool, error) {
				u := promptLine(r, fmt.Sprintf("New Web Username [%s]: ", cfg.Web.Username))
				p := promptLine(r, "New Web Password (Enter to keep current): ")
				changed := false
				if u != "" {
					cfg.Web.Username = u
					changed = true
				}
				if p != "" {
					cfg.Web.PasswordHash = HashPassword(p)
					changed = true
				}
				return changed, nil
			},
		})
	} else {
		// Remote Hub Client settings (Iran Panel / Iran Node connecting to Foreign Hub)
		items = append(items, editItem{
			label: "Foreign Hub URL",
			value: func() string { return nonEmptyOrDash(cfg.HubConn.HubURL) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, fmt.Sprintf("New Hub URL [%s]: ", cfg.HubConn.HubURL))
				if val == "" {
					return false, nil
				}
				cfg.HubConn.HubURL = val
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Hub Secret Token",
			value: func() string { return maskSecret(cfg.HubConn.SecretToken) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "New Hub Secret Token (Enter to cancel): ")
				if val == "" {
					return false, nil
				}
				cfg.HubConn.SecretToken = val
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Outbound Proxy / Config Link",
			value: func() string { return previewLink(cfg.HubConn.ProxyURL) },
			apply: func(r *bufio.Reader) (bool, error) {
				fmt.Println("  Paste vmess://, vless://, trojan://, socks5://, or type 'clear' for direct:")
				val := promptLine(r, "New Proxy Link (Enter to cancel): ")
				if val == "" {
					return false, nil
				}
				if strings.EqualFold(val, "clear") || strings.EqualFold(val, "none") {
					cfg.HubConn.ProxyURL = ""
				} else {
					cfg.HubConn.ProxyURL = val
				}
				return true, nil
			},
		})
	}

	// Panel Monitor settings
	if cfg.Roles.Panel {
		items = append(items, editItem{
			label: "Ban Duration (minutes)",
			value: func() string { return fmt.Sprintf("%d min", state.Get().BanMinutes) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, fmt.Sprintf("New Ban Duration in minutes [%d]: ", state.Get().BanMinutes))
				if val == "" {
					return false, nil
				}
				n, err := strconv.Atoi(val)
				if err != nil || n < 1 || n > 10080 {
					return false, fmt.Errorf("enter a number between 1 and 10080")
				}
				cfg.Panel.BanMinutes = n
				_ = state.SetBanMinutes(n)
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Default IP Limit (0=from 3x-ui)",
			value: func() string {
				if cfg.Panel.DefaultLimitIP <= 0 {
					return "0 (use each client's limitIp in 3x-ui)"
				}
				return strconv.Itoa(cfg.Panel.DefaultLimitIP)
			},
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "New Default IP Limit (0 = use 3x-ui per-client limitIp): ")
				if val == "" {
					return false, nil
				}
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 || n > 100 {
					return false, fmt.Errorf("enter a number between 0 and 100")
				}
				cfg.Panel.DefaultLimitIP = n
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Selection Strategy",
			value: func() string { return state.Get().SelectionStrategy },
			apply: func(r *bufio.Reader) (bool, error) {
				fmt.Println("  1. ban_newest (keep first N users, ban newer extra IPs)")
				fmt.Println("  2. ban_oldest (keep newest N IPs, ban older IPs)")
				val := promptLine(r, "Choose [1-2]: ")
				switch val {
				case "1":
					cfg.Panel.SelectionStrategy = "ban_newest"
					_ = state.SetStrategy("ban_newest")
					return true, nil
				case "2":
					cfg.Panel.SelectionStrategy = "ban_oldest"
					_ = state.SetStrategy("ban_oldest")
					return true, nil
				case "":
					return false, nil
				default:
					return false, fmt.Errorf("invalid choice")
				}
			},
		})

		items = append(items, editItem{
			label: "Scan Interval (seconds)",
			value: func() string { return fmt.Sprintf("%ds", cfg.Panel.ScanIntervalSec) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, fmt.Sprintf("New Scan Interval in seconds [5-600, current %d]: ", cfg.Panel.ScanIntervalSec))
				if val == "" {
					return false, nil
				}
				n, err := strconv.Atoi(val)
				if err != nil || n < 5 || n > 600 {
					return false, fmt.Errorf("enter a number between 5 and 600")
				}
				cfg.Panel.ScanIntervalSec = n
				if cfg.Panel.ActiveWindowSec < n+10 {
					cfg.Panel.ActiveWindowSec = n + 10
				}
				if cfg.Panel.SlotHoldSec < cfg.Panel.ActiveWindowSec+25 {
					cfg.Panel.SlotHoldSec = cfg.Panel.ActiveWindowSec + 25
				}
				return true, nil
			},
		})
	}

	// Enforcer settings
	if cfg.Roles.Enforcer {
		items = append(items, editItem{
			label: "Exempt Ports (SSH/Panel/Tunnel)",
			value: func() string { return intSliceToCSV(cfg.Enforcer.ExemptPorts) },
			apply: func(r *bufio.Reader) (bool, error) {
				val := promptLine(r, "Comma-separated ports (e.g. 22,2053,4433): ")
				if val == "" {
					return false, nil
				}
				ports, err := parseIntCSV(val)
				if err != nil {
					return false, fmt.Errorf("invalid port list")
				}
				cfg.Enforcer.ExemptPorts = ports
				return true, nil
			},
		})

		items = append(items, editItem{
			label: "Protected / Whitelist IPs",
			value: func() string {
				if len(cfg.Enforcer.ProtectedIPs) == 0 {
					return "(auto only)"
				}
				return strings.Join(cfg.Enforcer.ProtectedIPs, ", ")
			},
			apply: func(r *bufio.Reader) (bool, error) {
				fmt.Println("  Enter comma-separated IPs/CIDRs to whitelist, or 'clear' to reset manual list:")
				val := promptLine(r, "Protected IPs (Enter to cancel): ")
				if val == "" {
					return false, nil
				}
				if strings.EqualFold(val, "clear") || strings.EqualFold(val, "none") {
					cfg.Enforcer.ProtectedIPs = nil
					return true, nil
				}
				parts := strings.Split(val, ",")
				var out []string
				for _, p := range parts {
					p = strings.TrimSpace(p)
					if p != "" {
						out = append(out, p)
					}
				}
				cfg.Enforcer.ProtectedIPs = out
				return true, nil
			},
		})
	}

	return items
}

func promptLine(r *bufio.Reader, prompt string) string {
	fmt.Print(prompt)
	s, _ := r.ReadString('\n')
	return strings.TrimSpace(s)
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(not set)"
	}
	if len(s) <= 10 {
		return "****"
	}
	return s[:6] + "..." + s[len(s)-4:]
}

func previewLink(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(direct / none)"
	}
	if len(s) <= 38 {
		return s
	}
	return s[:26] + "..." + s[len(s)-8:]
}

func nonEmptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(not set)"
	}
	return s
}

func int64SliceToCSV(nums []int64) string {
	if len(nums) == 0 {
		return "(not set)"
	}
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.FormatInt(n, 10)
	}
	return strings.Join(parts, ", ")
}

func intSliceToCSV(nums []int) string {
	if len(nums) == 0 {
		return "22"
	}
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ", ")
}

func parseInt64CSV(raw string) ([]int64, error) {
	parts := strings.Split(raw, ",")
	var out []int64
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseIntCSV(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	var out []int
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 1 || v > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		out = append(out, v)
	}
	return out, nil
}
