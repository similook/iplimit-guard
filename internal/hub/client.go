package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"iplimit-guard/internal/models"
	xrayproxy "iplimit-guard/internal/proxy"
)

// BuildHTTPClient constructs an *http.Client supporting direct connections,
// standard `vmess://...` & `vless://...` share links (pure-Go native dialer, zero external ports!),
// as well as `socks5://...` and `http://...` proxies.
func BuildHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	rawProxy := strings.TrimSpace(proxyURL)
	if rawProxy != "" {
		lower := strings.ToLower(rawProxy)
		if strings.HasPrefix(lower, "vmess://") || strings.HasPrefix(lower, "vless://") || strings.HasPrefix(lower, "trojan://") {
			link, err := xrayproxy.ParseShareLink(rawProxy)
			if err != nil {
				return nil, fmt.Errorf("invalid vmess/vless link: %w", err)
			}
			tr.DialContext = link.DialContext
			tr.Proxy = nil
			return &http.Client{
				Transport: tr,
				Timeout:   timeout,
			}, nil
		}

		u, err := url.Parse(rawProxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy url %q: %w", proxyURL, err)
		}
		switch strings.ToLower(u.Scheme) {
		case "socks5", "socks5h":
			var auth *proxy.Auth
			if u.User != nil {
				pwd, _ := u.User.Password()
				auth = &proxy.Auth{
					User:     u.User.Username(),
					Password: pwd,
				}
			}
			dialer, dErr := proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
			if dErr != nil {
				return nil, fmt.Errorf("socks5 proxy setup: %w", dErr)
			}
			if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
				tr.DialContext = ctxDialer.DialContext
			} else {
				tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
					return dialer.Dial(network, addr)
				}
			}
			tr.Proxy = nil
		case "http", "https":
			tr.Proxy = http.ProxyURL(u)
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
		}
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}, nil
}

// Client connects remote Standalone Iran Panels and Iran Tunnel Enforcers
// to the Central Hub on the Foreign server using outbound-only HTTP + Long-Polling
// (zero open ports required on Iran servers!).
type Client struct {
	baseURL     string
	secretToken string
	targetGroup string
	httpShort   *http.Client
	httpPoll    *http.Client

	mu           sync.RWMutex
	lastSettings *models.DynamicSettings
}

func NewClient(hubURL, secretToken, proxyURL, targetGroup string) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if base == "" {
		return nil, fmt.Errorf("hub_url is empty")
	}
	shortCli, err := BuildHTTPClient(proxyURL, 12*time.Second)
	if err != nil {
		return nil, err
	}
	pollCli, err := BuildHTTPClient(proxyURL, 40*time.Second)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseURL:     base,
		secretToken: secretToken,
		targetGroup: targetGroup,
		httpShort:   shortCli,
		httpPoll:    pollCli,
	}, nil
}

func (c *Client) LatestSettings() (models.DynamicSettings, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.lastSettings == nil {
		return models.DynamicSettings{}, false
	}
	return *c.lastSettings, true
}

func (c *Client) setSettings(s models.DynamicSettings) {
	c.mu.Lock()
	cp := s
	c.lastSettings = &cp
	c.mu.Unlock()
}

// SendHeartbeat sends agent health + discovered protected IPs to Hub and receives synced settings.
func (c *Client) SendHeartbeat(ctx context.Context, hb models.AgentHeartbeat) ([]string, error) {
	body, err := json.Marshal(hb)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/heartbeat", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.secretToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.secretToken)
	}

	resp, err := c.httpShort.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("heartbeat HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	var parsed struct {
		OK           bool                   `json:"ok"`
		Settings     models.DynamicSettings `json:"settings"`
		ProtectedIPs []string               `json:"protected_ips"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err == nil && parsed.OK {
		c.setSettings(parsed.Settings)
		return parsed.ProtectedIPs, nil
	}
	return nil, nil
}

// ReportViolation pushes a ViolationEvent to the Central Hub so the Telegram Bot alerts admins.
func (c *Client) ReportViolation(ctx context.Context, ev models.ViolationEvent, localEnforced bool) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	endpoint := c.baseURL + "/api/v1/violation"
	if localEnforced {
		endpoint += "?local_enforced=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.secretToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.secretToken)
	}

	resp, err := c.httpShort.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("violation report HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// RunPollLoop maintains a continuous Long-Poll stream to the Hub, executing ban/unban
// commands in <50ms as soon as they are published.
func (c *Client) RunPollLoop(ctx context.Context, onCommand func(models.EnforcerCommand)) {
	var since uint64 = 0
	bootID := ""

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		u := fmt.Sprintf("%s/api/v1/poll?group=%s&since=%d&boot=%s",
			c.baseURL,
			url.QueryEscape(c.targetGroup),
			since,
			url.QueryEscape(bootID),
		)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		if c.secretToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.secretToken)
		}

		resp, err := c.httpPoll.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[HubClient] Poll connection error (retrying in 3s): %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			continue
		}

		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			log.Printf("[HubClient] Poll returned HTTP %d (retrying in 5s)", resp.StatusCode)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}

		var pr PollResponse
		decErr := json.NewDecoder(resp.Body).Decode(&pr)
		_ = resp.Body.Close()
		if decErr != nil {
			time.Sleep(2 * time.Second)
			continue
		}

		c.setSettings(pr.Settings)
		if pr.BootID != "" && pr.BootID != bootID {
			// Initial sync or Hub restarted: reset cursor cleanly to Hub's live seq
			bootID = pr.BootID
			since = pr.LatestSeq
		} else if pr.LatestSeq < since {
			// Backward-compatible fallback if talking to a Hub without BootID that restarted
			since = pr.LatestSeq
		} else if pr.LatestSeq > since {
			since = pr.LatestSeq
		}
		for _, cmd := range pr.Commands {
			if cmd.Seq > since {
				since = cmd.Seq
			}
			if onCommand != nil {
				onCommand(cmd)
			}
		}
	}
}
