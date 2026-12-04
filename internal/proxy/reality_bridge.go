package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// dialViaLocalXrayBridge handles Reality / gRPC / XHTTP share links seamlessly
// by spawning a lightweight loopback SOCKS5 bridge using the local Xray binary installed by 3x-ui.
func (l *OutboundLink) dialViaLocalXrayBridge(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	l.bridgeOnce.Do(func() {
		xrayBin := findXrayBinary()
		if xrayBin == "" {
			l.bridgeErr = fmt.Errorf("reality/grpc link requires xray binary (/usr/local/x-ui/bin/xray-*) or use a tcp/ws vmess/vless/trojan link")
			return
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			l.bridgeErr = err
			return
		}
		freePort := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		cfgBytes, err := l.buildMinimalXrayJSON(freePort)
		if err != nil {
			l.bridgeErr = err
			return
		}

		cmd := exec.Command(xrayBin, "run", "-c", "stdin:")
		cmd.Stdin = bytes.NewReader(cfgBytes)
		if err := cmd.Start(); err != nil {
			l.bridgeErr = fmt.Errorf("start xray bridge: %w", err)
			return
		}

		addr := fmt.Sprintf("127.0.0.1:%d", freePort)
		// Wait up to 3s for loopback socks port to listen
		ready := false
		for i := 0; i < 30; i++ {
			c, dErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if dErr == nil {
				_ = c.Close()
				ready = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ready {
			_ = cmd.Process.Kill()
			l.bridgeErr = fmt.Errorf("xray bridge failed to become ready on %s", addr)
			return
		}
		l.bridgeAddr = addr
	})

	if l.bridgeErr != nil {
		return nil, l.bridgeErr
	}

	dialer, err := xproxy.SOCKS5("tcp", l.bridgeAddr, nil, xproxy.Direct)
	if err != nil {
		return nil, err
	}
	if cd, ok := dialer.(xproxy.ContextDialer); ok {
		return cd.DialContext(ctx, network, targetAddr)
	}
	return dialer.Dial(network, targetAddr)
}

func findXrayBinary() string {
	// 1. Dedicated bundled Xray installed by IPLimit-Guard Offline Bundle (works without 3x-ui!)
	for _, candidate := range []string{
		"/usr/local/bin/iplimit-xray",
		"/etc/iplimit-guard/xray",
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	// 2. Xray bundled inside 3x-ui (Sanaei)
	matches, _ := filepath.Glob("/usr/local/x-ui/bin/xray-linux-*")
	for _, m := range matches {
		if info, err := os.Stat(m); err == nil && !info.IsDir() {
			return m
		}
	}
	// 3. System PATH fallback
	if p, err := exec.LookPath("iplimit-xray"); err == nil {
		return p
	}
	if p, err := exec.LookPath("xray"); err == nil {
		return p
	}
	return ""
}

func (l *OutboundLink) buildMinimalXrayJSON(localPort int) ([]byte, error) {
	stream := map[string]any{
		"network":  l.Network,
		"security": l.Security,
	}
	if l.Security == "reality" {
		fp := l.RealityFp
		if fp == "" {
			fp = "chrome"
		}
		stream["realitySettings"] = map[string]any{
			"serverName":  l.SNI,
			"fingerprint": fp,
			"publicKey":   l.RealityPbk,
			"shortId":     l.RealitySid,
			"spiderX":     l.RealitySpx,
		}
	} else if l.Security == "tls" {
		stream["tlsSettings"] = map[string]any{
			"serverName":    l.SNI,
			"allowInsecure": l.AllowInsecure,
		}
	}

	var outbound map[string]any
	switch l.Scheme {
	case "vless":
		userObj := map[string]any{
			"id":         l.Password,
			"encryption": "none",
		}
		if l.Flow != "" {
			userObj["flow"] = l.Flow
		}
		outbound = map[string]any{
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": l.ServerHost,
						"port":    l.ServerPort,
						"users":   []any{userObj},
					},
				},
			},
			"streamSettings": stream,
		}
	case "vmess":
		outbound = map[string]any{
			"protocol": "vmess",
			"settings": map[string]any{
				"vnext": []any{
					map[string]any{
						"address": l.ServerHost,
						"port":    l.ServerPort,
						"users": []any{
							map[string]any{
								"id":       l.Password,
								"security": "auto",
							},
						},
					},
				},
			},
			"streamSettings": stream,
		}
	case "trojan":
		outbound = map[string]any{
			"protocol": "trojan",
			"settings": map[string]any{
				"servers": []any{
					map[string]any{
						"address":  l.ServerHost,
						"port":     l.ServerPort,
						"password": l.Password,
					},
				},
			},
			"streamSettings": stream,
		}
	default:
		return nil, fmt.Errorf("unsupported scheme %q", l.Scheme)
	}

	root := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"inbounds": []any{
			map[string]any{
				"listen":   "127.0.0.1",
				"port":     localPort,
				"protocol": "socks",
				"settings": map[string]any{"udp": false},
			},
		},
		"outbounds": []any{outbound},
	}
	return json.Marshal(root)
}
