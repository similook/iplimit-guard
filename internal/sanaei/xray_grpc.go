package sanaei

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

// rawBytesCodec lets us invoke Xray's gRPC StatsService directly with protowire
// without needing generated .pb.go stubs or pulling Xray-core's massive dependency tree.
type rawBytesCodec struct{}

func (rawBytesCodec) Name() string { return "raw-proto" }

func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("rawBytesCodec expects []byte, got %T", v)
	}
	return b, nil
}

func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	ptr, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawBytesCodec expects *[]byte, got %T", v)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	*ptr = cp
	return nil
}

// XrayStatsClient queries live connected client IPs directly from Xray-core's in-memory
// StatsService over loopback gRPC (zero disk I/O, <1ms latency).
// Supports BOTH:
//   - StatsService/GetUsersStats (3x-ui v3.7.0+ / latest Xray-core: 1 RPC for all users)
//   - StatsService/GetAllOnlineUsers + GetStatsOnlineIpList (3x-ui v2.8.11 / v2.9.2 / Xray v25–v26)
type XrayStatsClient struct {
	mu                  sync.Mutex
	addr                string
	conn                *grpc.ClientConn
	batchUnsupported    bool
}

func NewXrayStatsClient() *XrayStatsClient {
	return &XrayStatsClient{}
}

func (c *XrayStatsClient) ensureConn(addr string) (*grpc.ClientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil && c.addr == addr {
		return c.conn, nil
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.batchUnsupported = false
	}

	conn, err := grpc.NewClient(
		addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, err
	}
	c.addr = addr
	c.conn = conn
	return conn, nil
}

func (c *XrayStatsClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

// GetOnlineUserIPs returns map[email]map[ip]lastSeenUnix from Xray's StatsService.
func (c *XrayStatsClient) GetOnlineUserIPs(parentCtx context.Context, addr string) (map[string]map[string]int64, error) {
	conn, err := c.ensureConn(addr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()

	c.mu.Lock()
	tryBatch := !c.batchUnsupported
	c.mu.Unlock()

	// 1. Try single-RPC GetUsersStats (supported in 3x-ui v3.7.0+ / newer Xray-core)
	if tryBatch {
		var respBytes []byte
		err := conn.Invoke(
			ctx,
			"/xray.app.stats.command.StatsService/GetUsersStats",
			[]byte{}, // include_traffic=false, reset=false
			&respBytes,
			grpc.ForceCodec(encoding.Codec(rawBytesCodec{})),
		)
		if err == nil {
			return decodeGetUsersStatsResponse(respBytes), nil
		}
		if status.Code(err) == codes.Unimplemented {
			c.mu.Lock()
			c.batchUnsupported = true
			c.mu.Unlock()
		} else {
			return nil, err
		}
	}

	// 2. Fallback to GetAllOnlineUsers + GetStatsOnlineIpList (Xray v25 / v26 in 3x-ui v2.8.11 & v2.9.2)
	var usersRespBytes []byte
	if err := conn.Invoke(
		ctx,
		"/xray.app.stats.command.StatsService/GetAllOnlineUsers",
		[]byte{},
		&usersRespBytes,
		grpc.ForceCodec(encoding.Codec(rawBytesCodec{})),
	); err != nil {
		return nil, err
	}

	onlineStatNames := decodeGetAllOnlineUsersResponse(usersRespBytes)
	result := make(map[string]map[string]int64, len(onlineStatNames))

	for _, statName := range onlineStatNames {
		// statName format: "user>>><email>>>>online"
		email := extractEmailFromStatName(statName)
		if email == "" {
			continue
		}
		reqBytes := encodeGetStatsRequest(statName)
		var ipRespBytes []byte
		err := conn.Invoke(
			ctx,
			"/xray.app.stats.command.StatsService/GetStatsOnlineIpList",
			reqBytes,
			&ipRespBytes,
			grpc.ForceCodec(encoding.Codec(rawBytesCodec{})),
		)
		if err != nil {
			if status.Code(err) == codes.NotFound {
				continue
			}
			return nil, err
		}
		ips := decodeGetStatsOnlineIpListResponse(ipRespBytes)
		if len(ips) > 0 {
			result[email] = ips
		}
	}

	return result, nil
}

func extractEmailFromStatName(statName string) string {
	// Expected: "user>>><email>>>>online"
	const prefix = "user>>>"
	const suffix = ">>>online"
	if strings.HasPrefix(statName, prefix) && strings.HasSuffix(statName, suffix) && len(statName) > len(prefix)+len(suffix) {
		return statName[len(prefix) : len(statName)-len(suffix)]
	}
	_, rest, ok := strings.Cut(statName, ">>>")
	if !ok {
		return ""
	}
	email, _, _ := strings.Cut(rest, ">>>")
	return email
}

func encodeGetStatsRequest(name string) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, name)
	return b
}

// decodeGetUsersStatsResponse parses:
// message GetUsersStatsResponse { repeated UserStat users = 1; }
// message UserStat { string email = 1; repeated OnlineIPEntry ips = 2; }
// message OnlineIPEntry { string ip = 1; int64 last_seen = 2; }
func decodeGetUsersStatsResponse(b []byte) map[string]map[string]int64 {
	out := make(map[string]map[string]int64)
	now := time.Now().Unix()
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			userBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				break
			}
			b = b[m:]
			email, ips := decodeUserStat(userBytes, now)
			if email != "" && len(ips) > 0 {
				if existing, ok := out[email]; ok {
					for ip, ts := range ips {
						if prev, seen := existing[ip]; !seen || ts > prev {
							existing[ip] = ts
						}
					}
				} else {
					out[email] = ips
				}
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				break
			}
			b = b[m:]
		}
	}
	return out
}

func decodeUserStat(b []byte, now int64) (string, map[string]int64) {
	var email string
	ips := make(map[string]int64)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return email, ips
			}
			b = b[m:]
			email = s
		case num == 2 && typ == protowire.BytesType:
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return email, ips
			}
			b = b[m:]
			ip, ts := decodeOnlineIPEntry(entryBytes)
			if ip != "" && ip != "127.0.0.1" && ip != "::1" {
				if ts <= 0 {
					ts = now
				}
				ips[ip] = ts
			}
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return email, ips
			}
			b = b[m:]
		}
	}
	return email, ips
}

func decodeOnlineIPEntry(b []byte) (string, int64) {
	var ip string
	var ts int64
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return ip, ts
			}
			b = b[m:]
			ip = s
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return ip, ts
			}
			b = b[m:]
			ts = int64(v)
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return ip, ts
			}
			b = b[m:]
		}
	}
	return ip, ts
}

func decodeGetAllOnlineUsersResponse(b []byte) []string {
	var users []string
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				break
			}
			b = b[m:]
			if s != "" {
				users = append(users, s)
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				break
			}
			b = b[m:]
		}
	}
	return users
}

// decodeGetStatsOnlineIpListResponse parses:
// message GetStatsOnlineIpListResponse { string name = 1; map<string, int64> ips = 2; }
func decodeGetStatsOnlineIpListResponse(b []byte) map[string]int64 {
	ips := make(map[string]int64)
	now := time.Now().Unix()
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 2 && typ == protowire.BytesType {
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				break
			}
			b = b[m:]
			ip, ts := decodeOnlineIPEntry(entryBytes)
			if ip != "" && ip != "127.0.0.1" && ip != "::1" {
				if ts <= 0 {
					ts = now
				}
				ips[ip] = ts
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				break
			}
			b = b[m:]
		}
	}
	return ips
}
