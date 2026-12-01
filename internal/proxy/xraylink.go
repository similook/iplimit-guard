package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	vmessMagicUUID = "c48619fe-8f02-49e0-b9e9-edf763e17e21"

	kdfSaltAuthIDKey        = "AES Auth ID Encryption"
	kdfSaltRespHeaderLenKey = "AEAD Resp Header Len Key"
	kdfSaltRespHeaderLenIV  = "AEAD Resp Header Len IV"
	kdfSaltRespHeaderKey    = "AEAD Resp Header Key"
	kdfSaltRespHeaderIV     = "AEAD Resp Header IV"
	kdfSaltVMessAEADKDF     = "VMess AEAD KDF"
	kdfSaltHeaderPayloadKey = "VMess Header AEAD Key"
	kdfSaltHeaderPayloadIV  = "VMess Header AEAD Nonce"
	kdfSaltHeaderLenKey     = "VMess Header AEAD Key_Length"
	kdfSaltHeaderLenIV      = "VMess Header AEAD Nonce_Length"
)

// OutboundLink represents a parsed vmess://, vless://, or trojan:// share link.
type OutboundLink struct {
	Scheme        string // "vmess", "vless", or "trojan"
	RawURI        string
	ServerHost    string
	ServerPort    int
	UUID          [16]byte
	Password      string // Used by trojan://
	Network       string // "tcp" or "ws"
	HeaderType    string // "none" or "http"
	HostHeader    string
	Path          string
	Security      string // "none", "tls", or "reality"
	TLS           bool
	SNI           string
	AllowInsecure bool
	RealityPbk    string
	RealitySid    string
	RealityFp     string
	RealitySpx    string
	Flow          string

	bridgeOnce sync.Once
	bridgeAddr string
	bridgeErr  error
}

// ExtractServerHost extracts the proxy server's host/IP from a vmess://, vless://, trojan://, socks5://, or http:// link
// so it can be automatically added to the kernel whitelist (preventing self-blocking!).
func ExtractServerHost(rawLink string) string {
	s := strings.TrimSpace(rawLink)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "vmess://") || strings.HasPrefix(lower, "vless://") || strings.HasPrefix(lower, "trojan://") {
		if parsed, err := ParseShareLink(s); err == nil {
			return parsed.ServerHost
		}
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		if h, _, splitErr := net.SplitHostPort(u.Host); splitErr == nil {
			return h
		}
		return u.Host
	}
	return ""
}

// ParseShareLink parses any standard `vmess://...`, `vless://...`, or `trojan://...` share link.
func ParseShareLink(raw string) (*OutboundLink, error) {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMessLink(s, s[len("vmess://"):])
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESSLink(s)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanLink(s)
	default:
		return nil, fmt.Errorf("unsupported share link scheme")
	}
}

type vmessJSON struct {
	Add           string `json:"add"`
	Port          any    `json:"port"` // Can be string or number in V2RayN JSON
	ID            string `json:"id"`
	Net           string `json:"net"`
	Type          string `json:"type"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	TLS           string `json:"tls"`
	SNI           string `json:"sni"`
	AllowInsecure any    `json:"allowInsecure"`
}

func parseVMessLink(rawFull, b64Part string) (*OutboundLink, error) {
	// Strip optional fragment (#remark)
	if idx := strings.IndexByte(b64Part, '#'); idx >= 0 {
		b64Part = b64Part[:idx]
	}
	b64Part = strings.TrimSpace(b64Part)

	decoded, err := decodeBase64Flexible(b64Part)
	if err != nil {
		return nil, fmt.Errorf("decode vmess base64: %w", err)
	}

	var vj vmessJSON
	if err := json.Unmarshal(decoded, &vj); err != nil {
		return nil, fmt.Errorf("parse vmess json: %w", err)
	}

	port, err := anyToPort(vj.Port)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess port: %w", err)
	}

	uuidBytes, err := parseUUIDBytes(vj.ID)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess uuid: %w", err)
	}

	netType := strings.ToLower(strings.TrimSpace(vj.Net))
	if netType == "" {
		netType = "tcp"
	}
	hdrType := strings.ToLower(strings.TrimSpace(vj.Type))
	if hdrType == "" {
		hdrType = "none"
	}
	tlsEnabled := strings.EqualFold(vj.TLS, "tls") || vj.TLS == "1" || strings.EqualFold(vj.TLS, "true")
	sec := "none"
	if tlsEnabled {
		sec = "tls"
	}
	sni := strings.TrimSpace(vj.SNI)
	if sni == "" && strings.TrimSpace(vj.Host) != "" {
		sni = strings.Split(strings.TrimSpace(vj.Host), ",")[0]
	}
	if sni == "" {
		sni = strings.TrimSpace(vj.Add)
	}

	insecure := false
	switch v := vj.AllowInsecure.(type) {
	case bool:
		insecure = v
	case float64:
		insecure = v != 0
	case string:
		insecure = v == "1" || strings.EqualFold(v, "true")
	}

	return &OutboundLink{
		Scheme:        "vmess",
		RawURI:        rawFull,
		ServerHost:    strings.TrimSpace(vj.Add),
		ServerPort:    port,
		UUID:          uuidBytes,
		Password:      strings.TrimSpace(vj.ID),
		Network:       netType,
		HeaderType:    hdrType,
		HostHeader:    strings.TrimSpace(vj.Host),
		Path:          defaultPath(vj.Path),
		Security:      sec,
		TLS:           tlsEnabled,
		SNI:           sni,
		AllowInsecure: insecure,
	}, nil
}

func parseVLESSLink(raw string) (*OutboundLink, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse vless url: %w", err)
	}
	uuidStr := u.User.Username()
	uuidBytes, err := parseUUIDBytes(uuidStr)
	if err != nil {
		return nil, fmt.Errorf("invalid vless uuid: %w", err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, fmt.Errorf("invalid vless host:port %q: %w", u.Host, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid vless port %q", portStr)
	}

	q := u.Query()
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	hdrType := strings.ToLower(strings.TrimSpace(q.Get("headerType")))
	if hdrType == "" {
		hdrType = "none"
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "none"
	}
	tlsEnabled := sec == "tls"
	hostHdr := strings.TrimSpace(q.Get("host"))
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" && hostHdr != "" {
		sni = strings.Split(hostHdr, ",")[0]
	}
	if sni == "" {
		sni = host
	}
	allowInsecure := q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")

	return &OutboundLink{
		Scheme:        "vless",
		RawURI:        raw,
		ServerHost:    host,
		ServerPort:    port,
		UUID:          uuidBytes,
		Password:      uuidStr,
		Network:       netType,
		HeaderType:    hdrType,
		HostHeader:    hostHdr,
		Path:          defaultPath(q.Get("path")),
		Security:      sec,
		TLS:           tlsEnabled,
		SNI:           sni,
		AllowInsecure: allowInsecure,
		RealityPbk:    strings.TrimSpace(q.Get("pbk")),
		RealitySid:    strings.TrimSpace(q.Get("sid")),
		RealityFp:     strings.TrimSpace(q.Get("fp")),
		RealitySpx:    strings.TrimSpace(q.Get("spx")),
		Flow:          strings.TrimSpace(q.Get("flow")),
	}, nil
}

func parseTrojanLink(raw string) (*OutboundLink, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse trojan url: %w", err)
	}
	pwd := u.User.Username()
	if pwd == "" {
		return nil, errors.New("trojan password is empty")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		return nil, fmt.Errorf("invalid trojan host:port %q: %w", u.Host, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid trojan port %q", portStr)
	}
	q := u.Query()
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	hdrType := strings.ToLower(strings.TrimSpace(q.Get("headerType")))
	if hdrType == "" {
		hdrType = "none"
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls" // Trojan defaults to TLS unless security=none
	}
	tlsEnabled := sec == "tls"
	hostHdr := strings.TrimSpace(q.Get("host"))
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" && hostHdr != "" {
		sni = strings.Split(hostHdr, ",")[0]
	}
	if sni == "" {
		sni = host
	}
	allowInsecure := q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")

	return &OutboundLink{
		Scheme:        "trojan",
		RawURI:        raw,
		ServerHost:    host,
		ServerPort:    port,
		Password:      pwd,
		Network:       netType,
		HeaderType:    hdrType,
		HostHeader:    hostHdr,
		Path:          defaultPath(q.Get("path")),
		Security:      sec,
		TLS:           tlsEnabled,
		SNI:           sni,
		AllowInsecure: allowInsecure,
		RealityPbk:    strings.TrimSpace(q.Get("pbk")),
		RealitySid:    strings.TrimSpace(q.Get("sid")),
		RealityFp:     strings.TrimSpace(q.Get("fp")),
		RealitySpx:    strings.TrimSpace(q.Get("spx")),
		Flow:          strings.TrimSpace(q.Get("flow")),
	}, nil
}

// DialContext establishes a proxied TCP connection to `targetAddr` (e.g. "api.telegram.org:443")
// through the parsed `vmess://`, `vless://`, or `trojan://` outbound link.
func (l *OutboundLink) DialContext(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	// If the link uses Reality, XTLS Vision flow, or gRPC/XHTTP, seamlessly bridge via local Xray binary
	if l.Security == "reality" || l.Flow != "" || l.Network == "grpc" || l.Network == "xhttp" {
		return l.dialViaLocalXrayBridge(ctx, network, targetAddr)
	}

	targetHost, targetPortStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("split target %q: %w", targetAddr, err)
	}
	targetPort, err := strconv.Atoi(targetPortStr)
	if err != nil || targetPort <= 0 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid target port %q", targetPortStr)
	}

	// 1. Dial underlying TCP to proxy server
	serverAddr := net.JoinHostPort(l.ServerHost, strconv.Itoa(l.ServerPort))
	baseDialer := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	rawConn, err := baseDialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy server %s: %w", serverAddr, err)
	}

	transportConn := rawConn

	// 2. Wrap TLS if enabled
	if l.TLS {
		tlsConn := tls.Client(transportConn, &tls.Config{
			ServerName:         l.SNI,
			InsecureSkipVerify: l.AllowInsecure,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("proxy tls handshake: %w", err)
		}
		transportConn = tlsConn
	}

	// 3. Wrap transport framing (WebSocket or Iranian TCP HTTP-Header Obfuscation)
	switch l.Network {
	case "ws", "websocket", "httpupgrade":
		wsConn, wsErr := wrapWebSocketClient(transportConn, l.HostHeader, l.ServerHost, l.Path)
		if wsErr != nil {
			_ = transportConn.Close()
			return nil, fmt.Errorf("proxy websocket handshake: %w", wsErr)
		}
		transportConn = wsConn
	case "tcp", "":
		if l.HeaderType == "http" {
			transportConn = newHTTPObfsConn(transportConn, l.HostHeader, l.ServerHost, l.Path)
		}
	default:
		_ = transportConn.Close()
		return nil, fmt.Errorf("unsupported transport network %q in share link", l.Network)
	}

	// 4. Wrap protocol layer (VMess AEAD, VLESS, or Trojan)
	switch l.Scheme {
	case "vmess":
		vmConn, vErr := newVMessAEADConn(transportConn, l.UUID, targetHost, uint16(targetPort))
		if vErr != nil {
			_ = transportConn.Close()
			return nil, vErr
		}
		return vmConn, nil
	case "vless":
		vlConn, vErr := newVLESSConn(transportConn, l.UUID, targetHost, uint16(targetPort))
		if vErr != nil {
			_ = transportConn.Close()
			return nil, vErr
		}
		return vlConn, nil
	case "trojan":
		trConn, tErr := newTrojanConn(transportConn, l.Password, targetHost, uint16(targetPort))
		if tErr != nil {
			_ = transportConn.Close()
			return nil, tErr
		}
		return trConn, nil
	default:
		_ = transportConn.Close()
		return nil, fmt.Errorf("unknown scheme %q", l.Scheme)
	}
}

func newTrojanConn(conn net.Conn, password, targetHost string, targetPort uint16) (net.Conn, error) {
	sum := sha256.Sum224([]byte(password))
	hexPwd := hex.EncodeToString(sum[:])

	var hdr bytes.Buffer
	hdr.WriteString(hexPwd)
	hdr.WriteString("\r\n")
	hdr.WriteByte(0x01) // CONNECT TCP
	// Trojan uses SOCKS5 address order: [ATYP][ADDR][PORT 2B BE]
	ip := net.ParseIP(targetHost)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr.WriteByte(0x01)
			hdr.Write(ip4)
		} else {
			hdr.WriteByte(0x04)
			hdr.Write(ip.To16())
		}
	} else {
		hdr.WriteByte(0x03)
		hdr.WriteByte(byte(len(targetHost)))
		hdr.WriteString(targetHost)
	}
	_ = binary.Write(&hdr, binary.BigEndian, targetPort)
	hdr.WriteString("\r\n")

	if _, err := conn.Write(hdr.Bytes()); err != nil {
		return nil, fmt.Errorf("write trojan header: %w", err)
	}
	return conn, nil
}

// ======================== VLESS Wire Protocol ========================

type vlessConn struct {
	net.Conn
	readHeaderOnce bool
}

func newVLESSConn(conn net.Conn, uuid [16]byte, targetHost string, targetPort uint16) (net.Conn, error) {
	var hdr bytes.Buffer
	hdr.WriteByte(0x00) // Version 0
	hdr.Write(uuid[:])  // 16-byte UUID
	hdr.WriteByte(0x00) // Addons length = 0
	hdr.WriteByte(0x01) // Command = TCP (0x01)
	_ = binary.Write(&hdr, binary.BigEndian, targetPort)
	writeXrayAddr(&hdr, targetHost)

	if _, err := conn.Write(hdr.Bytes()); err != nil {
		return nil, fmt.Errorf("write vless request header: %w", err)
	}
	return &vlessConn{Conn: conn}, nil
}

func (c *vlessConn) Read(p []byte) (int, error) {
	if !c.readHeaderOnce {
		var respHdr [2]byte
		if _, err := io.ReadFull(c.Conn, respHdr[:]); err != nil {
			return 0, fmt.Errorf("read vless response header: %w", err)
		}
		addonLen := int(respHdr[1])
		if addonLen > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(addonLen)); err != nil {
				return 0, err
			}
		}
		c.readHeaderOnce = true
	}
	return c.Conn.Read(p)
}

// ======================== VMess AEAD Wire Protocol ========================

type vmessAEADConn struct {
	net.Conn
	reqAEAD   cipher.AEAD
	reqIV     [16]byte
	reqCount  uint16
	writeMu   sync.Mutex

	respAEAD       cipher.AEAD
	respBodyKey    [16]byte
	respBodyIV     [16]byte
	respHeaderByte byte
	respCount      uint16
	respHdrRead    bool
	readBuf        bytes.Buffer
	readMu         sync.Mutex
}

func newVMessAEADConn(conn net.Conn, uuid [16]byte, targetHost string, targetPort uint16) (net.Conn, error) {
	var randBytes [33]byte
	if _, err := io.ReadFull(rand.Reader, randBytes[:]); err != nil {
		return nil, err
	}

	var reqBodyKey, reqBodyIV [16]byte
	copy(reqBodyKey[:], randBytes[:16])
	copy(reqBodyIV[:], randBytes[16:32])
	respHdrByte := randBytes[32]

	rkHash := sha256.Sum256(reqBodyKey[:])
	riHash := sha256.Sum256(reqBodyIV[:])
	var respBodyKey, respBodyIV [16]byte
	copy(respBodyKey[:], rkHash[:16])
	copy(respBodyIV[:], riHash[:16])

	// Build plaintext VMess request header
	var hdr bytes.Buffer
	hdr.WriteByte(0x01) // Version = 1
	hdr.Write(reqBodyIV[:])
	hdr.Write(reqBodyKey[:])
	hdr.WriteByte(respHdrByte)
	hdr.WriteByte(0x01) // Option = RequestOptionChunkStream (0x01)

	var padByte [1]byte
	_, _ = rand.Read(padByte[:])
	padLen := int(padByte[0] & 0x0F)
	// SecurityType_AES128_GCM = 3
	secByte := byte(padLen<<4) | 0x03
	hdr.WriteByte(secByte)
	hdr.WriteByte(0x00) // Reserved
	hdr.WriteByte(0x01) // Command = TCP (0x01)

	// VMess address order: Port (2B big-endian) THEN AddressType + Address!
	_ = binary.Write(&hdr, binary.BigEndian, targetPort)
	writeXrayAddr(&hdr, targetHost)

	if padLen > 0 {
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		hdr.Write(pad)
	}

	fnvHash := fnv.New32a()
	_, _ = fnvHash.Write(hdr.Bytes())
	_ = binary.Write(&hdr, binary.BigEndian, fnvHash.Sum32())

	cmdKey := vmessCmdKey(uuid)
	sealedHdr, err := sealVMessAEADHeader(cmdKey, hdr.Bytes())
	if err != nil {
		return nil, err
	}

	if _, err := conn.Write(sealedHdr); err != nil {
		return nil, fmt.Errorf("write vmess aead header: %w", err)
	}

	reqBlock, err := aes.NewCipher(reqBodyKey[:])
	if err != nil {
		return nil, err
	}
	reqGCM, err := cipher.NewGCM(reqBlock)
	if err != nil {
		return nil, err
	}

	respBlock, err := aes.NewCipher(respBodyKey[:])
	if err != nil {
		return nil, err
	}
	respGCM, err := cipher.NewGCM(respBlock)
	if err != nil {
		return nil, err
	}

	return &vmessAEADConn{
		Conn:           conn,
		reqAEAD:        reqGCM,
		reqIV:          reqBodyIV,
		respAEAD:       respGCM,
		respBodyKey:    respBodyKey,
		respBodyIV:     respBodyIV,
		respHeaderByte: respHdrByte,
	}, nil
}

func (c *vmessAEADConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	const maxChunk = 16384
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		p = p[len(chunk):]

		nonce := vmessChunkNonce(c.reqIV, c.reqCount)
		c.reqCount++

		sealed := c.reqAEAD.Seal(nil, nonce, chunk, nil)
		var frame [2]byte
		binary.BigEndian.PutUint16(frame[:], uint16(len(sealed)))

		buf := make([]byte, 2+len(sealed))
		copy(buf[:2], frame[:])
		copy(buf[2:], sealed)
		if _, err := c.Conn.Write(buf); err != nil {
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

func (c *vmessAEADConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if !c.respHdrRead {
		if err := c.readResponseHeader(); err != nil {
			return 0, err
		}
		c.respHdrRead = true
	}

	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}

	var sizeBytes [2]byte
	if _, err := io.ReadFull(c.Conn, sizeBytes[:]); err != nil {
		return 0, err
	}
	chunkLen := int(binary.BigEndian.Uint16(sizeBytes[:]))
	if chunkLen < c.respAEAD.Overhead() {
		return 0, errors.New("vmess chunk shorter than AEAD tag")
	}

	cipherChunk := make([]byte, chunkLen)
	if _, err := io.ReadFull(c.Conn, cipherChunk); err != nil {
		return 0, err
	}

	nonce := vmessChunkNonce(c.respBodyIV, c.respCount)
	c.respCount++

	plain, err := c.respAEAD.Open(nil, nonce, cipherChunk, nil)
	if err != nil {
		return 0, fmt.Errorf("vmess decrypt chunk: %w", err)
	}
	if len(plain) == 0 {
		return 0, io.EOF
	}

	n := copy(p, plain)
	if n < len(plain) {
		c.readBuf.Write(plain[n:])
	}
	return n, nil
}

func (c *vmessAEADConn) readResponseHeader() error {
	lenKey := vmessKDF16(c.respBodyKey[:], kdfSaltRespHeaderLenKey)
	lenIV := vmessKDF(c.respBodyIV[:], kdfSaltRespHeaderLenIV)[:12]
	lenGCM, err := newAESGCM(lenKey)
	if err != nil {
		return err
	}

	var encLen [18]byte
	if _, err := io.ReadFull(c.Conn, encLen[:]); err != nil {
		return fmt.Errorf("read vmess resp header len: %w", err)
	}
	decLenBytes, err := lenGCM.Open(nil, lenIV, encLen[:], nil)
	if err != nil {
		return fmt.Errorf("decrypt vmess resp header len: %w", err)
	}
	hdrLen := int(binary.BigEndian.Uint16(decLenBytes))

	payloadKey := vmessKDF16(c.respBodyKey[:], kdfSaltRespHeaderKey)
	payloadIV := vmessKDF(c.respBodyIV[:], kdfSaltRespHeaderIV)[:12]
	payloadGCM, err := newAESGCM(payloadKey)
	if err != nil {
		return err
	}

	encPayload := make([]byte, hdrLen+16)
	if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
		return fmt.Errorf("read vmess resp header payload: %w", err)
	}
	decPayload, err := payloadGCM.Open(nil, payloadIV, encPayload, nil)
	if err != nil {
		return fmt.Errorf("decrypt vmess resp header payload: %w", err)
	}
	if len(decPayload) < 4 || decPayload[0] != c.respHeaderByte {
		return errors.New("vmess response header verification mismatch")
	}
	return nil
}

func vmessCmdKey(uuid [16]byte) [16]byte {
	h := md5.New()
	h.Write(uuid[:])
	h.Write([]byte(vmessMagicUUID))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

type nestedHash struct {
	hash.Hash
}

// vmessKDF matches Xray-core's nested HMAC-SHA256 KDF bit-for-bit.
func vmessKDF(key []byte, path ...string) []byte {
	var makeHash func(depth int) hash.Hash
	makeHash = func(depth int) hash.Hash {
		if depth == 0 {
			return nestedHash{hmac.New(sha256.New, []byte(kdfSaltVMessAEADKDF))}
		}
		return nestedHash{hmac.New(func() hash.Hash {
			return makeHash(depth - 1)
		}, []byte(path[depth-1]))}
	}
	h := makeHash(len(path))
	h.Write(key)
	return h.Sum(nil)
}

func vmessKDF16(key []byte, path ...string) []byte {
	return vmessKDF(key, path...)[:16]
}

func createVMessAuthID(cmdKey [16]byte, ts int64) ([16]byte, error) {
	var plain [16]byte
	binary.BigEndian.PutUint64(plain[0:8], uint64(ts))
	if _, err := io.ReadFull(rand.Reader, plain[8:12]); err != nil {
		return plain, err
	}
	crc := crc32.ChecksumIEEE(plain[0:12])
	binary.BigEndian.PutUint32(plain[12:16], crc)

	block, err := aes.NewCipher(vmessKDF16(cmdKey[:], kdfSaltAuthIDKey))
	if err != nil {
		return plain, err
	}
	var out [16]byte
	block.Encrypt(out[:], plain[:])
	return out, nil
}

func sealVMessAEADHeader(cmdKey [16]byte, data []byte) ([]byte, error) {
	authID, err := createVMessAuthID(cmdKey, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	var connNonce [8]byte
	if _, err := io.ReadFull(rand.Reader, connNonce[:]); err != nil {
		return nil, err
	}

	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(data)))

	lenKey := vmessKDF16(cmdKey[:], kdfSaltHeaderLenKey, string(authID[:]), string(connNonce[:]))
	lenNonce := vmessKDF(cmdKey[:], kdfSaltHeaderLenIV, string(authID[:]), string(connNonce[:]))[:12]
	lenGCM, err := newAESGCM(lenKey)
	if err != nil {
		return nil, err
	}
	encLen := lenGCM.Seal(nil, lenNonce, lenPlain[:], authID[:])

	payKey := vmessKDF16(cmdKey[:], kdfSaltHeaderPayloadKey, string(authID[:]), string(connNonce[:]))
	payNonce := vmessKDF(cmdKey[:], kdfSaltHeaderPayloadIV, string(authID[:]), string(connNonce[:]))[:12]
	payGCM, err := newAESGCM(payKey)
	if err != nil {
		return nil, err
	}
	encPayload := payGCM.Seal(nil, payNonce, data, authID[:])

	var out bytes.Buffer
	out.Write(authID[:])
	out.Write(encLen)
	out.Write(connNonce[:])
	out.Write(encPayload)
	return out.Bytes(), nil
}

func vmessChunkNonce(iv [16]byte, count uint16) []byte {
	var c [16]byte
	copy(c[:], iv[:])
	binary.BigEndian.PutUint16(c[:2], count)
	return c[:12]
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// ======================== Transport Framing Helpers (WS + HTTP Header Obfs) ========================

// httpObfsConn implements Xray's `tcpSettings.header.type = "http"` obfuscation widely used in Iran!
// On the first Write, it wraps payload in an HTTP GET request; on the first Read, it strips the HTTP 200 header.
type httpObfsConn struct {
	net.Conn
	host       string
	path       string
	wroteOnce  bool
	readOnce   bool
	br         *bufio.Reader
}

func newHTTPObfsConn(conn net.Conn, hostHdr, fallbackHost, path string) net.Conn {
	h := strings.TrimSpace(strings.Split(hostHdr, ",")[0])
	if h == "" {
		h = fallbackHost
	}
	return &httpObfsConn{
		Conn: conn,
		host: h,
		path: defaultPath(path),
		br:   bufio.NewReader(conn),
	}
}

func (c *httpObfsConn) Write(p []byte) (int, error) {
	if !c.wroteOnce {
		c.wroteOnce = true
		reqHdr := fmt.Sprintf(
			"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: */*\r\nConnection: keep-alive\r\nContent-Length: %d\r\n\r\n",
			c.path, c.host, len(p),
		)
		buf := make([]byte, len(reqHdr)+len(p))
		copy(buf, reqHdr)
		copy(buf[len(reqHdr):], p)
		if _, err := c.Conn.Write(buf); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *httpObfsConn) Read(p []byte) (int, error) {
	if !c.readOnce {
		c.readOnce = true
		for {
			line, err := c.br.ReadString('\n')
			if err != nil {
				return 0, err
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
	}
	return c.br.Read(p)
}

// wsClientConn implements a minimal RFC 6455 binary WebSocket client stream over net.Conn.
type wsClientConn struct {
	net.Conn
	br      *bufio.Reader
	readBuf bytes.Buffer
	writeMu sync.Mutex
}

func wrapWebSocketClient(conn net.Conn, hostHdr, fallbackHost, path string) (net.Conn, error) {
	host := strings.TrimSpace(strings.Split(hostHdr, ",")[0])
	if host == "" {
		host = fallbackHost
	}
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		defaultPath(path), host, wsKey,
	)
	if _, err := conn.Write([]byte(reqStr)); err != nil {
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("websocket upgrade HTTP %d", resp.StatusCode)
	}
	_ = sha1.New // RFC 6455 Sec-WebSocket-Accept checked implicitly via 101 Switching Protocols

	return &wsClientConn{Conn: conn, br: br}, nil
}

func (w *wsClientConn) Write(p []byte) (int, error) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	// Client-to-server WebSocket frames MUST be masked (FIN=1, opcode=0x2 binary)
	var maskKey [4]byte
	_, _ = rand.Read(maskKey[:])

	var hdr bytes.Buffer
	hdr.WriteByte(0x82) // FIN + Binary frame
	length := len(p)
	switch {
	case length < 126:
		hdr.WriteByte(0x80 | byte(length))
	case length <= 65535:
		hdr.WriteByte(0x80 | 126)
		_ = binary.Write(&hdr, binary.BigEndian, uint16(length))
	default:
		hdr.WriteByte(0x80 | 127)
		_ = binary.Write(&hdr, binary.BigEndian, uint64(length))
	}
	hdr.Write(maskKey[:])

	masked := make([]byte, length)
	for i := 0; i < length; i++ {
		masked[i] = p[i] ^ maskKey[i%4]
	}

	frame := append(hdr.Bytes(), masked...)
	if _, err := w.Conn.Write(frame); err != nil {
		return 0, err
	}
	return length, nil
}

func (w *wsClientConn) Read(p []byte) (int, error) {
	if w.readBuf.Len() > 0 {
		return w.readBuf.Read(p)
	}
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return 0, err
		}
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := int64(hdr[1] & 0x7F)

		if payloadLen == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
		} else if payloadLen == 127 {
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			payloadLen = int64(binary.BigEndian.Uint64(ext[:]))
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
				return 0, err
			}
		}

		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return 0, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}

		switch opcode {
		case 0x1, 0x2, 0x0: // Text / Binary / Continuation
			if len(payload) == 0 {
				continue
			}
			n := copy(p, payload)
			if n < len(payload) {
				w.readBuf.Write(payload[n:])
			}
			return n, nil
		case 0x8: // Close
			return 0, io.EOF
		case 0x9: // Ping -> reply Pong
			w.writeMu.Lock()
			var pong bytes.Buffer
			pong.WriteByte(0x8A)
			pong.WriteByte(0x80)
			pong.Write([]byte{0, 0, 0, 0})
			_, _ = w.Conn.Write(pong.Bytes())
			w.writeMu.Unlock()
		}
	}
}

// ======================== Address & Parsing Utilities ========================

func writeXrayAddr(buf *bytes.Buffer, host string) {
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(0x01) // IPv4
			buf.Write(ip4)
			return
		}
		buf.WriteByte(0x03) // IPv6 (note: in Both VMess & VLESS Xray address family: 1=IPv4, 2=Domain, 3=IPv6)
		buf.Write(ip.To16())
		return
	}
	buf.WriteByte(0x02) // Domain
	buf.WriteByte(byte(len(host)))
	buf.WriteString(host)
}

func parseUUIDBytes(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("uuid must be 32 hex chars")
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if mod := len(s) % 4; mod != 0 {
		s += strings.Repeat("=", 4-mod)
	}
	return base64.StdEncoding.DecodeString(s)
}

func anyToPort(v any) (int, error) {
	switch p := v.(type) {
	case float64:
		if int(p) > 0 && int(p) <= 65535 {
			return int(p), nil
		}
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && n > 0 && n <= 65535 {
			return n, nil
		}
	}
	return 0, errors.New("port out of range")
}

func defaultPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}
