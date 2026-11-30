package proxy

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"hash"
	"hash/crc32"
	"net"
	"testing"
)

// Exact verbatim Xray-core KDF reference implementation to verify bit-for-bit parity.
func xrayRefKDF(key []byte, path ...string) []byte {
	type hash2 struct{ hash.Hash }
	hmacf := hmac.New(sha256.New, []byte(kdfSaltVMessAEADKDF))
	for _, v := range path {
		prev := hmacf
		first := true
		hmacf = hmac.New(func() hash.Hash {
			if first {
				first = false
				return hash2{prev}
			}
			return prev
		}, []byte(v))
	}
	hmacf.Write(key)
	return hmacf.Sum(nil)
}

func TestVMessKDFAndAEADHeaderParityWithXray(t *testing.T) {
	uuid, err := parseUUIDBytes("f71bcff5-5d24-4053-bab3-ae21ee64ae41")
	if err != nil {
		t.Fatal(err)
	}
	cmdKey := vmessCmdKey(uuid)

	got := vmessKDF(cmdKey[:], kdfSaltHeaderPayloadKey, "auth123456789012", "nonce123")
	want := xrayRefKDF(cmdKey[:], kdfSaltHeaderPayloadKey, "auth123456789012", "nonce123")
	if !bytes.Equal(got, want) {
		t.Fatalf("KDF mismatch:\ngot:  %x\nwant: %x", got, want)
	}

	// Test sealing & opening a VMess AEAD header just like Xray server's OpenVMessAEADHeader
	samplePayload := []byte("hello-xray-vmess-aead-header")
	sealed, err := sealVMessAEADHeader(cmdKey, samplePayload)
	if err != nil {
		t.Fatal(err)
	}

	var authID [16]byte
	copy(authID[:], sealed[:16])

	// Verify AuthID decrypts with valid CRC32
	aesBlock, _ := aes.NewCipher(vmessKDF16(cmdKey[:], kdfSaltAuthIDKey))
	var plainAuth [16]byte
	aesBlock.Decrypt(plainAuth[:], authID[:])
	wantCRC := crc32.ChecksumIEEE(plainAuth[:12])
	gotCRC := binary.BigEndian.Uint32(plainAuth[12:16])
	if wantCRC != gotCRC {
		t.Fatalf("AuthID CRC mismatch: want %x got %x", wantCRC, gotCRC)
	}

	encLen := sealed[16:34]
	connNonce := sealed[34:42]
	encData := sealed[42:]

	lenKey := vmessKDF16(cmdKey[:], kdfSaltHeaderLenKey, string(authID[:]), string(connNonce))
	lenNonce := vmessKDF(cmdKey[:], kdfSaltHeaderLenIV, string(authID[:]), string(connNonce))[:12]
	lenGCM, _ := newAESGCM(lenKey)
	decLenBytes, err := lenGCM.Open(nil, lenNonce, encLen, authID[:])
	if err != nil {
		t.Fatalf("decrypt header length failed: %v", err)
	}
	decLen := int(binary.BigEndian.Uint16(decLenBytes))
	if decLen != len(samplePayload) {
		t.Fatalf("expected length %d, got %d", len(samplePayload), decLen)
	}

	payKey := vmessKDF16(cmdKey[:], kdfSaltHeaderPayloadKey, string(authID[:]), string(connNonce))
	payNonce := vmessKDF(cmdKey[:], kdfSaltHeaderPayloadIV, string(authID[:]), string(connNonce))[:12]
	payGCM, _ := newAESGCM(payKey)
	decPayload, err := payGCM.Open(nil, payNonce, encData, authID[:])
	if err != nil {
		t.Fatalf("decrypt header payload failed: %v", err)
	}
	if !bytes.Equal(decPayload, samplePayload) {
		t.Fatalf("payload mismatch")
	}
}

func TestParseVMessAndVLESSLinks(t *testing.T) {
	rawJSON := `{"v":"2","ps":"test-vmess","add":"198.51.100.25","port":"10935","id":"f71bcff5-5d24-4053-bab3-ae21ee64ae41","aid":"0","scy":"auto","net":"tcp","type":"none","host":"","path":"","tls":""}`
	vmLink := "vmess://" + base64.StdEncoding.EncodeToString([]byte(rawJSON))

	parsedVM, err := ParseShareLink(vmLink)
	if err != nil {
		t.Fatalf("ParseShareLink(vmess) failed: %v", err)
	}
	if parsedVM.Scheme != "vmess" || parsedVM.ServerHost != "198.51.100.25" || parsedVM.ServerPort != 10935 || parsedVM.Network != "tcp" {
		t.Fatalf("unexpected parsed vmess: %+v", parsedVM)
	}
	if ExtractServerHost(vmLink) != "198.51.100.25" {
		t.Fatalf("unexpected ExtractServerHost: %s", ExtractServerHost(vmLink))
	}

	vlLink := "vless://11111111-2222-3333-4444-555555555555@example.com:2086?encryption=none&host=example.com&path=%2Fws&security=tls&type=ws#Remark"
	parsedVL, err := ParseShareLink(vlLink)
	if err != nil {
		t.Fatalf("ParseShareLink(vless) failed: %v", err)
	}
	if parsedVL.Scheme != "vless" || parsedVL.ServerHost != "example.com" || parsedVL.ServerPort != 2086 || parsedVL.Network != "ws" || !parsedVL.TLS || parsedVL.Path != "/ws" {
		t.Fatalf("unexpected parsed vless: %+v", parsedVL)
	}

	// Test full duplex VMess chunk stream over net.Pipe
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	// Verify VLESS framing over net.Pipe
	go func() {
		buf := make([]byte, 128)
		n, _ := sConn.Read(buf)
		if n > 0 {
			_, _ = sConn.Write([]byte{0x00, 0x00}) // VLESS 2-byte response header
			_, _ = sConn.Write([]byte("PONG"))
		}
	}()

	vlClient, err := newVLESSConn(cConn, parsedVL.UUID, "api.telegram.org", 443)
	if err != nil {
		t.Fatalf("newVLESSConn failed: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := vlClient.Read(reply); err != nil || string(reply) != "PONG" {
		t.Fatalf("unexpected VLESS read: %q err=%v", string(reply), err)
	}
}
