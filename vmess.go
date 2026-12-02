package main

// VMess client: URI parsing and the modern VMess AEAD transport. Only the AEAD
// request header is implemented (that is what current v2ray/Xray servers accept
// by default). alterId/aid is parsed from links but ignored, exactly like every
// current client: the AEAD handshake is always used.
//
// Wire format (v2ray-core v5, proxy/vmess/encoding):
//   - request header: 16-byte AuthID + AES-128-GCM(2-byte length) + 8-byte
//     connection nonce + AES-128-GCM(header payload). The header payload holds
//     the body IV/key, the response-header byte, options (ChunkStream), the
//     security nibble and target (port first, then address).
//   - body: length-prefixed AEAD chunks; a chunk whose ciphertext is exactly
//     the AEAD overhead (16 bytes) is the end-of-stream marker. We negotiate
//     plain (unmasked, no padding) chunk sizes, which the server honours as
//     long as the ChunkMasking option bit is not set.
//
// Reference: v2ray-core proxy/vmess/encoding/{client,server,auth}.go and
// proxy/vmess/aead/{authid,encrypt,kdf}.go.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	vmessSecurityAES128GCM        = 3
	vmessSecurityCHACHA20POLY1305 = 4
	vmessSecurityNONE             = 5

	// Request option ChunkStream only: plain (unmasked) 2-byte sizes, no
	// global padding. Avoids SHAKE128 for size masking.
	vmessOptionChunkStream = 0x01

	vmessAEADKDFSaltConst = "VMess AEAD KDF"
	vmessKDFAuthIDKey     = "AES Auth ID Encryption"
	vmessKDFHeaderLenKey  = "VMess Header AEAD Key_Length"
	vmessKDFHeaderLenIV   = "VMess Header AEAD Nonce_Length"
	vmessKDFHeaderKey     = "VMess Header AEAD Key"
	vmessKDFHeaderIV      = "VMess Header AEAD Nonce"
	vmessKDFRespLenKey    = "AEAD Resp Header Len Key"
	vmessKDFRespLenIV     = "AEAD Resp Header Len IV"
	vmessKDFRespKey       = "AEAD Resp Header Key"
	vmessKDFRespIV        = "AEAD Resp Header IV"
)

// vmessKDF implements the HMAC-SHA256 KDF chain used by VMess AEAD:
// HMAC(HMAC(...HMAC("VMess AEAD KDF", path[0]), path[1])..., key).
func vmessKDF(key []byte, path ...string) []byte {
	var pr func() hash.Hash = func() hash.Hash {
		return hmac.New(sha256.New, []byte(vmessAEADKDFSaltConst))
	}
	for _, v := range path {
		v := v
		parent := pr
		pr = func() hash.Hash { return hmac.New(parent, []byte(v)) }
	}
	h := pr()
	h.Write(key)
	return h.Sum(nil)
}

func vmessKDF16(key []byte, path ...string) []byte {
	return vmessKDF(key, path...)[:16]
}

func vmessAESGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// vmessChachaKey expands a 16-byte VMess body key into the 32-byte
// chacha20-poly1305 key used by v2ray (MD5(b) || MD5(MD5(b)[:16])).
func vmessChachaKey(b []byte) []byte {
	key := make([]byte, 32)
	t := md5.Sum(b)
	copy(key, t[:])
	t = md5.Sum(key[:16])
	copy(key[16:], t[:])
	return key
}

func vmessBodyAEAD(sec byte, key []byte) (cipher.AEAD, error) {
	if sec == vmessSecurityCHACHA20POLY1305 {
		return newChaCha20Poly1305(vmessChachaKey(key))
	}
	return vmessAESGCM(key)
}

// vmessCmdKey = MD5(uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21").
func vmessCmdKey(uuid []byte) []byte {
	h := md5.New()
	h.Write(uuid)
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	return h.Sum(nil)
}

// vmessCreateAuthID builds the 16-byte AuthID: AES-ECB over
// [8B timestamp][4B random][4B crc32(first 12 bytes)].
func vmessCreateAuthID(cmdKey []byte, ts int64) [16]byte {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[0:8], uint64(ts))
	if _, err := io.ReadFull(rand.Reader, buf[8:12]); err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint32(buf[12:16], crc32.ChecksumIEEE(buf[:12]))
	block, err := aes.NewCipher(vmessKDF16(cmdKey, vmessKDFAuthIDKey))
	if err != nil {
		panic(err)
	}
	var out [16]byte
	block.Encrypt(out[:], buf[:])
	return out
}

// vmessSealHeader encrypts a request-header payload with the AEAD scheme and
// returns AuthID || encrypted length || connection nonce || encrypted payload.
func vmessSealHeader(cmdKey, data []byte) []byte {
	authID := vmessCreateAuthID(cmdKey, time.Now().Unix())
	nonce := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		panic(err)
	}

	lenKey := vmessKDF16(cmdKey, vmessKDFHeaderLenKey, string(authID[:]), string(nonce))
	lenIV := vmessKDF(cmdKey, vmessKDFHeaderLenIV, string(authID[:]), string(nonce))[:12]
	lenAEAD, err := vmessAESGCM(lenKey)
	if err != nil {
		panic(err)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(data)))
	lenCT := lenAEAD.Seal(nil, lenIV, lenBuf[:], authID[:])

	payKey := vmessKDF16(cmdKey, vmessKDFHeaderKey, string(authID[:]), string(nonce))
	payIV := vmessKDF(cmdKey, vmessKDFHeaderIV, string(authID[:]), string(nonce))[:12]
	payAEAD, err := vmessAESGCM(payKey)
	if err != nil {
		panic(err)
	}
	payCT := payAEAD.Seal(nil, payIV, data, authID[:])

	out := make([]byte, 0, 16+len(lenCT)+len(nonce)+len(payCT))
	out = append(out, authID[:]...)
	out = append(out, lenCT...)
	out = append(out, nonce...)
	out = append(out, payCT...)
	return out
}

// vmessRequestHeader builds the plaintext request header for a TCP stream:
// [version][bodyIV 16][bodyKey 16][respHeader][option][sec|padLen][reserved]
// [command][port 2][addr][padding][fnv1a 4].
func vmessRequestHeader(target string, bodyIV, bodyKey []byte, respHdr byte, sec byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, errors.New("bad target port")
	}

	var padByte [1]byte
	if _, err := io.ReadFull(rand.Reader, padByte[:]); err != nil {
		return nil, err
	}
	padLen := padByte[0] & 0x0f

	buf := make([]byte, 0, 64+len(host)+int(padLen))
	buf = append(buf, 1) // version
	buf = append(buf, bodyIV...)
	buf = append(buf, bodyKey...)
	buf = append(buf, respHdr)
	buf = append(buf, vmessOptionChunkStream)
	buf = append(buf, padLen<<4|sec)
	buf = append(buf, 0) // reserved
	buf = append(buf, 1) // command: TCP

	// Address/port: port first (VMess uses PortThenAddress).
	buf = append(buf, byte(port>>8), byte(port))
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 1)
			buf = append(buf, ip4...)
		} else {
			buf = append(buf, 3)
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("hostname too long")
		}
		buf = append(buf, 2, byte(len(host)))
		buf = append(buf, host...)
	}

	if padLen > 0 {
		pad := make([]byte, padLen)
		if _, err := io.ReadFull(rand.Reader, pad); err != nil {
			return nil, err
		}
		buf = append(buf, pad...)
	}

	h := fnv.New32a()
	h.Write(buf)
	var cs [4]byte
	binary.BigEndian.PutUint32(cs[:], h.Sum32())
	buf = append(buf, cs[:]...)
	return buf, nil
}

// vmessLinkJSON is the usual vmess:// base64-JSON share link.
type vmessLinkJSON struct {
	V           string `json:"v"`
	PS          string `json:"ps"`
	Add         string `json:"add"`
	Port        any    `json:"port"`
	ID          string `json:"id"`
	Aid         any    `json:"aid"`
	Scy         string `json:"scy"`
	Net         string `json:"net"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	TLS         string `json:"tls"`
	Security    string `json:"security"`
	SNI         string `json:"sni"`
	Alpn        string `json:"alpn"`
	FP          string `json:"fp"`
	PBK         string `json:"pbk"`
	SID         string `json:"sid"`
	SPX         string `json:"spx"`
	Flow        string `json:"flow"`
	ServiceName string `json:"serviceName"`
	Authority   string `json:"authority"`
	Mode        string `json:"mode"`
}

func jsonAnyString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case json.Number:
		return x.String()
	}
	return ""
}

// parseVmessLink parses the base64-JSON form of vmess:// share links.
func parseVmessLink(link string) (*Config, error) {
	s := strings.TrimSpace(link)
	if len(s) < 8 || !strings.EqualFold(s[:8], "vmess://") {
		return nil, errors.New("vmess: bad scheme")
	}
	body := s[8:]
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	raw, ok := b64decodeAny(body)
	if !ok {
		return nil, errors.New("vmess: cannot decode link body")
	}
	var v vmessLinkJSON
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("vmess: bad JSON: %w", err)
	}
	if strings.TrimSpace(v.Add) == "" {
		return nil, errors.New("vmess: missing server address")
	}
	c := &Config{Scheme: "vmess", Name: strings.TrimSpace(v.PS)}
	var err error
	c.UUID, err = parseUUID(strings.TrimSpace(v.ID))
	if err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	c.Server = strings.TrimSpace(v.Add)
	portStr := jsonAnyString(v.Port)
	if portStr == "" {
		portStr = "443"
	}
	c.Port, err = strconv.Atoi(portStr)
	if err != nil || c.Port <= 0 || c.Port > 65535 {
		return nil, fmt.Errorf("vmess: bad port %q", portStr)
	}

	c.Type = strings.ToLower(strings.TrimSpace(v.Net))
	switch c.Type {
	case "", "tcp", "raw":
		c.Type = "tcp"
	case "ws":
		c.Type = "ws"
	case "grpc":
		c.Type = "grpc"
	case "xhttp":
		c.Type = "xhttp"
	case "h2":
		c.Type = "h2"
	default:
		return nil, fmt.Errorf("vmess: unsupported transport %q (tcp, ws, grpc, xhttp)", v.Net)
	}

	// "tls" is the authoritative TLS field. Some generators emit the VMess
	// encryption method ("auto", cipher names) in "security" instead of
	// "scy", so that value must not be mistaken for a TLS mode.
	tlsMode := strings.ToLower(strings.TrimSpace(v.TLS))
	if tlsMode == "" {
		switch s := strings.ToLower(strings.TrimSpace(v.Security)); s {
		case "tls", "reality", "none":
			tlsMode = s
		}
	}
	switch tlsMode {
	case "", "none", "auto":
		c.Security = "none"
	case "tls":
		c.Security = "tls"
	case "reality":
		c.Security = "reality"
	default:
		return nil, fmt.Errorf("vmess: unsupported security %q", tlsMode)
	}

	c.SNI = v.SNI
	c.Host = v.Host
	c.Path = def(v.Path, "/")
	c.Alpn = splitList(v.Alpn)
	c.PublicKey = v.PBK
	c.ShortID = v.SID
	c.Fingerprint = v.FP
	c.SpiderX = v.SPX
	c.ServiceName = v.ServiceName
	c.Authority = v.Authority
	c.XHTTPMode = v.Mode
	if c.ServiceName == "" && c.Type == "grpc" {
		c.ServiceName = v.Path
	}
	if v.Flow != "" {
		return nil, fmt.Errorf("vmess: unsupported flow %q", v.Flow)
	}
	if aid := jsonAnyString(v.Aid); aid != "" {
		c.AlterID, _ = strconv.Atoi(aid) // parsed for compatibility; AEAD ignores it
	}

	scy := strings.ToLower(strings.TrimSpace(v.Scy))
	if scy == "" {
		// Legacy links that predate "scy" keep the encryption method in
		// "security"; treat it as such when it names a cipher.
		switch s := strings.ToLower(strings.TrimSpace(v.Security)); s {
		case "auto", "aes-128-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305":
			scy = s
		}
	}
	switch scy {
	case "", "auto", "aes-128-gcm":
		c.VMessSecurity = vmessSecurityAES128GCM
	case "chacha20-poly1305", "chacha20-ietf-poly1305":
		c.VMessSecurity = vmessSecurityCHACHA20POLY1305
	case "none", "zero":
		// Xray removed SecurityType_NONE/LEGACY from its enum, so such links
		// are rejected by every current server as "unknown security type".
		return nil, errors.New(`vmess: security "none" is not supported by Xray (use aes-128-gcm or chacha20-poly1305)`)
	default:
		return nil, fmt.Errorf("vmess: unsupported security %q (auto, aes-128-gcm, chacha20-poly1305)", scy)
	}

	if c.Security == "reality" {
		if c.Type != "tcp" && c.Type != "grpc" && c.Type != "xhttp" {
			return nil, errors.New("vmess: security=reality supports only tcp, grpc and xhttp")
		}
		if c.PublicKey == "" {
			return nil, errors.New("vmess: security=reality requires pbk")
		}
	}
	return c, nil
}

// vmessChunkNonce mirrors v2ray's GenerateChunkNonce: a copy of the 16-byte IV
// whose first two bytes are replaced by a big-endian counter, truncated to the
// AEAD nonce size (12 for both AES-GCM and chacha20-poly1305).
type vmessChunkNonce struct {
	iv    []byte
	count uint16
}

func newVMessChunkNonce(iv []byte) *vmessChunkNonce {
	return &vmessChunkNonce{iv: append([]byte(nil), iv...)}
}

func (g *vmessChunkNonce) next() []byte {
	binary.BigEndian.PutUint16(g.iv, g.count)
	g.count++
	return g.iv[:12]
}

// vmessConn adapts a VMess stream to net.Conn. It writes AEAD chunks on Write
// and decrypts length-prefixed AEAD chunks on Read, consuming the AEAD response
// header before the first payload byte.
type vmessConn struct {
	net.Conn
	sec   byte
	wAEAD cipher.AEAD
	rAEAD cipher.AEAD
	wNon  *vmessChunkNonce
	rNon  *vmessChunkNonce

	respKey [16]byte
	respIV  [16]byte
	rHdr    byte

	wmu sync.Mutex

	rmu   sync.Mutex
	rInit bool
	rBuf  []byte
	rErr  error

	closeOnce sync.Once
	closed    atomic.Bool
}

func newVMessConn(conn net.Conn, sec byte, reqKey, reqIV []byte, respHdr byte) (*vmessConn, error) {
	if len(reqKey) != 16 || len(reqIV) != 16 {
		return nil, errors.New("vmess: bad session key material")
	}
	v := &vmessConn{Conn: conn, sec: sec, rHdr: respHdr}
	if sec != vmessSecurityNONE {
		aead, err := vmessBodyAEAD(sec, reqKey)
		if err != nil {
			return nil, err
		}
		v.wAEAD = aead
		v.wNon = newVMessChunkNonce(reqIV)
	}
	// The response header and body keys are SHA-256 of the request key/IV.
	rk := sha256.Sum256(reqKey)
	ri := sha256.Sum256(reqIV)
	copy(v.respKey[:], rk[:16])
	copy(v.respIV[:], ri[:16])
	if sec != vmessSecurityNONE {
		aead, err := vmessBodyAEAD(sec, v.respKey[:])
		if err != nil {
			return nil, err
		}
		v.rAEAD = aead
		v.rNon = newVMessChunkNonce(v.respIV[:])
	}
	return v, nil
}

func (v *vmessConn) Write(p []byte) (int, error) {
	if v.closed.Load() {
		return 0, net.ErrClosed
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 16*1024 {
			n = 16 * 1024
		}
		if err := v.writeChunk(p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (v *vmessConn) writeChunk(b []byte) error {
	var sz uint16
	body := b
	if v.sec != vmessSecurityNONE {
		body = v.wAEAD.Seal(nil, v.wNon.next(), b, nil)
		sz = uint16(len(body))
	} else {
		sz = uint16(len(b))
	}
	out := make([]byte, 2+len(body))
	binary.BigEndian.PutUint16(out[:2], sz)
	copy(out[2:], body)
	_, err := v.Conn.Write(out)
	return err
}

func (v *vmessConn) Read(p []byte) (int, error) {
	v.rmu.Lock()
	defer v.rmu.Unlock()
	for len(v.rBuf) == 0 {
		if v.rErr != nil {
			return 0, v.rErr
		}
		if !v.rInit {
			if err := v.readRespHeaderLocked(); err != nil {
				v.rErr = err
				return 0, err
			}
			v.rInit = true
		}
		b, err := v.readChunkLocked()
		if err != nil {
			v.rErr = err
			return 0, err
		}
		v.rBuf = b
	}
	n := copy(p, v.rBuf)
	v.rBuf = v.rBuf[n:]
	return n, nil
}

// readRespHeaderLocked consumes the AEAD-encrypted response header. Its keys
// are derived from the SHA-256 of the request body key/IV, and the plaintext
// starts with [respHeader][option][command][length].
func (v *vmessConn) readRespHeaderLocked() error {
	lenCT := make([]byte, 18)
	if _, err := io.ReadFull(v.Conn, lenCT); err != nil {
		return err
	}
	lenAEAD, err := vmessAESGCM(vmessKDF16(v.respKey[:], vmessKDFRespLenKey))
	if err != nil {
		return err
	}
	lenIV := vmessKDF(v.respIV[:], vmessKDFRespLenIV)[:12]
	lenBuf, err := lenAEAD.Open(nil, lenIV, lenCT, nil)
	if err != nil {
		return fmt.Errorf("vmess: response header length: %w", err)
	}
	if len(lenBuf) != 2 {
		return errors.New("vmess: bad response header length")
	}
	hlen := int(binary.BigEndian.Uint16(lenBuf))
	if hlen < 4 || hlen > 64*1024 {
		return fmt.Errorf("vmess: bad response header size %d", hlen)
	}

	payAEAD, err := vmessAESGCM(vmessKDF16(v.respKey[:], vmessKDFRespKey))
	if err != nil {
		return err
	}
	payIV := vmessKDF(v.respIV[:], vmessKDFRespIV)[:12]
	ct := make([]byte, hlen+16)
	if _, err := io.ReadFull(v.Conn, ct); err != nil {
		return err
	}
	hdr, err := payAEAD.Open(nil, payIV, ct, nil)
	if err != nil {
		return fmt.Errorf("vmess: response header: %w", err)
	}
	if len(hdr) < 4 || hdr[0] != v.rHdr {
		return errors.New("vmess: response header mismatch")
	}
	return nil
}

func (v *vmessConn) readChunkLocked() ([]byte, error) {
	var sz [2]byte
	if _, err := io.ReadFull(v.Conn, sz[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(sz[:]))
	if v.sec == vmessSecurityNONE {
		if n == 0 {
			return nil, io.EOF
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(v.Conn, b); err != nil {
			return nil, err
		}
		return b, nil
	}
	if n == 16 { // empty payload: end-of-stream marker
		var tag [16]byte
		if _, err := io.ReadFull(v.Conn, tag[:]); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	if n < 16 {
		return nil, fmt.Errorf("vmess: bad chunk size %d", n)
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(v.Conn, ct); err != nil {
		return nil, err
	}
	pt, err := v.rAEAD.Open(nil, v.rNon.next(), ct, nil)
	if err != nil {
		return nil, fmt.Errorf("vmess: chunk: %w", err)
	}
	return pt, nil
}

func (v *vmessConn) Close() error {
	v.closeOnce.Do(func() {
		v.closed.Store(true)
	})
	return v.Conn.Close()
}

// vmessOpen connects to target through a VMess server: it opens the transport,
// writes the AEAD request header and wraps the stream in vmessConn.
func vmessOpen(c *Config, target string) (net.Conn, error) {
	stream, err := c.openStream()
	if err != nil {
		return nil, err
	}
	var reqKey, reqIV [16]byte
	if _, err := io.ReadFull(rand.Reader, reqKey[:]); err != nil {
		stream.Close()
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, reqIV[:]); err != nil {
		stream.Close()
		return nil, err
	}
	var hb [1]byte
	if _, err := io.ReadFull(rand.Reader, hb[:]); err != nil {
		stream.Close()
		return nil, err
	}
	hdr, err := vmessRequestHeader(target, reqIV[:], reqKey[:], hb[0], c.VMessSecurity)
	if err != nil {
		stream.Close()
		return nil, err
	}
	sealed := vmessSealHeader(vmessCmdKey(c.UUID), hdr)
	stream.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := stream.Write(sealed); err != nil {
		stream.Close()
		return nil, fmt.Errorf("vmess: send header: %w", err)
	}
	stream.SetWriteDeadline(time.Time{})
	return newVMessConn(stream, c.VMessSecurity, reqKey[:], reqIV[:], hb[0])
}
