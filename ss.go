package main

// Shadowsocks client: URI parsing and AEAD transport.
// Supported ciphers: aes-128-gcm, aes-192-gcm, aes-256-gcm,
// chacha20-ietf-poly1305 (AEAD-2017) and the AEAD-2022 family
// 2022-blake3-aes-{128,256}-gcm / 2022-blake3-chacha20-poly1305 (SIP022).
// Plugins are not supported.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const ssMaxChunk = 0x3FFF

type ssMethod struct {
	keyLen   int
	saltLen  int
	maxChunk int
	v2022    bool
	newAEAD  func(key []byte) (cipher.AEAD, error)
}

func ssLookup(method string) (ssMethod, error) {
	m := strings.ToLower(strings.TrimSpace(method))
	aesGCM := func(key []byte) (cipher.AEAD, error) {
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	switch m {
	case "aes-128-gcm":
		return ssMethod{16, 16, ssMaxChunk, false, aesGCM}, nil
	case "aes-192-gcm":
		return ssMethod{24, 24, ssMaxChunk, false, aesGCM}, nil
	case "aes-256-gcm":
		return ssMethod{32, 32, ssMaxChunk, false, aesGCM}, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return ssMethod{32, 32, ssMaxChunk, false, newChaCha20Poly1305}, nil
	case "2022-blake3-aes-128-gcm":
		return ssMethod{16, 16, 0xFFFF, true, aesGCM}, nil
	case "2022-blake3-aes-256-gcm":
		return ssMethod{32, 32, 0xFFFF, true, aesGCM}, nil
	case "2022-blake3-chacha20-poly1305":
		return ssMethod{32, 32, 0xFFFF, true, newChaCha20Poly1305}, nil
	case "2022-blake3-chacha12-poly1305", "2022-blake3-chacha8-poly1305":
		return ssMethod{}, fmt.Errorf("ss: method %q is not supported (use 2022-blake3-chacha20-poly1305)", method)
	case "":
		return ssMethod{}, errors.New("ss: missing method")
	default:
		return ssMethod{}, fmt.Errorf("ss: unsupported method %q", method)
	}
}

func b64decodeAny(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// parseSSLink parses ss:// URIs in both SIP002 and legacy base64 form.
func parseSSLink(link string) (*Config, error) {
	s := strings.TrimSpace(link)
	if len(s) < 5 || !strings.EqualFold(s[:5], "ss://") {
		return nil, errors.New("ss: bad scheme")
	}
	s = s[5:]
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	var query string
	if i := strings.IndexByte(s, '?'); i >= 0 {
		query = s[i+1:]
		s = s[:i]
	}
	if query != "" {
		q := parseQuery(query)
		if q["plugin"] != "" {
			return nil, errors.New("ss: plugin= is not supported")
		}
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return nil, errors.New("ss: empty link")
	}

	var userinfo, hostport string
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		userinfo, hostport = s[:at], s[at+1:]
	} else {
		raw, ok := b64decodeAny(s)
		if !ok {
			return nil, errors.New("ss: cannot decode link body")
		}
		at := strings.LastIndexByte(string(raw), '@')
		if at < 0 {
			return nil, errors.New("ss: missing host")
		}
		userinfo, hostport = string(raw[:at]), string(raw[at+1:])
	}

	var cred string
	if b, ok := b64decodeAny(userinfo); ok && strings.Contains(string(b), ":") {
		cred = string(b)
	} else {
		cred = userinfo
	}
	method, password, ok := strings.Cut(cred, ":")
	if !ok {
		return nil, errors.New("ss: credentials must be method:password")
	}
	password = strings.TrimSpace(password)
	if password == "" {
		return nil, errors.New("ss: empty password")
	}
	if _, err := ssLookup(method); err != nil {
		return nil, err
	}

	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		// Tolerate a missing port only if it looks like host:port was mangled.
		return nil, fmt.Errorf("ss: bad server address %q: %w", hostport, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("ss: bad port %q", portStr)
	}
	return &Config{
		Scheme:     "ss",
		Server:     host,
		Port:       port,
		SSMethod:   strings.ToLower(strings.TrimSpace(method)),
		SSPassword: password,
	}, nil
}

// parseQuery is a tiny urlencoded parser used for the ss:// query part.
func parseQuery(q string) map[string]string {
	out := make(map[string]string)
	for _, kv := range strings.Split(q, "&") {
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		if d, err := urlQueryUnescape(k); err == nil {
			k = d
		}
		if d, err := urlQueryUnescape(v); err == nil {
			v = d
		}
		out[k] = v
	}
	return out
}

func urlQueryUnescape(s string) (string, error) {
	s = strings.ReplaceAll(s, "+", " ")
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", err
			}
			b.WriteByte(byte(v))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

// evpBytesToKey derives the master key from the password (OpenSSL EVP_BytesToKey
// with MD5 and no salt, as used by Shadowsocks).
func evpBytesToKey(password string, keyLen int) []byte {
	var out []byte
	var prev []byte
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func ssSubkey(master, salt []byte, keyLen int) ([]byte, error) {
	return hkdf.Key(sha1.New, master, salt, "ss-subkey", keyLen)
}

// ss2022Subkey derives the SIP022 session subkey:
// blake3::derive_key("shadowsocks 2022 session subkey", psk||salt), truncated
// to the cipher key length.
func ss2022Subkey(master, salt []byte, keyLen int) []byte {
	km := make([]byte, 0, len(master)+len(salt))
	km = append(km, master...)
	km = append(km, salt...)
	k := b3DeriveKey("shadowsocks 2022 session subkey", km)
	return k[:keyLen]
}

// ss2022Key decodes a base64 PSK. Multi-user links may carry several
// colon-separated PSKs; the first one of the right length wins.
func ss2022Key(password string, keyLen int) ([]byte, error) {
	var last error = errors.New("not base64")
	for _, part := range strings.Split(password, ":") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b, ok := b64decodeAny(part)
		if !ok {
			continue
		}
		if len(b) == keyLen {
			return b, nil
		}
		last = fmt.Errorf("decoded %d bytes", len(b))
	}
	return nil, fmt.Errorf("ss2022: PSK must be base64 of %d bytes (%v)", keyLen, last)
}

func ssRandInt(n int) int {
	if n <= 0 {
		return 0
	}
	var b [4]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func ssIncNonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

func ss2022CheckTS(ts uint64) error {
	d := time.Since(time.Unix(int64(ts), 0))
	if d < 0 {
		d = -d
	}
	if d > 30*time.Second {
		return fmt.Errorf("ss2022: clock skew %s (check router time/NTP)", d.Round(time.Second))
	}
	return nil
}

type ssConn struct {
	conn    net.Conn
	method  ssMethod
	master  []byte
	target  string
	wInit   bool
	reqSalt []byte
	rAEAD   cipher.AEAD
	rNonce  []byte
	rBuf    []byte
	rErr    error
	wAEAD   cipher.AEAD
	wNonce  []byte
	saltLen int
}

func ssDial(c *Config, target string) (net.Conn, error) {
	m, err := ssLookup(c.SSMethod)
	if err != nil {
		return nil, err
	}
	var master []byte
	if m.v2022 {
		master, err = ss2022Key(c.SSPassword, m.keyLen)
		if err != nil {
			return nil, err
		}
	} else {
		master = evpBytesToKey(c.SSPassword, m.keyLen)
	}
	d := net.Dialer{Timeout: 12 * time.Second}
	conn, err := d.Dial("tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
	if err != nil {
		return nil, err
	}
	return &ssConn{
		conn:    conn,
		method:  m,
		master:  master,
		target:  target,
		saltLen: m.saltLen,
	}, nil
}

func (c *ssConn) initWrite() error {
	salt := make([]byte, c.saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	sub, err := ssSubkey(c.master, salt, c.method.keyLen)
	if err != nil {
		return err
	}
	aead, err := c.method.newAEAD(sub)
	if err != nil {
		return err
	}
	c.wAEAD = aead
	c.wNonce = make([]byte, aead.NonceSize())
	if _, err := c.conn.Write(salt); err != nil {
		return err
	}
	return nil
}

// write2022 sends the SIP022 request stream: salt, the fixed header (type,
// timestamp, variable-header length), and the variable header (target address,
// padding, initial payload). Everything follows the usual length/payload chunks.
func (c *ssConn) write2022(p []byte) (int, error) {
	total := 0
	if !c.wInit {
		salt := make([]byte, c.saltLen)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return 0, err
		}
		sub := ss2022Subkey(c.master, salt, c.method.keyLen)
		aead, err := c.method.newAEAD(sub)
		if err != nil {
			return 0, err
		}
		addr, err := ssAddrHeader(c.target)
		if err != nil {
			return 0, err
		}
		initN := len(p)
		if initN > 60000 {
			initN = 60000
		}
		padLen := ssRandInt(32)
		if initN == 0 {
			padLen = 1 + ssRandInt(900)
		}
		pad := make([]byte, padLen)
		rand.Read(pad)
		varHdr := make([]byte, 0, len(addr)+2+padLen+initN)
		varHdr = append(varHdr, addr...)
		varHdr = append(varHdr, byte(padLen>>8), byte(padLen))
		varHdr = append(varHdr, pad...)
		varHdr = append(varHdr, p[:initN]...)
		if len(varHdr) > 0xFFFF {
			return 0, errors.New("ss2022: header too long")
		}
		fixed := make([]byte, 11)
		fixed[0] = 0
		binary.BigEndian.PutUint64(fixed[1:9], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(fixed[9:11], uint16(len(varHdr)))

		nonce := make([]byte, aead.NonceSize())
		encFixed := aead.Seal(nil, nonce, fixed, nil)
		ssIncNonce(nonce)
		encVar := aead.Seal(nil, nonce, varHdr, nil)
		ssIncNonce(nonce)
		out := make([]byte, 0, len(salt)+len(encFixed)+len(encVar))
		out = append(out, salt...)
		out = append(out, encFixed...)
		out = append(out, encVar...)
		if _, err := c.conn.Write(out); err != nil {
			return 0, err
		}
		c.wAEAD = aead
		c.wNonce = nonce
		c.reqSalt = salt
		c.wInit = true
		total = initN
		p = p[initN:]
	}
	for len(p) > 0 {
		n := len(p)
		if n > c.method.maxChunk {
			n = c.method.maxChunk
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(n))
		encLen := c.wAEAD.Seal(nil, c.wNonce, lb[:], nil)
		ssIncNonce(c.wNonce)
		encPayload := c.wAEAD.Seal(nil, c.wNonce, p[:n], nil)
		ssIncNonce(c.wNonce)
		out := make([]byte, 0, len(encLen)+len(encPayload))
		out = append(out, encLen...)
		out = append(out, encPayload...)
		if _, err := c.conn.Write(out); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *ssConn) Write(p []byte) (int, error) {
	if c.method.v2022 {
		return c.write2022(p)
	}
	if c.wAEAD == nil {
		if err := c.initWrite(); err != nil {
			return 0, err
		}
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > c.method.maxChunk {
			n = c.method.maxChunk
		}
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(n))
		encLen := c.wAEAD.Seal(nil, c.wNonce, lb[:], nil)
		ssIncNonce(c.wNonce)
		encPayload := c.wAEAD.Seal(nil, c.wNonce, p[:n], nil)
		ssIncNonce(c.wNonce)
		buf := make([]byte, 0, len(encLen)+len(encPayload))
		buf = append(buf, encLen...)
		buf = append(buf, encPayload...)
		if _, err := c.conn.Write(buf); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *ssConn) initRead() error {
	if c.method.v2022 {
		return c.initRead2022()
	}
	salt := make([]byte, c.saltLen)
	if _, err := io.ReadFull(c.conn, salt); err != nil {
		return err
	}
	sub, err := ssSubkey(c.master, salt, c.method.keyLen)
	if err != nil {
		return err
	}
	aead, err := c.method.newAEAD(sub)
	if err != nil {
		return err
	}
	c.rAEAD = aead
	c.rNonce = make([]byte, aead.NonceSize())
	return nil
}

// initRead2022 reads the response stream header: salt, the fixed header
// (type=1, timestamp, request salt, first payload length) and, unlike AEAD-2017,
// the first payload chunk immediately after it.
func (c *ssConn) initRead2022() error {
	salt := make([]byte, c.saltLen)
	if _, err := io.ReadFull(c.conn, salt); err != nil {
		return err
	}
	sub := ss2022Subkey(c.master, salt, c.method.keyLen)
	aead, err := c.method.newAEAD(sub)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	hdrLen := 11 + c.saltLen
	buf := make([]byte, hdrLen+aead.Overhead())
	if _, err := io.ReadFull(c.conn, buf); err != nil {
		return err
	}
	plain, err := aead.Open(nil, nonce, buf, nil)
	if err != nil {
		return fmt.Errorf("ss2022: response header: %w", err)
	}
	ssIncNonce(nonce)
	if plain[0] != 1 {
		return fmt.Errorf("ss2022: bad response type %d", plain[0])
	}
	if err := ss2022CheckTS(binary.BigEndian.Uint64(plain[1:9])); err != nil {
		return err
	}
	if !bytes.Equal(plain[9:9+c.saltLen], c.reqSalt) {
		return errors.New("ss2022: response salt mismatch")
	}
	n := int(binary.BigEndian.Uint16(plain[9+c.saltLen:]))
	c.rAEAD = aead
	c.rNonce = nonce
	if n == 0 {
		return nil
	}
	if n > c.method.maxChunk {
		return fmt.Errorf("ss2022: bad first chunk length %d", n)
	}
	pb := make([]byte, n+aead.Overhead())
	if _, err := io.ReadFull(c.conn, pb); err != nil {
		return err
	}
	data, err := aead.Open(nil, nonce, pb, nil)
	if err != nil {
		return fmt.Errorf("ss2022: first payload: %w", err)
	}
	ssIncNonce(nonce)
	c.rBuf = data
	return nil
}

func (c *ssConn) readChunk() error {
	if c.rAEAD == nil {
		if err := c.initRead(); err != nil {
			return err
		}
		// SS2022 response headers carry the first payload already.
		if len(c.rBuf) > 0 {
			return nil
		}
	}
	lb := make([]byte, 2+c.rAEAD.Overhead())
	if _, err := io.ReadFull(c.conn, lb); err != nil {
		return err
	}
	plain, err := c.rAEAD.Open(nil, c.rNonce, lb, nil)
	if err != nil {
		return fmt.Errorf("ss: chunk length: %w", err)
	}
	ssIncNonce(c.rNonce)
	n := int(binary.BigEndian.Uint16(plain))
	if n == 0 || n > c.method.maxChunk {
		return fmt.Errorf("ss: bad chunk length %d", n)
	}
	buf := make([]byte, n+c.rAEAD.Overhead())
	if _, err := io.ReadFull(c.conn, buf); err != nil {
		return err
	}
	data, err := c.rAEAD.Open(nil, c.rNonce, buf, nil)
	if err != nil {
		return fmt.Errorf("ss: chunk payload: %w", err)
	}
	ssIncNonce(c.rNonce)
	c.rBuf = data
	return nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	for len(c.rBuf) == 0 {
		if c.rErr != nil {
			return 0, c.rErr
		}
		if err := c.readChunk(); err != nil {
			c.rErr = err
			return 0, err
		}
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

func (c *ssConn) Close() error                       { return c.conn.Close() }
func (c *ssConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *ssConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *ssConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *ssConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *ssConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// ssAddrHeader encodes the destination address in SOCKS5 form.
func ssAddrHeader(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("ss: bad target port %q", portStr)
	}
	var hdr []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			hdr = append([]byte{0x01}, v4...)
		} else {
			hdr = append([]byte{0x04}, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("ss: target hostname too long")
		}
		hdr = append([]byte{0x03, byte(len(host))}, host...)
	}
	hdr = append(hdr, byte(port>>8), byte(port))
	return hdr, nil
}

// ssOpen connects to target through the Shadowsocks server.
func ssOpen(c *Config, target string) (net.Conn, error) {
	conn, err := ssDial(c, target)
	if err != nil {
		return nil, err
	}
	sc := conn.(*ssConn)
	if sc.method.v2022 {
		// The target travels inside the SIP022 header, sent on first Write
		// together with the initial payload.
		return conn, nil
	}
	hdr, err := ssAddrHeader(target)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(hdr); err != nil {
		conn.Close()
		return nil, fmt.Errorf("ss: send header: %w", err)
	}
	conn.SetWriteDeadline(time.Time{})
	return conn, nil
}
