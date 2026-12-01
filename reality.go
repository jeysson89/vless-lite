package main

// REALITY client support: builds a Chrome-like TLS 1.3 ClientHello with the
// X25519MLKEM768 hybrid key share (required by current REALITY servers),
// authenticates it with the server's X25519 public key (pbk), performs the
// TLS 1.3 handshake and verifies the ephemeral ed25519 certificate using the
// HMAC-SHA512 signature derived from the REALITY auth key.
//
// Protocol reference: XTLS/Xray-core transport/internet/reality and
// XTLS/reality (server side).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Version bytes placed in the REALITY session id. The server may enforce a
// min/max client version; these mirror a current Xray release.
const (
	realityVerX = 26
	realityVerY = 11
	realityVerZ = 9
)

func decodePublicKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("reality: missing pbk (server public key)")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("reality: pbk is not a 32-byte base64 key")
}

func decodeShortID(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	out := make([]byte, 8)
	if s == "" {
		return out, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("reality: bad sid: %w", err)
	}
	if len(b) > 8 {
		return nil, errors.New("reality: sid is longer than 8 bytes")
	}
	copy(out, b)
	return out, nil
}

func tlsExt(typ uint16, body []byte) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(body)))
	copy(b[4:], body)
	return b
}

func tlsU16(vals ...uint16) []byte {
	b := make([]byte, 2*len(vals))
	for i, v := range vals {
		binary.BigEndian.PutUint16(b[2*i:], v)
	}
	return b
}

// buildRealityHello creates the ClientHello and the ephemeral keys referenced
// by it, plus the REALITY auth key used for certificate verification.
func buildRealityHello(c *Config) (hello []byte, keys *tls13Keys, authKey []byte, err error) {
	pbk, err := decodePublicKey(c.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	sid, err := decodeShortID(c.ShortID)
	if err != nil {
		return nil, nil, nil, err
	}

	sni := c.SNI
	if sni == "" {
		sni = c.Host
	}
	if sni == "" {
		sni = c.Server
	}

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, nil, err
	}
	keys = &tls13Keys{x25519: xPriv, mlkem: mk}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, nil, nil, err
	}

	// server_name
	name := []byte(sni)
	sniBody := make([]byte, 0, 5+len(name))
	sniBody = append(sniBody, tlsU16(uint16(3+len(name)))...)
	sniBody = append(sniBody, 0)
	sniBody = append(sniBody, tlsU16(uint16(len(name)))...)
	sniBody = append(sniBody, name...)

	// supported_groups: only groups we actually send a share for, so the
	// server never answers with a HelloRetryRequest.
	groupsBody := append(tlsU16(4), tlsU16(groupX25519MLKEM, groupX25519)...)

	// signature_algorithms (broad, Chrome-like)
	sigAlgs := tlsU16(
		0x0807, // ed25519
		0x0403, // ecdsa_secp256r1_sha256
		0x0804, // rsa_pss_rsae_sha256
		0x0401, // rsa_pkcs1_sha256
		0x0503, // ecdsa_secp384r1_sha384
		0x0805, // rsa_pss_rsae_sha384
		0x0806, // rsa_pss_rsae_sha512
		0x0402, // rsa_pkcs1_sha384
		0x0603, // ecdsa_secp521r1_sha512
		0x0501, // rsa_pkcs1_sha512
	)
	sigBody := append(tlsU16(uint16(len(sigAlgs))), sigAlgs...)

	versionsBody := []byte{2, 0x03, 0x04}

	// key_share: X25519MLKEM768 first (REALITY requires this order), then X25519.
	mlkemPub := mk.EncapsulationKey().Bytes()
	xPub := xPriv.PublicKey().Bytes()
	ksBody := make([]byte, 0, 2+4+len(mlkemPub)+32+4+32)
	ksBody = append(ksBody, tlsU16(uint16(4+len(mlkemPub)+32+4+32))...)
	ksBody = append(ksBody, tlsU16(groupX25519MLKEM)...)
	ksBody = append(ksBody, tlsU16(uint16(len(mlkemPub)+32))...)
	ksBody = append(ksBody, mlkemPub...)
	ksBody = append(ksBody, xPub...)
	ksBody = append(ksBody, tlsU16(groupX25519)...)
	ksBody = append(ksBody, tlsU16(32)...)
	ksBody = append(ksBody, xPub...)

	// ALPN: ProtocolNameList (2-byte list length, then entries).
	alpnBody := []byte{0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}

	var exts []byte
	exts = append(exts, tlsExt(0, sniBody)...)
	exts = append(exts, tlsExt(10, groupsBody)...)
	exts = append(exts, tlsExt(13, sigBody)...)
	exts = append(exts, tlsExt(43, versionsBody)...)
	exts = append(exts, tlsExt(51, ksBody)...)
	exts = append(exts, tlsExt(16, alpnBody)...)

	hello = make([]byte, 0, 64+len(exts))
	hello = append(hello, 1, 0, 0, 0) // handshake type + 3-byte length
	hello = append(hello, 0x03, 0x03)
	hello = append(hello, random...)
	hello = append(hello, 32)                  // session id length
	hello = append(hello, make([]byte, 32)...) // session id (zeroed for AAD)
	hello = append(hello, 0, 4)                // cipher suites length
	hello = append(hello, 0x13, 0x01, 0x13, 0x02)
	hello = append(hello, 1, 0) // compression methods
	hello = append(hello, byte(len(exts)>>8), byte(len(exts)))
	hello = append(hello, exts...)

	n := len(hello) - 4
	hello[1] = byte(n >> 16)
	hello[2] = byte(n >> 8)
	hello[3] = byte(n)

	// REALITY auth: shared = X25519(client ephemeral, server static public key).
	serverPub, err := ecdh.X25519().NewPublicKey(pbk)
	if err != nil {
		return nil, nil, nil, err
	}
	shared, err := xPriv.ECDH(serverPub)
	if err != nil {
		return nil, nil, nil, err
	}
	authKey, err = hkdf.Key(sha256.New, shared, random[:20], "REALITY", 32)
	if err != nil {
		return nil, nil, nil, err
	}

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}

	plain := make([]byte, 16)
	plain[0], plain[1], plain[2], plain[3] = realityVerX, realityVerY, realityVerZ, 0
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], sid)

	// AAD is the ClientHello with the session id still zeroed.
	sealed := aead.Seal(nil, random[20:], plain, hello)
	if len(sealed) != 32 {
		return nil, nil, nil, errors.New("reality: unexpected session id length")
	}
	copy(hello[39:71], sealed)

	return hello, keys, authKey, nil
}

// verifyRealityCert accepts only the ephemeral certificate fabricated by the
// REALITY server: its signature field is HMAC-SHA512(authKey, ed25519 pub).
func verifyRealityCert(leaf *x509.Certificate, authKey []byte) error {
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("reality: certificate key is %T, not ed25519", leaf.PublicKey)
	}
	h := hmac.New(sha512.New, authKey)
	h.Write(pub)
	if !hmac.Equal(h.Sum(nil), leaf.Signature) {
		return errors.New("reality: certificate not signed by the server (possible MITM/redirect)")
	}
	return nil
}

// realityHandshake performs the REALITY TLS 1.3 handshake over raw.
func realityHandshake(raw net.Conn, c *Config) (net.Conn, error) {
	hello, keys, authKey, err := buildRealityHello(c)
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	tc, err := tls13Handshake(raw, hello, keys, func(leaf *x509.Certificate) error {
		return verifyRealityCert(leaf, authKey)
	})
	if err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}
	raw.SetDeadline(time.Time{})
	return tc, nil
}

// realitySanityCheck is used by the test path to report whether the
// ClientHello carries the mandatory hybrid key share.
func realitySanityCheck(hello []byte) bool {
	// key_share extension type 51, first entry group 0x11ec.
	idx := bytes.Index(hello, []byte{0x00, 0x33})
	return idx >= 0 && bytes.Contains(hello[idx:], []byte{0x11, 0xec})
}
