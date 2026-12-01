package main

// Minimal TLS 1.3 client used for VLESS over REALITY.
// Implements just enough of RFC 8446 for a single full handshake
// (no PSK, no resumption, no early data, no client certificates),
// plus the X25519MLKEM768 hybrid key exchange.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"sync"
	"time"
)

const (
	recCCS       = 20
	recAlert     = 21
	recHandshake = 22
	recAppData   = 23

	hsClientHello         = 1
	hsServerHello         = 2
	hsNewSessionTicket    = 4
	hsEncryptedExtensions = 8
	hsCertificate         = 11
	hsCertificateVerify   = 15
	hsFinished            = 20

	csAES128GCM = 0x1301
	csAES256GCM = 0x1302
	csChaCha20  = 0x1303

	groupX25519      = 0x001d
	groupX25519MLKEM = 0x11ec
)

var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// tls13Keys are the client's ephemeral key material referenced by the ClientHello.
type tls13Keys struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

func (k *tls13Keys) shared(group uint16, share []byte) ([]byte, error) {
	switch group {
	case groupX25519:
		pub, err := ecdh.X25519().NewPublicKey(share)
		if err != nil {
			return nil, err
		}
		return k.x25519.ECDH(pub)
	case groupX25519MLKEM:
		if len(share) != mlkem.CiphertextSize768+32 {
			return nil, fmt.Errorf("tls: bad hybrid key share length %d", len(share))
		}
		ml, err := k.mlkem.Decapsulate(share[:mlkem.CiphertextSize768])
		if err != nil {
			return nil, err
		}
		pub, err := ecdh.X25519().NewPublicKey(share[mlkem.CiphertextSize768:])
		if err != nil {
			return nil, err
		}
		x, err := k.x25519.ECDH(pub)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, len(ml)+len(x))
		out = append(out, ml...)
		out = append(out, x...)
		return out, nil
	default:
		return nil, fmt.Errorf("tls: unsupported key exchange group %#04x", group)
	}
}

// tlsConn is a net.Conn carrying an established TLS 1.3 record layer.
type tlsConn struct {
	raw net.Conn

	hashNew  func() hash.Hash
	hashSize int
	keyLen   int
	aeadNew  func([]byte) cipher.AEAD

	rKey, rIV  []byte
	wKey, wIV  []byte
	rSeq, wSeq uint64

	rmu     sync.Mutex
	pending []byte

	wmu sync.Mutex
}

func (c *tlsConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *tlsConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *tlsConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *tlsConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *tlsConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
func (c *tlsConn) Close() error                       { return c.raw.Close() }

func (c *tlsConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.pending) == 0 {
		if err := c.readAppRecord(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *tlsConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 16384 {
			n = 16384
		}
		if err := c.writeRecord(recAppData, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func makeNonce(iv []byte, seq uint64) []byte {
	n := make([]byte, 12)
	copy(n, iv)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= s[i]
	}
	return n
}

func (c *tlsConn) writeRecord(innerType byte, data []byte) error {
	aead := c.aeadNew(c.wKey)
	nonce := makeNonce(c.wIV, c.wSeq)
	plain := make([]byte, len(data)+1)
	copy(plain, data)
	plain[len(data)] = innerType
	ctLen := len(plain) + aead.Overhead()
	aad := []byte{recAppData, 0x03, 0x03, byte(ctLen >> 8), byte(ctLen)}
	ct := aead.Seal(nil, nonce, plain, aad)
	c.wSeq++
	out := make([]byte, 5+len(ct))
	out[0], out[1], out[2] = recAppData, 0x03, 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(ct)))
	copy(out[5:], ct)
	_, err := c.raw.Write(out)
	return err
}

func (c *tlsConn) open(ct []byte) ([]byte, byte, error) {
	aead := c.aeadNew(c.rKey)
	nonce := makeNonce(c.rIV, c.rSeq)
	aad := []byte{recAppData, 0x03, 0x03, byte(len(ct) >> 8), byte(len(ct))}
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, 0, fmt.Errorf("tls: record decrypt failed: %w", err)
	}
	c.rSeq++
	if len(pt) == 0 {
		return nil, 0, errors.New("tls: empty record")
	}
	// REALITY pads records with zero bytes *after* the inner content type
	// (mimicking the target's handshake record sizes), so scan from the end
	// for the first non-zero byte, exactly like crypto/tls does.
	var inner byte
	end := 0
	for i := len(pt) - 1; i >= 0; i-- {
		if pt[i] != 0 {
			inner = pt[i]
			end = i
			break
		}
		if i == 0 {
			return nil, 0, errors.New("tls: record without content type")
		}
	}
	return pt[:end], inner, nil
}

// readAppRecord reads records until application data is available.
func (c *tlsConn) readAppRecord() error {
	hdr := make([]byte, 5)
	for {
		if _, err := io.ReadFull(c.raw, hdr); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, n)
		if _, err := io.ReadFull(c.raw, body); err != nil {
			return err
		}
		switch hdr[0] {
		case recCCS:
			continue
		case recAlert:
			return tlsAlert(body)
		case recHandshake:
			continue // unexpected plaintext post-handshake message; ignore
		case recAppData:
			pt, inner, err := c.open(body)
			if err != nil {
				return err
			}
			switch inner {
			case recAppData:
				if len(pt) > 0 {
					c.pending = append(c.pending, pt...)
					return nil
				}
			case recAlert:
				return tlsAlert(pt)
			default:
				// handshake (NewSessionTicket / KeyUpdate) — ignore
			}
		default:
			continue
		}
	}
}

func tlsAlert(b []byte) error {
	if len(b) >= 2 {
		return fmt.Errorf("tls: alert level=%d description=%d", b[0], b[1])
	}
	return errors.New("tls: alert")
}

func readPlainRecord(raw net.Conn) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(raw, hdr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	body := make([]byte, n)
	if _, err := io.ReadFull(raw, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

func writePlainHandshake(raw net.Conn, msg []byte) error {
	out := make([]byte, 5+len(msg))
	out[0], out[1], out[2] = recHandshake, 0x03, 0x01
	binary.BigEndian.PutUint16(out[3:5], uint16(len(msg)))
	copy(out[5:], msg)
	_, err := raw.Write(out)
	return err
}

// readPlainHandshake reads the next plaintext handshake message, buffering
// across records.
func readPlainHandshake(raw net.Conn, buf *[]byte) ([]byte, error) {
	for {
		if len(*buf) >= 4 {
			l := int((*buf)[1])<<16 | int((*buf)[2])<<8 | int((*buf)[3])
			if len(*buf) >= 4+l {
				msg := (*buf)[:4+l]
				*buf = (*buf)[4+l:]
				return msg, nil
			}
		}
		typ, body, err := readPlainRecord(raw)
		if err != nil {
			return nil, err
		}
		if typ == recHandshake {
			*buf = append(*buf, body...)
		}
	}
}

func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, ctx []byte, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full)+len(ctx))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(ctx)))
	info = append(info, ctx...)
	out, err := hkdf.Expand(h, secret, string(info), length)
	if err != nil {
		panic("tls: hkdf expand: " + err.Error())
	}
	return out
}

func suiteParams(id uint16) (hashNew func() hash.Hash, hashSize, keyLen int, aeadNew func([]byte) cipher.AEAD, ok bool) {
	aesGCM := func(k []byte) cipher.AEAD {
		b, _ := aes.NewCipher(k)
		a, _ := cipher.NewGCM(b)
		return a
	}
	switch id {
	case csAES128GCM:
		return sha256.New, 32, 16, aesGCM, true
	case csAES256GCM:
		// TLS_AES_256_GCM_SHA384 uses SHA-384 for the key schedule.
		return sha512.New384, 48, 32, aesGCM, true
	default:
		return nil, 0, 0, nil, false
	}
}

func finishedVerify(h func() hash.Hash, secret, transcript []byte, hashSize int) []byte {
	key := hkdfExpandLabel(h, secret, "finished", nil, hashSize)
	m := hmac.New(h, key)
	m.Write(transcript)
	return m.Sum(nil)
}

func serverSignedMessage(transcript []byte) []byte {
	msg := make([]byte, 64)
	for i := range msg {
		msg[i] = 0x20
	}
	msg = append(msg, []byte("TLS 1.3, server CertificateVerify\x00")...)
	msg = append(msg, transcript...)
	return msg
}

// parseServerHello extracts the negotiated parameters.
func parseServerHello(msg []byte) (cipherID uint16, group uint16, share []byte, err error) {
	if len(msg) < 4 || msg[0] != hsServerHello {
		return 0, 0, nil, errors.New("tls: bad ServerHello")
	}
	b := msg[4:]
	if len(b) < 2+32+1 {
		return 0, 0, nil, errors.New("tls: short ServerHello")
	}
	random := b[2:34]
	if hmac.Equal(random, hrrRandom) {
		return 0, 0, nil, errors.New("tls: HelloRetryRequest is not supported")
	}
	b = b[34:]
	sidLen := int(b[0])
	b = b[1:]
	if len(b) < sidLen+3 {
		return 0, 0, nil, errors.New("tls: short ServerHello (session id)")
	}
	b = b[sidLen:]
	cipherID = binary.BigEndian.Uint16(b[0:2])
	b = b[3:] // skip cipher(2)+compression(1)
	if len(b) < 2 {
		return cipherID, 0, nil, nil
	}
	extLen := int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if extLen > len(b) {
		extLen = len(b)
	}
	exts := b[:extLen]
	for len(exts) >= 4 {
		t := binary.BigEndian.Uint16(exts[0:2])
		l := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if l > len(exts) {
			break
		}
		body := exts[:l]
		exts = exts[l:]
		switch t {
		case 51: // key_share
			if len(body) >= 4 {
				group = binary.BigEndian.Uint16(body[0:2])
				kl := int(binary.BigEndian.Uint16(body[2:4]))
				if 4+kl <= len(body) {
					share = body[4 : 4+kl]
				}
			}
		case 43: // supported_versions
			if len(body) >= 2 && binary.BigEndian.Uint16(body[0:2]) != 0x0304 {
				return cipherID, group, share, fmt.Errorf("tls: server negotiated version %#04x", binary.BigEndian.Uint16(body[0:2]))
			}
		}
	}
	if group == 0 || share == nil {
		return cipherID, group, share, errors.New("tls: ServerHello without key_share")
	}
	return cipherID, group, share, nil
}

// parseCertificateMsg returns the DER certificates from a TLS 1.3 Certificate message.
func parseCertificateMsg(msg []byte) ([][]byte, error) {
	if len(msg) < 4 || msg[0] != hsCertificate {
		return nil, errors.New("tls: bad Certificate message")
	}
	b := msg[4:]
	if len(b) < 1 {
		return nil, errors.New("tls: short Certificate")
	}
	ctxLen := int(b[0])
	b = b[1:]
	if len(b) < ctxLen+3 {
		return nil, errors.New("tls: short Certificate (context)")
	}
	b = b[ctxLen:]
	listLen := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	b = b[3:]
	if listLen > len(b) {
		listLen = len(b)
	}
	list := b[:listLen]
	var certs [][]byte
	for len(list) >= 3 {
		cl := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
		list = list[3:]
		if cl > len(list) {
			break
		}
		certs = append(certs, list[:cl])
		list = list[cl:]
		if len(list) >= 2 {
			el := int(list[0])<<8 | int(list[1])
			list = list[2:]
			if el <= len(list) {
				list = list[el:]
			}
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("tls: empty certificate list")
	}
	return certs, nil
}

// tls13Handshake performs a full TLS 1.3 client handshake on raw using the
// already-built ClientHello message. verifyCert is called with the leaf
// certificate and must return an error to reject the server.
func tls13Handshake(raw net.Conn, hello []byte, keys *tls13Keys, verifyCert func(leaf *x509.Certificate) error) (*tlsConn, error) {
	if err := writePlainHandshake(raw, hello); err != nil {
		return nil, err
	}

	var plainBuf []byte
	sh, err := readPlainHandshake(raw, &plainBuf)
	if err != nil {
		return nil, fmt.Errorf("tls: read ServerHello: %w", err)
	}
	cipherID, group, share, err := parseServerHello(sh)
	if err != nil {
		return nil, err
	}
	if verbose {
		fmt.Printf("tls: ServerHello cipher=%#04x group=%#04x shareLen=%d\n", cipherID, group, len(share))
		fmt.Printf("tls: ClientHello len=%d sid=%x\n", len(hello), hello[39:71])
		fmt.Printf("tls: ServerHello raw=%x\n", sh)
	}
	hashNew, hashSize, keyLen, aeadNew, ok := suiteParams(cipherID)
	if !ok {
		return nil, fmt.Errorf("tls: unsupported cipher suite %#04x", cipherID)
	}

	c := &tlsConn{
		raw:      raw,
		hashNew:  hashNew,
		hashSize: hashSize,
		keyLen:   keyLen,
		aeadNew:  aeadNew,
	}

	shared, err := keys.shared(group, share)
	if err != nil {
		return nil, fmt.Errorf("tls: key exchange: %w", err)
	}

	transcript := hashNew()
	transcript.Write(hello)
	transcript.Write(sh)
	th := transcript.Sum(nil)

	zero := make([]byte, hashSize)
	emptyHash := func() []byte {
		h := hashNew()
		return h.Sum(nil)
	}
	early, err := hkdf.Extract(hashNew, zero, zero)
	if err != nil {
		return nil, err
	}
	derived := hkdfExpandLabel(hashNew, early, "derived", emptyHash(), hashSize)
	hsSecret, err := hkdf.Extract(hashNew, shared, derived)
	if err != nil {
		return nil, err
	}
	cHS := hkdfExpandLabel(hashNew, hsSecret, "c hs traffic", th, hashSize)
	sHS := hkdfExpandLabel(hashNew, hsSecret, "s hs traffic", th, hashSize)

	c.wKey = hkdfExpandLabel(hashNew, cHS, "key", nil, keyLen)
	c.wIV = hkdfExpandLabel(hashNew, cHS, "iv", nil, 12)
	c.rKey = hkdfExpandLabel(hashNew, sHS, "key", nil, keyLen)
	c.rIV = hkdfExpandLabel(hashNew, sHS, "iv", nil, 12)
	c.wSeq, c.rSeq = 0, 0

	// EncryptedExtensions
	ee, err := c.readEncHandshake()
	if err != nil {
		return nil, fmt.Errorf("tls: read EncryptedExtensions: %w", err)
	}
	if len(ee) == 0 || ee[0] != hsEncryptedExtensions {
		return nil, fmt.Errorf("tls: expected EncryptedExtensions, got type %d", firstByte(ee))
	}
	transcript.Write(ee)

	// Certificate
	certMsg, err := c.readEncHandshake()
	if err != nil {
		return nil, fmt.Errorf("tls: read Certificate: %w", err)
	}
	if len(certMsg) == 0 || certMsg[0] != hsCertificate {
		return nil, fmt.Errorf("tls: expected Certificate, got type %d", firstByte(certMsg))
	}
	certs, err := parseCertificateMsg(certMsg)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return nil, fmt.Errorf("tls: parse certificate: %w", err)
	}
	if verbose {
		fmt.Printf("tls: cert count=%d leaf len=%d subject=%q issuer=%q key=%T sigalg=%v siglen=%d\n",
			len(certs), len(certs[0]), leaf.Subject.CommonName, leaf.Issuer.CommonName,
			leaf.PublicKey, leaf.SignatureAlgorithm, len(leaf.Signature))
	}
	transcript.Write(certMsg)
	cvTranscript := transcript.Sum(nil)

	// CertificateVerify
	cv, err := c.readEncHandshake()
	if err != nil {
		return nil, fmt.Errorf("tls: read CertificateVerify: %w", err)
	}
	if len(cv) < 8 || cv[0] != hsCertificateVerify {
		return nil, fmt.Errorf("tls: expected CertificateVerify, got type %d", firstByte(cv))
	}
	scheme := binary.BigEndian.Uint16(cv[4:6])
	sigLen := int(binary.BigEndian.Uint16(cv[6:8]))
	if 8+sigLen > len(cv) {
		return nil, errors.New("tls: truncated CertificateVerify")
	}
	sig := cv[8 : 8+sigLen]
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("tls: unsupported certificate key %T (expected ed25519)", leaf.PublicKey)
	}
	if scheme != 0x0807 {
		return nil, fmt.Errorf("tls: unexpected CertificateVerify scheme %#04x", scheme)
	}
	if !ed25519.Verify(pub, serverSignedMessage(cvTranscript), sig) {
		return nil, errors.New("tls: CertificateVerify signature mismatch")
	}
	transcript.Write(cv)

	// Finished
	fin, err := c.readEncHandshake()
	if err != nil {
		return nil, fmt.Errorf("tls: read Finished: %w", err)
	}
	if len(fin) < 4 || fin[0] != hsFinished {
		return nil, fmt.Errorf("tls: expected Finished, got type %d", firstByte(fin))
	}
	want := finishedVerify(hashNew, sHS, transcript.Sum(nil), hashSize)
	if !hmac.Equal(want, fin[4:]) {
		return nil, errors.New("tls: server Finished mismatch")
	}
	transcript.Write(fin)

	if verifyCert != nil {
		if err := verifyCert(leaf); err != nil {
			return nil, err
		}
	}

	// Derive application traffic secrets.
	master, err := hkdf.Extract(hashNew, zero, hkdfExpandLabel(hashNew, hsSecret, "derived", emptyHash(), hashSize))
	if err != nil {
		return nil, err
	}
	thFin := transcript.Sum(nil)
	cAP := hkdfExpandLabel(hashNew, master, "c ap traffic", thFin, hashSize)
	sAP := hkdfExpandLabel(hashNew, master, "s ap traffic", thFin, hashSize)

	// Send client Finished using the handshake key.
	cFin := finishedVerify(hashNew, cHS, thFin, hashSize)
	cfinMsg := make([]byte, 4+len(cFin))
	cfinMsg[0] = hsFinished
	cfinMsg[1] = 0
	cfinMsg[2] = 0
	cfinMsg[3] = byte(len(cFin))
	copy(cfinMsg[4:], cFin)
	if err := c.writeRecord(recHandshake, cfinMsg); err != nil {
		return nil, fmt.Errorf("tls: send Finished: %w", err)
	}

	// Switch to application traffic keys.
	c.wKey = hkdfExpandLabel(hashNew, cAP, "key", nil, keyLen)
	c.wIV = hkdfExpandLabel(hashNew, cAP, "iv", nil, 12)
	c.wSeq = 0
	c.rKey = hkdfExpandLabel(hashNew, sAP, "key", nil, keyLen)
	c.rIV = hkdfExpandLabel(hashNew, sAP, "iv", nil, 12)
	c.rSeq = 0

	return c, nil
}

func firstByte(b []byte) int {
	if len(b) == 0 {
		return -1
	}
	return int(b[0])
}

func firstBytes(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

// readEncHandshake reads the next encrypted handshake message.
func (c *tlsConn) readEncHandshake() ([]byte, error) {
	hdr := make([]byte, 5)
	for {
		if len(c.pending) >= 4 {
			l := int(c.pending[1])<<16 | int(c.pending[2])<<8 | int(c.pending[3])
			if len(c.pending) >= 4+l {
				msg := append([]byte(nil), c.pending[:4+l]...)
				c.pending = c.pending[4+l:]
				if verbose {
					fmt.Printf("tls: hs msg type=%d len=%d pending=%d\n", msg[0], l, len(c.pending))
				}
				return msg, nil
			}
		}
		if _, err := io.ReadFull(c.raw, hdr); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if verbose {
			fmt.Printf("tls: recv record type=%d len=%d\n", hdr[0], n)
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c.raw, body); err != nil {
			return nil, err
		}
		switch hdr[0] {
		case recCCS:
			continue
		case recAlert:
			return nil, tlsAlert(body)
		case recHandshake:
			c.pending = append(c.pending, body...)
		case recAppData:
			pt, inner, err := c.open(body)
			if err != nil {
				return nil, err
			}
			if verbose {
				fmt.Printf("tls: decrypted len=%d inner=%d first=%x\n", len(pt), inner, firstBytes(pt, 4))
			}
			switch inner {
			case recHandshake:
				c.pending = append(c.pending, pt...)
			case recAlert:
				return nil, tlsAlert(pt)
			}
		}
	}
}
