package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// RFC 8439, section 2.8.2.
func TestChaCha20Poly1305Vector(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want, _ := hex.DecodeString("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")

	aead, err := newChaCha20Poly1305(key)
	if err != nil {
		t.Fatal(err)
	}
	got := aead.Seal(nil, nonce, pt, aad)
	if !bytes.Equal(got[:len(pt)], want) {
		t.Fatalf("ciphertext mismatch")
	}
	if !bytes.Equal(got[len(pt):], wantTag) {
		t.Fatalf("tag mismatch: %x", got[len(pt):])
	}
	back, err := aead.Open(nil, nonce, got, aad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("open failed: %v", err)
	}
	got[0] ^= 1
	if _, err := aead.Open(nil, nonce, got, aad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestAEADRoundTrip(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
		m, err := ssLookup(method)
		if err != nil {
			t.Fatal(err)
		}
		key := make([]byte, m.keyLen)
		for i := range key {
			key[i] = byte(i * 7)
		}
		aead, err := m.newAEAD(key)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, aead.NonceSize())
		for _, n := range []int{0, 1, 15, 16, 17, 63, 64, 65, 1024, 16383} {
			pt := make([]byte, n)
			for i := range pt {
				pt[i] = byte(i)
			}
			ct := aead.Seal(nil, nonce, pt, []byte("aad"))
			back, err := aead.Open(nil, nonce, ct, []byte("aad"))
			if err != nil || !bytes.Equal(back, pt) {
				t.Fatalf("%s n=%d: %v", method, n, err)
			}
		}
	}
}

func TestParseSSLink(t *testing.T) {
	c, err := parseSSLink("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388#node")
	if err != nil {
		t.Fatal(err)
	}
	if c.Scheme != "ss" || c.Server != "1.2.3.4" || c.Port != 8388 || c.SSMethod != "aes-256-gcm" || c.SSPassword != "password" {
		t.Fatalf("unexpected config: %+v", c)
	}
	// Legacy: whole body base64.
	c, err = parseSSLink("ss://" + b64std("chacha20-ietf-poly1305:pw@example.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "example.com" || c.Port != 443 || c.SSMethod != "chacha20-ietf-poly1305" {
		t.Fatalf("unexpected legacy config: %+v", c)
	}
	if _, err := parseSSLink("ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388?plugin=obfs"); err == nil {
		t.Fatal("plugin accepted")
	}
}

func b64std(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out []byte
	data := []byte(s)
	for i := 0; i < len(data); i += 3 {
		var n uint32
		k := 0
		for j := 0; j < 3; j++ {
			n <<= 8
			if i+j < len(data) {
				n |= uint32(data[i+j])
				k++
			}
		}
		out = append(out, alphabet[(n>>18)&63], alphabet[(n>>12)&63])
		if k > 1 {
			out = append(out, alphabet[(n>>6)&63])
		} else {
			out = append(out, '=')
		}
		if k > 2 {
			out = append(out, alphabet[n&63])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}

// ssTestServer is an independent Shadowsocks AEAD server implementation used to
// validate the client's framing end to end.
func ssTestServer(ln net.Listener, m ssMethod, master []byte) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			salt := make([]byte, m.saltLen)
			if _, err := io.ReadFull(conn, salt); err != nil {
				return
			}
			sub, err := hkdf.Key(sha1.New, master, salt, "ss-subkey", m.keyLen)
			if err != nil {
				return
			}
			aead, err := m.newAEAD(sub)
			if err != nil {
				return
			}
			nonce := make([]byte, aead.NonceSize())
			readChunk := func() ([]byte, bool) {
				lb := make([]byte, 2+aead.Overhead())
				if _, err := io.ReadFull(conn, lb); err != nil {
					return nil, false
				}
				p, err := aead.Open(nil, nonce, lb, nil)
				if err != nil {
					return nil, false
				}
				ssIncNonce(nonce)
				n := int(binary.BigEndian.Uint16(p))
				buf := make([]byte, n+aead.Overhead())
				if _, err := io.ReadFull(conn, buf); err != nil {
					return nil, false
				}
				d, err := aead.Open(nil, nonce, buf, nil)
				if err != nil {
					return nil, false
				}
				ssIncNonce(nonce)
				return d, true
			}
			writeChunk := func(p []byte) error {
				var lb [2]byte
				binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
				el := aead.Seal(nil, nonce, lb[:], nil)
				ssIncNonce(nonce)
				ep := aead.Seal(nil, nonce, p, nil)
				ssIncNonce(nonce)
				_, err := conn.Write(append(el, ep...))
				return err
			}
			_ = writeChunk
			// The server must reply with its own salt before the first chunk.
			rsalt := make([]byte, m.saltLen)
			for i := range rsalt {
				rsalt[i] = byte(i + 1)
			}
			rsub, err := hkdf.Key(sha1.New, master, rsalt, "ss-subkey", m.keyLen)
			if err != nil {
				return
			}
			raead, err := m.newAEAD(rsub)
			if err != nil {
				return
			}
			if _, err := conn.Write(rsalt); err != nil {
				return
			}
			rn := make([]byte, raead.NonceSize())
			writeR := func(p []byte) error {
				var lb [2]byte
				binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
				el := raead.Seal(nil, rn, lb[:], nil)
				ssIncNonce(rn)
				ep := raead.Seal(nil, rn, p, nil)
				ssIncNonce(rn)
				_, err := conn.Write(append(el, ep...))
				return err
			}

			hdr, ok := readChunk()
			if !ok || len(hdr) < 4 {
				return
			}
			var host string
			switch hdr[0] {
			case 0x01:
				host = net.IP(hdr[1:5]).String()
			case 0x03:
				n := int(hdr[1])
				host = string(hdr[2 : 2+n])
			default:
				return
			}
			port := int(binary.BigEndian.Uint16(hdr[len(hdr)-2:]))
			up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				return
			}
			defer up.Close()
			go func() {
				for {
					d, ok := readChunk()
					if !ok {
						up.Close()
						return
					}
					if _, err := up.Write(d); err != nil {
						return
					}
				}
			}()
			buf := make([]byte, 4096)
			for {
				n, err := up.Read(buf)
				if n > 0 {
					if err := writeR(buf[:n]); err != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}(conn)
	}
}

func TestSSEndToEnd(t *testing.T) {
	// Echo server standing in for the internet destination.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	for _, method := range []string{"aes-256-gcm", "chacha20-ietf-poly1305"} {
		m, err := ssLookup(method)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go ssTestServer(ln, m, evpBytesToKey("s3cret", m.keyLen))

		cfg := &Config{
			Scheme: "ss", Server: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port,
			SSMethod: method, SSPassword: "s3cret",
		}
		conn, err := cfg.open(echo.Addr().String())
		if err != nil {
			t.Fatalf("%s: open: %v", method, err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		msg := bytes.Repeat([]byte("shadowsocks "), 3000) // > one chunk
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("%s: write: %v", method, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("%s: read: %v", method, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("%s: echo mismatch", method)
		}
		conn.Close()
		ln.Close()
	}
}

var _ cipher.AEAD = (*chacha20poly1305)(nil)
