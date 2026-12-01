package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func ss2022TestConn(t *testing.T, method string, psk []byte) (net.Conn, func()) {
	t.Helper()
	addr, stop := ss2022TestServer(t, method, psk)
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	c := &Config{
		Scheme:     "ss",
		Server:     host,
		Port:       port,
		SSMethod:   method,
		SSPassword: base64.StdEncoding.EncodeToString(psk),
	}
	conn, err := ssOpen(c, "example.com:80")
	if err != nil {
		stop()
		t.Fatalf("ssOpen: %v", err)
	}
	return conn, func() { conn.Close(); stop() }
}

func ss2022TestServer(t *testing.T, method string, psk []byte) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if err := ss2022Serve(c, method, psk); err != nil {
					t.Errorf("ss2022 server: %v", err)
				}
			}()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// ss2022Serve is a minimal SIP022 server used only by tests: it validates the
// request stream (header, timestamp, address, salt) and echoes every payload
// chunk back on the response stream.
func ss2022Serve(conn net.Conn, method string, psk []byte) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	m, err := ssLookup(method)
	if err != nil {
		return err
	}
	salt := make([]byte, m.saltLen)
	if _, err := io.ReadFull(conn, salt); err != nil {
		return fmt.Errorf("read salt: %w", err)
	}
	aead, err := m.newAEAD(ss2022Subkey(psk, salt, m.keyLen))
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	open := func(n int) ([]byte, error) {
		buf := make([]byte, n+aead.Overhead())
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, fmt.Errorf("read %d: %w", n, err)
		}
		p, err := aead.Open(nil, nonce, buf, nil)
		if err != nil {
			return nil, fmt.Errorf("open %d: %w", n, err)
		}
		ssIncNonce(nonce)
		return p, nil
	}

	fixed, err := open(11)
	if err != nil {
		return err
	}
	if fixed[0] != 0 {
		return errBadHeader
	}
	if err := ss2022CheckTS(binary.BigEndian.Uint64(fixed[1:9])); err != nil {
		return err
	}
	varHdr, err := open(int(binary.BigEndian.Uint16(fixed[9:11])))
	if err != nil {
		return err
	}
	addrLen, err := ss2022AddrLen(varHdr)
	if err != nil {
		return err
	}
	padLen := int(binary.BigEndian.Uint16(varHdr[addrLen : addrLen+2]))
	first := varHdr[addrLen+2+padLen:]

	respSalt := make([]byte, m.saltLen)
	rand.Read(respSalt)
	raead, err := m.newAEAD(ss2022Subkey(psk, respSalt, m.keyLen))
	if err != nil {
		return err
	}
	rnonce := make([]byte, raead.NonceSize())
	writeHeader := func(data []byte) error {
		hdr := make([]byte, 11+m.saltLen)
		hdr[0] = 1
		binary.BigEndian.PutUint64(hdr[1:9], uint64(time.Now().Unix()))
		copy(hdr[9:9+m.saltLen], salt)
		binary.BigEndian.PutUint16(hdr[9+m.saltLen:], uint16(len(data)))
		e1 := raead.Seal(nil, rnonce, hdr, nil)
		ssIncNonce(rnonce)
		e2 := raead.Seal(nil, rnonce, data, nil)
		ssIncNonce(rnonce)
		out := make([]byte, 0, len(respSalt)+len(e1)+len(e2))
		out = append(out, respSalt...)
		out = append(out, e1...)
		out = append(out, e2...)
		_, err := conn.Write(out)
		return err
	}
	writeChunk := func(data []byte) error {
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(data)))
		e1 := raead.Seal(nil, rnonce, lb[:], nil)
		ssIncNonce(rnonce)
		e2 := raead.Seal(nil, rnonce, data, nil)
		ssIncNonce(rnonce)
		out := append(e1, e2...)
		_, err := conn.Write(out)
		return err
	}

	if err := writeHeader(first); err != nil {
		return err
	}
	for {
		lb, err := open(2)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		n := int(binary.BigEndian.Uint16(lb))
		data, err := open(n)
		if err != nil {
			return err
		}
		if err := writeChunk(data); err != nil {
			return err
		}
	}
}

var errBadHeader = errors.New("bad header")

func ss2022AddrLen(b []byte) (int, error) {
	if len(b) < 1 {
		return 0, errBadHeader
	}
	switch b[0] {
	case 1:
		return 1 + 4 + 2, nil
	case 4:
		return 1 + 16 + 2, nil
	case 3:
		if len(b) < 2 {
			return 0, errBadHeader
		}
		return 1 + 1 + int(b[1]) + 2, nil
	}
	return 0, errBadHeader
}

func TestSS2022EndToEnd(t *testing.T) {
	for _, method := range []string{
		"2022-blake3-aes-256-gcm",
		"2022-blake3-aes-128-gcm",
		"2022-blake3-chacha20-poly1305",
	} {
		m, _ := ssLookup(method)
		psk := make([]byte, m.keyLen)
		rand.Read(psk)
		conn, stop := ss2022TestConn(t, method, psk)

		if _, err := conn.Write([]byte("ping")); err != nil {
			stop()
			t.Fatalf("%s write: %v", method, err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil {
			stop()
			t.Fatalf("%s read: %v", method, err)
		}
		if string(got) != "ping" {
			stop()
			t.Fatalf("%s echo %q", method, got)
		}
		stop()
	}
}

func TestSS2022LargeStream(t *testing.T) {
	method := "2022-blake3-aes-256-gcm"
	m, _ := ssLookup(method)
	psk := make([]byte, m.keyLen)
	rand.Read(psk)
	conn, stop := ss2022TestConn(t, method, psk)
	defer stop()

	payload := make([]byte, 150000)
	rand.Read(payload)

	werr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		werr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-werr; err != nil {
		t.Fatalf("write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		// Find the first mismatch to make failures readable.
		for i := range got {
			if got[i] != payload[i] {
				t.Fatalf("mismatch at byte %d", i)
			}
		}
		t.Fatal("payload mismatch")
	}
}
