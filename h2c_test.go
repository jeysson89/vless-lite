package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
)

func readH2Frame(br *bufio.Reader) (typ, flags byte, streamID uint32, payload []byte, err error) {
	var h [9]byte
	if _, err = io.ReadFull(br, h[:]); err != nil {
		return
	}
	n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
	typ, flags = h[3], h[4]
	streamID = binary.BigEndian.Uint32(h[5:]) & 0x7fffffff
	if n > 0 {
		payload = make([]byte, n)
		if _, err = io.ReadFull(br, payload); err != nil {
			return
		}
	}
	return
}

// serveH2CEcho is a minimal h2c server: it completes the preface handshake and
// echoes DATA frames back on the same stream while replenishing flow-control
// windows. Header blocks are ignored (the client does not parse them either).
func serveH2CEcho(conn net.Conn) {
	defer conn.Close()
	pre := make([]byte, 24)
	if _, err := io.ReadFull(conn, pre); err != nil {
		return
	}
	br := bufio.NewReaderSize(conn, 32*1024)
	// Real VLESS servers begin with the two-byte response header.
	conn.Write(appendFrame(nil, h2FrameData, 0, h2StreamID, []byte{0, 0, 0, 0, 4, 0x0a, 2, 0, 0}))
	for {
		typ, flags, _, payload, err := readH2Frame(br)
		if err != nil {
			return
		}
		switch typ {
		case h2FrameSettings:
			if flags&h2FlagAck == 0 {
				conn.Write(appendFrame(nil, h2FrameSettings, h2FlagAck, 0, nil))
			}
		case h2FrameData:
			if len(payload) > 0 {
				conn.Write(appendFrame(nil, h2FrameData, 0, h2StreamID, payload))
				conn.Write(appendFrame(nil, h2FrameWindowUpdate, 0, 0, u32(len(payload))))
				conn.Write(appendFrame(nil, h2FrameWindowUpdate, 0, h2StreamID, u32(len(payload))))
			}
			if flags&h2FlagEndStream != 0 {
				return
			}
		case h2FramePing:
			if flags&h2FlagAck == 0 {
				conn.Write(appendFrame(nil, h2FramePing, h2FlagAck, 0, payload))
			}
		case h2FrameRSTStream, h2FrameGoAway:
			return
		}
	}
}

func h2cTestConfig(t *testing.T) (*Config, func()) {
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
			go serveH2CEcho(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return &Config{
		Scheme:      "vless",
		UUID:        bytes.Repeat([]byte{0x37}, 16),
		Server:      host,
		Port:        port,
		Type:        "grpc",
		Security:    "none",
		ServiceName: "svc",
	}, func() { ln.Close() }
}

func TestH2CTransport(t *testing.T) {
	cfg, stop := h2cTestConfig(t)
	defer stop()

	conn, err := cfg.open("example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 34+5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if buf[0] != 0 || buf[18] != 1 {
		t.Fatalf("bad vless header: %x", buf[:21])
	}
	if got := string(buf[34:]); got != "hello" {
		t.Fatalf("payload = %q", got)
	}
}

func TestH2CTransportLarge(t *testing.T) {
	cfg, stop := h2cTestConfig(t)
	defer stop()

	conn, err := cfg.open("example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	hdr := make([]byte, 34)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 200000)
	for i := range payload {
		payload[i] = byte(i * 11)
	}
	werr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		werr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if err := <-werr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		for i := range got {
			if got[i] != payload[i] {
				t.Fatalf("mismatch at %d", i)
			}
		}
		t.Fatal("payload mismatch")
	}
}
