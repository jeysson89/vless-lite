package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

// wsConn adapts a WebSocket connection (RFC 6455, client side) to net.Conn.
type wsConn struct {
	net.Conn
	br  *bufio.Reader
	wmu sync.Mutex
	buf []byte
}

func wsDial(conn net.Conn, host, path string) (net.Conn, error) {
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"+
			"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n",
		path, host, base64.StdEncoding.EncodeToString(key))
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 4096)
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	if !strings.Contains(line, " 101") {
		return nil, fmt.Errorf("handshake rejected: %s", strings.TrimSpace(line))
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	return &wsConn{Conn: conn, br: br}, nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x82 // FIN + binary
	n := 2
	l := len(p)
	switch {
	case l < 126:
		hdr[1] = 0x80 | byte(l)
	case l < 65536:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(l))
		n = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(l))
		n = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return 0, err
	}
	copy(hdr[n:], mask[:])
	n += 4

	out := make([]byte, n+l)
	copy(out, hdr[:n])
	for i := 0; i < l; i++ {
		out[n+i] = p[i] ^ mask[i&3]
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return l, nil
}

func (c *wsConn) Read(p []byte) (int, error) {
	for {
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			return n, nil
		}
		payload, err := c.readFrame()
		if err != nil {
			return 0, err
		}
		if payload == nil {
			continue
		}
		c.buf = payload
	}
}

func (c *wsConn) readFrame() ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(c.br, h[:]); err != nil {
		return nil, err
	}
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	l := int(h[1] & 0x7f)
	switch l {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(c.br, e[:]); err != nil {
			return nil, err
		}
		l = int(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(c.br, e[:]); err != nil {
			return nil, err
		}
		l = int(binary.BigEndian.Uint64(e[:]))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return nil, err
		}
	}
	if l < 0 || l > 1<<20 {
		return nil, errors.New("bad frame length")
	}
	buf := make([]byte, l)
	if _, err := io.ReadFull(c.br, buf); err != nil {
		return nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= mask[i&3]
		}
	}

	switch op {
	case 0x2, 0x0:
		return buf, nil
	case 0x8:
		return nil, io.EOF
	case 0x9:
		c.wmu.Lock()
		var hdr [2]byte
		hdr[0] = 0x8A
		hdr[1] = 0x80 | byte(len(buf))
		var m [4]byte
		rand.Read(m[:])
		out := make([]byte, 0, 6+len(buf))
		out = append(out, hdr[:]...)
		out = append(out, m[:]...)
		for i := range buf {
			buf[i] ^= m[i&3]
		}
		out = append(out, buf...)
		c.Conn.Write(out)
		c.wmu.Unlock()
		return nil, nil
	default:
		return nil, nil
	}
}
