package main

// Minimal HTTP/2 client for plaintext gRPC (h2c, prior knowledge). The stdlib
// only speaks HTTP/2 over TLS, and VLESS links with type=grpc&security=none
// are common. We implement just what a single bidirectional gRPC stream needs:
// the connection preface, SETTINGS/ACK, one HEADERS request, DATA frames with
// flow control, WINDOW_UPDATE/PING handling. HPACK is only *encoded* (request
// headers are emitted as raw literals); response header blocks are skipped
// because only DATA payload and stream termination matter.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FramePriority     = 0x2
	h2FrameRSTStream    = 0x3
	h2FrameSettings     = 0x4
	h2FramePushPromise  = 0x5
	h2FramePing         = 0x6
	h2FrameGoAway       = 0x7
	h2FrameWindowUpdate = 0x8
	h2FrameContinuation = 0x9

	h2FlagEndStream  = 0x1
	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8

	h2SettingsInitialWindow = 0x4
	h2SettingsMaxFrameSize  = 0x5

	h2DefaultWindow    = 65535
	h2DefaultFrameSize = 16384
	h2StreamID         = 1
)

type h2Conn struct {
	conn net.Conn
	br   *bufio.Reader

	wmu sync.Mutex // serializes frame writes

	mu        sync.Mutex
	cond      *sync.Cond
	sendWin   int64 // connection-level send window
	streamWin int64 // stream-level send window
	peerInit  int64 // peer SETTINGS_INITIAL_WINDOW_SIZE
	maxFrame  int   // peer SETTINGS_MAX_FRAME_SIZE
	rbuf      []byte
	eof       bool
	err       error
}

// dialH2C connects and performs the HTTP/2 handshake for one POST stream.
func dialH2C(conn net.Conn, path, authority string, extra map[string]string) (*h2Conn, error) {
	h := &h2Conn{
		conn:      conn,
		br:        bufio.NewReaderSize(conn, 32*1024),
		sendWin:   h2DefaultWindow,
		streamWin: h2DefaultWindow,
		peerInit:  h2DefaultWindow,
		maxFrame:  h2DefaultFrameSize,
	}
	h.cond = sync.NewCond(&h.mu)

	headers := [][2]string{
		{":method", "POST"},
		{":scheme", "http"},
		{":path", path},
		{":authority", authority},
		{"content-type", "application/grpc"},
		{"te", "trailers"},
		{"user-agent", "grpc-go/1.62.0"},
		{"grpc-encoding", "identity"},
		{"grpc-accept-encoding", "identity"},
	}
	for k, v := range extra {
		headers = append(headers, [2]string{k, v})
	}
	var block []byte
	for _, kv := range headers {
		block = hpackLiteral(block, kv[0], kv[1])
	}

	var out []byte
	out = append(out, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"...)
	out = appendFrame(out, h2FrameSettings, 0, 0, nil)
	out = appendFrame(out, h2FrameHeaders, h2FlagEndHeaders, h2StreamID, block)
	if _, err := conn.Write(out); err != nil {
		conn.Close()
		return nil, err
	}
	go h.readLoop()
	return h, nil
}

func appendFrame(dst []byte, typ, flags byte, streamID uint32, payload []byte) []byte {
	n := len(payload)
	dst = append(dst,
		byte(n>>16), byte(n>>8), byte(n),
		typ, flags,
		byte(streamID>>24), byte(streamID>>16), byte(streamID>>8), byte(streamID),
	)
	return append(dst, payload...)
}

func hpackLiteral(dst []byte, name, value string) []byte {
	// Literal header field without indexing, new name (0x00).
	dst = append(dst, 0x00)
	dst = appendHpackString(dst, name)
	return appendHpackString(dst, value)
}

func appendHpackString(dst []byte, s string) []byte {
	n := len(s)
	if n < 127 {
		dst = append(dst, byte(n))
	} else {
		dst = append(dst, 0x7f)
		n -= 127
		for n >= 128 {
			dst = append(dst, byte(n&0x7f)|0x80)
			n >>= 7
		}
		dst = append(dst, byte(n))
	}
	return append(dst, s...)
}

func (h *h2Conn) writeFrame(typ, flags byte, streamID uint32, payload []byte) error {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	_, err := h.conn.Write(appendFrame(nil, typ, flags, streamID, payload))
	return err
}

func (h *h2Conn) readLoop() {
	for {
		var hdr [9]byte
		if _, err := io.ReadFull(h.br, hdr[:]); err != nil {
			h.fail(err)
			return
		}
		n := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		typ := hdr[3]
		flags := hdr[4]
		streamID := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
		payload := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(h.br, payload); err != nil {
				h.fail(err)
				return
			}
		}

		switch typ {
		case h2FrameData:
			data := payload
			if flags&h2FlagPadded != 0 && len(data) > 0 {
				pad := int(data[0])
				if pad+1 <= len(data) {
					data = data[1 : len(data)-pad]
				} else {
					data = nil
				}
			}
			if len(data) > 0 {
				if err := h.writeFrame(h2FrameWindowUpdate, 0, 0, u32(len(data))); err != nil {
					h.fail(err)
					return
				}
				if err := h.writeFrame(h2FrameWindowUpdate, 0, h2StreamID, u32(len(data))); err != nil {
					h.fail(err)
					return
				}
				h.mu.Lock()
				h.rbuf = append(h.rbuf, data...)
				h.cond.Broadcast()
				h.mu.Unlock()
			}
			if flags&h2FlagEndStream != 0 {
				h.markEOF()
			}
		case h2FrameHeaders:
			if flags&h2FlagEndStream != 0 {
				h.markEOF()
			}
		case h2FrameSettings:
			if flags&h2FlagAck == 0 {
				h.applySettings(payload)
				if err := h.writeFrame(h2FrameSettings, h2FlagAck, 0, nil); err != nil {
					h.fail(err)
					return
				}
			}
		case h2FrameWindowUpdate:
			if len(payload) < 4 {
				continue
			}
			inc := int64(binary.BigEndian.Uint32(payload) & 0x7fffffff)
			h.mu.Lock()
			if streamID == 0 {
				h.sendWin += inc
			} else {
				h.streamWin += inc
			}
			h.cond.Broadcast()
			h.mu.Unlock()
		case h2FramePing:
			if flags&h2FlagAck == 0 {
				if err := h.writeFrame(h2FramePing, h2FlagAck, 0, payload); err != nil {
					h.fail(err)
					return
				}
			}
		case h2FrameRSTStream:
			code := uint32(0)
			if len(payload) >= 4 {
				code = binary.BigEndian.Uint32(payload)
			}
			h.fail(fmt.Errorf("h2: stream reset (code %d)", code))
			return
		case h2FrameGoAway:
			code := uint32(0)
			if len(payload) >= 8 {
				code = binary.BigEndian.Uint32(payload[4:8])
			}
			h.fail(fmt.Errorf("h2: GOAWAY (code %d)", code))
			return
		}
	}
}

func (h *h2Conn) applySettings(p []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := 0; i+6 <= len(p); i += 6 {
		id := binary.BigEndian.Uint16(p[i : i+2])
		v := int64(binary.BigEndian.Uint32(p[i+2 : i+6]))
		switch id {
		case h2SettingsInitialWindow:
			h.streamWin += v - h.peerInit
			h.peerInit = v
		case h2SettingsMaxFrameSize:
			if v >= 16384 && v <= 16777215 {
				h.maxFrame = int(v)
			}
		}
	}
	h.cond.Broadcast()
}

func (h *h2Conn) markEOF() {
	h.mu.Lock()
	h.eof = true
	h.cond.Broadcast()
	h.mu.Unlock()
}

func (h *h2Conn) fail(err error) {
	h.mu.Lock()
	if h.err == nil {
		h.err = err
	}
	h.cond.Broadcast()
	h.mu.Unlock()
}

func u32(n int) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	return b[:]
}

func (h *h2Conn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		h.mu.Lock()
		for h.sendWin <= 0 || h.streamWin <= 0 {
			if h.err != nil {
				err := h.err
				h.mu.Unlock()
				return total, err
			}
			if h.eof {
				h.mu.Unlock()
				return total, io.ErrClosedPipe
			}
			h.cond.Wait()
		}
		n := int64(len(p))
		if lim := int64(h.maxFrame); n > lim {
			n = lim
		}
		if n > h.sendWin {
			n = h.sendWin
		}
		if n > h.streamWin {
			n = h.streamWin
		}
		h.sendWin -= n
		h.streamWin -= n
		h.mu.Unlock()

		if err := h.writeFrame(h2FrameData, 0, h2StreamID, p[:n]); err != nil {
			return total, err
		}
		total += int(n)
		p = p[n:]
	}
	return total, nil
}

func (h *h2Conn) Read(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.rbuf) == 0 {
		if h.err != nil {
			return 0, h.err
		}
		if h.eof {
			return 0, io.EOF
		}
		h.cond.Wait()
	}
	n := copy(p, h.rbuf)
	h.rbuf = h.rbuf[n:]
	return n, nil
}

func (h *h2Conn) Close() error {
	h.fail(net.ErrClosed)
	return h.conn.Close()
}

func (h *h2Conn) LocalAddr() net.Addr                { return h.conn.LocalAddr() }
func (h *h2Conn) RemoteAddr() net.Addr               { return h.conn.RemoteAddr() }
func (h *h2Conn) SetDeadline(t time.Time) error      { return h.conn.SetDeadline(t) }
func (h *h2Conn) SetReadDeadline(t time.Time) error  { return h.conn.SetReadDeadline(t) }
func (h *h2Conn) SetWriteDeadline(t time.Time) error { return h.conn.SetWriteDeadline(t) }

// openGRPCH2C dials a plaintext HTTP/2 stream and wraps it in gRPC framing.
func (c *Config) openGRPCH2C(target string) (net.Conn, error) {
	authority := c.Authority
	if authority == "" {
		authority = c.Host
	}
	if authority == "" {
		authority = net.JoinHostPort(c.Server, strconv.Itoa(c.Port))
	}
	d := net.Dialer{Timeout: 12 * time.Second}
	raw, err := d.Dial("tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
	if err != nil {
		return nil, err
	}
	h, err := dialH2C(raw, grpcPath(c.ServiceName), authority, nil)
	if err != nil {
		return nil, err
	}
	f := &grpcFramer{Conn: h}
	if err := writeVlessHeader(f, c.UUID, target, c.Flow); err != nil {
		f.Close()
		return nil, fmt.Errorf("vless header: %w", err)
	}
	return newVlessConn(f), nil
}

// grpcFramer turns a byte stream into gRPC messages.
type grpcFramer struct {
	net.Conn
	wmu  sync.Mutex
	rbuf []byte
	rerr error
}

func (g *grpcFramer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	g.wmu.Lock()
	defer g.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > grpcMaxMsg {
			n = grpcMaxMsg
		}
		if err := writeGRPCMessage(g.Conn, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (g *grpcFramer) Read(p []byte) (int, error) {
	for len(g.rbuf) == 0 {
		if g.rerr != nil {
			return 0, g.rerr
		}
		buf, err := readGRPCMessage(g.Conn)
		if err != nil {
			g.rerr = err
			return 0, err
		}
		g.rbuf = buf
	}
	n := copy(p, g.rbuf)
	g.rbuf = g.rbuf[n:]
	return n, nil
}
