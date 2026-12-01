package main

// gRPC transport for VLESS (v2ray "gun" mode): a bidirectional HTTP/2 stream
// on POST /<serviceName>/Tun, where the VLESS byte stream is carried inside
// gRPC messages ([1B flags][4B BE length][protobuf Hunk{data=1}]). Note that an
// empty service name is not "/Tun": Xray builds the path as "/"+name+"/Tun",
// so it becomes "//Tun".
//
// net/http's HTTP/2 client gives us the stream: the request body is an io.Pipe
// (writes go out as DATA frames while the server response is read concurrently
// from resp.Body). This file handles TLS (ALPN h2); h2c lives in h2c.go.

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const grpcMaxMsg = 32 * 1024

// Xray wraps every gRPC message in a protobuf Hunk: `0x0a <varint len> <data>`
// (field 1, wire type 2). The outer gRPC frame is `[0][4B BE len][Hunk]`.
func writeGRPCMessage(w io.Writer, p []byte) error {
	buf := make([]byte, 5, 5+len(p)+6)
	buf = append(buf, 0x0a)
	buf = appendUvarint(buf, uint64(len(p)))
	buf = append(buf, p...)
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(buf)-5))
	_, err := w.Write(buf)
	return err
}

func readGRPCMessage(r io.Reader) ([]byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 0 {
		return nil, errors.New("grpc: compressed message is not supported")
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > 16<<20 {
		return nil, fmt.Errorf("grpc: message too large (%d)", n)
	}
	if n == 0 {
		return nil, nil
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return grpcHunkData(body)
}

func appendUvarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// grpcHunkData extracts field 1 (Hunk.data) and skips anything else.
func grpcHunkData(b []byte) ([]byte, error) {
	var out []byte
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("grpc: malformed protobuf message")
		}
		b = b[n:]
		num, wt := key>>3, key&7
		switch wt {
		case 0: // varint
			_, n = binary.Uvarint(b)
			if n <= 0 {
				return nil, errors.New("grpc: malformed protobuf varint")
			}
			b = b[n:]
		case 1: // fixed64
			if len(b) < 8 {
				return nil, errors.New("grpc: truncated protobuf fixed64")
			}
			b = b[8:]
		case 2: // length-delimited
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return nil, errors.New("grpc: truncated protobuf field")
			}
			b = b[n:]
			if num == 1 {
				out = append(out, b[:l]...)
			}
			b = b[l:]
		case 5: // fixed32
			if len(b) < 4 {
				return nil, errors.New("grpc: truncated protobuf fixed32")
			}
			b = b[4:]
		default:
			return nil, fmt.Errorf("grpc: unsupported protobuf wire type %d", wt)
		}
	}
	return out, nil
}

type grpcResponse struct {
	resp *http.Response
	err  error
}

type grpcConn struct {
	pw     *io.PipeWriter
	tr     *http.Transport
	cancel context.CancelFunc
	respCh chan grpcResponse
	resp   *http.Response
	respMu sync.Mutex
	raddr  net.Addr

	wmu sync.Mutex

	rbuf []byte
	rerr error

	dlMu    sync.Mutex
	dlTimer *time.Timer

	closeOnce sync.Once
	closed    atomic.Bool
}

func grpcPath(service string) string {
	if !strings.HasPrefix(service, "/") {
		return "/" + url.PathEscape(service) + "/Tun"
	}
	// Xray "custom path" form: "/prefix/segments/TunName", where the last
	// element may carry a "|" suffix for the multi-mode stream.
	last := strings.LastIndex(service, "/")
	end := last
	if end < 1 {
		end = 1
	}
	parts := strings.Split(service[1:end], "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	tun := "Tun"
	if last+1 < len(service) {
		tun = service[last+1:]
		if i := strings.IndexByte(tun, '|'); i >= 0 {
			tun = tun[:i]
		}
	}
	return "/" + strings.Join(parts, "/") + "/" + url.PathEscape(tun)
}

// openGRPC establishes the stream and sends the VLESS request header on it.
// TLS (ALPN h2) and plaintext h2c are supported.
func (c *Config) openGRPC(target string) (net.Conn, error) {
	switch c.Security {
	case "tls":
		return c.openGRPCTLS(target)
	case "reality":
		return c.openGRPCReality(target)
	case "none":
		return c.openGRPCH2C(target)
	default:
		return nil, fmt.Errorf("grpc: unsupported security %q", c.Security)
	}
}

// openGRPCReality runs the gRPC framing over a REALITY TLS connection. Xray's
// gRPC listener behind REALITY serves plain HTTP/2 (the REALITY layer already
// provides encryption and authentication), so no second TLS handshake is
// involved and the h2 stream starts right after the REALITY handshake.
func (c *Config) openGRPCReality(target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 12 * time.Second}
	raw, err := d.Dial("tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
	if err != nil {
		return nil, err
	}
	tc, err := realityHandshake(raw, c)
	if err != nil {
		raw.Close()
		return nil, err
	}
	authority := c.Authority
	if authority == "" {
		authority = c.Host
	}
	if authority == "" {
		authority = net.JoinHostPort(c.Server, strconv.Itoa(c.Port))
	}
	h, err := dialH2C(tc, grpcPath(c.ServiceName), authority, nil)
	if err != nil {
		tc.Close()
		return nil, err
	}
	f := &grpcFramer{Conn: h}
	if err := writeVlessHeader(f, c.UUID, target, c.Flow); err != nil {
		f.Close()
		return nil, fmt.Errorf("vless header: %w", err)
	}
	return newVlessConn(f), nil
}

func (c *Config) openGRPCTLS(target string) (net.Conn, error) {
	sni := c.SNI
	if sni == "" {
		sni = c.Host
	}
	if sni == "" {
		sni = c.Server
	}
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 12 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 12 * time.Second,
		DisableKeepAlives:   true,
		MaxIdleConns:        1,
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
			MinVersion:         tls.VersionTLS12,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	url := "https://" + net.JoinHostPort(c.Server, strconv.Itoa(c.Port)) + grpcPath(c.ServiceName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.62.0")
	req.Header.Set("Grpc-Encoding", "identity")
	req.Header.Set("Grpc-Accept-Encoding", "identity")
	req.Header.Set("Accept-Encoding", "identity")
	if c.Authority != "" {
		req.Host = c.Authority
	} else if c.Host != "" {
		req.Host = c.Host
	}

	g := &grpcConn{
		pw:     pw,
		tr:     tr,
		cancel: cancel,
		respCh: make(chan grpcResponse, 1),
		raddr:  &net.TCPAddr{IP: net.ParseIP(c.Server), Port: c.Port},
	}
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			g.respCh <- grpcResponse{err: err}
			pw.CloseWithError(err)
			return
		}
		g.respCh <- grpcResponse{resp: resp}
	}()

	if err := writeVlessHeader(g, c.UUID, target, c.Flow); err != nil {
		g.Close()
		return nil, fmt.Errorf("vless header: %w", err)
	}
	return newVlessConn(g), nil
}

func (g *grpcConn) response() (*http.Response, error) {
	g.respMu.Lock()
	defer g.respMu.Unlock()
	if g.resp != nil {
		return g.resp, nil
	}
	resp := <-g.respCh
	if resp.err != nil {
		return nil, resp.err
	}
	if resp.resp == nil {
		return nil, errors.New("grpc: no response")
	}
	if resp.resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.resp.Body, 512))
		resp.resp.Body.Close()
		return nil, fmt.Errorf("grpc: HTTP %d from server: %s", resp.resp.StatusCode, strings.TrimSpace(string(body)))
	}
	g.resp = resp.resp
	return resp.resp, nil
}

func (g *grpcConn) Write(p []byte) (int, error) {
	if g.closed.Load() {
		return 0, net.ErrClosed
	}
	g.wmu.Lock()
	defer g.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > grpcMaxMsg {
			n = grpcMaxMsg
		}
		if err := writeGRPCMessage(g.pw, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (g *grpcConn) readMsg() error {
	resp, err := g.response()
	if err != nil {
		return err
	}
	buf, err := readGRPCMessage(resp.Body)
	if err != nil {
		return err
	}
	g.rbuf = buf
	return nil
}

func (g *grpcConn) Read(p []byte) (int, error) {
	for len(g.rbuf) == 0 {
		if g.rerr != nil {
			return 0, g.rerr
		}
		if err := g.readMsg(); err != nil {
			g.rerr = err
			return 0, err
		}
	}
	n := copy(p, g.rbuf)
	g.rbuf = g.rbuf[n:]
	return n, nil
}

func (g *grpcConn) Close() error {
	g.closeOnce.Do(func() {
		g.closed.Store(true)
		g.cancel()
		g.pw.Close()
		g.respMu.Lock()
		if g.resp != nil {
			g.resp.Body.Close()
		}
		g.respMu.Unlock()
		g.tr.CloseIdleConnections()
		g.setDeadline(time.Time{})
	})
	return nil
}

func (g *grpcConn) setDeadline(t time.Time) error {
	g.dlMu.Lock()
	defer g.dlMu.Unlock()
	if g.dlTimer != nil {
		g.dlTimer.Stop()
		g.dlTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			go g.Close()
			return nil
		}
		g.dlTimer = time.AfterFunc(d, func() { g.Close() })
	}
	return nil
}

func (g *grpcConn) LocalAddr() net.Addr  { return grpcAddr("local") }
func (g *grpcConn) RemoteAddr() net.Addr { return g.raddr }

func (g *grpcConn) SetDeadline(t time.Time) error      { return g.setDeadline(t) }
func (g *grpcConn) SetReadDeadline(t time.Time) error  { return g.setDeadline(t) }
func (g *grpcConn) SetWriteDeadline(t time.Time) error { return g.setDeadline(t) }

type grpcAddr string

func (a grpcAddr) Network() string { return "grpc" }
func (a grpcAddr) String() string  { return string(a) }
