package main

// XHTTP transport (Xray "splithttp"). We implement the full-duplex POST form
// (Xray calls it stream-one; an "auto" mode over REALITY also resolves to it):
// one POST request carries the whole byte stream in its body while the
// response body carries the downlink. Xray's decideHTTPVersion picks HTTP/2
// over REALITY, HTTP/2 for TLS, and HTTP/1.1 without TLS; we follow that.
//
// packet-up (many small POSTs) and the separate stream-down GET are not
// implemented. Links with mode=packet-up are rejected; mode=auto/stream-one
// (and an absent mode) use this full-duplex POST.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// splitXHTTPPath separates the configured path from its query string and
// normalises it the way Xray's GetNormalizedPath does: a leading "/" and, with
// the default path-based session/seq placement, a trailing "/" as well.
func splitXHTTPPath(path string) (string, string) {
	p := strings.TrimSpace(path)
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	q := ""
	if i := strings.IndexByte(p, '?'); i >= 0 {
		q = p[i+1:]
		p = p[:i]
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p, q
}

// xhttpAuthority mirrors Xray: the Host header comes from the link's host,
// otherwise from the TLS server name, otherwise from the server address (with
// no port, exactly like Xray's requestURL.Host).
func (c *Config) xhttpAuthority() string {
	if c.Authority != "" {
		return c.Authority
	}
	if c.Host != "" {
		return c.Host
	}
	if c.Security == "tls" || c.Security == "reality" {
		if c.SNI != "" {
			return c.SNI
		}
	}
	return c.Server
}

func (c *Config) xhttpTLSName() string {
	if c.SNI != "" {
		return c.SNI
	}
	if c.Host != "" {
		return c.Host
	}
	return c.Server
}

// xhttpHTTPVersion follows Xray's decideHTTPVersion: REALITY always speaks
// HTTP/2 with prior knowledge, TLS negotiates ALPN (http/1.1 only when the
// link pins it), and plaintext uses HTTP/1.1.
func (c *Config) xhttpHTTPVersion() string {
	switch c.Security {
	case "reality":
		return "2"
	case "tls":
		if len(c.Alpn) == 1 && strings.EqualFold(c.Alpn[0], "http/1.1") {
			return "1.1"
		}
		return "2"
	default:
		return "1.1"
	}
}

// xhttpChromeUA is a plausible desktop Chrome UA; Xray sends fetch-like
// headers by default, so we do the same.
const xhttpChromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

// xhttpPadding returns the Referer value Xray expects: the request URL with a
// single ?x_padding=XXXX... query (100..1000 X's by default). Xray's server
// rejects requests whose padding length is outside that range with HTTP 400.
func xhttpPadding(scheme, authority, path string) string {
	n := 100 + int(rand.Uint32()%901)
	return scheme + "://" + authority + path + "?x_padding=" + strings.Repeat("X", n)
}

// xhttpHeaders builds the fetch-like header set Xray sends. The returned map is
// used for the manual HTTP/2 (h2c/reality) path; the net/http path sets the
// same values on the request directly.
func xhttpHeaders(scheme, authority, path string) map[string]string {
	return map[string]string{
		"user-agent":         xhttpChromeUA,
		"accept":             "*/*",
		"accept-language":    "en-US,en;q=0.9",
		"accept-encoding":    "identity",
		"cache-control":      "no-cache",
		"pragma":             "no-cache",
		"priority":           "u=1, i",
		"sec-fetch-mode":     "cors",
		"sec-fetch-dest":     "empty",
		"sec-fetch-site":     "same-origin",
		"sec-ch-ua":          `"Not_A Brand";v="8", "Chromium";v="143", "Google Chrome";v="143"`,
		"sec-ch-ua-mobile":   "?0",
		"sec-ch-ua-platform": `"Windows"`,
		"dnt":                "1",
		"referer":            xhttpPadding(scheme, authority, path),
	}
}

func (c *Config) dialXHTTP() (net.Conn, error) {
	switch strings.ToLower(strings.TrimSpace(c.XHTTPMode)) {
	case "", "auto", "stream-one", "stream-up":
		// stream-up is accepted and served by the same full-duplex POST; only
		// one session is used, so no session id is needed in the path.
	case "packet-up", "packet-down", "stream-down":
		return nil, fmt.Errorf("xhttp: mode %q is not supported (use stream-one/auto)", c.XHTTPMode)
	default:
		return nil, fmt.Errorf("xhttp: unknown mode %q", c.XHTTPMode)
	}
	switch c.Security {
	case "reality":
		return c.dialXHTTPReality()
	case "tls":
		return c.dialXHTTPTLS()
	case "none":
		return c.dialXHTTPPlain()
	default:
		return nil, fmt.Errorf("xhttp: unsupported security %q", c.Security)
	}
}

// dialH2 serves VMess net=h2 links: HTTP/2 with prior knowledge when there is
// no TLS (h2c), and the normal TLS/REALITY paths otherwise.
func (c *Config) dialH2() (net.Conn, error) {
	switch c.Security {
	case "none":
		d := net.Dialer{Timeout: 12 * time.Second}
		raw, err := d.Dial("tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
		if err != nil {
			return nil, err
		}
		path, query := splitXHTTPPath(c.Path)
		if query != "" {
			path += "?" + query
		}
		h, err := dialH2C(raw, path, c.xhttpAuthority(), xhttpHeaders("http", c.xhttpAuthority(), path))
		if err != nil {
			raw.Close()
			return nil, err
		}
		return h, nil
	case "reality":
		return c.dialXHTTPReality()
	case "tls":
		return c.dialXHTTPTLS()
	default:
		return nil, fmt.Errorf("h2: unsupported security %q", c.Security)
	}
}

// dialXHTTPReality runs HTTP/2 with prior knowledge over the REALITY TLS
// connection, exactly like gRPC behind REALITY.
func (c *Config) dialXHTTPReality() (net.Conn, error) {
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
	path, query := splitXHTTPPath(c.Path)
	if query != "" {
		path += "?" + query
	}
	h, err := dialH2C(tc, path, c.xhttpAuthority(), xhttpHeaders("https", c.xhttpAuthority(), path))
	if err != nil {
		tc.Close()
		return nil, err
	}
	return h, nil
}

func (c *Config) dialXHTTPTLS() (net.Conn, error) {
	cfg := &tls.Config{
		ServerName: c.xhttpTLSName(),
		// Certificate chains are commonly self-signed on proxy nodes; the
		// VLESS layer provides the actual authentication.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}
	if c.xhttpHTTPVersion() == "2" {
		cfg.NextProtos = []string{"h2"}
		tr := &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 12 * time.Second}).DialContext,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 12 * time.Second,
			DisableKeepAlives:   true,
			MaxIdleConns:        1,
			TLSClientConfig:     cfg,
		}
		return c.newXHTTPConn(tr, "https")
	}
	// ALPN pinned to http/1.1: TLS + HTTP/1.1, like Xray's "1.1" transport.
	cfg.NextProtos = []string{"http/1.1"}
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 12 * time.Second}
			raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, cfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return tc, nil
		},
		DisableKeepAlives: true,
	}
	return c.newXHTTPConn(tr, "https")
}

func (c *Config) dialXHTTPPlain() (net.Conn, error) {
	tr := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 12 * time.Second}).DialContext,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	return c.newXHTTPConn(tr, "http")
}

func (c *Config) newXHTTPConn(tr *http.Transport, scheme string) (net.Conn, error) {
	path, query := splitXHTTPPath(c.Path)
	u := url.URL{
		Scheme:   scheme,
		Host:     net.JoinHostPort(c.Server, strconv.Itoa(c.Port)),
		Path:     path,
		RawQuery: query,
	}
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), pr)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	for k, v := range xhttpHeaders(scheme, c.xhttpAuthority(), path) {
		req.Header.Set(http.CanonicalHeaderKey(k), v)
	}
	if h := c.xhttpAuthority(); h != "" {
		req.Host = h
	}

	x := &xhttpConn{
		pw:     pw,
		tr:     tr,
		cancel: cancel,
		respCh: make(chan xhttpResponse, 1),
		done:   make(chan struct{}),
		raddr:  &net.TCPAddr{IP: net.ParseIP(c.Server), Port: c.Port},
	}
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			x.respCh <- xhttpResponse{err: err}
			pw.CloseWithError(err)
			return
		}
		if x.closed.Load() {
			resp.Body.Close()
			x.respCh <- xhttpResponse{err: net.ErrClosed}
			return
		}
		x.respCh <- xhttpResponse{resp: resp}
		// Close may have raced with the check above. It drains respCh, but if
		// its drain already ran, close the body here so it cannot leak.
		if x.closed.Load() {
			resp.Body.Close()
		}
	}()
	return x, nil
}

type xhttpResponse struct {
	resp *http.Response
	err  error
}

// xhttpConn exposes the HTTP request/response bodies as one net.Conn.
type xhttpConn struct {
	pw     *io.PipeWriter
	tr     *http.Transport
	cancel context.CancelFunc
	respCh chan xhttpResponse
	resp   *http.Response
	respMu sync.Mutex
	raddr  net.Addr

	wmu sync.Mutex

	// done is closed by Close so a Read blocked waiting for the response
	// header returns immediately instead of hanging on respCh.
	done chan struct{}

	rbuf []byte
	// scratch is reused between reads; Read is called for every chunk and a
	// fresh 32 KiB allocation each time churns the router's GC.
	scratch []byte
	rerr    error

	dlMu    sync.Mutex
	dlTimer *time.Timer

	closeOnce sync.Once
	closed    atomic.Bool
}

func (x *xhttpConn) response() (*http.Response, error) {
	x.respMu.Lock()
	defer x.respMu.Unlock()
	if x.resp != nil {
		return x.resp, nil
	}
	var r xhttpResponse
	select {
	case r = <-x.respCh:
	case <-x.done:
		return nil, net.ErrClosed
	}
	if r.err != nil {
		return nil, r.err
	}
	if r.resp == nil {
		return nil, errors.New("xhttp: no response")
	}
	if r.resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(r.resp.Body, 512))
		r.resp.Body.Close()
		return nil, fmt.Errorf("xhttp: HTTP %d from server: %s", r.resp.StatusCode, strings.TrimSpace(string(body)))
	}
	// Close may have run while we were receiving; it sets closed before taking
	// respMu, so checking here under the lock guarantees the body is closed.
	if x.closed.Load() {
		r.resp.Body.Close()
		return nil, net.ErrClosed
	}
	x.resp = r.resp
	return r.resp, nil
}

func (x *xhttpConn) Write(p []byte) (int, error) {
	if x.closed.Load() {
		return 0, net.ErrClosed
	}
	x.wmu.Lock()
	defer x.wmu.Unlock()
	return x.pw.Write(p)
}

func (x *xhttpConn) Read(p []byte) (int, error) {
	for len(x.rbuf) == 0 {
		if x.rerr != nil {
			return 0, x.rerr
		}
		resp, err := x.response()
		if err != nil {
			x.rerr = err
			return 0, err
		}
		buf := x.scratch
		if buf == nil {
			buf = make([]byte, 32*1024)
			x.scratch = buf
		}
		n, err := resp.Body.Read(buf)
		if n > 0 {
			x.rbuf = buf[:n]
			if err != nil {
				// Keep the bytes for this call and surface the error next time.
				x.rerr = err
			}
			break
		}
		if err != nil {
			x.rerr = err
			return 0, err
		}
	}
	n := copy(p, x.rbuf)
	x.rbuf = x.rbuf[n:]
	return n, nil
}

func (x *xhttpConn) Close() error {
	x.closeOnce.Do(func() {
		// Set the flag before taking respMu: response() checks it under the
		// same lock, so either it publishes x.resp (and we close it below) or
		// it observes the flag and closes the body itself.
		x.closed.Store(true)
		close(x.done)
		x.cancel()
		x.pw.Close()
		x.respMu.Lock()
		resp := x.resp
		x.resp = nil
		x.respMu.Unlock()
		if resp != nil {
			resp.Body.Close()
		}
		// A response may have arrived and never been consumed by Read; drain
		// the channel so its body is closed too. If it arrives after this
		// non-blocking drain, the RoundTrip goroutine sees closed and closes
		// it there.
		select {
		case r := <-x.respCh:
			if r.resp != nil {
				r.resp.Body.Close()
			}
		default:
		}
		x.tr.CloseIdleConnections()
		x.setDeadline(time.Time{})
	})
	return nil
}

func (x *xhttpConn) setDeadline(t time.Time) error {
	// An XHTTP tunnel is one bidirectional HTTP stream: the transport has no
	// way to expire only reads or only writes, so any deadline tears the whole
	// connection down. Callers treat a missed deadline as a dead tunnel.
	x.dlMu.Lock()
	defer x.dlMu.Unlock()
	if x.dlTimer != nil {
		x.dlTimer.Stop()
		x.dlTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			go x.Close()
			return nil
		}
		x.dlTimer = time.AfterFunc(d, func() { x.Close() })
	}
	return nil
}

func (x *xhttpConn) LocalAddr() net.Addr  { return xhttpAddr("local") }
func (x *xhttpConn) RemoteAddr() net.Addr { return x.raddr }

func (x *xhttpConn) SetDeadline(t time.Time) error      { return x.setDeadline(t) }
func (x *xhttpConn) SetReadDeadline(t time.Time) error  { return x.setDeadline(t) }
func (x *xhttpConn) SetWriteDeadline(t time.Time) error { return x.setDeadline(t) }

type xhttpAddr string

func (a xhttpAddr) Network() string { return "xhttp" }
func (a xhttpAddr) String() string  { return string(a) }
