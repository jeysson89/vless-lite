package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.11.3"

var verbose bool
var dumpDir string
var dumpSeq uint32

// Config is a parsed proxy URI (vless://, vmess:// or ss://).
type Config struct {
	Scheme   string // vless | vmess | ss
	Name     string // share-link remark (vmess "ps")
	UUID     []byte
	Server   string
	Port     int
	Type     string // tcp | ws | grpc | xhttp
	Security string // none | tls | reality
	SNI      string
	Host     string
	Path     string
	Alpn     []string
	Flow     string

	// gRPC
	ServiceName string
	Authority   string

	// XHTTP
	XHTTPMode string // stream-one (default) | auto | stream-up (rejected) | packet-up (rejected)

	// REALITY
	PublicKey   string // pbk
	ShortID     string // sid
	Fingerprint string // fp (accepted but unused)
	SpiderX     string // spx

	// Shadowsocks
	SSMethod   string
	SSPassword string

	// VMess
	VMessSecurity byte // 3=aes-128-gcm, 4=chacha20-poly1305, 5=none
	AlterID       int
}

// app holds the whole daemon state.
type app struct {
	linkfile  string
	mode      string // off | global | split
	dnsMode   string // doh-all | doh-listed | router
	socks     string
	redirect  string
	web       string
	webpass   string
	dnsAddr   string
	upstream  string
	tunnelEnd string
	dohURLs   []string
	customDom string
	customIPs string
	devDirect string
	devProxy  string
	drop6     bool
	listsDir  string
	listsConf string
	listBase  string
	listCache map[string]*listCacheEntry

	tunMu         sync.RWMutex
	tunnels       []*Tunnel
	activeID      string
	auto          bool
	uciConf       string
	probeHost     string
	probeMu       sync.Mutex
	probeInterval time.Duration
	probeWake     chan struct{}
	autoLoopMu    sync.Mutex
	autoRunning   bool

	subsMu    sync.RWMutex
	subs      []*Subscription
	subOpMu   sync.Mutex
	subWake   chan struct{}
	subLast   map[string]int64
	subLastMu sync.Mutex

	updMu sync.Mutex
	upd   updateState

	matcher   atomic.Pointer[matcher]
	stats     atomic.Pointer[listStats]
	mon       *monitor
	start     time.Time
	lastTest  atomic.Pointer[map[string]any]
	activeCfg atomic.Pointer[Config]
	mu        sync.Mutex
}

func (a *app) currentMatcher() *matcher {
	return a.matcher.Load()
}

func (a *app) activeTunnel() *Tunnel {
	a.tunMu.RLock()
	defer a.tunMu.RUnlock()
	for _, t := range a.tunnels {
		if t.ID == a.activeID {
			return t
		}
	}
	return nil
}

func readLinkArg(s string) (string, error) {
	if strings.HasPrefix(s, "@") {
		b, err := os.ReadFile(s[1:])
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return s, nil
}

func (c *Config) open(target string) (net.Conn, error) {
	switch c.Scheme {
	case "ss":
		return ssOpen(c, target)
	case "vmess":
		return vmessOpen(c, target)
	}
	stream, err := c.openStream()
	if err != nil {
		return nil, err
	}
	if err := writeVlessHeader(stream, c.UUID, target, c.Flow); err != nil {
		stream.Close()
		return nil, fmt.Errorf("vless header: %w", err)
	}
	if c.Flow == "xtls-rprx-vision" {
		return newVisionConn(stream, c.UUID), nil
	}
	return newVlessConn(stream), nil
}

// openStream establishes the transport byte stream (tcp, ws, grpc or xhttp)
// without writing any proxy-protocol header.
func (c *Config) openStream() (net.Conn, error) {
	switch c.Type {
	case "grpc":
		return c.dialGRPC()
	case "xhttp":
		return c.dialXHTTP()
	case "h2":
		return c.dialH2()
	}
	d := net.Dialer{Timeout: 12 * time.Second}
	conn, err := d.Dial("tcp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
	if err != nil {
		return nil, err
	}
	var wrapped net.Conn = conn
	switch c.Security {
	case "reality":
		tc, err := realityHandshake(conn, c)
		if err != nil {
			conn.Close()
			return nil, err
		}
		wrapped = tc
	case "tls":
		sni := c.SNI
		if sni == "" {
			sni = c.Host
		}
		if sni == "" {
			sni = c.Server
		}
		alpn := c.Alpn
		if c.Type == "ws" {
			alpn = []string{"http/1.1"}
		}
		if len(alpn) == 0 {
			alpn = []string{"h2", "http/1.1"}
		}
		// Server identity is authenticated by the VLESS/VMess layer; nodes
		// routinely use self-signed certificates, so chain verification is
		// intentionally skipped (Xray's "allowInsecure" behaviour).
		tc := tls.Client(conn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         alpn,
			MinVersion:         tls.VersionTLS12,
		})
		tc.SetDeadline(time.Now().Add(12 * time.Second))
		if err := tc.Handshake(); err != nil {
			conn.Close()
			return nil, fmt.Errorf("tls: %w", err)
		}
		tc.SetDeadline(time.Time{})
		wrapped = tc
	}
	if c.Type == "ws" {
		host := c.Host
		if host == "" {
			host = c.Server
		}
		wc, err := wsDial(wrapped, host, c.Path)
		if err != nil {
			wrapped.Close()
			return nil, fmt.Errorf("ws: %w", err)
		}
		wrapped = wc
	}
	return wrapped, nil
}

func (c *Config) String() string {
	if c.Scheme == "ss" {
		return fmt.Sprintf("ss://%s@%s:%d", c.SSMethod, c.Server, c.Port)
	}
	if c.Scheme == "vmess" {
		return fmt.Sprintf("vmess://%s:%d/%s/%s", c.Server, c.Port, c.Type, c.Security)
	}
	return fmt.Sprintf("%s:%d/%s/%s flow=%q sni=%q", c.Server, c.Port, c.Type, c.Security, c.Flow, c.SNI)
}

func def(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// splitList parses a comma-separated flag value, dropping empty entries.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseUUID(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, "-", "")
	if len(s) != 32 {
		return nil, fmt.Errorf("bad uuid %q", s)
	}
	return hex.DecodeString(s)
}

func parseLink(link string) (*Config, error) {
	s := strings.TrimSpace(link)
	if len(s) >= 5 && strings.EqualFold(s[:5], "ss://") {
		return parseSSLink(s)
	}
	if len(s) >= 8 && strings.EqualFold(s[:8], "vmess://") {
		return parseVmessLink(s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "vless" {
		return nil, fmt.Errorf("unsupported scheme %q (vless://, vmess:// or ss://)", u.Scheme)
	}
	c := &Config{Scheme: "vless"}
	c.UUID, err = parseUUID(u.User.Username())
	if err != nil {
		return nil, err
	}
	c.Server = u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	c.Port, err = strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	c.Type = def(q.Get("type"), "tcp")
	if c.Type == "raw" {
		c.Type = "tcp"
	}
	c.Security = def(q.Get("security"), "none")
	c.SNI = q.Get("sni")
	c.Host = q.Get("host")
	c.Path = def(q.Get("path"), "/")
	c.Flow = q.Get("flow")
	c.PublicKey = q.Get("pbk")
	c.ShortID = q.Get("sid")
	c.Fingerprint = q.Get("fp")
	c.SpiderX = q.Get("spx")
	c.ServiceName = q.Get("serviceName")
	if c.ServiceName == "" {
		c.ServiceName = q.Get("servicename")
	}
	c.Authority = q.Get("authority")
	c.XHTTPMode = q.Get("mode")
	if a := q.Get("alpn"); a != "" {
		c.Alpn = strings.Split(a, ",")
	}
	switch c.Security {
	case "none", "tls", "reality":
	default:
		return nil, fmt.Errorf("unsupported security %q", c.Security)
	}
	switch c.Type {
	case "tcp", "ws", "grpc", "xhttp":
	default:
		return nil, fmt.Errorf("unsupported transport %q (tcp/raw, ws, grpc and xhttp)", c.Type)
	}
	if c.Security == "reality" {
		if c.Type != "tcp" && c.Type != "grpc" && c.Type != "xhttp" {
			return nil, errors.New("security=reality supports only tcp/raw, grpc and xhttp")
		}
		if c.PublicKey == "" {
			return nil, errors.New("security=reality requires pbk")
		}
	}
	if c.Flow != "" {
		if c.Flow != "xtls-rprx-vision" {
			return nil, fmt.Errorf("unsupported flow %q (only xtls-rprx-vision)", c.Flow)
		}
		if c.Security != "reality" && c.Security != "tls" {
			return nil, errors.New("flow=xtls-rprx-vision requires tls or reality")
		}
		if c.Type != "tcp" {
			return nil, errors.New("flow=xtls-rprx-vision requires tcp/raw transport")
		}
	}
	return c, nil
}

// closeWriter is implemented by TCP and TLS connections.
type closeWriter interface {
	CloseWrite() error
}

// halfCloseWrite shuts down only the write side of c, letting the peer finish
// reading. It returns false when c cannot be half-closed.
func halfCloseWrite(c net.Conn) bool {
	if cw, ok := c.(closeWriter); ok {
		return cw.CloseWrite() == nil
	}
	return false
}

func pipe(a, b net.Conn, m *meter) {
	type res struct {
		dir string
		n   int64
		err error
	}
	var f1, f2 *os.File
	if dumpDir != "" {
		id := atomic.AddUint32(&dumpSeq, 1)
		f1, _ = os.Create(fmt.Sprintf("%s/c%04d.c2t.bin", dumpDir, id))
		f2, _ = os.Create(fmt.Sprintf("%s/c%04d.t2c.bin", dumpDir, id))
	}
	done := make(chan res, 2)
	go func() {
		var src io.Reader = b
		if m != nil {
			src = meterReader{src, &m.down}
		}
		if f1 != nil {
			src = io.TeeReader(src, f1)
		}
		n, err := io.Copy(a, src)
		if f1 != nil {
			f1.Close()
		}
		done <- res{"down", n, err}
	}()
	go func() {
		var src io.Reader = a
		if m != nil {
			src = meterReader{src, &m.up}
		}
		if f2 != nil {
			src = io.TeeReader(src, f2)
		}
		n, err := io.Copy(b, src)
		if f2 != nil {
			f2.Close()
		}
		done <- res{"up", n, err}
	}()
	r := <-done
	if verbose {
		log.Printf("pipe %s closed: n=%d err=%v", r.dir, r.n, r.err)
	}
	// Signal EOF to the other direction without killing it: a full close here
	// would truncate a response that is still being written.
	dst := a
	if r.dir == "up" {
		dst = b
	}
	if !halfCloseWrite(dst) {
		a.Close()
		b.Close()
	}
	var r2 res
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case r2 = <-done:
	case <-timer.C:
		a.Close()
		b.Close()
		r2 = <-done
	}
	if verbose {
		log.Printf("pipe %s closed: n=%d err=%v", r2.dir, r2.n, r2.err)
	}
	a.Close()
	b.Close()
}

func handle(a *app, in net.Conn, target string) {
	defer in.Close()
	var fl *flowStat
	var m *meter
	if a.mon != nil {
		fl = a.mon.begin(clientIP(in), target)
		m = fl.m
	}
	out, err := a.open(target)
	if err != nil {
		log.Printf("open %s: %v", target, err)
		if a.mon != nil && fl != nil {
			a.mon.finish(fl)
		}
		return
	}
	if verbose {
		log.Printf("tunnel opened to %s", target)
	}
	pipe(in, out, m)
	if a.mon != nil && fl != nil {
		a.mon.finish(fl)
	}
}

func main() {
	var (
		link      = flag.String("link", "", "vless://, vmess:// or ss:// URI (or @file with the URI); optional if -uci is set")
		uciConf   = flag.String("uci", "", "uci config name, e.g. vless, used as source of tunnels (instead of -link)")
		probeAddr = flag.String("probe", "example.com:80", "host:port to probe tunnels against")
		probeInt  = flag.Int("probe-interval", 180, "seconds between automatic tunnel probes (30..86400)")
		monGraph  = flag.String("mon-graph", "0", "collect and show the traffic graph (1/0)")
		monFlows  = flag.String("mon-flows", "0", "track and show individual connections (1/0)")
		socks     = flag.String("socks", "127.0.0.1:1080", "SOCKS5 listen address (empty to disable)")
		redirect  = flag.String("redirect", "", "transparent TCP listen address, e.g. :12345 (needs nft REDIRECT)")
		test      = flag.String("test", "", "dial host:port through the proxy and print result")
		mode      = flag.String("mode", "off", "off | global | split")
		dnsMode   = flag.String("dns-mode", dnsModeDoHListed, "doh-all | doh-listed | router")
		web       = flag.String("web", "", "web UI listen address, e.g. :8080 (empty to disable)")
		webpass   = flag.String("webpass", "", "web UI password (empty = no auth, LuCI login only)")
		dns       = flag.String("dns", "127.0.0.1:5353", "split-mode DNS proxy listen address")
		upstream  = flag.String("upstream", "1.1.1.1:53", "direct DNS resolver for non-listed names")
		tunnel    = flag.String("tunnel", "1.1.1.1:53", "DNS resolver reached via the tunnel")
		doh       = flag.String("doh", "https://8.8.8.8/dns-query,https://1.1.1.1/dns-query", "DNS-over-HTTPS endpoints (comma separated, empty disables)")
		customDom = flag.String("custom-domains", "/etc/vless/custom-domains", "file with extra domains to tunnel (one per line)")
		customIPs = flag.String("custom-ips", "/etc/vless/custom-ips", "file with extra IPs/CIDRs to tunnel (one per line)")
		devDirect = flag.String("devices-direct", "/etc/vless/devices-direct", "MACs of devices that always bypass the tunnel")
		devProxy  = flag.String("devices-proxy", "/etc/vless/devices-proxy", "MACs of devices that always use the tunnel")
		listsDir  = flag.String("lists-dir", "/etc/vless/lists", "directory with downloaded list JSONs")
		listsConf = flag.String("lists-conf", "/etc/vless/lists.conf", "enabled lists file")
		listBase  = flag.String("listbase", "https://cdn.jsdelivr.net/gh/ushan0v/forkop-lists@release", "repo release base URL")
		linkfile  = flag.String("linkfile", "/etc/vless.link", "legacy link file path (used as fallback)")
		vflag     = flag.Bool("v", false, "verbose logging")
		dump      = flag.String("dump", "", "dump raw traffic to this directory")
	)
	flag.Parse()
	verbose = *vflag
	dumpDir = *dump
	// fwExemptHost resolves node hostnames directly, never through the local
	// DoH proxy (which may itself run through the tunnel).
	setFWUpstream(*upstream)

	if *mode != "off" && *mode != "global" && *mode != "split" {
		log.Fatalf("invalid mode %q", *mode)
	}
	if !validDNSMode(*dnsMode) {
		log.Fatalf("invalid DNS mode %q (want doh-all, doh-listed, or router)", *dnsMode)
	}
	if *dnsMode == dnsModeRouter && *mode == "split" {
		log.Printf("DNS mode router disables split routing; using mode=off")
		*mode = "off"
	}

	// Test mode: get config from -link or UCI active
	if *test != "" {
		var rawLink string
		var c *Config
		if *link != "" {
			var err error
			rawLink, err = readLinkArg(*link)
			if err != nil {
				log.Fatalf("read link: %v", err)
			}
			c, err = parseLink(rawLink)
			if err != nil {
				log.Fatalf("parse link: %v", err)
			}
		} else if *uciConf != "" {
			a := &app{
				linkfile:      *linkfile,
				mode:          *mode,
				dnsMode:       *dnsMode,
				socks:         *socks,
				redirect:      *redirect,
				web:           *web,
				webpass:       *webpass,
				dnsAddr:       *dns,
				upstream:      *upstream,
				tunnelEnd:     *tunnel,
				dohURLs:       splitList(*doh),
				customDom:     *customDom,
				customIPs:     *customIPs,
				devDirect:     *devDirect,
				devProxy:      *devProxy,
				drop6:         true,
				listsDir:      *listsDir,
				listsConf:     *listsConf,
				listBase:      *listBase,
				listCache:     map[string]*listCacheEntry{},
				start:         time.Now(),
				uciConf:       *uciConf,
				probeHost:     *probeAddr,
				probeInterval: probeDuration(*probeInt),
				probeWake:     make(chan struct{}, 1),
			}
			if err := a.loadTunnelsUCI(); err != nil {
				log.Fatalf("load tunnels UCI: %v", err)
			}
			c = a.activeCfg.Load()
		}
		if c == nil {
			log.Fatalf("test: no tunnel configured")
		}
		t := *test
		if !strings.Contains(t, ":") {
			t += ":80"
		}
		start := time.Now()
		conn, err := c.open(t)
		lat := time.Since(start).Round(time.Millisecond)
		if err != nil {
			log.Fatalf("test failed: %v", err)
		}
		host, _, _ := net.SplitHostPort(t)
		conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, werr := fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: vless-lite/%s\r\nAccept: */*\r\n\r\n", host, version)
		conn.SetWriteDeadline(time.Time{})
		if werr != nil {
			conn.Close()
			log.Fatalf("test write failed: %v", werr)
		}
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		buf := make([]byte, 512)
		n, rerr := conn.Read(buf)
		if n > 0 {
			line := buf[:n]
			if i := bytes.IndexByte(line, '\n'); i >= 0 {
				line = line[:i]
			}
			conn.Close()
			log.Printf("test ok: tunnel to %s works, reply: %q, latency %s", t, strings.TrimSpace(string(line)), lat)
		} else {
			conn.Close()
			log.Fatalf("test failed: no data")
		}
		if rerr != nil {
			log.Fatalf("test failed: %v", rerr)
		}
		return
	}

	rawLink := ""
	if *link != "" {
		var err error
		rawLink, err = readLinkArg(*link)
		if err != nil {
			log.Fatalf("read link: %v", err)
		}
	}

	a := &app{
		linkfile:      *linkfile,
		mode:          *mode,
		dnsMode:       *dnsMode,
		socks:         *socks,
		redirect:      *redirect,
		web:           *web,
		webpass:       *webpass,
		dnsAddr:       *dns,
		upstream:      *upstream,
		tunnelEnd:     *tunnel,
		dohURLs:       splitList(*doh),
		customDom:     *customDom,
		customIPs:     *customIPs,
		devDirect:     *devDirect,
		devProxy:      *devProxy,
		drop6:         true,
		listsDir:      *listsDir,
		listsConf:     *listsConf,
		listBase:      *listBase,
		listCache:     map[string]*listCacheEntry{},
		start:         time.Now(),
		uciConf:       *uciConf,
		probeHost:     *probeAddr,
		probeInterval: probeDuration(*probeInt),
		probeWake:     make(chan struct{}, 1),
		subWake:       make(chan struct{}, 1),
		subLast:       map[string]int64{},
		mon:           newMonitor(*monGraph != "0", *monFlows != "0"),
	}

	go a.mon.run()

	// A malformed tunnel must not take the web UI down: start with whatever
	// could be parsed so the page stays reachable for diagnostics and repair.
	if err := a.initTunnels(rawLink); err != nil {
		log.Printf("init tunnels: %v (continuing with no tunnels)", err)
	}
	if err := a.loadSubscriptionsUCI(); err != nil {
		log.Printf("subscriptions: %v", err)
	}
	a.migrateSubscriptionIDs()
	go a.subLoop()
	log.Printf("vless-lite %s -> %d tunnels, mode=%s", version, len(a.tunnels), *mode)

	// Start the web UI first: the LuCI page must come back quickly after a
	// restart (mode switch), while lists take seconds to parse. Listener
	// failures below are logged instead of exiting so the UI stays available
	// to show what is wrong even when the tunnel listeners cannot start.
	if *web != "" {
		go func() {
			if err := a.serveWeb(*web, *webpass); err != nil {
				log.Printf("web: %v", err)
			}
		}()
	}

	if *socks != "" {
		ln, err := net.Listen("tcp", *socks)
		if err != nil {
			log.Printf("socks listen: %v (continuing without SOCKS)", err)
		} else {
			log.Printf("socks5 on %s", *socks)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go handleSocks(a, conn, verbose)
				}
			}()
		}
	}

	if *redirect != "" && (*mode == "global" || *mode == "split") {
		ln, err := listenRedirect(*redirect)
		if err != nil {
			log.Printf("redirect listen: %v (continuing without transparent redirect)", err)
		} else {
			log.Printf("transparent on %s", *redirect)
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go handleRedirect(a, conn)
				}
			}()
		}
	}

	// Refresh saved subscriptions in the background on every start. A failed
	// fetch leaves the tunnels imported by the previous successful refresh.
	a.subsMu.RLock()
	hasSubs := len(a.subs) > 0
	a.subsMu.RUnlock()
	if hasSubs {
		go a.refreshAllSubscriptions()
	}

	if *mode == "split" && usesLocalDNS(*dnsMode) {
		// The local DNS proxy starts immediately; the matcher is filled in the
		// background and lists start matching within a few seconds. A bind
		// failure is logged, not fatal: the web UI stays reachable so the
		// routing mode can be fixed there.
		if err := a.startDNS(*dns); err != nil {
			log.Printf("dns: %v (continuing without local DNS)", err)
		} else {
			go a.reloadLists()
		}
	}

	// Start background auto-probe
	a.tunMu.RLock()
	auto := a.auto
	a.tunMu.RUnlock()
	if auto {
		go a.probeAndPick()
		a.startAutoLoop()
	}

	// SIGHUP -> reload lists
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGHUP)
		for range ch {
			log.Printf("SIGHUP: reloading lists")
			a.reloadLists()
		}
	}()

	select {}
}
