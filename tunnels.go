package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var errNoTunnel = errors.New("no active tunnel")

// Tunnel is one proxy entry. The persistent part (id/name/link/enabled) lives
// in UCI as a `config tunnel` section; the rest is runtime state.
type Tunnel struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Link    string `json:"link"`
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Scheme  string `json:"scheme"`
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Active  bool   `json:"active"`

	OK      bool   `json:"ok"`
	Latency int64  `json:"latency_ms"`
	Error   string `json:"error"`
	Probed  int64  `json:"probed_at"`

	cfg *Config
}

// kind is the short human-readable protocol label shown in the tunnel list.
func (c *Config) kind() string {
	if c == nil {
		return ""
	}
	var parts []string
	switch c.Scheme {
	case "vless":
		parts = append(parts, "VLESS")
	case "vmess":
		parts = append(parts, "VMess")
	case "ss":
		parts = append(parts, "Shadowsocks")
		if c.SSMethod != "" {
			parts = append(parts, c.SSMethod)
		}
		return strings.Join(parts, " · ")
	default:
		parts = append(parts, strings.ToUpper(c.Scheme))
	}
	labels := map[string]string{
		"reality": "Reality",
		"tls":     "TLS",
		"none":    "",
		"tcp":     "TCP",
		"ws":      "WS",
		"grpc":    "gRPC",
		"xhttp":   "XHTTP",
		"h2":      "H2",
	}
	add := func(s string) {
		if s == "" {
			return
		}
		if l, ok := labels[s]; ok {
			s = l
		}
		if s != "" {
			parts = append(parts, s)
		}
	}
	add(c.Security)
	add(c.Type)
	if c.Flow == "xtls-rprx-vision" {
		parts = append(parts, "Vision")
	}
	return strings.Join(parts, " · ")
}

func strval(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "1"
		}
		return "0"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return ""
}

// parseUCITunnels reads the JSON produced by `ubus call uci get`.
func parseUCITunnels(data []byte) ([]*Tunnel, string, bool, error) {
	var doc struct {
		Values map[string]map[string]any `json:"values"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, "", false, err
	}

	type sec struct {
		name string
		idx  int
	}
	var secs []sec
	var active string
	var auto bool

	for name, opts := range doc.Values {
		switch strval(opts[".type"]) {
		case "vless":
			active = strval(opts["active"])
			auto = strval(opts["auto"]) == "1"
		case "tunnel":
			idx := 0
			if f, ok := opts[".index"].(float64); ok {
				idx = int(f)
			}
			secs = append(secs, sec{name, idx})
		}
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i].idx < secs[j].idx })

	out := make([]*Tunnel, 0, len(secs))
	for _, s := range secs {
		opts := doc.Values[s.name]
		link := strval(opts["link"])
		name := strval(opts["name"])
		t := &Tunnel{ID: s.name, Name: name, Link: link, Enabled: strval(opts["enabled"]) != "0", Source: strval(opts["source"])}
		if c, err := parseLink(link); err == nil {
			t.cfg = c
			t.Server = c.Server
			t.Scheme = c.Scheme
			if t.Name == "" {
				t.Name = c.Server
			}
		} else {
			t.Error = "link: " + err.Error()
		}
		out = append(out, t)
	}
	return out, active, auto, nil
}

func uciCmd(args ...string) (string, error) {
	out, err := exec.Command("uci", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (a *app) uciSection(id string) string { return a.uciConf + "." + id }

func (a *app) loadTunnelsUCI() error {
	if a.uciConf == "" {
		return errors.New("no uci config")
	}
	out, err := exec.Command("ubus", "call", "uci", "get",
		fmt.Sprintf(`{"config":%q}`, a.uciConf)).Output()
	if err != nil {
		return fmt.Errorf("ubus uci get: %w", err)
	}
	tunnels, active, auto, err := parseUCITunnels(out)
	if err != nil {
		return err
	}

	a.tunMu.Lock()
	a.tunnels = tunnels
	a.auto = auto
	var chosen *Tunnel
	for _, t := range tunnels {
		if t.ID == active && t.Enabled && t.cfg != nil {
			chosen = t
			break
		}
	}
	if chosen == nil {
		for _, t := range tunnels {
			if t.Enabled && t.cfg != nil {
				chosen = t
				break
			}
		}
	}
	if chosen != nil {
		a.activeID = chosen.ID
		a.activeCfg.Store(chosen.cfg)
	} else {
		a.activeID = ""
		a.activeCfg.Store(nil)
	}
	n, autoOn := len(tunnels), a.auto
	var activeName string
	if chosen != nil {
		activeName = chosen.Name
	}
	a.tunMu.Unlock()
	log.Printf("uci %s: %d tunnel(s), auto=%v, active=%q", a.uciConf, n, autoOn, activeName)
	return nil
}

// initTunnels loads UCI tunnels and falls back to a single -link config.
func (a *app) initTunnels(linkRaw string) error {
	if a.uciConf != "" {
		err := a.loadTunnelsUCI()
		a.tunMu.RLock()
		n := len(a.tunnels)
		a.tunMu.RUnlock()
		if err == nil && n > 0 {
			return nil
		}
		if err != nil {
			log.Printf("uci tunnels: %v", err)
		}
	}
	if linkRaw == "" {
		// An empty configuration is a valid starting point: keep running so the
		// LuCI page and API stay reachable and a tunnel can be added from the UI.
		log.Printf("no tunnels configured; serving the UI until one is added")
		return nil
	}
	c, err := parseLink(linkRaw)
	if err != nil {
		return err
	}
	t := &Tunnel{ID: "default", Name: c.Server, Link: linkRaw, Enabled: true,
		Server: c.Server, Scheme: c.Scheme, cfg: c}
	a.tunMu.Lock()
	a.tunnels = []*Tunnel{t}
	a.activeID = "default"
	a.activeCfg.Store(c)
	a.tunMu.Unlock()
	return nil
}

func (a *app) open(target string) (net.Conn, error) {
	c := a.activeCfg.Load()
	if c == nil {
		return nil, errNoTunnel
	}
	return c.open(target)
}

func (a *app) tunnelItems() []Tunnel {
	a.tunMu.RLock()
	defer a.tunMu.RUnlock()
	out := make([]Tunnel, 0, len(a.tunnels))
	for _, t := range a.tunnels {
		c := *t
		c.Active = t.ID == a.activeID
		c.Kind = t.cfg.kind()
		out = append(out, c)
	}
	return out
}

func (a *app) activeName() string {
	a.tunMu.RLock()
	defer a.tunMu.RUnlock()
	for _, t := range a.tunnels {
		if t.ID == a.activeID {
			return t.Name
		}
	}
	return ""
}

// activate switches the live tunnel without touching persistence or auto mode.
func (a *app) activate(id string) error {
	a.tunMu.Lock()
	var t *Tunnel
	for _, x := range a.tunnels {
		if x.ID == id {
			t = x
			break
		}
	}
	if t == nil {
		a.tunMu.Unlock()
		return errors.New("unknown tunnel")
	}
	if t.cfg == nil {
		a.tunMu.Unlock()
		return fmt.Errorf("tunnel %s has no valid link", t.Name)
	}
	a.activeID = t.ID
	a.activeCfg.Store(t.cfg)
	a.tunMu.Unlock()
	log.Printf("active tunnel: %s (%s)", t.Name, t.Server)
	return nil
}

// selectTunnel is the manual choice: switch and persist, disable auto.
func (a *app) selectTunnel(id string) error {
	if err := a.activate(id); err != nil {
		return err
	}
	a.tunMu.Lock()
	a.auto = false
	a.tunMu.Unlock()
	if a.uciConf != "" {
		if _, err := uciCmd("set", a.uciConf+".main.active="+id); err != nil {
			return err
		}
		if _, err := uciCmd("set", a.uciConf+".main.auto=0"); err != nil {
			return err
		}
		if _, err := uciCmd("commit", a.uciConf); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) setAuto(on bool) error {
	a.tunMu.Lock()
	old := a.auto
	a.auto = on
	a.tunMu.Unlock()
	if a.uciConf != "" {
		v := "0"
		if on {
			v = "1"
		}
		if _, err := uciCmd("set", a.uciConf+".main.auto="+v); err != nil {
			log.Printf("set auto: %v", err)
			a.tunMu.Lock()
			a.auto = old
			a.tunMu.Unlock()
			return err
		}
		if _, err := uciCmd("commit", a.uciConf); err != nil {
			log.Printf("commit auto: %v", err)
			a.tunMu.Lock()
			a.auto = old
			a.tunMu.Unlock()
			return err
		}
	}
	if on {
		go a.probeAndPick()
		a.startAutoLoop()
	}
	return nil
}

func (a *app) insertTunnel(name, link, source string, enabled bool) (string, error) {
	c, err := parseLink(link)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = linkLabel(link, c)
	}
	id, err := uciCmd("add", a.uciConf, "tunnel")
	if err != nil || id == "" {
		return "", fmt.Errorf("uci add: %v %s", err, id)
	}
	set := func(k, v string) error {
		_, e := uciCmd("set", a.uciSection(id)+"."+k+"="+v)
		return e
	}
	ev := "0"
	if enabled {
		ev = "1"
	}
	kv := [][2]string{{"name", name}, {"link", link}, {"enabled", ev}}
	if source != "" {
		kv = append(kv, [2]string{"source", source})
	}
	for _, x := range kv {
		if err := set(x[0], x[1]); err != nil {
			uciCmd("delete", a.uciSection(id))
			return "", err
		}
	}
	return id, nil
}

func (a *app) addTunnel(name, link string) (string, error) {
	c, err := parseLink(link)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = linkLabel(link, c)
	}
	id, err := a.insertTunnel(name, link, "", true)
	if err != nil {
		return "", err
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return "", err
	}
	if err := a.loadTunnelsUCI(); err != nil {
		return "", err
	}
	log.Printf("tunnel added: %s (%s)", name, c.Server)
	return id, nil
}

// linkLabel derives a tunnel name from the link itself: the URL fragment
// (usually the subscription's remark, e.g. "#🇳🇱 Нидерланды - 2") when
// present, otherwise the server address.
func linkLabel(link string, c *Config) string {
	label := ""
	if u, err := url.Parse(strings.TrimSpace(link)); err == nil {
		label = strings.TrimSpace(u.Fragment)
	}
	label = strings.Join(strings.Fields(label), " ")
	if label == "" {
		label = strings.TrimSpace(c.Name)
	}
	if label == "" {
		return c.Server
	}
	if utf8.RuneCountInString(label) > 48 {
		r := []rune(label)
		label = string(r[:48]) + "…"
	}
	return label
}

func (a *app) updateTunnel(id, name, link string) error {
	a.tunMu.RLock()
	var t *Tunnel
	for _, x := range a.tunnels {
		if x.ID == id {
			t = x
			break
		}
	}
	a.tunMu.RUnlock()
	if t == nil {
		return errors.New("unknown tunnel")
	}
	if link != "" {
		if _, err := parseLink(link); err != nil {
			return err
		}
		if _, err := uciCmd("set", a.uciSection(id)+".link="+link); err != nil {
			return err
		}
	}
	if name != "" {
		if _, err := uciCmd("set", a.uciSection(id)+".name="+name); err != nil {
			return err
		}
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return err
	}
	return a.loadTunnelsUCI()
}

func (a *app) hasTunnel(id string) bool {
	if id == "" {
		return false
	}
	a.tunMu.RLock()
	defer a.tunMu.RUnlock()
	for _, t := range a.tunnels {
		if t.ID == id {
			return true
		}
	}
	return false
}

func (a *app) deleteTunnels(ids []string) (int, error) {
	seen := map[string]bool{}
	clean := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		// Only real tunnel sections may be deleted: an arbitrary id could
		// target the main config section and destroy the whole setup.
		if !a.hasTunnel(id) {
			return 0, fmt.Errorf("unknown tunnel: %s", id)
		}
		seen[id] = true
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return 0, errors.New("no tunnels selected")
	}

	a.tunMu.RLock()
	wasActive := false
	for _, id := range clean {
		if a.activeID == id {
			wasActive = true
			break
		}
	}
	a.tunMu.RUnlock()

	for _, id := range clean {
		if _, err := uciCmd("delete", a.uciSection(id)); err != nil {
			return 0, err
		}
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return 0, err
	}
	if err := a.loadTunnelsUCI(); err != nil {
		return 0, err
	}
	if wasActive {
		a.tunMu.RLock()
		id := a.activeID
		a.tunMu.RUnlock()
		if id != "" {
			if _, err := uciCmd("set", a.uciConf+".main.active="+id); err != nil {
				return 0, err
			}
			if _, err := uciCmd("commit", a.uciConf); err != nil {
				return 0, err
			}
		}
	}
	return len(clean), nil
}

func (a *app) deleteTunnel(id string) error {
	_, err := a.deleteTunnels([]string{id})
	return err
}

func (a *app) toggleTunnel(id string, enabled bool) error {
	if !a.hasTunnel(id) {
		return errors.New("unknown tunnel")
	}
	v := "0"
	if enabled {
		v = "1"
	}
	if _, err := uciCmd("set", a.uciSection(id)+".enabled="+v); err != nil {
		return err
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return err
	}
	if err := a.loadTunnelsUCI(); err != nil {
		return err
	}
	a.tunMu.RLock()
	active := a.activeCfg.Load()
	a.tunMu.RUnlock()
	if active == nil {
		return errors.New("no enabled tunnel left")
	}
	return nil
}

func probeTunnel(c *Config, target string) (bool, time.Duration, error) {
	start := time.Now()
	conn, err := c.open(target)
	if err != nil {
		return false, time.Since(start), err
	}
	defer conn.Close()
	host, _, _ := net.SplitHostPort(target)
	conn.SetDeadline(time.Now().Add(12 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: vless-lite/%s\r\nAccept: */*\r\n\r\n", host, version)
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	lat := time.Since(start)
	if err != nil {
		return false, lat, err
	}
	return true, lat, nil
}

// probeBatch is how many tunnels are measured in parallel at once. Probing in
// small batches (instead of all at once) keeps the router's CPU load low even
// when there are many tunnels and spreads the work over time.
const probeBatch = 3

// probeAll measures every enabled tunnel in batches of probeBatch, waits for
// each batch, then moves on. After all batches finish, every tunnel carries a
// fresh OK/Latency that pickBest uses to choose the fastest one.
func (a *app) probeAll() []Tunnel {
	a.tunMu.RLock()
	var list []*Tunnel
	for _, t := range a.tunnels {
		if t.Enabled && t.cfg != nil {
			list = append(list, t)
		}
	}
	a.tunMu.RUnlock()

	for i := 0; i < len(list); i += probeBatch {
		end := i + probeBatch
		if end > len(list) {
			end = len(list)
		}
		var wg sync.WaitGroup
		for _, t := range list[i:end] {
			wg.Add(1)
			go func(t *Tunnel) {
				defer wg.Done()
				// Keep probes direct even for schemes vless-fw cannot parse
				// from the link (vmess:// is base64 JSON).
				fwExemptHost(t.cfg.Server)
				ok, lat, err := probeTunnel(t.cfg, a.probeHost)
				a.tunMu.Lock()
				t.OK = ok
				t.Latency = lat.Milliseconds()
				t.Probed = time.Now().Unix()
				if err != nil {
					t.Error = err.Error()
				} else {
					t.Error = ""
				}
				a.tunMu.Unlock()
			}(t)
		}
		wg.Wait()
	}
	return a.tunnelItems()
}

func (a *app) probeAndPick() {
	a.probeMu.Lock()
	defer a.probeMu.Unlock()

	items := a.probeAll()
	a.pickBest(items)
}

func bestTunnel(items []Tunnel) *Tunnel {
	var best *Tunnel
	var bestLat int64 = 1 << 62
	for i := range items {
		it := &items[i]
		if !it.Enabled || !it.OK {
			continue
		}
		if it.Latency < bestLat {
			bestLat = it.Latency
			best = it
		}
	}
	return best
}

func (a *app) pickBest(items []Tunnel) {
	best := bestTunnel(items)
	if best == nil {
		log.Printf("auto: no working tunnel")
		return
	}
	a.tunMu.RLock()
	cur := a.activeID
	a.tunMu.RUnlock()
	if cur == best.ID {
		log.Printf("auto: %s stays best (%d ms)", best.Name, best.Latency)
		return
	}
	if err := a.activate(best.ID); err == nil {
		log.Printf("auto: switched to %s (%d ms)", best.Name, best.Latency)
	}
}

const (
	probeIntervalMin = 30 * time.Second
	probeIntervalMax = 24 * time.Hour
)

// probeDuration clamps a configured probe interval (seconds) to a sane range.
func probeDuration(sec int) time.Duration {
	d := time.Duration(sec) * time.Second
	if d < probeIntervalMin {
		d = probeIntervalMin
	}
	if d > probeIntervalMax {
		d = probeIntervalMax
	}
	return d
}

func (a *app) getProbeInterval() time.Duration {
	a.tunMu.RLock()
	d := a.probeInterval
	a.tunMu.RUnlock()
	if d <= 0 {
		return 3 * time.Minute
	}
	return d
}

// setProbeInterval changes the auto-probe period and wakes the loop so the new
// value takes effect immediately.
func (a *app) setProbeInterval(sec int) time.Duration {
	d := probeDuration(sec)
	a.tunMu.Lock()
	a.probeInterval = d
	a.tunMu.Unlock()
	if a.probeWake != nil {
		select {
		case a.probeWake <- struct{}{}:
		default:
		}
	}
	return d
}

// startAutoLoop starts the probe loop once; it waits for auto to be on.
func (a *app) startAutoLoop() {
	a.autoLoopMu.Lock()
	defer a.autoLoopMu.Unlock()
	if a.autoRunning {
		return
	}
	a.autoRunning = true
	go func() {
		for {
			t := time.NewTimer(a.getProbeInterval())
			select {
			case <-t.C:
				a.tunMu.RLock()
				on := a.auto
				a.tunMu.RUnlock()
				if on {
					a.probeAndPick()
				}
			case <-a.probeWake:
				t.Stop()
			}
		}
	}()
}
