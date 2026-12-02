package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

var listTitles = map[string]string{
	"ai": "AI", "chatgpt": "ChatGPT", "claude": "Claude", "cloudflare": "Cloudflare",
	"digitalocean": "DigitalOcean", "discord": "Discord", "facebook": "Facebook",
	"gemini": "Gemini", "github": "GitHub", "google-play": "Google Play",
	"hetzner": "Hetzner", "instagram": "Instagram", "ovh": "OVH", "roblox": "Roblox",
	"spotify": "Spotify", "supercell": "Supercell", "telegram": "Telegram",
	"tiktok": "TikTok", "twitch": "Twitch", "whatsapp": "WhatsApp", "x": "X (Twitter)",
	"youtube": "YouTube", "ads": "Ads",
}

var knownLists = []string{
	"ai", "chatgpt", "claude", "cloudflare", "digitalocean", "discord", "facebook",
	"gemini", "github", "google-play", "hetzner", "instagram", "ovh", "roblox",
	"spotify", "supercell", "telegram", "tiktok", "twitch", "whatsapp", "x",
	"youtube", "ads",
}

type manifestFile struct {
	Generated string                 `json:"generated"`
	Lists     map[string]manifestEnt `json:"lists"`
}
type manifestEnt struct {
	Title   string `json:"title"`
	File    string `json:"file"`
	Domains int    `json:"domains"`
	IPv4    int    `json:"ipv4"`
	IPv6    int    `json:"ipv6"`
	Updated string `json:"updated"`
	Status  string `json:"status"`
}

func (a *app) loadManifest() *manifestFile {
	b, err := readJSON(a.listsDir + "/manifest.json")
	if err != nil {
		return nil
	}
	var mf manifestFile
	if json.Unmarshal([]byte(b), &mf) != nil {
		return nil
	}
	return &mf
}

func readJSON(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), err
}

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

// maxFormBytes caps how much a single request may send. The UI only posts
// short forms and a few custom rules, so 1 MiB is generous.
const maxFormBytes = 1 << 20

// parseForm reads a form with a hard size limit. Callers must not call
// r.ParseForm themselves before this, otherwise the limit is bypassed.
func parseForm(w http.ResponseWriter, r *http.Request) error {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	}
	return r.ParseForm()
}

// validListName reports whether n is a safe list identifier. It is used for
// both file names and URLs: only [a-z0-9_-] is allowed, so a name can never
// escape listsDir or break out of the wget argument.
func validListName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// originAllowed checks the browser Origin header. The LuCI page is served from
// the router on port 80 and calls the API on another port, so only the
// hostname is compared, not the port. Requests without Origin (scripts,
// curl) pass the check; they still need Basic auth when a password is set.
func originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(u.Hostname(), host)
}

// bindWebAddr narrows a wildcard listen address to the LAN address so the API
// is not reachable from WAN. Explicit host addresses are left untouched.
func bindWebAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return addr
	}
	if ip := uciGet("network.lan.ipaddr"); ip != "" {
		if i := strings.IndexByte(ip, '/'); i >= 0 {
			ip = ip[:i]
		}
		if net.ParseIP(ip) != nil {
			return net.JoinHostPort(ip, port)
		}
	}
	return addr
}

// loadOrCreateWebPassword returns the API password. When the user did not set
// one, a random password is generated once and stored next to the lists, so a
// fresh install is never left with an unauthenticated API.
func loadOrCreateWebPassword(dir string) string {
	path := dir + "/webpass"
	if b, err := os.ReadFile(path); err == nil {
		if p := strings.TrimSpace(string(b)); p != "" {
			return p
		}
	}
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		log.Printf("web password: %v", err)
		return ""
	}
	p := hex.EncodeToString(buf)
	if err := os.MkdirAll(dir, 0755); err == nil {
		if err := writeTextFile(path, p+"\n", 0600); err != nil {
			log.Printf("web password: cannot write %s: %v", path, err)
		}
	}
	log.Printf("web: generated password in %s", path)
	return p
}

// routerDNS returns the resolvers the router itself uses. In global mode the
// client does not touch DNS at all, so the UI shows these instead of DoH.
func routerDNS() []string {
	for _, p := range []string{
		"/tmp/resolv.conf.d/resolv.conf.auto",
		"/tmp/resolv.conf.auto",
		"/etc/resolv.conf",
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var out []string
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				out = append(out, f[1])
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func (a *app) serveWeb(addr, pass string) error {
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if pass != "" {
				_, p, ok := r.BasicAuth()
				if !ok || subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {
					w.Header().Set("WWW-Authenticate", `Basic realm="vless"`)
					http.Error(w, "auth", http.StatusUnauthorized)
					return
				}
			}
			h(w, r)
		}
	}
	// cors applies the browser checks to every API handler: the LuCI page is
	// served from port 80 and calls this API on another port, so the hostname
	// is compared rather than the full origin.
	cors := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "cross-site", http.StatusForbidden)
				return
			}
			origin := r.Header.Get("Origin")
			if origin != "" {
				if !originAllowed(r) {
					http.Error(w, "origin", http.StatusForbidden)
					return
				}
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
			}
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/", auth(a.handleIndex))
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(appJS)
	})
	mux.HandleFunc("/api/status", cors(auth(a.handleStatus)))
	mux.HandleFunc("/api/tunnels", cors(auth(a.handleTunnels)))
	mux.HandleFunc("/api/tunnels/add", cors(auth(a.handleTunnelAdd)))
	mux.HandleFunc("/api/tunnels/update", cors(auth(a.handleTunnelUpdate)))
	mux.HandleFunc("/api/tunnels/delete", cors(auth(a.handleTunnelDelete)))
	mux.HandleFunc("/api/tunnels/select", cors(auth(a.handleTunnelSelect)))
	mux.HandleFunc("/api/tunnels/auto", cors(auth(a.handleAutoToggle)))
	mux.HandleFunc("/api/tunnels/toggle", cors(auth(a.handleTunnelToggle)))
	mux.HandleFunc("/api/tunnels/probe", cors(auth(a.handleTunnelProbe)))
	mux.HandleFunc("/api/settings", cors(auth(a.handleSettings)))
	mux.HandleFunc("/api/lists", cors(auth(a.handleLists)))
	mux.HandleFunc("/api/log", cors(auth(a.handleLog)))
	mux.HandleFunc("/api/save", cors(auth(a.handleSave)))
	mux.HandleFunc("/api/listsave", cors(auth(a.handleListSave)))
	mux.HandleFunc("/api/update", cors(auth(a.handleUpdate)))
	mux.HandleFunc("/api/update/status", cors(auth(a.handleUpdateStatus)))
	mux.HandleFunc("/api/custom", cors(auth(a.handleCustom)))
	mux.HandleFunc("/api/devices", cors(auth(a.handleDevices)))
	mux.HandleFunc("/api/monitor", cors(auth(a.handleMonitor)))
	mux.HandleFunc("/api/test", cors(auth(a.handleTest)))

	addr = bindWebAddr(addr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      10 * time.Minute, // list downloads are synchronous
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("web ui on %s", addr)
	return srv.Serve(ln)
}

// handleIndex sends browsers to the native LuCI page: there is no standalone
// UI anymore, the web port only serves the API and app.js for LuCI.
func (a *app) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// Redirect to the address the client actually connected to, never to a
	// Host header supplied by the caller (which would allow an open redirect).
	host := ""
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if h, _, err := net.SplitHostPort(la.String()); err == nil {
			host = h
		}
	}
	if host == "" {
		host = r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	http.Redirect(w, r, "http://"+host+"/cgi-bin/luci/admin/services/Free-World", http.StatusFound)
}

func (a *app) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := a.stats.Load()
	type out struct {
		Version         string         `json:"version"`
		Mode            string         `json:"mode"`
		DNSMode         string         `json:"dns_mode"`
		Link            string         `json:"link"`
		ActiveTunnel    string         `json:"active_tunnel"`
		ActiveTunnelOK  bool           `json:"active_tunnel_ok"`
		ActiveTunnelLat int64          `json:"active_tunnel_latency_ms"`
		Auto            bool           `json:"auto"`
		TunnelsTotal    int            `json:"tunnels_total"`
		TunnelsOK       int            `json:"tunnels_ok"`
		Socks           string         `json:"socks"`
		Redirect        string         `json:"redirect"`
		Web             string         `json:"web"`
		Upstream        string         `json:"upstream"`
		Doh             string         `json:"doh"`
		DnsTunnel       string         `json:"dns_tunnel"`
		DNS             string         `json:"dns"`
		RouterDNS       []string       `json:"router_dns"`
		Drop6           bool           `json:"drop6"`
		Uptime          int64          `json:"uptime"`
		MemFreeKB       string         `json:"mem_free_kb"`
		OverlayFreeKB   string         `json:"overlay_free_kb"`
		ListsLoaded     []string       `json:"lists_loaded"`
		TotalDomains    int            `json:"total_domains"`
		LastTest        map[string]any `json:"last_test"`
	}
	o := out{
		Version: version, Mode: a.mode, DNSMode: a.dnsMode, Socks: a.socks, Redirect: a.redirect,
		Web: a.web, Upstream: a.upstream, Doh: strings.Join(a.dohURLs, ","), DnsTunnel: a.tunnelEnd, DNS: a.dnsAddr,
		RouterDNS: routerDNS(),
		Drop6:     a.drop6, Uptime: int64(time.Since(a.start).Seconds()),
		MemFreeKB: memFreeKB(), OverlayFreeKB: overlayFreeKB(),
	}
	a.tunMu.RLock()
	o.Auto = a.auto
	o.TunnelsTotal = len(a.tunnels)
	var okCount int
	for _, t := range a.tunnels {
		if t.ID == a.activeID {
			o.ActiveTunnel = t.Name
		}
		if t.Enabled && t.OK {
			okCount++
		}
	}
	o.TunnelsOK = okCount
	for _, t := range a.tunnels {
		if t.ID == a.activeID {
			o.ActiveTunnelOK = t.OK
			o.ActiveTunnelLat = t.Latency
			break
		}
	}
	a.tunMu.RUnlock()
	if cfg := a.activeCfg.Load(); cfg != nil {
		o.Link = fmt.Sprintf("%s:%d (%s/%s)", cfg.Server, cfg.Port, cfg.Type, cfg.Security)
	}
	if st != nil {
		o.ListsLoaded = st.Loaded
		o.TotalDomains = st.Total
	}
	if lt := a.lastTest.Load(); lt != nil {
		o.LastTest = *lt
	}
	jsonOut(w, o)
}

func (a *app) handleLog(w http.ResponseWriter, r *http.Request) {
	n := 60
	if v := r.URL.Query().Get("n"); v != "" {
		fmt.Sscanf(v, "%d", &n)
		if n < 1 || n > 300 {
			n = 60
		}
	}
	jsonOut(w, map[string]any{"lines": logTail(n)})
}

// handleLists returns the catalog with enabled/loaded state.
func (a *app) handleLists(w http.ResponseWriter, r *http.Request) {
	enabled := map[string]bool{}
	for _, n := range readEnabledLists(a.listsConf) {
		enabled[n] = true
	}
	mf := a.loadManifest()
	st := a.stats.Load()
	type li struct {
		Name    string `json:"name"`
		Title   string `json:"title"`
		Enabled bool   `json:"enabled"`
		Loaded  bool   `json:"loaded"`
		Count   int    `json:"count"`
		Cidrs   int    `json:"cidrs"`
		Updated string `json:"updated"`
		Status  string `json:"status"`
	}
	var items []li
	for _, n := range knownLists {
		t := listTitles[n]
		upd, stt := "", ""
		if mf != nil {
			if e, ok := mf.Lists[n]; ok {
				if e.Title != "" {
					t = e.Title
				}
				upd = e.Updated
				stt = e.Status
			}
		}
		it := li{Name: n, Title: t, Enabled: enabled[n], Updated: upd, Status: stt}
		if st != nil {
			if c, ok := st.Counts[n]; ok {
				it.Loaded = true
				it.Count = c
			}
			if c, ok := st.Cidrs[n]; ok {
				it.Cidrs = c
			}
		}
		items = append(items, it)
	}
	jsonOut(w, items)
}

func (a *app) handleSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "post", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	f := r.Form

	if l := strings.TrimSpace(f.Get("link")); l != "" && a.uciConf == "" {
		if _, err := parseLink(l); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": "link: " + err.Error()})
			return
		}
		if err := writeTextFile(a.linkfile, l+"\n", 0600); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	mode := f.Get("mode")
	switch mode {
	case "off", "global", "split":
	default:
		jsonOut(w, map[string]any{"ok": false, "error": "bad mode"})
		return
	}
	dnsMode := f.Get("dns_mode")
	if dnsMode == "" {
		dnsMode = a.dnsMode
	}
	if !validDNSMode(dnsMode) {
		jsonOut(w, map[string]any{"ok": false, "error": "bad dns_mode"})
		return
	}
	mode = effectiveRouteMode(mode, dnsMode)
	conf := a.uciConf
	if conf == "" {
		conf = "vless"
	}
	if r.Form.Has("socks") {
		uciSet(conf+".main", "socks", strings.TrimSpace(f.Get("socks")))
	}
	if r.Form.Has("redirect") {
		uciSet(conf+".main", "redirect", strings.TrimSpace(f.Get("redirect")))
	}
	if r.Form.Has("web") {
		uciSet(conf+".main", "web", strings.TrimSpace(f.Get("web")))
	}
	if f.Has("webpass") {
		uciSet(conf+".main", "webpass", strings.TrimSpace(f.Get("webpass")))
	}
	if r.Form.Has("upstream") {
		uciSet(conf+".main", "dns_upstream", strings.TrimSpace(f.Get("upstream")))
	}
	if r.Form.Has("tunnel") {
		uciSet(conf+".main", "dns_tunnel", strings.TrimSpace(f.Get("tunnel")))
	}
	// IPv6 is never proxied: the lists are IPv4-only, so this is fixed.
	uciSet(conf+".main", "drop6", "1")
	uciSet(conf+".main", "mode", mode)
	uciSet(conf+".main", "dns_mode", dnsMode)
	uciCommit(conf)
	jsonOut(w, map[string]any{"ok": true, "restarting": true, "mode": mode, "dns_mode": dnsMode})
	scheduleRestart()
}

func (a *app) handleListSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "post", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	known := make(map[string]bool, len(knownLists))
	for _, n := range knownLists {
		known[n] = true
	}
	picked := strings.Split(r.Form.Get("enabled"), ",")
	var list []string
	seen := map[string]bool{}
	for _, n := range picked {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] || !validListName(n) || !known[n] {
			continue
		}
		seen[n] = true
		list = append(list, n)
	}
	if err := writeTextFile(a.listsConf, strings.Join(list, "\n")+"\n", 0644); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	missing := []string{}
	for _, n := range list {
		if fileSize(a.listsDir+"/"+n+".json") == 0 {
			missing = append(missing, n)
		}
	}
	// Reload once, after any downloads: a reload parses every list and takes
	// minutes on this CPU, so doing it before and after fetchLists doubles it.
	if len(missing) > 0 {
		results := a.fetchLists(missing)
		a.reloadLists()
		jsonOut(w, map[string]any{"ok": true, "fetched": results})
		return
	}
	a.reloadLists()
	jsonOut(w, map[string]any{"ok": true})
}

// updateState is the progress of a list download run.
type updateState struct {
	Running  bool              `json:"running"`
	Done     int               `json:"done"`
	Total    int               `json:"total"`
	Current  string            `json:"current"`
	Results  map[string]string `json:"results"`
	Error    string            `json:"error"`
	Started  int64             `json:"started"`
	Finished int64             `json:"finished"`
}

func (a *app) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "post", http.StatusMethodNotAllowed)
		return
	}
	a.updMu.Lock()
	if a.upd.Running {
		cur := a.upd.Current
		a.updMu.Unlock()
		jsonOut(w, map[string]any{"ok": true, "running": true, "current": cur})
		return
	}
	names := readEnabledLists(a.listsConf)
	a.upd = updateState{Running: true, Total: len(names) + 1, Results: map[string]string{}, Started: time.Now().Unix()}
	a.updMu.Unlock()
	go a.runUpdate(names)
	jsonOut(w, map[string]any{"ok": true, "started": true, "total": len(names) + 1})
}

func (a *app) runUpdate(names []string) {
	step := func(name string) {
		a.updMu.Lock()
		if name != "manifest" {
			a.upd.Done++
		}
		a.upd.Current = name
		a.updMu.Unlock()
	}
	results := a.fetchLists(names, step)
	a.reloadLists()
	a.updMu.Lock()
	a.upd.Running = false
	a.upd.Current = ""
	a.upd.Results = results
	a.upd.Finished = time.Now().Unix()
	for _, n := range append([]string{"manifest"}, names...) {
		if v, ok := results[n]; ok && v != "ok" {
			a.upd.Error = "не удалось скачать: " + n
			break
		}
	}
	a.updMu.Unlock()
}

func (a *app) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	a.updMu.Lock()
	st := a.upd
	a.updMu.Unlock()
	if st.Results == nil {
		st.Results = map[string]string{}
	}
	jsonOut(w, st)
}

// handleCustom reads and writes the user's own domain/IP lists.
func (a *app) handleCustom(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		dom, _ := os.ReadFile(a.customDom)
		ips, _ := os.ReadFile(a.customIPs)
		jsonOut(w, map[string]any{"domains": string(dom), "ips": string(ips)})
	case http.MethodPost:
		if err := parseForm(w, r); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
			return
		}
		if err := writeTextFile(a.customDom, r.FormValue("domains"), 0644); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := writeTextFile(a.customIPs, r.FormValue("ips"), 0644); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		// Count what was accepted right now and apply in the background: a full
		// reload re-parses every list and would otherwise block the response
		// for minutes on this router.
		// customRules returns nil when both lists are empty; saving an empty form
		// is valid and must not panic here.
		n, c := 0, 0
		if cu := a.customRules(); cu != nil {
			n = len(cu.domain) + len(cu.suffix) + len(cu.kw)
			c = len(cu.cidrv4)
		}
		go a.reloadLists()
		jsonOut(w, map[string]any{"ok": true, "domains": n, "cidrs": c})
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

func (a *app) fetchLists(names []string, progress ...func(string)) map[string]string {
	report := func(n string) {
		if len(progress) > 0 && progress[0] != nil {
			progress[0](n)
		}
	}
	results := map[string]string{}
	os.MkdirAll(a.listsDir, 0755)
	report("manifest")
	if err := wgetTo(a.listBase+"/manifest.json", a.listsDir+"/manifest.json.tmp"); err != nil {
		results["manifest"] = "err"
	} else {
		if fileSize(a.listsDir+"/manifest.json.tmp") == 0 {
			results["manifest"] = "err"
		} else {
			os.Rename(a.listsDir+"/manifest.json.tmp", a.listsDir+"/manifest.json")
			results["manifest"] = "ok"
		}
	}
	for _, n := range names {
		report(n)
		if !validListName(n) {
			results[n] = "err:name"
			continue
		}
		dst := a.listsDir + "/" + n + ".json"
		tmp := dst + ".tmp"
		if err := wgetTo(a.listBase+"/"+n+".json", tmp); err != nil {
			results[n] = "err"
			continue
		}
		if fileSize(tmp) == 0 {
			results[n] = "err:empty"
			continue
		}
		os.Rename(tmp, dst)
		results[n] = "ok"
	}
	return results
}

// validDialHost keeps the test endpoint from being used to dial arbitrary
// loopback/link-local targets or malformed ports.
func validDialHost(host string) bool {
	h, p, err := net.SplitHostPort(host)
	if err != nil || h == "" || len(h) > 253 {
		return false
	}
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			return false
		}
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == ':' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func (a *app) handleTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "post", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	host := strings.TrimSpace(r.FormValue("host"))
	if host == "" {
		host = "example.com:80"
	}
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	if !validDialHost(host) {
		jsonOut(w, map[string]any{"ok": false, "error": "bad host"})
		return
	}
	start := time.Now()
	conn, err := a.open(host)
	lat := time.Since(start).Round(time.Millisecond)
	res := map[string]any{"host": host, "latency": lat.String()}
	if err != nil {
		res["ok"] = false
		res["error"] = err.Error()
	} else {
		conn.Close()
		res["ok"] = true
	}
	a.lastTest.Store(&res)
	jsonOut(w, res)
}
