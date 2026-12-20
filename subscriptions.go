package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Subscription is a saved tunnel-subscription URL. Tunnels imported from it
// carry source=<subscription id> and are replaced on refresh; tunnels added by
// hand have no source and are never touched.
type Subscription struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Enabled  bool   `json:"enabled"`
	Interval int    `json:"interval"` // hours between automatic refreshes; 0 = off
	Updated  int64  `json:"updated"`
	Count    int    `json:"count"`
	Error    string `json:"error,omitempty"`
}

const (
	maxSubscriptionLinks = 200
	defaultSubInterval   = 12 // hours
	maxSubInterval       = 48 // hours
)

type subLink struct {
	Name string
	Link string
}

func parseUCISubscriptions(data []byte) ([]*Subscription, error) {
	var doc struct {
		Values map[string]map[string]any `json:"values"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	type sec struct {
		name string
		idx  int
	}
	var secs []sec
	for name, opts := range doc.Values {
		if strval(opts[".type"]) != "subscription" {
			continue
		}
		idx := 0
		if f, ok := opts[".index"].(float64); ok {
			idx = int(f)
		}
		secs = append(secs, sec{name, idx})
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i].idx < secs[j].idx })

	out := make([]*Subscription, 0, len(secs))
	for _, s := range secs {
		opts := doc.Values[s.name]
		enabled := strval(opts["enabled"]) != "0"
		updated, _ := strconv.ParseInt(strval(opts["updated"]), 10, 64)
		interval := defaultSubInterval
		if v := strval(opts["interval"]); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= maxSubInterval {
				interval = n
			}
		}
		out = append(out, &Subscription{
			ID:       s.name,
			Name:     strval(opts["name"]),
			URL:      strval(opts["url"]),
			Enabled:  enabled,
			Interval: interval,
			Updated:  updated,
		})
	}
	return out, nil
}

func (a *app) loadSubscriptionsUCI() error {
	if a.uciConf == "" {
		return errors.New("no uci config")
	}
	out, err := exec.Command("ubus", "call", "uci", "get",
		fmt.Sprintf(`{"config":%q}`, a.uciConf)).Output()
	if err != nil {
		return fmt.Errorf("ubus uci get: %w", err)
	}
	subs, err := parseUCISubscriptions(out)
	if err != nil {
		return err
	}
	a.subsMu.Lock()
	a.subs = subs
	a.subsMu.Unlock()
	return nil
}

// migrateSubscriptionIDs renames anonymous UCI subscription sections to a
// stable name derived from the URL and repoints the tunnels imported by them.
// Old cfgXXXXXX names are not stable across config rewrites, which used to
// orphan imported tunnels after the section name changed.
func (a *app) migrateSubscriptionIDs() {
	a.subsMu.RLock()
	subs := make([]Subscription, 0, len(a.subs))
	for _, s := range a.subs {
		subs = append(subs, *s)
	}
	a.subsMu.RUnlock()

	changed := false
	for _, s := range subs {
		if !anonymousSection(s.ID) {
			continue
		}
		nid := subscriptionID(s.URL)
		if nid == s.ID || a.findSubscription(nid) != nil {
			continue
		}
		if _, err := uciCmd("rename", a.uciSection(s.ID)+"="+nid); err != nil {
			log.Printf("subscription %s: rename: %v", s.Name, err)
			continue
		}
		a.tunMu.RLock()
		var ids []string
		for _, t := range a.tunnels {
			if t.Source == s.ID {
				ids = append(ids, t.ID)
			}
		}
		a.tunMu.RUnlock()
		for _, id := range ids {
			if _, err := uciCmd("set", a.uciSection(id)+".source="+nid); err != nil {
				log.Printf("subscription %s: update source %s: %v", s.Name, id, err)
			}
		}
		a.subLastMu.Lock()
		if v, ok := a.subLast[s.ID]; ok {
			a.subLast[nid] = v
			delete(a.subLast, s.ID)
		}
		a.subLastMu.Unlock()
		changed = true
	}
	if !changed {
		return
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		log.Printf("subscription migration: commit: %v", err)
		return
	}
	if err := a.loadTunnelsUCI(); err != nil {
		log.Printf("subscription migration: tunnels: %v", err)
	}
	if err := a.loadSubscriptionsUCI(); err != nil {
		log.Printf("subscription migration: subscriptions: %v", err)
	}
	log.Printf("subscriptions: section names migrated")
}

func (a *app) subscriptionItems() []Subscription {
	a.subsMu.RLock()
	out := make([]Subscription, 0, len(a.subs))
	for _, s := range a.subs {
		out = append(out, *s)
	}
	a.subsMu.RUnlock()

	a.tunMu.RLock()
	for i := range out {
		for _, t := range a.tunnels {
			if t.Source == out[i].ID {
				out[i].Count++
			}
		}
	}
	a.tunMu.RUnlock()
	return out
}

func (a *app) findSubscription(id string) *Subscription {
	a.subsMu.RLock()
	defer a.subsMu.RUnlock()
	for _, s := range a.subs {
		if s.ID == id {
			c := *s
			return &c
		}
	}
	return nil
}

func validSubscriptionURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return nil, errors.New("subscription URL is empty or too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("bad subscription URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("subscription URL must be http:// or https://")
	}
	if u.Host == "" {
		return nil, errors.New("subscription URL has no host")
	}
	return u, nil
}

// subscriptionID derives a stable UCI section name from the URL. Anonymous
// UCI section names (cfgXXXXXX) can change when the config is rewritten, so
// tunnels imported from a subscription must not store them as their source.
func subscriptionID(rawURL string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawURL)))
	return "sub" + hex.EncodeToString(sum[:8])
}

// anonymousSection reports whether id is an OpenWrt auto-generated section
// name such as cfg0a1b2c. Only those are safe to migrate automatically;
// sections named by hand are left alone.
func anonymousSection(id string) bool {
	if !strings.HasPrefix(id, "cfg") || len(id) <= 3 {
		return false
	}
	for _, r := range id[3:] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// parseSubscriptionBody accepts the two common formats: a plain list of
// vless://, vmess:// and ss:// links, or that list encoded as one base64 blob.
func parseSubscriptionBody(b []byte) ([]subLink, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if looksLikeHTML(text) {
		return nil, errors.New("subscription returned an HTML page instead of a link list; check the URL/token")
	}
	if !strings.Contains(text, "://") {
		compact := strings.Join(strings.Fields(text), "")
		if dec, ok := b64decodeAny(compact); ok {
			text = strings.TrimSpace(strings.TrimPrefix(string(dec), "\ufeff"))
		}
	}
	if looksLikeHTML(text) {
		return nil, errors.New("subscription returned an HTML page instead of a link list; check the URL/token")
	}
	if !strings.Contains(text, "://") {
		return nil, errors.New("subscription has no links")
	}

	seen := map[string]bool{}
	var out []subLink
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		for _, tok := range strings.Fields(line) {
			tok = strings.Trim(strings.TrimSpace(tok), `"'`)
			if !strings.HasPrefix(tok, "vless://") &&
				!strings.HasPrefix(tok, "vmess://") &&
				!strings.HasPrefix(tok, "ss://") {
				continue
			}
			c, err := parseLink(tok)
			if err != nil || seen[tok] {
				continue
			}
			seen[tok] = true
			out = append(out, subLink{Name: linkLabel(tok, c), Link: tok})
			if len(out) >= maxSubscriptionLinks {
				return out, nil
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("subscription has no valid links")
	}
	return out, nil
}

func looksLikeHTML(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "<") {
		return false
	}
	low := strings.ToLower(s[:min(len(s), 256)])
	return strings.HasPrefix(low, "<!doctype") || strings.HasPrefix(low, "<html") ||
		strings.HasPrefix(low, "<?xml") || strings.HasPrefix(low, "<!--")
}

const (
	// Subscription panels usually choose the response format from the client's
	// User-Agent: browsers get an HTML page, while v2rayNG gets the base64 list.
	// Sending a known client UA avoids depending on the router's wget default.
	subUserAgent    = "v2rayNG/1.8.5"
	maxSubBodyBytes = 1 << 20
	subFetchTimeout = 30 * time.Second
)

var subHTTPClient = &http.Client{
	Timeout: subFetchTimeout,
	Transport: &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	},
}

func fetchSubscriptionBody(raw string) ([]byte, error) {
	u, err := validSubscriptionURL(raw)
	if err != nil {
		return nil, err
	}
	// Fetch directly, not through the tunnel the subscription may be
	// configuring; otherwise a fresh install can loop on itself.
	fwExemptHost(u.Hostname())

	ctx, cancel := context.WithTimeout(context.Background(), subFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", subUserAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := subHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("subscription fetch: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("subscription read: %w", err)
	}
	if len(body) > maxSubBodyBytes {
		return nil, errors.New("subscription is larger than 1 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	return body, nil
}

func (a *app) fetchSubscription(raw string) ([]subLink, error) {
	b, err := fetchSubscriptionBody(raw)
	if err != nil {
		return nil, err
	}
	return parseSubscriptionBody(b)
}

func (a *app) addSubscription(name, rawURL string) (string, error) {
	u, err := validSubscriptionURL(rawURL)
	if err != nil {
		return "", err
	}
	if name == "" {
		name = u.Hostname()
	}
	id := subscriptionID(rawURL)
	if a.findSubscription(id) != nil {
		return "", errors.New("subscription already exists")
	}
	if _, err := uciCmd("set", a.uciSection(id)+"=subscription"); err != nil {
		return "", err
	}
	set := func(k, v string) error {
		_, e := uciCmd("set", a.uciSection(id)+"."+k+"="+v)
		return e
	}
	for _, kv := range [][2]string{
		{"name", name},
		{"url", rawURL},
		{"enabled", "1"},
		{"interval", strconv.Itoa(defaultSubInterval)},
		{"updated", "0"},
	} {
		if err := set(kv[0], kv[1]); err != nil {
			uciCmd("delete", a.uciSection(id))
			return "", err
		}
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return "", err
	}
	if err := a.loadSubscriptionsUCI(); err != nil {
		return "", err
	}
	return id, nil
}

func (a *app) deleteSubscription(id string) error {
	// Serialise with refresh so a slow fetch cannot recreate the tunnels
	// after they were deleted.
	a.subOpMu.Lock()
	defer a.subOpMu.Unlock()
	if a.findSubscription(id) == nil {
		return errors.New("unknown subscription")
	}
	a.tunMu.RLock()
	var imported []string
	for _, t := range a.tunnels {
		if t.Source == id {
			imported = append(imported, t.ID)
		}
	}
	a.tunMu.RUnlock()
	for _, tid := range imported {
		if _, err := uciCmd("delete", a.uciSection(tid)); err != nil {
			return err
		}
	}
	if _, err := uciCmd("delete", a.uciSection(id)); err != nil {
		return err
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return err
	}
	if err := a.loadTunnelsUCI(); err != nil {
		return err
	}
	if err := a.loadSubscriptionsUCI(); err != nil {
		return err
	}
	a.subLastMu.Lock()
	delete(a.subLast, id)
	a.subLastMu.Unlock()
	return nil
}

// syncSubscription replaces the tunnels previously imported from sub with the
// current fetched list. Manual tunnels and their enabled state are preserved.
func (a *app) syncSubscription(sub *Subscription, links []subLink) (int, error) {
	if len(links) == 0 {
		return 0, errors.New("subscription returned no links")
	}
	a.subOpMu.Lock()
	defer a.subOpMu.Unlock()
	// The subscription may have been deleted while the list was being
	// fetched; do not resurrect its tunnels in that case.
	if a.findSubscription(sub.ID) == nil {
		return 0, errors.New("unknown subscription")
	}

	a.subsMu.RLock()
	known := map[string]bool{}
	for _, s := range a.subs {
		known[s.ID] = true
	}
	a.subsMu.RUnlock()

	a.tunMu.RLock()
	old := map[string]*Tunnel{}
	orphan := map[string]*Tunnel{}
	manual := map[string]bool{}
	for _, t := range a.tunnels {
		switch {
		case t.Source == sub.ID:
			old[t.Link] = t
		case t.Source != "" && !known[t.Source]:
			// A tunnel imported by an older section name that no longer
			// exists. Adopt it by link instead of importing a duplicate.
			orphan[t.Link] = t
		default:
			manual[t.Link] = true
		}
	}
	a.tunMu.RUnlock()

	keep := map[string]bool{}
	var drop []string
	for _, sl := range links {
		if manual[sl.Link] {
			if t := old[sl.Link]; t != nil {
				drop = append(drop, t.ID)
			}
			continue
		}
		keep[sl.Link] = true
		if t := old[sl.Link]; t != nil {
			if sl.Name != "" && sl.Name != t.Name {
				if _, err := uciCmd("set", a.uciSection(t.ID)+".name="+sl.Name); err != nil {
					return 0, err
				}
			}
			continue
		}
		if t := orphan[sl.Link]; t != nil {
			if _, err := uciCmd("set", a.uciSection(t.ID)+".source="+sub.ID); err != nil {
				return 0, err
			}
			if sl.Name != "" && sl.Name != t.Name {
				if _, err := uciCmd("set", a.uciSection(t.ID)+".name="+sl.Name); err != nil {
					return 0, err
				}
			}
			continue
		}
		if _, err := a.insertTunnel(sl.Name, sl.Link, sub.ID, true); err != nil {
			return 0, err
		}
	}
	for link, t := range old {
		if !keep[link] {
			drop = append(drop, t.ID)
		}
	}
	for _, id := range drop {
		if _, err := uciCmd("delete", a.uciSection(id)); err != nil {
			return 0, err
		}
	}
	if _, err := uciCmd("set", a.uciSection(sub.ID)+".updated="+
		strconv.FormatInt(time.Now().Unix(), 10)); err != nil {
		return 0, err
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return 0, err
	}
	if err := a.loadTunnelsUCI(); err != nil {
		return 0, err
	}
	return len(keep), nil
}

func (a *app) refreshSubscription(id string) (int, error) {
	sub := a.findSubscription(id)
	if sub == nil {
		return 0, errors.New("unknown subscription")
	}
	if !sub.Enabled {
		return 0, nil
	}
	a.markSubChecked(id, time.Now().Unix())
	links, err := a.fetchSubscription(sub.URL)
	if err != nil {
		log.Printf("subscription %s: %v", sub.Name, err)
		return 0, err
	}
	n, err := a.syncSubscription(sub, links)
	if err != nil {
		log.Printf("subscription %s: sync: %v", sub.Name, err)
		return 0, err
	}
	if err := a.loadSubscriptionsUCI(); err != nil {
		return n, err
	}
	log.Printf("subscription %s: %d tunnel(s)", sub.Name, n)
	return n, nil
}

func (a *app) refreshAllSubscriptions() {
	a.subsMu.RLock()
	ids := make([]string, 0, len(a.subs))
	for _, s := range a.subs {
		ids = append(ids, s.ID)
	}
	a.subsMu.RUnlock()
	for _, id := range ids {
		if _, err := a.refreshSubscription(id); err != nil {
			// Logged by refreshSubscription; a failed subscription must not
			// stop the daemon or delete the tunnels it imported earlier.
		}
	}
	a.cleanupOrphanTunnels()
}

// cleanupOrphanTunnels removes tunnels whose recorded source is not an
// existing subscription. They can only be leftovers from subscription
// sections whose anonymous UCI name changed in an older version.
func (a *app) cleanupOrphanTunnels() {
	a.subsMu.RLock()
	known := map[string]bool{}
	for _, s := range a.subs {
		known[s.ID] = true
	}
	nsubs := len(a.subs)
	a.subsMu.RUnlock()
	if nsubs == 0 {
		return
	}

	a.tunMu.RLock()
	var ids []string
	for _, t := range a.tunnels {
		// Only anonymous legacy sources are cleaned up automatically. A
		// stable source whose subscription was removed by hand may still be
		// wanted, so it is left for the user to delete.
		if anonymousSection(t.Source) && !known[t.Source] {
			ids = append(ids, t.ID)
		}
	}
	a.tunMu.RUnlock()
	if len(ids) == 0 {
		return
	}

	a.subOpMu.Lock()
	defer a.subOpMu.Unlock()
	for _, id := range ids {
		if _, err := uciCmd("delete", a.uciSection(id)); err != nil {
			log.Printf("subscription cleanup: delete %s: %v", id, err)
			return
		}
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		log.Printf("subscription cleanup: commit: %v", err)
		return
	}
	if err := a.loadTunnelsUCI(); err != nil {
		log.Printf("subscription cleanup: reload: %v", err)
		return
	}
	log.Printf("subscriptions: removed %d orphan tunnel(s)", len(ids))
}

// subDue reports whether a subscription last refreshed at last should be
// refreshed again. last <= 0 means it has never been refreshed.
func subDue(last, now int64, intervalHours int) bool {
	if intervalHours <= 0 {
		return false
	}
	if last <= 0 {
		return true
	}
	return now-last >= int64(intervalHours)*3600
}

func (a *app) markSubChecked(id string, ts int64) {
	a.subLastMu.Lock()
	if a.subLast == nil {
		a.subLast = map[string]int64{}
	}
	a.subLast[id] = ts
	a.subLastMu.Unlock()
}

func (a *app) subLastChecked(id string, fallback int64) int64 {
	a.subLastMu.Lock()
	defer a.subLastMu.Unlock()
	if v := a.subLast[id]; v > 0 {
		return v
	}
	return fallback
}

func (a *app) wakeSubs() {
	if a.subWake == nil {
		return
	}
	select {
	case a.subWake <- struct{}{}:
	default:
	}
}

// subLoop refreshes enabled subscriptions whose per-subscription interval has
// elapsed. It also wakes immediately when an interval is changed.
func (a *app) subLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-a.subWake:
		}
		a.refreshDueSubscriptions()
	}
}

func (a *app) refreshDueSubscriptions() {
	now := time.Now().Unix()
	a.subsMu.RLock()
	subs := make([]Subscription, 0, len(a.subs))
	for _, s := range a.subs {
		subs = append(subs, *s)
	}
	a.subsMu.RUnlock()
	for _, s := range subs {
		if !s.Enabled || s.Interval <= 0 {
			continue
		}
		last := a.subLastChecked(s.ID, s.Updated)
		if !subDue(last, now, s.Interval) {
			continue
		}
		// Claim the slot before the network call so a slow refresh cannot be
		// started twice by the next tick.
		a.markSubChecked(s.ID, now)
		if _, err := a.refreshSubscription(s.ID); err != nil {
			// Already logged; the next attempt waits for a full interval.
		}
	}
}

func (a *app) setSubscriptionInterval(id string, hours int) error {
	if hours < 0 || hours > maxSubInterval {
		return fmt.Errorf("interval must be 0..%d hours", maxSubInterval)
	}
	if a.findSubscription(id) == nil {
		return errors.New("unknown subscription")
	}
	if _, err := uciCmd("set", a.uciSection(id)+".interval="+strconv.Itoa(hours)); err != nil {
		return err
	}
	if _, err := uciCmd("commit", a.uciConf); err != nil {
		return err
	}
	if err := a.loadSubscriptionsUCI(); err != nil {
		return err
	}
	a.wakeSubs()
	return nil
}

func (a *app) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jsonOut(w, a.subscriptionItems())
}

func (a *app) handleSubscriptionAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	raw := strings.TrimSpace(r.FormValue("url"))
	name := strings.TrimSpace(r.FormValue("name"))
	id, err := a.addSubscription(name, raw)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	n, ferr := a.refreshSubscription(id)
	res := map[string]any{"ok": true, "id": id, "count": n}
	if ferr != nil {
		res["error"] = ferr.Error()
	}
	jsonOut(w, res)
}

func (a *app) handleSubscriptionRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	n, err := a.refreshSubscription(id)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true, "count": n})
}

func (a *app) handleSubscriptionDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	if err := a.deleteSubscription(strings.TrimSpace(r.FormValue("id"))); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true})
}

func (a *app) handleSubscriptionInterval(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	hours, err := strconv.Atoi(strings.TrimSpace(r.FormValue("interval")))
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "interval must be a number"})
		return
	}
	if err := a.setSubscriptionInterval(id, hours); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true, "interval": hours})
}
