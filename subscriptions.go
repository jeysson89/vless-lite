package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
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
	ID      string `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
	Updated int64  `json:"updated"`
	Count   int    `json:"count"`
	Error   string `json:"error,omitempty"`
}

const maxSubscriptionLinks = 200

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
		out = append(out, &Subscription{
			ID:      s.name,
			Name:    strval(opts["name"]),
			URL:     strval(opts["url"]),
			Enabled: enabled,
			Updated: updated,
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

// parseSubscriptionBody accepts the two common formats: a plain list of
// vless://, vmess:// and ss:// links, or that list encoded as one base64 blob.
func parseSubscriptionBody(b []byte) ([]subLink, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if !strings.Contains(text, "://") {
		compact := strings.Join(strings.Fields(text), "")
		if dec, ok := b64decodeAny(compact); ok {
			text = strings.TrimSpace(string(dec))
		}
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

func (a *app) fetchSubscription(raw string) ([]subLink, error) {
	u, err := validSubscriptionURL(raw)
	if err != nil {
		return nil, err
	}
	// Fetch directly, not through the tunnel the subscription may be
	// configuring; otherwise a fresh install can loop on itself.
	fwExemptHost(u.Hostname())

	f, err := os.CreateTemp("", "vless-sub-*")
	if err != nil {
		return nil, err
	}
	name := f.Name()
	f.Close()
	defer os.Remove(name)

	if err := wgetTo(raw, name); err != nil {
		return nil, err
	}
	fi, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if fi.Size() > 1<<20 {
		return nil, errors.New("subscription is larger than 1 MiB")
	}
	fh, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, 1<<20))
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
	id, err := uciCmd("add", a.uciConf, "subscription")
	if err != nil || id == "" {
		return "", fmt.Errorf("uci add: %v %s", err, id)
	}
	set := func(k, v string) error {
		_, e := uciCmd("set", a.uciSection(id)+"."+k+"="+v)
		return e
	}
	for _, kv := range [][2]string{
		{"name", name},
		{"url", rawURL},
		{"enabled", "1"},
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
	return a.loadSubscriptionsUCI()
}

// syncSubscription replaces the tunnels previously imported from sub with the
// current fetched list. Manual tunnels and their enabled state are preserved.
func (a *app) syncSubscription(sub *Subscription, links []subLink) (int, error) {
	if len(links) == 0 {
		return 0, errors.New("subscription returned no links")
	}
	a.subOpMu.Lock()
	defer a.subOpMu.Unlock()

	a.tunMu.RLock()
	old := map[string]*Tunnel{}
	manual := map[string]bool{}
	for _, t := range a.tunnels {
		if t.Source == sub.ID {
			old[t.Link] = t
		} else {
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
