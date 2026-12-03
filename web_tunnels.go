package main

import (
	"net/http"
	"strings"
)

func (a *app) handleTunnels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	items := a.tunnelItems()
	jsonOut(w, items)
}

func (a *app) handleTunnelAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	link := strings.TrimSpace(r.FormValue("link"))
	if link == "" {
		jsonOut(w, map[string]any{"ok": false, "error": "link required"})
		return
	}
	id, err := a.addTunnel(name, link)
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	exemptLink(link)
	jsonOut(w, map[string]any{"ok": true, "id": id})
}

func (a *app) handleTunnelUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	name := strings.TrimSpace(r.FormValue("name"))
	link := strings.TrimSpace(r.FormValue("link"))
	if id == "" {
		jsonOut(w, map[string]any{"ok": false, "error": "id required"})
		return
	}
	if err := a.updateTunnel(id, name, link); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	exemptLink(link)
	jsonOut(w, map[string]any{"ok": true})
}

func (a *app) handleTunnelDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		jsonOut(w, map[string]any{"ok": false, "error": "id required"})
		return
	}
	if err := a.deleteTunnel(id); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true})
}

func (a *app) handleTunnelDeleteBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	raw := strings.TrimSpace(r.FormValue("ids"))
	if raw == "" {
		jsonOut(w, map[string]any{"ok": false, "error": "ids required"})
		return
	}
	n, err := a.deleteTunnels(strings.Split(raw, ","))
	if err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true, "count": n})
}

func (a *app) handleTunnelSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		jsonOut(w, map[string]any{"ok": false, "error": "id required"})
		return
	}
	if err := a.selectTunnel(id); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if t := a.activeTunnel(); t != nil {
		fwExemptHost(t.cfg.Server)
	}
	jsonOut(w, map[string]any{"ok": true})
}

func (a *app) handleAutoToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	on := r.FormValue("on") == "1"
	if err := a.setAuto(on); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true, "auto": on})
}

func (a *app) handleTunnelToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseForm(w, r); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	enabled := r.FormValue("enabled") == "1"
	if id == "" {
		jsonOut(w, map[string]any{"ok": false, "error": "id required"})
		return
	}
	if err := a.toggleTunnel(id, enabled); err != nil {
		jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, map[string]any{"ok": true})
}

func (a *app) handleTunnelProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.probeMu.Lock()
	defer a.probeMu.Unlock()
	items := a.probeAll()
	a.tunMu.RLock()
	auto := a.auto
	a.tunMu.RUnlock()
	if auto {
		a.pickBest(items)
	}
	jsonOut(w, a.tunnelItems())
}

// exemptLink makes the tunnel server reachable directly (not through the
// transparent proxy) so probes and dials reflect the real path.
func exemptLink(link string) {
	c, err := parseLink(link)
	if err != nil {
		return
	}
	fwExemptHost(c.Server)
}
