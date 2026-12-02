package main

import (
	"net/http"
	"strconv"
	"strings"
)

// formBool accepts the values the UI and init script use for boolean options.
func formBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes", "enabled":
		return true
	}
	return false
}

func boolFlag(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

func (a *app) monitorToggles() (graph, flows bool) {
	graph, flows = true, true
	if a.mon != nil {
		a.mon.mu.Lock()
		graph, flows = a.mon.graphOn, a.mon.flowsOn
		a.mon.mu.Unlock()
	}
	return graph, flows
}

func (a *app) writeSettings(w http.ResponseWriter) {
	graph, flows := a.monitorToggles()
	jsonOut(w, map[string]any{
		"ok":             true,
		"probe_interval": int(a.getProbeInterval().Seconds()),
		"mon_graph":      graph,
		"mon_flows":      flows,
	})
}

// handleSettings reads and updates runtime options that do not require a
// service restart: the auto-probe interval and the monitor view toggles.
func (a *app) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.writeSettings(w)
	case http.MethodPost:
		if err := parseForm(w, r); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
			return
		}
		changed := false

		if raw := strings.TrimSpace(r.Form.Get("probe_interval")); raw != "" {
			sec, err := strconv.Atoi(raw)
			if err != nil {
				jsonOut(w, map[string]any{"ok": false, "error": "probe_interval must be a number of seconds"})
				return
			}
			d := a.setProbeInterval(sec)
			if a.uciConf != "" {
				uciSet(a.uciConf+".main", "probe_interval", strconv.Itoa(int(d.Seconds())))
			}
			changed = true
		}

		if r.Form.Has("mon_graph") {
			on := formBool(r.Form.Get("mon_graph"))
			if a.mon != nil {
				a.mon.setGraph(on)
			}
			if a.uciConf != "" {
				uciSet(a.uciConf+".main", "mon_graph", boolFlag(on))
			}
			changed = true
		}

		if r.Form.Has("mon_flows") {
			on := formBool(r.Form.Get("mon_flows"))
			if a.mon != nil {
				a.mon.setFlows(on)
			}
			if a.uciConf != "" {
				uciSet(a.uciConf+".main", "mon_flows", boolFlag(on))
			}
			changed = true
		}

		if changed && a.uciConf != "" {
			uciCommit(a.uciConf)
		}
		a.writeSettings(w)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
