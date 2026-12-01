package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testAppWithSettings() *app {
	a := &app{
		mon:           newMonitor(true, true),
		probeWake:     make(chan struct{}, 1),
		probeInterval: 180 * time.Second,
	}
	return a
}

func TestProbeDurationClamps(t *testing.T) {
	if got := probeDuration(1); got != 30*time.Second {
		t.Fatalf("probeDuration(1) = %v, want 30s", got)
	}
	if got := probeDuration(120); got != 120*time.Second {
		t.Fatalf("probeDuration(120) = %v, want 2m", got)
	}
	if got := probeDuration(9999999); got != 24*time.Hour {
		t.Fatalf("probeDuration(9999999) = %v, want 24h", got)
	}
}

func TestHandleSettingsUpdatesRuntime(t *testing.T) {
	a := testAppWithSettings()

	form := url.Values{
		"probe_interval": {"45"},
		"mon_graph":      {"0"},
		"mon_flows":      {"0"},
	}
	req := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.handleSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	if got["ok"] != true {
		t.Fatalf("ok = %v", got["ok"])
	}
	if got["probe_interval"].(float64) != 45 {
		t.Fatalf("probe_interval = %v", got["probe_interval"])
	}
	if got["mon_graph"] != false || got["mon_flows"] != false {
		t.Fatalf("toggles = %v / %v", got["mon_graph"], got["mon_flows"])
	}
	if a.getProbeInterval() != 45*time.Second {
		t.Fatalf("interval = %v", a.getProbeInterval())
	}
}

func TestHandleMonitorRespectsToggles(t *testing.T) {
	a := testAppWithSettings()
	a.mon.begin("192.168.1.2", "example.com:443")
	a.mon.setFlows(false)
	a.mon.setGraph(false)
	a.mon.begin("192.168.1.2", "example.org:443")

	req := httptest.NewRequest(http.MethodGet, "/api/monitor", nil)
	rec := httptest.NewRecorder()
	a.handleMonitor(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	if got["mon_graph"] != false || got["mon_flows"] != false {
		t.Fatalf("graph/flows = %v/%v", got["mon_graph"], got["mon_flows"])
	}
	if n := len(got["flows"].([]any)); n != 0 {
		t.Fatalf("flows = %d, want 0", n)
	}
	if n := len(got["series"].([]any)); n != 0 {
		t.Fatalf("series = %d, want 0", n)
	}
}

func TestEmptySettingsPostKeepsValues(t *testing.T) {
	a := testAppWithSettings()
	req := httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	a.handleSettings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if a.getProbeInterval() != 180*time.Second {
		t.Fatalf("interval changed to %v", a.getProbeInterval())
	}
	graph, flows := a.monitorToggles()
	if !graph || !flows {
		t.Fatalf("toggles changed to %v/%v", graph, flows)
	}
}
