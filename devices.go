package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// deviceInfo is one LAN device known from DHCP leases or the neighbour table.
type deviceInfo struct {
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
	Host string `json:"host"`
}

// normalizeMAC accepts aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff and upper case,
// and returns the canonical lower-case colon form ("" when invalid).
func normalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", ":")
	if len(s) != 17 {
		return ""
	}
	if _, err := net.ParseMAC(s); err != nil {
		return ""
	}
	if len(strings.Split(s, ":")) != 6 {
		return ""
	}
	return s
}

// readMACs returns the unique valid MACs from a device list file.
func readMACs(path string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, raw := range readLines(path) {
		m := normalizeMAC(raw)
		if m == "" {
			continue
		}
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out
}

// lanIface returns the bridge/interface of the LAN network.
func lanIface() string {
	if out, err := exec.Command("uci", "-q", "get", "network.lan.device").Output(); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return s
		}
	}
	return "br-lan"
}

// lanDevices merges DHCP leases and the IPv4 neighbour table, keyed by MAC.
func lanDevices() []deviceInfo {
	byMAC := map[string]*deviceInfo{}
	add := func(mac, ip, host string) {
		m := normalizeMAC(mac)
		if m == "" || net.ParseIP(ip) == nil {
			return
		}
		d, ok := byMAC[m]
		if !ok {
			d = &deviceInfo{MAC: m}
			byMAC[m] = d
		}
		if d.IP == "" {
			d.IP = ip
		}
		if host != "" && host != "*" && d.Host == "" {
			d.Host = host
		}
	}
	if b, err := os.ReadFile("/tmp/dhcp.leases"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 4 {
				host := f[3]
				add(f[1], f[2], host)
			}
		}
	}
	if out, err := exec.Command("ip", "-4", "neigh", "show", "dev", lanIface()).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 || f[1] != "dev" {
				continue
			}
			ip := f[0]
			for i := 2; i+1 < len(f); i++ {
				if f[i] == "lladdr" {
					add(f[i+1], ip, "")
					break
				}
			}
		}
	}
	out := make([]deviceInfo, 0, len(byMAC))
	for _, d := range byMAC {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		ip1, ip2 := net.ParseIP(out[i].IP), net.ParseIP(out[j].IP)
		if ip1 == nil || ip2 == nil {
			return out[i].IP < out[j].IP
		}
		return string(ip1.To4()) < string(ip2.To4())
	})
	return out
}

// applyDevices rebuilds the nftables rules so changed device lists take effect
// without restarting the daemon (the tunnel and DNS stay up).
func (a *app) applyDevices() error {
	if a.mode != "global" && a.mode != "split" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/vless-fw", "up", a.mode).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// handleDevices reads and writes the two per-device routing lists.
func (a *app) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		direct, _ := os.ReadFile(a.devDirect)
		proxy, _ := os.ReadFile(a.devProxy)
		jsonOut(w, map[string]any{
			"direct":    string(direct),
			"proxy":     string(proxy),
			"devices":   lanDevices(),
			"mode":      a.mode,
			"lists_use": a.mode == "global" || a.mode == "split",
		})
	case http.MethodPost:
		if err := parseForm(w, r); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": "invalid form"})
			return
		}
		if err := os.MkdirAll("/etc/vless", 0755); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := writeTextFile(a.devDirect, r.FormValue("direct"), 0644); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := writeTextFile(a.devProxy, r.FormValue("proxy"), 0644); err != nil {
			jsonOut(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		resp := map[string]any{
			"ok":     true,
			"direct": len(readMACs(a.devDirect)),
			"proxy":  len(readMACs(a.devProxy)),
			"mode":   a.mode,
		}
		if err := a.applyDevices(); err != nil {
			resp["ok"] = false
			resp["error"] = "правила записаны, но не применились: " + err.Error()
		} else {
			resp["applied"] = a.mode == "global" || a.mode == "split"
		}
		jsonOut(w, resp)
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}
