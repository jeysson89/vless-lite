package main

import (
	"testing"
)

func TestBestTunnelPicksLowestLatencyEnabledWorking(t *testing.T) {
	items := []Tunnel{
		{ID: "slow", Enabled: true, OK: true, Latency: 900},
		{ID: "disabled", Enabled: false, OK: true, Latency: 1},
		{ID: "failed", Enabled: true, OK: false, Latency: 2},
		{ID: "fast", Enabled: true, OK: true, Latency: 120},
	}
	got := bestTunnel(items)
	if got == nil || got.ID != "fast" {
		t.Fatalf("bestTunnel() = %+v, want fast", got)
	}
}

func TestBestTunnelNoWorkingTunnel(t *testing.T) {
	items := []Tunnel{
		{ID: "disabled", Enabled: false, OK: true, Latency: 1},
		{ID: "failed", Enabled: true, OK: false, Latency: 2},
	}
	if got := bestTunnel(items); got != nil {
		t.Fatalf("bestTunnel() = %+v, want nil", got)
	}
}

func TestConfigKind(t *testing.T) {
	cases := []struct {
		name string
		cfg  *Config
		want string
	}{
		{"nil", nil, ""},
		{"vless reality tcp vision", &Config{Scheme: "vless", Security: "reality", Type: "tcp", Flow: "xtls-rprx-vision"}, "VLESS · Reality · TCP · Vision"},
		{"vmess tls ws", &Config{Scheme: "vmess", Security: "tls", Type: "ws"}, "VMess · TLS · WS"},
		{"vless none grpc", &Config{Scheme: "vless", Security: "none", Type: "grpc"}, "VLESS · gRPC"},
		{"ss", &Config{Scheme: "ss", SSMethod: "aes-256-gcm"}, "Shadowsocks · aes-256-gcm"},
	}
	for _, c := range cases {
		if got := c.cfg.kind(); got != c.want {
			t.Errorf("%s: kind() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseUCITunnels(t *testing.T) {
	data := []byte(`{
		"values": {
			"main": {
				".anonymous": false, ".type": "vless", ".name": "main", ".index": 0,
				"enabled": "1", "mode": "split", "auto": "1", "active": "t2"
			},
			"t1": {
				".anonymous": false, ".type": "tunnel", ".name": "t1", ".index": 0,
				"name": "DE", "link": "vless://11111111-2222-4333-8444-555555555555@203.0.113.10:443?security=reality&type=raw&sni=example.com&pbk=abc&flow=xtls-rprx-vision",
				"enabled": "1"
			},
			"t2": {
				".anonymous": false, ".type": "tunnel", ".name": "t2", ".index": 1,
				"name": "NL", "link": "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.2.3.4:8388",
				"enabled": "0"
			}
		}
	}`)
	tunnels, active, auto, err := parseUCITunnels(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(tunnels) != 2 {
		t.Fatalf("want 2 tunnels, got %d", len(tunnels))
	}
	if tunnels[0].ID != "t1" || tunnels[0].Name != "DE" || tunnels[0].Server != "203.0.113.10" {
		t.Fatalf("bad t1: %+v", tunnels[0])
	}
	if tunnels[0].cfg == nil || tunnels[0].cfg.Scheme != "vless" {
		t.Fatalf("t1 cfg not parsed")
	}
	if tunnels[1].ID != "t2" || tunnels[1].Enabled || tunnels[1].Scheme != "ss" {
		t.Fatalf("bad t2: %+v", tunnels[1])
	}
	if active != "t2" || !auto {
		t.Fatalf("active=%q auto=%v", active, auto)
	}
}

func TestParseUCITunnelsBadLink(t *testing.T) {
	data := []byte(`{"values":{"main":{".type":"vless"},"x":{".type":"tunnel",".index":0,"link":"garbage","enabled":"1"}}}`)
	tunnels, _, _, err := parseUCITunnels(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(tunnels) != 1 {
		t.Fatalf("want 1, got %d", len(tunnels))
	}
	if tunnels[0].cfg != nil || tunnels[0].Error == "" {
		t.Fatalf("bad link should be reported: %+v", tunnels[0])
	}
}
