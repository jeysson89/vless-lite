package main

import "testing"

func TestDNSRoute(t *testing.T) {
	cases := []struct {
		mode    string
		matched bool
		want    string
	}{
		{dnsModeDoHAll, true, "doh"},
		{dnsModeDoHAll, false, "doh"},
		{dnsModeDoHListed, true, "doh"},
		{dnsModeDoHListed, false, "udp"},
		{dnsModeRouter, true, "router"},
		{dnsModeRouter, false, "router"},
		{"", false, "invalid"},
		{"bogus", true, "invalid"},
	}
	for _, c := range cases {
		if got := dnsRoute(c.mode, c.matched); got != c.want {
			t.Errorf("dnsRoute(%q, %v) = %q, want %q", c.mode, c.matched, got, c.want)
		}
	}
}

func TestValidDNSMode(t *testing.T) {
	for _, m := range []string{dnsModeDoHAll, dnsModeDoHListed, dnsModeRouter} {
		if !validDNSMode(m) {
			t.Errorf("validDNSMode(%q) = false", m)
		}
	}
	for _, m := range []string{"", "doh", "off", "DoH-All"} {
		if validDNSMode(m) {
			t.Errorf("validDNSMode(%q) = true", m)
		}
	}
}

func TestUsesLocalDNS(t *testing.T) {
	if !usesLocalDNS(dnsModeDoHAll) || !usesLocalDNS(dnsModeDoHListed) {
		t.Error("DoH modes must use the local DNS proxy")
	}
	if usesLocalDNS(dnsModeRouter) {
		t.Error("router DNS mode must not use the local DNS proxy")
	}
}

func TestMarkDNSAnswer(t *testing.T) {
	cases := []struct {
		mode    string
		matched bool
		want    bool
	}{
		{dnsModeDoHAll, true, true},
		{dnsModeDoHAll, false, false},
		{dnsModeDoHListed, true, true},
		{dnsModeDoHListed, false, false},
		{dnsModeRouter, true, false},
		{dnsModeRouter, false, false},
	}
	for _, c := range cases {
		if got := markDNSAnswer(c.mode, c.matched); got != c.want {
			t.Errorf("markDNSAnswer(%q, %v) = %v, want %v", c.mode, c.matched, got, c.want)
		}
	}
}

func TestShouldDropAAAA(t *testing.T) {
	cases := []struct {
		drop6 bool
		qtype uint16
		want  bool
	}{
		{true, 28, true},
		{true, 1, false},
		{false, 28, false},
		{false, 1, false},
	}
	for _, c := range cases {
		if got := shouldDropAAAA(c.drop6, c.qtype); got != c.want {
			t.Errorf("shouldDropAAAA(%v, %d) = %v, want %v", c.drop6, c.qtype, got, c.want)
		}
	}
}

func TestEffectiveRouteMode(t *testing.T) {
	cases := []struct {
		mode, dnsMode, want string
	}{
		{"split", dnsModeRouter, "off"},
		{"split", dnsModeDoHAll, "split"},
		{"split", dnsModeDoHListed, "split"},
		{"global", dnsModeRouter, "global"},
		{"off", dnsModeRouter, "off"},
	}
	for _, c := range cases {
		if got := effectiveRouteMode(c.mode, c.dnsMode); got != c.want {
			t.Errorf("effectiveRouteMode(%q, %q) = %q, want %q", c.mode, c.dnsMode, got, c.want)
		}
	}
}
