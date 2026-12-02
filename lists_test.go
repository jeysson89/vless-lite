package main

import "testing"

func TestBuiltinRulesMatchConnectivityChecks(t *testing.T) {
	m := buildMatcher([]*ruleList{builtinRules()})
	must := []string{
		"www.google.com",
		"connectivitycheck.gstatic.com",
		"connectivitycheck.android.com",
		"clients3.google.com",
		"captive.apple.com",
		"www.msftconnecttest.com",
		"connectivitycheck.platform.hicloud.com",
		"connect.rom.miui.com",
		"detectportal.firefox.com",
		"nmcheck.gnome.org",
	}
	for _, name := range must {
		if !m.matchName(name) {
			t.Errorf("builtin rules do not match %q", name)
		}
	}
	// A subdomain must match too (suffix semantics).
	if !m.matchName("edge-1.connectivitycheck.gstatic.com") {
		t.Error("builtin rules do not match connectivity subdomain")
	}
	// Unrelated names must stay direct.
	for _, name := range []string{"example.com", "google.com", "telegram.org"} {
		if m.matchName(name) {
			t.Errorf("builtin rules unexpectedly match %q", name)
		}
	}
}
