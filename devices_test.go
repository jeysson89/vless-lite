package main

import "testing"

func TestNormalizeMAC(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:FF":    "aa:bb:cc:dd:ee:ff",
		" aa-bb-cc-dd-ee-ff ":  "aa:bb:cc:dd:ee:ff",
		"11:22:33:44:55:66":    "11:22:33:44:55:66",
		"aa:bb:cc:dd:ee":       "",
		"aa:bb:cc:dd:ee:ff:11": "",
		"zz:bb:cc:dd:ee:ff":    "",
		"192.168.1.5":          "",
		"":                     "",
		"aa:bb:cc:dd:ee:ff #x": "",
		"aa.bb.cc.dd.ee.ff":    "",
	}
	for in, want := range cases {
		if got := normalizeMAC(in); got != want {
			t.Errorf("normalizeMAC(%q) = %q, want %q", in, got, want)
		}
	}
}
