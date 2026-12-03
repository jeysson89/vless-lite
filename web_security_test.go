package main

import (
	"net/http"
	"testing"
)

func TestValidListName(t *testing.T) {
	good := []string{"youtube", "google-play", "x", "a_b", "123"}
	for _, n := range good {
		if !validListName(n) {
			t.Errorf("validListName(%q) = false, want true", n)
		}
	}
	bad := []string{"", "../etc/passwd", "YouTube", "a'b", "a b", "a/b", "a;b", "a$(id)"}
	for _, n := range bad {
		if validListName(n) {
			t.Errorf("validListName(%q) = true, want false", n)
		}
	}
}

func TestOriginAllowed(t *testing.T) {
	cases := []struct {
		origin string
		host   string
		want   bool
	}{
		{"", "192.168.1.1:8080", true},
		{"http://192.168.1.1", "192.168.1.1:8080", true},
		{"http://192.168.1.1:80", "192.168.1.1:8080", true},
		{"https://evil.example", "192.168.1.1:8080", false},
		{"http://192.168.1.1.evil.example", "192.168.1.1:8080", false},
	}
	for _, c := range cases {
		r, _ := http.NewRequest(http.MethodPost, "http://"+c.host+"/api/save", nil)
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := originAllowed(r); got != c.want {
			t.Errorf("originAllowed(origin=%q, host=%q) = %v, want %v", c.origin, c.host, got, c.want)
		}
	}
}

func TestValidDialHost(t *testing.T) {
	good := []string{"example.com:443", "1.1.1.1:53", "[2606:4700:4700::1111]:443"}
	for _, h := range good {
		if !validDialHost(h) {
			t.Errorf("validDialHost(%q) = false, want true", h)
		}
	}
	bad := []string{"", "example.com", "127.0.0.1:80", "[::1]:80", "a b:80", "example.com:0", "example.com:70000", "192.168.1.1:80", "10.0.0.1:443", "[fc00::1]:443", "169.254.1.1:80"}
	for _, h := range bad {
		if validDialHost(h) {
			t.Errorf("validDialHost(%q) = true, want false", h)
		}
	}
}
