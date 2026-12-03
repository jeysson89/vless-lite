package main

import (
	"encoding/base64"
	"testing"
)

func TestParseSubscriptionBodyPlain(t *testing.T) {
	body := []byte("vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp#a\n" +
		"\n" +
		"ss://YWVzLTI1Ni1nY206cGFzcw==@example.org:8388#b\n" +
		"not a link\n")
	links, err := parseSubscriptionBody(body)
	if err != nil {
		t.Fatalf("parseSubscriptionBody: %v", err)
	}
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2: %+v", len(links), links)
	}
	if links[0].Link[:8] != "vless://" || links[1].Link[:5] != "ss://" {
		t.Fatalf("unexpected links: %+v", links)
	}
}

func TestParseSubscriptionBodyBase64(t *testing.T) {
	plain := "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp#a\n" +
		"vmess://eyJ2IjoiMiIsImFkZCI6ImV4YW1wbGUubmV0IiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwibmV0Ijoid3MiLCJ0bHMiOiJ0bHMifQ==\n"
	body := []byte(base64.StdEncoding.EncodeToString([]byte(plain)))
	links, err := parseSubscriptionBody(body)
	if err != nil {
		t.Fatalf("parseSubscriptionBody: %v", err)
	}
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2: %+v", len(links), links)
	}
}

func TestParseSubscriptionBodyDedupesAndRejectsEmpty(t *testing.T) {
	link := "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp#a"
	links, err := parseSubscriptionBody([]byte(link + "\n" + link + "\n"))
	if err != nil {
		t.Fatalf("parseSubscriptionBody: %v", err)
	}
	if len(links) != 1 {
		t.Fatalf("got %d links, want 1", len(links))
	}
	if _, err := parseSubscriptionBody([]byte("no links here")); err == nil {
		t.Fatal("expected error for body without links")
	}
}

func TestValidSubscriptionURL(t *testing.T) {
	if _, err := validSubscriptionURL("https://example.com/sub?token=x"); err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	for _, bad := range []string{"", "ftp://example.com/x", "https://", "example.com/sub"} {
		if _, err := validSubscriptionURL(bad); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}
