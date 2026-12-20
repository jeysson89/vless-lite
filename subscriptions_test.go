package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestParseSubscriptionBodyRejectsHTML(t *testing.T) {
	for _, body := range []string{
		"<!DOCTYPE html><html><body>login</body></html>",
		"  <html><head><title>portal</title></head></html>",
	} {
		_, err := parseSubscriptionBody([]byte(body))
		if err == nil || !strings.Contains(err.Error(), "HTML") {
			t.Errorf("parseSubscriptionBody(%q) error = %v, want HTML error", body, err)
		}
	}
}

func TestFetchSubscriptionBodyAndParse(t *testing.T) {
	plain := "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=tcp#a\n" +
		"ss://YWVzLTI1Ni1nY206cGFzcw==@example.org:8388#b\n"
	enc := base64.StdEncoding.EncodeToString([]byte(plain))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sub" || r.URL.Query().Get("token") != "abc" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("User-Agent") != subUserAgent {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<!DOCTYPE html><html>web page</html>")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, enc)
	}))
	defer srv.Close()

	body, err := fetchSubscriptionBody(srv.URL + "/sub?token=abc")
	if err != nil {
		t.Fatalf("fetchSubscriptionBody: %v", err)
	}
	links, err := parseSubscriptionBody(body)
	if err != nil {
		t.Fatalf("parseSubscriptionBody: %v", err)
	}
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2: %+v", len(links), links)
	}
	if _, err := fetchSubscriptionBody(srv.URL + "/missing"); err == nil ||
		!strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("missing URL error = %v, want HTTP 404", err)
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

func TestSubscriptionIDStable(t *testing.T) {
	a := subscriptionID("https://example.com/sub?token=x")
	b := subscriptionID("  https://example.com/sub?token=x  ")
	c := subscriptionID("https://example.com/sub?token=y")
	if a != b {
		t.Fatalf("subscriptionID not stable: %q != %q", a, b)
	}
	if a == c {
		t.Fatalf("different URLs produced the same id %q", a)
	}
	if !strings.HasPrefix(a, "sub") || len(a) <= 3 {
		t.Fatalf("unexpected id %q", a)
	}
}

func TestAnonymousSection(t *testing.T) {
	yes := []string{"cfg0a1b2c", "cfg080caa", "cfgaabbcc"}
	no := []string{"", "cfg", "sub605830e255c04cb1", "main", "cfgXYZ", "cfgg", "mycfg123"}
	for _, id := range yes {
		if !anonymousSection(id) {
			t.Errorf("anonymousSection(%q) = false, want true", id)
		}
	}
	for _, id := range no {
		if anonymousSection(id) {
			t.Errorf("anonymousSection(%q) = true, want false", id)
		}
	}
}

func TestSubDue(t *testing.T) {
	cases := []struct {
		last, now int64
		hours     int
		want      bool
	}{
		{0, 1000, 12, true},
		{1000, 1000, 0, false},
		{1000, 1000 + 11*3600, 12, false},
		{1000, 1000 + 12*3600, 12, true},
		{1000, 1000 + 48*3600, 48, true},
		{1000, 1000 + 3600, 1, true},
	}
	for _, c := range cases {
		if got := subDue(c.last, c.now, c.hours); got != c.want {
			t.Errorf("subDue(%d,%d,%d) = %v, want %v", c.last, c.now, c.hours, got, c.want)
		}
	}
}

func TestParseUCISubscriptionsInterval(t *testing.T) {
	data := []byte(`{"values":{
		"s1":{".type":"subscription",".index":0,"name":"a","url":"https://a/x","enabled":"1","updated":"10","interval":"6"},
		"s2":{".type":"subscription",".index":1,"name":"b","url":"https://b/x","enabled":"1","updated":"20","interval":"0"},
		"s3":{".type":"subscription",".index":2,"name":"c","url":"https://c/x","enabled":"1","updated":"30"},
		"s4":{".type":"subscription",".index":3,"name":"d","url":"https://d/x","enabled":"1","updated":"40","interval":"99"}
	}}`)
	subs, err := parseUCISubscriptions(data)
	if err != nil {
		t.Fatalf("parseUCISubscriptions: %v", err)
	}
	want := []int{6, 0, defaultSubInterval, defaultSubInterval}
	for i, w := range want {
		if subs[i].Interval != w {
			t.Errorf("sub %s interval = %d, want %d", subs[i].Name, subs[i].Interval, w)
		}
	}
}
