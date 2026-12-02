package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func xhttpEcho(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	// Mimic Xray's server-side padding validation: the Referer must carry an
	// x_padding value of 100..1000 characters or the request is rejected.
	ref, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || ref == nil {
		http.Error(w, "bad referer", http.StatusBadRequest)
		return
	}
	pad := ref.Query().Get("x_padding")
	if len(pad) < 100 || len(pad) > 1000 {
		http.Error(w, "bad padding", http.StatusBadRequest)
		return
	}
	if r.Header.Get("Content-Type") != "application/grpc" {
		http.Error(w, "bad content type", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flush := func() {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	flush()
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			flush()
		}
		if err != nil {
			return
		}
	}
}

func testXHTTPConn(t *testing.T, ts *httptest.Server, security string) {
	t.Helper()
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	c := &Config{
		Scheme: "vless", Server: host, Port: port, Type: "xhttp",
		Security: security, Path: "/x", Host: u.Host, SNI: host,
	}
	conn, err := c.openStream()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestXHTTPPlain(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(xhttpEcho))
	defer ts.Close()
	testXHTTPConn(t, ts, "none")
}

func TestXHTTPTLSH2(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(xhttpEcho))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	testXHTTPConn(t, ts, "tls")
}
