package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// newGRPCTestServer starts a TLS HTTP/2 server that speaks just enough gRPC to
// echo every message back. It verifies the request path and content type.
func newGRPCTestServer(t *testing.T, wantPath string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wantPath {
			t.Errorf("path = %q, want %q", r.URL.Path, wantPath)
			http.NotFound(w, r)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/grpc" {
			t.Errorf("content-type = %q", ct)
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		if fl != nil {
			fl.Flush()
		}
		// Real VLESS servers begin with the two-byte response header,
		// wrapped in the Hunk protobuf message.
		w.Write([]byte{0, 0, 0, 0, 4, 0x0a, 2, 0, 0})
		for {
			var h [5]byte
			if _, err := io.ReadFull(r.Body, h[:]); err != nil {

				return
			}
			n := binary.BigEndian.Uint32(h[1:])
			msg := make([]byte, n)
			if _, err := io.ReadFull(r.Body, msg); err != nil {
				return
			}
			out := make([]byte, 5+n)
			binary.BigEndian.PutUint32(out[1:5], n)
			copy(out[5:], msg)
			if _, err := w.Write(out); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func grpcTestConfig(t *testing.T, srv *httptest.Server, service string) *Config {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return &Config{
		Scheme:      "vless",
		UUID:        bytes.Repeat([]byte{0x42}, 16),
		Server:      u.Hostname(),
		Port:        port,
		Type:        "grpc",
		Security:    "tls",
		SNI:         "example.com",
		ServiceName: service,
	}
}

func TestGRPCTransport(t *testing.T) {
	srv := newGRPCTestServer(t, "/svc/Tun")
	cfg := grpcTestConfig(t, srv, "svc")

	conn, err := cfg.open("example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	// The test server echoes the VLESS request header itself (34 bytes for
	// example.com:80) and then the payload.
	buf := make([]byte, 34+5)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if buf[0] != 0 {
		t.Fatalf("vless version = %d", buf[0])
	}
	if buf[18] != 1 {
		t.Fatalf("vless cmd = %d", buf[18])
	}
	if binary.BigEndian.Uint16(buf[19:21]) != 80 {
		t.Fatalf("vless port = %d", binary.BigEndian.Uint16(buf[19:21]))
	}
	if got := string(buf[23:34]); got != "example.com" {
		t.Fatalf("vless target = %q", got)
	}
	if got := string(buf[34:]); got != "hello" {
		t.Fatalf("payload = %q", got)
	}
}

func TestGRPCTransportDefaultPath(t *testing.T) {
	srv := newGRPCTestServer(t, "//Tun")
	cfg := grpcTestConfig(t, srv, "")

	conn, err := cfg.open("example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	// Drain the echoed VLESS header (34 bytes), then check a payload round-trip.
	hdr := make([]byte, 34)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Fatalf("payload = %q", got)
	}
}

func TestGRPCTransportLarge(t *testing.T) {
	srv := newGRPCTestServer(t, "/big/Tun")
	cfg := grpcTestConfig(t, srv, "big")

	conn, err := cfg.open("example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	hdr := make([]byte, 34)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 200000)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	werr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		werr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if err := <-werr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		for i := range got {
			if got[i] != payload[i] {
				t.Fatalf("mismatch at %d", i)
			}
		}
		t.Fatal("payload mismatch")
	}
}

func TestGRPCPath(t *testing.T) {
	cases := []struct{ service, want string }{
		{"", "//Tun"},
		{"svc", "/svc/Tun"},
		{"a b", "/a%20b/Tun"},
		{"/", "//Tun"},
		{"/custom/path", "/custom/path"},
		{"/Green", "//Green"},
	}
	for _, c := range cases {
		if got := grpcPath(c.service); got != c.want {
			t.Errorf("grpcPath(%q) = %q, want %q", c.service, got, c.want)
		}
	}
}

func TestGRPCHunkEncoding(t *testing.T) {
	var b bytes.Buffer
	if err := writeGRPCMessage(&b, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 0, 7, 0x0a, 5, 'h', 'e', 'l', 'l', 'o'}
	if !bytes.Equal(b.Bytes(), want) {
		t.Fatalf("frame = %x, want %x", b.Bytes(), want)
	}
	got, err := readGRPCMessage(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("payload = %q", got)
	}

	payload := bytes.Repeat([]byte{0xa5}, 200000)
	b.Reset()
	if err := writeGRPCMessage(&b, payload); err != nil {
		t.Fatal(err)
	}
	got, err = readGRPCMessage(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("large payload mismatch")
	}

	// Unknown protobuf fields must be skipped.
	body := []byte{0x18, 0x2a, 0x0a, 0x02, 'o', 'k', 0x28, 0x01}
	if got, err := grpcHunkData(body); err != nil || string(got) != "ok" {
		t.Fatalf("grpcHunkData = %q, %v", got, err)
	}
}

var _ net.Conn = (*grpcConn)(nil)
