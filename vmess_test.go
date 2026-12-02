package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseVmessLink(t *testing.T) {
	obj := map[string]any{
		"v": "2", "ps": "Test node", "add": "example.com", "port": "443",
		"id": "11111111-2222-4333-8444-555555555555", "aid": "0", "scy": "auto",
		"net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws",
		"tls": "tls", "sni": "example.com", "alpn": "h2,http/1.1",
	}
	raw, _ := json.Marshal(obj)
	link := "vmess://" + base64.StdEncoding.EncodeToString(raw)
	c, err := parseLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if c.Scheme != "vmess" || c.Server != "example.com" || c.Port != 443 {
		t.Fatalf("unexpected config: %+v", c)
	}
	if c.Type != "ws" || c.Security != "tls" || c.Path != "/ws" || c.Host != "cdn.example.com" {
		t.Fatalf("unexpected transport: %+v", c)
	}
	if c.VMessSecurity != vmessSecurityAES128GCM {
		t.Fatalf("security = %d", c.VMessSecurity)
	}
	if c.Name != "Test node" {
		t.Fatalf("name = %q", c.Name)
	}
}

func TestParseVmessLinkChachaXHTTP(t *testing.T) {
	obj := map[string]any{
		"add": "1.2.3.4", "port": 8443, "id": "11111111-2222-4333-8444-555555555555",
		"scy": "chacha20-poly1305", "net": "xhttp", "path": "/x?ed=2048",
		"tls": "reality", "pbk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "sni": "example.com",
	}
	raw, _ := json.Marshal(obj)
	c, err := parseLink("vmess://" + base64.RawStdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Type != "xhttp" || c.Security != "reality" || c.VMessSecurity != vmessSecurityCHACHA20POLY1305 {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestParseVmessLinkRejectsNone(t *testing.T) {
	obj := map[string]any{
		"add": "example.com", "port": 443, "id": "11111111-2222-4333-8444-555555555555",
		"scy": "none", "net": "tcp", "tls": "tls",
	}
	raw, _ := json.Marshal(obj)
	_, err := parseLink("vmess://" + base64.StdEncoding.EncodeToString(raw))
	if err == nil || !strings.Contains(err.Error(), "not supported by Xray") {
		t.Fatalf("expected none rejection, got %v", err)
	}
}

func TestParseVmessLinkLegacySecurityField(t *testing.T) {
	// Older subscription generators put the VMess encryption method into
	// "security" instead of "scy"; it must not be read as a TLS mode.
	obj := map[string]any{
		"add": "example.com", "port": "443", "id": "11111111-2222-4333-8444-555555555555",
		"security": "auto", "net": "ws", "path": "/ws",
	}
	raw, _ := json.Marshal(obj)
	c, err := parseLink("vmess://" + base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Security != "none" || c.VMessSecurity != vmessSecurityAES128GCM {
		t.Fatalf("unexpected config: %+v", c)
	}

	obj["security"] = "chacha20-poly1305"
	raw, _ = json.Marshal(obj)
	c, err = parseLink("vmess://" + base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Security != "none" || c.VMessSecurity != vmessSecurityCHACHA20POLY1305 {
		t.Fatalf("unexpected config: %+v", c)
	}

	obj["security"] = "tls"
	raw, _ = json.Marshal(obj)
	c, err = parseLink("vmess://" + base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Security != "tls" {
		t.Fatalf("tls not picked up: %+v", c)
	}
}

// testVMessServer emulates the server side of the VMess AEAD handshake and
// echoes the request body back, so the client codec is exercised end to end.
func testVMessServer(t *testing.T, conn net.Conn, cmdKey, target string, wantSec byte) {
	t.Helper()
	defer conn.Close()

	authID := make([]byte, 16)
	if _, err := io.ReadFull(conn, authID); err != nil {
		t.Errorf("auth id: %v", err)
		return
	}
	lenCT := make([]byte, 18)
	if _, err := io.ReadFull(conn, lenCT); err != nil {
		t.Errorf("header len: %v", err)
		return
	}
	nonce := make([]byte, 8)
	if _, err := io.ReadFull(conn, nonce); err != nil {
		t.Errorf("nonce: %v", err)
		return
	}
	lenAEAD, _ := vmessAESGCM(vmessKDF16([]byte(cmdKey), vmessKDFHeaderLenKey, string(authID), string(nonce)))
	lenIV := vmessKDF([]byte(cmdKey), vmessKDFHeaderLenIV, string(authID), string(nonce))[:12]
	lb, err := lenAEAD.Open(nil, lenIV, lenCT, authID)
	if err != nil {
		t.Errorf("header length: %v", err)
		return
	}
	hlen := int(binary.BigEndian.Uint16(lb))
	payCT := make([]byte, hlen+16)
	if _, err := io.ReadFull(conn, payCT); err != nil {
		t.Errorf("header payload: %v", err)
		return
	}
	payAEAD, _ := vmessAESGCM(vmessKDF16([]byte(cmdKey), vmessKDFHeaderKey, string(authID), string(nonce)))
	payIV := vmessKDF([]byte(cmdKey), vmessKDFHeaderIV, string(authID), string(nonce))[:12]
	hdr, err := payAEAD.Open(nil, payIV, payCT, authID)
	if err != nil {
		t.Errorf("header payload open: %v", err)
		return
	}

	// Layout: version, body IV, body key, resp header, option, sec|pad, reserved, cmd.
	if len(hdr) < 40 || hdr[0] != 1 {
		t.Errorf("bad header: %x", hdr)
		return
	}
	bodyIV := append([]byte(nil), hdr[1:17]...)
	bodyKey := append([]byte(nil), hdr[17:33]...)
	respHdr := hdr[33]
	if hdr[34] != vmessOptionChunkStream {
		t.Errorf("option = %#x", hdr[34])
	}
	if got := hdr[35] & 0x0f; got != wantSec {
		t.Errorf("security = %d, want %d", got, wantSec)
	}
	if hdr[37] != 1 {
		t.Errorf("command = %d", hdr[37])
	}
	port := int(binary.BigEndian.Uint16(hdr[38:40]))
	at := hdr[40]
	var host string
	switch at {
	case 1:
		host = net.IP(hdr[41:45]).String()
	case 2:
		l := int(hdr[41])
		host = string(hdr[42 : 42+l])
	case 3:
		host = net.IP(hdr[41:57]).String()
	}
	if got := net.JoinHostPort(host, strconv.Itoa(port)); got != target {
		t.Errorf("target = %q, want %q", got, target)
	}

	// Validate the trailing FNV-1a checksum.
	f := fnv.New32a()
	f.Write(hdr[:len(hdr)-4])
	if binary.BigEndian.Uint32(hdr[len(hdr)-4:]) != f.Sum32() {
		t.Errorf("header checksum mismatch")
		return
	}

	// Response keys are SHA-256 of the request key/IV.
	rk := sha256.Sum256(bodyKey)
	ri := sha256.Sum256(bodyIV)
	respKey := rk[:16]
	respIV := ri[:16]

	// Response header: [respHeader][option][cmd][len], encrypted with KDF(respKey/IV).
	respPlain := []byte{respHdr, 0, 0, 0}
	rlenAEAD, _ := vmessAESGCM(vmessKDF16(respKey, vmessKDFRespLenKey))
	rlenIV := vmessKDF(respIV, vmessKDFRespLenIV)[:12]
	var rl [2]byte
	binary.BigEndian.PutUint16(rl[:], uint16(len(respPlain)))
	rlenCT := rlenAEAD.Seal(nil, rlenIV, rl[:], nil)
	rpayAEAD, _ := vmessAESGCM(vmessKDF16(respKey, vmessKDFRespKey))
	rpayIV := vmessKDF(respIV, vmessKDFRespIV)[:12]
	rpayCT := rpayAEAD.Seal(nil, rpayIV, respPlain, nil)
	if _, err := conn.Write(append(rlenCT, rpayCT...)); err != nil {
		t.Errorf("write response header: %v", err)
		return
	}

	reqAEAD, _ := vmessBodyAEAD(wantSec, bodyKey)
	reqNon := newVMessChunkNonce(bodyIV)
	respBodyAEAD, _ := vmessBodyAEAD(wantSec, respKey)
	respNon := newVMessChunkNonce(respIV)

	for {
		var sz [2]byte
		if _, err := io.ReadFull(conn, sz[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(sz[:]))
		if n == 16 {
			io.ReadFull(conn, make([]byte, 16))
			return
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(conn, ct); err != nil {
			return
		}
		pt, err := reqAEAD.Open(nil, reqNon.next(), ct, nil)
		if err != nil {
			t.Errorf("request chunk: %v", err)
			return
		}
		ect := respBodyAEAD.Seal(nil, respNon.next(), pt, nil)
		out := make([]byte, 2+len(ect))
		binary.BigEndian.PutUint16(out[:2], uint16(len(ect)))
		copy(out[2:], ect)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func TestVMessAEADRoundTrip(t *testing.T) {
	for _, sec := range []byte{vmessSecurityAES128GCM, vmessSecurityCHACHA20POLY1305} {
		t.Run(secName(sec), func(t *testing.T) {
			client, server := net.Pipe()
			uuid, _ := parseUUID("11111111-2222-4333-8444-555555555555")
			cmdKey := vmessCmdKey(uuid)
			target := "example.com:443"

			go testVMessServer(t, server, string(cmdKey), target, sec)

			var key, iv [16]byte
			copy(key[:], []byte("0123456789abcdef"))
			copy(iv[:], []byte("fedcba9876543210"))
			respHdr := byte(0x5a)
			hdr, err := vmessRequestHeader(target, iv[:], key[:], respHdr, sec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Write(vmessSealHeader(cmdKey, hdr)); err != nil {
				t.Fatal(err)
			}
			vc, err := newVMessConn(client, sec, key[:], iv[:], respHdr)
			if err != nil {
				t.Fatal(err)
			}
			vc.SetDeadline(time.Now().Add(5 * time.Second))
			werr := make(chan error, 1)
			go func() {
				_, err := vc.Write([]byte("hello vmess"))
				werr <- err
			}()
			got := make([]byte, len("hello vmess"))
			if _, err := io.ReadFull(vc, got); err != nil {
				t.Fatal(err)
			}
			if err := <-werr; err != nil {
				t.Fatal(err)
			}
			if string(got) != "hello vmess" {
				t.Fatalf("echo = %q", got)
			}
			vc.Close()
		})
	}
}

func secName(sec byte) string {
	switch sec {
	case vmessSecurityAES128GCM:
		return "aes-128-gcm"
	case vmessSecurityCHACHA20POLY1305:
		return "chacha20-poly1305"
	}
	return "none"
}
