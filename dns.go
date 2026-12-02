package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	dnsModeDoHAll    = "doh-all"
	dnsModeDoHListed = "doh-listed"
	dnsModeRouter    = "router"
)

func dnsRoute(mode string, matched bool) string {
	switch mode {
	case dnsModeDoHAll:
		return "doh"
	case dnsModeDoHListed:
		if matched {
			return "doh"
		}
		return "udp"
	case dnsModeRouter:
		return "router"
	default:
		return "invalid"
	}
}

func markDNSAnswer(mode string, matched bool) bool {
	return matched && (mode == dnsModeDoHAll || mode == dnsModeDoHListed)
}

func effectiveRouteMode(mode, dnsMode string) string {
	if dnsMode == dnsModeRouter && mode == "split" {
		return "off"
	}
	return mode
}

func validDNSMode(mode string) bool {
	return dnsRoute(mode, false) != "invalid"
}

func usesLocalDNS(mode string) bool {
	return mode == dnsModeDoHAll || mode == dnsModeDoHListed
}

// shouldDropAAAA reports whether an AAAA query must be answered with an empty
// NOERROR response. When drop6 is on the router has no usable IPv6 path, so
// returning AAAA for any public name only makes clients try a dead address
// first (Android then reports "no internet" while IPv4 apps like Telegram work).
func shouldDropAAAA(drop6 bool, qtype uint16) bool {
	return drop6 && qtype == 28
}

func (a *app) resolveDNS(q []byte, matched bool) ([]byte, error) {
	switch dnsRoute(a.dnsMode, matched) {
	case "doh":
		return a.dohResolve(q)
	case "udp":
		return a.dnsUDP(q)
	default:
		return nil, errors.New("local DNS proxy is disabled")
	}
}

// ---- DNS wire helpers (RFC 1035 subset) ----

type dnsQ struct {
	name  string
	ctype uint16
	class uint16
}

type dnsRR struct {
	typ   uint16
	class uint16
	ttl   uint32
	rdata []byte
}

func skipDNSName(b []byte, off int) (int, bool) {
	for {
		if off >= len(b) {
			return 0, false
		}
		l := int(b[off])
		if l&0xC0 == 0xC0 {
			return off + 2, true
		}
		off++
		if l == 0 {
			return off, true
		}
		off += l
	}
}

func readDNSName(b []byte, off int) (string, int, bool) {
	if off >= len(b) {
		return "", off, false
	}
	l := int(b[off])
	if l&0xC0 == 0xC0 {
		if off+1 >= len(b) {
			return "", off, false
		}
		pt := int(b[off]&0x3F)<<8 | int(b[off+1])
		name, _, ok := readDNSName(b, pt)
		return name, off + 2, ok
	}
	off++
	var labels []string
	for l != 0 {
		if off+l > len(b) {
			return "", off, false
		}
		labels = append(labels, string(b[off:off+l]))
		off += l
		if off >= len(b) {
			return "", off, false
		}
		l = int(b[off])
		if l&0xC0 == 0xC0 {
			// pointer
			if off+1 >= len(b) {
				return "", off, false
			}
			pt := int(b[off]&0x3F)<<8 | int(b[off+1])
			tail, _, ok := readDNSName(b, pt)
			if !ok {
				return "", off, false
			}
			labels = append(labels, tail)
			off += 2
			return strings.Join(labels, "."), off, true
		}
		off++ // consume length byte (already read)
	}
	return strings.Join(labels, "."), off, true
}

// parseDNSQuestion extracts the (first) question from a query packet.
func parseDNSQuestion(q []byte) (id uint16, qname string, qtype uint16, ok bool) {
	if len(q) < 12 {
		return 0, "", 0, false
	}
	id = binary.BigEndian.Uint16(q[0:2])
	qd := binary.BigEndian.Uint16(q[4:6])
	if qd != 1 {
		return id, "", 0, false
	}
	name, off, good := readDNSName(q, 12)
	if !good || off+4 > len(q) {
		return id, "", 0, false
	}
	qtype = binary.BigEndian.Uint16(q[off : off+2])
	return id, name, qtype, true
}

// extractA records the IPv4 addresses of A answers in a response.
func extractA(r []byte) ([]net.IP, []byte, bool) {
	var ips []net.IP
	if len(r) < 12 {
		return nil, r, false
	}
	an := binary.BigEndian.Uint16(r[6:8])
	qd := binary.BigEndian.Uint16(r[4:6])
	off := 12
	for i := 0; i < int(qd); i++ {
		var good bool
		off, good = skipDNSName(r, off)
		if !good || off+4 > len(r) {
			return ips, r, false
		}
		off += 4
	}
	for i := 0; i < int(an); i++ {
		start := off
		var good bool
		off, good = skipDNSName(r, off)
		if !good || off+10 > len(r) {
			return ips, r, true
		}
		typ := binary.BigEndian.Uint16(r[off : off+2])
		off += 8
		rlen := int(binary.BigEndian.Uint16(r[off : off+2]))
		off += 2
		if off+rlen > len(r) {
			return ips, r[:start], true
		}
		if typ == 1 && rlen == 4 {
			ips = append(ips, net.IPv4(r[off], r[off+1], r[off+2], r[off+3]))
		}
		off += rlen
	}
	return ips, r, true
}

// replyWithRcode turns a received query into a response with the given rcode
// (echoes the question, zero answers). Safe for SERVFAIL/NODATA.
func replyWithRcode(q []byte, rcode int) []byte {
	out := make([]byte, len(q))
	copy(out, q)
	out[2] = 0x80 // QR + (RA set below)
	out[3] = (out[3] & 0x70) | byte(rcode&0xF)
	// ANCOUNT = 0
	out[6], out[7] = 0, 0
	if rcode == 0 {
		out[3] |= 0x80 // RA
	}
	return out
}

// ---- DNS proxy server (udp) ----

type dnsSrv struct {
	pc  net.PacketConn
	app *app
}

type dnsResolver interface {
	resolveDNS([]byte, bool) ([]byte, error)
}

func (a *app) startDNS(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	s := &dnsSrv{pc: pc, app: a}
	go s.loop()
	log.Printf("dns on %s (split mode)", addr)
	return nil
}

func (s *dnsSrv) loop() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := make([]byte, n)
		copy(q, buf[:n])
		go s.handle(q, addr)
	}
}

func (s *dnsSrv) respond(addr net.Addr, data []byte) {
	if len(data) > 4096 {
		data = data[:4096]
	}
	s.pc.WriteTo(data, addr)
}

func (s *dnsSrv) handle(q []byte, addr net.Addr) {
	id, qname, qtype, ok := parseDNSQuestion(q)
	_ = id
	if !ok {
		return
	}
	a := s.app
	matched := a.currentMatcher().matchName(qname)

	if shouldDropAAAA(a.drop6, qtype) { // no v6, let clients use A
		s.respond(addr, replyWithRcode(q, 0))
		return
	}

	start := time.Now()
	resp, err := a.resolveDNS(q, matched)
	if err != nil {
		path := "direct"
		if matched {
			path = "DoH for listed domain"
		} else if a.dnsMode == dnsModeDoHAll {
			path = "DoH"
		}
		log.Printf("dns %s %s: %v", qname, path, err)
		s.respond(addr, replyWithRcode(q, 2))
		return
	}

	ips, _, _ := extractA(resp)
	if len(ips) > 0 {
		if markDNSAnswer(a.dnsMode, matched) {
			strs := make([]string, 0, len(ips))
			for _, ip := range ips {
				strs = append(strs, ip.String())
			}
			markAddIPs(strs)
		}
		if a.mon != nil {
			a.mon.noteNames(qname, ips)
		}
	}
	if verbose {
		path := "UDP"
		if a.dnsMode == dnsModeDoHAll || (a.dnsMode == dnsModeDoHListed && matched) {
			path = "DoH"
		}
		log.Printf("dns %s -> %s, listed=%v (%s) [%d A]", qname, path, matched, time.Since(start).Round(time.Millisecond), len(ips))
	}
	s.respond(addr, resp)
}

// dnsDirect resolves the query over DoH (RFC 8484) and falls back to plain UDP
// if every DoH endpoint fails. DoH avoids ISP-level DNS tampering and blocked
// resolvers; endpoints may be IP literals, so no bootstrap lookup is needed.
func (a *app) dnsDirect(q []byte) ([]byte, error) {
	if len(a.dohURLs) > 0 {
		resp, err := a.dohResolve(q)
		if err == nil {
			return resp, nil
		}
		if verbose {
			log.Printf("doh: %v; falling back to %s", err, a.upstream)
		}
	}
	return a.dnsUDP(q)
}

// dnsUDP forwards the raw query to the configured upstream via UDP.
func (a *app) dnsUDP(q []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", a.upstream, 4*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

var dohClient = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	},
}

func (a *app) dohResolve(q []byte) ([]byte, error) {
	var lastErr error
	for _, ep := range a.dohURLs {
		resp, err := dohPost(q, ep)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("doh: no endpoints")
	}
	return nil, lastErr
}

func dohPost(q []byte, endpoint string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "vless-lite/"+version)
	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("doh: HTTP %d from %s", resp.StatusCode, endpoint)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, errors.New("doh: short response")
	}
	if len(q) >= 2 && (body[0] != q[0] || body[1] != q[1]) {
		return nil, errors.New("doh: response id mismatch")
	}
	return body, nil
}

// dnsOverTunnel forwards the raw query as DNS-over-TCP through the VLESS tunnel.
func (a *app) dnsOverTunnel(q []byte) ([]byte, error) {
	conn, err := a.open(a.tunnelEnd)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	// TCP DNS framing: 2-byte length prefix
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	ln := binary.BigEndian.Uint16(hdr[:])
	if ln < 12 || int(ln) > 4096 {
		return nil, fmt.Errorf("bad dns frame length %d", ln)
	}
	resp := make([]byte, ln)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
