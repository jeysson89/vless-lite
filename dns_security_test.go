package main

import (
	"encoding/binary"
	"testing"
)

// A compression pointer that points at itself must be rejected instead of
// recursing until the daemon crashes with a stack overflow.
func TestReadDNSNamePointerLoop(t *testing.T) {
	b := make([]byte, 14)
	b[12] = 0xC0
	b[13] = 12 // pointer to offset 12, i.e. to itself
	if _, _, ok := readDNSName(b, 12); ok {
		t.Fatal("readDNSName accepted a self-referencing pointer")
	}
}

func TestReadDNSNameNormal(t *testing.T) {
	b := []byte{3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	name, off, ok := readDNSName(b, 0)
	if !ok || name != "www.example.com" || off != len(b) {
		t.Fatalf("readDNSName = %q, %d, %v; want www.example.com, %d, true", name, off, ok, len(b))
	}
}

func TestReplyWithRcodeKeepsRD(t *testing.T) {
	q := make([]byte, 12+5)
	binary.BigEndian.PutUint16(q[0:2], 0x1234)
	q[2] = 0x01 // RD
	q[3] = 0x00
	binary.BigEndian.PutUint16(q[4:6], 1) // QDCOUNT
	r := replyWithRcode(q, 2)
	if r == nil || len(r) != len(q) {
		t.Fatalf("replyWithRcode returned %v", r)
	}
	if r[2]&0x80 == 0 {
		t.Error("QR bit is not set")
	}
	if r[2]&0x01 == 0 {
		t.Error("RD bit was cleared")
	}
	if r[3]&0x80 == 0 {
		t.Error("RA bit is not set")
	}
	if r[3]&0x0F != 2 {
		t.Errorf("rcode = %d, want 2", r[3]&0x0F)
	}
	if binary.BigEndian.Uint16(r[6:8]) != 0 {
		t.Error("ANCOUNT is not zero")
	}
}

func TestValidDNSResponse(t *testing.T) {
	q := make([]byte, 21)
	binary.BigEndian.PutUint16(q[0:2], 7)
	binary.BigEndian.PutUint16(q[4:6], 1)
	q[12] = 3
	copy(q[13:], "abc")
	q[16] = 0
	binary.BigEndian.PutUint16(q[17:19], 1) // QTYPE A
	binary.BigEndian.PutUint16(q[19:21], 1) // QCLASS IN

	resp := append([]byte(nil), q...)
	resp[2] |= 0x80
	if !validDNSResponse(q, resp) {
		t.Error("valid response rejected")
	}
	resp[0] ^= 0xFF
	if validDNSResponse(q, resp) {
		t.Error("response with a different ID accepted")
	}
	resp[0] ^= 0xFF
	resp[2] &^= 0x80
	if validDNSResponse(q, resp) {
		t.Error("response without QR accepted")
	}

	// QDCOUNT=0 is allowed only for a bare error, never with answer records.
	bare := append([]byte(nil), q...)
	bare[2] = 0x80
	bare[3] = 0x83 // RA + NXDOMAIN
	binary.BigEndian.PutUint16(bare[4:6], 0)
	binary.BigEndian.PutUint16(bare[6:8], 0)
	if !validDNSResponse(q, bare) {
		t.Error("bare error response rejected")
	}
	binary.BigEndian.PutUint16(bare[6:8], 1)
	if validDNSResponse(q, bare) {
		t.Error("QDCOUNT=0 response with answers accepted")
	}
}
