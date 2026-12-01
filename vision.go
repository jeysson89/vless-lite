package main

// VLESS "xtls-rprx-vision" framing.
//
// The client sends the VLESS request header with the protobuf addon
// {flow: "xtls-rprx-vision"}, then the body is wrapped into padding blocks:
//
//	[uuid 16][cmd 1][contentLen 2][paddingLen 2][content][padding zeros]
//
// The first block of a direction carries the 16-byte UUID; later blocks omit
// it. cmd 0 = continue padding, 1 = padding ends (raw follows), 2 = direct.
// The server does the same for the downlink.
//
// Reference: XTLS/Xray-core proxy/proxy.go (XtlsPadding / XtlsUnpadding) and
// proxy/vless/outbound/outbound.go.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

const (
	visionContinue byte = 0
	visionEnd      byte = 1
	visionDirect   byte = 2

	visionLongMin = 900 // testseed[0]
	visionLongRnd = 500 // testseed[1]
	visionShort   = 256 // testseed[3]
	visionMaxBuf  = 16384
)

func randInt(n int) int {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// visionBlock builds one padded block.
func visionBlock(uuid []byte, cmd byte, content []byte, long bool) []byte {
	contentLen := len(content)
	var padLen int
	if long && contentLen < visionLongMin {
		padLen = randInt(visionLongRnd) + visionLongMin - contentLen
	} else {
		padLen = randInt(visionShort)
	}
	if max := visionMaxBuf - 21 - contentLen; padLen > max {
		padLen = max
	}
	if padLen < 0 {
		padLen = 0
	}

	size := len(uuid) + 5 + contentLen + padLen
	b := make([]byte, 0, size)
	b = append(b, uuid...)
	b = append(b, cmd, byte(contentLen>>8), byte(contentLen), byte(padLen>>8), byte(padLen))
	b = append(b, content...)
	b = append(b, make([]byte, padLen)...)
	return b
}

// visionConn wraps a net.Conn carrying the VLESS body and applies Vision
// framing. It also defers reading the VLESS response header until the first
// Read, because Xray flushes that header together with the first downlink
// payload.
type visionConn struct {
	net.Conn
	uuid []byte
	br   *bufio.Reader

	respRead bool
	rawRead  bool
	firstBlk bool
	pending  []byte

	rawWrite   bool
	firstWrite bool

	rmu sync.Mutex
	wmu sync.Mutex
}

func newVisionConn(c net.Conn, uuid []byte) *visionConn {
	u := make([]byte, len(uuid))
	copy(u, uuid)
	return &visionConn{
		Conn:       c,
		uuid:       u,
		br:         bufio.NewReaderSize(c, 64*1024),
		firstBlk:   true,
		firstWrite: true,
	}
}

func (v *visionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()

	if v.rawWrite {
		return v.Conn.Write(p)
	}

	// Hide the VLESS header length with one long empty padding block.
	if v.firstWrite {
		v.firstWrite = false
		if _, err := v.Conn.Write(visionBlock(v.uuid, visionContinue, nil, true)); err != nil {
			return 0, err
		}
	}

	// First data block ends the padding phase; everything after is raw.
	block := visionBlock(nil, visionEnd, p, false)
	v.rawWrite = true
	if _, err := v.Conn.Write(block); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (v *visionConn) Read(p []byte) (int, error) {
	v.rmu.Lock()
	defer v.rmu.Unlock()

	for len(v.pending) == 0 {
		if !v.respRead {
			v.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			if err := readVlessResp(v.br); err != nil {
				return 0, err
			}
			v.Conn.SetReadDeadline(time.Time{})
			v.respRead = true
		}
		if v.rawRead {
			return v.br.Read(p)
		}
		if err := v.readBlock(); err != nil {
			return 0, err
		}
	}
	n := copy(p, v.pending)
	v.pending = v.pending[n:]
	return n, nil
}

func (v *visionConn) readBlock() error {
	if v.firstBlk {
		var id [16]byte
		if _, err := io.ReadFull(v.br, id[:]); err != nil {
			return err
		}
		if !bytes.Equal(id[:], v.uuid) {
			// Not a Vision block after all; fall back to raw passthrough.
			v.pending = append(v.pending, id[:]...)
			v.rawRead = true
			v.firstBlk = false
			return nil
		}
		v.firstBlk = false
	}

	var hdr [5]byte
	if _, err := io.ReadFull(v.br, hdr[:]); err != nil {
		return err
	}
	cmd := hdr[0]
	contentLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	padLen := int(binary.BigEndian.Uint16(hdr[3:5]))

	if contentLen > 0 {
		buf := make([]byte, contentLen)
		if _, err := io.ReadFull(v.br, buf); err != nil {
			return err
		}
		v.pending = append(v.pending, buf...)
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, v.br, int64(padLen)); err != nil {
			return err
		}
	}
	if cmd != visionContinue {
		v.rawRead = true
	}
	return nil
}

// vlessConn defers the VLESS response header until the first Read.
type vlessConn struct {
	net.Conn
	mu      sync.Mutex
	gotResp bool
}

func newVlessConn(c net.Conn) *vlessConn { return &vlessConn{Conn: c} }

func (v *vlessConn) Read(p []byte) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.gotResp {
		v.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		if err := readVlessResp(v.Conn); err != nil {
			return 0, err
		}
		v.Conn.SetReadDeadline(time.Time{})
		v.gotResp = true
	}
	return v.Conn.Read(p)
}

var errVisionShort = errors.New("vision: truncated block")
