package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
)

// writeVlessHeader writes the VLESS request header for a TCP (stream) request.
// flow is empty for plain VLESS or "xtls-rprx-vision" for Vision.
func writeVlessHeader(w io.Writer, uuid []byte, target string, flow string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return errors.New("bad target port")
	}

	var addons []byte
	if flow == "xtls-rprx-vision" {
		// protobuf Addons{flow="xtls-rprx-vision"}:
		// field 1, wire type 2 (0x0a), length 16, value.
		addons = append([]byte{0x0a, 0x10}, []byte("xtls-rprx-vision")...)
	}

	buf := make([]byte, 0, 64+len(host)+len(addons))
	buf = append(buf, 0)       // protocol version
	buf = append(buf, uuid...) // 16-byte UUID
	buf = append(buf, byte(len(addons)))
	buf = append(buf, addons...)
	buf = append(buf, 1) // command: TCP

	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	buf = append(buf, p[:]...)

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 1)
			buf = append(buf, ip4...)
		} else {
			buf = append(buf, 3)
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("hostname too long")
		}
		buf = append(buf, 2, byte(len(host)))
		buf = append(buf, host...)
	}

	_, err = w.Write(buf)
	return err
}

// readVlessResp consumes the VLESS response header.
func readVlessResp(r io.Reader) error {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	if h[1] > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(h[1])); err != nil {
			return err
		}
	}
	return nil
}
