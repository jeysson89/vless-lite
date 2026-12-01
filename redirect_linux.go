//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
)

const soOriginalDst = 80

// listenRedirect binds a transparent TCP listener. Used together with an nft
// "redirect" rule; the original destination is read via SO_ORIGINAL_DST.
func listenRedirect(addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
	return lc.Listen(context.Background(), "tcp", addr)
}

func originalDst(conn net.Conn) (string, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("not a tcp connection")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return "", err
	}
	var (
		addr string
		serr error
	)
	if err := rc.Control(func(fd uintptr) {
		mreq, e := syscall.GetsockoptIPv6Mreq(int(fd), syscall.SOL_IP, soOriginalDst)
		if e != nil {
			serr = e
			return
		}
		m := mreq.Multiaddr
		port := binary.BigEndian.Uint16(m[2:4])
		addr = net.JoinHostPort(net.IPv4(m[4], m[5], m[6], m[7]).String(), fmt.Sprint(port))
	}); err != nil {
		return "", err
	}
	if serr != nil {
		return "", serr
	}
	return addr, nil
}

func handleRedirect(a *app, conn net.Conn) {
	target, err := originalDst(conn)
	if err != nil {
		conn.Close()
		return
	}
	handle(a, conn, target)
}
