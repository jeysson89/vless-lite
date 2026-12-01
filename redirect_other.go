//go:build !linux

package main

import (
	"errors"
	"net"
)

func listenRedirect(addr string) (net.Listener, error) {
	return nil, errors.New("transparent mode is only available on Linux")
}

func originalDst(conn net.Conn) (string, error) {
	return "", errors.New("transparent mode is only available on Linux")
}

func handleRedirect(a *app, conn net.Conn) { conn.Close() }
