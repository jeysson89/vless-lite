//go:build !linux

package main

import "net"

func markEnsureSet()             {}
func markSeed(cidrs []net.IPNet) {}
func markAddIPs(ips []string)    {}
func dnsmasqFlush()              {}
