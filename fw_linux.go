//go:build linux

package main

import (
	"context"
	"log"
	"net"
	"os/exec"
	"strings"
	"time"
)

// fwExemptHost keeps router-local traffic to a tunnel server out of the
// transparent proxy. vless-fw installs these exemptions at boot from UCI, but
// a tunnel added at runtime needs its server inserted too; otherwise probing
// or dialling it loops through the currently active tunnel.
func fwExemptHost(host string) {
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			log.Printf("fw exempt %s: %v", host, err)
			return
		}
		for _, a := range addrs {
			if a.IP.To4() != nil {
				ips = append(ips, a.IP)
			}
		}
	}
	for _, ip := range ips {
		if ip == nil || ip.To4() == nil {
			continue
		}
		s := ip.String()
		if fwHasExempt(s) {
			continue
		}
		for _, chain := range []string{"pre", "out"} {
			if out, err := exec.Command("nft", "insert", "rule", "inet", "vless", chain,
				"ip", "daddr", s, "return").CombinedOutput(); err != nil {
				log.Printf("nft exempt %s %s: %v %s", chain, s, err, strings.TrimSpace(string(out)))
			}
		}
	}
}

// fwHasExempt reports whether the out chain already bypasses the proxy for ip.
func fwHasExempt(ip string) bool {
	out, err := exec.Command("nft", "list", "chain", "inet", "vless", "out").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "ip daddr "+ip+" ")
}
