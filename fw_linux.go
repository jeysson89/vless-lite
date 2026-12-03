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

// fwUpstream is the direct DNS resolver used to turn node hostnames into
// exemption IPs. It must not be the local dnsmasq/DoH proxy: in doh-all mode
// that proxy forwards TCP through the tunnel, and resolving a node would then
// depend on the tunnel whose exemption we are trying to install.
var fwUpstream = "1.1.1.1:53"

// setFWUpstream points fwExemptHost at the same direct resolver the daemon
// uses for non-listed names.
func setFWUpstream(s string) {
	if s != "" {
		fwUpstream = s
	}
}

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
		addrs, err := lookupDirect(ctx, host)
		if err != nil {
			log.Printf("fw exempt %s: %v", host, err)
			return
		}
		ips = addrs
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

// lookupDirect resolves host with a plain UDP query to fwUpstream, bypassing
// the local DNS proxy and therefore the tunnel. The resolver is created per
// call because it is only used when a tunnel is added or probed.
func lookupDirect(ctx context.Context, host string) ([]net.IP, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			return d.DialContext(ctx, "udp", fwUpstream)
		},
	}
	addrs, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// fwHasExempt reports whether the out chain already bypasses the proxy for ip.
func fwHasExempt(ip string) bool {
	out, err := exec.Command("nft", "list", "chain", "inet", "vless", "out").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "ip daddr "+ip+" ")
}
