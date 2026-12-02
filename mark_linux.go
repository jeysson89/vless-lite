//go:build linux

package main

import (
	"bufio"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// markDyn remembers every address that was added to proxyset because a list or
// custom domain resolved to it. reloadLists() rebuilds the set from scratch
// (markSeed flushes it), and without this memory every domain IP that was added
// at DNS time would be lost on the next reload. dnsmasq usually still has the
// answer cached, so it would never be added again and the domain would silently
// fall back to a direct connection.
var (
	markMu       sync.Mutex
	markDyn      = map[string]struct{}{}
	markDynPath  = "/tmp/vless-proxyset-dyn"
	markDynReady bool
)

// maxMarkDyn bounds the dynamic address set. It is rebuilt from DNS answers
// and persisted to /tmp; without a cap it would grow for the whole uptime.
const maxMarkDyn = 32768

// markEnsureSet creates the nft table and the proxyset (idempotent).
func markEnsureSet() {
	exec.Command("nft", "add", "table", "inet", "vless").Run()
	exec.Command("nft", "add", "set", "inet", "vless", "proxyset", "{",
		"type", "ipv4_addr;", "flags", "interval;", "auto-merge;", "}").Run()
}

// markLoadDynLocked loads the persisted addresses once. The caller holds markMu.
func markLoadDynLocked() {
	if markDynReady {
		return
	}
	markDynReady = true
	f, err := os.Open(markDynPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ip := strings.TrimSpace(sc.Text())
		if ip != "" {
			markDyn[ip] = struct{}{}
		}
		if len(markDyn) >= maxMarkDyn {
			break
		}
	}
}

// markNftAddLocked adds the given elements in one nft call.
func markNftAddLocked(elems []string) {
	if len(elems) == 0 {
		return
	}
	args := []string{"add", "element", "inet", "vless", "proxyset", "{", strings.Join(elems, ","), "}"}
	if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
		log.Printf("nft add element: %v %s", err, strings.TrimSpace(string(out)))
	}
}

// markPersistLocked appends freshly added addresses to the on-disk cache so a
// daemon restart (with a warm dnsmasq cache) can restore them too.
func markPersistLocked(elems []string) {
	if len(elems) == 0 {
		return
	}
	f, err := os.OpenFile(markDynPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(strings.Join(elems, "\n") + "\n")
}

// markSeed rebuilds the proxyset from the list CIDRs while keeping every
// address that was learned from DNS answers.
func markSeed(cidrs []net.IPNet) {
	markMu.Lock()
	defer markMu.Unlock()
	markLoadDynLocked()
	exec.Command("nft", "flush", "set", "inet", "vless", "proxyset").Run()
	elems := make([]string, 0, len(cidrs)+len(markDyn))
	for _, c := range cidrs {
		elems = append(elems, c.String())
	}
	for ip := range markDyn {
		elems = append(elems, ip)
	}
	markNftAddLocked(elems)
}

// dnsmasqFlush drops dnsmasq's DNS cache. After a list reload the proxyset is
// rebuilt; a stale cache would keep handing out answers the proxy never saw, so
// clients are forced to resolve through the proxy again.
func dnsmasqFlush() {
	exec.Command("killall", "-HUP", "dnsmasq").Run()
}

// markAddIPs adds IPs (or prefixes) to the proxyset and remembers them.
func markAddIPs(ips []string) {
	if len(ips) == 0 {
		return
	}
	markMu.Lock()
	defer markMu.Unlock()
	markLoadDynLocked()
	fresh := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if _, ok := markDyn[ip]; ok {
			continue
		}
		if len(markDyn) >= maxMarkDyn {
			log.Printf("proxyset: dynamic set is full (%d), not adding %s", len(markDyn), ip)
			break
		}
		markDyn[ip] = struct{}{}
		fresh = append(fresh, ip)
	}
	if len(fresh) == 0 {
		return
	}
	markEnsureSet()
	markNftAddLocked(fresh)
	markPersistLocked(fresh)
}
