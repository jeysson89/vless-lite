package main

import (
	"encoding/json"
	"log"
	"net"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// listCacheEntry remembers a parsed list file so an unchanged file is not
// parsed again (the JSON parse dominates the reload time on this hardware).
type listCacheEntry struct {
	size int64
	mod  time.Time
	rl   *ruleList
}

// ruleList is the parsed content of a single ruleset JSON file.
type ruleList struct {
	Name   string
	domain map[string]struct{} // exact full-domain matches
	suffix map[string]struct{} // suffix matches
	kw     []string
	regex  []*regexp.Regexp
	cidrv4 []net.IPNet
}

// matcher is the combined match state of all enabled lists.
type matcher struct {
	full   map[string]struct{}
	suffix map[string]struct{}
	kw     []string
	regex  []*regexp.Regexp
	cidrv4 []net.IPNet
}

// listStats carries per-list info for the web UI.
type listStats struct {
	Loaded []string          `json:"loaded"`
	Counts map[string]int    `json:"counts"`
	Cidrs  map[string]int    `json:"cidrs"`
	Files  map[string]bool   `json:"files"` // file present on disk
	Errs   map[string]string `json:"errs"`
	Total  int               `json:"total_domains"`
}

func loadRuleList(name, path string) (*ruleList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version int `json:"version"`
		Rules   []struct {
			Domain        []string `json:"domain"`
			DomainSuffix  []string `json:"domain_suffix"`
			DomainKeyword []string `json:"domain_keyword"`
			DomainRegex   []string `json:"domain_regex"`
			IPCIDR        []string `json:"ip_cidr"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	rl := &ruleList{Name: name, domain: map[string]struct{}{}, suffix: map[string]struct{}{}}
	for _, r := range doc.Rules {
		for _, d := range r.Domain {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" {
				rl.domain[d] = struct{}{}
			}
		}
		for _, s := range r.DomainSuffix {
			s = strings.ToLower(strings.TrimSpace(s))
			if s != "" {
				rl.suffix[s] = struct{}{}
			}
		}
		for _, k := range r.DomainKeyword {
			k = strings.ToLower(strings.TrimSpace(k))
			if k != "" {
				rl.kw = append(rl.kw, k)
			}
		}
		for _, x := range r.DomainRegex {
			if re, err := regexp.Compile(strings.ToLower(x)); err == nil {
				rl.regex = append(rl.regex, re)
			}
		}
		for _, c := range r.IPCIDR {
			if _, n, err := net.ParseCIDR(c); err == nil {
				if v := n.IP.To4(); v != nil {
					rl.cidrv4 = append(rl.cidrv4, *n)
				}
			} else if ip := net.ParseIP(c); ip != nil {
				if v := ip.To4(); v != nil {
					rl.cidrv4 = append(rl.cidrv4, net.IPNet{IP: v, Mask: net.CIDRMask(32, 32)})
				}
			}
		}
	}
	if len(rl.domain)+len(rl.suffix)+len(rl.kw)+len(rl.regex) == 0 && len(rl.cidrv4) == 0 {
		return nil, os.ErrInvalid
	}
	return rl, nil
}

func buildMatcher(lists []*ruleList) *matcher {
	m := &matcher{full: map[string]struct{}{}, suffix: map[string]struct{}{}}
	kwSeen := map[string]struct{}{}
	reSeen := map[string]struct{}{}
	for _, l := range lists {
		for k := range l.domain {
			m.full[k] = struct{}{}
		}
		for k := range l.suffix {
			m.suffix[k] = struct{}{}
		}
		// Several lists often share the same keyword/regex; matching each one
		// once per DNS query is wasted work on a slow CPU.
		for _, k := range l.kw {
			if _, ok := kwSeen[k]; ok {
				continue
			}
			kwSeen[k] = struct{}{}
			m.kw = append(m.kw, k)
		}
		for _, re := range l.regex {
			s := re.String()
			if _, ok := reSeen[s]; ok {
				continue
			}
			reSeen[s] = struct{}{}
			m.regex = append(m.regex, re)
		}
		m.cidrv4 = append(m.cidrv4, l.cidrv4...)
	}
	return m
}

func (m *matcher) matchName(name string) bool {
	if m == nil {
		return false
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" || strings.ContainsAny(name, " \t") {
		return false
	}
	if _, ok := m.full[name]; ok {
		return true
	}
	orig := name
	for {
		if _, ok := m.suffix[name]; ok {
			return true
		}
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			break
		}
		name = name[dot+1:]
	}
	for _, k := range m.kw {
		if strings.Contains(orig, k) {
			return true
		}
	}
	for _, re := range m.regex {
		if re.MatchString(orig) {
			return true
		}
	}
	return false
}

// readEnabledLists parses /etc/vless/lists.conf (one name per line).
func readEnabledLists(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !validListName(line) {
			continue
		}
		out = append(out, line)
	}
	return out
}

func (a *app) reloadLists() {
	a.mu.Lock()
	defer a.mu.Unlock()
	names := readEnabledLists(a.listsConf)
	lists := []*ruleList{}
	st := &listStats{Counts: map[string]int{}, Cidrs: map[string]int{}, Files: map[string]bool{}, Errs: map[string]string{}}
	total := 0
	for _, n := range names {
		p := a.listsDir + "/" + n + ".json"
		fi, err := os.Stat(p)
		if err != nil {
			st.Errs[n] = "no file"
			delete(a.listCache, n)
			continue
		}
		// Parsing 76k rules with encoding/json takes minutes on this CPU, so
		// reuse the parsed list until the file actually changes.
		if c := a.listCache[n]; c != nil && c.size == fi.Size() && c.mod.Equal(fi.ModTime()) {
			lists = append(lists, c.rl)
			cnt := len(c.rl.domain) + len(c.rl.suffix) + len(c.rl.kw) + len(c.rl.regex)
			st.Counts[n] = cnt
			st.Cidrs[n] = len(c.rl.cidrv4)
			st.Files[n] = true
			total += cnt
			continue
		}
		rl, err := loadRuleList(n, p)
		if err != nil {
			st.Errs[n] = err.Error()
			continue
		}
		a.listCache[n] = &listCacheEntry{size: fi.Size(), mod: fi.ModTime(), rl: rl}
		lists = append(lists, rl)
		c := len(rl.domain) + len(rl.suffix) + len(rl.kw) + len(rl.regex)
		st.Counts[n] = c
		st.Cidrs[n] = len(rl.cidrv4)
		st.Files[n] = true
		total += c
	}
	// Connectivity-check hosts are always proxied. Android validates Wi-Fi by
	// fetching https://www.google.com/generate_204; on a censored network that
	// request is reset when it goes out directly, so the phone reports
	// "connected, no internet" even though proxied apps (Telegram) work.
	// Keeping the probes inside the tunnel makes the system status truthful.
	if br := builtinRules(); br != nil {
		lists = append(lists, br)
		c := len(br.domain) + len(br.suffix) + len(br.kw)
		st.Counts["builtin"] = c
		total += c
	}
	// Custom user rules are always active, independent of the downloaded lists.
	if cu := a.customRules(); cu != nil {
		lists = append(lists, cu)
		c := len(cu.domain) + len(cu.suffix) + len(cu.kw)
		st.Counts["custom"] = c
		st.Cidrs["custom"] = len(cu.cidrv4)
		total += c
	}
	m := buildMatcher(lists)
	a.matcher.Store(m)
	sorted := make([]string, 0, len(lists))
	for _, l := range lists {
		sorted = append(sorted, l.Name)
	}
	st.Loaded = sorted
	st.Total = total
	for _, n := range names {
		if _, err := os.Stat(a.listsDir + "/" + n + ".json"); err == nil {
			st.Files[n] = true
		}
	}
	a.stats.Store(st)
	if a.mode == "split" {
		markEnsureSet()
		markSeed(m.cidrv4)
		// Force clients to re-resolve through the proxy so their answers land
		// in the freshly rebuilt proxyset (a warm dnsmasq cache would hide them).
		dnsmasqFlush()
	}
	if verbose {
		log.Printf("lists loaded: %v (%d domains)", sorted, total)
	}
}

var _ = atomic.Pointer[matcher]{}

// readLines returns the non-empty, non-comment lines of a file.
func readLines(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// builtinRules returns hosts that must always go through the tunnel. They are
// the OS captive-portal / connectivity probes: if they resolve directly on a
// filtered network the probe fails and the device shows "no internet" while
// proxied apps keep working. Entries are suffix matches so subdomains are
// covered too.
func builtinRules() *ruleList {
	names := []string{
		"www.google.com",                         // Android HTTPS probe
		"connectivitycheck.gstatic.com",          // Android HTTP probe
		"connectivitycheck.android.com",          // Android
		"clients3.google.com",                    // Android (legacy)
		"captive.apple.com",                      // iOS / macOS
		"www.msftconnecttest.com",                // Windows
		"www.msftncsi.com",                       // Windows
		"connectivitycheck.platform.hicloud.com", // Huawei
		"connect.rom.miui.com",                   // Xiaomi
		"detectportal.firefox.com",               // Firefox
		"nmcheck.gnome.org",                      // GNOME
	}
	rl := &ruleList{Name: "builtin", domain: map[string]struct{}{}, suffix: map[string]struct{}{}}
	for _, n := range names {
		rl.suffix[n] = struct{}{}
	}
	return rl
}

// customRules parses the user's own domain and IP lists.
//
// Domains: `example.com`, `*.example.com` and `.example.com` match the domain
// and all its subdomains; `*keyword*` matches a substring. IPs: `1.2.3.4` or
// `1.2.3.0/24` (IPv4 only, the proxyset is IPv4).
func (a *app) customRules() *ruleList {
	rl := &ruleList{Name: "custom", domain: map[string]struct{}{}, suffix: map[string]struct{}{}}
	for _, raw := range readLines(a.customDom) {
		d := strings.ToLower(strings.TrimSpace(raw))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d == "" {
			continue
		}
		switch {
		case strings.Contains(d, "*"):
			d = strings.Trim(d, "*")
			if d != "" {
				rl.kw = append(rl.kw, d)
			}
		case strings.ContainsAny(d, " /"):
			// not a hostname, ignore
		default:
			rl.suffix[d] = struct{}{}
		}
	}
	for _, raw := range readLines(a.customIPs) {
		c := strings.TrimSpace(raw)
		if _, n, err := net.ParseCIDR(c); err == nil {
			if n.IP.To4() != nil {
				rl.cidrv4 = append(rl.cidrv4, *n)
			}
			continue
		}
		if ip := net.ParseIP(c); ip != nil && ip.To4() != nil {
			rl.cidrv4 = append(rl.cidrv4, net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)})
		}
	}
	if len(rl.domain)+len(rl.suffix)+len(rl.kw) == 0 && len(rl.cidrv4) == 0 {
		return nil
	}
	return rl
}
