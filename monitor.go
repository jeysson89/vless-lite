package main

import (
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	monSamples  = 150             // graph window: 5 minutes at 2 s
	monInterval = 2 * time.Second // sampling period
	monMaxFlows = 250             // flows kept in the table
	monMaxNames = 4000            // DNS name cache size
)

// meter counts payload bytes of one proxied connection. The sampler reads the
// atomics every couple of seconds, so the graph and the tables are live even
// for long-lived connections (downloads, streams).
type meter struct {
	up, down atomic.Int64
}

type meterReader struct {
	r io.Reader
	n *atomic.Int64
}

func (m meterReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if n > 0 {
		m.n.Add(int64(n))
	}
	return n, err
}

// flowStat is one proxied connection.
type flowStat struct {
	ID     uint64
	Client string // LAN client IP
	Target string // original destination, host:port
	Start  time.Time
	End    time.Time
	Open   bool
	Up     int64
	Down   int64
	m      *meter
}

type devMon struct {
	IP       string
	Up       int64
	Down     int64
	RateUp   int64
	RateDown int64
	LastUp   int64
	LastDown int64
	Conns    int
	Last     time.Time
}

type sample struct {
	T    int64 `json:"t"`
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type monitor struct {
	mu        sync.Mutex
	flows     []*flowStat
	active    map[*flowStat]struct{}
	devs      map[string]*devMon
	samples   []sample
	names     map[string]string
	hosts     map[string]string // ip -> hostname (from DHCP)
	macs      map[string]string // ip -> MAC
	totalUp   int64
	totalDown int64
	rateUp    int64
	rateDown  int64
	seq       uint64
	lastDev   time.Time
	graphOn   bool
	flowsOn   bool
	once      sync.Once
}

func newMonitor(graphOn, flowsOn bool) *monitor {
	return &monitor{
		active:  map[*flowStat]struct{}{},
		devs:    map[string]*devMon{},
		names:   map[string]string{},
		hosts:   map[string]string{},
		macs:    map[string]string{},
		graphOn: graphOn,
		flowsOn: flowsOn,
	}
}

func (m *monitor) setGraph(on bool) {
	m.mu.Lock()
	m.graphOn = on
	if !on {
		m.samples = nil
	}
	m.mu.Unlock()
}

func (m *monitor) setFlows(on bool) {
	m.mu.Lock()
	m.flowsOn = on
	if !on {
		m.flows = nil
		m.names = map[string]string{}
	}
	m.mu.Unlock()
}

// run starts the sampling loop (once per process).
func (m *monitor) run() {
	m.once.Do(func() {
		t := time.NewTicker(monInterval)
		for range t.C {
			m.tick()
		}
	})
}

func clientIP(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return h
}

// begin registers a new proxied connection.
func (m *monitor) begin(client, target string) *flowStat {
	f := &flowStat{Client: client, Target: target, Start: time.Now(), Open: true, m: &meter{}}
	m.mu.Lock()
	m.seq++
	f.ID = m.seq
	if m.flowsOn {
		m.flows = append(m.flows, f)
	}
	m.active[f] = struct{}{}
	if d := m.devs[client]; d != nil {
		d.Conns++
		d.Last = time.Now()
	} else {
		m.devs[client] = &devMon{IP: client, Conns: 1, Last: time.Now()}
	}
	m.pruneLocked()
	m.mu.Unlock()
	return f
}

// finish closes a flow and accounts its last bytes.
func (m *monitor) finish(f *flowStat) {
	if f == nil {
		return
	}
	m.mu.Lock()
	m.accountLocked(f)
	delete(m.active, f)
	if d := m.devs[f.Client]; d != nil && d.Conns > 0 {
		d.Conns--
	}
	f.Open = false
	f.End = time.Now()
	m.mu.Unlock()
}

func (m *monitor) pruneLocked() {
	if len(m.flows) <= monMaxFlows {
		return
	}
	keep := m.flows[:0]
	drop := len(m.flows) - monMaxFlows
	for _, f := range m.flows {
		if drop > 0 && !f.Open {
			drop--
			continue
		}
		keep = append(keep, f)
	}
	m.flows = keep
}

// accountLocked moves the meter delta into the flow, its device and the totals.
func (m *monitor) accountLocked(f *flowStat) {
	if f == nil || f.m == nil {
		return
	}
	up := f.m.up.Load()
	down := f.m.down.Load()
	du, dd := up-f.Up, down-f.Down
	if du < 0 {
		du = 0
	}
	if dd < 0 {
		dd = 0
	}
	f.Up, f.Down = up, down
	m.totalUp += du
	m.totalDown += dd
	d := m.devs[f.Client]
	if d == nil {
		d = &devMon{IP: f.Client}
		m.devs[f.Client] = d
	}
	d.Up += du
	d.Down += dd
	d.RateUp += du
	d.RateDown += dd
	if !f.End.IsZero() || !f.Open {
		d.Last = f.End
	} else {
		d.Last = time.Now()
	}
}

func (m *monitor) tick() {
	// lanDevices shells out to `ip neigh`; never hold m.mu while doing it,
	// otherwise begin/finish/handleMonitor block for the whole call.
	m.mu.Lock()
	refresh := time.Since(m.lastDev) > 15*time.Second
	if refresh {
		m.lastDev = time.Now()
	}
	m.mu.Unlock()
	var devs []deviceInfo
	if refresh {
		devs = lanDevices()
	}

	m.mu.Lock()
	for f := range m.active {
		m.accountLocked(f)
	}
	var up, down int64
	for _, d := range m.devs {
		up += d.RateUp
		down += d.RateDown
		d.LastUp, d.LastDown = d.RateUp/2, d.RateDown/2 // bytes per second
		d.RateUp, d.RateDown = 0, 0
	}
	m.rateUp, m.rateDown = up/2, down/2 // bytes per second
	if m.graphOn {
		m.samples = append(m.samples, sample{T: time.Now().Unix(), Up: m.rateUp, Down: m.rateDown})
		if len(m.samples) > monSamples {
			m.samples = m.samples[len(m.samples)-monSamples:]
		}
	}
	if refresh {
		m.hosts = map[string]string{}
		m.macs = map[string]string{}
		for _, d := range devs {
			m.hosts[d.IP] = d.Host
			m.macs[d.IP] = d.MAC
		}
	}
	m.mu.Unlock()
}

// noteNames remembers IP -> domain from DNS answers so flows show a name.
func (m *monitor) noteNames(name string, ips []net.IP) {
	if len(ips) == 0 {
		return
	}
	m.mu.Lock()
	if !m.flowsOn {
		m.mu.Unlock()
		return
	}
	if len(m.names) > monMaxNames {
		m.names = map[string]string{}
	}
	for _, ip := range ips {
		m.names[ip.String()] = name
	}
	m.mu.Unlock()
}

type monFlow struct {
	ID     uint64 `json:"id"`
	Device string `json:"device"`
	Host   string `json:"host"`
	Target string `json:"target"`
	Name   string `json:"name"`
	Up     int64  `json:"up"`
	Down   int64  `json:"down"`
	Age    int64  `json:"age"`
	Open   bool   `json:"open"`
	MAC    string `json:"mac"`
	When   int64  `json:"when"`
}

type monDev struct {
	IP       string `json:"ip"`
	Host     string `json:"host"`
	MAC      string `json:"mac"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	RateUp   int64  `json:"rate_up"`
	RateDown int64  `json:"rate_down"`
	Conns    int    `json:"conns"`
}

// handleMonitor returns the traffic picture: graph series, per-device totals
// and the recent proxied flows.
func (a *app) handleMonitor(w http.ResponseWriter, r *http.Request) {
	m := a.mon
	if m == nil {
		jsonOut(w, map[string]any{"mode": a.mode, "mon_graph": false, "mon_flows": false, "series": []sample{}, "devices": []monDev{}, "flows": []monFlow{}})
		return
	}
	m.mu.Lock()
	out := map[string]any{
		"mode":      a.mode,
		"mon_graph": m.graphOn,
		"mon_flows": m.flowsOn,
		"total":     map[string]int64{"up": m.totalUp, "down": m.totalDown},
		"rate":      map[string]int64{"up": m.rateUp, "down": m.rateDown},
		"series":    append([]sample{}, m.samples...),
		"devices":   []monDev{},
		"flows":     []monFlow{},
		"conns":     len(m.active),
	}
	devs := make([]monDev, 0, len(m.devs))
	for _, d := range m.devs {
		devs = append(devs, monDev{
			IP: d.IP, Host: m.hosts[d.IP], MAC: m.macs[d.IP],
			Up: d.Up, Down: d.Down, RateUp: d.LastUp, RateDown: d.LastDown, Conns: d.Conns,
		})
	}
	out["devices"] = devs

	flows := make([]monFlow, 0, len(m.flows))
	for _, f := range m.flows {
		host, _, err := net.SplitHostPort(f.Target)
		if err != nil {
			host = f.Target
		}
		end := f.End
		if end.IsZero() {
			end = time.Now()
		}
		flows = append(flows, monFlow{
			ID: f.ID, Device: f.Client, Host: m.hosts[f.Client], Target: f.Target,
			Name: m.names[host], Up: f.Up, Down: f.Down,
			Age: int64(end.Sub(f.Start).Seconds()), Open: f.Open, MAC: m.macs[f.Client],
			When: f.Start.Unix(),
		})
	}
	m.mu.Unlock()

	sort.Slice(devs, func(i, j int) bool { return devs[i].Down+devs[i].Up > devs[j].Down+devs[j].Up })
	sort.Slice(flows, func(i, j int) bool {
		if flows[i].Open != flows[j].Open {
			return flows[i].Open
		}
		return flows[i].ID > flows[j].ID
	})
	out["devices"] = devs
	out["flows"] = flows
	jsonOut(w, out)
}
