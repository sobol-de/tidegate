package main

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const version = "1.2.0"

const fineStep = 10 // Sekunden

type sample struct {
	Time    int64                 `json:"time"`
	Rates   map[string][2]float64 `json:"rates"`   // Bit/s je Schnittstelle: empfangen, gesendet
	Blocked uint64                `json:"blocked"` // verworfene Pakete in diesem Schritt
}

type SysInfo struct {
	CPU       float64 `json:"cpu"` // Prozent
	MemUsed   uint64  `json:"memUsed"`
	MemTotal  uint64  `json:"memTotal"`
	DiskUsed  uint64  `json:"diskUsed"`
	DiskTotal uint64  `json:"diskTotal"`
	Uptime    int64   `json:"uptime"` // Sekunden
	Version   string  `json:"version"`
}

type metrics struct {
	mu     sync.Mutex
	hist   [4][]sample // je Stufe, siehe history.go
	sys    SysInfo
	dir    string
	saveMu sync.Mutex
	saved  [4]int64
}

// average fasst feine Schritte zu einem groben zusammen.
func average(l []sample) sample {
	out := sample{Time: l[len(l)-1].Time, Rates: map[string][2]float64{}}
	for _, s := range l {
		out.Blocked += s.Blocked
		for n, r := range s.Rates {
			o := out.Rates[n]
			out.Rates[n] = [2]float64{o[0] + r[0]/float64(len(l)), o[1] + r[1]/float64(len(l))}
		}
	}
	return out
}

func (m *metrics) run(blocked func() uint64) {
	last := map[string][2]uint64{}
	var lastBlocked, busy, total uint64
	lastTime := time.Now()
	seen := false
	for {
		now := time.Now()
		dt := now.Sub(lastTime).Seconds()
		s := sample{Time: now.Unix(), Rates: map[string][2]float64{}}
		cur := map[string][2]uint64{}
		for _, i := range listInterfaces() {
			c := [2]uint64{i.Received, i.Sent}
			cur[i.Name] = c
			if o, ok := last[i.Name]; ok && c[0] >= o[0] && c[1] >= o[1] && dt > 0 {
				s.Rates[i.Name] = [2]float64{float64(c[0]-o[0]) * 8 / dt, float64(c[1]-o[1]) * 8 / dt}
			}
		}
		b := blocked()
		if seen {
			s.Blocked = b // Zähler beginnt nach dem Laden neuer Regeln bei null
			if b >= lastBlocked {
				s.Blocked = b - lastBlocked
			}
		}
		b2, t2 := cpuTimes()
		m.mu.Lock()
		if t2 > total && total > 0 {
			m.sys.CPU = float64(b2-busy) * 100 / float64(t2-total)
		}
		if seen {
			m.add(s)
		}
		m.mu.Unlock()
		last, lastTime, lastBlocked, busy, total, seen = cur, now, b, b2, t2, true
		m.save(false)
		time.Sleep(fineStep * time.Second)
	}
}

func cpuTimes() (busy, total uint64) {
	b, _ := os.ReadFile("/proc/stat")
	l, _, _ := strings.Cut(string(b), "\n")
	for i, f := range strings.Fields(l) {
		if i == 0 || i > 8 {
			continue
		}
		v, _ := strconv.ParseUint(f, 10, 64)
		total += v
		if i != 4 && i != 5 { // idle, iowait
			busy += v
		}
	}
	return
}

func (m *metrics) system() SysInfo {
	m.mu.Lock()
	s := m.sys
	m.mu.Unlock()
	s.Version = version
	b, _ := os.ReadFile("/proc/meminfo")
	var avail uint64
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 {
			v, _ := strconv.ParseUint(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				s.MemTotal = v * 1024
			case "MemAvailable:":
				avail = v * 1024
			}
		}
	}
	s.MemUsed = s.MemTotal - min(avail, s.MemTotal)
	var fs syscall.Statfs_t
	if syscall.Statfs("/", &fs) == nil {
		s.DiskTotal = fs.Blocks * uint64(fs.Bsize)
		s.DiskUsed = s.DiskTotal - fs.Bfree*uint64(fs.Bsize)
	}
	b, _ = os.ReadFile("/proc/uptime")
	if f := strings.Fields(string(b)); len(f) > 0 {
		v, _ := strconv.ParseFloat(f[0], 64)
		s.Uptime = int64(v)
	}
	return s
}

type ServiceState struct {
	Name string `json:"name"`
	On   bool   `json:"on"`
	OK   bool   `json:"ok"`
}

func (l *linux) Health(c *Config) []ServiceState {
	_, wg0 := ifalias(wgIface)
	_, wg1 := ifalias(siteIface)
	_, sec := ifalias(ipsecIface)
	wgSites, ipsec := len(c.activeSites("wireguard")) > 0, len(c.activeSites("ipsec")) > 0
	if ipsec && sec {
		_, err := run("", "swanctl", "--stats")
		sec = err == nil
	}
	up := false
	for _, u := range l.wan.status() {
		up = up || u.Up && u.Gateway != ""
	}
	return []ServiceState{
		{"DHCP und DNS", len(c.Services) > 0, l.dns.running()},
		{"DNS-Blocklisten", c.DNS.Block, l.Block().Domains > 0},
		{"WireGuard", c.WireGuard.Enabled, wg0},
		{"OpenVPN", c.OpenVPN.Enabled, l.ovpn.running()},
		{"Standorte (WireGuard)", wgSites, wg1},
		{"Standorte (IPsec)", ipsec, sec},
		{"SD-WAN", c.SDWAN.Enabled, up},
		{"Internet", c.outerLinks(), l.links.online()},
	}
}

func (d *child) running() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cmd == nil {
		return false
	}
	select {
	case <-d.done:
		return false
	default:
		return true
	}
}
