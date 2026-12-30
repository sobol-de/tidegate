package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Live-Ansicht: Der Kernel schickt Kopien der protokollierten Pakete über NFLOG.
const nflogGroup = 5

type Event struct {
	Time   int64  `json:"time"`
	Rule   string `json:"rule"` // leer: keine Regel passte
	Action string `json:"action"`
	In     string `json:"in"`
	Out    string `json:"out"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	Count  int    `json:"count"`
}

type live struct {
	mu sync.Mutex
	ev []Event // älteste zuerst
}

func (l *live) add(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Wiederholungen zusammenfassen, sonst verdrängt ein Gerät alles andere.
	for i := len(l.ev) - 1; i >= 0 && i >= len(l.ev)-50; i-- {
		o := l.ev[i]
		if o.Rule == e.Rule && o.Action == e.Action && o.In == e.In && o.Out == e.Out && o.Src == e.Src && o.Dst == e.Dst && o.Proto == e.Proto && o.Port == e.Port {
			e.Count += o.Count
			l.ev = append(l.ev[:i], l.ev[i+1:]...)
			break
		}
	}
	l.ev = append(l.ev, e)
	if len(l.ev) > 300 {
		l.ev = append([]Event{}, l.ev[len(l.ev)-300:]...)
	}
}

func (l *live) list() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, 0, len(l.ev))
	for i := len(l.ev) - 1; i >= 0; i-- {
		out = append(out, l.ev[i])
	}
	return out
}

func (l *live) run() {
	for {
		if err := l.listen(); err != nil {
			log.Printf("Live-Ansicht: %v", err)
		}
		time.Sleep(10 * time.Second)
	}
}

func nlConfig(attr uint16, val []byte) []byte {
	n := 16 + 4 + 4 + len(val)
	b := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], 4<<8|1) // NFNL_SUBSYS_ULOG, NFULNL_MSG_CONFIG
	binary.NativeEndian.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	binary.BigEndian.PutUint16(b[18:], nflogGroup)
	binary.NativeEndian.PutUint16(b[20:], uint16(4+len(val)))
	binary.NativeEndian.PutUint16(b[22:], attr)
	copy(b[24:], val)
	return b
}

func (l *live) listen() error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	// 1: Gruppe abonnieren. 2: 128 Bytes je Paket kopieren, das reicht für die Header.
	for _, m := range [][]byte{nlConfig(1, []byte{1}), nlConfig(2, []byte{0, 0, 0, 128, 2, 0})} {
		if err := syscall.Sendto(fd, m, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return err
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		if n >= 20 && binary.NativeEndian.Uint16(buf[4:]) == syscall.NLMSG_ERROR {
			if e := int32(binary.NativeEndian.Uint32(buf[16:])); e != 0 {
				return fmt.Errorf("NFLOG: %w", syscall.Errno(-e))
			}
		}
	}
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err == syscall.EINTR || err == syscall.ENOBUFS { // zu viele Pakete: einige fehlen, weiter
			continue
		}
		if err != nil {
			return err
		}
		for b := buf[:n]; len(b) >= 16; {
			size := int(binary.NativeEndian.Uint32(b))
			if size < 16 || size > len(b) {
				break
			}
			if binary.NativeEndian.Uint16(b[4:]) == 4<<8 && size >= 20 {
				if e, ok := parseNFLOG(b[20:size], ifName); ok {
					e.Time, e.Count = time.Now().Unix(), 1
					l.add(e)
				}
			}
			b = b[min((size+3)&^3, len(b)):]
		}
	}
}

func ifName(i uint32) string {
	if d, err := net.InterfaceByIndex(int(i)); err == nil {
		return d.Name
	}
	return ""
}

func parseNFLOG(b []byte, name func(uint32) string) (e Event, ok bool) {
	var pkt []byte
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		v := b[4:n]
		switch binary.NativeEndian.Uint16(b[2:]) & 0x3fff {
		case 4:
			if len(v) >= 4 {
				e.In = name(binary.BigEndian.Uint32(v))
			}
		case 5:
			if len(v) >= 4 {
				e.Out = name(binary.BigEndian.Uint32(v))
			}
		case 9:
			pkt = v
		case 10: // Präfix "aktion:regel"
			e.Action, e.Rule, _ = strings.Cut(strings.TrimRight(string(v), "\x00"), ":")
		}
		b = b[min((n+3)&^3, len(b)):]
	}
	var proto byte
	var rest []byte
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		h := int(pkt[0]&15) * 4
		if h < 20 || h > len(pkt) {
			return e, false
		}
		proto, rest = pkt[9], pkt[h:]
		e.Src, e.Dst = netip.AddrFrom4([4]byte(pkt[12:16])).String(), netip.AddrFrom4([4]byte(pkt[16:20])).String()
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		proto, rest = pkt[6], pkt[40:]
		e.Src, e.Dst = netip.AddrFrom16([16]byte(pkt[8:24])).String(), netip.AddrFrom16([16]byte(pkt[24:40])).String()
	default:
		return e, false
	}
	switch proto {
	case 6, 17:
		e.Proto = map[byte]string{6: "tcp", 17: "udp"}[proto]
		if len(rest) >= 4 {
			e.Port = int(binary.BigEndian.Uint16(rest[2:]))
		}
	case 1, 58:
		e.Proto = "icmp"
	default:
		e.Proto = fmt.Sprintf("Protokoll %d", proto)
	}
	return e, true
}
