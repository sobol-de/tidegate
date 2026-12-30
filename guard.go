package main

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// guard bremst Rateversuche. Gebremst wird je Adresse, damit ein Gerät
// nicht alle anderen von der Anmeldung aussperren kann.
type guard struct {
	mu    sync.Mutex
	ips   map[string]*attempts
	codes []time.Time // falsche Codes nach richtigem Passwort, über alle Adressen
	slots chan struct{}
}

type attempts struct {
	fails int
	next  time.Time
	last  time.Time
	busy  bool
}

const (
	codeMax    = 10 // falsche Codes je Viertelstunde
	codeWindow = 15 * time.Minute
)

var errBusy = errors.New("gerade laufen zu viele Anmeldungen, bitte gleich noch einmal versuchen")

// enter reserviert eine Prüfung für diese Adresse. done meldet das Ergebnis.
func (g *guard) enter(ip string, now time.Time) (done func(ok bool), err error) {
	g.mu.Lock()
	if g.ips == nil {
		g.ips, g.slots = map[string]*attempts{}, make(chan struct{}, 2)
	}
	for k, a := range g.ips {
		if !a.busy && now.Sub(a.last) > time.Hour {
			delete(g.ips, k)
		}
	}
	a := g.ips[ip]
	if a == nil {
		if len(g.ips) >= 4096 {
			g.mu.Unlock()
			return nil, errBusy
		}
		a = &attempts{}
		g.ips[ip] = a
	}
	if w := a.next.Sub(now); w > 0 {
		g.mu.Unlock()
		return nil, fmt.Errorf("zu viele falsche Versuche, bitte %d Sekunden warten", int(w.Seconds())+1)
	}
	if a.busy {
		g.mu.Unlock()
		return nil, errBusy
	}
	a.busy, a.last = true, now
	g.mu.Unlock()
	leave := func(ok, counted bool) {
		g.mu.Lock()
		defer g.mu.Unlock()
		a.busy, a.last = false, time.Now()
		switch {
		case ok:
			a.fails = 0
		case counted:
			a.fails++
			if n := a.fails - 3; n >= 0 { // 1, 2, 4 … höchstens 30 Sekunden
				a.next = time.Now().Add(min(time.Second<<min(n, 5), 30*time.Second))
			}
		}
	}
	// Die Passwortprüfung kostet Rechenzeit, deshalb höchstens zwei gleichzeitig.
	select {
	case g.slots <- struct{}{}:
	case <-time.After(8 * time.Second):
		leave(false, false)
		return nil, errBusy
	}
	return func(ok bool) { <-g.slots; leave(ok, true) }, nil
}

func (g *guard) codeAllowed(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	keep := g.codes[:0]
	for _, t := range g.codes {
		if now.Sub(t) < codeWindow {
			keep = append(keep, t)
		}
	}
	g.codes = keep
	return len(keep) < codeMax
}

func (g *guard) wrongCode(now time.Time) {
	g.mu.Lock()
	g.codes = append(g.codes, now)
	g.mu.Unlock()
}
