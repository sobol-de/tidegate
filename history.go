package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Der Verlauf hat vier Stufen mit fester Länge. Jede gröbere entsteht aus der feineren,
// deshalb ist es egal, ob dazwischen ein Neustart lag.
type tier struct {
	file  string
	step  int64 // Sekunden
	len   int
	every int64 // so oft auf die Platte
}

var tiers = []tier{
	{"fein", 10, 360, 0}, // 1 Stunde, nur beim Beenden
	{"minuten", 60, 1440, 900},
	{"halbstunden", 1800, 1440, 1800}, // 30 Tage
	{"tage", 21600, 1464, 21600},      // 1 Jahr in Schritten von 6 Stunden
}

// Ansichten der Oberfläche: Stufe und Schrittweite
var views = map[string]struct {
	tier       int
	step, span int64
}{
	"1h": {0, 10, 3600}, "24h": {1, 300, 86400}, "7d": {2, 1800, 7 * 86400}, "30d": {2, 7200, 30 * 86400}, "1y": {3, 86400, 366 * 86400},
}

func bucket(t, step int64) int64 { return (t - 1) / step } // ein Wert um Punkt gehört zum Schritt davor

// group fasst Werte zu Schritten zusammen. Nur Schritte nach after und vor until zählen.
func group(l []sample, step, after, until int64) (out []sample) {
	for i := 0; i < len(l); {
		b, j := bucket(l[i].Time, step), i
		for j < len(l) && bucket(l[j].Time, step) == b {
			j++
		}
		if b > after && b < until {
			out = append(out, average(l[i:j]))
		}
		i = j
	}
	return
}

func trim(l []sample, n int) []sample {
	if len(l) > n {
		l = append([]sample{}, l[len(l)-n:]...)
	}
	return l
}

// add nimmt einen feinen Wert auf und schließt fertige Schritte in den gröberen Stufen ab.
func (m *metrics) add(s sample) {
	for i := range tiers {
		// Wurde die Uhr zurückgestellt, würden Werte aus der Zukunft alles Neue blockieren.
		for l := m.hist[i]; len(l) > 0 && l[len(l)-1].Time > s.Time; l = m.hist[i] {
			m.hist[i] = l[:len(l)-1]
		}
	}
	m.hist[0] = trim(append(m.hist[0], s), tiers[0].len)
	for i := 1; i < len(tiers); i++ {
		step, last := tiers[i].step, int64(-1)
		if l := m.hist[i]; len(l) > 0 {
			last = bucket(l[len(l)-1].Time, step)
		}
		if now := bucket(s.Time, step); now > last+1 {
			m.hist[i] = trim(append(m.hist[i], group(m.hist[i-1], step, last, now)...), tiers[i].len)
		}
	}
}

func (m *metrics) list(view string) []sample {
	v, ok := views[view]
	if !ok {
		v = views["1h"]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l, from := m.hist[v.tier], time.Now().Unix()-v.span
	for len(l) > 0 && l[0].Time < from {
		l = l[1:]
	}
	if v.step == tiers[v.tier].step {
		return append([]sample{}, l...)
	}
	return append([]sample{}, group(l, v.step, -1, 1<<62)...)
}

func (m *metrics) path(i int) string { return filepath.Join(m.dir, tiers[i].file+".json.gz") }

func (m *metrics) load() {
	for i := range tiers {
		l, err := readSamples(m.path(i))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("Verlauf: %s ist nicht lesbar und beginnt neu: %v", tiers[i].file, err)
			}
			continue
		}
		m.hist[i] = trim(l, tiers[i].len)
	}
}

func readSamples(p string) (l []sample, err error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(z, 64<<20))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	for i := range l { // average und add verlassen sich darauf
		if i > 0 && l[i].Time < l[i-1].Time {
			return nil, errors.New("falsche Reihenfolge")
		}
	}
	return l, nil
}

// save schreibt fällige Stufen, mit all auch die übrigen.
func (m *metrics) save(all bool) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	now := time.Now().Unix()
	for i, t := range tiers {
		if !all && (t.every == 0 || now-m.saved[i] < t.every) {
			continue
		}
		m.mu.Lock()
		l := append([]sample{}, m.hist[i]...)
		m.mu.Unlock()
		if err := writeSamples(m.path(i), l); err != nil {
			log.Printf("Verlauf: %v", err)
			return
		}
		m.saved[i] = now
	}
}

func writeSamples(p string, l []sample) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(b)
	if err := w.Close(); err != nil {
		return err
	}
	return writeAtomic(p, z.Bytes())
}
