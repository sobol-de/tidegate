package main

import (
	"os"
	"strings"
	"testing"
)

// Mit QR_OUT=datei schreibt der Test Codes heraus, die ein fremder Leser prüfen kann.
func TestQR(t *testing.T) {
	var b strings.Builder
	for _, n := range []int{5, 30, 100, 150, 220, 270, 330, 420, 500, 640, 800, 858} {
		m, err := qrEncode(strings.Repeat("Tidegate+/=0", 80)[:n])
		if err != nil {
			t.Fatal(n, err)
		}
		if len(m) != len(m[0]) || (len(m)-17)%4 != 0 {
			t.Fatal("falsche Größe", len(m))
		}
		b.WriteString(strings.Join(m, "\n") + "\n\n")
	}
	if _, err := qrEncode(strings.Repeat("x", 859)); err == nil {
		t.Fatal("zu langer Text akzeptiert")
	}
	if p := os.Getenv("QR_OUT"); p != "" {
		os.WriteFile(p, []byte(b.String()), 0o600)
	}
}
