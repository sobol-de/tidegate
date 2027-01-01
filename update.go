package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Updates sind mit "ssh-keygen -Y sign" unterschrieben. Vertraut wird nur
// mitgelieferten und an der Konsole eingetragenen Schlüsseln (tidegate trust).
//
// Der Kern prüft und legt das Update ab. Eingespielt wird es von
// tidegate-update.service, der die Unterschrift noch einmal selbst prüft.
const (
	updateMax   = 90 << 20 // base64 im Upload
	sigNS       = "tidegate-update"
	sigIdentity = "tidegate-release"
)

func (s *Server) stateDir() string { return stateDir(s.dir) }

func stateDir(dir string) string {
	if dir == defaultDir {
		return "/var/lib/tidegate"
	}
	return filepath.Join(dir, "state")
}

func signersPath(dir string) string { return filepath.Join(dir, "update-signers") }

func verifySig(dir string, archive []byte, sigPath string) error {
	if _, err := os.Stat(signersPath(dir)); err != nil {
		return errors.New("es ist noch kein Update-Schlüssel hinterlegt (tidegate trust)")
	}
	if _, err := run(string(archive), "ssh-keygen", "-Y", "verify", "-f", signersPath(dir), "-I", sigIdentity, "-n", sigNS, "-s", sigPath); err != nil {
		return errors.New("die Unterschrift passt nicht zu diesem Update oder zum hinterlegten Schlüssel")
	}
	return nil
}

// archiveVersion liest die Versionsdatei aus dem Archiv, ohne etwas zu entpacken.
func archiveVersion(b []byte) (string, error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return "", errors.New("das ist kein Tidegate-Archiv")
	}
	t := tar.NewReader(io.LimitReader(z, 500<<20))
	for {
		h, err := t.Next()
		if err != nil {
			return "", errors.New("im Archiv fehlt die Versionsangabe")
		}
		if h.Name == "tidegate/VERSION" {
			v, err := io.ReadAll(io.LimitReader(t, 32))
			return strings.TrimSpace(string(v)), err
		}
	}
}

// newer vergleicht Versionen wie 0.8.0. Ältere werden abgelehnt, damit niemand
// eine echte, aber fehlerhafte alte Version unterschiebt.
func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	if len(x) != 3 || len(y) != 3 {
		return false
	}
	for i := range x {
		m, e1 := strconv.ParseUint(x[i], 10, 32)
		n, e2 := strconv.ParseUint(y[i], 10, 32)
		if e1 != nil || e2 != nil {
			return false
		}
		if m != n {
			return m > n
		}
	}
	return false
}

// updateMark legt update.sh an, solange es arbeitet.
const updateMark = "/run/tidegate-update.running"

func stageUpdate(dir string, archive, sig []byte) (string, error) {
	d := filepath.Join(stateDir(dir), "update")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	for _, p := range []string{filepath.Join(d, "ready"), updateMark} {
		if _, err := os.Stat(p); err == nil {
			return "", errors.New("es läuft schon ein Update")
		}
	}
	sp := filepath.Join(d, "update.tar.gz.sig")
	if err := writeAtomic(sp, sig); err != nil {
		return "", err
	}
	if err := verifySig(dir, archive, sp); err != nil {
		return "", err
	}
	v, err := archiveVersion(archive)
	if err != nil {
		return "", err
	}
	if !newer(v, version) {
		return "", fmt.Errorf("Version %s ist nicht neuer als die installierte %s", v, version)
	}
	if err := writeAtomic(filepath.Join(d, "update.tar.gz"), archive); err != nil {
		return "", err
	}
	os.Remove(filepath.Join(d, "result.json"))
	// Auf diese Datei wartet tidegate-update.path.
	return v, writeAtomic(filepath.Join(d, "ready"), []byte(v+"\n"))
}

type UpdateState struct {
	Mode    string          `json:"mode"`    // console: Schlüssel fehlt, container, ready
	Running string          `json:"running"` // Version, die gerade eingespielt wird
	Result  json.RawMessage `json:"result,omitempty"`
}

func updateState(dir string) (u UpdateState) {
	d := filepath.Join(stateDir(dir), "update")
	u.Mode = "ready"
	if os.Getenv("TIDEGATE_CONTAINER") != "" {
		u.Mode = "container"
	} else if _, err := os.Stat(signersPath(dir)); err != nil {
		u.Mode = "console"
	}
	for _, p := range []string{filepath.Join(d, "ready"), updateMark} {
		if b, err := os.ReadFile(p); err == nil {
			u.Running = strings.TrimSpace(string(b))
		}
	}
	if b, err := os.ReadFile(filepath.Join(d, "result.json")); err == nil && json.Valid(b) {
		u.Result = b
	}
	return
}

// updating lehnt Änderungen ab, während ein Update läuft. Kommt dabei die alte Version zurück,
// bringt sie ihre Konfiguration mit, und die Änderung wäre verloren.
func (s *Server) updating(w http.ResponseWriter) bool {
	if updateState(s.dir).Running == "" {
		return false
	}
	fail(w, 409, errors.New("Gerade läuft ein Update. Versuche es danach noch einmal"))
	return true
}

func (s *Server) mayUpdate(w http.ResponseWriter) bool {
	if updateState(s.dir).Mode != "ready" {
		fail(w, 409, errors.New("Updates über die Oberfläche sind hier nicht eingerichtet"))
		return false
	}
	if _, left := s.m.State(); left > 0 {
		fail(w, 409, errPending)
		return false
	}
	return true
}

func (s *Server) updateRoutes(mux *http.ServeMux) {
	s.releaseRoutes(mux)
	mux.HandleFunc("POST /api/update", s.authFresh(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Archive, Signature []byte }
		// Erst alles lesen: Bricht der Server den Upload ab, sieht der Browser keine Meldung.
		if !readJSON(w, r, updateMax, &in) {
			return
		}
		s.stageMu.Lock()
		defer s.stageMu.Unlock()
		if !s.mayUpdate(w) {
			return
		}
		v, err := stageUpdate(s.dir, in.Archive, in.Signature)
		if err != nil {
			s.audit(u, "Update abgelehnt: "+err.Error())
			fail(w, 400, err)
			return
		}
		s.audit(u, "Update auf Version "+v+" gestartet")
		reply(w, 200, map[string]string{"version": v})
	}))
}

// checkHealth fragt die eigene Oberfläche und damit beide Prozesse.
func checkHealth(c *http.Client) error {
	r, err := c.Get(fmt.Sprintf("https://127.0.0.1:%d/api/ping", webPort))
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("Tidegate antwortet mit %s", r.Status)
	}
	return nil
}

func waitHealth(c *http.Client, d time.Duration) (err error) {
	for end := time.Now().Add(d); ; time.Sleep(time.Second) {
		if err = checkHealth(c); err == nil || time.Now().After(end) {
			return
		}
	}
}
