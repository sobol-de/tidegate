package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Schlüssel, die zu einem Backup gehören. Das Passwort der Oberfläche gehört nicht dazu.
var keyFiles = []string{"wg.key", "openvpn/ca.key", "openvpn/ca.crt", "openvpn/tls-crypt.key", "openvpn/server.key", "openvpn/server.crt", clientsFile, notifyFile}

type backupFile struct {
	Tidegate int    `json:"tidegate,omitempty"`
	Heimwall int    `json:"heimwall,omitempty"` // Backups bis 0.8, als das Projekt noch so hieß
	Salt     []byte `json:"salt"`
	Iter     int    `json:"iter"`
	Nonce    []byte `json:"nonce"`
	Data     []byte `json:"data"`
}

func readKeys(dir string) map[string][]byte {
	out := map[string][]byte{}
	for _, n := range keyFiles {
		if b, err := os.ReadFile(filepath.Join(dir, n)); err == nil {
			out[n] = b
		}
	}
	return out
}

// writeKeys ersetzt alle Schlüssel. Fehlende werden gelöscht, damit nichts gemischt wird.
func writeKeys(dir string, k map[string][]byte) error {
	if err := os.MkdirAll(filepath.Join(dir, "openvpn"), 0o700); err != nil {
		return err
	}
	for _, n := range keyFiles {
		p := filepath.Join(dir, n)
		if b, ok := k[n]; ok {
			if err := writeAtomic(p, b); err != nil {
				return err
			}
		} else if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func gcm(pw string, salt []byte, iter int) (cipher.AEAD, error) {
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func makeBackup(dir string, c *Config, pw string) (*backupFile, error) {
	if len(pw) < 12 {
		return nil, errors.New("das Backup-Passwort braucht mindestens 12 Zeichen")
	}
	cb, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	files := readKeys(dir)
	files["config.json"] = cb
	plain, err := json.Marshal(files)
	if err != nil {
		return nil, err
	}
	f := &backupFile{Tidegate: 1, Salt: make([]byte, 16), Iter: pbkdfIter, Nonce: make([]byte, 12)}
	rand.Read(f.Salt)
	rand.Read(f.Nonce)
	a, err := gcm(pw, f.Salt, f.Iter)
	if err != nil {
		return nil, err
	}
	f.Data = a.Seal(nil, f.Nonce, plain, nil)
	return f, nil
}

func openBackup(f backupFile, pw string) (*Config, map[string][]byte, error) {
	if f.Tidegate+f.Heimwall != 1 || len(f.Nonce) != 12 || len(f.Salt) < 8 || f.Iter < 100_000 || f.Iter > 5_000_000 {
		return nil, nil, errors.New("das ist kein Tidegate-Backup")
	}
	a, err := gcm(pw, f.Salt, f.Iter)
	if err != nil {
		return nil, nil, err
	}
	plain, err := a.Open(nil, f.Nonce, f.Data, nil)
	if err != nil {
		return nil, nil, errors.New("falsches Backup-Passwort oder beschädigte Datei")
	}
	files := map[string][]byte{}
	if err := json.Unmarshal(plain, &files); err != nil {
		return nil, nil, err
	}
	if b, ok := files[clientsFile]; ok {
		if _, err := parseClients(b); err != nil {
			return nil, nil, err
		}
	}
	if b, ok := files[notifyFile]; ok {
		if _, err := parseNotify(b); err != nil {
			return nil, nil, err
		}
	}
	c, err := parseConfig(bytes.NewReader(files["config.json"]))
	delete(files, "config.json")
	return c, files, err
}

// Bis zur Bestätigung liegen die alten Schlüssel in dieser Datei. So kommen sie
// beim Zurückrollen und auch nach einem Absturz wieder.
func undoPath(dir string) string { return filepath.Join(dir, "keys-undo.json") }

func stageKeys(dir string, k map[string][]byte) error {
	b, err := json.Marshal(readKeys(dir))
	if err != nil {
		return err
	}
	if err := writeAtomic(undoPath(dir), b); err != nil {
		return err
	}
	return writeKeys(dir, k)
}

func undoKeys(dir string) error {
	b, err := os.ReadFile(undoPath(dir))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	k := map[string][]byte{}
	if err := json.Unmarshal(b, &k); err != nil {
		return err
	}
	keepClients(dir, k) // Sperren von OpenVPN-Zertifikaten rollen nie zurück
	if err := writeKeys(dir, k); err != nil {
		return err
	}
	return os.Remove(undoPath(dir))
}

const historyMax = 30

var reHistory = regexp.MustCompile(`^\d{8}-\d{6}(-\d{3})?\.json$`)

// addHistory hebt jede bestätigte Konfiguration auf, die letzten 30 bleiben.
func addHistory(dir string, c *Config) error {
	d := filepath.Join(dir, "history")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if err := c.save(filepath.Join(d, strings.Replace(time.Now().Format("20060102-150405.000"), ".", "-", 1)+".json")); err != nil {
		return err
	}
	l := listHistory(dir)
	for _, n := range l[min(len(l), historyMax):] {
		os.Remove(filepath.Join(d, n))
	}
	return nil
}

func listHistory(dir string) []string { // neueste zuerst
	out := []string{}
	f, _ := os.ReadDir(filepath.Join(dir, "history"))
	for _, e := range f {
		if reHistory.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

func (s *Server) backupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/backup", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Password, Login, Code string }
		if !readJSON(w, r, 4096, &in) {
			return
		}
		// Ein Backup enthält alle Schlüssel. Eine offene Sitzung allein reicht dafür nicht.
		if _, st, err := s.verify(u, in.Login, in.Code); err != nil {
			fail(w, st, err)
			return
		}
		c, left := s.m.State()
		if left > 0 {
			fail(w, 409, errPending)
			return
		}
		f, err := makeBackup(s.dir, c, in.Password)
		if err != nil {
			fail(w, 400, err)
			return
		}
		s.audit(u, "Backup heruntergeladen")
		reply(w, 200, f)
	}))
	mux.HandleFunc("POST /api/restore", s.authFresh(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct {
			Password string
			File     backupFile
		}
		if !readJSON(w, r, 8<<20, &in) {
			return
		}
		if s.updating(w) {
			return
		}
		c, keys, err := openBackup(in.File, in.Password)
		if err == nil {
			err = s.m.Restore(c, keys, u)
		}
		s.result(w, err)
	}))
	mux.HandleFunc("GET /api/history/{name}", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		n := r.PathValue("name")
		if !reHistory.MatchString(n) {
			fail(w, 404, errors.New("diese Version gibt es nicht"))
			return
		}
		c, err := loadConfig(filepath.Join(s.dir, "history", n))
		if err != nil {
			fail(w, 404, err)
			return
		}
		reply(w, 200, c.redacted())
	}))
}
