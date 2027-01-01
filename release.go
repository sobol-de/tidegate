package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Veröffentlichte Versionen liegen auf GitHub. Gesucht wird nur auf Knopfdruck.
// GitHub ist dabei nur der Transportweg: Ob ein Archiv echt ist, entscheidet die Unterschrift.
var (
	releaseAPI  = "https://api.github.com/repos/sobol-de/tidegate/releases/latest"
	releaseBase = "https://github.com/sobol-de/tidegate/releases"
)

// Schlüssel, denen eine neue Installation vertraut.
//
//go:embed keys/*.pub
var projectKeys embed.FS

var reTag = regexp.MustCompile(`^v([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})$`)

func seenPath(dir string) string { return filepath.Join(dir, "update-signers.seen") }

// trustProject hinterlegt die mitgelieferten Schlüssel, jeden nur ein einziges Mal.
// Wer einen entfernt, bekommt ihn mit dem nächsten Update nicht wieder.
func trustProject(dir string) error {
	b, err := os.ReadFile(seenPath(dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	seen := string(b)
	files, err := projectKeys.ReadDir("keys")
	if err != nil {
		return err
	}
	for _, f := range files {
		k, err := projectKeys.ReadFile("keys/" + f.Name())
		if err != nil {
			return err
		}
		s, err := parsePub(string(k))
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
		if strings.Contains(seen, s.print+"\n") {
			continue
		}
		if err := addSigner(dir, string(k)); err != nil {
			return err
		}
		seen += s.print + "\n"
	}
	return writeAtomic(seenPath(dir), []byte(seen))
}

type Release struct {
	Version string `json:"version"`
	Notes   string `json:"notes"`
	Newer   bool   `json:"newer"`
}

var releaseClient = &http.Client{Timeout: 70 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if len(via) > 5 || r.URL.Scheme != via[0].URL.Scheme {
		return errors.New("unerwartete Weiterleitung")
	}
	return nil
}}

func fetch(url string, limit int64) ([]byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Tidegate")
	r, err := releaseClient.Do(req)
	if err != nil {
		return nil, errors.New("GitHub ist nicht erreichbar. Hat die Firewall selbst Internet und DNS?")
	}
	defer r.Body.Close()
	switch r.StatusCode {
	case 200:
	case 404:
		return nil, errors.New("auf GitHub ist noch keine Version veröffentlicht")
	case 403, 429:
		return nil, errors.New("GitHub nimmt gerade keine weiteren Anfragen an, bitte in einer Stunde noch einmal versuchen")
	default:
		return nil, fmt.Errorf("GitHub antwortet mit %s", r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, errors.New("die Verbindung zu GitHub ist abgebrochen")
	}
	if int64(len(b)) > limit {
		return nil, errors.New("die Datei von GitHub ist zu groß")
	}
	return b, nil
}

func latestRelease() (rel Release, err error) {
	b, err := fetch(releaseAPI, 2<<20)
	if err != nil {
		return rel, err
	}
	var in struct {
		Tag  string `json:"tag_name"`
		Body string `json:"body"`
	}
	m := []string(nil)
	if json.Unmarshal(b, &in) == nil {
		m = reTag.FindStringSubmatch(in.Tag)
	}
	if m == nil {
		return rel, errors.New("die Antwort von GitHub ist unverständlich")
	}
	if r := []rune(in.Body); len(r) > 4000 {
		in.Body = string(r[:4000]) + " …"
	}
	return Release{m[1], strings.TrimSpace(in.Body), newer(m[1], version)}, nil
}

// installRelease lädt genau die Version, die vorher angezeigt wurde.
func installRelease(dir, v string) error {
	if !reTag.MatchString("v" + v) {
		return errors.New("ungültige Version")
	}
	base := releaseBase + "/download/v" + v + "/tidegate.tar.gz"
	sig, err := fetch(base+".sig", 16<<10)
	if err != nil {
		return err
	}
	archive, err := fetch(base, 60<<20)
	if err != nil {
		return err
	}
	if got, err := archiveVersion(archive); err != nil {
		return err
	} else if got != v {
		return fmt.Errorf("im Archiv steckt Version %s statt %s", got, v)
	}
	_, err = stageUpdate(dir, archive, sig)
	return err
}

func (s *Server) releaseRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/update/check", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		rel, err := latestRelease()
		if err != nil {
			fail(w, 502, err)
			return
		}
		reply(w, 200, rel)
	}))
	mux.HandleFunc("POST /api/update/install", s.authFresh(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Version string }
		if !readJSON(w, r, 1<<10, &in) {
			return
		}
		if !s.stageMu.TryLock() {
			fail(w, 409, errors.New("es läuft schon ein Update"))
			return
		}
		defer s.stageMu.Unlock()
		if !s.mayUpdate(w) {
			return
		}
		if err := installRelease(s.dir, in.Version); err != nil {
			s.audit(u, "Update abgelehnt: "+err.Error())
			fail(w, 502, err)
			return
		}
		s.audit(u, "Update auf Version "+in.Version+" gestartet")
		reply(w, 200, map[string]string{"version": in.Version})
	}))
}
