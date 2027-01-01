package main

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const pbkdfIter = 600_000

type authFile struct {
	Salt     []byte `json:"salt"`
	Hash     []byte `json:"hash"`
	Iter     int    `json:"iter"`
	TOTP     []byte `json:"totp,omitempty"`     // Geheimnis des zweiten Faktors
	LastStep int64  `json:"lastStep,omitempty"` // jeder Code gilt nur einmal
}

var reNotName = regexp.MustCompile(`[^A-Za-z0-9.-]`)

var errPassword = errors.New("falsches Passwort")

func readAuth(dir string) (a authFile, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "auth.json"))
	if err == nil {
		err = json.Unmarshal(b, &a)
	}
	if err != nil || len(a.Hash) == 0 {
		return a, errors.New("noch kein Passwort gesetzt (tidegate passwd)")
	}
	return a, nil
}

func (a authFile) save(dir string) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "auth.json"), b)
}

func setPassword(dir, pw string) error {
	if len(pw) < 12 {
		return errors.New("das Passwort braucht mindestens 12 Zeichen")
	}
	a, _ := readAuth(dir) // ein zweiter Faktor bleibt erhalten
	a.Salt, a.Iter = make([]byte, 16), pbkdfIter
	rand.Read(a.Salt)
	var err error
	if a.Hash, err = pbkdf2.Key(sha256.New, pw, a.Salt, a.Iter, 32); err != nil {
		return err
	}
	return a.save(dir)
}

func (a authFile) password(pw string) bool {
	h, err := pbkdf2.Key(sha256.New, pw, a.Salt, a.Iter, 32)
	return err == nil && subtle.ConstantTimeCompare(h, a.Hash) == 1
}

// totp berechnet den Code nach RFC 6238 (SHA-1, 30 Sekunden, 6 Stellen).
func totp(secret []byte, step int64) string {
	m := hmac.New(sha1.New, secret)
	binary.Write(m, binary.BigEndian, step)
	s := m.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1_000_000)
}

// checkTOTP erlaubt eine Abweichung von 30 Sekunden und liefert den benutzten Zeitschritt.
func checkTOTP(secret []byte, code string, last int64, now time.Time) (int64, bool) {
	step := now.Unix() / 30
	for s := step - 1; s <= step+1; s++ {
		if s > last && subtle.ConstantTimeCompare([]byte(totp(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v) != nil {
		fail(w, 400, errors.New("ungültige Anfrage"))
		return false
	}
	return true
}

// verify prüft Passwort und zweiten Faktor.
func (s *Server) verify(ip, pw, code string) (a authFile, status int, err error) {
	done, err := s.guard.enter(ip, time.Now())
	if err != nil {
		return a, 429, err
	}
	good := false
	defer func() { done(good) }()
	if a, err = readAuth(s.dir); err != nil {
		return a, 403, err
	}
	if !a.password(pw) {
		s.audit(ip, "Falsches Passwort")
		s.notify.badLogin(ip)
		return a, 403, errPassword
	}
	if len(a.TOTP) == 0 {
		good = true
		return a, 0, nil
	}
	if code == "" {
		good = true // Das Passwort stimmt, es fehlt nur die zweite Eingabe.
		return a, 403, errors.New("Code aus der Authenticator-App fehlt")
	}
	s.codeMu.Lock()
	defer s.codeMu.Unlock()
	now := time.Now()
	if !s.guard.codeAllowed(now) {
		return a, 429, errors.New("zu viele falsche Codes, bitte 15 Minuten warten. An der Konsole hilft: tidegate 2fa-off")
	}
	if a, err = readAuth(s.dir); err != nil { // Eine gleichzeitige Anmeldung kann den Code verbraucht haben.
		return a, 403, err
	}
	step, ok := checkTOTP(a.TOTP, code, a.LastStep, now)
	if !ok {
		s.guard.wrongCode(now)
		s.audit(ip, "Falscher Code für den zweiten Faktor")
		s.notify.badLogin(ip)
		return a, 403, errors.New("Der Code ist falsch oder abgelaufen")
	}
	a.LastStep = step
	if err := a.save(s.dir); err != nil {
		return a, 500, err
	}
	good = true
	return a, 0, nil
}

func clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password, Code string }
	if !readJSON(w, r, 4096, &in) {
		return
	}
	ip := clientIP(r)
	a, status, err := s.verify(ip, in.Password, in.Code)
	if err != nil {
		reply(w, status, map[string]any{"error": err.Error(), "needCode": len(a.TOTP) > 0 && !errors.Is(err, errPassword)})
		return
	}
	s.newSession(w)
	s.audit(ip, "angemeldet")
	reply(w, 200, map[string]bool{"ok": true})
}

const (
	sessionMax  = 8 * time.Hour
	sessionIdle = 30 * time.Minute
	freshFor    = 15 * time.Minute
)

// session merkt sich auch, wann zuletzt das Passwort eingegeben wurde.
type session struct{ login, seen, fresh time.Time }

func (x *session) valid(now time.Time) bool {
	return now.Sub(x.login) < sessionMax && now.Sub(x.seen) < sessionIdle
}

// authFresh verlangt für folgenreiche Aktionen, dass das Passwort vor Kurzem eingegeben wurde.
// Eine gestohlene Sitzung oder ein offener Browser reicht dafür also nicht.
func (s *Server) authFresh(h func(w http.ResponseWriter, r *http.Request, user string)) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		ck, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		x := s.sessions[ck.Value]
		ok := x != nil && time.Since(x.fresh) < freshFor
		s.mu.Unlock()
		if !ok {
			reply(w, 403, map[string]any{"error": "Bitte bestätige das mit deinem Passwort", "reauth": true})
			return
		}
		h(w, r, u)
	})
}

func (s *Server) newSession(w http.ResponseWriter) {
	tok := rand.Text()
	s.mu.Lock()
	now := time.Now()
	for t, x := range s.sessions {
		if !x.valid(now) {
			delete(s.sessions, t)
		}
	}
	s.sessions[tok] = &session{login: now, seen: now, fresh: now}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// dropSessions ist nur nach geprüftem Passwort erlaubt, denn die neue Sitzung gilt als frisch.
// Es meldet nach Änderungen am Zugang alle ab und den aktuellen Browser neu an.
func (s *Server) dropSessions(w http.ResponseWriter) {
	s.mu.Lock()
	s.sessions = map[string]*session{}
	s.mu.Unlock()
	s.newSession(w)
}

func (s *Server) authRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/reauth", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Password, Code string }
		if !readJSON(w, r, 4096, &in) {
			return
		}
		if _, st, err := s.verify(u, in.Password, in.Code); err != nil {
			fail(w, st, err)
			return
		}
		ck, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		if x := s.sessions[ck.Value]; x != nil {
			x.fresh = time.Now()
		}
		s.mu.Unlock()
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/logoutall", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		// Die eigene Sitzung bleibt, wie sie ist. Eine neue hätte wieder volle Laufzeit und ein
		// frisches Passwort, ohne dass jemand eins eingegeben hat.
		ck, _ := r.Cookie(sessionCookie)
		s.mu.Lock()
		for t := range s.sessions {
			if t != ck.Value {
				delete(s.sessions, t)
			}
		}
		s.mu.Unlock()
		s.audit(u, "Alle anderen Browser abgemeldet")
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/password", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Password, Code, New string }
		if !readJSON(w, r, 4096, &in) {
			return
		}
		if _, st, err := s.verify(u, in.Password, in.Code); err != nil {
			fail(w, st, err)
			return
		}
		if err := setPassword(s.dir, in.New); err != nil {
			fail(w, 400, err)
			return
		}
		s.dropSessions(w)
		s.audit(u, "Passwort geändert")
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/totp/start", s.auth(func(w http.ResponseWriter, r *http.Request, _ string) {
		sec := make([]byte, 20)
		rand.Read(sec)
		s.mu.Lock()
		s.newTOTP = sec
		s.mu.Unlock()
		b := base32.StdEncoding.EncodeToString(sec)
		host, _ := os.Hostname()
		m, err := qrEncode("otpauth://totp/Tidegate:" + reNotName.ReplaceAllString(host, "") + "?secret=" + b + "&issuer=Tidegate")
		if err != nil {
			fail(w, 500, err)
			return
		}
		reply(w, 200, map[string]any{"secret": b, "qr": m})
	}))
	mux.HandleFunc("POST /api/totp/enable", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Password, Code string }
		if !readJSON(w, r, 4096, &in) {
			return
		}
		s.mu.Lock()
		sec := s.newTOTP
		s.mu.Unlock()
		a, err := readAuth(s.dir)
		if err != nil || len(a.TOTP) > 0 || sec == nil {
			fail(w, 409, errors.New("bitte von vorn beginnen"))
			return
		}
		if a, st, err := s.verify(u, in.Password, ""); err != nil {
			fail(w, st, err)
			return
		} else if step, ok := checkTOTP(sec, in.Code, 0, time.Now()); !ok {
			fail(w, 403, errors.New("Der Code passt nicht. Stimmt die Uhrzeit auf Handy und Firewall?"))
			return
		} else {
			a.TOTP, a.LastStep = sec, step
			if err := a.save(s.dir); err != nil {
				fail(w, 500, err)
				return
			}
		}
		s.mu.Lock()
		s.newTOTP = nil
		s.mu.Unlock()
		s.dropSessions(w)
		s.audit(u, "Zwei-Faktor-Anmeldung eingeschaltet")
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/totp/disable", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in struct{ Password, Code string }
		if !readJSON(w, r, 4096, &in) {
			return
		}
		a, st, err := s.verify(u, in.Password, in.Code)
		if err == nil {
			a.TOTP, a.LastStep, st = nil, 0, 500
			err = a.save(s.dir)
		}
		if err != nil {
			fail(w, st, err)
			return
		}
		s.dropSessions(w)
		s.audit(u, "Zwei-Faktor-Anmeldung ausgeschaltet")
		reply(w, 200, map[string]bool{"ok": true})
	}))
}
