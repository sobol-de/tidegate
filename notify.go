package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const notifyFile = "notify.json"

// Notify liegt neben der Konfiguration und gilt sofort, ohne Bestätigung.
type Notify struct {
	Email   Email    `json:"email"`
	Webhook Webhook  `json:"webhook"`
	Events  []string `json:"events"`
}

type Email struct {
	Enabled  bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	TLS      string   `json:"tls"` // tls, starttls
	User     string   `json:"user"`
	Password string   `json:"password,omitempty"` // wird nie an den Browser geschickt
	From     string   `json:"from"`
	To       []string `json:"to"`
}

type Webhook struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	Format  string `json:"format"`          // ntfy, json
	Token   string `json:"token,omitempty"` // wird nie an den Browser geschickt
}

// Ereignisse, die sich einzeln abschalten lassen
const (
	evService = "service"
	evUplink  = "uplink"
	evSite    = "site"
	evLogin   = "login"
	evDisk    = "disk"
	evStart   = "start"
	evUpdate  = "update" // fragt einmal am Tag bei GitHub nach
)

var allEvents = []string{evService, evUplink, evSite, evLogin, evDisk, evStart, evUpdate}

var reMailHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func plainAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && len(s) < 200 && !strings.ContainsAny(s, "\r\n<> ")
}

func (n Notify) validate() error {
	seen := map[string]bool{}
	for _, e := range n.Events {
		ok := false
		for _, a := range allEvents {
			ok = ok || a == e
		}
		if !ok || seen[e] {
			return fmt.Errorf("unbekanntes Ereignis %q", e)
		}
		seen[e] = true
	}
	if m := n.Email; m.Enabled {
		switch {
		case !reMailHost.MatchString(m.Host):
			return errors.New("E-Mail: Der Mailserver ist ungültig")
		case m.Port < 1 || m.Port > 65535:
			return errors.New("E-Mail: Der Port ist ungültig")
		case m.TLS != "tls" && m.TLS != "starttls":
			return errors.New("E-Mail: Wähle eine Verschlüsselung")
		case !plainAddress(m.From):
			return errors.New("E-Mail: Der Absender ist keine E-Mail-Adresse")
		case len(m.To) == 0 || len(m.To) > 10:
			return errors.New("E-Mail: Trage 1 bis 10 Empfänger ein")
		case m.User != "" && m.Password == "":
			return errors.New("E-Mail: Das Passwort fehlt. Nach einem Wechsel von Mailserver oder Benutzer musst du es neu eingeben")
		case strings.ContainsAny(m.User+m.Password, "\r\n\x00"):
			return errors.New("E-Mail: Benutzer oder Passwort enthalten ungültige Zeichen")
		}
		for _, t := range m.To {
			if !plainAddress(t) {
				return fmt.Errorf("E-Mail: %q ist keine E-Mail-Adresse", t)
			}
		}
	}
	if w := n.Webhook; w.Enabled {
		u, err := url.Parse(w.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(w.URL) > 1000 {
			return errors.New("Webhook: Die Adresse muss mit https:// oder http:// beginnen")
		}
		if u.Scheme == "http" && w.Token != "" {
			return errors.New("Webhook: Ein Token wird nur über https verschickt")
		}
		if w.Format != "ntfy" && w.Format != "json" {
			return errors.New("Webhook: Wähle ein Format")
		}
		if strings.ContainsFunc(w.Token, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return errors.New("Webhook: Das Token enthält ungültige Zeichen")
		}
	}
	return nil
}

func parseNotify(b []byte) (n Notify, err error) {
	if err := json.Unmarshal(b, &n); err != nil {
		return n, errors.New("die Einstellungen für Benachrichtigungen sind beschädigt")
	}
	return n, n.validate()
}

func readNotify(dir string) (Notify, error) {
	b, err := os.ReadFile(filepath.Join(dir, notifyFile))
	if os.IsNotExist(err) {
		return Notify{Events: allEvents[:len(allEvents)-1]}, nil // alles außer der Suche nach Updates
	}
	if err != nil {
		return Notify{}, err
	}
	return parseNotify(b)
}

func (n Notify) on() bool { return n.Email.Enabled || n.Webhook.Enabled }

func (n Notify) wants(e string) bool {
	for _, x := range n.Events {
		if x == e {
			return n.on()
		}
	}
	return false
}

// keepSecrets übernimmt leere Geheimnisse, aber nie zu einem anderen Server.
func (n *Notify) keepSecrets(old Notify) {
	if m, o := &n.Email, old.Email; m.Password == "" && m.User != "" && m.Host == o.Host && m.Port == o.Port && m.TLS == o.TLS && m.User == o.User {
		m.Password = o.Password
	}
	if n.Webhook.Token == "" && n.Webhook.URL == old.Webhook.URL {
		n.Webhook.Token = old.Webhook.Token
	}
}

type message struct {
	Event string
	Title string
	Text  string
	Bad   bool
	Time  time.Time

	next  time.Time
	tries int
}

// watch beobachtet einen Zustand und meldet nur echte Wechsel.
type watch struct {
	down   bool // so wurde zuletzt gemeldet
	count  int  // Prüfungen in Folge, die davon abweichen
	alerts []time.Time
	quiet  time.Time // bis dahin keine Meldungen, weil es ständig wechselt
	seen   bool
}

const (
	checkStep = 15 * time.Second
	flapMax   = 3 // Störungen je Stunde, danach Ruhe
	flapQuiet = time.Hour
)

type verdict int

const (
	silent verdict = iota
	wentDown
	cameBack
	flapping
)

// step verarbeitet eine Prüfung. bad: so viele schlechte Prüfungen in Folge zählen als Störung.
func (w *watch) step(ok bool, bad int, now time.Time) verdict {
	w.seen = true
	if ok != w.down { // unverändert
		w.count = 0
		return silent
	}
	w.count++
	need := bad
	if ok {
		need = 4
	}
	if w.count < need || now.Before(w.quiet) {
		return silent
	}
	w.count = 0
	if ok {
		w.down = false
		return cameBack
	}
	recent := w.alerts[:0]
	for _, t := range w.alerts {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	w.alerts = append(recent, now)
	w.down = true
	if len(w.alerts) >= flapMax {
		w.quiet = now.Add(flapQuiet)
		w.alerts = nil
		return flapping
	}
	return wentDown
}

type notifier struct {
	dir   string
	audit func(string)

	mu      sync.Mutex
	queues  map[string][]*message // je Kanal
	lastOK  map[string]int64
	lastErr map[string]string
	logins  []time.Time
	muted   time.Time
	hour    []time.Time
	wake    chan struct{}
	watches map[string]*watch
}

func (n *notifier) init(dir string, audit func(string)) {
	n.dir, n.audit = dir, audit
	n.queues, n.lastOK, n.lastErr = map[string][]*message{}, map[string]int64{}, map[string]string{}
	n.wake, n.watches = make(chan struct{}, 1), map[string]*watch{}
}

func hostname() string {
	h, _ := os.Hostname()
	return clean(h, 80)
}

// clean macht Namen aus der Konfiguration ungefährlich für Kopfzeilen.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

// push stellt eine Meldung in die Schlange und sagt, ob sie jemand haben will.
func (n *notifier) push(event, title, text string, bad bool) bool {
	cfg, err := readNotify(n.dir)
	if err != nil || !cfg.wants(event) {
		return false
	}
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	recent := n.hour[:0]
	for _, t := range n.hour {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	n.hour = recent
	if len(n.hour) >= 30 { // Notbremse
		return false
	}
	n.hour = append(n.hour, now)
	m := message{Event: event, Title: clean(title, 150), Text: text, Bad: bad, Time: now}
	for ch, on := range map[string]bool{"email": cfg.Email.Enabled, "webhook": cfg.Webhook.Enabled} {
		if on {
			c := m
			n.queues[ch] = append(n.queues[ch], &c)
			if q := n.queues[ch]; len(q) > 50 {
				n.queues[ch] = q[1:]
			}
		}
	}
	select {
	case n.wake <- struct{}{}:
	default:
	}
	return true
}

// deliver verschickt die Warteschlange. Klappt es nicht, etwa weil die Leitung weg ist,
// kommt die Meldung später, bis zu einen Tag lang.
func (n *notifier) deliver() {
	for {
		select {
		case <-n.wake:
		case <-time.After(20 * time.Second):
		}
		for _, ch := range []string{"email", "webhook"} {
			for {
				n.mu.Lock()
				q := n.queues[ch]
				if len(q) == 0 || time.Now().Before(q[0].next) {
					n.mu.Unlock()
					break
				}
				m := q[0]
				n.mu.Unlock()
				cfg, err := readNotify(n.dir)
				gone := err == nil && (ch == "email" && !cfg.Email.Enabled || ch == "webhook" && !cfg.Webhook.Enabled)
				if err == nil && !gone {
					err = cfg.send(ch, m)
				}
				n.result(ch, m, err, gone)
				if err != nil {
					break
				}
			}
		}
	}
}

func (n *notifier) result(ch string, m *message, err error, gone bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	drop := gone || err == nil
	if err != nil {
		if n.lastErr[ch] == "" {
			n.audit("Benachrichtigung nicht verschickt: " + err.Error())
		}
		n.lastErr[ch] = err.Error()
		m.tries++
		m.next = time.Now().Add(min(time.Duration(m.tries)*time.Minute, 15*time.Minute))
		drop = time.Since(m.Time) > 24*time.Hour
	} else if !gone {
		n.lastErr[ch], n.lastOK[ch] = "", time.Now().Unix()
	}
	if q := n.queues[ch]; drop && len(q) > 0 && q[0] == m {
		n.queues[ch] = q[1:]
	}
}

func (n Notify) send(ch string, m *message) error {
	if ch == "email" {
		return n.Email.send(m)
	}
	return n.Webhook.send(m)
}

func (m *message) body() string {
	return fmt.Sprintf("%s\n\nZeit: %s\nFirewall: %s\n", m.Text, m.Time.Format("02.01.2006, 15:04:05"), hostname())
}

var rootCAs = &tls.Config{MinVersion: tls.VersionTLS12} // Tests setzen hier ihre eigene CA

func (e Email) send(m *message) error {
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	conf := rootCAs.Clone()
	conf.ServerName = e.Host
	c, err := (&net.Dialer{Timeout: 15 * time.Second}).Dial("tcp", addr)
	if err != nil {
		return errors.New("Der Mailserver ist nicht erreichbar")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(45 * time.Second))
	if e.TLS == "tls" {
		t := tls.Client(c, conf)
		if err := t.Handshake(); err != nil {
			return fmt.Errorf("Mailserver: Die verschlüsselte Verbindung klappt nicht: %w", err)
		}
		c = t
	}
	s, err := smtp.NewClient(c, e.Host)
	if err != nil {
		return fmt.Errorf("Mailserver: %w", err)
	}
	defer s.Close()
	host := reNotName.ReplaceAllString(hostname(), "")
	if host == "" {
		host = "tidegate"
	}
	if err := s.Hello(host); err != nil {
		return fmt.Errorf("Mailserver: %w", err)
	}
	if e.TLS == "starttls" {
		if ok, _ := s.Extension("STARTTLS"); !ok {
			return errors.New("Der Mailserver bietet auf diesem Port keine Verschlüsselung (STARTTLS) an")
		}
		if err := s.StartTLS(conf); err != nil {
			return fmt.Errorf("Mailserver: Die verschlüsselte Verbindung klappt nicht: %w", err)
		}
	}
	if e.User != "" {
		_, mechs := s.Extension("AUTH")
		var a smtp.Auth = smtp.PlainAuth("", e.User, e.Password, e.Host)
		if f := " " + strings.ToUpper(mechs) + " "; !strings.Contains(f, " PLAIN ") && strings.Contains(f, " LOGIN ") {
			a = &loginAuth{e.User, e.Password}
		}
		if err := s.Auth(a); err != nil {
			return fmt.Errorf("Mailserver: Die Anmeldung klappt nicht: %w", err)
		}
	}
	if err := s.Mail(e.From); err != nil {
		return fmt.Errorf("Mailserver lehnt den Absender ab: %w", err)
	}
	for _, t := range e.To {
		if err := s.Rcpt(t); err != nil {
			return fmt.Errorf("Mailserver lehnt den Empfänger ab: %w", err)
		}
	}
	w, err := s.Data()
	if err != nil {
		return fmt.Errorf("Mailserver: %w", err)
	}
	w.Write(e.mime(m))
	if err := w.Close(); err != nil {
		return fmt.Errorf("Mailserver nimmt die Nachricht nicht an: %w", err)
	}
	s.Quit()
	return nil
}

func (e Email) mime(m *message) []byte {
	var b bytes.Buffer
	_, dom, _ := strings.Cut(e.From, "@")
	fmt.Fprintf(&b, "From: Tidegate <%s>\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d.tidegate@%s>\r\n", e.From, strings.Join(e.To, ", "), mime.QEncoding.Encode("utf-8", "[Tidegate] "+m.Title), time.Now().Format(time.RFC1123Z), time.Now().UnixNano(), dom)
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	q := quotedprintable.NewWriter(&b)
	io.WriteString(q, strings.ReplaceAll(m.body(), "\n", "\r\n"))
	q.Close()
	return b.Bytes()
}

// loginAuth ist das alte Verfahren LOGIN, das manche Anbieter als einziges anbieten.
type loginAuth struct{ user, pw string }

func (a *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("Verbindung ist nicht verschlüsselt")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(q []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch p := strings.ToLower(string(q)); {
	case strings.HasPrefix(p, "user"):
		return []byte(a.user), nil
	case strings.HasPrefix(p, "pass"):
		return []byte(a.pw), nil
	}
	return nil, errors.New("unerwartete Frage des Mailservers")
}

func (w Webhook) send(m *message) error {
	var body []byte
	h := http.Header{"User-Agent": {"Tidegate"}}
	if w.Format == "ntfy" {
		body = []byte(m.body())
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Title", mime.QEncoding.Encode("utf-8", m.Title))
		h.Set("Tags", "white_check_mark")
		if m.Bad {
			h.Set("Priority", "high")
			h.Set("Tags", "warning")
		}
	} else {
		body, _ = json.Marshal(map[string]any{"text": m.Title + "\n" + m.body(), "title": m.Title, "message": m.Text, "event": m.Event, "problem": m.Bad, "host": hostname(), "time": m.Time.Format(time.RFC3339)})
		h.Set("Content-Type", "application/json")
	}
	if w.Token != "" {
		h.Set("Authorization", "Bearer "+w.Token)
	}
	req, err := http.NewRequest("POST", w.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("Webhook: ungültige Adresse")
	}
	req.Header = h
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: rootCAs.Clone(), DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Do(req)
	if err != nil {
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) {
			return errors.New("Webhook: Das Zertifikat des Servers ist ungültig")
		}
		return errors.New("Webhook: Der Server ist nicht erreichbar") // die Adresse kann ein Geheimnis enthalten
	}
	r.Body.Close()
	if r.StatusCode/100 != 2 {
		return fmt.Errorf("Webhook: Der Server antwortet mit %s", r.Status)
	}
	return nil
}

// badLogin zählt falsche Anmeldungen und meldet Häufungen höchstens einmal je Stunde.
func (n *notifier) badLogin(ip string) {
	if n.watches == nil {
		return
	}
	now := time.Now()
	n.mu.Lock()
	recent := n.logins[:0]
	for _, t := range n.logins {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	n.logins = append(recent, now)
	c, fire := len(n.logins), len(n.logins) >= 5 && now.After(n.muted)
	n.mu.Unlock()
	if fire && n.push(evLogin, "Falsche Anmeldungen", fmt.Sprintf("In den letzten 10 Minuten gab es %d falsche Anmeldungen, zuletzt von %s. Einzelheiten stehen im Protokoll. Weitere Meldungen dazu kommen frühestens in einer Stunde.", c, ip), true) {
		n.mu.Lock()
		n.muted = now.Add(time.Hour)
		n.mu.Unlock()
	}
}

type condition struct {
	event, key, name string
	ok               bool
	bad              int // Prüfungen bis zur Meldung
	down, up         string
}

func conditions(c *Config, health []ServiceState, ups []UplinkStatus, sites map[string]SiteStatus, sys SysInfo) (out []condition) {
	for _, h := range health {
		if h.Name == "Internet" {
			if h.On && !c.SDWAN.Enabled {
				out = append(out, condition{evUplink, "internet", h.Name, h.OK, 2, "Das Internet ist ausgefallen", "Das Internet ist wieder da"})
			}
			continue
		}
		if h.On && h.Name != "SD-WAN" { // dort meldet jeder Anschluss einzeln
			out = append(out, condition{evService, "d:" + h.Name, h.Name, h.OK, 4, h.Name + " läuft nicht", h.Name + " läuft wieder"})
		}
	}
	if c.SDWAN.Enabled {
		for _, u := range ups {
			name := u.Interface
			for _, x := range c.SDWAN.Uplinks {
				if x.Interface == u.Interface && x.Name != "" {
					name = x.Name
				}
			}
			out = append(out, condition{evUplink, "u:" + u.Interface, name, u.Up && u.Gateway != "", 2, "Internetanschluss " + name + " ist ausgefallen", "Internetanschluss " + name + " ist wieder da"})
		}
	}
	for _, s := range c.Sites {
		if s.Enabled {
			out = append(out, condition{evSite, "s:" + s.ID, s.Name, sites[s.ID].Up, 12, "Standort " + s.Name + " ist nicht verbunden", "Standort " + s.Name + " ist wieder verbunden"})
		}
	}
	if sys.DiskTotal > 0 {
		p := int(sys.DiskUsed * 100 / sys.DiskTotal)
		out = append(out, condition{evDisk, "disk", "Festplatte", p < 90, 4, fmt.Sprintf("Die Festplatte ist zu %d %% voll", p), fmt.Sprintf("Die Festplatte ist nur noch zu %d %% voll", p)})
	}
	return
}

func (n *notifier) check(conds []condition, now time.Time) {
	seen := map[string]bool{}
	for _, c := range conds {
		seen[c.key] = true
		w := n.watches[c.key]
		if w == nil {
			w = &watch{}
			n.watches[c.key] = w
		}
		switch w.step(c.ok, c.bad, now) {
		case wentDown:
			n.push(c.event, c.down, c.down+".", true)
		case cameBack:
			n.push(c.event, c.up, c.up+".", false)
		case flapping:
			n.push(c.event, c.down, c.down+". Das wechselt gerade ständig, deshalb kommen dazu eine Stunde lang keine weiteren Meldungen.", true)
		}
	}
	for k := range n.watches {
		if !seen[k] { // abgeschaltet oder gelöscht
			delete(n.watches, k)
		}
	}
}

func (n *notifier) run(s *Server) {
	go n.deliver()
	n.push(evStart, "Tidegate ist gestartet", "Tidegate "+version+" ist gestartet. Nach einem Update oder Neustart ist das normal.", false)
	time.Sleep(time.Minute) // Dienste und Tunnel brauchen nach dem Start etwas Zeit
	last := time.Time{}
	for ; ; time.Sleep(checkStep) {
		cfg, err := readNotify(n.dir)
		if err != nil || !cfg.on() {
			clear(n.watches)
			continue
		}
		c, _ := s.m.State()
		conds := conditions(c, s.m.sys.Health(c), s.m.sys.Uplinks(), siteStatus(c), s.metrics.system())
		conds = append(conds, condition{evService, "rules", "Firewall-Regeln", s.m.Fault() == "", 1, "Tidegate hat alles gesperrt, weil das Zurückrollen gescheitert ist", "Die Firewall-Regeln sind wieder aktiv"})
		n.check(conds, time.Now())
		if cfg.wants(evUpdate) && time.Since(last) > 24*time.Hour {
			last = time.Now()
			n.lookForUpdate()
		}
	}
}

func (n *notifier) lookForUpdate() {
	rel, err := latestRelease()
	if err != nil || !rel.Newer {
		return
	}
	p := filepath.Join(stateDir(n.dir), "update-gemeldet") // jede Version nur einmal
	if b, _ := os.ReadFile(p); string(b) == rel.Version {
		return
	}
	if os.MkdirAll(filepath.Dir(p), 0o700) == nil {
		writeAtomic(p, []byte(rel.Version))
	}
	n.push(evUpdate, "Tidegate "+rel.Version+" ist da", "Installiert ist "+version+". Du findest das Update in der Oberfläche unter System.\n\n"+rel.Notes, false)
}

// state ist der Teil für den Browser, ohne Geheimnisse.
func (n *notifier) state() map[string]any {
	c, err := readNotify(n.dir)
	out := map[string]any{"hasPassword": c.Email.Password != "", "hasToken": c.Webhook.Token != ""}
	c.Email.Password, c.Webhook.Token = "", ""
	out["config"] = c
	n.mu.Lock()
	defer n.mu.Unlock()
	status := map[string]any{}
	for _, ch := range []string{"email", "webhook"} {
		status[ch] = map[string]any{"ok": n.lastOK[ch], "error": n.lastErr[ch], "waiting": len(n.queues[ch])}
	}
	out["status"] = status
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}

func (s *Server) notifyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/notify", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		var in Notify
		if !readJSON(w, r, 64<<10, &in) {
			return
		}
		if _, left := s.m.State(); left > 0 { // sonst ginge das beim Zurückrollen eines Backups verloren
			fail(w, 409, errPending)
			return
		}
		old, _ := readNotify(s.dir)
		in.keepSecrets(old)
		if in.Email.TLS == "" {
			in.Email.TLS = "starttls"
		}
		if err := in.validate(); err != nil {
			fail(w, 400, err)
			return
		}
		b, err := json.MarshalIndent(in, "", "  ")
		if err == nil {
			err = writeAtomic(filepath.Join(s.dir, notifyFile), b)
		}
		if err != nil {
			fail(w, 500, err)
			return
		}
		s.notify.mu.Lock()
		clear(s.notify.lastErr)
		s.notify.mu.Unlock()
		s.audit(u, "Benachrichtigungen geändert")
		reply(w, 200, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("POST /api/notify/test", s.auth(func(w http.ResponseWriter, r *http.Request, u string) {
		c, err := readNotify(s.dir)
		if err == nil && !c.on() {
			err = errors.New("richte zuerst E-Mail oder Webhook ein")
		}
		if err != nil {
			fail(w, 400, err)
			return
		}
		m := &message{Event: "test", Title: "Testnachricht", Text: "Die Benachrichtigungen von Tidegate funktionieren.", Time: time.Now()}
		out := map[string]string{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for ch, on := range map[string]bool{"email": c.Email.Enabled, "webhook": c.Webhook.Enabled} {
			if on {
				wg.Add(1)
				go func() {
					defer wg.Done()
					e := ""
					if err := c.send(ch, m); err != nil {
						e = err.Error()
					}
					mu.Lock()
					out[ch] = e
					mu.Unlock()
				}()
			}
		}
		wg.Wait()
		s.audit(u, "Testnachricht verschickt")
		reply(w, 200, out)
	}))
}
