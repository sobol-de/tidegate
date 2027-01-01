package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	errPending   = errors.New("es wartet schon eine Änderung auf Bestätigung")
	errNoPending = errors.New("keine Änderung offen, sie wurde vermutlich schon zurückgerollt")
	errOldConn   = errors.New("Bestätigung braucht eine neue Verbindung, bitte noch einmal versuchen")
)

// Manager wendet Konfigurationen an. Eine Änderung gilt erst nach Confirm;
// ohne Bestätigung kommt nach dem Timeout die letzte bestätigte zurück.
// Auf der Platte liegt immer nur die bestätigte, ein Neustart rollt also auch zurück.
type Manager struct {
	mu        sync.Mutex
	sys       System
	path      string
	timeout   time.Duration
	confirmed *Config
	pending   *Config
	applied   time.Time
	deadline  time.Time
	timer     *time.Timer
	gen       int
	audit     func(user, event string)
	warn      string // nicht leer: Regeln aktiv, aber nicht alles drumherum
	fault     string // nicht leer: Rückrollen gescheitert, alles ist gesperrt
	retry     time.Duration
}

func (m *Manager) dir() string { return filepath.Dir(m.path) }

// activate lädt eine Konfiguration.
// strict gilt beim Anwenden: Dann bricht auch ein Fehler bei VPN oder DHCP/DNS ab.
// Beim Start und Zurückrollen sind die Regeln wichtiger, solche Fehler landen nur im Protokoll.
func (m *Manager) activate(c *Config, strict bool) error {
	s, err := c.Render()
	if err != nil {
		return err
	}
	if err := m.sys.Check(s); err != nil {
		return err
	}
	// Erst Regeln, dann Schnittstellen: Neue VLANs sind nie ungeschützt.
	if err := m.sys.Load(s); err != nil {
		return err
	}
	var soft []string
	for _, f := range []func() error{
		func() error { return m.sys.SyncVLANs(append(c.linkVLANs(), c.VLANs...)) },
		func() error { return m.sys.SyncLinks(c) },
		func() error { return m.sys.SyncVPN(c) },
		func() error { return m.sys.SyncServices(c) },
	} {
		if err := f(); err != nil {
			if strict {
				return err
			}
			m.audit("system", "Fehler: "+err.Error())
			soft = append(soft, err.Error())
		}
	}
	m.warn = ""
	if len(soft) > 0 {
		m.warn = "Die Regeln sind aktiv, aber nicht alles andere: " + strings.Join(soft, ". ")
	}
	return nil
}

// seal sperrt alles. Lassen sich nicht einmal dafür Regeln laden, hört der Kernel auf
// weiterzuleiten, ganz ohne nftables.
func (m *Manager) seal() error {
	err := m.sys.Load(lockdown)
	if err == nil {
		return nil
	}
	if e := m.sys.DisableForwarding(); e != nil {
		return errors.Join(err, e)
	}
	return fmt.Errorf("auch die Sperre ließ sich nicht laden, deshalb ist die Weiterleitung ausgeschaltet: %w", err)
}

// Start lädt die gespeicherte Konfiguration. Schlägt das fehl, wird alles gesperrt.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := undoKeys(m.dir()); err != nil {
		log.Printf("Schlüssel: %v", err)
	}
	c, err := loadConfig(m.path)
	if err == nil && len(listHistory(m.dir())) == 0 {
		addHistory(m.dir(), c)
	}
	if err == nil {
		err = m.activate(c, false)
	}
	if err == nil {
		err = m.sys.EnableForwarding() // erst wenn die Regeln stehen
	}
	if err != nil {
		if e := m.seal(); e != nil {
			return errors.Join(err, e)
		}
		return fmt.Errorf("alles gesperrt: %w", err)
	}
	m.confirmed = c
	return nil
}

func (m *Manager) Apply(c *Config, user string) error {
	return m.apply(c, nil, user, "Änderung angewendet, wartet auf Bestätigung")
}

// Restore spielt ein Backup ein. Auch das muss bestätigt werden.
func (m *Manager) Restore(c *Config, keys map[string][]byte, user string) error {
	return m.apply(c, keys, user, "Backup eingespielt, wartet auf Bestätigung")
}

func (m *Manager) apply(c *Config, keys map[string][]byte, user, event string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != nil {
		return errPending
	}
	c.keepSecrets(m.confirmed)
	if err := c.Validate(); err != nil {
		return err
	}
	if err := c.checkLocal(localAddrs()); err != nil {
		return err
	}
	if keys != nil {
		// Backups vor 1.1 kennen keine Benachrichtigungen, dann bleiben die jetzigen.
		if b, err := os.ReadFile(filepath.Join(m.dir(), notifyFile)); err == nil && keys[notifyFile] == nil {
			keys[notifyFile] = b
		}
		keepClients(m.dir(), keys)
		if err := stageKeys(m.dir(), keys); err != nil {
			return errors.Join(err, undoKeys(m.dir()))
		}
	}
	if err := m.activate(c, true); err != nil {
		if e := undoKeys(m.dir()); e != nil {
			err = errors.Join(err, e)
		}
		return errors.Join(err, m.restore())
	}
	m.pending, m.fault = c, ""
	m.applied = time.Now()
	wait := m.timeout
	if a, _ := json.Marshal(c.Links); !sameLinks(a, m.confirmed.Links) {
		wait *= 5 // Einwahl abwarten, unter neuer Adresse anmelden
	}
	m.deadline = m.applied.Add(wait)
	m.gen++
	gen := m.gen
	m.timer = time.AfterFunc(wait, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.pending != nil && m.gen == gen {
			m.revert("system", "Zeit abgelaufen, zurückgerollt")
		}
	})
	m.audit(user, event)
	return nil
}

func sameLinks(a []byte, old []Link) bool {
	b, _ := json.Marshal(old)
	return string(a) == string(b)
}

// Confirm verlangt eine Verbindung, die nach dem Anwenden aufgebaut wurde. Bestehende
// Verbindungen laufen nämlich auch dann weiter, wenn neue ausgesperrt wären.
func (m *Manager) Confirm(user string, connStart time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return errNoPending
	}
	if !connStart.After(m.applied) {
		return errOldConn
	}
	if err := m.pending.save(m.path); err != nil {
		return err
	}
	if err := os.Remove(undoPath(m.dir())); err != nil && !os.IsNotExist(err) {
		return err
	}
	m.timer.Stop()
	if err := addHistory(m.dir(), m.pending); err != nil {
		log.Printf("Versionen: %v", err)
	}
	m.confirmed, m.pending = m.pending, nil
	m.audit(user, "Änderung bestätigt")
	return nil
}

func (m *Manager) Rollback(user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending == nil {
		return errNoPending
	}
	m.timer.Stop()
	return m.revert(user, "Änderung zurückgerollt")
}

// restore lädt den bestätigten Stand. Gelingt das nicht, wird gesperrt statt gehofft: Sonst
// blieben unbestätigte Regeln aktiv. Danach versucht es Tidegate von selbst weiter.
func (m *Manager) restore() error {
	err := m.activate(m.confirmed, false)
	if err == nil {
		err = m.sys.EnableForwarding()
	}
	if err == nil {
		if m.fault != "" {
			m.fault = ""
			m.audit("system", "Der bestätigte Stand ist wieder aktiv, die Sperre ist aufgehoben")
		}
		return nil
	}
	first := m.fault == ""
	m.fault = "Zurückrollen gescheitert, alles ist gesperrt: " + err.Error()
	if e := m.seal(); e != nil {
		err = errors.Join(err, e)
		m.fault = "Zurückrollen gescheitert: " + err.Error()
	}
	if first {
		m.audit("system", m.fault)
	}
	wait := m.retry
	if wait == 0 {
		wait = 30 * time.Second
	}
	time.AfterFunc(wait, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.fault != "" && m.pending == nil {
			m.restore()
		}
	})
	return err
}

// Fault nennt den Grund, falls gerade alles gesperrt ist.
func (m *Manager) Fault() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fault
}

// Warn nennt, was nach dem Laden der Regeln nicht geklappt hat.
func (m *Manager) Warn() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.warn
}

// IssueClient ersetzt das Zertifikat eines OpenVPN-Geräts. Solange eine Änderung offen ist,
// geht das nicht: Ein Zurückrollen dürfte ein gesperrtes Zertifikat nie wieder gültig machen.
// Ab dem Speichern gilt das alte nicht mehr, auch wenn danach etwas schiefgeht.
func (m *Manager) IssueClient(id string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != nil {
		return nil, errPending
	}
	p, err := openPKI(m.dir())
	if err != nil {
		return nil, err
	}
	c, err := p.issue(id)
	if err != nil {
		return nil, err
	}
	if err := m.sys.SyncVPN(m.confirmed); err != nil {
		if e := dropStaleClients(m.dir()); e != nil {
			err = errors.Join(err, e)
		}
		return nil, fmt.Errorf("neue Verbindungen mit der alten Datei sind gesperrt, aber OpenVPN ließ sich nicht neu laden. Eine laufende Verbindung kann noch bestehen: %w", err)
	}
	return c, nil
}

func (m *Manager) revert(user, event string) error {
	m.pending = nil
	if err := undoKeys(m.dir()); err != nil {
		m.audit("system", "Alte Schlüssel nicht wiederhergestellt: "+err.Error())
	}
	if err := m.restore(); err != nil {
		return err
	}
	m.audit(user, event)
	return nil
}

// State liefert die aktive Konfiguration und die Restzeit (0 = nichts offen).
func (m *Manager) State() (*Config, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != nil {
		return m.pending, max(1, int(time.Until(m.deadline).Seconds()))
	}
	return m.confirmed, 0
}
