package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Vertrauenswürdige Update-Schlüssel, eine Zeile je Schlüssel (Format von ssh-keygen -Y).
var rePub = regexp.MustCompile(`^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp256) ([A-Za-z0-9+/=]{40,400})(?: ([^\r\n"]{0,100}))?$`)

type signer struct {
	line, name, print string // print: Fingerabdruck wie bei ssh-keygen -l
}

func parsePub(key string) (s signer, err error) {
	m := rePub.FindStringSubmatch(strings.TrimSpace(key))
	if m == nil {
		return s, errors.New("das ist kein öffentlicher SSH-Schlüssel (ssh-ed25519 …)")
	}
	blob, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil {
		return s, errors.New("der Schlüssel ist unvollständig")
	}
	h := sha256.Sum256(blob)
	s.name, s.print = m[3], "SHA256:"+base64.RawStdEncoding.EncodeToString(h[:])
	s.line = fmt.Sprintf("%s namespaces=\"%s\" %s", sigIdentity, sigNS, m[0])
	return s, nil
}

func readSigners(dir string) (out []signer, err error) {
	b, err := os.ReadFile(signersPath(dir))
	if os.IsNotExist(err) {
		return nil, nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		s := signer{line: l, name: "(nicht lesbar)"}
		if _, key, ok := strings.Cut(l, "\" "); ok { // hinter namespaces="…"
			if p, e := parsePub(key); e == nil {
				s.name, s.print = p.name, p.print
			}
		}
		out = append(out, s)
	}
	return
}

func writeSigners(dir string, l []signer) error {
	if len(l) == 0 {
		return os.Remove(signersPath(dir))
	}
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s.line + "\n")
	}
	return writeAtomic(signersPath(dir), []byte(b.String()))
}

func addSigner(dir, key string) error {
	s, err := parsePub(key)
	if err != nil {
		return err
	}
	l, err := readSigners(dir)
	if err != nil {
		return err
	}
	for _, o := range l {
		if o.print == s.print {
			return nil // schon da
		}
	}
	return writeSigners(dir, append(l, s))
}

// removeSigner nimmt den vollen Fingerabdruck oder einen Namen, der nur einmal vorkommt.
func removeSigner(dir, which string) error {
	l, err := readSigners(dir)
	if err != nil {
		return err
	}
	var keep []signer
	for _, s := range l {
		if which == "" || s.print != which && s.name != which {
			keep = append(keep, s)
		}
	}
	switch len(l) - len(keep) {
	case 0:
		return fmt.Errorf("kein Schlüssel mit Fingerabdruck oder Namen %q", which)
	case 1:
		return writeSigners(dir, keep)
	}
	return fmt.Errorf("mehrere Schlüssel heißen %q, nimm den Fingerabdruck", which)
}

func listSigners(dir string) error {
	l, err := readSigners(dir)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Println("Kein Schlüssel hinterlegt. Updates über die Oberfläche sind aus.")
		return nil
	}
	fmt.Println("Updates von diesen Schlüsseln werden angenommen:")
	for _, s := range l {
		fmt.Printf("  %s  %s\n", s.print, s.name)
	}
	return nil
}

func trustCommand(dir string, args []string) error {
	var err error
	switch {
	case len(args) == 0 || args[0] == "list":
	case args[0] == "project": // beim Installieren und Aktualisieren
		return trustProject(dir)
	case args[0] == "remove":
		err = removeSigner(dir, strings.Join(args[1:], " "))
	case args[0] == "add":
		err = addSigner(dir, strings.Join(args[1:], " "))
	default:
		err = addSigner(dir, strings.Join(args, " "))
	}
	if err != nil {
		return err
	}
	return listSigners(dir)
}
