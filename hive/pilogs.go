package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Protokolle und Installationsstand auf dem Raspberry Pi (ohne Docker).
//
// Auf dem Pi ist die Anmeldung an der Konsole gesperrt und SSH aus (Port 22 gehört
// Cowrie). Damit niemand einen Bildschirm anschließen muss, zeigt die Web-UI
//   - den Stand der Cowrie-Installation (Datei von hivornet-cowrie-install) und
//   - die Systemprotokolle der Hivornet-Dienste (journalctl, nur lesen).
// Nur für Admins. Abrufbar sind ausschließlich die Quellen aus logSources; aus der
// Anfrage gelangt nichts in die Befehlszeile außer der Zeilenzahl (als Zahl geprüft).
// Der Hive-Dienst braucht dafür die Gruppe systemd-journal (hivornet-hive.service).

type logSource struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	unit  string // systemd-Dienst für journalctl
	file  string // oder eine Datei
}

func logSources() []logSource {
	src := []logSource{
		{ID: "cowrie-install", Label: N("Cowrie-Installation"), unit: "hivornet-cowrie-install.service"},
		{ID: "cowrie", Label: "Cowrie (SSH/Telnet)", unit: "hivornet-cowrie.service"},
		{ID: "honeypot", Label: "Honeypot", unit: "hivornet-honeypot.service"},
		{ID: "hive", Label: "Hive (Web-UI)", unit: "hivornet-hive.service"},
		{ID: "firewall", Label: N("Netzsperre"), unit: "hivornet-firewall.service"},
		{ID: "update", Label: "Updates", unit: "hivornet-update.service"},
		{ID: "firstboot", Label: N("Erster Start"), unit: "hivornet-firstboot.service"},
	}
	if p := os.Getenv("HIVE_INSTALL_LOG"); p != "" {
		src = append(src, logSource{ID: "install", Label: N("Installation (erster Start)"), file: p})
	}
	return src
}

func logsEnabled() bool { return os.Getenv("HIVE_JOURNAL") == "1" }

// journalctlPath und journalArgsPrefix sind in Tests überschreibbar.
var (
	journalctlPath    = "journalctl"
	journalArgsPrefix []string
)

func (h *Hive) logsList(w http.ResponseWriter, r *http.Request) {
	if !logsEnabled() {
		writeJSON(w, map[string]any{"enabled": false, "sources": []logSource{}})
		return
	}
	writeJSON(w, map[string]any{"enabled": true, "sources": logSources()})
}

func (h *Hive) logsGet(w http.ResponseWriter, r *http.Request) {
	if !logsEnabled() {
		httpErr(w, 404, "Protokolle gibt es nur auf dem Raspberry Pi")
		return
	}
	var src *logSource
	for _, s := range logSources() {
		if s.ID == r.PathValue("id") {
			src = &s
			break
		}
	}
	if src == nil {
		httpErr(w, 404, "unbekannte Quelle")
		return
	}
	n, err := strconv.Atoi(r.URL.Query().Get("lines"))
	if err != nil || n <= 0 {
		n = 200
	}
	n = min(n, 2000)
	var text string
	if src.file != "" {
		text, err = tailFile(src.file, n)
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		text, err = journal(ctx, src.unit, n)
	}
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"id": src.ID, "text": text})
}

// limitBuf nimmt höchstens max Bytes auf und verwirft den Rest.
type limitBuf struct {
	bytes.Buffer
	max int
}

func (b *limitBuf) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func journal(ctx context.Context, unit string, n int) (string, error) {
	out := &limitBuf{max: 1 << 20}
	errb := &limitBuf{max: 4096}
	args := append(append([]string{}, journalArgsPrefix...), "--no-pager", "--quiet", "--output=short-iso", "--lines="+strconv.Itoa(n), "--unit="+unit)
	cmd := exec.CommandContext(ctx, journalctlPath, args...)
	cmd.Stdout, cmd.Stderr = out, errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && out.Len() > 0 {
			return out.String(), nil
		}
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New("Systemprotokoll nicht lesbar: " + clip(msg, 300))
	}
	if strings.TrimSpace(out.String()) == "" {
		return N("(keine Einträge)"), nil
	}
	return out.String(), nil
}

// tailFile liefert die letzten n Zeilen einer Datei (liest höchstens das letzte MB).
func tailFile(p string, n int) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return N("(Datei noch nicht vorhanden)"), nil
		}
		return "", errors.New("Datei nicht lesbar")
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		f.Seek(st.Size()-1<<20, io.SeekStart)
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return strings.Join(lines, "\n"), nil
}

// statusFile ist der Stand eines root-Skripts auf dem Pi (Datei: Zustand, Unix-Zeit, Text),
// geschrieben von hivornet-cowrie-install und hivornet-firewall. Die Cowrie-Installation hängt drei
// Zeilen an: installierte Version, gewünschte Version, Grund eines Fehlers.
type statusFile struct {
	State string    `json:"state"` // running, ok, failed
	Since time.Time `json:"since"`
	Text  string    `json:"text"`

	Installed string `json:"installed,omitempty"` // leer: noch kein Cowrie (oder älteres Skript)
	Target    string `json:"target,omitempty"`
	Reason    string `json:"reason,omitempty"` // netz, platz, pruefsumme
}

// outdated: Es läuft eine ältere Cowrie-Version als vorgesehen (die Aktualisierung läuft oder scheiterte).
func (s *statusFile) outdated() bool {
	return s != nil && s.Installed != "" && s.Target != "" && s.Installed != s.Target
}

// usable: Cowrie ist startklar, auch während oder nach einer gescheiterten Aktualisierung.
func (s *statusFile) usable() bool {
	return s == nil || s.State == "ok" || s.Installed != ""
}

// reasonText: Grund eines Fehlers in Worten (für den Katalog), leer ohne bekannten Grund.
func (s *statusFile) reasonText() string {
	if s != nil && s.State == "failed" {
		switch s.Reason {
		case "netz":
			return N("keine Verbindung ins Internet")
		case "platz":
			return N("zu wenig freier Speicher")
		case "pruefsumme":
			return N("Prüfsumme des Downloads stimmt nicht")
		}
	}
	return ""
}

func cowrieInstallStatus() *statusFile {
	return readStatusFile(os.Getenv("HIVE_COWRIE_INSTALL_STATUS"))
}

func readStatusFile(p string) *statusFile {
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil || len(b) > 4096 {
		return nil
	}
	f := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(f) < 3 {
		return nil
	}
	f = append(f, "", "", "") // Zeilen 4 bis 6 fehlen bei älteren Skripten und der Netzsperre
	st := strings.TrimSpace(f[0])
	if st != "running" && st != "ok" && st != "failed" {
		return nil
	}
	sec, _ := strconv.ParseInt(strings.TrimSpace(f[1]), 10, 64)
	return &statusFile{State: st, Since: time.Unix(sec, 0), Text: clip(f[2], 300),
		Installed: clip(strings.TrimSpace(f[3]), 20), Target: clip(strings.TrimSpace(f[4]), 20), Reason: strings.TrimSpace(f[5])}
}
