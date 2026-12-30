package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Notifier schickt Meldungen über wichtige Ereignisse per E-Mail, an ntfy,
// Telegram und/oder einen Webhook. Er hängt hinter dem Writer (nur gespeicherte Ereignisse lösen aus)
// und ist nach oben begrenzt, damit ein Angreifer weder das Handy noch den
// Speicher fluten kann:
//   - je Art und IP höchstens eine Meldung in 10 Minuten,
//   - insgesamt höchstens MaxPerHour pro Stunde (der Rest wird gezählt),
//   - Warteschlange mit 64 Plätzen, ein einzelner Sender.
type Notifier struct {
	cfg  func() NotifyConfig
	http *http.Client
	ch   chan notice
	loot *lootTracker // für „gestohlen am … von …“ (loot.go)

	mu         sync.Mutex
	recent     map[string]time.Time // "art|ip" -> letzte Meldung
	cmdSeen    map[string]time.Time // Sitzungen, deren erster Befehl schon gemeldet ist
	lootSeen   map[string]int       // Ködermeldungen je Adresse seit lootHour
	lootHour   time.Time
	hourStart  time.Time
	hourCount  int
	sent       int64
	suppressed int64
	lastErr    string
	lastSent   time.Time

	// Adresse der Telegram-API; in Tests überschrieben.
	telegramBase string

	lang func() string // Systemsprache (i18n.go); nil = Deutsch
}

// sprache der Meldungen.
func (n *Notifier) sprache() string {
	if n.lang == nil {
		return quellsprache
	}
	return n.lang()
}

func (n *Notifier) tr(format string, args ...any) string { return trans(n.sprache(), format, args...) }

type notice struct {
	Kind  string    `json:"kind"`
	Title string    `json:"title"`
	Text  string    `json:"text"`
	IP    string    `json:"ip,omitempty"`
	Time  time.Time `json:"time"`
}

type NotifyStatus struct {
	Sent       int64     `json:"sent"`
	Suppressed int64     `json:"suppressed"`
	LastError  string    `json:"last_error"`
	LastSent   time.Time `json:"last_sent"`
}

const notifyCooldown = 10 * time.Minute

func NewNotifier(cfg func() NotifyConfig) *Notifier {
	return &Notifier{cfg: cfg, http: &http.Client{Timeout: 10 * time.Second}, ch: make(chan notice, 64),
		recent: map[string]time.Time{}, cmdSeen: map[string]time.Time{}, telegramBase: "https://api.telegram.org"}
}

func (n *Notifier) Status() NotifyStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	return NotifyStatus{n.sent, n.suppressed, n.lastErr, n.lastSent}
}

// allow prüft Abklingzeit und Stundenlimit und zählt die Meldung.
func (n *Notifier) allow(key string, maxPerHour int) bool {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.recent) > 5000 || len(n.cmdSeen) > 5000 { // Speicher begrenzen
		for k, t := range n.recent {
			if now.Sub(t) > notifyCooldown {
				delete(n.recent, k)
			}
		}
		for k, t := range n.cmdSeen {
			if now.Sub(t) > time.Hour {
				delete(n.cmdSeen, k)
			}
		}
	}
	if t, ok := n.recent[key]; ok && now.Sub(t) < notifyCooldown {
		n.suppressed++
		return false
	}
	if now.Sub(n.hourStart) > time.Hour {
		n.hourStart, n.hourCount = now, 0
	}
	if n.hourCount >= maxPerHour {
		n.suppressed++
		return false
	}
	n.hourCount++
	n.recent[key] = now
	return true
}

// lootAllowed: höchstens drei Ködermeldungen je Adresse und Stunde. Wer viele Dateien holt und alle
// ausprobiert, verbraucht sonst das Stundenkontingent, und andere Meldungen fallen weg.
func (n *Notifier) lootAllowed(ip string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if now := time.Now(); n.lootSeen == nil || now.Sub(n.lootHour) > time.Hour {
		n.lootSeen, n.lootHour = map[string]int{}, now
	}
	n.lootSeen[ip]++
	return n.lootSeen[ip] <= 3
}

// push stellt eine Meldung ein; key bestimmt die Abklingzeit (gleiche Art und Quelle).
func (n *Notifier) push(nt notice, key string, maxPerHour int) {
	nt.Title, nt.Text = defang(nt.Title), defang(nt.Text) // enthält Angreifertext, auch im Wochenbericht
	if !n.allow(nt.Kind+"|"+key, maxPerHour) {
		return
	}
	select {
	case n.ch <- nt:
	default:
		n.mu.Lock()
		n.suppressed++
		n.mu.Unlock()
	}
}

func origin(lang string, e *Event) string {
	s := e.SrcIP
	if e.Country != "" {
		s += " (" + originIn(lang, e) + ")"
	}
	return s
}

// originIn: Ort und Land. Beide Namen sind deutsch gespeichert (geo.go), in anderen Sprachen
// steht deshalb der Ländercode.
func originIn(lang string, e *Event) string {
	if lang == quellsprache {
		return strings.Join(nonEmpty(e.City, e.CountryName), ", ")
	}
	return e.Country
}

// OnEvent wird vom Writer für jedes gespeicherte Ereignis aufgerufen. Darf nicht blockieren.
func (n *Notifier) OnEvent(e *Event) {
	c := n.cfg()
	if !c.Enabled || ownHidden(e.SrcIP) {
		return
	}
	nt := notice{IP: e.SrcIP, Time: e.TS}
	from := func() string { return origin(n.sprache(), e) } // erst beim Melden: läuft für jedes Ereignis
	ref := baitRef(e)
	// Gestohlene Köder: einmal je Kennung, Adresse und Dienst melden, mit der ganzen Spur. Danach
	// gelten für dieselbe Spur die übrigen Regeln, z. B. für angenommene Logins.
	if x, ok := n.loot.theft(ref); ok && e.baitNew && c.OnSevere && n.lootAllowed(failKey(e.SrcIP)) {
		nt.Kind, nt.Title = "severe", n.tr("Gestohlene Köderdaten benutzt")
		nt.Text = n.tr("Gestohlen am %s von %s (%s)\nBenutzt an %s, Port %d, von %s", x.TS.Local().Format("02.01.2006 15:04"), x.IP, lootFileName(x.File), e.Service, e.DstPort, from())
		n.push(nt, ref+nt.IP+e.Service, c.MaxPerHour)
		return
	}
	switch e.Type {
	case "login":
		if ref == "" && baitUsed(e) && c.OnSevere {
			nt.Kind, nt.Title = "severe", n.tr("Köder-Zugangsdaten benutzt")
			nt.Text = n.tr("%s auf Port %d von %s\nDer Angreifer hat Zugangsdaten aus einer Köderdatei des Web-Honeypots ausprobiert (Benutzer %s).", e.Service, e.DstPort, from(), e.Username)
			break
		}
		if !c.OnLogin || !strings.Contains(string(e.Data), `"success":true`) {
			return
		}
		nt.Kind, nt.Title = "login", n.tr("Erfolgreicher Login am Honeypot")
		nt.Text = n.tr("%s auf Port %d von %s\nZugangsdaten: %s / %s", e.Service, e.DstPort, from(), e.Username, e.Password)
	case "download":
		if !c.OnDownload || strings.Contains(string(e.Data), `"failed":true`) {
			return
		}
		nt.Kind, nt.Title = "download", n.tr("Angreifer hat eine Datei geladen")
		nt.Text = n.tr("%s von %s\n%s\nSHA-256: %s", e.Service, from(),
			clip(dataString(e.Data, "url")+dataString(e.Data, "filename"), 300), dataString(e.Data, "sha256"))
	case "command", "request":
		text, on, revealed := analysisText(e)
		severe := ""
		for _, id := range eventPatterns(e, text, on, revealed) {
			if patternByID[id].Sev >= 3 && !(id == "bait_used" && ref != "") {
				severe = patternByID[id].Name
				break
			}
		}
		switch {
		case severe != "" && c.OnSevere:
			nt.Kind, nt.Title = "severe", n.tr("Angriffsmuster erkannt: %s", transFertig(n.sprache(), severe))
			nt.Text = n.tr("%s auf Port %d von %s\n%s", e.Service, e.DstPort, from(), clip(strings.TrimSpace(text), 300))
		case e.Type == "command" && c.OnCommand && e.Session != "" && eventKind(e, false) == kindExec:
			n.mu.Lock()
			_, seen := n.cmdSeen[e.Session]
			n.cmdSeen[e.Session] = time.Now()
			n.mu.Unlock()
			if seen {
				return
			}
			nt.Kind, nt.Title = "command", n.tr("Befehle in einer Honeypot-Sitzung")
			nt.Text = n.tr("%s von %s\nErster Befehl: %s", e.Service, from(), clip(text, 300))
		default:
			return
		}
	default:
		return
	}
	n.push(nt, nt.IP, c.MaxPerHour)
}

// defangRe: Stellen, die Messenger als Erwähnung, Link oder Steuerbefehl lesen.
var defangRe = regexp.MustCompile(`(?i)\b(ht|f)tp(s?)://|@|<`)

// defang entschärft Angreifertext für Meldungen (N6 des dritten Audits): "@everyone",
// "@here" und "<!channel>" lösen in Discord, Slack und Mattermost keine Erwähnung aus,
// Adressen werden nicht zu anklickbaren Links ("hxxp://", wie in Sicherheitsmeldungen
// üblich). Zwischen @ und Name steht ein unsichtbares Leerzeichen (U+200B).
func defang(s string) string {
	return defangRe.ReplaceAllStringFunc(s, func(m string) string {
		switch {
		case m == "@":
			return "@\u200b"
		case m == "<":
			return "‹"
		case strings.HasPrefix(strings.ToLower(m), "f"):
			return "fxp" + m[3:]
		}
		return "hxxp" + m[4:]
	})
}

// Report verschickt einen Bericht (Wochenbericht) über die eingerichteten Wege.
func (n *Notifier) Report(title, text string) {
	c := n.cfg()
	if !c.Enabled {
		return
	}
	n.push(notice{Kind: "report", Title: title, Text: text, Time: time.Now()}, "report", c.MaxPerHour+1)
}

// Warn meldet eine kritische Systemwarnung (Sensor still, Netzsperre fehlt ...).
func (n *Notifier) Warn(text string) {
	c := n.cfg()
	if !c.Enabled || !c.OnWarning {
		return
	}
	n.push(notice{Kind: "warning", Title: n.tr("Hivornet: Warnung"), Text: text, Time: time.Now()}, clip(text, 60), c.MaxPerHour)
}

// Run verschickt Meldungen, bis stop geschlossen wird.
func (n *Notifier) Run(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case nt := <-n.ch:
			err := n.Send(n.cfg(), nt)
			n.mu.Lock()
			if err != nil {
				n.lastErr = hiveNow().Format("02.01. 15:04") + ": " + err.Error()
				log.Printf("Benachrichtigung: %v", err)
			} else {
				n.sent++
				n.lastSent = time.Now()
				n.lastErr = ""
			}
			n.mu.Unlock()
		}
	}
}

// Send schickt eine Meldung an alle eingerichteten Ziele und liefert den ersten Fehler.
// Ist kein Ziel eingerichtet, ist das ein Fehler (für den Test-Knopf in der UI).
func (n *Notifier) Send(c NotifyConfig, nt notice) error {
	var errs []string
	targets := 0
	try := func(name string, req *http.Request, err error) {
		targets++
		if err == nil {
			var resp *http.Response
			if resp, err = n.http.Do(req); err == nil {
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
				resp.Body.Close()
				if resp.StatusCode >= 300 {
					// Ein Auszug der Antwort zeigt, was der Empfänger bemängelt (z. B. fehlendes Feld).
					err = fmt.Errorf("Antwort %s", resp.Status)
					if detail := clip(strings.Join(strings.Fields(string(b)), " "), 200); detail != "" {
						err = fmt.Errorf("Antwort %s: %s", resp.Status, detail)
					}
				}
			}
		}
		if err != nil {
			// Adressen sind selbst Geheimnisse (ntfy-Thema, Webhook-Token im Pfad, Telegram-Token):
			// bei Netzwerkfehlern nur Vorgang und Ursache, nie die Adresse. Der Text ist für die
			// Leserolle sichtbar (/api/system).
			var ue *url.Error
			msg := err.Error()
			if errors.As(err, &ue) {
				msg = ue.Op + ": " + ue.Err.Error()
			}
			for _, s := range []string{c.TelegramToken, c.NtfyURL, c.WebhookURL, c.NtfyToken} {
				if s != "" {
					msg = strings.ReplaceAll(msg, s, "…")
				}
			}
			for _, raw := range []string{c.NtfyURL, c.WebhookURL} { // auch Teile (Pfad, Thema)
				if u, perr := url.Parse(raw); perr == nil && len(u.Path) > 1 {
					msg = strings.ReplaceAll(msg, u.Path, "/…")
				}
			}
			errs = append(errs, name+": "+msg)
		}
	}
	if c.NtfyURL != "" {
		req, err := http.NewRequest("POST", c.NtfyURL, strings.NewReader(nt.Text))
		if err == nil {
			// Kopfzeilen dürfen nur ASCII enthalten; ntfy versteht RFC 2047 für den Titel.
			req.Header.Set("Title", asciiHeader(nt.Title))
			req.Header.Set("Tags", "honeybee")
			if nt.Kind == "login" || nt.Kind == "severe" || nt.Kind == "warning" {
				req.Header.Set("Priority", "high")
			}
			if c.NtfyToken != "" {
				req.Header.Set("Authorization", "Bearer "+c.NtfyToken)
			}
		}
		try("ntfy", req, err)
	}
	if c.TelegramToken != "" && c.TelegramChat != "" {
		body, _ := json.Marshal(map[string]any{"chat_id": c.TelegramChat, "text": nt.Title + "\n\n" + nt.Text, "disable_web_page_preview": true})
		req, err := http.NewRequest("POST", n.telegramBase+"/bot"+c.TelegramToken+"/sendMessage", bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
		try("Telegram", req, err)
	}
	if c.WebhookURL != "" {
		body, _ := json.Marshal(webhookBody(nt))
		req, err := http.NewRequest("POST", c.WebhookURL, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
		try("Webhook", req, err)
	}
	if c.EmailTo != "" {
		targets++
		if err := sendMail(c, nt, nil); err != nil {
			msg := err.Error()
			for _, s := range []string{c.EmailPassword, c.EmailUser, c.EmailTo, c.EmailFrom} {
				if s != "" {
					msg = strings.ReplaceAll(msg, s, "…")
				}
			}
			errs = append(errs, n.tr("E-Mail: %s", msg))
		}
	}
	if targets == 0 {
		return fmt.Errorf("kein Ziel eingerichtet (E-Mail, ntfy, Telegram oder Webhook)")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// webhookBody: die Felder der Meldung (title, text, kind, ip, time) und zusätzlich
// "content" mit Titel und Text, damit Discord-Webhooks die Meldung annehmen (Discord
// verlangt dieses Feld, höchstens 2000 Zeichen; Slack und Mattermost lesen "text").
func webhookBody(nt notice) map[string]any {
	m := map[string]any{"kind": nt.Kind, "title": nt.Title, "text": nt.Text, "time": nt.Time,
		"content": clip(nt.Title+"\n"+nt.Text, 1900),
		// Discord: keine Erwähnungen auslösen, egal was im Text steht (N6)
		"allowed_mentions": map[string]any{"parse": []string{}}}
	if nt.IP != "" {
		m["ip"] = nt.IP
	}
	return m
}

// asciiHeader ersetzt Umlaute; bleiben andere Schriftzeichen übrig (Chinesisch, Arabisch …), wird
// der Titel nach RFC 2047 kodiert, das ntfy versteht. Kopfzeilen dürfen nur ASCII enthalten.
func asciiHeader(s string) string {
	s = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "Ä", "Ae", "Ö", "Oe", "Ü", "Ue", "ß", "ss", "„", "\"", "“", "\"", "–", "-").Replace(s)
	if strings.ContainsFunc(s, func(r rune) bool { return r > 0x7f && unicode.IsLetter(r) }) {
		return mime.BEncoding.Encode("utf-8", s)
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// watchWarnings meldet neu aufgetretene kritische Warnungen (jede höchstens alle 6 Stunden).
func (h *Hive) watchWarnings(stop <-chan struct{}) {
	seen := map[string]time.Time{}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		for _, w := range h.warnings() {
			if w.Level != "critical" {
				continue
			}
			// Zahlen ändern sich laufend ("seit 3 Min"): Schlüssel ohne Ziffern bilden.
			key := strings.Map(func(r rune) rune {
				if r >= '0' && r <= '9' {
					return -1
				}
				return r
			}, w.Text)
			if time.Since(seen[key]) > 6*time.Hour {
				seen[key] = time.Now()
				h.notifier.Warn(w.satz.in(h.ausgabesprache()))
			}
		}
	}
}

// testNotify: Knopf "Testnachricht senden" in den Einstellungen.
func (h *Hive) testNotify(w http.ResponseWriter, r *http.Request) {
	err := h.notifier.Send(h.Extras().Notify, notice{Kind: "test", Title: h.tr("Hivornet: Testnachricht"),
		Text: h.tr("Die Benachrichtigungen sind eingerichtet."), Time: time.Now()})
	if err != nil {
		httpErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
