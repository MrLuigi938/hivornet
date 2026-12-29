package main

// Automatische Meldung an AbuseIPDB (POST /api/v2/report).
//
// Regeln (Stand der API-Dokumentation docs.abuseipdb.com, November 2026):
//   - Gemeldet wird erst ein echter Angriffsversuch: Login-Versuche (auch Befehle an der
//     Login-Abfrage), Exploit-Muster bei Web-Anfragen, ausgeführte Befehle, Downloads.
//     Reines Abtasten, Protokoll-Abfragen und TLS-Handshakes nicht.
//   - Nie: private oder eigene Adressen (ownnet.go), Angriffe, die nur über UDP kamen
//     (Absender fälschbar), und, wenn eingestellt, Forschungsscanner (scanner.go).
//   - Kategorie nach Art (abuseCategories), Kommentar auf Englisch ohne Passwörter, ohne
//     IP-Adressen und ohne Hostnamen des Honeypots (abuseComment, scrubComment).
//   - AbuseIPDB nimmt dieselbe IP höchstens alle 15 Minuten an; Hivornet meldet eine IP
//     höchstens einmal je eingestelltem Abstand (Standard 24 h, mindestens 1 h) und nur so
//     viele Meldungen am Tag wie eingestellt (Standard 50; das Kontingent ist 1.000).
//   - Standardmäßig aus; der Probemodus schreibt nur ins Protokoll ("würde melden").
//   - Kontingent aus den Kopfzeilen X-RateLimit-Limit/-Remaining; bei 429 Pause bis
//     Retry-After. Fehler und Kontingent zeigt die UI.
//
// Der Hive prüft alle 5 Minuten die Angriffe der letzten 30 Minuten.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AbuseReportConfig struct {
	Enabled         bool `json:"enabled"`
	DryRun          bool `json:"dry_run"`           // nur protokollieren, nichts senden
	DailyLimit      int  `json:"daily_limit"`       // Meldungen je 24 h
	IntervalHours   int  `json:"interval_hours"`    // Abstand je IP
	SkipScanners    bool `json:"skip_scanners"`     // Forschungsscanner nicht melden
	IncludeWebProbe bool `json:"include_web_probe"` // auch Geheimnis-Suche (.env, .git) als Web-Angriff melden
}

func defaultAbuseReport() AbuseReportConfig {
	return AbuseReportConfig{DryRun: true, DailyLimit: 50, IntervalHours: 24, SkipScanners: true}
}

func (c *AbuseReportConfig) validate() error {
	if c.DailyLimit < 1 || c.DailyLimit > 1000 {
		return fmt.Errorf("AbuseIPDB: Meldungen pro Tag 1 bis 1000")
	}
	if c.IntervalHours < 1 || c.IntervalHours > 24*30 {
		return fmt.Errorf("AbuseIPDB: Abstand je IP 1 bis 720 Stunden")
	}
	return nil
}

// AbuseIPDB-Kategorien (www.abuseipdb.com/categories)
const (
	catFTPBrute  = 5
	catPortScan  = 14
	catHacking   = 15
	catSQLi      = 16
	catBrute     = 18
	catExploited = 20
	catWebApp    = 21
	catSSH       = 22
	catIoT       = 23
	catEmailSpam = 11
)

// udpServices: Dienste über UDP. Der Absender ist fälschbar (bei Reflexions-Diensten ist er
// meist das Opfer selbst), daher nie melden und nicht in die Blockliste.
var udpServices = map[string]bool{"sip": true, "snmp": true, "dns": true, "ntp": true, "ssdp": true, "memcached": true, "cldap": true}

// webExploitTags: Muster, die bei Web-Anfragen als Angriff gelten (nicht nur Erkundung).
var webExploitTags = map[string]bool{"web_rce": true, "log4shell": true, "java4shell": true, "iot_exploit": true, "traversal": true, "sqli": true}

// abuseVerdict: Soll der Angriff gemeldet werden? Liefert Kategorien oder den Grund dagegen.
func abuseVerdict(a *Attack, cfg AbuseReportConfig) (cats []int, why string) {
	ip := net.ParseIP(a.IP)
	switch {
	case ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || isOwnIP(a.IP) || cgnat.Contains(ip):
		return nil, N("eigene oder private Adresse")
	case cfg.SkipScanners && a.Scanner != "" && a.scannerExempt(): // scanner.go
		return nil, N("Forschungsscanner (" + a.Scanner + ")")
	}
	tcp := false
	for _, s := range a.Services {
		if !udpServices[s] {
			tcp = true
		}
	}
	if !tcp {
		return nil, N("nur UDP (Absender fälschbar)")
	}
	set := map[int]bool{}
	c := a.Counts
	logins := a.realLogins()
	if logins > 0 || c["prompt"] > 0 {
		if logins >= bruteMin {
			set[catBrute] = true
		}
		for s, n := range a.loginSvc {
			if n <= a.softSvc[s] {
				continue
			}
			switch s {
			case "ssh":
				set[catSSH] = true
			case "ftp":
				if n-a.softSvc[s] >= bruteMin {
					set[catFTPBrute] = true
				}
			case "telnet":
				set[catIoT] = true
			}
		}
		if c["prompt"] > 0 {
			set[catIoT] = true
		}
		if len(set) == 0 { // einzelner Versuch an einem anderen Dienst
			set[catHacking] = true
		}
	}
	if len(a.CVEs) > 0 {
		set[catWebApp] = true
	}
	for _, t := range a.Tags {
		if webExploitTags[t.Key] || cfg.IncludeWebProbe && (t.Key == "secret_hunt" || t.Key == "cms_login") {
			set[catWebApp] = true
		}
		switch t.Key {
		case "sqli":
			set[catSQLi] = true
		case "iot_exploit", "iot_botnet":
			set[catIoT] = true
		}
	}
	if c["command"] > 0 || c["download"] > 0 {
		set[catHacking] = true
		if a.svc["ssh"] {
			set[catSSH] = true
		}
	}
	if len(set) == 0 {
		return nil, N("kein Angriffsversuch (nur Abtasten oder Abfragen)")
	}
	for k := range set {
		cats = append(cats, k)
	}
	sort.Ints(cats)
	return cats, ""
}

// bruteMin: Ab so vielen Anmeldeversuchen spricht die Meldung von Brute-Force.
const bruteMin = 3

// realLogins: Anmeldeversuche mit Zugangsdaten. SNMP-Abfragen, RDP-Verbindungen, die nur einen Namen
// ankündigen, und anonyme FTP-Anmeldungen sind Abtasten.
func (a *Attack) realLogins() int {
	n := a.Counts["login"] - a.loginSvc["snmp"]
	for _, k := range a.softSvc {
		n -= k
	}
	return max(n, 0)
}

var abuseSvcName = map[string]string{"ssh": "SSH", "telnet": "Telnet", "ftp": "FTP", "mysql": "MySQL", "redis": "Redis",
	"smtp": "SMTP", "vnc": "VNC", "rdp": "RDP", "http": "HTTP", "https": "HTTPS", "dockerapi": "Docker API"}

var safeUser = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,24}$`)

// ipEcho: Dienste, die nur die eigene Adresse zurückgeben.
var ipEcho = regexp.MustCompile(`(?i)^(https?://)?([\w-]+\.)*(ifconfig\.(me|co|io)|ipinfo\.io|ipify\.org|icanhazip\.com|ident\.me|ip-api\.com|ipecho\.net|checkip\.amazonaws\.com|checkip\.dyndns\.(org|com)|myip\.opendns\.com|api\.ip\.sb|ip\.sb|myexternalip\.com|wtfismyip\.com)([/:?]|$)`)

// abuseComment: Bericht für AbuseIPDB (höchstens 1.000 Zeichen, englisch), ohne Passwörter, eigene
// Adressen und Hostnamen. Die Abschnitte stehen nach Wichtigkeit; was nicht mehr passt, fällt weg statt
// mitten im Wort abgeschnitten zu werden. Adressen von Schadsoftware sind entschärft (hxxp, [.]).
func abuseComment(a *Attack, scrub []string) string {
	// Passwörter aus den Anmeldeversuchen (mindestens 6 Zeichen, nicht zugleich ein Benutzername), damit sie
	// nicht über Befehle, Pfade oder Adressen hinausgehen. Benutzernamen und Kopf bleiben unangetastet.
	users := map[string]bool{}
	for _, cr := range a.Creds {
		u, _, _ := strings.Cut(cr.Key, " / ")
		users[u] = true
	}
	var secrets []string
	for _, k := range append(credKeys(a.Creds), a.SuccessCred) {
		if _, pw, ok := strings.Cut(k, " / "); ok && len(pw) >= 6 && !users[pw] {
			secrets = append(secrets, pw)
		}
	}
	// san: Angreifer-Eingaben in dieser Reihenfolge säubern: Passwörter, eigene Adressen und Namen,
	// dann entschärfen. Erst danach wird gekürzt, sonst erkennt der Filter eine halbe IP nicht mehr.
	san := func(s string) string { return abuseDefang(scrubComment(abuseHidePasswords(s, secrets), scrub)) }
	var parts []string
	// 1. Wann, wie lange, welche Dienste
	var svcs []string
	for _, s := range a.Services {
		n, ok := abuseSvcName[s]
		if !ok {
			n = strings.ToUpper(s)
		}
		svcs = append(svcs, n)
	}
	head := "Honeypot"
	if len(svcs) > 0 {
		head += " (" + strings.Join(svcs, ", ") + ")"
	}
	if a.First > 0 && a.Last >= a.First {
		f, l := time.UnixMilli(a.First).UTC(), time.UnixMilli(a.Last).UTC()
		head += ": " + f.Format("2006-01-02 15:04")
		if l.Sub(f) >= time.Minute {
			if l.Format("2006-01-02") == f.Format("2006-01-02") {
				head += "-" + l.Format("15:04")
			} else {
				head += " to " + l.Format("2006-01-02 15:04")
			}
		}
		head += " UTC"
		if d := l.Sub(f); d >= time.Minute {
			head += " (" + abuseDur(d) + ")"
		}
	}
	if a.Events > 0 {
		head += fmt.Sprintf(", %d events", a.Events)
	}
	parts = append(parts, head)

	// 2. Lücken und Angriffsmuster
	if len(a.CVEs) > 0 {
		var ids []string
		for _, c := range a.CVEs {
			id := c.Key
			if c.Label != "" && c.Label != c.Key && len(ids) < 3 {
				id += " (" + clip(c.Label, 40) + ")"
			}
			ids = append(ids, id)
		}
		parts = append(parts, "Exploit attempt: "+strings.Join(ids, ", "))
	} else if len(a.Exploits) > 0 {
		var ps []string
		for _, e := range a.Exploits {
			if e.Kind == "exploit" && len(ps) < 3 {
				ps = append(ps, clip(e.Product, 30))
			}
		}
		if len(ps) > 0 {
			parts = append(parts, "Exploit attempt against "+strings.Join(ps, ", "))
		}
	}

	// 3. Anmeldeversuche
	if n := a.realLogins(); n > 0 {
		users := map[string]bool{}
		var list []string
		for _, cr := range a.Creds {
			u, _, _ := strings.Cut(cr.Key, " / ")
			u = strings.TrimSuffix(u, " (RDP-Cookie)")
			if safeUser.MatchString(u) && !users[u] && len(list) < 8 {
				users[u] = true
				list = append(list, u)
			}
		}
		t := fmt.Sprintf("Brute force: %d login attempts", n)
		if n == 1 {
			t = "1 login attempt"
		} else if n < bruteMin {
			t = fmt.Sprintf("%d login attempts", n)
		}
		if a.CredsDistinct > 1 {
			t += fmt.Sprintf(" with %d credential pairs", a.CredsDistinct)
		}
		if len(list) > 0 {
			t += ", users " + strings.Join(list, ", ")
		}
		if a.Success {
			if a.okSvc == "" || a.okSvc == "ssh" || a.okSvc == "telnet" {
				t += "; got a (fake) shell"
			} else {
				t += "; login accepted by the honeypot"
			}
		}
		parts = append(parts, t)
	}
	if a.Counts["prompt"] > 0 {
		parts = append(parts, "Shell commands typed at the telnet login prompt")
	}

	// 4. Befehle nach der Anmeldung, Nachladen, Prüfsummen
	if n := a.Counts["command"]; n > 0 {
		var cmds []string
		used := 0
		for _, c := range a.Commands {
			c = strings.Join(strings.Fields(c), " ")
			if c == "" {
				continue
			}
			c = clip(san(c), 90)
			if used+len(c) > 260 || len(cmds) >= 6 {
				break
			}
			used += len(c) + 2
			cmds = append(cmds, c)
		}
		t := fmt.Sprintf("%d commands", n)
		if len(cmds) > 0 {
			t += ": " + strings.Join(cmds, "; ")
			if len(cmds) < len(a.Commands) {
				t += " ..."
			}
		}
		parts = append(parts, t)
	}
	if len(a.URLs) > 0 || a.Counts["download"] > 0 {
		var us []string
		for _, u := range a.URLs {
			if len(us) < 3 && !ipEcho.MatchString(u) {
				us = append(us, clip(san(u), 100))
			}
		}
		// Schadsoftware nur, wenn wirklich etwas geladen oder gestartet werden sollte; eine Adresse in einem
		// Befehl allein belegt das nicht.
		t := "Tried to fetch"
		if a.Counts["download"] > 0 || slices.ContainsFunc(a.Tags, func(t Count) bool { return t.Key == "download_exec" }) {
			t = "Malware download"
			if len(us) > 0 {
				t += " from"
			}
		}
		if len(us) > 0 || t == "Malware download" {
			parts = append(parts, strings.TrimSpace(t+" "+strings.Join(us, ", ")))
		}
	}
	if len(a.Pools) > 0 {
		parts = append(parts, "Crypto mining to "+clip(san(strings.Join(a.Pools[:min(2, len(a.Pools))], ", ")), 120))
	}
	if len(a.Forwards) > 0 {
		parts = append(parts, fmt.Sprintf("Tried to use the host as SSH proxy (%d targets)", len(a.Forwards)))
	}

	// 5. Erkannte Muster (Kennungen, englische Plattform)
	var tags []string
	for _, t := range a.Tags {
		if t.Key == "tls_on_plain" || t.Key == "recon" {
			continue
		}
		tags = append(tags, strings.ReplaceAll(t.Key, "_", " "))
	}
	if len(tags) > 0 {
		parts = append(parts, "Detected: "+strings.Join(tags, ", "))
	}

	// 6. Web-Anfragen
	if len(a.Paths) > 0 {
		var ps []string
		for _, p := range a.Paths {
			if len(ps) < 4 {
				ps = append(ps, clip(san(p.Key), 60))
			}
		}
		t := "Requests: " + strings.Join(ps, ", ")
		if a.PathsDistinct > len(ps) {
			t += fmt.Sprintf(" (+%d more)", a.PathsDistinct-len(ps))
		}
		parts = append(parts, t)
	}

	// 7. Werkzeug: Client-Kennung und Fingerabdrücke
	var tool []string
	for _, c := range a.Clients {
		if len(tool) < 2 {
			tool = append(tool, clip(san(c), 50))
		}
	}
	for _, f := range a.Fingerprints {
		if strings.HasPrefix(f, "HASSH ") || strings.HasPrefix(f, "JA4 ") {
			tool = append(tool, f)
			if len(tool) >= 4 {
				break
			}
		}
	}
	if len(tool) > 0 {
		parts = append(parts, "Client: "+strings.Join(tool, ", "))
	}

	// 8. Tarpit, Ports, MITRE
	if a.TarpitConns > 0 && a.TarpitMs >= 60000 {
		parts = append(parts, fmt.Sprintf("Held in tarpit for %s", abuseDur(time.Duration(a.TarpitMs)*time.Millisecond)))
	}
	if len(a.Ports) > 0 && len(a.Ports) <= 10 {
		var ps []string
		for _, p := range a.Ports {
			ps = append(ps, strconv.Itoa(p))
		}
		parts = append(parts, "Ports "+strings.Join(ps, ","))
	}
	if len(a.Mitre) > 0 {
		parts = append(parts, "ATT&CK "+strings.Join(a.Mitre[:min(5, len(a.Mitre))], ", "))
	}

	out := ""
	for _, p := range parts {
		p = abuseDefang(scrubComment(p, scrub)) // übrige Abschnitte (Kopf, Muster, Ports): dieselbe Säuberung, ohne Passwörter
		next := p
		if out != "" {
			next = out + ". " + p
		}
		if len(next) > 1000 {
			continue // passt nicht mehr; ein späterer, kürzerer Abschnitt vielleicht schon
		}
		out = next
	}
	return out
}

// abuseDur: Dauer kurz und englisch (45 min, 3 h 10 min, 2 d).
func abuseDur(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d d", int(d.Hours()/24))
	case d >= time.Hour:
		h, m := int(d.Hours()), int(d.Minutes())%60
		if m == 0 {
			return fmt.Sprintf("%d h", h)
		}
		return fmt.Sprintf("%d h %d min", h, m)
	default:
		return fmt.Sprintf("%d min", max(1, int(d.Minutes())))
	}
}

var (
	defangURL      = regexp.MustCompile(`(?i)\b(https?|s?ftp|tftp|wss?)(:/+|:\\+)([^\s/\\'"]+)`)
	defangBareHost = regexp.MustCompile(`(?i)(^|[\s'"=(])((?:[a-z0-9-]+\.)+[a-z]{2,})([/:])`)
)

// abuseDefang macht Adressen nicht anklickbar: http://u:pw@x.example/a -> hxxp://x[.]example/a,
// auch bei Großschreibung, Backslashes und Domains ohne Schema vor einem / oder :.
func abuseDefang(s string) string {
	s = defangURL.ReplaceAllStringFunc(s, func(m string) string {
		p := defangURL.FindStringSubmatch(m)
		sch := strings.ToLower(p[1])
		sch = strings.NewReplacer("https", "hxxps", "http", "hxxp", "sftp", "sfxp", "tftp", "tfxp", "ftp", "fxp", "wss", "wxs", "ws", "wx").Replace(sch)
		host := p[3]
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:] // Zugangsdaten in der Adresse nie mitschicken
		}
		return sch + "://" + strings.ReplaceAll(host, ".", "[.]")
	})
	return defangBareHost.ReplaceAllStringFunc(s, func(m string) string {
		p := defangBareHost.FindStringSubmatch(m)
		return p[1] + strings.ReplaceAll(p[2], ".", "[.]") + p[3]
	})
}

func credKeys(cs []Count) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Key)
	}
	return out
}

// abuseHidePasswords ersetzt Passwörter aus den Anmeldeversuchen (falls sie in Befehlen auftauchen).
func abuseHidePasswords(s string, secrets []string) string {
	for _, pw := range secrets {
		s = strings.ReplaceAll(s, pw, "[password]")
	}
	return s
}

var (
	ipv4Re = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	ipv6Re = regexp.MustCompile(`(?i)\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b`)
)

// scrubComment entfernt IP-Adressen und die Namen des Honeypots, kürzt auf 1.000 Zeichen.
func scrubComment(s string, names []string) string {
	s = ipv4Re.ReplaceAllString(s, "[ip]")
	s = ipv6Re.ReplaceAllString(s, "[ip]")
	for _, n := range names {
		if len(n) >= 3 {
			s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(n)).ReplaceAllString(s, "[host]")
		}
	}
	// Deutsche Umlaute der Art-Namen für die englische Plattform umschreiben
	s = strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "Ä", "Ae", "Ö", "Oe", "Ü", "Ue", "ß", "ss").Replace(s)
	return clip(s, 1000)
}

// ---- Protokoll und Zustand ----

type abuseLogEntry struct {
	Time       time.Time `json:"time"`
	IP         string    `json:"ip"`
	Categories []int     `json:"categories"`
	Comment    string    `json:"comment"`
	Status     string    `json:"status"` // dry | ok | error
	Error      string    `json:"error,omitempty"`
	Score      int       `json:"score,omitempty"`
}

type abuseReporter struct {
	sent       []int64 // Zeitpunkte der Meldungen (s), Probemodus negativ
	mu         sync.Mutex
	st         *Store
	log        []abuseLogEntry
	limit      int // X-RateLimit-Limit
	remaining  int // X-RateLimit-Remaining (-1 = unbekannt)
	pauseUntil time.Time
	lastErr    string
	lastRun    time.Time
}

const abuseLogMax = 200

func (r *abuseReporter) add(e abuseLogEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := e.Time.Unix(); e.Status == "ok" || e.Status == "dry" {
		if e.Status == "dry" {
			s = -s
		}
		cut := e.Time.Add(-15 * 24 * time.Hour).Unix() // Wochenbericht
		r.sent = append(slices.DeleteFunc(r.sent, func(x int64) bool { return max(x, -x) < cut }), s)
		if r.st != nil {
			b, _ := json.Marshal(r.sent)
			r.st.SetKV("abuse_report_sent", string(b))
		}
	}
	r.log = append([]abuseLogEntry{e}, r.log...)
	if len(r.log) > abuseLogMax {
		r.log = r.log[:abuseLogMax]
	}
	if r.st != nil { // überlebt Neustarts (Tageslimit)
		b, _ := json.Marshal(r.log)
		r.st.SetKV("abuse_report_log", string(b))
	}
}

func (r *abuseReporter) load(st *Store) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.st, r.remaining = st, -1
	if v, ok := st.GetKV("abuse_report_log"); ok {
		json.Unmarshal([]byte(v), &r.log)
	}
	if v, ok := st.GetKV("abuse_report_sent"); ok {
		json.Unmarshal([]byte(v), &r.sent)
	} else { // Stand vor 1.0
		for _, e := range r.log {
			switch e.Status {
			case "ok":
				r.sent = append(r.sent, e.Time.Unix())
			case "dry":
				r.sent = append(r.sent, -e.Time.Unix())
			}
		}
	}
}

// sentSince: echte (bzw. im Probemodus angenommene) Meldungen seit t. Gezählt wird nicht im Protokoll, das
// nur die letzten 200 Einträge behält; ein höheres Tageslimit griffe sonst nie.
func (r *abuseReporter) sentSince(t time.Time, dry bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, x := range r.sent {
		if max(x, -x) > t.Unix() && (x > 0 || dry) {
			n++
		}
	}
	return n
}

var abuseReportHTTP = &http.Client{Timeout: 20 * time.Second, CheckRedirect: keyRedirect}

// honeypotNames: Hostnamen der Sensoren und des Hive, die nie in Kommentaren stehen dürfen.
func (h *Hive) honeypotNames() []string {
	var out []string
	if rs, err := h.st.db.Query(`SELECT v FROM kv WHERE k = 'sensor_config' OR k LIKE 'sensor_config:%'`); err == nil {
		for rs.Next() {
			var v string
			var c struct {
				Hostname string `json:"hostname"`
			}
			if rs.Scan(&v) == nil && json.Unmarshal([]byte(v), &c) == nil && c.Hostname != "" {
				out = append(out, c.Hostname)
			}
		}
		rs.Close()
	}
	if n, err := os.Hostname(); err == nil {
		out = append(out, n)
	}
	for _, s := range h.sensors.All() {
		out = append(out, s.Sensor)
	}
	return append(out, h.Extras().OwnIP.Names...) // eigene Domains und DynDNS-Namen (ownip.go)
}

// abuseRound prüft die Angriffe der letzten 30 Minuten und meldet, was die Regeln erlauben.
func (h *Hive) abuseRound(ctx context.Context) {
	x := h.Extras()
	cfg := x.AbuseReport
	if !cfg.Enabled || x.AbuseIPDBKey == "" {
		return
	}
	r := &h.abuse
	r.mu.Lock()
	paused := time.Now().Before(r.pauseUntil)
	r.lastRun = time.Now()
	r.mu.Unlock()
	if paused {
		return
	}
	untrusted := h.untrustedSensors() // protect.go: gefälschte Ereignisse sollen niemanden melden
	delay := x.reportDelay()          // delay.go: erst melden, wenn die IP so lange still ist
	winStart := time.Now().Add(-30*time.Minute - delay)
	list, _, err := h.loadAttacksSkip(ctx, winStart, nil, untrusted)
	if err != nil {
		return
	}
	var waits []reportWait
	defer func() { h.share.setWaits("abuseipdb", waits) }()
	names := h.honeypotNames()
	interval := time.Duration(cfg.IntervalHours) * time.Hour
	source := "abuse_report"
	if cfg.DryRun {
		source = "abuse_report_dry"
	}
	for _, a := range list {
		if r.sentSince(time.Now().Add(-24*time.Hour), cfg.DryRun) >= cfg.DailyLimit {
			return
		}
		if _, _, seen := h.st.lookupGet("ip:"+a.IP, source, interval); seen {
			continue
		}
		// Der Angriff kann vor dem Zeitfenster begonnen haben: dann ganz laden, sonst stimmen Dauer, Zahlen
		// und Stufe in der Meldung nicht.
		if a.First < winStart.Add(attackGap).UnixMilli() && !time.Now().Before(time.UnixMilli(a.Last).Add(delay)) {
			if full, _, err := h.loadAttacksSkip(ctx, winStart.Add(-48*time.Hour), []string{a.IP}, untrusted); err == nil {
				for _, f := range full {
					if f.Last == a.Last {
						a = f
					}
				}
			}
		}
		cats, why := abuseVerdict(a, cfg)
		if why != "" || !trustedAttack(a, untrusted) || h.neverBlock(a.IP) {
			continue
		}
		if until := time.UnixMilli(a.Last).Add(delay); time.Now().Before(until) {
			waits = append(waits, reportWait{Subject: a.IP, Until: until, Detail: waitText(until)})
			continue
		}
		e := abuseLogEntry{Time: time.Now(), IP: a.IP, Categories: cats, Comment: abuseComment(a, names)}
		if cfg.DryRun {
			e.Status = "dry"
		} else {
			e.Score, err = h.sendAbuseReport(ctx, x.AbuseIPDBKey, a, e)
			e.Status = "ok"
			if err != nil {
				e.Status, e.Error = "error", err.Error()
			}
		}
		r.add(e)
		if e.Status != "error" {
			h.st.lookupPut("ip:"+a.IP, source, e.Status)
		}
		r.mu.Lock()
		stop := time.Now().Before(r.pauseUntil)
		r.mu.Unlock()
		if stop {
			return
		}
	}
}

func (h *Hive) sendAbuseReport(ctx context.Context, key string, a *Attack, e abuseLogEntry) (int, error) {
	var cats []string
	for _, c := range e.Categories {
		cats = append(cats, strconv.Itoa(c))
	}
	form := url.Values{"ip": {a.IP}, "categories": {strings.Join(cats, ",")}, "comment": {e.Comment},
		"timestamp": {time.UnixMilli(a.First).UTC().Format(time.RFC3339)}}
	req, _ := http.NewRequestWithContext(ctx, "POST", abuseBase+"/api/v2/report", strings.NewReader(form.Encode()))
	req.Header.Set("Key", key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := abuseReportHTTP.Do(req)
	if err != nil {
		h.abuseErr("AbuseIPDB nicht erreichbar")
		return 0, fmt.Errorf("AbuseIPDB nicht erreichbar")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	r := &h.abuse
	r.mu.Lock()
	if v, err := strconv.Atoi(resp.Header.Get("X-RateLimit-Limit")); err == nil {
		r.limit = v
	}
	if v, err := strconv.Atoi(resp.Header.Get("X-RateLimit-Remaining")); err == nil {
		r.remaining = v
	}
	if resp.StatusCode == 429 {
		wait := time.Hour
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			wait = time.Duration(min(s, 86400)) * time.Second
		}
		// "same IP once in 15 minutes" betrifft nur diese IP, nicht alle Meldungen
		if !strings.Contains(string(raw), "once in 15 minutes") {
			r.pauseUntil = time.Now().Add(wait)
		}
	}
	// Schlüssel abgelehnt oder Störung bei AbuseIPDB: nicht jede weitere IP dagegen schicken,
	// sondern warten (sonst füllt ein falscher Schlüssel das Protokoll alle 5 Minuten neu).
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		r.pauseUntil = time.Now().Add(time.Hour)
	case resp.StatusCode >= 500:
		r.pauseUntil = time.Now().Add(15 * time.Minute)
	}
	r.mu.Unlock()
	var out struct {
		Data struct {
			Score int `json:"abuseConfidenceScore"`
		} `json:"data"`
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	json.Unmarshal(raw, &out)
	if resp.StatusCode != 200 {
		msg := N("AbuseIPDB antwortet " + resp.Status)
		if len(out.Errors) > 0 {
			msg += ": " + clip(out.Errors[0].Detail, 200)
		}
		h.abuseErr(msg)
		return 0, fmt.Errorf("%s", msg)
	}
	h.abuseErr("")
	return out.Data.Score, nil
}

func (h *Hive) abuseErr(s string) {
	h.abuse.mu.Lock()
	h.abuse.lastErr = s
	h.abuse.mu.Unlock()
	if s != "" {
		log.Printf("AbuseIPDB-Meldung: %s", s)
	}
}

func (h *Hive) runAbuseReports(stop <-chan struct{}) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		h.abuseRound(ctx)
		cancel()
	}
}

// abuseLog: GET /api/abuse/log – Protokoll, Kontingent, letzter Fehler.
func (h *Hive) abuseLog(w http.ResponseWriter, r *http.Request) {
	a := &h.abuse
	a.mu.Lock()
	defer a.mu.Unlock()
	log := a.log
	if log == nil {
		log = []abuseLogEntry{}
	}
	var pause any
	if time.Now().Before(a.pauseUntil) {
		pause = a.pauseUntil
	}
	var last any
	if !a.lastRun.IsZero() {
		last = a.lastRun
	}
	day := 0
	for _, e := range a.log {
		if e.Time.After(time.Now().Add(-24*time.Hour)) && e.Status == "ok" {
			day++
		}
	}
	writeJSON(w, map[string]any{"log": log, "limit": a.limit, "remaining": a.remaining, "pause_until": pause,
		"last_error": a.lastErr, "last_run": last, "sent_24h": day, "waiting": h.share.waitList("abuseipdb")})
}
