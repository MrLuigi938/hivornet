package main

// Angriffe: Ereignisse einer IP gehören zu einem Angriff, solange zwischen zwei
// Ereignissen weniger als attackGap liegt. Die Web-UI zeigt Angriffe statt einzelner
// Ereignisse (Seite "Angriffe", Dashboard "Gerade aktiv"); jeder Angriff trägt eine
// Zusammenfassung, eine Stufe (wie weit der Angreifer kam) und eine vermutete Art.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	attackGap     = 15 * time.Minute
	attackScanMax = 500000 // höchstens so viele Ereignisse je Abfrage lesen (die neuesten)
)

// Stufen: was der Angreifer höchstens erreicht hat.
const (
	stufeScan     = 0 // nur Verbindungen, Banner, Client-Version
	stufeVersuch  = 1 // Login-Versuche, Web-Anfragen, Daten
	stufeLogin    = 2 // Login (zum Schein) angenommen
	stufeBefehle  = 3 // Befehle ausgeführt
	stufeDownload = 4 // Datei nachgeladen
)

type Attack struct {
	ID            string         `json:"id"`
	IP            string         `json:"ip"`
	Country       string         `json:"country,omitempty"`
	CountryName   string         `json:"country_name,omitempty"`
	City          string         `json:"city,omitempty"`
	Lat           float64        `json:"lat,omitempty"`
	Lon           float64        `json:"lon,omitempty"`
	ASN           int            `json:"asn,omitempty"`
	ASOrg         string         `json:"as_org,omitempty"`
	First         int64          `json:"first"`
	Last          int64          `json:"last"`
	Events        int            `json:"events"`
	Counts        map[string]int `json:"counts"`
	Services      []string       `json:"services"`
	Ports         []int          `json:"ports"`
	Creds         []Count        `json:"creds,omitempty"`
	CredsDistinct int            `json:"creds_distinct,omitempty"`
	Paths         []Count        `json:"paths,omitempty"`
	PathsDistinct int            `json:"paths_distinct,omitempty"`
	Commands      []string       `json:"commands,omitempty"`       // ausgeführte Befehle (einstufung.go)
	ProtoCommands []string       `json:"proto_commands,omitempty"` // Protokoll-Befehle vor der Anmeldung, Eingaben an der Login-Abfrage
	URLs          []string       `json:"urls,omitempty"`
	Forwards      []string       `json:"forwards,omitempty"`   // Ziele von SSH-Weiterleitungen (direct-tcpip)
	Wallets       []string       `json:"wallets,omitempty"`    // Krypto-Wallets aus Miner-Befehlen (indicators.go)
	Pools         []string       `json:"pools,omitempty"`      // Mining-Pools
	Sensors       []string       `json:"sensors,omitempty"`    // meldende Sensoren (feed.go: Vertrauen)
	AIReplies     []AIReply      `json:"ai_replies,omitempty"` // Antworten des Sprachmodells (mimic.go)
	Decoded       []string       `json:"decoded,omitempty"`    // entschlüsselte Inhalte (Base64, Hex …)
	Clients       []string       `json:"clients,omitempty"`
	Fingerprints  []string       `json:"fingerprints,omitempty"` // JA4, JA3, HASSH, HTTP-Kopfzeilen (tlsfp.go)
	Tags          []Count        `json:"tags,omitempty"`         // erkannte Muster (Key = ID, Label = Name)
	CVEs          []Count        `json:"cves,omitempty"`         // bekannte Lücken (cve.go; Key = CVE, Label = Name)
	Exploits      []ExploitHit   `json:"exploits,omitempty"`     // Regeltreffer: Produkt, CVE, Probe oder Ausnutzung (cve.go)
	Mitre         []string       `json:"mitre,omitempty"`        // MITRE-ATT&CK-Techniken der Muster
	Success       bool           `json:"success,omitempty"`
	SuccessCred   string         `json:"success_cred,omitempty"`
	Stufe         int            `json:"stufe"`
	Own           bool           `json:"own,omitempty"`       // eigener Test (ownnet.go)
	Scanner       string         `json:"scanner,omitempty"`   // Forschungsscanner (scanner.go) oder geprüfter Suchmaschinen-Bot
	Bot           string         `json:"bot,omitempty"`       // angeblicher Suchmaschinen-Bot und Prüfergebnis (botverify.go)
	Brute         bool           `json:"brute,omitempty"`     // Dauer-Brute-Force (bruteforce.go)
	Condensed     int            `json:"condensed,omitempty"` // davon in Sammelzeilen verdichtete Ereignisse
	userAgents    []string
	Profile       string       `json:"profile"`
	TarpitMs      int64        `json:"tarpit_ms,omitempty"`     // Summe über alle festgehaltenen Verbindungen (können gleichzeitig laufen)
	TarpitConns   int          `json:"tarpit_conns,omitempty"`  // so viele Verbindungen wurden festgehalten
	TarpitMaxMs   int64        `json:"tarpit_max_ms,omitempty"` // längste einzelne Haltezeit
	Sessions      []string     `json:"sessions,omitempty"`
	Strip         []stripEvent `json:"strip,omitempty"` // Zeitstreifen: höchstens stripMax Ereignisse
	// nur zum Aufbau
	creds, paths, tags, loginSvc map[string]int
	softSvc                      map[string]int // Logins ohne echte Zugangsdaten je Dienst (realLogins)
	okSvc                        string         // Dienst des zuletzt angenommenen Logins
	cves                         map[string]int
	rules                        ruleHits
	svc                          map[string]bool
	port                         map[int]bool
	seenCmd, seenSess, seenCli   map[string]bool
	okSess                       map[string]bool // Sitzungen mit angenommenem Login
	credOrder                    []string        // die ersten credOrderMax Kombinationen in Reihenfolge
	stripStride, stripSeen       int             // Ausdünnung des Zeitstreifens (addStrip)
	dropper                      dropperSteps    // Laden und Starten in getrennten Befehlen
}

type stripEvent struct {
	T    int64  `json:"t"`
	Type string `json:"type"`
}

const stripMax = 400

// stripRare: Arten, die im Zeitstreifen immer einen Strich bekommen (sonst gehen die
// wenigen Befehle zwischen Hunderten Logins unter).
var stripRare = map[string]bool{"command": true, "download": true, "tty": true, "ai_reply": true, "payload": true, "click": true}

// addStrip: Der Streifen hält höchstens stripMax Striche. Ist er voll, wird jeder zweite
// häufige Strich gestrichen und von da an nur noch jedes zweite (vierte, achte …) häufige
// Ereignis aufgenommen. So deckt der Streifen auch lange Angriffe bis zum Ende ab; vorher
// endete er nach den ersten 400 Ereignissen.
func (a *Attack) addStrip(ms int64, typ string) {
	if a.stripStride == 0 {
		a.stripStride = 1
	}
	if !stripRare[typ] {
		a.stripSeen++
		if a.stripSeen%a.stripStride != 0 {
			return
		}
	}
	a.Strip = append(a.Strip, stripEvent{ms, typ})
	if len(a.Strip) < stripMax {
		return
	}
	common := 0
	for _, x := range a.Strip {
		if !stripRare[x.Type] {
			common++
		}
	}
	// Seltene bleiben nur, wenn das Halbieren der häufigen allein genug Platz schafft; sonst
	// wird alles halbiert. Live-Check 0.9.7-beta.2: Vorher blieb die Schleife bei 399 seltenen
	// und einem häufigen Strich für immer stehen (der eine häufige bleibt beim Halbieren übrig),
	// z. B. bei einem Telnet-Bot mit Hunderten Sitzungen aus Login, Befehl und Mitschnitt. Das
	// belegte je Aufruf einen CPU-Kern und einen Platz in heavySem bis zum Neustart; der
	// Schnappschuss der Angriffe wurde nie fertig, Seite Angriffe, „Gerade aktiv“ und Top-Listen
	// bekamen nur noch „zu viele aufwendige Abfragen“. Jetzt genügt immer ein Durchgang.
	spareRare := common > 0 && len(a.Strip)-common/2 < stripMax
	kept := a.Strip[:0]
	n := 0
	for _, x := range a.Strip {
		if spareRare && stripRare[x.Type] {
			kept = append(kept, x)
			continue
		}
		if n%2 == 0 {
			kept = append(kept, x)
		}
		n++
	}
	a.Strip = kept
	if a.stripStride < 1<<30 { // kein Überlauf auf 0 bei sehr langen Angriffen (Teilung durch null)
		a.stripStride *= 2
	}
}

func newAttack(e *Event) *Attack {
	ms := e.TS.UnixMilli()
	return &Attack{ID: e.SrcIP + "@" + strconv.FormatInt(ms, 10), IP: e.SrcIP, First: ms, Last: ms, Counts: map[string]int{},
		creds: map[string]int{}, paths: map[string]int{}, tags: map[string]int{}, loginSvc: map[string]int{}, softSvc: map[string]int{}, cves: map[string]int{},
		svc: map[string]bool{}, port: map[int]bool{}, seenCmd: map[string]bool{}, seenSess: map[string]bool{}, seenCli: map[string]bool{},
		okSess: map[string]bool{}}
}

// kindCount: Zähler in Attack.Counts für die Arten aus einstufung.go. Befehle zählen nur
// als "command", wenn sie ausgeführt wurden; sonst unter "proto_command" bzw. "prompt".
var kindCount = map[evKind]string{kindTLSPlain: "tls_plain", kindForeign: "foreign", kindPrompt: "prompt", kindProbe: "probe_command", kindProto: "proto_command", kindExec: "command"}

// Dropper in Einzelschritten: "tftp -g -r x86 -l q host", dann "chmod 777 q", dann "./q".
// download_exec (analyze.go) prüft je Befehl; Bots schicken die Schritte aber oft einzeln.
var (
	dropFetchRe = regexp.MustCompile(`(?i)\b(wget|curl|tftp|ftpget)\b`)
	dropRunRe   = regexp.MustCompile(`(?i)\bchmod\s+(\+x|[0-7]*[157][0-7]*)\b|(^|[;&|\s])\./[\w.-]+|\b(ba)?sh\s+[\w./][\w./-]*`)
)

// dropperSteps merkt sich Laden und Starten über mehrere ausgeführte Befehle (Angriffe,
// Bericht, Angriffskette).
type dropperSteps struct{ fetch, run, done bool }

// note liefert true bei dem Befehl, mit dem Laden und Starten erstmals beide gesehen sind.
func (d *dropperSteps) note(cmd string) bool {
	d.fetch = d.fetch || dropFetchRe.MatchString(cmd)
	d.run = d.run || dropRunRe.MatchString(cmd)
	if d.fetch && d.run && !d.done {
		d.done = true
		return true
	}
	return false
}

func (a *Attack) addCommand(list *[]string, c string) {
	c = clip(c, 500)
	if c != "" && !a.seenCmd[c] && len(*list) < 30 {
		a.seenCmd[c] = true
		*list = append(*list, c)
	}
}

func dataBool(d json.RawMessage, key string) bool {
	b, _ := dataMap(d)[key].(bool)
	return b
}

func (a *Attack) add(e *Event) {
	ms := e.TS.UnixMilli()
	a.Last = ms
	a.Events++
	kind := eventKind(e, a.okSess[e.Session])
	fwd := e.Type == "request" && dataString(e.Data, "forward_to") != ""
	if k, ok := kindCount[kind]; ok {
		a.Counts[k]++
	} else if fwd { // SSH-Weiterleitung: keine Web-Anfrage
		a.Counts["forward"]++
	} else {
		a.Counts[e.Type]++
	}
	if a.Country == "" && e.Country != "" {
		a.Country, a.CountryName, a.City, a.Lat, a.Lon, a.ASN, a.ASOrg = e.Country, e.CountryName, e.City, e.Lat, e.Lon, e.ASN, e.ASOrg
	}
	if e.Service != "" {
		a.svc[e.Service] = true
	}
	if e.Sensor != "" && len(a.Sensors) < 8 && !slices.Contains(a.Sensors, e.Sensor) {
		a.Sensors = append(a.Sensors, e.Sensor)
	}
	if e.DstPort > 0 {
		a.port[e.DstPort] = true
	}
	if e.Session != "" && !a.seenSess[e.Session] && len(a.seenSess) < 50 {
		a.seenSess[e.Session] = true
		a.Sessions = append(a.Sessions, e.Session)
	}
	a.TarpitMs += e.TarpitMs
	if e.TarpitMs > 0 {
		a.TarpitConns++
		a.TarpitMaxMs = max(a.TarpitMaxMs, e.TarpitMs)
	}
	if e.Type != "disconnect" {
		a.addStrip(ms, e.Type)
	}
	if e.Type == "connect" || e.Type == "disconnect" {
		return // häufigste Ereignisse: nichts weiter auszuwerten
	}
	for _, f := range eventFingerprints(e) {
		if len(a.Fingerprints) < 8 && !slices.Contains(a.Fingerprints, f) {
			a.Fingerprints = append(a.Fingerprints, f)
		}
	}
	d := dataMap(e.Data) // Daten nur einmal lesen (store.go)
	str := func(k string) string { s, _ := d[k].(string); return s }
	flag := func(k string) bool { b, _ := d[k].(bool); return b }
	switch {
	case kind == kindPrompt:
		lines, _ := promptLines(e)
		for _, l := range lines {
			a.addCommand(&a.ProtoCommands, N("an der Login-Abfrage: "+l))
		}
	case (kind == kindTLSPlain || kind == kindForeign) && e.Type == "command":
		// kein Befehl; das Merkmal tls_on_plain setzt die Musterprüfung unten
	case e.Type == "command":
		if kind == kindExec {
			a.addCommand(&a.Commands, str("input"))
			a.dropper.note(str("input"))
		} else {
			a.addCommand(&a.ProtoCommands, str("input"))
		}
	}
	switch e.Type {
	case "login":
		if kind == kindPrompt || kind == kindForeign {
			break
		}
		a.loginSvc[e.Service]++
		if str("cookie") != "" || e.Service == "ftp" && (strings.EqualFold(e.Username, "anonymous") || strings.EqualFold(e.Username, "ftp")) {
			a.softSvc[e.Service]++
		}
		var k string
		switch {
		case e.Service == "snmp":
			k = N("SNMP-Community " + e.Password)
		case str("cookie") != "":
			k = e.Username + " (RDP-Cookie)"
		case flag("password_hashed"):
			k = N(e.Username + " / (gehasht)")
		default:
			k = e.Username + " / " + e.Password
		}
		ck := clip(k, 200)
		if a.creds[ck] == 0 && len(a.credOrder) < credOrderMax {
			a.credOrder = append(a.credOrder, ck) // Reihenfolge der ersten Versuche (related.go)
		}
		a.creds[ck]++
		if baitUsed(e) {
			a.tags["bait_used"]++
		}
		if flag("success") || flag("accepted") {
			a.Success, a.SuccessCred, a.okSvc = true, clip(k, 200), e.Service
			if e.Session != "" {
				a.okSess[e.Session] = true
			}
		}
		return
	case "request":
		if fwd {
			if t := clip(dataString(e.Data, "forward_to"), 120); len(a.Forwards) < 10 && !slices.Contains(a.Forwards, t) {
				a.Forwards = append(a.Forwards, t)
			}
			break
		}
		a.paths[clip(requestKey(e), 300)]++
		if ua := str("user_agent"); ua != "" && len(a.userAgents) < 5 && !slices.Contains(a.userAgents, ua) {
			a.userAgents = append(a.userAgents, clip(ua, 200))
		}
	case "download":
		if u := str("url"); u != "" && len(a.URLs) < 10 && !slices.Contains(a.URLs, u) {
			a.URLs = append(a.URLs, clip(u, 300))
		}
	case "ai_reply":
		// Text des Modells: keine Muster- oder Adressprüfung (stammt nicht vom Angreifer)
		if len(a.AIReplies) < 10 {
			a.AIReplies = append(a.AIReplies, aiReplyFrom(e))
		}
		return
	case "client_version":
		if v := str("version"); v != "" && !a.seenCli[v] && len(a.Clients) < 5 {
			a.seenCli[v] = true
			a.Clients = append(a.Clients, clip(v, 120))
		}
		return
	}
	// Muster, Lücken, Entschlüsseltes, Adressen und Wallets: einmal je Text berechnet (analysiscache.go)
	text, on := eventText(e)
	an := analyzeText(text, on)
	for _, id := range eventPatterns(e, text, on, an.revealed) {
		a.tags[id]++
	}
	for _, r := range eventCVEs(text, on) {
		a.cves[r.CVE]++
	}
	for _, r := range an.rules {
		if a.rules == nil {
			a.rules = ruleHits{}
		}
		a.rules.add(r, requestKey(e), ms)
	}
	for _, d := range an.revealed {
		if len(a.Decoded) < 10 && !slices.Contains(a.Decoded, clip(d, 500)) {
			a.Decoded = append(a.Decoded, clip(d, 500))
		}
	}
	// Nachlade-Adressen auch aus Befehlen (wget, curl …) und aus entschlüsselten Inhalten;
	// bei Web-Anfragen nur entschlüsselte (Pfade sind oft nur Proben)
	if e.Type == "command" || e.Type == "payload" || e.Type == "request" || kind == kindPrompt {
		for _, u := range an.urls {
			if len(a.URLs) < 10 && !slices.Contains(a.URLs, clip(u, 300)) {
				a.URLs = append(a.URLs, clip(u, 300))
			}
		}
	}
	// Wallets und Mining-Pools (indicators.go)
	if e.Type == "command" || e.Type == "payload" {
		for _, w := range an.wallets {
			if len(a.Wallets) < 6 && !slices.Contains(a.Wallets, w) {
				a.Wallets = append(a.Wallets, w)
			}
		}
		for _, p := range an.pools {
			if len(a.Pools) < 6 && !slices.Contains(a.Pools, p) {
				a.Pools = append(a.Pools, p)
			}
		}
	}
}

func topCounts(m map[string]int, max int) []Count {
	out := make([]Count, 0, len(m))
	for k, n := range m {
		out = append(out, Count{Key: k, N: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].Key < out[j].Key })
	if len(out) > max {
		out = out[:max]
	}
	return out
}

var loginProfile = map[string]string{
	"ssh": N("SSH-Brute-Force"), "telnet": N("Telnet-Brute-Force"), "ftp": N("FTP-Brute-Force"), "mysql": N("MySQL-Brute-Force"),
	"vnc": N("VNC-Brute-Force"), "rdp": N("RDP-Abtastung"), "smtp": N("SMTP-Anmeldeversuche"), "http": N("Web-Anmeldeversuche"), "https": N("Web-Anmeldeversuche"),
}

// finish berechnet Listen, Stufe und vermutete Art.
func (a *Attack) finish() {
	for s := range a.svc {
		a.Services = append(a.Services, s)
	}
	sort.Strings(a.Services)
	for p := range a.port {
		a.Ports = append(a.Ports, p)
	}
	sort.Ints(a.Ports)
	a.Creds, a.CredsDistinct = topCounts(a.creds, 12), len(a.creds)
	a.Paths, a.PathsDistinct = topCounts(a.paths, 12), len(a.paths)
	if a.dropper.done && a.tags["download_exec"] == 0 {
		a.tags["download_exec"] = 1 // Laden und Starten in getrennten Befehlen (dropperSteps)
	}
	a.Tags = topCounts(a.tags, 8)
	for i := range a.Tags {
		if p := patternByID[a.Tags[i].Key]; p != nil {
			a.Tags[i].Label = p.Name
		}
		for _, m := range patternMitre[a.Tags[i].Key] {
			if !slices.Contains(a.Mitre, m) {
				a.Mitre = append(a.Mitre, m)
			}
		}
	}
	a.CVEs = topCounts(a.cves, 8)
	for i := range a.CVEs {
		a.CVEs[i].Label = cveLabel(a.CVEs[i].Key)
	}
	a.Exploits = a.rules.list(12)
	a.Stufe = a.stufe()
	a.Own = ownHidden(a.IP)              // eigener Test, der aus Kennzahlen herausgehalten wird
	a.Scanner = researchScanner(a.ASOrg) // nur AS-Name, nie der User-Agent (scanner.go)
	if label, real := botLabel(a.IP, a.userAgents); label != "" {
		a.Bot = label
		if real && a.Scanner == "" { // per rDNS geprüft (botverify.go)
			a.Scanner = strings.Fields(label)[0]
		}
	}
	if !a.scannerExempt() { // Login, Befehl oder Download: keine Ausnahme mehr
		a.Scanner = ""
	}
	a.Profile = a.classify()
	a.Brute = bruteAttack(a)
}

// stufe: höchste erreichte Stufe. Was als ausgeführter Befehl zählt, regelt einstufung.go;
// TLS-Handshakes und reine Protokoll-Abfragen (PING, INFO, EHLO …) bleiben Abtasten.
func (a *Attack) stufe() int {
	c := a.Counts
	switch {
	case c["download"] > 0:
		return stufeDownload
	case c["command"] > 0:
		return stufeBefehle
	case a.Success || a.tags["bait_used"] > 0: // Köder-Zugangsdaten: wusste, was er tut
		return stufeLogin
	case c["login"] > 0 || c["request"] > 0 || c["payload"] > 0 || c["proto_command"] > 0 || c["prompt"] > 0:
		return stufeVersuch
	}
	return stufeScan
}

func (a *Attack) classify() string {
	has := func(id string) bool { return a.tags[id] > 0 }
	c := a.Counts
	switch {
	case has("bait_used"):
		return N("Köder benutzt")
	case has("iot_botnet"):
		return N("IoT-Botnetz (Mirai-Art)")
	case has("miner"):
		return N("Krypto-Miner")
	case has("redis_takeover") || a.svc["redis"] && c["command"] > 0:
		return N("Redis-Übernahme")
	case has("docker_escape") || a.svc["dockerapi"] && c["command"] > 0:
		return N("Docker-API-Angriff")
	case c["command"] > 0 || c["download"] > 0:
		best, n := "", 0
		for s, k := range a.loginSvc {
			if k > n || k == n && s < best {
				best, n = s, k
			}
		}
		if best == "" && len(a.Services) > 0 {
			best = a.Services[0]
		}
		return N(strings.ToUpper(svcShort(best)) + "-Einbruch")
	case a.svc["snmp"] && len(a.svc) == 1:
		return N("SNMP-Abtastung")
	case a.svc["sip"] && len(a.svc) == 1:
		return N("SIP-Scan")
	case a.svc["dns"] && len(a.svc) == 1:
		return N("DNS-Abfragen")
	case c["login"] > 0:
		best, n := "", 0
		for s, k := range a.loginSvc {
			if k > n || k == n && s < best {
				best, n = s, k
			}
		}
		if p, ok := loginProfile[best]; ok {
			return p
		}
		return N("Anmeldeversuche")
	case c["request"] > 0:
		if a.svc["dockerapi"] && len(a.svc) == 1 {
			return N("Docker-API-Abfrage")
		}
		if has("web_rce") || has("iot_exploit") || has("log4shell") || has("java4shell") || has("known_exploit") || has("traversal") || has("sqli") {
			return N("Web-Exploit")
		}
		return N("Web-Scanner")
	case c["payload"] > 0 || c["proto_command"] > 0 || c["prompt"] > 0 || c["probe_command"] > 0 || c["foreign"] > 0:
		return N("Protokoll-Probe")
	case c["tls_plain"] > 0:
		return N("TLS-Scan")
	case len(a.port) >= 3:
		return N("Port-Scan")
	}
	return N("Verbindungsversuch")
}

// svcShort: Dienstname für "XY-Einbruch".
func svcShort(s string) string {
	switch s {
	case "dockerapi":
		return "Docker"
	case "":
		return "Dienst"
	}
	return s
}

// loadAttacks liest die Ereignisse ab since (optional nur für bestimmte IPs) und
// bündelt sie zu Angriffen, neueste Aktivität zuerst. truncated: es gab mehr Ereignisse,
// als gelesen wurden.
func (h *Hive) loadAttacks(ctx context.Context, since time.Time, ips []string) ([]*Attack, bool, error) {
	return h.loadAttacksSkip(ctx, since, ips, nil)
}

// loadAttacksSkip wie loadAttacks, lässt aber Ereignisse der Sensoren in skip weg (Audit 4):
// Für Sperrliste und AbuseIPDB zählen nur vertraute Sensoren. Vorher reichte ein vertrauter
// Sensor mit einem "connect", und ein nicht vertrauter ergänzte erfundene Anmeldungen und
// Befehle (zurückdatiert ins selbe Zeitfenster), die Stufe und Kategorien hochtrieben.
func (h *Hive) loadAttacksSkip(ctx context.Context, since time.Time, ips []string, skip map[string]bool) ([]*Attack, bool, error) {
	release, err := acquireHeavy(ctx) // höchstens zwei gleichzeitig (api.go)
	if err != nil {
		return nil, false, err
	}
	defer release()
	truncated := false
	if len(ips) == 0 {
		// Mehr Ereignisse als lesbar? Dann erst ab dem Zeitpunkt lesen, ab dem es die neuesten
		// attackScanMax sind. So fehlen nur die ältesten Angriffe, nicht beliebige IPs.
		var ts int64
		err := h.st.db.QueryRowContext(ctx, `SELECT ts FROM events WHERE ts >= ? ORDER BY ts DESC LIMIT 1 OFFSET ?`, since.UnixMilli(), attackScanMax).Scan(&ts)
		if err == nil {
			since, truncated = time.UnixMilli(ts+1), true
		}
	}
	where, args := "ts >= ?", []any{since.UnixMilli()}
	if len(ips) > 0 {
		where += " AND src_ip IN (" + strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",") + ")"
		for _, ip := range ips {
			args = append(args, ip)
		}
	}
	args = append(args, attackScanMax+1)
	rs, err := h.st.db.QueryContext(ctx, `SELECT ts, sensor, service, type, src_ip, dst_port, session, username, password, data, tarpit_ms,
		country, country_name, city, lat, lon, asn, as_org FROM events WHERE `+where+` ORDER BY src_ip, ts LIMIT ?`, args...)
	if err != nil {
		return nil, false, err
	}
	defer rs.Close()
	var out []*Attack
	var cur *Attack
	n := 0
	for rs.Next() {
		n++
		if n > attackScanMax {
			break
		}
		var e Event
		var ms int64
		var data []byte
		if err := rs.Scan(&ms, &e.Sensor, &e.Service, &e.Type, &e.SrcIP, &e.DstPort, &e.Session, &e.Username, &e.Password, &data, &e.TarpitMs,
			&e.Country, &e.CountryName, &e.City, &e.Lat, &e.Lon, &e.ASN, &e.ASOrg); err != nil {
			return nil, false, err
		}
		e.TS, e.Data = time.UnixMilli(ms), data
		if skip[e.Sensor] {
			continue
		}
		if cur == nil || cur.IP != e.SrcIP || ms-cur.Last > attackGap.Milliseconds() {
			cur = newAttack(&e)
			if d, ok := readCondensed(&e); ok && d.From > 0 && d.From < ms { // Sammelzeile: Beginn ihres Zeitraums
				cur.First = d.From
			}
			out = append(out, cur)
		}
		if e.Type == "condensed" {
			cur.addCondensed(&e)
			continue
		}
		cur.add(&e)
	}
	if err := rs.Err(); err != nil {
		return nil, false, err
	}
	for _, a := range out {
		a.finish()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out, truncated || n > attackScanMax, nil
}

// activeIPChunk: so viele IPs je Abfrage (Grenze für Platzhalter in SQLite liegt weit höher).
const activeIPChunk = 400

// loadActiveAttacks: Angriffe der IPs, die seit attackGap aktiv sind, mit ihren Ereignissen ab
// since. Gleiches Ergebnis wie loadAttacks mit anschließendem Filter, liest aber nur diese IPs.
func (h *Hive) loadActiveAttacks(ctx context.Context, since time.Time) ([]*Attack, bool, error) {
	rs, err := h.st.db.QueryContext(ctx, `SELECT DISTINCT src_ip FROM events WHERE ts >= ?`, time.Now().Add(-attackGap).UnixMilli())
	if err != nil {
		return nil, false, err
	}
	var ips []string
	for rs.Next() {
		var ip string
		if rs.Scan(&ip) == nil {
			ips = append(ips, ip)
		}
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, false, err
	}
	var out []*Attack
	truncated := false
	for i := 0; i < len(ips); i += activeIPChunk {
		part, tr, err := h.loadAttacks(ctx, since, ips[i:min(i+activeIPChunk, len(ips))])
		if err != nil {
			return nil, false, err
		}
		out, truncated = append(out, part...), truncated || tr
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out, truncated, nil
}

func (a *Attack) matches(q string) bool {
	if q == "" {
		return true
	}
	parts := []string{a.IP, a.Country, a.CountryName, a.City, a.ASOrg, "AS" + strconv.Itoa(a.ASN), a.Profile, a.SuccessCred, a.Scanner, a.Bot}
	if a.Brute {
		parts = append(parts, "Dauer-Brute-Force")
	}
	for k := range a.creds { // alle, nicht nur die angezeigten
		parts = append(parts, k)
	}
	for k := range a.paths {
		parts = append(parts, k)
	}
	for k := range a.seenCmd {
		parts = append(parts, k)
	}
	parts = append(parts, a.Commands...)
	parts = append(parts, a.ProtoCommands...)
	parts = append(parts, a.URLs...)
	parts = append(parts, a.Decoded...)
	parts = append(parts, a.Clients...)
	parts = append(parts, a.Fingerprints...)
	for _, t := range a.Tags {
		parts = append(parts, t.Label)
	}
	for _, c := range a.CVEs {
		parts = append(parts, c.Key, c.Label)
	}
	for _, x := range a.Exploits {
		parts = append(parts, x.Product, x.CVE)
	}
	return strings.Contains(strings.ToLower(strings.Join(parts, "\n")), q)
}

// attacks: GET /api/attacks
//
//	range=1h|24h|7d     Zeitraum (Standard 24h)
//	active=1            nur Angriffe mit Aktivität in den letzten 15 Minuten
//	ip=a,b,c            nur diese IPs (für Live-Aktualisierung)
//	stufe=2,3 service=ssh success=1 q=text before=<ms> limit=50
func (h *Hive) attacks(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	q := r.URL.Query()
	since := time.Now().Add(-24 * time.Hour)
	if rng := q.Get("range"); rng == "all" { // alles, was die Aufbewahrung hält
		since = time.Now().AddDate(0, 0, -max(h.retentionDays(), 1))
	} else if _, ok := parseRange(rng); ok {
		since, _ = rangeSince(r)
	}
	active := q.Get("active") == "1"
	if active {
		since = time.Now().Add(-6 * time.Hour) // Beginn laufender Angriffe mitnehmen
	}
	var ips []string
	if v := q.Get("ip"); v != "" {
		for _, s := range strings.Split(v, ",") {
			if net.ParseIP(strings.TrimSpace(s)) != nil && len(ips) < 50 {
				ips = append(ips, strings.TrimSpace(s))
			}
		}
		if len(ips) == 0 {
			httpErr(w, 400, "ungültige IP")
			return
		}
	}
	var list []*Attack
	var truncated bool
	var err error
	if active && len(ips) == 0 {
		// Nur IPs mit Aktivität in den letzten 15 Minuten aufbauen, nicht alle der letzten
		// sechs Stunden (Dashboard "Gerade aktiv"; vorher mehrere Sekunden auf einem Pi).
		list, truncated, err = h.loadActiveAttacks(ctx, since)
	} else if len(ips) == 0 {
		list, truncated, err = h.attacksSince(ctx, since) // Schnappschuss (attacksnap.go)
	} else {
		list, truncated, err = h.loadAttacks(ctx, since, ips)
	}
	if errors.Is(err, errBusy) {
		httpErr(w, 503, err.Error())
		return
	}
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	if active {
		cut := time.Now().Add(-attackGap).UnixMilli()
		n := 0
		for _, a := range list {
			if a.Last >= cut {
				list[n] = a
				n++
			}
		}
		list = list[:n]
	}
	// Eigene Tests ausblenden, außer own=1 (Filter, Angreifer-Profil)
	showOwn, nOwn := q.Get("own") == "1", 0
	hideBrute, nBrute := q.Get("brute") == "0", 0 // Dauer-Brute-Forcer ausblenden (bruteforce.go)
	{
		n := 0
		for _, a := range list {
			hidden := a.Own
			if hidden {
				nOwn++
			}
			if hidden && !showOwn {
				continue
			}
			list[n] = a
			n++
		}
		list = list[:n]
	}
	// Zähler je Stufe vor den Filtern (für die Filter-Schaltflächen)
	stufen := make([]int, 5)
	for _, a := range list {
		stufen[a.Stufe]++
	}
	var want map[int]bool
	if v := q.Get("stufe"); v != "" {
		want = map[int]bool{}
		for _, s := range strings.Split(v, ",") {
			if n, err := strconv.Atoi(s); err == nil {
				want[n] = true
			}
		}
	}
	svc, terms := q.Get("service"), parseQuery(q.Get("q")) // Suchsprache (query.go)
	onlyOK := q.Get("success") == "1"                      // nur Angriffe mit angenommenem Login
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	// Zeitfenster innerhalb des Zeitraums (Verlauf: Ziehen wählt einen Ausschnitt)
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	to, _ := strconv.ParseInt(q.Get("to"), 10, 64)
	inTime := func(a *Attack) bool { return (from <= 0 || a.Last >= from) && (to <= 0 || a.First <= to) }
	var ov *attackOverview
	if q.Get("overview") == "1" {
		ov = newOverview(since.UnixMilli(), time.Now().UnixMilli())
	}
	limit := qInt(r, "limit", 50, 500)
	out := make([]*Attack, 0, limit)
	matched := 0
	for _, a := range list {
		if svc != "" && !a.svc[svc] || onlyOK && !a.Success || !a.matchQuery(terms) {
			continue
		}
		if a.Brute && (want == nil || want[a.Stufe]) && inTime(a) {
			nBrute++ // auch ausgeblendete zählen (Schaltfläche "Dauer-Brute-Force ausblenden")
		}
		if hideBrute && a.Brute {
			continue
		}
		if ov != nil {
			ov.addHist(a) // Verlauf: alle Filter außer Stufe und Zeitfenster
			if inTime(a) {
				ov.Stufen[a.Stufe]++ // Trichter: alle Filter außer Stufe
			}
		}
		if want != nil && !want[a.Stufe] || !inTime(a) {
			continue
		}
		if ov != nil {
			ov.addFields(a)
		}
		matched++
		if before > 0 && a.Last >= before || len(out) >= limit {
			continue
		}
		out = append(out, a)
	}
	// Dauer-Brute-Forcer: Drossel und Sperre (brutebans.go)
	var bruteIPs []string
	for _, a := range out {
		if a.Brute {
			bruteIPs = append(bruteIPs, a.IP)
		}
	}
	// zusammengehörige IPs (related.go)
	groups := map[string]*IPGroup{}
	if rel := h.relatedNow(ctx); rel != nil {
		for _, a := range out {
			if g := rel.groups[a.IP]; g != nil {
				groups[a.IP] = g
			}
		}
	}
	res := map[string]any{"attacks": out, "total": len(list), "matched": matched, "stufen": stufen, "truncated": truncated, "own": nOwn,
		"gap_ms": attackGap.Milliseconds(), "retention_days": h.retentionDays(), "brute": nBrute,
		"brute_limit": h.bruteLimit(), "brute_bans": h.bruteBansFor(bruteIPs), "groups": groups}
	if ov != nil {
		res["overview"] = ov.finish()
	}
	writeJSON(w, res)
}

// series: Verläufe für die Kennzahlen des Dashboards und Vergleich zum Zeitraum davor.
func (h *Hive) series(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, d := rangeSince(r)
	bucket := int64(1)
	switch {
	case d > 8*24*time.Hour:
		bucket = 24
	case d > 2*24*time.Hour:
		bucket = 6
	}
	from := hourFrom(since)
	since = time.UnixMilli(from * 3600000)
	hours := int64(d / time.Hour)
	nb := int((hours + bucket - 1) / bucket)
	if nb < 1 {
		nb = 1
	}
	idx := func(hr int64) int {
		i := int((hr - from) / bucket)
		return min(max(i, 0), nb-1)
	}
	series := map[string][]int64{}
	get := func(k string) []int64 {
		if series[k] == nil {
			series[k] = make([]int64, nb)
		}
		return series[k]
	}
	for _, k := range []string{"connect", "login", "request", "command", "download", "fetch", "ips", "success"} {
		get(k)
	}
	rs, err := h.rows(ctx, `SELECT hour, type, SUM(cnt) AS n FROM hourly WHERE hour >= ? GROUP BY hour, type`, from)
	if err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	for _, row := range rs {
		hr, _ := row["hour"].(int64)
		n, _ := row["n"].(int64)
		get(fmt.Sprint(row["type"]))[idx(hr)] += n
	}
	rs, _ = h.rows(ctx, `SELECT hour, COUNT(*) AS n FROM top_hourly WHERE field = 'ip' AND hour >= ? GROUP BY hour`, from)
	for _, row := range rs {
		hr, _ := row["hour"].(int64)
		n, _ := row["n"].(int64)
		get("ips")[idx(hr)] += n // Summe je Stunde: eine IP über mehrere Stunden zählt mehrfach, als Verlauf genügt das
	}
	// Nachladeversuche: Befehle (aller Dienste) und Downloads mit Nachlade-Adresse. Echte
	// Downloads gibt es nur über Cowrie mit Internetfreigabe; der Go-Honeypot lädt nie etwas.
	rs, _ = h.rows(ctx, `SELECT hour, SUM(n) AS n FROM top_hourly WHERE field = 'url' AND hour >= ? GROUP BY hour`, from)
	for _, row := range rs {
		hr, _ := row["hour"].(int64)
		n, _ := row["n"].(int64)
		get("fetch")[idx(hr)] += n
	}
	succ := `type = 'login' AND (json_extract(data, '$.success') = 1 OR json_extract(data, '$.accepted') = 1)`
	// Summen jetzt und im Zeitraum davor
	totals, prev := map[string]int64{}, map[string]int64{}
	pfrom := since.Add(-d)
	// angenommene Logins: selten, darum je Ereignis gelesen (eigene Tests heraus, ownnet.go)
	var okNow, okPrev int64
	rs, _ = h.rows(ctx, `SELECT ts, src_ip, service, username FROM events WHERE ts >= ? AND `+succ+` LIMIT 100000`, pfrom.UnixMilli())
	for _, row := range rs {
		ts, _ := row["ts"].(int64)
		if ownHidden(fmt.Sprint(row["src_ip"])) {
			continue
		}
		// HTTP-Kopfzeile, die Cowrie vor 0.9.5 als Login annahm (einstufung.go, Regel 1b)
		if foreignEvent(&Event{Type: "login", Service: fmt.Sprint(row["service"]), Username: fmt.Sprint(row["username"])}) {
			continue
		}
		if ts < since.UnixMilli() {
			okPrev++
			continue
		}
		okNow++
		get("success")[idx(ts/3600000)]++
	}
	rs, _ = h.rows(ctx, `SELECT type, SUM(CASE WHEN hour >= ? THEN cnt ELSE 0 END) AS cur, SUM(CASE WHEN hour < ? THEN cnt ELSE 0 END) AS prev
		FROM hourly WHERE hour >= ? GROUP BY type`, from, from, pfrom.UnixMilli()/3600000)
	for _, row := range rs {
		t := fmt.Sprint(row["type"])
		totals[t], _ = row["cur"].(int64)
		prev[t], _ = row["prev"].(int64)
	}
	var ipsNow, ipsPrev int64
	h.st.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT key) FROM top_hourly WHERE field = 'ip' AND hour >= ?`, from).Scan(&ipsNow)
	h.st.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT key) FROM top_hourly WHERE field = 'ip' AND hour >= ? AND hour < ?`, pfrom.UnixMilli()/3600000, from).Scan(&ipsPrev)
	totals["ips"], prev["ips"], totals["success"], prev["success"] = ipsNow, ipsPrev, okNow, okPrev
	var fetchNow, fetchPrev int64
	h.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(CASE WHEN hour >= ? THEN n ELSE 0 END), 0), COALESCE(SUM(CASE WHEN hour < ? THEN n ELSE 0 END), 0)
		FROM top_hourly WHERE field = 'url' AND hour >= ?`, from, from, pfrom.UnixMilli()/3600000).Scan(&fetchNow, &fetchPrev)
	totals["fetch"], prev["fetch"] = fetchNow, fetchPrev
	// davon verdichtete Logins von Dauer-Brute-Forcern (bruteforce.go): Hinweis an der Kennzahl
	var bfNow int64
	h.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(n), 0) FROM top_hourly WHERE field = 'bf:cred' AND hour >= ?`, from).Scan(&bfNow)
	totals["login_brute"] = bfNow
	// Beginn der Aufzeichnung: Vergleiche mit einem Zeitraum davor, der (zum Teil) davor liegt, sind nicht aussagekräftig
	var dataFrom int64
	h.st.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(hour), 0) FROM hourly`).Scan(&dataFrom)
	writeJSON(w, map[string]any{"from": from * 3600000, "bucket_hours": bucket, "series": series, "totals": totals, "prev": prev,
		"data_from": dataFrom * 3600000, "active_tarpits": h.sensors.ActiveTarpits()})
}

// liveStatus: Zahlen für die Live-Anzeige in der Kopfleiste (jede Seite fragt regelmäßig):
// Angreifer mit Aktivität in den letzten 15 Minuten und gerade festgehaltene Verbindungen.
func (h *Hive) liveStatus(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	var n int64
	if rs, err := h.st.db.QueryContext(ctx, `SELECT DISTINCT src_ip FROM events WHERE ts >= ?`, time.Now().Add(-attackGap).UnixMilli()); err == nil {
		for rs.Next() {
			var ip string
			if rs.Scan(&ip) == nil && !ownHidden(ip) {
				n++
			}
		}
		rs.Close()
	}
	writeJSON(w, map[string]any{"active": n, "tarpits": h.sensors.ActiveTarpits()})
}
