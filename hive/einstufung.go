package main

// Einstufung von Ereignissen: Welche Befehle zählen als "ausgeführt", was ist nur
// Protokoll-Geplänkel, was ist ein TLS-Handshake am falschen Port, was hat ein Bot
// an der Login-Abfrage eingetippt? Alle Regeln dafür stehen in dieser Datei; Angriffe
// (attacks.go: Stufe, Listen, Art), Bericht (analyze.go), Zähltabelle (store.go: topKeys)
// und Benachrichtigungen (notify.go) fragen nur eventKind.
//
// Regeln (in dieser Reihenfolge):
//
//  1. TLS am Klartext-Port: Ereignis "tls" mit plain=true (Honeypot ab 0.5.3) oder ein
//     älteres "command"/"payload", dessen Text mit \x16\x03 beginnt. Kein Befehl, keine
//     Verschleierung, sondern Merkmal tls_on_plain. Stufe: Abtasten.
//     1b. Fremdes Protokoll an einem Zeilendienst (Redis, FTP, SMTP; Telnet vor dem Login):
//     HTTP-Anfragezeile, HTTP-Kopfzeile ("Host: …") oder Binärdaten. Honeypots ab 0.7.6
//     melden das als ein "payload" (foreign=http/binary); ältere meldeten jede Zeile als
//     Befehl bzw. Login. Kein Befehl, keine Zugangsdaten. Stufe: Abtasten.
//     Cowrie nimmt bei der Anmelderegel "nach N Versuchen" auch eine Kopfzeile als Login an
//     ("User-Agent: …" / "Accept: */*"); die übrigen Kopfzeilen landen dann als Befehle in
//     der Schein-Shell. HTTP-Zeilen an Telnet und SSH sind deshalb ebenfalls fremd.
//     1c. Leere Eingabe (nur Enter) in der Schein-Shell ist kein ausgeführter Befehl.
//  2. Eingabe an der Login-Abfrage (nur Telnet, Honeypot und Cowrie): Ist der Benutzername
//     ein Befehlswort (enable, system, shell, sh, /bin/busybox …) oder beginnt das Passwort
//     mit busybox, hat ein Bot seine Befehle blind in die Anmeldung getippt. Das sind keine
//     Zugangsdaten; sie erscheinen als "Befehl an der Login-Abfrage". Stufe: Versuche.
//  3. Befehl ausgeführt (Stufe 3) nur
//     a) bei Diensten mit Schein-Shell (ssh, telnet): Dort gibt es Befehle erst nach einem
//        angenommenen Login (Cowrie und Honeypot-Telnet melden vorher keine);
//     b) bei der Docker-API: Der Honeypot meldet dort nur create, exec und pull;
//     c) bei Redis nur verändernde oder gefährliche Befehle (CONFIG SET, SLAVEOF/REPLICAOF,
//        MODULE LOAD, EVAL, SET, FLUSHALL, SAVE …, siehe redisChanging);
//     d) bei ADB, Kubernetes, Ollama und Elasticsearch: gemeldet werden dort nur Befehle mit
//        Wirkung; bei MQTT nur "publish";
//     e) bei MongoDB nur Befehle, die Daten ändern oder löschen (mongoChanging); reine
//        Bestandsabfragen (listDatabases, buildInfo …) zählen als Abtasten;
//     f) bei den Web-Ködern "nextjs" und "ai-apps": Der Honeypot meldet dort nur Befehle, die
//        der Angreifer über die Lücke zum Schein ausgeführt hat;
//     g) bei jedem anderen Dienst nur, wenn in derselben Sitzung ein Login angenommen wurde.
//  4. Sonst ist ein Befehl Protokoll-Geplänkel vor der Anmeldung: reine Abfragen und
//     Handshakes (PING, INFO, EHLO, FEAT, AUTH TLS …, siehe probeWords) zählen als
//     Abtasten, alles andere (USER/PASS-Folgen, MAIL FROM, unbekannte Befehle) als Versuche.

import (
	"path"
	"regexp"
	"strings"
)

type evKind int

const (
	kindOther    evKind = iota
	kindTLSPlain        // TLS-Handshake auf einem Klartext-Port
	kindPrompt          // Befehle an der Login-Abfrage (Telnet), keine Zugangsdaten
	kindProbe           // Protokoll-Abfrage ohne Wirkung (Abtasten)
	kindProto           // Protokoll-Befehl vor der Anmeldung (Versuche)
	kindExec            // Befehl ausgeführt (Stufe 3)
	kindForeign         // Zeile einer HTTP-Anfrage oder Binärdaten an einem Zeilendienst (Regel 1b)
)

// Regel 1b: HTTP-Zeilen und Binärdaten, wie printable im Honeypot sie darstellt.
var (
	httpLineRe   = regexp.MustCompile(`^(GET|POST|HEAD|PUT|DELETE|OPTIONS|CONNECT|PATCH|TRACE|PRI) \S+ HTTP/\d`)
	httpHeaderRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,40}:(\s|$)`)
)

// foreignLine: Zeile einer HTTP-Anfrage (Anfrage- oder Kopfzeile) oder Binärdaten. Kein
// Befehl von Redis, FTP oder SMTP endet sein erstes Wort mit ":" ("MAIL FROM:" hat ein
// Leerzeichen davor) oder beginnt mit einem nicht druckbaren Zeichen (printable: \xNN;
// ein echter Backslash erscheint als \\).
func foreignLine(s string) bool {
	s = strings.TrimSpace(s)
	return httpLineRe.MatchString(s) || httpHeaderRe.MatchString(s) || strings.HasPrefix(s, `\x`)
}

// foreignEvent: Regel 1b für Befehle (Redis, FTP, SMTP) und Telnet-Logins vor 0.7.6.
func foreignEvent(e *Event) bool {
	switch e.Type {
	case "command":
		switch e.Service {
		case "redis", "ftp", "smtp":
			return foreignLine(dataString(e.Data, "input"))
		case "telnet", "ssh": // nach einer fälschlich angenommenen Kopfzeile (Regel 1b)
			in := strings.TrimSpace(dataString(e.Data, "input"))
			return httpLineRe.MatchString(in) || httpHeaderRe.MatchString(in)
		}
	case "login":
		if e.Service == "telnet" { // Benutzername = Anfragezeile, Passwort = erste Kopfzeile
			u := strings.TrimSpace(e.Username)
			return httpLineRe.MatchString(u) || httpHeaderRe.MatchString(u)
		}
	}
	return false
}

// foreignText: Text einer fremden Eingabe für die Musterprüfung ("raw": http_on_raw …).
func foreignText(e *Event) string {
	if e.Type == "login" {
		return strings.TrimSpace(e.Username + "\n" + e.Password)
	}
	return dataString(e.Data, "input")
}

// tlsPrefix: so beginnt ein TLS-Record vom Typ Handshake, wie printable ihn darstellt.
const tlsPrefix = `\x16\x03`

func isTLSText(s string) bool { return strings.HasPrefix(s, tlsPrefix) }

// eventKind ordnet ein Ereignis ein. loggedIn: in der Sitzung wurde ein Login angenommen.
func eventKind(e *Event, loggedIn bool) evKind {
	switch e.Type {
	case "tls":
		if dataBool(e.Data, "plain") {
			return kindTLSPlain
		}
	case "payload":
		if isTLSText(dataString(e.Data, "text")) {
			return kindTLSPlain
		}
		if dataString(e.Data, "foreign") != "" { // Honeypot ab 0.7.6: ganze Anfrage in einem Ereignis
			return kindForeign
		}
	case "login":
		if foreignEvent(e) {
			return kindForeign
		}
		if _, ok := promptLines(e); ok {
			return kindPrompt
		}
	case "command":
		input := dataString(e.Data, "input")
		switch {
		case isTLSText(input):
			return kindTLSPlain
		case foreignEvent(e):
			return kindForeign
		case strings.TrimSpace(input) == "" && (e.Service == "ssh" || e.Service == "telnet"):
			return kindProbe // Regel 1c: nur Enter
		case commandExecuted(e.Service, input, loggedIn) || lureExecuted(e):
			return kindExec
		case e.Service == "mongodb" && mongoProbe[mongoCommand(input)]:
			return kindProbe
		case probeCommand(input):
			return kindProbe
		}
		return kindProto
	}
	return kindOther
}

// commandExecuted: Regel 3.
func commandExecuted(service, input string, loggedIn bool) bool {
	switch service {
	case "ssh", "telnet", "dockerapi":
		return true
	case "adb": // Shell-Befehle und Datei-Ablagen (proto_iot.go)
		return true
	case "kubernetes", "ollama", "elasticsearch":
		// Nur Anfragen mit Wirkung; Webscanner mit POST an diese Ports sind Versuche
		return apiChanging(service, input)
	case "mqtt": // Nachricht veröffentlichen ändert etwas, Abonnieren nicht
		return strings.HasPrefix(input, "publish ")
	case "redis":
		return redisChanging(input)
	case "mongodb":
		return mongoChanging[mongoCommand(input)]
	case "ftp": // nach dem Login nur Hochladen, Löschen, Umbenennen, SITE
		f := strings.Fields(strings.ToUpper(input))
		return loggedIn && len(f) > 0 && ftpChanging[f[0]]
	}
	return loggedIn
}

// lureExecuted: Regel 3f (honeypot/lures_next.go, lures_ai.go, lures_mcp.go).
func lureExecuted(e *Event) bool {
	if e.Service != "http" && e.Service != "https" {
		return false
	}
	l := dataString(e.Data, "lure")
	if l == "loot" { // Verwaltungsseite des Köders: Ansehen ist noch kein Befehl, Ändern schon
		return strings.HasPrefix(dataString(e.Data, "input"), "admin POST")
	}
	return l == "nextjs" || l == "ai-apps"
}

// MongoDB-Befehle (klein geschrieben), die Daten, Konten oder Einstellungen ändern oder Code ausführen.
var mongoChanging = map[string]bool{
	"insert": true, "update": true, "delete": true, "findandmodify": true, "drop": true, "dropdatabase": true,
	"create": true, "createindexes": true, "dropindexes": true, "deleteindexes": true, "renamecollection": true,
	"collmod": true, "createuser": true, "updateuser": true, "dropuser": true, "createrole": true,
	"grantrolestouser": true, "eval": true, "$eval": true, "mapreduce": true, "setparameter": true,
	"shutdown": true, "fsync": true, "copydb": true, "clone": true, "applyops": true,
}

// mongoProbe: Bestandsabfragen ohne Blick in die Daten.
var mongoProbe = map[string]bool{
	"buildinfo": true, "listdatabases": true, "listcollections": true, "serverstatus": true, "hostinfo": true,
	"getlog": true, "getcmdlineopts": true, "whatsmyuri": true, "connectionstatus": true, "getparameter": true,
	"listcommands": true, "dbstats": true, "collstats": true, "replsetgetstatus": true, "top": true,
}

// mongoCommand: Name des Befehls, das erste Feld des Dokuments (`{"listDatabases":1,…}`).
func mongoCommand(input string) string {
	s, ok := strings.CutPrefix(strings.TrimSpace(input), "{")
	if !ok {
		return ""
	}
	if s, ok = strings.CutPrefix(strings.TrimSpace(s), `"`); !ok {
		return ""
	}
	name, _, ok := strings.Cut(s, `"`)
	if !ok {
		return ""
	}
	return strings.ToLower(name)
}

// apiChanging: Befehle der HTTP-APIs (honeypot/proto_api.go), die etwas bewirken.
func apiChanging(service, input string) bool {
	switch service {
	case "kubernetes":
		for _, p := range []string{"exec ", "run ", "create pod"} {
			if strings.HasPrefix(input, p) {
				return true
			}
		}
		f := strings.Fields(input) // z. B. "DELETE /api/v1/namespaces/x/pods/y"
		return len(f) > 0 && (f[0] == "DELETE" || f[0] == "PUT" || f[0] == "PATCH")
	case "ollama":
		for _, p := range []string{"prompt ", "pull ", "push ", "create ", "copy ", "delete "} {
			if strings.HasPrefix(input, p) {
				return true
			}
		}
	case "elasticsearch":
		l := strings.ToLower(input)
		if strings.Contains(l, "script") {
			return true // Skript-Lücken (Groovy, Painless)
		}
		f := strings.Fields(input)
		if len(f) < 2 {
			return false
		}
		if f[0] != "PUT" && f[0] != "DELETE" && f[0] != "POST" {
			return false
		}
		// Nur echte schreibende Elasticsearch-Pfade; Webscanner (POST /cgi-bin/…) sind Versuche.
		for _, seg := range strings.Split(strings.ToLower(f[1]), "/") {
			switch seg {
			case "_doc", "_create", "_update", "_bulk", "_reindex", "_delete_by_query", "_update_by_query", "_scripts", "_ingest", "_snapshot", "_settings", "_mapping":
				return true
			}
		}
		// PUT/DELETE auf einen Index ("/name") legt an oder löscht
		return f[0] != "POST" && strings.Count(strings.Trim(f[1], "/"), "/") == 0 && !strings.HasPrefix(strings.Trim(f[1], "/"), "_")
	}
	return false
}

var ftpChanging = map[string]bool{"STOR": true, "APPE": true, "STOU": true, "DELE": true, "MKD": true, "XMKD": true, "RMD": true, "XRMD": true, "RNFR": true, "RNTO": true, "SITE": true}

// Redis-Befehle, die Daten oder Einstellungen ändern oder Code ausführen.
var redisChangingCmds = map[string]bool{
	"SET": true, "SETEX": true, "SETNX": true, "PSETEX": true, "MSET": true, "APPEND": true, "DEL": true, "UNLINK": true,
	"RENAME": true, "HSET": true, "LPUSH": true, "RPUSH": true, "SADD": true, "ZADD": true, "RESTORE": true, "SWAPDB": true,
	"FLUSHALL": true, "FLUSHDB": true, "SLAVEOF": true, "REPLICAOF": true, "EVAL": true, "EVALSHA": true, "EVAL_RO": true,
	"FCALL": true, "SAVE": true, "BGSAVE": true, "BGREWRITEAOF": true, "SYSTEM.EXEC": true, "MIGRATE": true, "DEBUG": true,
	"SHUTDOWN": true,
}

// Unterbefehle, die bei sonst lesenden Redis-Befehlen etwas ändern.
var redisChangingSub = map[string]map[string]bool{
	"CONFIG":   {"SET": true, "RESETSTAT": true, "REWRITE": true},
	"MODULE":   {"LOAD": true, "LOADEX": true, "UNLOAD": true},
	"SCRIPT":   {"LOAD": true, "FLUSH": true},
	"FUNCTION": {"LOAD": true, "DELETE": true, "FLUSH": true, "RESTORE": true},
	"ACL":      {"SETUSER": true, "DELUSER": true, "LOAD": true, "SAVE": true},
}

func redisChanging(input string) bool {
	f := strings.Fields(input)
	if len(f) == 0 {
		return false
	}
	cmd := strings.ToUpper(f[0])
	if redisChangingCmds[cmd] {
		return true
	}
	if subs := redisChangingSub[cmd]; subs != nil && len(f) > 1 {
		return subs[strings.ToUpper(f[1])]
	}
	return false
}

// probeWords: Abfragen und Handshakes von Redis, FTP und SMTP ohne Wirkung.
var probeWords = map[string]bool{
	// Redis
	"PING": true, "INFO": true, "COMMAND": true, "HELLO": true, "ECHO": true, "QUIT": true, "CLIENT": true,
	"SELECT": true, "TIME": true, "ROLE": true, "DBSIZE": true, "LASTSAVE": true,
	// FTP
	"FEAT": true, "SYST": true, "PWD": true, "TYPE": true, "OPTS": true, "PBSZ": true, "PROT": true, "NOOP": true,
	"STAT": true, "HELP": true, "SITE HELP": true, "PASV": true, "EPSV": true, "CLNT": true, "AUTH TLS": true, "AUTH SSL": true,
	// SMTP
	"EHLO": true, "HELO": true, "LHLO": true, "RSET": true, "STARTTLS": true,
}

func probeCommand(input string) bool {
	f := strings.Fields(strings.ToUpper(input))
	if len(f) == 0 {
		return true
	}
	if len(f) > 1 && probeWords[f[0]+" "+f[1]] {
		return true
	}
	if f[0] == "AUTH" || f[0] == "SITE" { // AUTH mit Zugangsdaten, SITE EXEC … sind Versuche
		return false
	}
	return probeWords[f[0]]
}

// Befehlswörter, die Bots an der Telnet-Login-Abfrage eintippen, wenn sie die Anmeldung
// für gelungen halten oder Router-CLIs (enable, system, shell) durchprobieren.
var promptWords = map[string]bool{
	"enable": true, "system": true, "shell": true, "sh": true, "linuxshell": true, "bash": true, "ash": true,
	"start": true, "cd": true, "ping": true, "busybox": true, "echo": true, "cat": true, "wget": true, "tftp": true,
	"curl": true, "exit": true, "ls": true, "ps": true, "uname": true, "chmod": true,
}

// trimNul entfernt angehängte Nullbytes: Mirai-Varianten schicken "enable\x00"; Cowrie
// schreibt das Nullbyte als Text "\x00" ins Protokoll.
func trimNul(s string) string {
	for {
		t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(s, `\x00`), "\x00"))
		if t == s {
			return s
		}
		s = t
	}
}

func promptWord(s string) bool {
	s = strings.ToLower(trimNul(strings.TrimSpace(s)))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/bin/") || strings.HasPrefix(s, "/usr/") || strings.HasPrefix(s, "/tmp/") || strings.HasPrefix(s, "./") ||
		strings.ContainsAny(s, ";|&") {
		return true
	}
	return promptWords[path.Base(strings.Fields(s)[0])]
}

// promptLines: Regel 2. Liefert die eingetippten Zeilen (Benutzername, Passwort).
func promptLines(e *Event) ([]string, bool) {
	if e.Type != "login" || e.Service != "telnet" {
		return nil, false
	}
	u, p := strings.TrimSpace(e.Username), strings.TrimSpace(e.Password)
	lp := strings.ToLower(trimNul(p))
	if !promptWord(u) && !strings.HasPrefix(lp, "/bin/busybox") && !strings.HasPrefix(lp, "busybox ") {
		return nil, false
	}
	var out []string
	for _, s := range []string{trimNul(u), trimNul(p)} {
		if s != "" {
			out = append(out, s)
		}
	}
	return out, true
}

// ---- Anfragen anderer Protokolle (SIP, DNS) ----

// sipHostRe: Host-Teil einer SIP-Adresse, wenn er eine IP ist. Scanner schreiben dort
// meist die angegriffene Adresse hinein, also die öffentliche IP des Honeypots.
var sipHostRe = regexp.MustCompile(`(?i)(sips?:(?:[^@\s;>]*@)?)(\[[0-9a-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3})`)

// maskSIP ersetzt IP-Adressen in SIP-Adressen durch einen Platzhalter.
func maskSIP(s string) string { return sipHostRe.ReplaceAllString(s, "${1}‹IP›") }

// requestKey: Schlüssel für Listen. Web: Methode (außer GET) und Pfad; SIP: Methode und
// Adresse ohne IP; DNS: Abfragetyp und Name.
func requestKey(e *Event) string {
	p, m := dataString(e.Data, "path"), dataString(e.Data, "method")
	switch e.Service {
	case "sip":
		return strings.TrimSpace(m + " " + maskSIP(p))
	case "dns":
		return strings.TrimSpace(strings.TrimPrefix(m, "DNS ") + " " + p)
	}
	if m != "" && m != "GET" {
		return m + " " + p
	}
	return p
}
