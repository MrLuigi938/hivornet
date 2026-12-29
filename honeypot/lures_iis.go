package main

// Köder "iis": Microsoft IIS 10.0 auf Windows Server 2022 mit ASP.NET 4.8 (klassisches .NET
// Framework), Stand vor den Updates vom 8. und 10. Dezember 2026. Er lockt die Angreifer der
// Lücken an, die seit dem 9. Dezember 2026 massenhaft ausgenutzt werden:
//
//   CVE-2026-142748  "NemesIIS": Code-Injektion über den Pfad. Eine einzige GET-Anfrage mit
//                    Cookieless-Sitzung (/(X(…))/), "..?", Mehrfachpunkten (/.../), überlangem
//                    Pfad und Ziel unter C:\Windows\WinSxS schmuggelt VB.NET in den Compiler.
//   CVE-2026-105519  IIS-Pfadäquivalenz: Cookieless-Marker, "..?" bzw. %2e%2e und
//                    WebResource.axd umgehen Zugriffsregeln (Forms-Anmeldung, <location>).
//   CVE-2026-145705  "IIS2Bleed" (HTTP.sys): Vorstufe über den 8.3-Namen WEB~1.CON, IIS
//                    antwortet 404. Das Auslesen selbst läuft über HTTP/2 und bleibt außen vor.
//
// Was der Köder tut: Ausdrücke der eingeschleusten Seite (Response.Write, Response.AddHeader,
// Environment.MachineName, Request.Headers(…) …) wertet er wie die echte Seite aus, damit
// Prüfungen ("Marker im Body" oder "Marker in einer Kopfzeile") anschlagen. Befehle
// (Process.Start, WScript.Shell, Shell) zeichnet er als "command" auf und antwortet aus einer
// statischen Windows-Shell (iisShell): whoami → iis apppool\defaultapppool. Ausgeführt oder
// geladen wird nichts; Downloads "scheitern" an der Zeitüberschreitung. Die eingeschleuste
// Seite selbst geht als "payload" an den Hive. Gelesene web.config enthält die Köder-
// Zugangsdaten (bait.go) und einen erfundenen machineKey. In wwwroot "geschriebene" Webshells
// merkt sich der Köder je Angreifer (lureRemember) und beantwortet ihre Aufrufe.
//
// Läuft der Köder allein (Einstellung "lures: iis"), spielt er den ganzen Webserver:
// Startseite iisstart.htm, IIS-Fehlerseiten, OPTIONS, und HTTP.sys-Fehler bei kaputten
// Anfragen. Neben anderen Ködern antwortet er nur unter ASP.NET- und IIS-Pfaden.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const (
	iisOutMax     = 8 << 10  // Ausgabe der eingeschleusten Seite
	iisValMax     = 64 << 10 // höchstens so lang wird ein Zwischenergebnis (vor dem Bauen geprüft)
	iisVMBytes    = 4 << 20  // Summe aller Zwischenergebnisse je Anfrage
	iisVMSteps    = 20000    // Auswertungsschritte je Anfrage
	iisServer     = "Microsoft-IIS/10.0"
	iisAspNetVer  = "4.0.30319"  // X-AspNet-Version (CLR 4)
	iisAspNetFull = "4.8.4797.0" // ASP.NET-Build vor dem Update vom 8.12.2026 (fest: 4.8.4813.0)
	iisWinBuild   = "10.0.20348.5913"
	iisIdentity   = `iis apppool\defaultapppool`
	iisWwwroot    = `c:\inetpub\wwwroot\`
)

func matchIIS(s *Session, r *http.Request) bool {
	if s.m.iisAlone() {
		return true
	}
	d := strings.ToLower(iisUnescape(r.RequestURI))
	p := strings.ToLower(r.URL.Path)
	if iisCookieRe.MatchString(d) || strings.Contains(d, "winsxs") || strings.Contains(p, "/web~1.con") ||
		p == "/iisstart.htm" || p == "/iisstart.png" || strings.HasPrefix(p, "/aspnet_client/") {
		return true
	}
	if _, ok := lureRecall(s.SrcIP, "iis:"+p); ok {
		return true
	}
	return iisASPNet(p)
}

// iisAlone: Nur der IIS-Köder ist eingeschaltet; dann gehört ihm der ganze Webserver.
func (m *Manager) iisAlone() bool {
	on := m.lureOn()
	return len(on) == 1 && on["iis"]
}

var (
	// Cookieless-Sitzung im Pfad: /(S(…))/, /(X(1)S(…))/, /(A(…)F(…))/
	iisCookieRe = regexp.MustCompile(`/\([a-z]\(`)
	iisDotsRe   = regexp.MustCompile(`/\.{3,}[/\\]`)
	iisCodeRe   = regexp.MustCompile(`(?i)response\.(write|addheader|appendheader|headers|output)|process\.start|processstartinfo|wscript\.shell|createobject|assembly\.load|environment\.|system\.io\.file|shell\s*\(`)
	iisExtRe    = regexp.MustCompile(`\.(aspx|asmx|ashx|axd|svc|soap|rem|cshtml|vbhtml|config)$`)
)

func iisASPNet(p string) bool { return iisExtRe.MatchString(p) }

// iisUnescape löst %XX und die IIS-eigene Form %uXXXX auf; Ungültiges bleibt stehen.
func iisUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') && isHex(s[i+2:i+6]) {
				v, _ := strconv.ParseUint(s[i+2:i+6], 16, 32)
				b.WriteRune(rune(v))
				i += 5
				continue
			}
			if i+2 < len(s) && isHex(s[i+1:i+3]) {
				v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return s != ""
}

// iisLenientLine: IIS nimmt Anfrageziele an, die Go ablehnt (%uXXXX, Steuerzeichen, kaputte
// %-Folgen). Liegt so eine Anfragezeile im Puffer, liefert die Funktion einen Leser mit
// entschärfter Zeile (das Original steht in raw) für http.ReadRequest; ok = false sonst.
// Danach ist der Puffer von br nur noch über den neuen Leser erreichbar: Die Verbindung
// endet nach dieser Anfrage.
func iisLenientLine(br *bufio.Reader) (rd *bufio.Reader, raw string, ok bool) {
	var b []byte
	for {
		b, _ = br.Peek(br.Buffered())
		if bytes.IndexByte(b, '\n') >= 0 || br.Buffered() >= br.Size() {
			break
		}
		if _, err := br.Peek(br.Buffered() + 1); err != nil {
			return nil, "", false
		}
	}
	end := bytes.IndexByte(b, '\n')
	if end < 0 {
		return nil, "", false
	}
	line := strings.TrimRight(string(b[:end]), "\r")
	method, rest, ok1 := strings.Cut(line, " ")
	i := strings.LastIndexByte(rest, ' ')
	if !ok1 || i < 0 || !strings.HasPrefix(rest[i+1:], "HTTP/") {
		return nil, "", false
	}
	target := rest[:i]
	if target == "" || strings.ContainsAny(target, " ") || target[0] != '/' {
		return nil, "", false
	}
	if _, err := url.ParseRequestURI(target); err == nil {
		return nil, "", false
	}
	var f strings.Builder
	for j := 0; j < len(target); j++ {
		c := target[j]
		switch {
		case c == '%' && !(j+2 < len(target) && isHex(target[j+1:j+3])):
			f.WriteString("%25")
		case c < 0x20 || c == 0x7f:
			fmt.Fprintf(&f, "%%%02X", c)
		default:
			f.WriteByte(c)
		}
	}
	if _, err := url.ParseRequestURI(f.String()); err != nil {
		return nil, "", false
	}
	if _, err := br.Discard(end + 1); err != nil {
		return nil, "", false
	}
	fixed := method + " " + f.String() + " " + rest[i+1:] + "\r\n"
	return bufio.NewReaderSize(io.MultiReader(strings.NewReader(fixed), br), br.Size()), target, true
}

// iisBadRequest: Antwort von HTTP.sys auf eine kaputte Anfrage (sie erreicht IIS gar nicht).
func iisBadRequest(s *Session) {
	body := "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"\"http://www.w3.org/TR/html4/strict.dtd\">\r\n" +
		"<HTML><HEAD><TITLE>Bad Request</TITLE>\r\n<META HTTP-EQUIV=\"Content-Type\" Content=\"text/html; charset=us-ascii\"></HEAD>\r\n" +
		"<BODY><h2>Bad Request</h2>\r\n<hr><p>HTTP Error 400. The request is badly formed.</p>\r\n</BODY></HTML>\r\n"
	writeHTTP(s, "GET", 400, "text/html; charset=us-ascii", body, map[string]string{"Server": "Microsoft-HTTPAPI/2.0"}, nil, true)
}

// ---- Antworten ----

func iisHdr() map[string]string {
	return map[string]string{"Server": iisServer, "X-Powered-By": "ASP.NET"}
}

func aspHdr() map[string]string {
	h := iisHdr()
	h["Cache-Control"] = "private"
	h["X-AspNet-Version"] = iisAspNetVer
	return h
}

func serveIIS(s *Session, req *http.Request, body []byte) lureResp {
	raw := iisUnescape(req.RequestURI)
	low := strings.ToLower(raw)
	p := strings.ToLower(req.URL.Path)
	if iisCookieRe.MatchString(p) { // aspnet_filter entfernt die Cookieless-Sitzung vor dem Handler
		p = iisStripCookie(p)
	}
	cookie := iisCookieRe.MatchString(low)
	code := iisCodeRe.MatchString(raw)
	switch {
	case cookie && (strings.Contains(low, "winsxs") || iisDotsRe.MatchString(low) || len(req.URL.Path) > 259 || code),
		strings.Contains(low, "winsxs") && (iisDotsRe.MatchString(low) || code):
		return iisNemesis(s, req, raw, body)
	case cookie && strings.Contains(low, "webresource.axd") && (strings.Contains(low, "..?") || strings.Contains(low, "/../") || strings.Contains(strings.ToLower(req.RequestURI), "%2e%2e")):
		lureDelay(500*time.Millisecond, 2*time.Second)
		if strings.Contains(low, "web.config") || strings.Contains(low, "web~1.con") {
			return lureResp{200, "application/xml", iisWebConfig(s.m.Hostname()), aspHdr()}
		}
		return lureResp{404, ctHTML, aspError("This is an invalid webresource request.", "", ""), aspHdr()}
	}
	if _, ok := lureRecall(s.SrcIP, "iis:"+p); ok {
		return iisWebshell(s, req, body, p)
	}
	switch req.Method {
	case "OPTIONS":
		h := iisHdr()
		h["Allow"], h["Public"] = "OPTIONS, TRACE, GET, HEAD, POST", "OPTIONS, TRACE, GET, HEAD, POST"
		return lureResp{200, ctHTML, "", h}
	case "GET", "HEAD", "POST":
	default:
		h := iisHdr()
		h["Allow"] = "GET, HEAD, OPTIONS, TRACE"
		return lureResp{405, ctHTML, iisError(405), h}
	}
	if req.Method == "POST" && iisASPNet(p) {
		fv, _ := url.ParseQuery(string(body)) // der Body ist schon gelesen; req.FormValue sähe nichts
		if vs := fv.Get("__VIEWSTATE"); vs != "" || bytes.Contains(body, []byte("__VIEWSTATE=")) {
			s.Command(fmt.Sprintf("__VIEWSTATE an %s (%d Zeichen)", pr(req.URL.Path, budgetShort), len(vs)), map[string]any{"lure": "iis", "viewstate": printable([]byte(vs), 512)})
			lureDelay(1*time.Second, 3*time.Second)
			return lureResp{500, ctHTML, aspRuntimeError(), aspHdr()}
		}
	}
	switch {
	case p == "/" || p == "/iisstart.htm":
		if req.Method == "POST" {
			return lureResp{405, ctHTML, iisError(405), iisHdr()}
		}
		h := iisHdr()
		h["Accept-Ranges"], h["ETag"], h["Last-Modified"] = "bytes", `"9a5c7e1f3d4dd81:0"`, "Sat, 08 May 2021 08:05:12 GMT"
		return lureResp{200, "text/html", iisStart, h}
	case p == "/iisstart.png":
		h := iisHdr()
		h["Accept-Ranges"], h["ETag"], h["Last-Modified"] = "bytes", `"7c35a3e1f3d4dd81:0"`, "Sat, 08 May 2021 08:05:12 GMT"
		return lureResp{200, "image/png", iisStartPNG(), h}
	case strings.HasSuffix(p, "/web~1.con"):
		return lureResp{404, "text/html", iisError(404), iisHdr()} // IIS2Bleed-Vorstufe: 404 wie im Original
	case strings.HasSuffix(p, ".config"):
		return lureResp{404, "text/html", iisError(404), iisHdr()} // Anforderungsfilter: 404.8 (entfernt: 404)
	case iisASPNet(p):
		return lureResp{404, ctHTML, aspError("The resource cannot be found.",
			"HTTP 404. The resource you are looking for (or one of its dependencies) could have been removed, had its name changed, or is temporarily unavailable. &nbsp;Please review the following URL and make sure that it is spelled correctly.",
			esc(clip(req.URL.Path, 256))), aspHdr()}
	}
	return lureResp{404, "text/html", iisError(404), iisHdr()}
}

func iisStripCookie(p string) string {
	if i := strings.Index(p, "/("); i >= 0 {
		if j := strings.Index(p[i+1:], "))/"); j >= 0 {
			return p[:i] + p[i+1+j+2:]
		}
	}
	return p
}

// iisNemesis: Ausnutzung von CVE-2026-142748. Die eingeschleuste Seite "läuft": Ausgaben und
// Kopfzeilen wie im Original, Befehle aus der statischen Shell, nichts wird ausgeführt.
func iisNemesis(s *Session, req *http.Request, raw string, body []byte) lureResp {
	const cve = "CVE-2026-142748"
	src := raw
	if len(body) > 0 && iisCodeRe.Match(body) {
		src += "\n" + iisUnescape(string(body))
	}
	code := iisNormalize(src)
	s.Emit(Event{Type: "payload", Data: map[string]any{"text": printable([]byte(code), budgetText), "lure": "iis", "cve": cve}})
	lureDelay(2*time.Second, 5*time.Second) // vbc.exe übersetzt die Seite beim ersten Aufruf
	if !iisCodeRe.MatchString(code) {
		return lureResp{500, ctHTML, aspRuntimeError(), aspHdr()}
	}
	vm := &iisVM{s: s, req: req, body: body, cve: cve, host: iisHost(s), vars: map[string]string{}, hdr: aspHdr()}
	vm.run(code)
	return lureResp{200, ctHTML, vm.out.String(), vm.hdr}
}

func iisHost(s *Session) string {
	h := strings.ToUpper(s.m.Hostname())
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return clip(h, 15) // NetBIOS-Name
}

// iisNormalize: Ersatzzeichen, mit denen der Exploit Anführungszeichen und Zeilenumbrüche an
// der Pfadprüfung vorbeischmuggelt, wie der VB-Compiler sie sieht.
func iisNormalize(s string) string {
	return strings.NewReplacer(
		"\u201c", `"`, "\u201d", `"`, "\uff02", `"`, "\x02", `"`,
		"\u2028", "\n", "\u2029", "\n", "\u0085", "\n", "\x1c", "\n", "\x1d", "\n", "\r", "\n",
	).Replace(s)
}

// ---- Auswertung der eingeschleusten VB.NET-Seite (nur Ausdrücke, die Prüfungen brauchen) ----

type iisVM struct {
	s       *Session
	req     *http.Request
	body    []byte
	cve     string
	host    string
	vars    map[string]string
	hdr     map[string]string
	out     strings.Builder
	lastOut string
	nCmd    int
	depth   int
	steps   int        // Auswertungsschritte (iisVMSteps)
	bytes   int        // Summe der Zwischenergebnisse (iisVMBytes)
	file    string     // FileName einer ProcessStartInfo, bis Arguments kommt
	until   time.Time  // Ende des Zeitbudgets (iisVMTime)
	formV   url.Values // Formular aus dem Body, einmal zerlegt
}

// iisVMTime: So lange darf die Auswertung einer Anfrage rechnen. Die Schritte allein begrenzen
// das nicht, weil ein Schritt je nach Länge des Ausdrucks verschieden viel kostet.
const (
	iisVMTime  = 200 * time.Millisecond
	iisMaxCmds = 20 // Befehle je Anfrage
)

func (vm *iisVM) late() bool { return time.Now().After(vm.until) }

var (
	iisAssignRe = regexp.MustCompile(`(?i)^(?:dim\s+)?([a-z_][a-z0-9_]*)(?:\s+as\s+(?:new\s+)?[a-z0-9_.]+)?\s*=\s*(.+)$`)
	iisPropRe   = regexp.MustCompile(`(?i)\.(filename|arguments)\s*=\s*(.+)$`)
	iisCallRe   = regexp.MustCompile(`(?i)(response\.(?:output\.)?write|response\.addheader|response\.appendheader|response\.headers\.add|process\.start|processstartinfo|\.exec|\.run|\bshell|assembly\.load(?:from|file)?|file\.(?:writealltext|appendalltext|writeallbytes))\s*\(`)
)

func (vm *iisVM) run(code string) {
	vm.until = time.Now().Add(iisVMTime)
	for _, line := range strings.Split(code, "\n") {
		if vm.out.Len() >= iisOutMax || vm.nCmd >= iisMaxCmds || vm.late() {
			return
		}
		st := strings.TrimSpace(line)
		if st == "" {
			continue
		}
		if m := iisPropRe.FindStringSubmatch(st); m != nil {
			v, _ := vm.eval(m[2])
			if strings.EqualFold(m[1], "filename") {
				vm.file = v
			} else {
				vm.command(strings.TrimSpace(vm.file+" "+v), "ProcessStartInfo")
				vm.file = ""
			}
			continue
		}
		target := ""
		if m := iisAssignRe.FindStringSubmatch(st); m != nil && !strings.Contains(strings.ToLower(m[1]), "response") {
			target, st = strings.ToLower(m[1]), m[2]
		}
		if target != "" && (vbIsExprStart(st) || iisCallRe.FindStringIndex(st) == nil) {
			v, _ := vm.eval(st)
			vm.vars[target] = v
			continue
		}
		vm.calls(st)
		if target != "" {
			vm.vars[target] = vm.lastOut
		}
	}
	if vm.file != "" {
		vm.command(vm.file, "ProcessStartInfo")
	}
}

// calls führt alle bekannten Aufrufe einer Zeile der Reihe nach aus. Was vor dem ersten
// Aufruf steht (im Pfad der Rest der URL), zählt nicht; die Argumente werden ab der Klammer
// gelesen, unabhängig von Anführungszeichen davor.
func (vm *iisVM) calls(st string) {
	for pos := 0; pos < len(st) && vm.nCmd < iisMaxCmds && !vm.late(); {
		loc := iisCallRe.FindStringSubmatchIndex(st[pos:])
		if loc == nil {
			return
		}
		vm.call(strings.ToLower(st[pos+loc[2]:pos+loc[3]]), st[pos+loc[1]:])
		end := vbClose(st, pos+loc[1]-1)
		if end < 0 {
			return
		}
		pos = end + 1
	}
}

// vbIsExprStart: Die rechte Seite ist ein Ausdruck, in dem ein Aufruf nur vorkommt
// (z. B. x = "a" & CreateObject(…).Exec(…).StdOut.ReadAll()).
func vbIsExprStart(st string) bool {
	st = strings.TrimSpace(st)
	return strings.HasPrefix(st, `"`) || strings.HasPrefix(strings.ToLower(st), "createobject")
}

func (vm *iisVM) call(fn, rest string) {
	args := vbArgs(rest)
	arg := func(i int) string {
		if i < len(args) {
			v, _ := vm.eval(args[i])
			return v
		}
		return ""
	}
	switch {
	case strings.HasPrefix(fn, "response.") && strings.HasSuffix(fn, "write"):
		// ohne < und >: Die Seite soll keine fremden HTML-Seiten ausliefern (Phishing über den Sensor)
		v := iisNoTags(arg(0))
		vm.out.WriteString(clip(v, max(0, iisOutMax-vm.out.Len())))
	case fn == "response.addheader" || fn == "response.appendheader" || fn == "response.headers.add":
		vm.header(arg(0), arg(1))
	case fn == "process.start" || fn == "processstartinfo":
		if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
			return
		}
		if _, isVar := vm.vars[strings.ToLower(strings.TrimSpace(args[0]))]; isVar && len(args) == 1 && fn == "process.start" {
			return // Process.Start(psi): der Befehl kam schon über FileName/Arguments
		}
		cmd := strings.TrimSpace(arg(0) + " " + arg(1))
		if fn == "processstartinfo" && len(args) == 1 {
			vm.file = cmd
			return
		}
		vm.command(cmd, "Process.Start")
	case fn == ".exec" || fn == ".run" || fn == "shell":
		vm.command(arg(0), "WScript.Shell")
	case strings.HasPrefix(fn, "assembly.load"):
		a := ""
		if len(args) > 0 {
			a = args[0]
		}
		v, _ := vm.eval(a)
		sum := sha256.Sum256([]byte(v))
		vm.s.Command(fmt.Sprintf("Assembly.Load (%d Bytes, SHA-256 %s)", len(v), hex.EncodeToString(sum[:])),
			map[string]any{"lure": "iis", "cve": vm.cve, "via": "Assembly.Load", "sample": printable([]byte(clip(a, 1024)), 1024)})
		vm.nCmd++
	case strings.HasPrefix(fn, "file."):
		path, content := arg(0), arg(1)
		vm.s.Command(fmt.Sprintf("File.Write %s (%d Bytes)", path, len(content)), map[string]any{"lure": "iis", "cve": vm.cve, "via": fn, "content": printable([]byte(content), 1024)})
		vm.nCmd++
		iisRememberWrite(vm.s, path)
	}
}

func (vm *iisVM) header(name, val string) {
	// Positivliste: nur eigene X-Kopfzeilen (die Marker der Prüfungen), keine bekannten
	// Sicherheits- oder Weiterleitungsköpfe; sonst würde der Sensor zur Phishing-/Download-Schleuder.
	if !iisHdrNameRe.MatchString(name) || iisHdrDeny[strings.ToLower(name)] || strings.HasPrefix(strings.ToLower(name), "x-forwarded-") || len(vm.hdr) >= 24 {
		return
	}
	v := iisNoTags(printable([]byte(clip(val, 256)), 256))
	if hasCtl(v) {
		return
	}
	vm.hdr[name] = v
}

var iisHdrDeny = map[string]bool{
	"x-frame-options": true, "x-content-type-options": true, "x-xss-protection": true, "x-powered-by": true,
	"x-aspnet-version": true, "x-permitted-cross-domain-policies": true, "x-dns-prefetch-control": true,
	"x-download-options": true, "x-ua-compatible": true, "x-robots-tag": true, "x-accel-redirect": true,
	"x-sendfile": true, "x-real-ip": true, "x-original-url": true, "x-rewrite-url": true,
}

// iisNoTags entfernt < und > (Ausgaben ohne HTML), die Ausgabe von dir bleibt echt.
func iisNoTags(s string) string {
	if !strings.ContainsAny(s, "<>") {
		return s
	}
	s = strings.Map(func(r rune) rune {
		if r == '<' || r == '>' {
			return -1
		}
		return r
	}, strings.ReplaceAll(s, "<DIR>", "\x00"))
	return strings.ReplaceAll(s, "\x00", "<DIR>")
}

var iisHdrNameRe = regexp.MustCompile(`^[Xx]-[A-Za-z0-9-]{1,62}$`)

func (vm *iisVM) command(cmd, via string) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" || vm.nCmd >= iisMaxCmds { // auch hier: ein Ausdruck kann viele Aufrufe verketten
		return
	}
	vm.nCmd++
	vm.s.Command(cmd, map[string]any{"lure": "iis", "cve": vm.cve, "via": via})
	vm.lastOut = iisShell(vm.s, cmd)
}

// eval: Wert eines VB-Ausdrucks aus Literalen, Verkettungen (& +) und bekannten Eigenschaften.
// ok = false, wenn ein Teil unbekannt war (der Teil zählt dann als leer).
func (vm *iisVM) eval(expr string) (string, bool) {
	if vm.depth >= 32 || !vm.step() {
		return "", false
	}
	vm.depth++
	defer func() { vm.depth-- }()
	var b strings.Builder
	ok := true
	for _, t := range vbSplit(expr) {
		v, k := vm.term(strings.TrimSpace(t))
		ok = ok && k
		if !vm.put(&b, v) {
			break
		}
	}
	vm.bytes += b.Len()
	return b.String(), ok
}

// step zählt einen Auswertungsschritt; false, wenn das Budget der Anfrage erschöpft ist.
func (vm *iisVM) step() bool {
	vm.steps++
	return vm.steps <= iisVMSteps && vm.bytes <= iisVMBytes && !vm.late()
}

// put hängt v an b an, höchstens bis iisValMax (vor dem Schreiben geprüft); false = voll.
func (vm *iisVM) put(b *strings.Builder, v string) bool {
	room := iisValMax - b.Len()
	if len(v) > room {
		b.WriteString(v[:max(room, 0)])
		return false
	}
	b.WriteString(v)
	return true
}

var iisReqRe = regexp.MustCompile(`(?i)^request(?:\.(headers|querystring|form|params|servervariables|cookies)(?:\.get)?)?\s*[\(\[]\s*(.+?)\s*[\)\]]$`)

func (vm *iisVM) term(t string) (string, bool) {
	if !vm.step() {
		return "", false
	}
	lt := strings.ToLower(t)
	for _, suf := range []string{".tostring()", ".tostring", ".trim()", ".tolower()", ".toupper()"} {
		if strings.HasSuffix(lt, suf) && !strings.HasPrefix(lt, `"`) {
			v, ok := vm.term(t[:len(t)-len(suf)])
			switch suf {
			case ".trim()":
				v = strings.TrimSpace(v)
			case ".tolower()":
				v = strings.ToLower(v)
			case ".toupper()":
				v = strings.ToUpper(v)
			}
			return v, ok
		}
	}
	switch {
	case t == "":
		return "", true
	case strings.HasPrefix(t, `"`):
		return vbString(t), true
	case strings.HasPrefix(t, "(") && strings.HasSuffix(t, ")"):
		return vm.eval(t[1 : len(t)-1])
	case isNumber(t):
		return t, true
	}
	switch strings.TrimPrefix(strings.TrimPrefix(lt, "system."), "microsoft.visualbasic.") {
	case "vbcrlf", "vbnewline", "environment.newline", "controlchars.crlf", "controlchars.newline":
		return "\r\n", true
	case "vblf", "controlchars.lf":
		return "\n", true
	case "vbcr", "controlchars.cr":
		return "\r", true
	case "vbtab", "controlchars.tab":
		return "\t", true
	case "environment.machinename", "server.machinename", "net.dns.gethostname()", "dns.gethostname()", "my.computer.name", "httpcontext.current.server.machinename":
		return vm.host, true
	case "environment.username":
		return "DefaultAppPool", true
	case "environment.userdomainname":
		return "IIS APPPOOL", true
	case "security.principal.windowsidentity.getcurrent().name", "windowsidentity.getcurrent().name":
		return `IIS APPPOOL\DefaultAppPool`, true
	case "environment.osversion", "environment.osversion.versionstring":
		return "Microsoft Windows NT 10.0.20348.0", true
	case "environment.version":
		return "4.0.30319.42000", true
	case "environment.currentdirectory", "io.directory.getcurrentdirectory()", "directory.getcurrentdirectory()":
		return `C:\Windows\system32\inetsrv`, true
	case "environment.processorcount":
		return "4", true
	case "environment.is64bitprocess", "environment.is64bitoperatingsystem":
		return "True", true
	case "environment.processid":
		return strconv.Itoa(3000 + int(sha256.Sum256([]byte(vm.host))[0])*13), true
	case "guid.newguid()", "guid.newguid":
		g := randHex(16)
		return g[:8] + "-" + g[8:12] + "-" + g[12:16] + "-" + g[16:20] + "-" + g[20:], true
	case "datetime.now", "datetime.utcnow", "now":
		return time.Now().UTC().Format("1/2/2006 3:04:05 PM"), true
	case "true", "false":
		return strings.ToUpper(lt[:1]) + lt[1:], true
	}
	if m := iisReqRe.FindStringSubmatch(t); m != nil {
		key, _ := vm.eval(m[2])
		switch strings.ToLower(m[1]) {
		case "headers":
			return vm.req.Header.Get(key), true
		case "querystring":
			return vm.req.URL.Query().Get(key), true
		case "form":
			return vm.form().Get(key), true
		default:
			if v := vm.req.URL.Query().Get(key); v != "" {
				return v, true
			}
			if v := vm.form().Get(key); v != "" {
				return v, true
			}
			return vm.req.Header.Get(key), true
		}
	}
	if v, ok := vm.vars[lt]; ok {
		return v, true
	}
	if i := strings.IndexByte(lt, '.'); i > 0 {
		if _, ok := vm.vars[lt[:i]]; ok && (strings.Contains(lt, "readtoend") || strings.Contains(lt, "readall")) {
			return vm.vars[lt[:i]], true // p.StandardOutput.ReadToEnd()
		}
	}
	if fn, inner, ok := vbFunc(t); ok {
		switch strings.TrimPrefix(fn, "system.") {
		case "cstr", "convert.tostring", "string.concat", "string.join":
			args := vbArgs(inner + ")")
			var b strings.Builder
			if fn == "string.join" && len(args) > 1 {
				sep, _ := vm.eval(args[0])
				for i, a := range args[1:] {
					v, _ := vm.eval(a)
					if i > 0 && !vm.put(&b, sep) || !vm.put(&b, v) {
						break
					}
				}
			} else {
				for _, a := range args {
					v, _ := vm.eval(a)
					if !vm.put(&b, v) {
						break
					}
				}
			}
			vm.bytes += b.Len()
			return b.String(), true
		case "convert.tobase64string":
			v, ok := vm.eval(vbBytesArg(inner))
			v = clip(v, iisValMax/4*3) // Base64 bleibt unter iisValMax
			return base64.StdEncoding.EncodeToString([]byte(v)), ok
		case "convert.frombase64string":
			v, ok := vm.eval(inner)
			d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
			return string(d), ok && err == nil
		case "text.encoding.utf8.getstring", "encoding.utf8.getstring", "text.encoding.ascii.getstring", "encoding.ascii.getstring",
			"text.encoding.default.getstring", "encoding.default.getstring", "text.encoding.utf8.getbytes", "encoding.utf8.getbytes",
			"text.encoding.ascii.getbytes", "encoding.ascii.getbytes":
			return vm.eval(inner)
		case "server.mappath", "httpcontext.current.server.mappath":
			v, _ := vm.eval(inner)
			v = strings.TrimLeft(strings.ReplaceAll(strings.TrimPrefix(v, "~"), "/", `\`), `\`)
			return clip(`C:\inetpub\wwwroot\`+v, iisValMax), true
		}
	}
	// Befehl mitten im Ausdruck: CreateObject("WScript.Shell").Exec("cmd /c whoami").StdOut.ReadAll()
	if loc := iisCallRe.FindStringSubmatchIndex(t); loc != nil {
		fn := strings.ToLower(t[loc[2]:loc[3]])
		if fn == ".exec" || fn == ".run" || fn == "process.start" || fn == "shell" {
			vm.call(fn, t[loc[1]:])
			return vm.lastOut, true
		}
	}
	if strings.Contains(lt, "standardoutput.readtoend") || strings.Contains(lt, "stdout.readall") {
		return vm.lastOut, true
	}
	return "", false
}

func (vm *iisVM) form() url.Values {
	if vm.formV == nil {
		vm.formV, _ = url.ParseQuery(string(vm.body))
	}
	return vm.formV
}

func isNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

// vbBytesArg: Encoding.UTF8.GetBytes(x) → x (sonst unverändert).
func vbBytesArg(s string) string {
	if fn, inner, ok := vbFunc(s); ok && strings.HasSuffix(fn, "getbytes") {
		return inner
	}
	return s
}

// vbFunc zerlegt "Name(Inhalt)" (der ganze Ausdruck ist ein Aufruf).
func vbFunc(t string) (fn, inner string, ok bool) {
	i := strings.IndexByte(t, '(')
	if i <= 0 || !strings.HasSuffix(t, ")") {
		return "", "", false
	}
	if end := vbClose(t, i); end != len(t)-1 {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(t[:i])), t[i+1 : len(t)-1], true
}

// vbClose: Index der schließenden Klammer zu t[open] ("(" ), -1 wenn keine.
func vbClose(t string, open int) int {
	depth, inStr := 0, false
	for i := open; i < len(t); i++ {
		c := t[i]
		switch {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// vbString: VB-Literal "…" ("" = Anführungszeichen).
func vbString(t string) string {
	var b strings.Builder
	for i := 1; i < len(t); i++ {
		if t[i] == '"' {
			if i+1 < len(t) && t[i+1] == '"' {
				b.WriteByte('"')
				i++
				continue
			}
			break
		}
		b.WriteByte(t[i])
	}
	return b.String()
}

// vbArgs: Argumente bis zur schließenden Klammer ("a", b(c, d)) → [a, b(c, d)].
func vbArgs(s string) []string {
	var out []string
	depth, inStr, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			if depth == 0 {
				if a := strings.TrimSpace(s[start:i]); a != "" || len(out) > 0 {
					out = append(out, a)
				}
				return out
			}
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if a := strings.TrimSpace(s[start:]); a != "" {
		out = append(out, a)
	}
	return out
}

// vbSplit: Teile einer Verkettung mit & oder + (außerhalb von Literalen und Klammern).
func vbSplit(s string) []string {
	var out []string
	depth, inStr, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case (c == '&' || c == '+') && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// ---- Webshells, die der Angreifer in wwwroot "geschrieben" hat ----

// iisRedirRe: Umleitung einer Ausgabe (> datei, >> datei, 2>&1, >nul)
var iisRedirRe = regexp.MustCompile(`\d?>>?\s*(&\d|"[^"]*"|[^\s&|<>]+)`)

func iisRememberWrite(s *Session, path string) {
	lp := strings.ToLower(strings.TrimSpace(strings.Trim(path, `"`)))
	if !strings.HasPrefix(lp, iisWwwroot) || !iisASPNet(lp) && !strings.HasSuffix(lp, ".asp") {
		return
	}
	u := "/" + strings.ReplaceAll(strings.TrimPrefix(lp, iisWwwroot), `\`, "/")
	if len(u) <= 128 && !strings.Contains(u, "..") {
		lureRemember(s.SrcIP, "iis:"+u, "1")
	}
}

func iisWebshell(s *Session, req *http.Request, body []byte, p string) lureResp {
	vals := req.URL.Query()
	if bv, err := url.ParseQuery(string(body)); err == nil {
		for k, v := range bv {
			vals[k] = v
		}
	}
	for _, k := range []string{"cmd", "c", "command", "exec", "execute", "run", "x", "pass", "z0", "z1"} {
		for key, v := range vals {
			if strings.EqualFold(key, k) && len(v) > 0 && v[0] != "" {
				s.Command(v[0], map[string]any{"lure": "iis", "webshell": pr(p, budgetShort)})
				lureDelay(500*time.Millisecond, 2*time.Second)
				return lureResp{200, ctHTML, iisNoTags(iisShell(s, v[0])), aspHdr()}
			}
		}
	}
	if len(body) > 0 {
		s.Command(printable(body, budgetCommand), map[string]any{"lure": "iis", "webshell": pr(p, budgetShort)})
	}
	return lureResp{200, ctHTML, "", aspHdr()}
}

// ---- statische Windows-Shell (cmd.exe als iis apppool\defaultapppool) ----

// Grenzen der Schein-Shell: Zeilenlänge, ausgepackte Hüllen (cmd /c cmd /c …) und Teilbefehle.
const (
	iisLineMax  = 8 << 10
	iisUnwraps  = 8
	iisMaxParts = 64
)

var iisCmdRe = regexp.MustCompile(`(?i)^(?:c:\\windows\\system32\\)?cmd(?:\.exe)?((?:\s+/[ckq])*)\s+`)

func iisShell(s *Session, line string) string {
	line = strings.TrimSpace(clip(line, iisLineMax))
	for range iisUnwraps {
		if m := iisCmdRe.FindString(line); m != "" {
			line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line[len(m):]), `"`))
		} else if ps, ok := iisPowerShell(line); ok {
			line = strings.TrimSpace(ps)
		} else {
			break
		}
	}
	var out strings.Builder
	// mit ^ maskierte Sonderzeichen sind keine Umleitung, kein Trenner und keine Pipe
	esc := strings.NewReplacer("^<", "\x01", "^>", "\x02", "^&", "\x03", "^|", "\x04", "^^", "\x05")
	unesc := strings.NewReplacer("\x01", "<", "\x02", ">", "\x03", "&", "\x04", "|", "\x05", "^")
	line = esc.Replace(line)
	parts := iisSplitCmds(line)
	for _, part := range parts[:min(len(parts), iisMaxParts)] {
		toFile := false
		for _, m := range iisRedirRe.FindAllStringSubmatch(part, -1) {
			if t := strings.ToLower(strings.Trim(m[1], `"`)); t != "nul" && !strings.HasPrefix(t, "&") {
				toFile = true
				iisRememberWrite(s, t)
			}
		}
		part = iisRedirRe.ReplaceAllString(part, "")
		if toFile {
			continue // in eine Datei umgeleitet: keine Ausgabe
		}
		cmd := part
		filter := ""
		if l, r, ok := strings.Cut(part, "|"); ok {
			cmd = l
			if f := strings.Fields(r); len(f) > 1 && (strings.EqualFold(f[0], "findstr") || strings.EqualFold(f[0], "find")) {
				filter = strings.ToLower(strings.Trim(f[len(f)-1], `"`))
			}
			if strings.Contains(strings.ToLower(r), "set /p") {
				continue
			}
		}
		o := iisOne(s, strings.TrimSpace(unesc.Replace(cmd)))
		if filter != "" {
			var keep []string
			for _, l := range strings.Split(o, "\r\n") {
				if strings.Contains(strings.ToLower(l), filter) {
					keep = append(keep, l)
				}
			}
			o = strings.Join(keep, "\r\n")
			if o != "" {
				o += "\r\n"
			}
		}
		out.WriteString(o)
	}
	return out.String()
}

// iisSplitCmds trennt an &, && und || (außerhalb von Anführungszeichen).
func iisSplitCmds(line string) []string {
	var out []string
	inStr, start := false, 0
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"':
			inStr = !inStr
		case !inStr && c == '&':
			out = append(out, line[start:i])
			if i+1 < len(line) && line[i+1] == '&' {
				i++
			}
			start = i + 1
		case !inStr && c == '|' && i+1 < len(line) && line[i+1] == '|':
			out = append(out, line[start:i])
			i++
			start = i + 1
		}
	}
	return append(out, line[start:])
}

// iisPowerShell: Befehl aus "powershell … -c …" bzw. -enc (Base64, UTF-16LE).
func iisPowerShell(line string) (string, bool) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", false
	}
	exe := strings.ToLower(f[0])
	if !strings.HasSuffix(exe, "powershell") && !strings.HasSuffix(exe, "powershell.exe") && exe != "pwsh" && exe != "pwsh.exe" {
		return "", false
	}
	for i := 1; i < len(f); i++ {
		a := strings.ToLower(f[i])
		switch {
		case strings.HasPrefix(a, "-e") && (a == "-e" || a == "-ec" || strings.HasPrefix(a, "-enc")) && i+1 < len(f):
			b, err := base64.StdEncoding.DecodeString(f[i+1])
			if err != nil || len(b)%2 != 0 {
				return "", false
			}
			u := make([]uint16, len(b)/2)
			for j := range u {
				u[j] = uint16(b[2*j]) | uint16(b[2*j+1])<<8
			}
			return "powershell:" + string(utf16.Decode(u)), true
		case a == "-c" || a == "-command":
			return "powershell:" + strings.Trim(strings.Join(f[i+1:], " "), `"'`), true
		}
	}
	return "", false
}

var iisDownloadRe = regexp.MustCompile(`(?i)certutil[^\n]*-urlcache|bitsadmin|invoke-webrequest|\biwr\b|downloadstring|downloadfile|\bcurl(\.exe)?\s|\bwget\s|start-bitstransfer|net\.webclient`)

func iisOne(s *Session, cmd string) string {
	host := iisHost(s)
	if strings.HasPrefix(cmd, "powershell:") {
		cmd = strings.TrimSpace(strings.TrimPrefix(cmd, "powershell:"))
		if iisDownloadRe.MatchString(cmd) {
			return "Exception calling \"DownloadString\" with \"1\" argument(s): \"Unable to connect to the remote server\"\r\n"
		}
		switch strings.ToLower(strings.TrimSuffix(cmd, ";")) {
		case "whoami", "[environment]::username", "$env:username":
			return iisIdentity + "\r\n"
		case "hostname", "$env:computername", "[environment]::machinename":
			return host + "\r\n"
		}
		return ""
	}
	if iisDownloadRe.MatchString(cmd) {
		return "****  Online  ****\r\nCertUtil: -URLCache command FAILED: 0x80072ee2 (WinHttp: 12002 ERROR_WINHTTP_TIMEOUT)\r\nCertUtil: The operation timed out\r\n"
	}
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return ""
	}
	name := strings.TrimSuffix(strings.ToLower(f[0]), ".exe")
	args := strings.ToLower(strings.Join(f[1:], " "))
	switch name {
	case "echo":
		if args == "" {
			return "ECHO is on.\r\n"
		}
		return strings.TrimSpace(cmd[len(f[0]):]) + "\r\n"
	case "echo.":
		return "\r\n"
	case "whoami":
		switch {
		case strings.Contains(args, "/priv"):
			return iisWhoamiPriv
		case strings.Contains(args, "/all"), strings.Contains(args, "/groups"), strings.Contains(args, "/user"):
			return "\r\nUSER INFORMATION\r\n----------------\r\n\r\nUser Name                  SID\r\n========================== =============================================================\r\n" +
				iisIdentity + " S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415\r\n" +
				func() string {
					if strings.Contains(args, "/all") {
						return iisWhoamiPriv
					}
					return ""
				}()
		}
		return iisIdentity + "\r\n"
	case "hostname":
		return host + "\r\n"
	case "ver":
		return "\r\nMicrosoft Windows [Version " + iisWinBuild + "]\r\n"
	case "cd", "chdir":
		if args == "" {
			return `C:\Windows\system32\inetsrv` + "\r\n"
		}
		return ""
	case "ipconfig":
		return iisIpconfig(host)
	case "systeminfo":
		return iisSysinfo(host)
	case "net":
		switch {
		case strings.HasPrefix(args, "user"):
			if strings.Contains(args, "/add") || strings.Contains(args, "/del") {
				return "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n\r\n"
			}
			return "\r\nUser accounts for \\\\" + host + "\r\n\r\n-------------------------------------------------------------------------------\r\n" +
				"Administrator            DefaultAccount           Guest                    \r\nsvc_backup               WDAGUtilityAccount       \r\nThe command completed successfully.\r\n\r\n"
		case strings.HasPrefix(args, "localgroup"):
			return "Alias name     administrators\r\nComment        Administrators have complete and unrestricted access to the computer/domain\r\n\r\nMembers\r\n\r\n-------------------------------------------------------------------------------\r\nAdministrator\r\nThe command completed successfully.\r\n\r\n"
		}
		return "There are no entries in the list.\r\n\r\n"
	case "tasklist":
		return iisTasklist
	case "netstat":
		return iisNetstat
	case "route":
		return "===========================================================================\r\nIPv4 Route Table\r\n===========================================================================\r\nActive Routes:\r\nNetwork Destination        Netmask          Gateway       Interface  Metric\r\n          0.0.0.0          0.0.0.0         10.0.0.1        10.0.0.24     15\r\n         10.0.0.0    255.255.255.0         On-link         10.0.0.24    271\r\n        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r\n===========================================================================\r\n"
	case "dir":
		return iisDir(args)
	case "type", "more":
		if strings.Contains(args, "web.config") {
			return strings.ReplaceAll(iisWebConfig(s.m.Hostname()), "\n", "\r\n")
		}
		return "The system cannot find the file specified.\r\n"
	case "findstr", "find":
		if strings.Contains(args, "machinekey") || strings.Contains(args, "connectionstring") || strings.Contains(args, "password") {
			var hits []string
			for _, l := range strings.Split(iisWebConfig(s.m.Hostname()), "\n") {
				ll := strings.ToLower(l)
				if strings.Contains(ll, "machinekey") || strings.Contains(ll, "connectionstring=") {
					hits = append(hits, `C:\inetpub\wwwroot\web.config:`+l)
				}
			}
			return strings.Join(hits, "\r\n") + "\r\n"
		}
		return ""
	case "set":
		if args == "" {
			return "ALLUSERSPROFILE=C:\\ProgramData\r\nAPP_POOL_ID=DefaultAppPool\r\nCOMPUTERNAME=" + host + "\r\nComSpec=C:\\Windows\\system32\\cmd.exe\r\nNUMBER_OF_PROCESSORS=4\r\nOS=Windows_NT\r\nPath=C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\\r\nPROCESSOR_ARCHITECTURE=AMD64\r\nSystemRoot=C:\\Windows\r\nTEMP=C:\\Windows\\TEMP\r\nUSERNAME=" + host + "$\r\nwindir=C:\\Windows\r\n"
		}
		return ""
	case "ping":
		dst := "localhost"
		if len(f) > 1 {
			dst = clip(f[len(f)-1], 64)
		}
		return "\r\nPinging " + dst + " with 32 bytes of data:\r\nRequest timed out.\r\nRequest timed out.\r\n"
	case "nslookup":
		return "DNS request timed out.\r\n    timeout was 2 seconds.\r\n*** Request to UnKnown timed-out\r\n"
	case "certutil":
		if strings.Contains(args, "-decode") {
			return "Input Length = 4096\r\nOutput Length = 3072\r\nCertUtil: -decode command completed successfully.\r\n"
		}
		return ""
	case "del", "copy", "move", "mkdir", "md", "attrib", "start", "timeout", "rem", "exit", "taskkill", "schtasks", "reg", "sc", "wmic", "icacls":
		if name == "schtasks" || name == "reg" && strings.Contains(args, "add") || name == "sc" && (strings.Contains(args, "create") || strings.Contains(args, "config")) {
			return "ERROR: Access is denied.\r\n"
		}
		return ""
	}
	return "'" + clip(f[0], 64) + "' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n"
}

const iisWhoamiPriv = "\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n\r\nPrivilege Name                Description                               State\r\n" +
	"============================= ========================================= ========\r\n" +
	"SeAssignPrimaryTokenPrivilege Replace a process level token             Disabled\r\n" +
	"SeIncreaseQuotaPrivilege      Adjust memory quotas for a process        Disabled\r\n" +
	"SeAuditPrivilege              Generate security audits                  Disabled\r\n" +
	"SeChangeNotifyPrivilege       Bypass traverse checking                  Enabled\r\n" +
	"SeImpersonatePrivilege        Impersonate a client after authentication Enabled\r\n" +
	"SeCreateGlobalPrivilege       Create global objects                     Enabled\r\n" +
	"SeIncreaseWorkingSetPrivilege Increase a process working set            Disabled\r\n"

func iisIpconfig(host string) string {
	return "\r\nWindows IP Configuration\r\n\r\n\r\nEthernet adapter Ethernet0:\r\n\r\n   Connection-specific DNS Suffix  . : \r\n" +
		"   Link-local IPv6 Address . . . . . : fe80::4d1c:9a2e:7b31:c0d5%6\r\n   IPv4 Address. . . . . . . . . . . : 10.0.0.24\r\n" +
		"   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n   Default Gateway . . . . . . . . . : 10.0.0.1\r\n"
}

func iisSysinfo(host string) string {
	return "\r\nHost Name:                 " + host + "\r\nOS Name:                   Microsoft Windows Server 2022 Standard\r\n" +
		"OS Version:                10.0.20348 N/A Build 20348\r\nOS Manufacturer:           Microsoft Corporation\r\n" +
		"OS Configuration:          Standalone Server\r\nOS Build Type:             Multiprocessor Free\r\n" +
		"Registered Owner:          Windows User\r\nSystem Manufacturer:       VMware, Inc.\r\nSystem Model:              VMware7,1\r\n" +
		"System Type:               x64-based PC\r\nTotal Physical Memory:     8,191 MB\r\nDomain:                    WORKGROUP\r\n" +
		"Hotfix(s):                 3 Hotfix(s) Installed.\r\n                           [01]: KB5066530\r\n                           [02]: KB5133464\r\n                           [03]: KB5130891\r\n"
}

const iisTasklist = "\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n" +
	"========================= ======== ================ =========== ============\r\n" +
	"System Idle Process              0 Services                   0          8 K\r\n" +
	"System                           4 Services                   0        144 K\r\n" +
	"svchost.exe                    812 Services                   0     27,412 K\r\n" +
	"lsass.exe                      660 Services                   0     18,904 K\r\n" +
	"sqlservr.exe                  2316 Services                   0    412,608 K\r\n" +
	"w3wp.exe                      4120 Services                   0     96,212 K\r\n" +
	"MsMpEng.exe                   2944 Services                   0    188,320 K\r\n" +
	"cmd.exe                       5032 Services                   0      4,120 K\r\n" +
	"tasklist.exe                  5096 Services                   0      9,036 K\r\n"

const iisNetstat = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n" +
	"  TCP    0.0.0.0:80             0.0.0.0:0              LISTENING       4\r\n" +
	"  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       904\r\n" +
	"  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       4\r\n" +
	"  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4\r\n" +
	"  TCP    0.0.0.0:1433           0.0.0.0:0              LISTENING       2316\r\n" +
	"  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1012\r\n" +
	"  TCP    0.0.0.0:5985           0.0.0.0:0              LISTENING       4\r\n"

func iisDir(args string) string {
	head := " Volume in drive C has no label.\r\n Volume Serial Number is 6C2A-91F4\r\n\r\n"
	if strings.Contains(args, "wwwroot") || strings.Contains(args, "inetpub") {
		return head + " Directory of C:\\inetpub\\wwwroot\r\n\r\n05/08/2021  08:05 AM    <DIR>          .\r\n05/08/2021  08:05 AM    <DIR>          aspnet_client\r\n" +
			"05/08/2021  08:05 AM               703 iisstart.htm\r\n05/08/2021  08:05 AM            99,710 iisstart.png\r\n11/14/2026  03:12 PM             1,264 web.config\r\n" +
			"               3 File(s)        101,677 bytes\r\n               2 Dir(s)  41,208,438,784 bytes free\r\n"
	}
	return head + " Directory of C:\\Windows\\system32\\inetsrv\r\n\r\n11/12/2026  09:41 AM    <DIR>          .\r\n11/12/2026  09:41 AM    <DIR>          config\r\n" +
		"11/12/2026  09:41 AM           263,680 appcmd.exe\r\n11/12/2026  09:41 AM            30,720 w3wp.exe\r\n" +
		"               2 File(s)        294,400 bytes\r\n               2 Dir(s)  41,208,438,784 bytes free\r\n"
}

// iisWebConfig: web.config der Standardseite. Forms-Anmeldung mit <location>-Sperre (die
// Voraussetzung für CVE-2026-105519), Zugangsdaten aus dem Köder (bait.go), machineKey aus
// dem Köder-API-Schlüssel abgeleitet (je Installation fest, nirgends sonst gültig).
func iisWebConfig(host string) string {
	b := bait()
	v1 := sha256.Sum256([]byte("iis-validation\x00" + b.APIKey))
	v2 := sha256.Sum256([]byte("iis-validation2\x00" + b.APIKey))
	d := sha256.Sum256([]byte("iis-decryption\x00" + b.APIKey))
	return `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="DefaultConnection" connectionString="Data Source=` + strings.ToUpper(host) + `\SQLEXPRESS;Initial Catalog=` + b.DBName + `;User ID=` + b.User + `;Password=` + b.Pass + `;" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <compilation debug="false" targetFramework="4.5.2" />
    <httpRuntime targetFramework="4.5.2" />
    <machineKey validationKey="` + strings.ToUpper(hex.EncodeToString(v1[:])+hex.EncodeToString(v2[:])) + `" decryptionKey="` + strings.ToUpper(hex.EncodeToString(d[:])) + `" validation="HMACSHA256" decryption="AES" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login.aspx" timeout="2880" />
    </authentication>
    <customErrors mode="RemoteOnly" />
  </system.web>
  <location path="admin">
    <system.web>
      <authorization>
        <deny users="?" />
      </authorization>
    </system.web>
  </location>
</configuration>
`
}

// ---- Seiten ----

const iisStart = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />
<title>IIS Windows Server</title>
<style type="text/css">
<!--
body {
	color:#000000;
	background-color:#0072C6;
	margin:0;
}

#container {
	margin-left:auto;
	margin-right:auto;
	text-align:center;
	}

a img {
	border:none;
}

-->
</style>
</head>
<body>
<div id="container">
<a href="http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409"><img src="iisstart.png" alt="IIS" width="960" height="600" /></a>
</div>
</body>
</html>`

var iisPNG = sync.OnceValue(func() string {
	img := image.NewPaletted(image.Rect(0, 0, 960, 600), color.Palette{color.RGBA{0x00, 0x72, 0xc6, 0xff}, color.White})
	for y := 270; y < 330; y++ { // schlichter Balken statt des Logos
		for x := 380; x < 580; x++ {
			img.SetColorIndex(x, y, 1)
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.String()
})

func iisStartPNG() string { return iisPNG() }

// iisError: Fehlerseite von IIS für entfernte Aufrufer (errorMode DetailedLocalOnly).
func iisError(code int) string {
	title, desc := "404 - File or directory not found.", "The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable."
	if code == 405 {
		title, desc = "405 - HTTP verb used to access this page is not allowed.", "The page you are looking for cannot be displayed because an invalid method (HTTP verb) was used to attempt access."
	}
	return `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"/>
<title>` + title + `</title>
<style type="text/css">
<!--
body{margin:0;font-size:.7em;font-family:Verdana, Arial, Helvetica, sans-serif;background:#EEEEEE;}
fieldset{padding:0 15px 10px 15px;}
h1{font-size:2.4em;margin:0;color:#FFF;}
h2{font-size:1.7em;margin:0;color:#CC0000;}
h3{font-size:1.2em;margin:10px 0 0 0;color:#000000;}
#header{width:96%;margin:0 0 0 0;padding:6px 2% 6px 2%;font-family:"trebuchet MS", Verdana, sans-serif;color:#FFF;
background-color:#555555;}
#content{margin:0 0 0 2%;position:relative;}
.content-container{background:#FFF;width:96%;margin-top:8px;padding:10px;position:relative;}
-->
</style>
</head>
<body>
<div id="header"><h1>Server Error</h1></div>
<div id="content">
 <div class="content-container"><fieldset>
  <h2>` + title + `</h2>
  <h3>` + desc + `</h3>
 </fieldset></div>
</div>
</body>
</html>
`
}

const aspStyle = `        <style>
         body {font-family:"Verdana";font-weight:normal;font-size: .7em;color:black;}
         p {font-family:"Verdana";font-weight:normal;color:black;margin-top: -5px}
         b {font-family:"Verdana";font-weight:bold;color:black;margin-top: -5px}
         H1 { font-family:"Verdana";font-weight:normal;font-size:18pt;color:red }
         H2 { font-family:"Verdana";font-weight:normal;font-size:14pt;color:maroon }
         pre {font-family:"Consolas","Lucida Console",Monospace;font-size:11pt;margin:0;padding:0.5em;line-height:14pt}
         .marker {font-weight: bold; color: black;text-decoration: none;}
         .version {color: gray;}
         .error {margin-bottom: 10px;}
         .expandable { text-decoration:underline; font-weight:bold; color:navy; cursor:pointer; }
         @media screen and (max-width: 639px) {
          pre { width: 440px; overflow: auto; white-space: pre-wrap; word-wrap: break-word; }
         }
         @media screen and (max-width: 479px) {
          pre { width: 280px; }
         }
        </style>
`

// aspError: "Server Error in '/' Application" von ASP.NET (z. B. 404 für .aspx).
func aspError(title, desc, url string) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\r\n<html>\r\n    <head>\r\n        <title>" + title + "</title>\r\n        <meta name=\"viewport\" content=\"width=device-width\" />\r\n" + aspStyle + "    </head>\r\n\r\n    <body bgcolor=\"white\">\r\n\r\n")
	b.WriteString("            <span><H1>Server Error in '/' Application.<hr width=100% size=1 color=silver></H1>\r\n\r\n            <h2> <i>" + title + "</i> </h2></span>\r\n\r\n")
	b.WriteString("            <font face=\"Arial, Helvetica, Geneva, SunSans-Regular, sans-serif \">\r\n\r\n")
	if desc != "" {
		b.WriteString("            <b> Description: </b>" + desc + "\r\n            <br><br>\r\n\r\n")
	}
	if url != "" {
		b.WriteString("            <b> Requested URL: </b>" + url + "<br><br>\r\n\r\n")
	}
	b.WriteString("            <hr width=100% size=1 color=silver>\r\n\r\n            <b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:" + iisAspNetVer + "; ASP.NET Version:" + iisAspNetFull + "\r\n\r\n            </font>\r\n\r\n    </body>\r\n</html>\r\n")
	return b.String()
}

// aspRuntimeError: Ausnahme bei customErrors="RemoteOnly" (Details nur lokal).
func aspRuntimeError() string {
	return "<!DOCTYPE html>\r\n<html>\r\n    <head>\r\n        <title>Runtime Error</title>\r\n        <meta name=\"viewport\" content=\"width=device-width\" />\r\n" + aspStyle + "    </head>\r\n\r\n    <body bgcolor=\"white\">\r\n\r\n" +
		"            <span><H1>Server Error in '/' Application.<hr width=100% size=1 color=silver></H1>\r\n\r\n            <h2> <i>Runtime Error</i> </h2></span>\r\n\r\n" +
		"            <font face=\"Arial, Helvetica, Geneva, SunSans-Regular, sans-serif \">\r\n\r\n" +
		"            <b> Description: </b>An application error occurred on the server. The current custom error settings for this application prevent the details of the application error from being viewed remotely (for security reasons). It could, however, be viewed by browsers running on the local server machine.\r\n            <br><br>\r\n\r\n" +
		"            </font>\r\n\r\n    </body>\r\n</html>\r\n"
}
