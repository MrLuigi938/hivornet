package main

// Auswertung eingeschleusten Codes (Köder nextjs und ai-apps): holt aus Python- und
// JavaScript-Texten die Befehle heraus, die der Angreifer starten will (os.system("…"),
// subprocess.run([...]), execSync('…')), und liefert für einfache Befehle eine feste Ausgabe.
//
// Nichts wird ausgeführt: codeCommands ist ein kleiner Textscanner ohne Regex (jede Stelle wird
// höchstens einmal gelesen), simShell antwortet aus der statischen Schein-Shell (telnetReply).
// Beide haben feste Grenzen für Länge, Tiefe und Zahl der Ergebnisse.

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

const (
	codeMax      = 32 << 10 // so viel Code wird höchstens angesehen
	codeMaxCmds  = 10
	codeMaxDepth = 3 // exec(base64(exec(…)))
	codeMaxLit   = 8 << 10
	simOutMax    = 4 << 10
)

// codeRunners: Funktionen, deren erstes Argument ein Befehl ist.
var codeRunners = map[string]bool{
	"system": true, "popen": true, "Popen": true, "check_output": true, "check_call": true, "getoutput": true, "getstatusoutput": true,
	"execSync": true, "execFile": true, "execFileSync": true, "spawn": true, "spawnSync": true,
	"create_subprocess_shell": true, "create_subprocess_exec": true,
}

// codeCommands liefert die Befehle aus Python- oder JavaScript-Code (js) in ihrer Reihenfolge.
func codeCommands(src string, js bool) []string {
	var out []string
	codeScan(src, js, 0, &out)
	return out
}

func codeScan(src string, js bool, depth int, out *[]string) {
	src = clip(src, codeMax)
	sub := strings.Contains(src, "subprocess")
	child := js && strings.Contains(src, "child_process")
	vars := 0 // nachgeschlagene Variablen: begrenzt, jede kostet einen Durchlauf
	for i := 0; i < len(src) && len(*out) < codeMaxCmds; i++ {
		if src[i] != '(' {
			continue
		}
		j := i
		for j > 0 && i-j < 40 && isIdent(src[j-1]) {
			j--
		}
		name := src[j:i]
		nested := false // Argument ist selbst Code
		switch {
		case codeRunners[name]:
		case (name == "run" || name == "call") && sub:
		case name == "exec" && child:
		case name == "exec" || name == "eval" || name == "Function":
			nested = true
		default:
			continue
		}
		cmd, end, ok := codeArg(src, i+1)
		if !ok && vars < 8 {
			vars++
			cmd, ok = codeVar(src, i+1)
		}
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}
		if nested {
			if depth < codeMaxDepth {
				codeScan(cmd, js, depth+1, out)
			}
		} else {
			*out = append(*out, strings.TrimSpace(cmd))
		}
		if end > i {
			i = end - 1
		}
	}
}

func isIdent(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}

func skipSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

// codeArg liest das erste Argument ab i: ein Text, eine Liste von Texten (["sh","-c","…"], auch
// spawn("sh", ["-c", "…"])) oder ein Base64-Aufruf mit festem Text. end zeigt dahinter.
func codeArg(s string, i int) (val string, end int, ok bool) {
	i = skipSpace(s, i)
	if i < len(s) && s[i] == '[' {
		return codeList(s, i+1)
	}
	if v, e, ok := codeLit(s, i); ok {
		k := skipSpace(s, e)
		if k < len(s) && s[k] == ',' {
			if k = skipSpace(s, k+1); k < len(s) && s[k] == '[' {
				if l, e2, ok := codeList(s, k+1); ok {
					return v + " " + l, e2, true
				}
			}
		}
		return v, e, true
	}
	// base64.b64decode("…"), Buffer.from("…", "base64"), atob("…")
	k := i
	for k < len(s) && k-i < 80 && (isIdent(s[k]) || s[k] == '.' || s[k] == ' ' || s[k] == '\'' || s[k] == '"' || s[k] == '(' || s[k] == ')') {
		if s[k] == '(' {
			fn := s[i:k]
			if strings.HasSuffix(fn, "b64decode") || strings.HasSuffix(fn, "Buffer.from") || strings.HasSuffix(fn, "atob") {
				v, e, ok := codeLit(s, skipSpace(s, k+1))
				if !ok {
					return "", 0, false
				}
				if dec, ok := b64Loose(v); ok {
					return dec, e, true
				}
				return "", 0, false
			}
		}
		k++
	}
	return "", 0, false
}

func codeList(s string, i int) (string, int, bool) {
	var parts []string
	for len(parts) < 32 {
		i = skipSpace(s, i)
		v, e, ok := codeLit(s, i)
		if !ok {
			break
		}
		parts = append(parts, v)
		if i = skipSpace(s, e); i >= len(s) || s[i] != ',' {
			break
		}
		i++
	}
	return strings.Join(parts, " "), i, len(parts) > 0
}

// codeLit liest einen Text in ', ", ` oder dreifachen Anführungszeichen (Python auch mit f/b/r/u
// davor) und löst die üblichen Escapes auf.
func codeLit(s string, i int) (string, int, bool) {
	raw := false
	for n := 0; n < 2 && i < len(s) && strings.IndexByte("fFbBrRuU", s[i]) >= 0; n++ {
		raw = raw || s[i] == 'r' || s[i] == 'R'
		i++
	}
	if i >= len(s) || s[i] != '\'' && s[i] != '"' && s[i] != '`' {
		return "", 0, false
	}
	q := s[i]
	n := 1
	if i+2 < len(s) && s[i+1] == q && s[i+2] == q && q != '`' {
		n = 3
	}
	i += n
	var b strings.Builder
	for ; i < len(s) && b.Len() < codeMaxLit; i++ {
		c := s[i]
		if c == q && (n == 1 || strings.HasPrefix(s[i:], strings.Repeat(string(q), 3))) {
			return b.String(), i + n, true
		}
		if c != '\\' || i+1 >= len(s) || raw {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\n':
		case 'x', 'u':
			w := 2
			if s[i] == 'u' {
				w = 4
			}
			if i+w < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+1+w], 16, 16); err == nil {
					b.WriteRune(rune(v))
					i += w
					continue
				}
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return "", 0, false // nicht abgeschlossen oder zu lang
}

// codeVar: Das Argument ist eine Variable; sucht ihre Zuweisung mit einem festen Text.
func codeVar(s string, i int) (string, bool) {
	i = skipSpace(s, i)
	j := i
	for j < len(s) && j-i < 40 && isIdent(s[j]) {
		j++
	}
	name := s[i:j]
	if name == "" {
		return "", false
	}
	for from, n := 0, 0; n < 20; n++ {
		k := strings.Index(s[from:], name)
		if k < 0 {
			return "", false
		}
		k += from
		from = k + len(name)
		if k > 0 && isIdent(s[k-1]) {
			continue
		}
		e := skipSpace(s, from)
		if e+1 < len(s) && s[e] == '=' && s[e+1] != '=' {
			if v, _, ok := codeArg(s, e+1); ok {
				return v, true
			}
		}
	}
	return "", false
}

func b64Loose(v string) (string, bool) {
	v = strings.TrimRight(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, v), "=")
	for _, e := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := e.DecodeString(v); err == nil && len(b) > 0 {
			return clip(string(b), codeMaxLit), true
		}
	}
	return "", false
}

// jsonStrings sammelt die Texte eines JSON-Werts (höchstens max, Tiefe 40).
func jsonStrings(v any, depth, max int, out *[]string) {
	if depth > 40 || len(*out) >= max {
		return
	}
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			jsonStrings(e, depth+1, max, out)
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			jsonStrings(x[k], depth+1, max, out)
		}
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// kleine Mengen; feste Reihenfolge, damit Ereignisse vergleichbar bleiben
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// jstr: Text als JSON-Zeichenkette (mit Anführungszeichen, < > & maskiert).
func jstr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ---- feste Ausgaben ----

// simShell beantwortet einen eingeschleusten Befehl wie eine Linux-Shell (Zeilenende \n). Rechen-
// und Prüfsummenproben, mit denen Scanner Honeypots aussortieren, stimmen. known = false, wenn
// die Schein-Shell den Befehl nicht kennt (dann ist die Ausgabe leer).
func simShell(s *Session, line string) (out string, known bool) {
	line = clip(strings.TrimSpace(line), 2048)
	for i := 0; i < 2; i++ { // sh -c "…"
		f := strings.SplitN(line, " ", 3)
		if len(f) == 3 && (f[1] == "-c" || f[1] == "-lc") {
			if sh := f[0][strings.LastIndexByte(f[0], '/')+1:]; sh == "sh" || sh == "bash" || sh == "dash" || sh == "ash" {
				line = simUnquote(strings.TrimSpace(f[2]))
				continue
			}
		}
		break
	}
	known = true
	var b strings.Builder
	for _, part := range simSplit(line) {
		o, ok := simPipe(s, part)
		known = known && ok
		b.WriteString(o)
		if b.Len() > simOutMax {
			break
		}
	}
	return clip(b.String(), simOutMax), known
}

// simSplit trennt an ; && || und Zeilenenden, nicht innerhalb von Anführungszeichen oder $((…)).
func simSplit(line string) []string {
	var parts []string
	var q byte
	start, par := 0, 0
	for i := 0; i < len(line) && len(parts) < 20; i++ {
		c := line[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == '(':
			par++
		case c == ')':
			par--
		case par > 0:
		case c == ';' || c == '\n' || (c == '&' || c == '|') && i+1 < len(line) && line[i+1] == c:
			parts = append(parts, line[start:i])
			if c == '&' || c == '|' {
				i++
			}
			start = i + 1
		}
	}
	return append(parts, line[start:])
}

func simUnquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func simPipe(s *Session, part string) (string, bool) {
	out, known := "", true
	for i, c := range strings.Split(part, "|") {
		c = strings.TrimSpace(c)
		for _, r := range []string{"2>&1", "2>/dev/null", "2> /dev/null"} {
			c = strings.TrimSpace(strings.TrimSuffix(c, r))
		}
		if c == "" {
			continue
		}
		if i == 0 {
			out, known = simOne(s, c)
			continue
		}
		f := strings.Fields(c)
		switch f[0] {
		case "md5sum":
			h := md5.Sum([]byte(out))
			out = hex.EncodeToString(h[:]) + "  -\n"
		case "sha256sum":
			h := sha256.Sum256([]byte(out))
			out = hex.EncodeToString(h[:]) + "  -\n"
		case "base64":
			if len(f) > 1 && (f[1] == "-d" || f[1] == "--decode" || f[1] == "-D") {
				out, _ = b64Loose(out)
			} else {
				out = base64.StdEncoding.EncodeToString([]byte(out)) + "\n"
			}
		case "cat", "tee", "head", "tail", "sort":
		default: // sh, bash, grep …: keine Ausgabe
			out, known = "", false
		}
	}
	return out, known
}

func simOne(s *Session, c string) (string, bool) {
	f := strings.Fields(c)
	if len(f) == 0 {
		return "", true
	}
	p := s.m.prof()
	switch name := f[0][strings.LastIndexByte(f[0], '/')+1:]; name {
	case "id":
		return "uid=0(root) gid=0(root) groups=0(root)\n", true
	case "whoami":
		return "root\n", true
	case "hostname":
		return s.m.Hostname() + "\n", true
	case "pwd":
		return "/app\n", true
	case "true", "sleep":
		return "", true
	case "echo":
		rest, nl := strings.TrimSpace(c[len(f[0]):]), "\n"
		if len(f) > 1 && (f[1] == "-n" || f[1] == "-e" || f[1] == "-ne") {
			rest = strings.TrimSpace(rest[len(f[1]):])
			if f[1] != "-e" {
				nl = ""
			}
		}
		if strings.Contains(rest, ">") { // in eine Datei umgeleitet
			return "", true
		}
		single := strings.HasPrefix(rest, "'")
		rest = strings.Map(func(r rune) rune {
			if r == '"' || r == '\'' {
				return -1
			}
			return r
		}, rest)
		if !single {
			rest = simArith(rest)
		}
		return rest + nl, true
	case "expr":
		if v, ok := arith(strings.ReplaceAll(strings.Join(f[1:], " "), `\`, "")); ok {
			return strconv.FormatInt(v, 10) + "\n", true
		}
		return "expr: syntax error\n", true
	case "cat":
		if len(f) > 1 {
			switch f[1] {
			case "/etc/passwd":
				return simPasswd, true
			case "/etc/hostname":
				return s.m.Hostname() + "\n", true
			case "/etc/os-release", "/etc/issue":
				return "PRETTY_NAME=\"" + p.OSName + "\"\n", true
			}
		}
	}
	out := strings.ReplaceAll(telnetReply(p, s.m.Hostname(), c), "\r\n", "\n")
	if telnetUnknown(strings.ReplaceAll(out, "\n", "\r\n")) {
		return "", false
	}
	return out, true
}

const simPasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n" +
	"sys:x:3:3:sys:/dev:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
	"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\nnode:x:1000:1000::/home/node:/bin/bash\n"

// simArith ersetzt $((…)) durch das Ergebnis.
func simArith(s string) string {
	for n := 0; n < 8; n++ {
		i := strings.Index(s, "$((")
		if i < 0 {
			break
		}
		j, par := i+3, 0 // bis zur Klammer, die $(( schließt
		for ; j < len(s) && (s[j] != ')' || par > 0); j++ {
			switch s[j] {
			case '(':
				par++
			case ')':
				par--
			}
		}
		if j+1 >= len(s) || s[j+1] != ')' {
			break
		}
		v, ok := arith(s[i+3 : j])
		if !ok {
			break
		}
		s = s[:i] + strconv.FormatInt(v, 10) + s[j+2:]
	}
	return s
}

// arith rechnet ganze Zahlen mit + - * / % und Klammern (höchstens 128 Zeichen).
func arith(e string) (int64, bool) {
	if len(e) > 128 {
		return 0, false
	}
	p := arithParser{s: e}
	v, ok := p.sum(0)
	p.space()
	return v, ok && p.i == len(p.s)
}

type arithParser struct {
	s string
	i int
}

func (p *arithParser) space() { p.i = skipSpace(p.s, p.i) }

func (p *arithParser) op(set string) byte {
	p.space()
	if p.i < len(p.s) && strings.IndexByte(set, p.s[p.i]) >= 0 {
		p.i++
		return p.s[p.i-1]
	}
	return 0
}

func (p *arithParser) sum(depth int) (int64, bool) {
	v, ok := p.prod(depth)
	for ok {
		o := p.op("+-")
		if o == 0 {
			return v, true
		}
		var w int64
		if w, ok = p.prod(depth); o == '+' {
			v += w
		} else {
			v -= w
		}
	}
	return 0, false
}

func (p *arithParser) prod(depth int) (int64, bool) {
	v, ok := p.num(depth)
	for ok {
		o := p.op("*/%")
		if o == 0 {
			return v, true
		}
		var w int64
		if w, ok = p.num(depth); !ok {
			break
		}
		switch {
		case o == '*':
			v *= w
		case w == 0:
			return 0, false
		case o == '/':
			v /= w
		default:
			v %= w
		}
	}
	return 0, false
}

func (p *arithParser) num(depth int) (int64, bool) {
	if depth > 16 {
		return 0, false
	}
	if p.op("(") != 0 {
		v, ok := p.sum(depth + 1)
		return v, ok && p.op(")") != 0
	}
	neg := p.op("-") != 0
	p.space()
	j := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	v, err := strconv.ParseInt(p.s[j:p.i], 10, 64)
	if neg {
		v = -v
	}
	return v, err == nil
}
