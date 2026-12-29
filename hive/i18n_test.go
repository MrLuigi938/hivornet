package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode"
)

// ---------- Auszug der Quelltexte ----------

type i18nEintrag struct {
	Key   string   `json:"key"`
	Wo    []string `json:"wo"`
	Zeile string   `json:"zeile"`
}

// i18nListe sammelt Schlüssel in der Reihenfolge ihres Vorkommens.
type i18nListe struct {
	list []*i18nEintrag
	idx  map[string]*i18nEintrag
}

func (l *i18nListe) add(key, datei string, zeile int, quelle []string) {
	if !hatBuchstaben(key) {
		return // nur Platzhalter und Satzzeichen
	}
	if l.idx == nil {
		l.idx = map[string]*i18nEintrag{}
	}
	wo := datei + ":" + strconv.Itoa(zeile)
	if e := l.idx[key]; e != nil {
		if !slices.Contains(e.Wo, wo) {
			e.Wo = append(e.Wo, wo)
		}
		return
	}
	z := ""
	if zeile >= 1 && zeile <= len(quelle) {
		z = strings.TrimSpace(quelle[zeile-1])
		if r := []rune(z); len(r) > 160 {
			z = string(r[:160])
		}
	}
	e := &i18nEintrag{Key: key, Wo: []string{wo}, Zeile: z}
	l.idx[key] = e
	l.list = append(l.list, e)
}

func hatBuchstaben(key string) bool {
	return strings.ContainsFunc(platzhalterRe.ReplaceAllString(key, ""), unicode.IsLetter)
}

// i18nGoQuellen: Funktionen, deren Argumente (Nummern) Texte für Menschen sind.
var i18nGoQuellen = map[string][]int{
	"httpErr": {2}, "errors.New": {0}, "fmt.Errorf": {0}, "errString": {0},
	"trans": {1}, "tr": {0}, "S": {0}, "N": {0},
	"pat": {1, 2}, "rule": {4}, // Tabellen der Muster (analyze.go) und Lücken (cverules.go)
}

// i18nGoOhne: nur Kommandozeile (Update als root, Signieren); die Ausgabe landet im Journal.
var i18nGoOhne = map[string]bool{"pisystem.go": true, "releasesig.go": true}

func goFuncName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if x.Sel.Name == "tr" { // h.tr, n.tr, r.tr
			return "tr"
		}
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name + "." + x.Sel.Name
		}
	}
	return ""
}

// goSchluessel baut aus einem Ausdruck den Schlüssel; ok ist false, wenn kein Text darin steht.
func goSchluessel(e ast.Expr, konst map[string]string) (string, bool) {
	var b strings.Builder
	n, text := 0, false
	literal := func(s string) {
		_, verben := i18nKey(s)
		if len(verben) == 0 {
			k, _ := i18nKey(s)
			b.WriteString(k)
		} else {
			b.WriteString(verbRe.ReplaceAllStringFunc(s, func(v string) string {
				if v == "%%" {
					return "%"
				}
				n++
				return "{" + strconv.Itoa(n-1) + "}"
			}))
		}
		text = true
	}
	var geh func(e ast.Expr)
	geh = func(e ast.Expr) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s, _ := strconv.Unquote(x.Value)
				literal(s)
				return
			}
		case *ast.ParenExpr:
			geh(x.X)
			return
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				geh(x.X)
				geh(x.Y)
				return
			}
		case *ast.Ident:
			if s, ok := konst[x.Name]; ok {
				literal(s)
				return
			}
		case *ast.CallExpr:
			switch goFuncName(x.Fun) {
			case "fmt.Sprintf", "N", "strings.TrimSpace":
				if len(x.Args) > 0 {
					geh(x.Args[0])
					return
				}
			}
		}
		b.WriteString("{" + strconv.Itoa(n) + "}")
		n++
	}
	geh(e)
	return b.String(), text
}

func auszugGo(t testing.TB) *i18nListe {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	sort.Strings(files)
	fset := token.NewFileSet()
	type datei struct {
		name string
		ast  *ast.File
		src  []string
	}
	var ds []datei
	konst := map[string]string{} // Konstanten auf Paketebene mit einfachem Text
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || i18nGoOhne[f] {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ds = append(ds, datei{f, af, strings.Split(string(src), "\n")})
		for _, d := range af.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, sp := range g.Specs {
				v := sp.(*ast.ValueSpec)
				for i, n := range v.Names {
					if i < len(v.Values) {
						if l, ok := v.Values[i].(*ast.BasicLit); ok && l.Kind == token.STRING {
							konst[n.Name], _ = strconv.Unquote(l.Value)
						}
					}
				}
			}
		}
	}
	out := &i18nListe{}
	for _, d := range ds {
		ast.Inspect(d.ast, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for _, i := range i18nGoQuellen[goFuncName(c.Fun)] {
				if i >= len(c.Args) {
					continue
				}
				if key, ok := goSchluessel(c.Args[i], konst); ok {
					out.add(key, d.name, fset.Position(c.Args[i].Pos()).Line, d.src)
				}
			}
			return true
		})
	}
	return out
}

// ---- JavaScript ----

// jsLeser durchsucht eine JS-Datei. Er kennt nur, was zum Finden der Aufrufe nötig ist:
// Kommentare, Zeichenketten, reguläre Ausdrücke und (verschachtelte) Vorlagen.
type jsLeser struct {
	src    string
	datei  string
	zeilen []string
	ui, pl *i18nListe
}

func jsWort(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func (l *jsLeser) zeile(pos int) int { return strings.Count(l.src[:pos], "\n") + 1 }

// leer überspringt Leerraum und Kommentare.
func (l *jsLeser) leer(i int) int {
	for i < len(l.src) {
		switch {
		case strings.IndexByte(" \t\r\n", l.src[i]) >= 0:
			i++
		case strings.HasPrefix(l.src[i:], "//"):
			for i < len(l.src) && l.src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(l.src[i:], "/*"):
			j := strings.Index(l.src[i+2:], "*/")
			if j < 0 {
				return len(l.src)
			}
			i += j + 4
		default:
			return i
		}
	}
	return i
}

// flucht liest eine Escape-Folge ab dem Rückstrich.
func (l *jsLeser) flucht(i int, b *strings.Builder) int {
	if i+1 >= len(l.src) {
		return len(l.src)
	}
	hexa := func(von, bis int) bool {
		if bis > len(l.src) || von >= bis {
			return false
		}
		n, err := strconv.ParseUint(l.src[von:bis], 16, 32)
		if err == nil {
			b.WriteRune(rune(n))
		}
		return err == nil
	}
	switch c := l.src[i+1]; c {
	case 'n':
		b.WriteByte('\n')
	case 't':
		b.WriteByte('\t')
	case 'r':
		b.WriteByte('\r')
	case 'b':
		b.WriteByte('\b')
	case 'f':
		b.WriteByte('\f')
	case 'v':
		b.WriteByte('\v')
	case '0':
		b.WriteByte(0)
	case '\n': // Zeile geht weiter
	case 'x':
		if hexa(i+2, i+4) {
			return i + 4
		}
	case 'u':
		if i+2 < len(l.src) && l.src[i+2] == '{' {
			if j := strings.IndexByte(l.src[i:], '}'); j > 0 && hexa(i+3, i+j) {
				return i + j + 1
			}
		} else if hexa(i+2, i+6) {
			return i + 6
		}
	default:
		r := []rune(l.src[i+1 : min(len(l.src), i+5)])
		b.WriteRune(r[0])
		return i + 1 + len(string(r[0]))
	}
	return i + 2
}

// kette liest eine Zeichenkette in ' oder " ab i.
func (l *jsLeser) kette(i int) (string, int) {
	q := l.src[i]
	var b strings.Builder
	for i++; i < len(l.src); {
		switch l.src[i] {
		case q:
			return b.String(), i + 1
		case '\\':
			i = l.flucht(i, &b)
		default:
			b.WriteByte(l.src[i])
			i++
		}
	}
	return b.String(), i
}

// vorlage liest `…${…}…` ab dem Gravis; Ausdrücke werden zu {n} und selbst durchsucht.
func (l *jsLeser) vorlage(i int) (string, int) {
	var b strings.Builder
	n := 0
	for i++; i < len(l.src); {
		switch {
		case l.src[i] == '`':
			return b.String(), i + 1
		case l.src[i] == '\\':
			i = l.flucht(i, &b)
		case strings.HasPrefix(l.src[i:], "${"):
			i = l.suche(i+2, '}')
			b.WriteString("{" + strconv.Itoa(n) + "}")
			n++
		default:
			b.WriteByte(l.src[i])
			i++
		}
	}
	return b.String(), i
}

// texte liest "a" + "b" + … ab i; ok ist false, wenn dort (auch) etwas anderes steht.
func (l *jsLeser) texte(i int) (string, int, bool) {
	var b strings.Builder
	for {
		i = l.leer(i)
		if i >= len(l.src) || l.src[i] != '"' && l.src[i] != '\'' {
			return "", i, false
		}
		s, j := l.kette(i)
		b.WriteString(s)
		if i = l.leer(j); i >= len(l.src) || l.src[i] != '+' {
			return b.String(), i, true
		}
		i++
	}
}

// ausdruck: Beginnt an einem / ein regulärer Ausdruck? Entscheidet das Zeichen davor.
func (l *jsLeser) regexDavor(i int) bool {
	j := i - 1
	for j >= 0 && strings.IndexByte(" \t\r\n", l.src[j]) >= 0 {
		j--
	}
	if j < 0 {
		return true
	}
	if !jsWort(l.src[j]) {
		return l.src[j] != ')' && l.src[j] != ']' && l.src[j] != '"' && l.src[j] != '\'' && l.src[j] != '`'
	}
	k := j
	for k >= 0 && jsWort(l.src[k]) {
		k--
	}
	return slices.Contains([]string{"return", "typeof", "case", "in", "of", "void", "delete", "do", "else", "await", "yield"}, l.src[k+1:j+1])
}

func (l *jsLeser) regex(i int) int {
	klasse := false
	for i++; i < len(l.src); i++ {
		switch c := l.src[i]; {
		case c == '\\':
			i++
		case c == '\n':
			return i
		case c == '[':
			klasse = true
		case c == ']':
			klasse = false
		case c == '/' && !klasse:
			return i + 1
		}
	}
	return i
}

// suche durchläuft den Code ab i bis zur schließenden Klammer ende (0 = Dateiende) auf
// gleicher Ebene und liefert die Stelle dahinter.
func (l *jsLeser) suche(i int, ende byte) int {
	tiefe := 0
	for i < len(l.src) {
		if j := l.leer(i); j != i {
			i = j
			continue
		}
		c := l.src[i]
		switch {
		case c == '"' || c == '\'':
			_, i = l.kette(i)
		case c == '`':
			_, i = l.vorlage(i)
		case c == '/' && l.regexDavor(i):
			i = l.regex(i)
		case strings.IndexByte("([{", c) >= 0:
			tiefe++
			i++
		case strings.IndexByte(")]}", c) >= 0:
			if tiefe == 0 && c == ende {
				return i + 1
			}
			tiefe--
			i++
		case jsWort(c):
			j := i
			for j < len(l.src) && jsWort(l.src[j]) {
				j++
			}
			wort, frei := l.src[i:j], i == 0 || l.src[i-1] != '.'
			start := i
			i = j
			if !frei || wort != "_" && wort != "plural" && wort != "mehrzahl" {
				continue
			}
			k := l.leer(j)
			if k >= len(l.src) {
				return k
			}
			switch {
			case wort == "_" && l.src[k] == '`':
				var s string
				s, i = l.vorlage(k)
				l.ui.add(strings.TrimSpace(s), l.datei, l.zeile(start), l.zeilen)
			case wort == "_" && l.src[k] == '(':
				if s, e, ok := l.texte(k + 1); ok && e < len(l.src) && (l.src[e] == ')' || l.src[e] == ',') {
					l.ui.add(strings.TrimSpace(s), l.datei, l.zeile(start), l.zeilen)
				}
			case wort != "_" && l.src[k] == '(':
				if e := l.erstesKomma(k + 1); e > 0 {
					ein, e, ok := l.texte(e)
					if ok && e < len(l.src) && l.src[e] == ',' {
						if mehr, _, ok := l.texte(e + 1); ok {
							l.pl.add(strings.TrimSpace(ein)+"|"+strings.TrimSpace(mehr), l.datei, l.zeile(start), l.zeilen)
						}
					}
				}
			}
		default:
			i++
		}
	}
	return i
}

// erstesKomma: Stelle hinter dem Komma nach dem ersten Argument. Durchsucht nichts selbst,
// das macht suche danach (deshalb eigene, leere Listen).
func (l *jsLeser) erstesKomma(i int) int {
	still := &jsLeser{src: l.src, ui: &i18nListe{}, pl: &i18nListe{}}
	tiefe := 0
	for i < len(l.src) {
		if j := l.leer(i); j != i {
			i = j
			continue
		}
		c := l.src[i]
		switch {
		case c == '"' || c == '\'':
			_, i = still.kette(i)
			continue
		case c == '`':
			_, i = still.vorlage(i)
			continue
		case c == '/' && l.regexDavor(i):
			i = l.regex(i)
			continue
		case strings.IndexByte("([{", c) >= 0:
			tiefe++
		case strings.IndexByte(")]}", c) >= 0:
			if tiefe--; tiefe < 0 {
				return -1
			}
		case c == ',' && tiefe == 0:
			return i + 1
		}
		i++
	}
	return -1
}

func auszugJSText(datei, src string, ui, pl *i18nListe) {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	l := &jsLeser{src: src, datei: datei, zeilen: strings.Split(src, "\n"), ui: ui, pl: pl}
	l.suche(0, 0)
}

func auszugJS(t testing.TB) (ui, pl *i18nListe) {
	t.Helper()
	ui, pl = &i18nListe{}, &i18nListe{}
	a, _ := filepath.Glob("web/*.js")
	b, _ := filepath.Glob("web/skins/*.js")
	for _, f := range append(a, b...) {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		auszugJSText(strings.TrimPrefix(filepath.ToSlash(f), "web/"), string(src), ui, pl)
	}
	return ui, pl
}

// ---------- Kataloge prüfen ----------

// pluralFormen: Formen, die Intl.PluralRules für ganze Zahlen liefert.
var pluralFormen = map[string][]string{
	"en": {"one", "other"}, "hi": {"one", "other"}, "es": {"one", "other"}, "fr": {"one", "other"},
	"zh": {"other"}, "ar": {"zero", "one", "two", "few", "many", "other"},
}

func platzhalterMenge(s string) string {
	m := map[string]bool{}
	for _, p := range platzhalterRe.FindAllString(s, -1) {
		m[p] = true
	}
	return strings.Join(slices.Sorted(maps.Keys(m)), "")
}

type katalogDatei struct {
	Meta struct {
		Name, Dir, Locale string
	} `json:"meta"`
	UI     map[string]string            `json:"ui"`
	Plural map[string]map[string]string `json:"plural"`
	Server map[string]string            `json:"server"`
}

// pruefeKatalog liefert die Mängel je Abschnitt.
func pruefeKatalog(code string, k katalogDatei, ui, pl, server *i18nListe) map[string][]string {
	out := map[string][]string{}
	add := func(abschnitt, f string, a ...any) {
		out[abschnitt] = append(out[abschnitt], fmt.Sprintf(f, a...))
	}
	if k.Meta.Name == "" || k.Meta.Locale == "" || k.Meta.Dir != "ltr" && k.Meta.Dir != "rtl" {
		add("meta", "name, locale und dir (ltr oder rtl) angeben: %+v", k.Meta)
	}
	if code == quellsprache {
		return out // Deutsch steht im Code
	}
	texte := func(abschnitt string, quelle *i18nListe, ziel map[string]string) {
		for _, e := range quelle.list {
			z, ok := ziel[e.Key]
			switch {
			case !ok:
				add(abschnitt, "fehlt: %q (%s)", e.Key, e.Wo[0])
			case strings.TrimSpace(z) == "":
				add(abschnitt, "leer: %q (%s)", e.Key, e.Wo[0])
			case platzhalterMenge(z) != platzhalterMenge(e.Key):
				add(abschnitt, "Platzhalter: %q → %q", e.Key, z)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(ziel)) {
			if quelle.idx[key] == nil {
				add(abschnitt, "veraltet: %q", key)
			}
		}
	}
	texte("ui", ui, k.UI)
	texte("server", server, k.Server)
	for _, e := range pl.list {
		z, ok := k.Plural[e.Key]
		if !ok {
			add("plural", "fehlt: %q (%s)", e.Key, e.Wo[0])
			continue
		}
		for _, form := range pluralFormen[code] {
			if strings.TrimSpace(z[form]) == "" {
				add("plural", "Form %s fehlt: %q", form, e.Key)
			}
		}
		erlaubt := platzhalterMenge(e.Key)
		for form, s := range z {
			for _, p := range platzhalterRe.FindAllString(s, -1) {
				if !strings.Contains(erlaubt, p) {
					add("plural", "Platzhalter %s in %s: %q", p, form, e.Key)
				}
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(k.Plural)) {
		if pl.idx[key] == nil {
			add("plural", "veraltet: %q", key)
		}
	}
	return out
}

func TestI18nKataloge(t *testing.T) {
	files, _ := filepath.Glob("web/lang/*.json")
	if len(files) == 0 {
		t.Skip("web/lang ist noch leer")
	}
	ui, pl := auszugJS(t)
	server := auszugGo(t)
	for _, f := range files {
		code := strings.TrimSuffix(filepath.Base(f), ".json")
		t.Run(code, func(t *testing.T) {
			if !spracheOK(code) {
				t.Fatalf("%s: unbekannte Sprache", f)
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var k katalogDatei
			if err := json.Unmarshal(b, &k); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			m := pruefeKatalog(code, k, ui, pl, server)
			for _, abschnitt := range slices.Sorted(maps.Keys(m)) {
				l := m[abschnitt]
				t.Errorf("%s/%s: %d Mängel\n  %s", code, abschnitt, len(l), strings.Join(l[:min(len(l), 20)], "\n  "))
			}
		})
	}
}

// TestI18nQuelle schreibt mit I18N_QUELLE=<pfad> alle Quelltexte als Vorlage für die Übersetzung.
func TestI18nQuelle(t *testing.T) {
	ui, pl := auszugJS(t)
	server := auszugGo(t)
	if len(server.list) < 500 {
		t.Fatalf("nur %d Server-Texte gefunden", len(server.list))
	}
	for _, e := range server.list {
		if strings.TrimSpace(e.Key) != e.Key {
			t.Errorf("Leerraum am Rand: %q (%s); ganze Sätze markieren statt Bruchstücke", e.Key, e.Wo[0])
		}
	}
	ziel := os.Getenv("I18N_QUELLE")
	if ziel == "" {
		return
	}
	nichtNil := func(l *i18nListe) []*i18nEintrag { return append([]*i18nEintrag{}, l.list...) }
	fh, err := os.Create(ziel)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	enc := json.NewEncoder(fh)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(map[string]any{"ui": nichtNil(ui), "plural": nichtNil(pl), "server": nichtNil(server)}); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: ui %d, plural %d, server %d", ziel, len(ui.list), len(pl.list), len(server.list))
}

func TestAuszugJS(t *testing.T) {
	src := "// _(\"Kommentar\")\n" +
		"const a = _(\"Hallo \\u00e4 \\\"x\\\"\"), b = _('Ein' +\n  ' Text ');\n" +
		"const c = _`Von ${f({ a: \"}\" }, `x${_(\"innen\")}`)} bis ${b[1]} \\` Ende`;\n" +
		"const r = /[\"/]_\\(\"nein\"/.test(x) ? 4 / 2 : obj._(\"auch nein\");\n" +
		"h(plural(list.filter((x, i) => x), \"Angriff\", \"Angriffe\"), my_(\"nein\"), _(variable));\n" +
		"plural(n, _(\"nicht\"), \"x\"); `ohne ${_(\"in Vorlage\")}`;\n"
	ui, pl := &i18nListe{}, &i18nListe{}
	auszugJSText("x.js", src, ui, pl)
	var got []string
	for _, e := range ui.list {
		got = append(got, e.Key)
	}
	want := []string{`Hallo ä "x"`, "Ein Text", "innen", "Von {0} bis {1} ` Ende", "nicht", "in Vorlage"}
	if !slices.Equal(got, want) {
		t.Errorf("ui:\n%q\nerwartet\n%q", got, want)
	}
	if len(pl.list) != 1 || pl.list[0].Key != "Angriff|Angriffe" || pl.list[0].Wo[0] != "x.js:6" {
		t.Errorf("plural: %+v", pl.list)
	}
}

func TestAuszugGo(t *testing.T) {
	konst := map[string]string{"k": "fest"}
	for src, want := range map[string]string{
		`"Text: " + err.Error()`: "Text: {0}",
		`"a" + "b"`:              "ab",
		`fmt.Sprintf(N("%d von %q (%.1f %%)"), a, b)`: "{0} von {1} ({2} %)",
		`"x " + f() + " y " + fmt.Sprintf("%s!", z)`:  "x {0} y {1}!",
		`k`:                "fest",
		`"50 % der Fälle"`: "50 % der Fälle",
	} {
		e, err := parser.ParseExpr(src)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := goSchluessel(e, konst); !ok || got != want {
			t.Errorf("%s → %q, erwartet %q", src, got, want)
		}
	}
	if _, ok := goSchluessel(&ast.Ident{Name: "msg"}, konst); ok {
		t.Error("reine Variable ist kein Text")
	}
	l := auszugGo(t)
	for _, k := range []string{
		"das Passwort braucht mindestens 10 Zeichen", "Krypto-Miner", "Umgehung der Anmeldung", "Hikvision IP-Kamera/NVR",
		"{0}: seit {1} keine einzige Verbindung", "Hivornet: Wochenbericht",
	} {
		if l.idx[k] == nil {
			t.Errorf("fehlt im Auszug: %q", k)
		}
	}
}

// ---------- Übersetzen ----------

// testKatalog setzt für einen Test eigene Kataloge ein.
func testKatalog(t *testing.T, dateien map[string]string) {
	t.Helper()
	m := fstest.MapFS{}
	for code, js := range dateien {
		m[katalogOrdner+code+".json"] = &fstest.MapFile{Data: []byte(js)}
	}
	setze := func(f func()) {
		katalogMu.Lock()
		defer katalogMu.Unlock()
		f()
		katalogCache = map[string]*katalog{}
	}
	alt := katalogFS
	setze(func() { katalogFS = m })
	t.Cleanup(func() { setze(func() { katalogFS = alt }) })
}

const testEn = `{"server":{
 "Hallo":"Hello","{0} von {1}":"{1} has {0}","{0} % voll":"{0} % full","leer":"",
 "Fehler: {0}":"Error: {0}","Fehler: {0} ({1})":"Error: {0} [{1}]","Krypto-Miner":"Crypto miner",
 "Warnung {0}":"Warning {0}","seit {0}":"for {0}","{0} Tagen":"{0} days","Drupal":"Drupal","Umgehung":"Bypass",
 "Hivornet: Testnachricht":"Hivornet: test message","Die Benachrichtigungen sind eingerichtet.":"Notifications are set up.",
 "Angriffsmuster erkannt: {0}":"Attack pattern detected: {0}","{0} auf Port {1} von {2}\n{3}":"{0} on port {1} from {2}\n{3}",
 "Angriffsbericht: {0}":"Attack report: {0}","Einstufung: {0}":"Rating: {0}","hoch":"high","niedrig":"low",
 "Keine Ereignisse gefunden.":"No events found.","Sitzung {0}":"Session {0}"}}`

func TestTrans(t *testing.T) {
	testKatalog(t, map[string]string{"en": testEn, "fr": "{kaputt"})
	if N("x %d") != "x %d" {
		t.Error("N verändert den Text")
	}
	for _, c := range []struct{ got, want string }{
		{trans("en", "Hallo"), "Hello"},
		{trans("de", "Hallo"), "Hallo"},
		{trans("fr", "Hallo"), "Hallo"}, // kaputte Datei
		{trans("es", "Hallo"), "Hallo"}, // Datei fehlt
		{trans("xx", "Hallo"), "Hallo"},
		{trans("en", "%d von %q", 3, "{0}"), `"{0}" has 3`}, // Werte werden nicht noch einmal ersetzt
		{trans("en", "%.1f %% voll", 12.34), "12.3 % full"},
		{trans("de", "%.1f %% voll", 12.34), "12.3 % voll"},
		{trans("en", "leer"), "leer"}, // leerer Eintrag: Deutsch
		{trans("en", "fehlt %s", "x"), "fehlt x"},
		{transFertig("en", "Hallo"), "Hello"},
		{transFertig("en", "Fehler: a (b)"), "Error: a [b]"}, // längster fester Text zuerst
		{transFertig("en", "Fehler: a\nb"), "Error: a\nb"},
		{transFertig("en", "etwas anderes"), "etwas anderes"},
		{transLabel("en", "Drupal: Umgehung"), "Drupal: Bypass"},
		{S("Warnung %s", S("seit %s", S("%d Tagen", 3))).in("en"), "Warning for 3 days"},
		{S("Warnung %s", S("seit %s", S("%d Tagen", 3))).String(), "Warnung seit 3 Tagen"},
		{S("Warnung %s", fertig("Krypto-Miner")).in("en"), "Warning Crypto miner"},
		{S("Warnung %s", "Krypto-Miner").in("en"), "Warning Krypto-Miner"}, // Angreiferdaten bleiben
		{S("Warnung %s", aufzaehlung{[]string{"Krypto-Miner", "x"}, ", "}).in("en"), "Warning Crypto miner, x"},
	} {
		if c.got != c.want {
			t.Errorf("%q, erwartet %q", c.got, c.want)
		}
	}
	if p := aiSprache("de", aiWeeklyPrompt); p != aiWeeklyPrompt {
		t.Error("deutscher Prompt verändert")
	}
	for _, p := range []string{aiWeeklyPrompt, aiBriefPrompt, aiExplainPrompt, aiExplainProgramPrompt, aiSystemPrompt, ruleSuggestPrompt, aiSearchPrompt()} {
		if e := aiSprache("en", p); strings.Contains(e, "auf Deutsch") || strings.Contains(e, "deutscher Satz") || !strings.Contains(e, "Ausgabesprache: Schreibe alle Texte deiner Antwort auf Englisch") {
			t.Errorf("Ausgabesprache nicht umgestellt: %.80s", p)
		}
	}
}

func TestSystemsprache(t *testing.T) {
	h, ui := lookRoutes(t)
	admin, viewer := lookSession(t, h, "chefin", "admin"), lookSession(t, h, "gast", "viewer")
	get := func() string {
		w := lookReq(ui, "GET", "/api/sprache", nil, nil)
		if w.Code != 200 {
			t.Fatalf("GET ohne Anmeldung: %d", w.Code)
		}
		return strings.TrimSpace(w.Body.String())
	}
	if g := get(); g != `{"system":""}` || h.ausgabesprache() != "de" {
		t.Fatalf("Vorgabe: %s", g)
	}
	for _, c := range []struct {
		body   string
		cookie *http.Cookie
		code   int
	}{
		{`{"system":"en"}`, nil, 401}, {`{"system":"en"}`, viewer, 403}, {`{"system":"xx"}`, admin, 400},
		{`{}`, admin, 400}, {`kaputt`, admin, 400}, {`{"system":"en"}`, admin, 200},
	} {
		if w := lookReq(ui, "PUT", "/api/sprache", []byte(c.body), c.cookie); w.Code != c.code {
			t.Errorf("%s: %d, erwartet %d", c.body, w.Code, c.code)
		}
	}
	if g := get(); g != `{"system":"en"}` {
		t.Fatalf("nach PUT: %s", g)
	}
	if w := lookReq(ui, "GET", "/api/me", nil, viewer); !strings.Contains(w.Body.String(), `"sprache":"en"`) {
		t.Errorf("me: %s", w.Body)
	}
	t.Setenv("HIVE_LANG", "FR") // die Einstellung geht vor
	if h.systemsprache() != "en" {
		t.Error("HIVE_LANG überschreibt die Einstellung")
	}
	lookReq(ui, "PUT", "/api/sprache", []byte(`{"system":""}`), admin)
	if h.systemsprache() != "fr" {
		t.Errorf("HIVE_LANG gilt nicht: %q", h.systemsprache())
	}
	t.Setenv("HIVE_LANG", "klingonisch")
	if h.systemsprache() != "" {
		t.Error("unbekannte HIVE_LANG angenommen")
	}
}

func TestSetupMitSprache(t *testing.T) {
	setup := func(h *Hive, body string) int {
		r := httptest.NewRequest("POST", "/api/setup", strings.NewReader(body))
		r.RemoteAddr = "192.168.1.5:1234"
		r.Header.Set("X-Requested-With", "hivornet")
		w := httptest.NewRecorder()
		h.setupRun(w, r)
		return w.Code
	}
	h, _ := lookRoutes(t)
	if c := setup(h, `{"password":"einlangespasswort","sprache":"xx"}`); c != 400 || !h.auth.NeedsSetup() {
		t.Fatalf("unbekannte Sprache: %d", c)
	}
	if c := setup(h, `{"password":"einlangespasswort","sprache":"es"}`); c != 200 || h.systemsprache() != "es" {
		t.Fatalf("Setup: %d, Sprache %q", c, h.systemsprache())
	}
	h, _ = lookRoutes(t)
	if c := setup(h, `{"password":"einlangespasswort"}`); c != 200 || h.systemsprache() != "" {
		t.Fatalf("Setup ohne Sprache: %d, %q", c, h.systemsprache())
	}
}

func TestWebFiles(t *testing.T) {
	h := testHive(t)
	h.auth = NewAuth(h.st, "", false)
	ui, _ := h.routes(false, "", h.webFiles(""))
	srv := securityHeaders(ui)
	get := func(hd http.Handler, path, etag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		w := httptest.NewRecorder()
		hd.ServeHTTP(w, r)
		return w
	}
	w := get(srv, "/", "")
	tag := w.Header().Get("ETag")
	if w.Code != 200 || !strings.Contains(w.Body.String(), htmlQuelle) || tag == "" {
		t.Fatalf("index.html: %d, ETag %q", w.Code, tag)
	}
	if w.Header().Get("Cache-Control") != "no-cache" || w.Header().Get("Content-Security-Policy") == "" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Errorf("Kopfzeilen: %v", w.Header())
	}
	if w = get(srv, "/", tag); w.Code != 304 {
		t.Errorf("index.html mit ETag: %d", w.Code)
	}
	h.setzeSystemsprache("ar")
	for _, p := range []string{"/", "/index.html"} {
		w = get(srv, p, tag) // andere Sprache, anderer Inhalt: kein 304
		if w.Code != 200 || !strings.Contains(w.Body.String(), `<html lang="ar" data-sprache="ar" dir="rtl">`) {
			t.Errorf("%s arabisch: %d", p, w.Code)
		}
	}
	h.setzeSystemsprache("de")
	if w = get(srv, "/", ""); !strings.Contains(w.Body.String(), `<html lang="de" data-sprache="de">`) {
		t.Error("deutsch eingestellt: data-sprache fehlt")
	}
	js := get(srv, "/app.js", "")
	if js.Code != 200 || js.Header().Get("ETag") == "" {
		t.Fatalf("app.js: %d %v", js.Code, js.Header())
	}
	if w = get(srv, "/app.js", js.Header().Get("ETag")); w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("app.js mit ETag: %d", w.Code)
	}
	if w = get(srv, "/fehlt.js", ""); w.Code != 404 || w.Header().Get("ETag") != "" {
		t.Errorf("fehlende Datei: %d", w.Code)
	}
	// HIVE_WEB_DIR: vom Datenträger, ohne ETag, Änderungen sofort sichtbar
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html>\n"+htmlQuelle+"eigen"), 0o644)
	os.WriteFile(filepath.Join(dir, "x.js"), []byte("1"), 0o644)
	dev := h.webFiles(dir)
	h.setzeSystemsprache("en")
	if w = get(dev, "/", ""); !strings.Contains(w.Body.String(), `<html lang="en" data-sprache="en">eigen`) || w.Header().Get("ETag") != "" {
		t.Errorf("HIVE_WEB_DIR: %s %v", w.Body, w.Header())
	}
	if w = get(dev, "/x.js", ""); w.Code != 200 || w.Header().Get("ETag") != "" {
		t.Errorf("HIVE_WEB_DIR x.js: %d", w.Code)
	}
}

func TestAusgehendeTexteInSystemsprache(t *testing.T) {
	testKatalog(t, map[string]string{"en": testEn})
	h := testHive(t)
	h.notifier.lang = h.ausgabesprache
	h.setzeSystemsprache("en")
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewDecoder(r.Body).Decode(&got) }))
	defer srv.Close()
	x := h.Extras()
	x.Notify.Enabled, x.Notify.WebhookURL, x.Notify.OnSevere, x.Notify.MaxPerHour = true, srv.URL, true, 10
	h.extras.mu.Lock()
	h.extras.x = x
	h.extras.mu.Unlock()
	h.testNotify(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/extras/test-notify", nil))
	if got["title"] != "Hivornet: test message" || got["text"] != "Notifications are set up." {
		t.Errorf("Testnachricht: %v", got)
	}
	e := cmdEv("203.0.113.7", "s1", patternExamples["miner"])
	e.Country, e.CountryName, e.City = "CN", "Volksrepublik China", "Peking"
	h.notifier.OnEvent(e)
	select {
	case nt := <-h.notifier.ch:
		if nt.Title != "Attack pattern detected: Crypto miner" || !strings.HasPrefix(nt.Text, "ssh on port 22 from 203.0.113.7 (CN)\n") {
			t.Errorf("Meldung: %q / %q", nt.Title, nt.Text)
		}
	case <-time.After(time.Second):
		t.Error("keine Meldung")
	}
	// Bericht: Text in der Systemsprache, Einstufung im JSON bleibt der feste Wert
	r := BuildReportIn("en", "IP 203.0.113.7", []*Event{e}, false)
	if txt := r.Text(); r.Severity != "hoch" || !strings.HasPrefix(txt, "Attack report: IP 203.0.113.7\nRating: high\n") || r.Tags[0].Name != "Crypto miner" {
		t.Errorf("Bericht: %s %s", r.Severity, r.Text())
	}
	w := httptest.NewRecorder()
	h.report(w, httptest.NewRequest("GET", "/api/report?session=leer&format=text", nil))
	if !strings.HasPrefix(w.Body.String(), "Attack report: Session leer") {
		t.Errorf("Download: %s", w.Body)
	}
	w = httptest.NewRecorder()
	h.report(w, httptest.NewRequest("GET", "/api/report?session=leer", nil))
	if !strings.Contains(w.Body.String(), "Keine Ereignisse gefunden.") {
		t.Errorf("JSON ohne Sprachangabe ist nicht deutsch: %s", w.Body)
	}
	req := httptest.NewRequest("GET", "/api/report?session=leer", nil)
	req.Header.Set("X-Sprache", "en")
	w = httptest.NewRecorder()
	h.report(w, req)
	if !strings.Contains(w.Body.String(), "No events found.") {
		t.Errorf("JSON mit X-Sprache: %s", w.Body)
	}
}

func TestAsciiHeaderAndereSchriften(t *testing.T) {
	if g := asciiHeader("Köder „x“"); g != `Koeder "x"` {
		t.Errorf("deutsch: %q", g)
	}
	g := asciiHeader("蜜罐警告")
	if !regexp.MustCompile(`^=\?utf-8\?b\?[A-Za-z0-9+/=]+\?=$`).MatchString(g) {
		t.Errorf("chinesisch: %q", g)
	}
}

func TestPruefeKatalog(t *testing.T) {
	ui, pl, srv := &i18nListe{}, &i18nListe{}, &i18nListe{}
	ui.add("Hallo {0}", "a.js", 1, nil)
	pl.add("Angriff|Angriffe", "a.js", 2, nil)
	srv.add("Fehler", "a.go", 3, nil)
	var k katalogDatei
	if err := json.Unmarshal([]byte(`{"meta":{"name":"English","dir":"ltr","locale":"en-GB"},"ui":{"Hallo {0}":"Hello {0}"},
		"plural":{"Angriff|Angriffe":{"one":"attack","other":"attacks"}},"server":{"Fehler":"Error"}}`), &k); err != nil {
		t.Fatal(err)
	}
	if m := pruefeKatalog("en", k, ui, pl, srv); len(m) != 0 {
		t.Errorf("gültiger Katalog bemängelt: %v", m)
	}
	k.UI["Hallo {0}"], k.UI["alt"], k.Server["Fehler"], k.Meta.Dir = "Hello {1}", "old", " ", ""
	delete(k.Plural["Angriff|Angriffe"], "one")
	m := pruefeKatalog("en", k, ui, pl, srv)
	if len(m["ui"]) != 2 || len(m["server"]) != 1 || len(m["plural"]) != 1 || len(m["meta"]) != 1 {
		t.Errorf("Mängel: %v", m)
	}
}
