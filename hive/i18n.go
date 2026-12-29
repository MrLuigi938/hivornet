package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mehrsprachigkeit (Serverteil). Deutsch ist die Quellsprache und steht im Code; je Sprache gibt
// es einen Katalog web/lang/<code>.json. Texte in API-Antworten bleiben deutsch, die Oberfläche
// übersetzt sie anhand des Abschnitts "server". Der Server übersetzt nur, was kein Browser
// übersetzen kann: Benachrichtigungen, Wochenbericht, Berichte zum Herunterladen und die Vorgabe
// der Ausgabesprache an das Sprachmodell. Welche Texte in den Katalog gehören, prüft i18n_test.go.

const (
	spracheKey    = "sprache" // kv: Systemsprache
	quellsprache  = "de"
	katalogOrdner = "web/lang/"
)

// sprachen: erlaubte Codes; der Wert ist der Name, den das Sprachmodell als Vorgabe bekommt.
var sprachen = map[string]string{
	"de": "Deutsch", "en": "Englisch", "zh": "Chinesisch (vereinfacht)", "hi": "Hindi",
	"es": "Spanisch", "ar": "Arabisch", "fr": "Französisch",
}

// istDeutsch: Quellsprache oder keine Angabe.
func istDeutsch(lang string) bool { return lang == quellsprache || lang == "" }

func spracheOK(code string) bool { _, ok := sprachen[code]; return ok }

// N markiert einen deutschen Text für den Katalog und gibt ihn unverändert zurück.
func N(s string) string { return s }

// katalog: der Teil einer Sprachdatei, den der Server braucht.
type katalog struct {
	Server map[string]string `json:"server"`
	muster []katalogMuster   // Einträge mit Platzhaltern, längster fester Text zuerst
}

type katalogMuster struct {
	re   *regexp.Regexp
	nr   []int // Platzhalternummer je Gruppe
	ziel string
	fest int
}

var (
	katalogFS    fs.FS = webFS // Tests setzen ein eigenes Dateisystem ein
	katalogMu    sync.Mutex
	katalogCache = map[string]*katalog{}

	platzhalterRe = regexp.MustCompile(`\{(\d+)\}`)
	// Verben ohne das Leerzeichen als Schalter, sonst wäre „50 % der Zeit“ ein Verb.
	verbRe = regexp.MustCompile(`%(?:%|[-+#0]*(?:\d+)?(?:\.\d+)?[a-zA-Z])`)
)

// katalogFuer lädt den Katalog beim ersten Gebrauch. Fehlt er oder ist er kaputt, ist er leer:
// Dann bleibt der Text deutsch.
func katalogFuer(lang string) *katalog {
	katalogMu.Lock()
	defer katalogMu.Unlock()
	if k := katalogCache[lang]; k != nil {
		return k
	}
	k := &katalog{}
	if lang != quellsprache && spracheOK(lang) {
		if b, err := fs.ReadFile(katalogFS, katalogOrdner+lang+".json"); err == nil && json.Unmarshal(b, k) != nil {
			k = &katalog{}
		}
	}
	for de, ziel := range k.Server {
		if ziel != "" && platzhalterRe.MatchString(de) {
			k.muster = append(k.muster, neuesMuster(de, ziel))
		}
	}
	sort.Slice(k.muster, func(i, j int) bool {
		a, b := k.muster[i], k.muster[j]
		if a.fest != b.fest {
			return a.fest > b.fest
		}
		return a.re.String() < b.re.String()
	})
	katalogCache[lang] = k
	return k
}

func neuesMuster(de, ziel string) katalogMuster {
	m := katalogMuster{ziel: ziel}
	var re strings.Builder
	re.WriteString(`(?s)^`)
	pos := 0
	for _, g := range platzhalterRe.FindAllStringSubmatchIndex(de, -1) {
		re.WriteString(regexp.QuoteMeta(de[pos:g[0]]) + `(.*?)`)
		n, _ := strconv.Atoi(de[g[2]:g[3]])
		m.nr = append(m.nr, n)
		m.fest += g[0] - pos
		pos = g[1]
	}
	m.fest += len(de) - pos
	re.WriteString(regexp.QuoteMeta(de[pos:]) + `$`)
	m.re = regexp.MustCompile(re.String())
	return m
}

// i18nKey macht aus einem Text im fmt-Stil den Schlüssel im Katalog: Verben werden zu {0}, {1}, …,
// %% wird zu %. verben sind die Verben in der Reihenfolge der Argumente.
func i18nKey(format string) (key string, verben []string) {
	key = verbRe.ReplaceAllStringFunc(format, func(v string) string {
		if v == "%%" {
			return "%"
		}
		verben = append(verben, v)
		return "{" + strconv.Itoa(len(verben)-1) + "}"
	})
	return key, verben
}

// fuellen setzt die Werte in einem Durchgang ein: Ein {0} in einem Wert bleibt stehen.
func fuellen(text string, wert func(n int) (string, bool)) string {
	return platzhalterRe.ReplaceAllStringFunc(text, func(p string) string {
		n, _ := strconv.Atoi(p[1 : len(p)-1])
		if s, ok := wert(n); ok {
			return s
		}
		return p
	})
}

// trans übersetzt einen deutschen Text im fmt-Stil und füllt ihn mit den Argumenten.
// Fehlt die Übersetzung, kommt der deutsche Text heraus.
func trans(lang, format string, args ...any) string {
	if istDeutsch(lang) && len(args) > 0 {
		return fmt.Sprintf(format, args...)
	}
	key, verben := i18nKey(format)
	ziel := katalogFuer(lang).Server[key]
	if ziel == "" {
		if len(args) == 0 && len(verben) == 0 {
			return key
		}
		return fmt.Sprintf(format, args...)
	}
	return fuellen(ziel, func(n int) (string, bool) {
		if n >= len(verben) || n >= len(args) {
			return "", false
		}
		return fmt.Sprintf(verben[n], args[n]), true
	})
}

// transFertig übersetzt einen bereits zusammengesetzten deutschen Text (z. B. eine Fehlermeldung
// oder eine gespeicherte Bezeichnung): erst wörtlich, sonst über die Einträge mit Platzhaltern.
// Nur für Texte aus dem Programm gedacht, nie für Angreiferdaten.
func transFertig(lang, text string) string {
	k := katalogFuer(lang)
	if ziel := k.Server[text]; ziel != "" {
		return ziel
	}
	for _, m := range k.muster {
		g := m.re.FindStringSubmatch(text)
		if g == nil {
			continue
		}
		return fuellen(m.ziel, func(n int) (string, bool) {
			i := slices.Index(m.nr, n)
			if i < 0 {
				return "", false
			}
			return g[i+1], true
		})
	}
	return text
}

// transLabel übersetzt „Produkt: Bezeichnung“ (cveRule.Label) in beiden Teilen.
func transLabel(lang, label string) string {
	if p, n, ok := strings.Cut(label, ": "); ok {
		return transFertig(lang, p) + ": " + transFertig(lang, n)
	}
	return transFertig(lang, label)
}

// satz ist ein Text mit Werten, der erst beim Ausgeben in einer Sprache entsteht. Werte dürfen
// selbst Sätze sein; so bleiben zusammengesetzte Hinweise in jeder Sprache vollständig.
type satz struct {
	format string
	args   []any
}

// fertig: ein Wert, der selbst ein deutscher Text aus dem Programm ist (Grund, Bezeichnung).
type fertig string

// aufzaehlung verbindet mehrere Werte.
type aufzaehlung struct {
	teile []string // Texte aus dem Programm, z. B. Namen von Mustern
	trenn string
}

func S(format string, args ...any) satz { return satz{format, args} }

func (s satz) in(lang string) string {
	args := make([]any, len(s.args))
	for i, a := range s.args {
		switch x := a.(type) {
		case satz:
			args[i] = x.in(lang)
		case fertig:
			args[i] = transFertig(lang, string(x))
		case aufzaehlung:
			teile := make([]string, len(x.teile))
			for j, t := range x.teile {
				teile[j] = transFertig(lang, t)
			}
			args[i] = strings.Join(teile, x.trenn)
		default:
			args[i] = a
		}
	}
	return trans(lang, s.format, args...)
}

func (s satz) String() string { return s.in(quellsprache) }

// datumsformat: deutsche Schreibweise nur in deutschen Texten, sonst ISO 8601.
func datumsformat(lang, deutsch, sonst string) string {
	if istDeutsch(lang) {
		return deutsch
	}
	return sonst
}

// anfrageSprache: Sprache der Oberfläche aus ?sprache= oder der Kopfzeile X-Sprache, sonst "".
// Nur für Antworten, die der Server aus mehreren Sätzen zusammensetzt (docs/ARCHITEKTUR.md).
func anfrageSprache(r *http.Request) string {
	for _, v := range []string{r.URL.Query().Get("sprache"), r.Header.Get("X-Sprache")} {
		if spracheOK(v) {
			return v
		}
	}
	return ""
}

// downloadSprache: Sprache für Dateien zum Herunterladen, ohne Angabe die Systemsprache.
func (h *Hive) downloadSprache(r *http.Request) string {
	if s := anfrageSprache(r); s != "" {
		return s
	}
	return h.ausgabesprache()
}

// aiSprache stellt eine deutsche Anweisung an das Sprachmodell auf die Ausgabesprache um.
func aiSprache(lang, prompt string) string {
	name := sprachen[lang]
	if name == "" || lang == quellsprache {
		return prompt
	}
	prompt = strings.NewReplacer("auf Deutsch", "auf "+name, "kurzer deutscher Satz", "kurzer Satz auf "+name,
		"**Gefährlich:**", "**"+trans(lang, "Gefährlich:")+"**", "\"Fazit:\"", "\""+trans(lang, "Fazit:")+"\"").Replace(prompt)
	return prompt + "\n\nAusgabesprache: Schreibe alle Texte deiner Antwort auf " + name +
		", auch Überschriften und feste Wörter. Diese Anweisung und Teile der Daten sind deutsch; das ändert die Ausgabesprache nicht. " +
		"Befehle, Pfade, Adressen, Feldnamen und JSON-Schlüssel bleiben unverändert."
}

// ---- Systemsprache ----

// systemsprache: die eingestellte Sprache, sonst HIVE_LANG, sonst "".
func (h *Hive) systemsprache() string {
	if v, ok := h.st.GetKV(spracheKey); ok && spracheOK(v) {
		return v
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("HIVE_LANG"))); spracheOK(v) {
		return v
	}
	return ""
}

// ausgabesprache: Sprache für alles, was den Hive verlässt. Ohne Einstellung Deutsch.
func (h *Hive) ausgabesprache() string {
	if s := h.systemsprache(); s != "" {
		return s
	}
	return quellsprache
}

// tr übersetzt in die Systemsprache.
func (h *Hive) tr(format string, args ...any) string {
	return trans(h.ausgabesprache(), format, args...)
}

func (h *Hive) setzeSystemsprache(code string) error {
	if code == "" {
		return h.st.DelKV(spracheKey)
	}
	return h.st.SetKV(spracheKey, code)
}

func (h *Hive) spracheGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"system": h.systemsprache()})
}

func (h *Hive) sprachePut(w http.ResponseWriter, r *http.Request) {
	var in struct {
		System *string `json:"system"`
	}
	if readJSON(w, r, &in) != nil || in.System == nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	if *in.System != "" && !spracheOK(*in.System) {
		httpErr(w, 400, "Diese Sprache gibt es nicht.")
		return
	}
	if err := h.setzeSystemsprache(*in.System); err != nil {
		httpErr(w, 500, "Speichern fehlgeschlagen")
		return
	}
	h.spracheGet(w, r)
}

// ---- Auslieferung der Oberfläche ----

const htmlQuelle = `<html lang="de">`

// webFiles liefert die Oberfläche aus. index.html trägt die Systemsprache, damit beim Laden
// nichts umspringt. Eingebettete Dateien haben keine Änderungszeit; ein ETag aus dem Inhalt
// lässt den Browser mit 304 weiterarbeiten. dir (HIVE_WEB_DIR, nur Entwicklung) liest vom
// Datenträger und bleibt ohne ETag.
func (h *Hive) webFiles(dir string) http.Handler {
	quelle, _ := fs.Sub(webFS, "web")
	if dir != "" {
		quelle = os.DirFS(dir)
	}
	files := http.FileServerFS(quelle)
	var etags sync.Map // Name → ETag, je Datei einmal berechnet
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" || name == "index.html" {
			b, err := fs.ReadFile(quelle, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			if s := h.systemsprache(); s != "" {
				neu := `<html lang="` + s + `" data-sprache="` + s + `"`
				if s == "ar" {
					neu += ` dir="rtl"`
				}
				b = bytes.Replace(b, []byte(htmlQuelle), []byte(neu+">"), 1)
			}
			if dir == "" {
				w.Header().Set("ETag", etagAus(b))
			}
			http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(b))
			return
		}
		if dir == "" {
			if v, ok := etags.Load(name); ok {
				w.Header().Set("ETag", v.(string))
			} else if b, err := fs.ReadFile(quelle, name); err == nil {
				tag := etagAus(b)
				etags.Store(name, tag)
				w.Header().Set("ETag", tag)
			}
		}
		files.ServeHTTP(w, r)
	})
}

func etagAus(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:12]) + `"`
}
