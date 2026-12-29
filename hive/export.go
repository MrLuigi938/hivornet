package main

// Export der Bedrohungsdaten für andere Sicherheitswerkzeuge:
//
//   GET /api/export/misp?range=7d&stufe=1&limit=1000&tlp=green   MISP-Event (MISP core format, JSON)
//   GET /api/export/stix?range=7d&stufe=1&limit=1000&tlp=green   STIX-2.1-Bundle mit Indikatoren
//
// Inhalt: Angreifer-IPs (ab Stufe, mit Land, ASN, Stufe und Diensten), zulässige Nachlade-Adressen
// und SHA-256 der nachgeladenen Dateien. Quellen sind dieselben wie für Angriffe (Schnappschuss,
// attacksnap.go) und den Tab „Funde“ (collectFunde, Zwischenspeicher der Nachlade-Adressen);
// es gibt keine eigene Abfrage über alle Ereignisse. Ausgeschlossen wie bei der Blockliste
// (feed.go, protect.go): eigene Tests und Adressen, nicht vertrauenswürdige Sensoren,
// Forschungsscanner, „Nie sperren“, private Netze; Adressen nur nach den Regeln der Weitergabe
// (share.go: z. B. nichts, was die eigene Adresse enthält).
//
// STIX-IDs sind UUIDv5 aus Instanz und Muster: wiederholte Exporte liefern für denselben Wert
// dieselbe ID (created = erste Sichtung, modified = letzte Sichtung). Das MISP-Event bekommt je
// Export eine neue UUID (MISP lehnt doppelte Events beim Import ab).
//
// Achtung: IP-Adressen sind personenbezogene Daten (README, Recht und Datenschutz).

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	exportDefLimit = 1000
	exportMaxLimit = 10000
	exportCacheTTL = 5 * time.Minute
	exportKV       = "export_instance"
	stixTime       = "2006-01-02T15:04:05.000Z"
	mispTime       = "2006-01-02T15:04:05.000000Z07:00"
)

// Stufen als Text und als Kurzform für Tags und Labels (wie STUFE in web/attacks.js)
var (
	exportStufeName = []string{N("Abtasten"), N("Versuche"), N("Login angenommen"), N("Befehle ausgeführt"), N("Datei nachgeladen")}
	exportStufeTag  = []string{"abtasten", "versuche", "login-angenommen", "befehle-ausgefuehrt", "datei-nachgeladen"}
	exportStufeConf = []int{40, 60, 80, 90, 95} // STIX confidence je Stufe
)

// ---- UUID ----

// nsDNS: Namensraum DNS aus RFC 9562 (für den Test gegen bekannte Werte)
var nsDNS = mustUUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

// exportNS: eigener Namensraum der Exporte (UUIDv5 aus dem URL-Namensraum)
var exportNS = mustUUID(uuidV5(mustUUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8"), "urn:hivornet:export"))

func mustUUID(s string) [16]byte {
	var u [16]byte
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		panic("ungültige UUID " + s)
	}
	copy(u[:], b)
	return u
}

func fmtUUID(b []byte) string {
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// uuidV5: namensbasierte UUID (SHA-1), gleiche Eingabe ergibt gleiche UUID.
func uuidV5(ns [16]byte, name string) string {
	s := sha1.New()
	s.Write(ns[:])
	s.Write([]byte(name))
	b := s.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmtUUID(b)
}

// exportInstance: feste Kennung dieser Hivornet-Instanz (für STIX identity und IDs), beim
// ersten Export zufällig erzeugt und in der Datenbank gespeichert.
type exportInstance struct {
	UUID    string `json:"uuid"`
	Created int64  `json:"created"`
}

var exportInstMu sync.Mutex

func (h *Hive) exportInstance() exportInstance {
	exportInstMu.Lock()
	defer exportInstMu.Unlock()
	var in exportInstance
	if v, ok := h.st.GetKV(exportKV); ok && json.Unmarshal([]byte(v), &in) == nil && len(in.UUID) == 36 && in.Created > 0 {
		return in
	}
	in = exportInstance{UUID: randUUID(), Created: time.Now().UnixMilli()}
	b, _ := json.Marshal(in)
	h.st.SetKV(exportKV, string(b))
	return in
}

// randUUID: zufällige UUID (Version 4).
func randUUID() string {
	return strings.TrimPrefix(stixID("x"), "x--")
}

// ---- Daten ----

type expIP struct {
	IP          string
	Country     string
	CountryName string
	ASN         int
	ASOrg       string
	First, Last int64
	Events      int
	Stufe       int
	Services    []string
}

type expURL struct {
	URL         string
	First, Last int64
	Uses, NIPs  int
	Services    []string
	SHA256      string
}

type expFile struct {
	SHA256      string
	Name        string
	Source      string
	First, Last int64
	Malware     bool
}

// exportData: alles im Zeitraum (alle Stufen, ungekürzt), zwischengespeichert.
type exportData struct {
	Range     string
	Since     time.Time
	Until     time.Time
	Truncated bool // Schnappschuss gekürzt: älteste Angriffe fehlen
	IPs       []expIP
	URLs      []expURL
	Files     []expFile
}

// exportIPs fasst die Angriffe je IP zusammen (ohne Datenbank, für Tests). Ausschlüsse wie
// feedIPs (feed.go); skip schließt zusätzlich aus (Sensoren, „Nie sperren“, eigene Adresse).
func exportIPs(list []*Attack, skip func(*Attack) bool) []expIP {
	byIP := map[string]*expIP{}
	for _, a := range list {
		if a.Own || udpOnly(a.Services) || a.Scanner != "" && a.scannerExempt() || skip != nil && skip(a) {
			continue
		}
		p := net.ParseIP(a.IP)
		if p == nil || p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() || p.IsUnspecified() || p.IsMulticast() || ownHidden(a.IP) {
			continue
		}
		x := byIP[a.IP]
		if x == nil {
			x = &expIP{IP: p.String(), First: a.First}
			byIP[a.IP] = x
		}
		if a.Last >= x.Last {
			x.Last, x.Country, x.CountryName, x.ASN, x.ASOrg = a.Last, a.Country, a.CountryName, a.ASN, a.ASOrg
		}
		x.First = min(x.First, a.First)
		x.Events += a.Events
		x.Stufe = max(x.Stufe, min(max(a.Stufe, 0), len(exportStufeName)-1))
		for _, s := range a.Services {
			if s != "" && !contains(x.Services, s) {
				x.Services = append(x.Services, s)
			}
		}
	}
	out := make([]expIP, 0, len(byIP))
	for _, x := range byIP {
		sort.Strings(x.Services)
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Stufe > b.Stufe || a.Stufe == b.Stufe && (a.Events > b.Events || a.Events == b.Events && a.IP < b.IP)
	})
	return out
}

// exportFromFunde übernimmt zulässige Adressen (jüngste zuerst) und Dateien (zuletzt gesehene zuerst).
func exportFromFunde(d *fundeData) ([]expURL, []expFile) {
	urls := []expURL{}
	for i := len(d.order) - 1; i >= 0; i-- {
		u := d.urls[d.order[i]]
		if u.Why != "" || u.URL == "" {
			continue // verworfen (z. B. enthält die eigene Adresse): nie weitergeben
		}
		urls = append(urls, expURL{URL: u.URL, First: u.First, Last: u.Last, Uses: u.Uses, NIPs: len(u.ipSet), Services: append([]string(nil), u.Services...), SHA256: u.SHA256})
	}
	files := []expFile{}
	for _, f := range d.files {
		if !sha256HexRe.MatchString(f.SHA256) {
			continue
		}
		x := expFile{SHA256: f.SHA256, First: f.First, Last: f.Last, Malware: f.Malware}
		if len(f.Sources) > 0 {
			x.Source, x.Name = f.Sources[0], fileNameOf(f.Sources[0])
		}
		files = append(files, x)
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].Last > files[j].Last || files[i].Last == files[j].Last && files[i].SHA256 < files[j].SHA256
	})
	return urls, files
}

var exportCache = struct {
	sync.Mutex
	m map[string]exportCacheEntry
}{m: map[string]exportCacheEntry{}}

type exportCacheEntry struct {
	at time.Time
	d  *exportData
}

// exportCollect sammelt die Daten eines Zeitraums. Angriffe kommen aus dem Schnappschuss (bis
// 7 Tage); 30 Tage bauen sie wie die Blockliste neu auf (belegt einen Platz in heavySem). Das
// Ergebnis bleibt einige Minuten liegen, damit MISP und STIX nacheinander nicht doppelt rechnen.
func (h *Hive) exportCollect(ctx context.Context, rng string, dur time.Duration) (*exportData, error) {
	key := fmt.Sprintf("%p|%s", h, rng)
	exportCache.Lock()
	if e, ok := exportCache.m[key]; ok && time.Since(e.at) < exportCacheTTL {
		exportCache.Unlock()
		return e.d, nil
	}
	exportCache.Unlock()

	now := time.Now()
	since := now.Add(-dur)
	list, truncated, err := h.attacksSince(ctx, since)
	if err != nil {
		return nil, err
	}
	untrusted := h.untrustedSensors()
	protected := append([]*net.IPNet(nil), builtinProtected...)
	nets, _ := parseNets(h.feedConfig().NeverBlock)
	protected = append(protected, nets...)
	own := h.ownAddrs()
	ips := exportIPs(list, func(a *Attack) bool {
		if !trustedAttack(a, untrusted) || contains(strings.Split(own, ","), a.IP) || isOwnIP(a.IP) {
			return true
		}
		p := net.ParseIP(a.IP)
		for _, n := range protected {
			if p != nil && n.Contains(p) {
				return true
			}
		}
		return false
	})
	list = nil
	fd, err := h.collectFunde(ctx, since)
	if err != nil {
		return nil, err
	}
	urls, files := exportFromFunde(fd)
	d := &exportData{Range: rng, Since: since, Until: now, Truncated: truncated, IPs: ips, URLs: urls, Files: files}

	exportCache.Lock()
	for k, e := range exportCache.m { // Abgelaufenes gleich freigeben (wenig Speicher auf dem Pi)
		if time.Since(e.at) >= exportCacheTTL {
			delete(exportCache.m, k)
		}
	}
	exportCache.m[key] = exportCacheEntry{at: now, d: d}
	exportCache.Unlock()
	time.AfterFunc(exportCacheTTL, func() {
		exportCache.Lock()
		if e, ok := exportCache.m[key]; ok && e.d == d {
			delete(exportCache.m, key)
		}
		exportCache.Unlock()
	})
	return d, nil
}

// ---- Anfrage ----

type exportOpts struct {
	Range    string
	Dur      time.Duration
	MinStufe int
	Limit    int
	TLP      string // clear | green | amber
	lang     string // Sprache der Beschreibungen (i18n.go), leer = Deutsch
}

// exportRange: nur 24h, 7d und 30d (wie die Blockliste); andere Angaben auf den nächsten
// passenden Zeitraum, höchstens 30 Tage (so weit reicht der Zwischenspeicher der Funde).
func exportRange(v string) (string, time.Duration) {
	d, ok := parseRange(v)
	switch {
	case !ok:
		return "7d", 7 * 24 * time.Hour
	case d <= 24*time.Hour:
		return "24h", 24 * time.Hour
	case d <= 7*24*time.Hour:
		return "7d", 7 * 24 * time.Hour
	}
	return "30d", fundeMaxRange
}

func parseExportOpts(r *http.Request) exportOpts {
	q := r.URL.Query()
	o := exportOpts{MinStufe: 1, Limit: exportDefLimit, TLP: "green"}
	o.Range, o.Dur = exportRange(q.Get("range"))
	if n, err := strconv.Atoi(q.Get("stufe")); err == nil {
		o.MinStufe = min(max(n, 0), len(exportStufeName)-1)
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		o.Limit = min(n, exportMaxLimit)
	}
	switch t := strings.ToLower(q.Get("tlp")); t {
	case "clear", "white":
		o.TLP = "clear"
	case "amber":
		o.TLP = "amber"
	}
	return o
}

// exportSel: Auswahl nach Stufe und Obergrenze je Art.
type exportSel struct {
	IPs   []expIP
	URLs  []expURL
	Files []expFile
	Cut   bool // Obergrenze erreicht
}

func (d *exportData) pick(o exportOpts) exportSel {
	var s exportSel
	for _, x := range d.IPs {
		if x.Stufe < o.MinStufe {
			continue
		}
		if len(s.IPs) >= o.Limit {
			s.Cut = true
			break
		}
		s.IPs = append(s.IPs, x)
	}
	s.URLs, s.Files = d.URLs, d.Files
	if len(s.URLs) > o.Limit {
		s.URLs, s.Cut = s.URLs[:o.Limit], true
	}
	if len(s.Files) > o.Limit {
		s.Files, s.Cut = s.Files[:o.Limit], true
	}
	return s
}

// exportPrepare liest die Parameter und sammelt die Daten; schreibt bei Fehlern die Antwort.
func (h *Hive) exportPrepare(w http.ResponseWriter, r *http.Request) (exportOpts, *exportData, exportSel, bool) {
	o := parseExportOpts(r)
	o.lang = h.downloadSprache(r)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	d, err := h.exportCollect(ctx, o.Range, o.Dur)
	if err != nil {
		if errors.Is(err, errBusy) || ctx.Err() != nil {
			httpErr(w, 503, "Export gerade nicht möglich: "+errBusy.Error())
		} else {
			httpErr(w, 500, err.Error())
		}
		return o, nil, exportSel{}, false
	}
	return o, d, d.pick(o), true
}

func writeExport(w http.ResponseWriter, ctype, name string, s exportSel, v any) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Hivornet-Export", fmt.Sprintf("ips=%d urls=%d files=%d cut=%v", len(s.IPs), len(s.URLs), len(s.Files), s.Cut))
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

func exportFileName(kind string, o exportOpts, t time.Time) string {
	return fmt.Sprintf("hivornet-%s-%s-%s.json", kind, o.Range, t.In(hiveLoc()).Format("20060102-1504"))
}

// ipComment: Land, ASN, Stufe und Dienste in einer Zeile.
func ipComment(lang string, x expIP) string {
	var p []string
	if x.Country != "" {
		if x.CountryName != "" && istDeutsch(lang) { // Ländernamen sind deutsch gespeichert (geo.go)
			p = append(p, trans(lang, "Land %s (%s)", x.Country, x.CountryName))
		} else {
			p = append(p, trans(lang, "Land %s", x.Country))
		}
	}
	if x.ASN > 0 || x.ASOrg != "" {
		a := "AS"
		if x.ASN > 0 {
			a += strconv.Itoa(x.ASN)
		}
		if x.ASOrg != "" {
			a = strings.TrimSpace(a + " " + x.ASOrg)
		}
		p = append(p, a)
	}
	p = append(p, trans(lang, "Stufe: %s", transFertig(lang, exportStufeName[x.Stufe])))
	if len(x.Services) > 0 {
		p = append(p, trans(lang, "Dienste: %s", strings.Join(x.Services, ", ")))
	}
	p = append(p, trans(lang, "%d Ereignisse", x.Events))
	return clip(strings.Join(p, " · "), 500)
}

// safeFileName: Dateiname für filename|sha256 (kein Trennzeichen, keine Steuerzeichen).
func safeFileName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '|' {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// ---- MISP ----

type mispTag struct {
	Name string `json:"name"`
}

type mispAttribute struct {
	UUID         string    `json:"uuid"`
	Type         string    `json:"type"`
	Category     string    `json:"category"`
	Value        string    `json:"value"`
	ToIDS        bool      `json:"to_ids"`
	Distribution string    `json:"distribution"`
	Comment      string    `json:"comment,omitempty"`
	Timestamp    string    `json:"timestamp"`
	FirstSeen    string    `json:"first_seen,omitempty"`
	LastSeen     string    `json:"last_seen,omitempty"`
	Tag          []mispTag `json:"Tag,omitempty"`
}

type mispEvent struct {
	UUID          string          `json:"uuid"`
	Info          string          `json:"info"`
	Date          string          `json:"date"`
	ThreatLevelID string          `json:"threat_level_id"`
	Analysis      string          `json:"analysis"`
	Distribution  string          `json:"distribution"`
	Published     bool            `json:"published"`
	Timestamp     string          `json:"timestamp"`
	Tag           []mispTag       `json:"Tag"`
	Attribute     []mispAttribute `json:"Attribute"`
}

func mispSeen(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(mispTime)
}

// buildMISP baut ein MISP-Event (MISP core format). Verteilung "0" (nur eigene Organisation):
// Wer weiter teilen will, entscheidet das in MISP.
func buildMISP(d *exportData, s exportSel, o exportOpts, now time.Time) map[string]mispEvent {
	ev := mispEvent{
		UUID: randUUID(),
		Info: trans(o.lang, "Hivornet-Honeypot: Angreifer ab Stufe „%s“, Nachlade-Adressen und Dateien (%s bis %s)",
			transFertig(o.lang, exportStufeName[o.MinStufe]), o.Range, now.In(hiveLoc()).Format(datumsformat(o.lang, "02.01.2006 15:04", "2006-01-02 15:04"))),
		Date:          now.UTC().Format("2006-01-02"),
		ThreatLevelID: "3", // niedrig: Honeypot-Beobachtung, kein Vorfall
		Analysis:      "2", // abgeschlossen
		Distribution:  "0",
		Timestamp:     strconv.FormatInt(now.Unix(), 10),
		Tag:           []mispTag{{"tlp:" + o.TLP}, {`hivornet:quelle="honeypot"`}},
		Attribute:     []mispAttribute{},
	}
	if d.Truncated || s.Cut {
		ev.Info = trans(o.lang, "%s (gekürzt)", ev.Info)
	}
	add := func(typ, cat, val string, ids bool, comment string, first, last int64, tags ...string) {
		a := mispAttribute{
			UUID: uuidV5(exportNS, ev.UUID+"|"+typ+"|"+val), Type: typ, Category: cat, Value: val, ToIDS: ids,
			Distribution: "5", // wie das Event
			Comment:      comment, Timestamp: strconv.FormatInt(max(last, first, 0)/1000, 10),
			FirstSeen: mispSeen(first), LastSeen: mispSeen(max(last, first)),
		}
		for _, t := range tags {
			a.Tag = append(a.Tag, mispTag{t})
		}
		ev.Attribute = append(ev.Attribute, a)
	}
	for _, x := range s.IPs {
		add("ip-src", "Network activity", x.IP, true, ipComment(o.lang, x), x.First, x.Last, `hivornet:stufe="`+exportStufeTag[x.Stufe]+`"`)
	}
	for _, u := range s.URLs {
		add("url", "Payload delivery", u.URL, true, clip(trans(o.lang, "Nachlade-Adresse: %d Aufrufe von %d Angreifern (%s)", u.Uses, u.NIPs, strings.Join(u.Services, ", ")), 500), u.First, u.Last)
	}
	for _, f := range s.Files {
		c := trans(o.lang, "Von Angreifern nachgeladene Datei")
		if f.Malware {
			c = trans(o.lang, "Von Angreifern nachgeladene Datei, als Schadsoftware erkannt")
		}
		add("sha256", "Payload delivery", f.SHA256, true, c, f.First, f.Last)
		if n := safeFileName(f.Name); n != "" {
			add("filename|sha256", "Payload delivery", n+"|"+f.SHA256, false, clip(trans(o.lang, "Quelle: %s", f.Source), 500), f.First, f.Last)
		}
	}
	return map[string]mispEvent{"Event": ev}
}

// exportMISP: GET /api/export/misp
func (h *Hive) exportMISP(w http.ResponseWriter, r *http.Request) {
	o, d, s, ok := h.exportPrepare(w, r)
	if !ok {
		return
	}
	now := time.Now()
	writeExport(w, "application/json; charset=utf-8", exportFileName("misp", o, now), s, buildMISP(d, s, o, now))
}

// ---- STIX 2.1 ----

type stixObject struct {
	Type              string            `json:"type"`
	SpecVersion       string            `json:"spec_version,omitempty"`
	ID                string            `json:"id"`
	Created           string            `json:"created,omitempty"`
	Modified          string            `json:"modified,omitempty"`
	CreatedByRef      string            `json:"created_by_ref,omitempty"`
	Name              string            `json:"name,omitempty"`
	Description       string            `json:"description,omitempty"`
	IdentityClass     string            `json:"identity_class,omitempty"`
	IndicatorTypes    []string          `json:"indicator_types,omitempty"`
	Pattern           string            `json:"pattern,omitempty"`
	PatternType       string            `json:"pattern_type,omitempty"`
	PatternVersion    string            `json:"pattern_version,omitempty"`
	ValidFrom         string            `json:"valid_from,omitempty"`
	Labels            []string          `json:"labels,omitempty"`
	Confidence        int               `json:"confidence,omitempty"`
	ObjectMarkingRefs []string          `json:"object_marking_refs,omitempty"`
	DefinitionType    string            `json:"definition_type,omitempty"`
	Definition        map[string]string `json:"definition,omitempty"`
}

type stixBundle struct {
	Type    string       `json:"type"`
	ID      string       `json:"id"`
	Objects []stixObject `json:"objects"`
}

// TLP-Markierungen, wie in STIX 2.1 (Abschnitt 7.2.1.4) fest vorgegeben
var stixTLP = map[string]stixObject{
	"clear": {Type: "marking-definition", SpecVersion: "2.1", ID: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", Created: "2017-01-20T00:00:00.000Z", Name: "TLP:WHITE", DefinitionType: "tlp", Definition: map[string]string{"tlp": "white"}},
	"green": {Type: "marking-definition", SpecVersion: "2.1", ID: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", Created: "2017-01-20T00:00:00.000Z", Name: "TLP:GREEN", DefinitionType: "tlp", Definition: map[string]string{"tlp": "green"}},
	"amber": {Type: "marking-definition", SpecVersion: "2.1", ID: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", Created: "2017-01-20T00:00:00.000Z", Name: "TLP:AMBER", DefinitionType: "tlp", Definition: map[string]string{"tlp": "amber"}},
}

func stixTS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(stixTime)
}

// stixIP: Muster für eine IP (v4 oder v6).
func stixIPPattern(ip string) string {
	kind := "ipv4-addr"
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		kind = "ipv6-addr"
	}
	return "[" + kind + ":value = '" + stixString(ip) + "']"
}

// buildSTIX baut das Bundle: identity der Instanz, TLP-Markierung und je Wert ein Indikator.
func buildSTIX(d *exportData, s exportSel, o exportOpts, in exportInstance) stixBundle {
	instNS := mustUUID(uuidV5(exportNS, in.UUID))
	created := stixTS(in.Created)
	identity := stixObject{
		Type: "identity", SpecVersion: "2.1", ID: "identity--" + uuidV5(instNS, "identity"), Created: created, Modified: created,
		Name: trans(o.lang, "Hivornet-Instanz %s", in.UUID[:8]), Description: trans(o.lang, "Honeypot-Auswertung Hivornet"), IdentityClass: "system",
	}
	tlp := stixTLP[o.TLP]
	if tlp.ID == "" {
		tlp = stixTLP["green"]
	}
	objects := []stixObject{identity, tlp}
	add := func(name, desc, pattern string, first, last int64, conf int, labels ...string) {
		if first <= 0 {
			first = last
		}
		last = max(last, first)
		objects = append(objects, stixObject{
			Type: "indicator", SpecVersion: "2.1", ID: "indicator--" + uuidV5(instNS, "indicator|"+pattern),
			Created: stixTS(first), Modified: stixTS(last), CreatedByRef: identity.ID,
			Name: name, Description: desc, IndicatorTypes: []string{"malicious-activity"},
			Pattern: pattern, PatternType: "stix", PatternVersion: "2.1", ValidFrom: stixTS(first),
			Labels: append([]string{"honeypot"}, labels...), Confidence: conf, ObjectMarkingRefs: []string{tlp.ID},
		})
	}
	for _, x := range s.IPs {
		add(trans(o.lang, "Angreifer %s", x.IP), ipComment(o.lang, x), stixIPPattern(x.IP), x.First, x.Last, exportStufeConf[x.Stufe], "stufe-"+exportStufeTag[x.Stufe])
	}
	for _, u := range s.URLs {
		add(trans(o.lang, "Nachlade-Adresse"), clip(trans(o.lang, "Angreifer wollten von dieser Adresse Dateien laden: %d Aufrufe von %d Angreifern (%s)", u.Uses, u.NIPs, strings.Join(u.Services, ", ")), 500),
			"[url:value = '"+stixString(u.URL)+"']", u.First, u.Last, 80, "nachlade-adresse")
	}
	for _, f := range s.Files {
		desc := trans(o.lang, "Von Angreifern auf den Honeypot geladene Datei")
		if f.Name != "" {
			desc = trans(o.lang, "Von Angreifern auf den Honeypot geladene Datei „%s“", safeFileName(f.Name))
		}
		if f.Source != "" {
			desc = trans(o.lang, "%s, Quelle: %s", desc, clip(f.Source, 300))
		}
		conf := 85
		if f.Malware {
			conf = 95
		}
		add(trans(o.lang, "Heruntergeladene Datei"), desc, "[file:hashes.'SHA-256' = '"+stixString(f.SHA256)+"']", f.First, f.Last, conf, "datei")
	}
	return stixBundle{Type: "bundle", ID: "bundle--" + randUUID(), Objects: objects}
}

// exportSTIX: GET /api/export/stix
func (h *Hive) exportSTIX(w http.ResponseWriter, r *http.Request) {
	o, d, s, ok := h.exportPrepare(w, r)
	if !ok {
		return
	}
	writeExport(w, "application/stix+json; version=2.1; charset=utf-8", exportFileName("stix", o, time.Now()), s, buildSTIX(d, s, o, h.exportInstance()))
}
