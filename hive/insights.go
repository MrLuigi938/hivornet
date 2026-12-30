package main

// Erkenntnisse (Ansicht "Erkenntnisse"):
//   C2 Angriffsfamilien: Angriffe mit Befehlen werden nach ihrer Befehlsfolge gruppiert
//      (normalisierte Wörter und Wortpaare, Jaccard-Ähnlichkeit). Familien, die erst in den
//      letzten 24 Stunden auftauchten, sind "neu"; Einzelgänger daraus sind "Ausreißer".
//   C3 Erstmals gesehen: Passwörter, Befehle, Pfade, Fingerabdrücke … deren erster Eintrag
//      in der Zähltabelle im Zeitraum liegt.
//   C4 Zusammenhänge: Wiederkehrer (IPs mit mehreren Angriffen), Erkunden → Angreifen (gleicher
//      seltener Fingerabdruck erst beim Abtasten, dann bei einem Angriff einer anderen IP) und
//      Spitzen-Warnung (Verbindungen je Dienst weit über dem Mittel; Benachrichtigung).
//
//   GET /api/insights?range=7d    Familien, Wiederkehrer, Erkunden → Angreifen (5 Min. zwischengespeichert)
//   GET /api/firstseen?range=24h  Erstmals gesehen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- C2: Familien ----------

var (
	normURL = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://\S+`)
	normIP  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b`)
	// Hex-Folgen auch mitten in Wörtern ("check_7c4d…_small", "sysde56f9f3f"): der Unterstrich
	// ist ein Wortzeichen, \b griffe dort nicht. Ersetzt wird nur, wenn eine Ziffer darin
	// steckt (sonst blieben Wörter wie "deadbeef" oder "facade" erhalten).
	normHex = regexp.MustCompile(`(?i)[0-9a-f]{8,}`)
	// Zufallskennungen aus gemischter Groß- und Kleinschreibung ("aSkcLraK", Wallet-Adressen)
	normRnd  = regexp.MustCompile(`[A-Za-z0-9]{6,}`)
	normNum  = regexp.MustCompile(`\b\d+\b`)
	normSplt = regexp.MustCompile(`[\s;|&]+`)
)

func hexRun(s string) string {
	if strings.ContainsAny(s, "0123456789") && strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return "HEX"
	}
	return s
}

// randomToken: wirkt die Folge wie eine Zufallskennung? Mindestens drei Wechsel von klein
// auf groß ("aSkcLraK") oder Groß- und Kleinbuchstaben mit Ziffern ab acht Zeichen
// (Wallet-Adressen). "CamelCase", "NetworkManager" und "x86" bleiben erhalten.
func randomToken(s string) string {
	var up, low, dig, humps int
	prevLow := false
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			up++
			if prevLow {
				humps++
			}
			prevLow = false
		case r >= 'a' && r <= 'z':
			low++
			prevLow = true
		default:
			dig++
			prevLow = false
		}
	}
	if humps >= 3 || up > 0 && low > 0 && dig > 0 && len(s) >= 8 {
		return rndMark
	}
	return s
}

// rndMark übersteht das Kleinschreiben und wird danach zu "RND".
const rndMark = "\x00"

// normCommand ersetzt zufällige Teile eines Befehls durch Platzhalter.
func normCommand(c string) string {
	c = normRnd.ReplaceAllStringFunc(c, randomToken) // braucht noch die Groß- und Kleinschreibung
	c = strings.ToLower(c)
	c = strings.ReplaceAll(c, rndMark, "RND")
	c = normURL.ReplaceAllString(c, "URL")
	c = normIP.ReplaceAllString(c, "IP")
	c = normHex.ReplaceAllStringFunc(c, hexRun)
	c = normNum.ReplaceAllString(c, "N")
	return c
}

// commandTokens: normalisierte Wörter und Wortpaare einer Befehlsfolge. Zufällige Teile
// (Adressen, Hashes, Zahlen) werden durch Platzhalter ersetzt, damit Varianten derselben
// Kampagne zusammenfallen.
func commandTokens(cmds []string) map[string]bool {
	set := map[string]bool{}
	var prev string
	for _, c := range cmds {
		c = normCommand(c)
		for _, w := range normSplt.Split(c, -1) {
			if w == "" || len(set) > 400 {
				continue
			}
			w = clip(w, 40)
			set[w] = true
			if prev != "" {
				set[prev+" "+w] = true
			}
			prev = w
		}
	}
	return set
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	in := 0
	for k := range a {
		if b[k] {
			in++
		}
	}
	return float64(in) / float64(len(a)+len(b)-in)
}

const familyThreshold = 0.5

// familySim: Jaccard-Ähnlichkeit zweier Mengen der Größen a und b mit in gemeinsamen Merkmalen;
// steckt eine Befehlsfolge mit mindestens 8 Merkmalen fast ganz (90 %) in der anderen, zählt das
// ebenfalls als Treffer (ein Bot, der einmal abbricht und einmal weitermacht, bleibt eine Familie).
func familySim(a, b, in int) float64 {
	if a == 0 || b == 0 {
		return 0
	}
	j := float64(in) / float64(a+b-in)
	if small := min(a, b); j < familyThreshold && small >= 8 && float64(in) >= 0.9*float64(small) {
		return familyThreshold
	}
	return j
}

// distinctFamilyNames: Tragen mehrere Familien denselben Namen (z. B. drei verschiedene
// Befehlsfolgen, die alle als "Dienst-Erkundung über Docker-API" gelten), bekommt jede
// den Anfang ihres ersten Befehls dazu, damit sie nicht wie Doppelungen aussehen.
func distinctFamilyNames(out []Family) {
	n := map[string]int{}
	for _, f := range out {
		n[f.Name]++
	}
	for i := range out {
		if n[out[i].Name] < 2 || len(out[i].Example) == 0 {
			continue
		}
		hint := clip(strings.Join(strings.Fields(out[i].Example[0]), " "), 40)
		if _, rest, ok := strings.Cut(out[i].Name, " …“"); ok && strings.HasPrefix(out[i].Name, "„") {
			// "„uname …“ über SSH" → "„uname -s -m“ über SSH"
			out[i].Name = fmt.Sprintf(N("„%s“ über %s"), hint, strings.TrimPrefix(rest, " über "))
			continue
		}
		if label, svc, ok := strings.Cut(out[i].Name, " über "); ok {
			out[i].Name = fmt.Sprintf(N("%s über %s · „%s“"), label, svc, hint)
		} else {
			out[i].Name += " · „" + hint + "“"
		}
	}
}

type Family struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Attacks   int      `json:"attacks"`
	IPs       int      `json:"ips"`
	SampleIPs []string `json:"sample_ips"`
	Countries []Count  `json:"countries"`
	First     int64    `json:"first"`
	Last      int64    `json:"last"`
	Stufe     int      `json:"stufe"`
	Tags      []Count  `json:"tags,omitempty"`
	Example   []string `json:"example"` // Befehle des ersten Angriffs
	New       bool     `json:"new"`     // erst in den letzten 24 Stunden aufgetaucht
}

// maxFamilies begrenzt den Aufwand (Vergleich je Angriff gegen alle Familien):
// Ist die Grenze erreicht, kommt ein Angriff zur ähnlichsten vorhandenen Familie.
const maxFamilies = 400

func buildFamilies(ctx context.Context, list []*Attack, now time.Time) []Family {
	type fam struct {
		size    int // Zahl der Merkmale des ersten Mitglieds
		members []*Attack
	}
	var fams []*fam
	sorted := make([]*Attack, 0, len(list))
	for _, a := range list {
		if !a.Own && len(a.Commands) > 0 {
			sorted = append(sorted, a)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].First < sorted[j].First })
	// Verzeichnis Merkmal -> Familien: So zählt ein Durchlauf über die Merkmale des Angriffs die
	// Überschneidung mit allen Familien zugleich, statt ihn mit jeder einzeln zu vergleichen
	// (20.000 Angriffe: 26 Sekunden). Gleiche Befehlsfolgen werden nur einmal zerlegt.
	index := map[string][]int{}
	known := map[string]map[string]bool{}
	var in []int
	for i, a := range sorted {
		if i%200 == 0 && ctx.Err() != nil {
			break
		}
		ck := strings.Join(a.Commands, "\n")
		toks, ok := known[ck]
		if !ok {
			toks = commandTokens(a.Commands)
			if len(known) < 5000 {
				known[ck] = toks
			}
		}
		clear(in)
		for k := range toks {
			for _, fi := range index[k] {
				in[fi]++
			}
		}
		var best, closest *fam
		bestSim, closestSim := familyThreshold, -1.0
		for fi, f := range fams {
			s := familySim(len(toks), f.size, in[fi])
			if s >= bestSim {
				best, bestSim = f, s
			}
			if s > closestSim {
				closest, closestSim = f, s
			}
		}
		if best == nil && len(fams) >= maxFamilies {
			best = closest
		}
		if best == nil {
			best = &fam{size: len(toks)}
			for k := range toks {
				index[k] = append(index[k], len(fams))
			}
			fams, in = append(fams, best), append(in, 0)
		}
		best.members = append(best.members, a)
	}
	dayAgo := now.Add(-24 * time.Hour).UnixMilli()
	out := make([]Family, 0, len(fams))
	for _, f := range fams {
		rep := f.members[0]
		sum := sha256.Sum256([]byte(strings.Join(rep.Commands, "\n")))
		fm := Family{ID: hex.EncodeToString(sum[:6]), Attacks: len(f.members), First: rep.First, Example: rep.Commands[:min(len(rep.Commands), 8)]}
		ips, ctry, tags := map[string]bool{}, map[string]int{}, map[string]int{}
		for _, a := range f.members {
			if !ips[a.IP] {
				ips[a.IP] = true
				if len(fm.SampleIPs) < 6 {
					fm.SampleIPs = append(fm.SampleIPs, a.IP)
				}
				if a.Country != "" {
					ctry[a.Country]++
				}
			}
			fm.Last = max(fm.Last, a.Last)
			fm.Stufe = max(fm.Stufe, a.Stufe)
			for _, t := range a.Tags {
				if t.Key != "recon" && t.Key != "obfuscation" {
					tags[t.Key]++
				}
			}
		}
		fm.IPs, fm.Countries = len(ips), topCounts(ctry, 5)
		fm.Tags = topCounts(tags, 4)
		for i := range fm.Tags {
			if p := patternByID[fm.Tags[i].Key]; p != nil {
				fm.Tags[i].Label = p.Name
			}
		}
		fm.New = fm.First >= dayAgo
		fm.Name = familyName(fm, rep)
		out = append(out, fm)
	}
	distinctFamilyNames(out)
	sort.Slice(out, func(i, j int) bool {
		if out[i].New != out[j].New {
			return out[i].New
		}
		return out[i].Attacks > out[j].Attacks || out[i].Attacks == out[j].Attacks && out[i].Last > out[j].Last
	})
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// familyName: stärkstes Muster plus Dienst, sonst das erste Befehlswort.
func familyName(f Family, rep *Attack) string {
	svc := strings.Join(rep.Services, "/")
	if len(f.Tags) > 0 {
		return fmt.Sprintf(N("%s über %s"), f.Tags[0].Label, svcLabel(svc))
	}
	first := strings.Fields(rep.Commands[0])
	w := N("Befehle")
	if len(first) > 0 {
		w = clip(first[0], 30)
	}
	return fmt.Sprintf(N("„%s …“ über %s"), w, svcLabel(svc))
}

func svcLabel(s string) string {
	switch s {
	case "ssh":
		return "SSH"
	case "telnet":
		return "Telnet"
	case "dockerapi":
		return "Docker-API"
	}
	return s
}

// ---------- C4: Wiederkehrer und Erkunden → Angreifen ----------

type Recurring struct {
	IP       string  `json:"ip"`
	Country  string  `json:"country,omitempty"`
	ASOrg    string  `json:"as_org,omitempty"`
	Attacks  int     `json:"attacks"`
	Days     int     `json:"days"`      // an wie vielen Tagen
	GapHours float64 `json:"gap_hours"` // mittlerer Abstand zwischen Angriffen
	Stufe    int     `json:"stufe"`
	Last     int64   `json:"last"`
	PerSlot  []int   `json:"per_slot"` // Angriffe je Fach (Kalenderstreifen in der UI)
}

func buildRecurring(list []*Attack, from time.Time, buckets int, step time.Duration) []Recurring {
	by := map[string][]*Attack{}
	for _, a := range list {
		if !a.Own {
			by[a.IP] = append(by[a.IP], a)
		}
	}
	var out []Recurring
	for ip, as := range by {
		if len(as) < 3 {
			continue
		}
		sort.Slice(as, func(i, j int) bool { return as[i].First < as[j].First })
		r := Recurring{IP: ip, Country: as[0].Country, ASOrg: as[0].ASOrg, Attacks: len(as), PerSlot: make([]int, max(buckets, 1))}
		days := map[string]bool{}
		for _, a := range as {
			days[time.UnixMilli(a.First).In(hiveLoc()).Format("2006-01-02")] = true
			if step > 0 {
				i := int((a.First - from.UnixMilli()) / step.Milliseconds())
				r.PerSlot[min(max(i, 0), len(r.PerSlot)-1)]++
			}
			r.Stufe = max(r.Stufe, a.Stufe)
			r.Last = max(r.Last, a.Last)
		}
		r.Days = len(days)
		r.GapHours = float64(as[len(as)-1].First-as[0].First) / float64(len(as)-1) / 3600000
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Days > out[j].Days || out[i].Days == out[j].Days && out[i].Attacks > out[j].Attacks
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

type Handoff struct {
	Fingerprint string `json:"fingerprint"`
	ScanIP      string `json:"scan_ip"`
	ScanAt      int64  `json:"scan_at"`
	AttackIP    string `json:"attack_ip"`
	AttackAt    int64  `json:"attack_at"`
	Stufe       int    `json:"stufe"`
	Profile     string `json:"profile"`
}

// buildHandoffs: gleicher seltener Fingerabdruck (bei 2 bis 10 IPs), erst beim Abtasten
// (Stufe 0) einer IP, binnen 48 Stunden danach bei einem Angriff (Stufe ≥ 1) einer anderen.
// Verbreitete Werkzeuge (Go, curl …) tauchen bei vielen IPs auf und sagen nichts; sie fallen weg.
func buildHandoffs(list []*Attack) []Handoff {
	by := map[string][]*Attack{}
	for _, a := range list {
		if a.Own {
			continue
		}
		for _, f := range a.Fingerprints {
			if !strings.HasPrefix(f, "JA3 ") {
				by[f] = append(by[f], a)
			}
		}
	}
	// Je Paar Scanner → Angreifer und Angriff nur ein Eintrag (Live-Check 0.9.6: mehrere Abtast-Angriffe
	// derselben IP oder mehrere gemeinsame Fingerabdrücke ergaben dasselbe Paar zwei- bis dreimal).
	var out []Handoff
	seen := map[string]int{}
	keys := make([]string, 0, len(by))
	for f := range by {
		keys = append(keys, f)
	}
	sort.Strings(keys) // feste Reihenfolge der Fingerabdrücke im zusammengefassten Eintrag
	for _, f := range keys {
		as := by[f]
		ips := map[string]bool{}
		for _, a := range as {
			ips[a.IP] = true
		}
		if len(ips) < 2 || len(ips) > 10 {
			continue
		}
		sort.Slice(as, func(i, j int) bool { return as[i].First < as[j].First })
		for i, s := range as {
			if s.Stufe != 0 {
				continue
			}
			for _, a := range as[i+1:] {
				if a.IP != s.IP && a.Stufe >= 1 && a.First-s.Last <= 48*3600000 && a.First >= s.First {
					k := s.IP + "|" + a.IP + "|" + strconv.FormatInt(a.First, 10)
					if i, ok := seen[k]; ok {
						x := &out[i]
						if !slices.Contains(strings.Split(x.Fingerprint, " · "), f) {
							x.Fingerprint += " · " + f
						}
						x.ScanAt = max(x.ScanAt, s.First) // jüngstes Abtasten vor dem Angriff
						break
					}
					seen[k] = len(out)
					out = append(out, Handoff{Fingerprint: f, ScanIP: s.IP, ScanAt: s.First, AttackIP: a.IP, AttackAt: a.First, Stufe: a.Stufe, Profile: a.Profile})
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AttackAt > out[j].AttackAt })
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}

// ---------- Endpunkte ----------

// insightBuckets: Fächer für den Kalenderstreifen der Wiederkehrer: Stunden bis zwei Tage,
// Tage bis 60 Tage, darüber Wochen.
func insightBuckets(rng string) (int, time.Duration) {
	d := rangeDur(rng, 7*24*time.Hour)
	step := 24 * time.Hour
	switch {
	case d <= 48*time.Hour:
		step = time.Hour
	case d > 60*24*time.Hour:
		step = 7 * 24 * time.Hour
	}
	return int((d + step - 1) / step), step
}

func (h *Hive) insights(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if d, ok := parseRange(rng); !ok || d < 24*time.Hour {
		rng = "7d"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	v, err := h.results.get(ctx, "insights:"+rng, 5*time.Minute, func(ctx context.Context) (any, error) { return h.insightsCompute(ctx, rng) })
	h.sendResult(w, v, err)
}

// sendResult: Antwort aus dem Zwischenspeicher (rescache.go).
func (h *Hive) sendResult(w http.ResponseWriter, v any, err error) {
	if err != nil {
		failErr(w, err)
		return
	}
	writeJSON(w, v)
}

func (h *Hive) insightsCompute(ctx context.Context, rng string) (any, error) {
	// Für "neu" braucht es Vorgeschichte: mindestens 7 Tage laden.
	d := max(rangeDur(rng, 7*24*time.Hour), 7*24*time.Hour)
	list, truncated, err := h.attacksSince(ctx, time.Now().Add(-d))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	sinceT := now.Add(-rangeDur(rng, 7*24*time.Hour))
	since := sinceT.UnixMilli()
	inRange := make([]*Attack, 0, len(list))
	for _, a := range list {
		if a.Last >= since {
			inRange = append(inRange, a)
		}
	}
	fams := buildFamilies(ctx, list, now)
	if ctx.Err() != nil {
		return nil, errSlow
	}
	shown := []Family{}
	for _, f := range fams {
		if f.Last >= since {
			shown = append(shown, f)
		}
	}
	nb, step := insightBuckets(rng)
	rec, ho := buildRecurring(inRange, sinceT, nb, step), buildHandoffs(inRange)
	if rec == nil {
		rec = []Recurring{}
	}
	if ho == nil {
		ho = []Handoff{}
	}
	return map[string]any{"families": shown, "recurring": rec, "handoffs": ho, "spikes": h.pastSpikes(ctx, sinceT),
		"buckets": nb, "bucket_ms": step.Milliseconds(), "from": since, "truncated": truncated}, nil
}

// Spike: eine Stunde mit ungewöhnlich vielen Verbindungen auf einen Dienst.
type Spike struct {
	Service string  `json:"service"`
	Hour    int64   `json:"hour"` // Beginn der Stunde (ms)
	Count   int64   `json:"count"`
	Mean    float64 `json:"mean"`
}

// pastSpikes findet Spitzen im Zeitraum (Mittel aus den 7 Tagen vor dem Zeitraum und dem Zeitraum selbst).
func (h *Hive) pastSpikes(ctx context.Context, since time.Time) []Spike {
	out := []Spike{}
	from := since.UnixMilli() / 3600000
	rows, err := h.rows(ctx, `SELECT service, hour, SUM(cnt) AS n FROM hourly WHERE type = 'connect' AND hour >= ? AND country != 'LAN'
		GROUP BY service, hour`, from-7*24)
	if err != nil {
		return out
	}
	type agg struct {
		sum   int64
		hours map[int64]int64
	}
	by := map[string]*agg{}
	nowH := time.Now().UnixMilli() / 3600000
	for _, row := range rows {
		svc, _ := row["service"].(string)
		a := by[svc]
		if a == nil {
			a = &agg{hours: map[int64]int64{}}
			by[svc] = a
		}
		n := toInt64(row["n"])
		a.sum += n
		a.hours[toInt64(row["hour"])] = n
	}
	// Mittel nur über Stunden, für die es Daten gibt; kurz nach der Installation wäre es sonst viel zu klein
	var first int64
	h.st.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(hour), 0) FROM hourly WHERE type = 'connect'`).Scan(&first)
	start := max(from-7*24, first)
	span := float64(nowH - start + 1)
	for svc, a := range by {
		for hr, n := range a.hours {
			if hr < from || hr-first < spikeHistory {
				continue
			}
			mean := float64(a.sum-n) / (span - 1)
			if spikeCheck(float64(n), mean) {
				out = append(out, Spike{Service: svc, Hour: hr * 3600000, Count: n, Mean: mean})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour > out[j].Hour })
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// firstSeenFields: Felder der Zähltabelle, für die "erstmals gesehen" etwas aussagt.
var firstSeenFields = []string{"password", "cred", "command", "path", "hassh", "ja4", "url", "wallet", "port", "tag", "cve", "useragent"}

// firstSeen: GET /api/firstseen – 10 Minuten zwischengespeichert (rescache.go).
func (h *Hive) firstSeen(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if _, ok := parseRange(rng); !ok {
		rng = "24h"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	v, err := h.results.get(ctx, "firstseen:"+rng, 10*time.Minute, func(ctx context.Context) (any, error) {
		release, err := acquireHeavy(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
		return h.firstSeenCompute(ctx, time.Now().Add(-rangeDur(rng, 24*time.Hour)).UnixMilli()/3600000)
	})
	h.sendResult(w, v, err)
}

// firstSeenCompute: Werte, die vor der Stunde from in keiner Stunde vorkamen. Die Zeilen selbst liest
// die Abfrage nur im Zeitraum; für die Vorgeschichte genügt der Index top_field (field, hour, key).
// Vorher gruppierte sie je Feld die ganze Tabelle (Live-Check: 11 Sekunden auf dem Pi).
func (h *Hive) firstSeenCompute(ctx context.Context, from int64) (map[string][]map[string]any, error) {
	out := map[string][]map[string]any{}
	for _, f := range firstSeenFields {
		rows, err := h.rows(ctx, `SELECT key, MAX(label) AS label, MIN(hour) AS first, SUM(n) AS n FROM top_hourly
			WHERE field = ?1 AND hour >= ?2 AND key NOT IN (SELECT key FROM top_hourly WHERE field = ?1 AND hour < ?2)
			GROUP BY key ORDER BY n DESC, key LIMIT 15`, f, from)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			row["first"] = toInt64(row["first"]) * 3600000
		}
		out[f] = rows
	}
	return out, nil
}

// ---------- Spitzen-Warnung ----------

// spikeCheck vergleicht die letzte Stunde je Dienst mit dem Stundenmittel der 7 Tage davor.
// Ausgelöst wird bei mindestens 100 Verbindungen und dem Dreifachen des Mittels (mindestens +50).
const spikeHistory = 48 // so viele Stunden Vorgeschichte braucht der Vergleich

func spikeCheck(cur, mean float64) bool {
	return cur >= 100 && cur >= 3*mean && cur >= mean+50
}

func (h *Hive) runSpikes(stop <-chan struct{}) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	lastSent := map[string]time.Time{}
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		c := h.Extras().Notify
		if !c.Enabled || !c.OnSpike {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		nowH := time.Now().UnixMilli() / 3600000
		rows, err := h.rows(ctx, `SELECT service, SUM(CASE WHEN hour >= ? THEN cnt ELSE 0 END) AS cur,
			SUM(CASE WHEN hour < ? THEN cnt ELSE 0 END) AS hist FROM hourly WHERE type = 'connect' AND hour >= ? AND country != 'LAN' GROUP BY service`,
			nowH-1, nowH-1, nowH-1-7*24)
		var first int64
		h.st.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(hour), 0) FROM hourly WHERE type = 'connect'`).Scan(&first)
		cancel()
		if err != nil {
			continue
		}
		span := min(nowH-1-first, 7*24)
		if span < spikeHistory {
			continue
		}
		for _, row := range rows {
			svc, _ := row["service"].(string)
			cur, mean := float64(toInt64(row["cur"]))/2, float64(toInt64(row["hist"]))/float64(span) // cur: letzte 2 Stundenfächer -> je Stunde
			if !spikeCheck(cur, mean) || time.Since(lastSent[svc]) < 6*time.Hour {
				continue
			}
			lastSent[svc] = time.Now()
			h.notifier.push(notice{Kind: "spike", Title: h.tr("Hivornet: ungewöhnlich viele Angriffe"),
				Text: h.tr("%s: etwa %.0f Verbindungen je Stunde, sonst %.0f.", svcLabel(svc), cur, mean), Time: time.Now()}, svc, c.MaxPerHour)
		}
	}
}
