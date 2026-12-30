package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ---- Hilfsfunktionen ----

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// readJSON liest einen kleinen JSON-Body mit Größen- und Zeitgrenze.
func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(15 * time.Second))
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v)
}

func qctx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 20*time.Second)
}

// heavySem: höchstens zwei teure Abfragen gleichzeitig (Angriffe aufbauen, Export, Volltextsuche
// über die Ereignisse). Der Verbindungspool hat vier Plätze; so bleiben immer zwei für den
// Schreiber und die übrigen Seiten frei (M5 des dritten Audits: vier parallele Anfragen der
// Leserolle belegten vorher den ganzen Pool).
var heavySem = make(chan struct{}, 2)

var errBusy = errors.New("zu viele aufwendige Abfragen gleichzeitig, bitte gleich noch einmal versuchen")

// failErr meldet einen Fehler einer Abfrage. Läuft die Berechnung im Hintergrund weiter (errBusy,
// errSlow), sagt Retry-After der Oberfläche, dass sie gleich noch einmal fragen soll (dom.js, api).
func failErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBusy) || errors.Is(err, errSlow):
		w.Header().Set("Retry-After", "2")
		httpErr(w, 503, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		httpErr(w, 503, errSlow.Error())
	default:
		httpErr(w, 500, err.Error())
	}
}

// acquireHeavy wartet auf einen Platz, höchstens bis ctx abläuft.
func acquireHeavy(ctx context.Context) (func(), error) {
	select {
	case heavySem <- struct{}{}:
		return func() { <-heavySem }, nil
	case <-ctx.Done():
		return nil, errBusy
	}
}

// rows liefert Ergebniszeilen als Liste von Maps (Spaltenname -> Wert).
func (h *Hive) rows(ctx context.Context, q string, args ...any) ([]map[string]any, error) {
	out := []map[string]any{} // nie nil: Im JSON stünde sonst null, und die Oberfläche bräche ab
	rs, err := h.st.db.QueryContext(ctx, q, args...)
	if err != nil {
		return out, err
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	for rs.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return out, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			if c == "data" {
				if s, ok := v.(string); ok && s != "" && json.Valid([]byte(s)) {
					v = json.RawMessage(s)
				}
			}
			m[c] = v
		}
		out = append(out, m)
	}
	return out, rs.Err()
}

func (h *Hive) sendRows(w http.ResponseWriter, r *http.Request, q string, args ...any) {
	ctx, cancel := qctx(r)
	defer cancel()
	res, err := h.rows(ctx, q, args...)
	if err != nil {
		failErr(w, err)
		return
	}
	writeJSON(w, res)
}

// rangeDur liest einen Zeitraum: Zahl und Einheit h (Stunden), d (Tage), w (Wochen) oder
// m (Monate zu 30 Tagen), z. B. 24h, 7d, 6w, 8m. Höchstens drei Jahre; sonst def.
func rangeDur(v string, def time.Duration) time.Duration {
	d, ok := parseRange(v)
	if !ok {
		return def
	}
	return d
}

const maxRange = 3 * 365 * 24 * time.Hour

func parseRange(v string) (time.Duration, bool) {
	if len(v) < 2 || len(v) > 6 {
		return 0, false
	}
	n, err := strconv.Atoi(v[:len(v)-1])
	if err != nil || n <= 0 || v[0] == '+' {
		return 0, false
	}
	unit := map[byte]time.Duration{'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour, 'm': 30 * 24 * time.Hour}[v[len(v)-1]]
	if unit == 0 || time.Duration(n) > maxRange/unit {
		return 0, false
	}
	return time.Duration(n) * unit, true
}

func rangeSince(r *http.Request) (time.Time, time.Duration) {
	d := rangeDur(r.URL.Query().Get("range"), 24*time.Hour)
	return time.Now().Add(-d), d
}

// hourFrom: erstes Stundenfach des Zeitraums. Aufgerundet: 24 Stunden sind genau 24 Fächer samt der laufenden
// Stunde; abgerundet wären es 25, mehr als im Vergleichszeitraum davor.
func hourFrom(since time.Time) int64 { return (since.UnixMilli() + 3599999) / 3600000 }

func qInt(r *http.Request, k string, def, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(k))
	if err != nil || v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

const evCols = `id, ts, sensor, service, type, src_ip, src_port, dst_port, session, username, password, data,
	duration_ms, tarpit, tarpit_ms, country, country_name, city, asn, as_org`

// ---- Sensor-Endpunkte ----

const ingestMax = 10000

var errIngestMany = errors.New("zu viele Ereignisse")

// ingestBatch liest die Ereignisse einzeln und bricht beim ersten zu viel ab. Ganz eingelesen belegten
// Millionen leerer Einträge ("{},{},…" passt in 16 MB) mehrere GB Speicher.
type ingestBatch []Event

func (b *ingestBatch) UnmarshalJSON(raw []byte) error {
	*b = nil
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil || t == nil {
		return err
	}
	if t != json.Delim('[') {
		return errors.New("Liste erwartet")
	}
	for dec.More() {
		if len(*b) >= ingestMax {
			return errIngestMany
		}
		var e Event
		if err := dec.Decode(&e); err != nil {
			return err
		}
		*b = append(*b, e)
	}
	return nil
}

func (h *Hive) ingest(w http.ResponseWriter, r *http.Request) {
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(60 * time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var req struct {
		Sensor string      `json:"sensor"`
		Events ingestBatch `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		if errors.Is(err, errIngestMany) {
			httpErr(w, 413, "zu viele Ereignisse auf einmal")
			return
		}
		httpErr(w, 400, "ungültiges JSON")
		return
	}
	bound := boundSensor(r) // eigenes Sensor-Token: Name steht fest (sensortokens.go)
	n := 0
	for i := range req.Events {
		e := &req.Events[i]
		if bound != "" {
			e.Sensor = bound
		} else if e.Sensor == "" {
			e.Sensor = req.Sensor
		}
		e.ID, e.Country, e.CountryName, e.City, e.Lat, e.Lon, e.ASN, e.ASOrg = 0, "", "", "", 0, 0, 0, ""
		// "tty" erzeugt nur der Cowrie-Leser im Hive (cowrie.go). Ein Sensor dürfte sonst
		// einer beliebigen Sitzung den Mitschnitt einer fremden Cowrie-Sitzung unterschieben.
		if e.Type == "tty" || e.Sanitize() != nil {
			continue
		}
		h.geo.Enrich(e)
		if !h.writer.Submit(e) {
			// Bereits angenommene Ereignisse erkennt der Hive beim erneuten Senden an der eid.
			httpErr(w, 503, "Warteschlange voll")
			return
		}
		n++
	}
	writeJSON(w, map[string]int{"accepted": n})
}

func (h *Hive) heartbeat(w http.ResponseWriter, r *http.Request) {
	var hb Heartbeat
	if err := readJSON(w, r, &hb); err != nil || hb.Sensor == "" {
		httpErr(w, 400, "ungültiges Lebenszeichen")
		return
	}
	hb.Sensor = clip(hb.Sensor, 64)
	// Audit 4: Der Hive hält das letzte Lebenszeichen jedes Sensors im Speicher und zeigt es an.
	hb.Version, hb.Egress, hb.LastError = clip(hb.Version, 64), clip(hb.Egress, 256), clip(hb.LastError, 512)
	if len(hb.HeldTarpits) > 300 { // so viele schickt der Honeypot höchstens (main.go)
		hb.HeldTarpits = hb.HeldTarpits[:300]
	}
	for i := range hb.HeldTarpits {
		t := &hb.HeldTarpits[i]
		t.IP, t.Service, t.Mode = clip(t.IP, 45), clip(t.Service, 32), clip(t.Mode, 32)
	}
	if len(hb.Listeners) > 32<<10 { // 64 Listener brauchen höchstens ein Viertel davon
		hb.Listeners = nil
	}
	bound := boundSensor(r)
	if bound != "" {
		hb.Sensor = bound
	}
	// Erste Konfiguration übernehmen, damit die UI sie bearbeiten kann.
	if _, ok := h.st.GetKV(configKey("")); !ok && bound == "" && hb.Config != nil && hb.Config.Validate() == nil {
		b, _ := json.Marshal(hb.Config)
		h.st.SetKV(configKey(""), string(b))
	}
	if h.sensors.Put(hb) { // Audit 4: sonst wüchse die Port-Tabelle mit jedem erfundenen Namen
		h.trackListeners(hb, time.Now())
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (h *Hive) sensorConfig(w http.ResponseWriter, r *http.Request) {
	name := clip(r.Header.Get("X-Sensor"), 64)
	if b := boundSensor(r); b != "" {
		name = b
	}
	w.Header().Set(baitKeyHeader, h.baitKey())
	cfg, _ := h.SensorConfigFor(name)
	if cfg == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(cfg)
}

// ---- UI-Endpunkte ----

func (h *Hive) me(w http.ResponseWriter, r *http.Request) {
	u := h.auth.User(r)
	if u == "" {
		httpErr(w, 401, "nicht angemeldet")
		return
	}
	_, role := h.auth.Who(r)
	linked, hasPW := h.userOIDC(u)
	writeJSON(w, map[string]any{"username": u, "role": role, "version": version, "update": h.newerRelease(), "retention_days": h.retentionDays(),
		"can_install": os.Getenv("HIVE_UPDATE_REQUEST") != "", "logs": logsEnabled() && role == "admin",
		"oidc_linked": linked, "has_password": hasPW, "totp": h.auth.totpSecret(u) != "", "sprache": h.systemsprache()})
}

func (h *Hive) summary(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, _ := rangeSince(r)
	hour := hourFrom(since)
	res := map[string]any{"events": 0, "connect": 0, "login": 0, "command": 0, "download": 0, "request": 0, "tarpit_ms": 0}
	rs, err := h.rows(ctx, `SELECT type, SUM(cnt) AS n, SUM(tarpit_ms) AS t FROM hourly WHERE hour >= ? GROUP BY type`, hour)
	if err != nil {
		failErr(w, err)
		return
	}
	var total, tms int64
	for _, row := range rs {
		n, _ := row["n"].(int64)
		t, _ := row["t"].(int64)
		res[row["type"].(string)] = n
		total += n
		tms += t
	}
	res["events"], res["tarpit_ms"] = total, tms
	var ips, countries int64
	h.st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attackers WHERE last_seen >= ?`, since.UnixMilli()).Scan(&ips)
	h.st.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT country) FROM hourly WHERE hour >= ? AND country NOT IN ('', 'LAN')`, hour).Scan(&countries)
	res["unique_ips"], res["countries"], res["active_tarpits"] = ips, countries, h.sensors.ActiveTarpits()
	writeJSON(w, res)
}

func (h *Hive) timeline(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, d := rangeSince(r)
	bucket := int64(1)
	switch {
	case d > 120*24*time.Hour:
		bucket = 24 * 7
	case d > 8*24*time.Hour:
		bucket = 24
	case d > 2*24*time.Hour:
		bucket = 6
	}
	rs, err := h.rows(ctx, `SELECT (hour / ?) * ? AS b, service, SUM(cnt) AS n FROM hourly
		WHERE hour >= ? AND type = 'connect' GROUP BY b, service ORDER BY b`, bucket, bucket, since.UnixMilli()/3600000)
	if err != nil {
		failErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"bucket_hours": bucket, "from": since.UnixMilli(), "to": time.Now().UnixMilli(), "rows": rs})
}

var topFields = map[string]bool{
	"country": true, "port": true, "ip": true, "asn": true, "service": true, "username": true, "password": true,
	"cred": true, "command": true, "path": true, "useragent": true, "client": true, "snmp": true, "sip": true, "dns": true, "ja3": true, "ja4": true, "hassh": true, "httpfp": true, "cve": true,
	"tag": true, "tool": true, "url": true, // aus der Muster-Analyse (analyze.go)
	"wallet": true, "pool": true, // Krypto-Indikatoren (indicators.go)
}

// top liest aus der beim Schreiben gepflegten Zähltabelle (schnell auch bei Millionen Ereignissen).
func (h *Hive) top(w http.ResponseWriter, r *http.Request) {
	field := r.URL.Query().Get("field")
	if !topFields[field] {
		httpErr(w, 400, "unbekanntes Feld")
		return
	}
	since, _ := rangeSince(r)
	q := `SELECT key, MAX(label) AS label, SUM(n) AS n FROM top_hourly WHERE field = ? AND hour >= ?
		GROUP BY key ORDER BY n DESC LIMIT ?`
	// Ohne Dauer-Brute-Force: alle Beiträge markierter IPs abziehen (brutetop.go); die Rohdaten
	// bleiben unberührt.
	noBrute := r.URL.Query().Get("nobrute") == "1" && bruteTopField(field)
	hour, limit := since.UnixMilli()/3600000, qInt(r, "limit", 10, 100)
	load := func(ctx context.Context) ([]byte, error) {
		var rows []map[string]any
		var err error
		if noBrute {
			rows, err = h.topNoBrute(ctx, field, hour, limit)
		} else {
			rows, err = h.rows(ctx, q, field, hour, limit)
		}
		if err != nil {
			return nil, err
		}
		if field == "username" || field == "password" || field == "cred" { // ungewöhnliche hervorheben (weekly.go)
			for _, row := range rows {
				if rareRow(field, fmt.Sprint(row["key"])) {
					row["rare"] = true
				}
				if l := botnetList(field, fmt.Sprint(row["key"])); l != "" { // bekannte Botnetz-Liste (auswertung.go)
					row["list"] = l
				}
			}
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		return json.Marshal(rows)
	}
	// Fertige Listen zwischenspeichern (brutetop.go): Das Dashboard holt viele Listen zugleich;
	// über 7 oder 30 Tage braucht jede auf dem Pi Sekunden und hielt den Verbindungspool belegt.
	ctx, cancel := qctx(r)
	defer cancel()
	b, err := h.topRes.get(ctx, topResKey{field, hour, limit, noBrute}, load)
	if err != nil {
		failErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(append(b, '\n'))
}

// countryStats liefert Angriffe (Verbindungen) je Land: heute und insgesamt.
// "Heute" beginnt beim Zeitpunkt today_from (Millisekunden, Mitternacht in der
// Zeitzone des Browsers); "insgesamt" ist alles, was die Stundenstatistik hält
// (bis zu 400 Tage, unabhängig von der Aufbewahrung der Rohdaten).
func (h *Hive) countryStats(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	from, err := strconv.ParseInt(r.URL.Query().Get("today_from"), 10, 64)
	if err != nil || from <= 0 || from > time.Now().UnixMilli() {
		now := hiveNow()
		from = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).UnixMilli()
	}
	rs, err := h.rows(ctx, `SELECT country, SUM(cnt) AS total, SUM(CASE WHEN hour >= ? THEN cnt ELSE 0 END) AS today
		FROM hourly WHERE type = 'connect' AND country NOT IN ('', 'LAN') GROUP BY country`, from/3600000)
	if err != nil {
		failErr(w, err)
		return
	}
	out := make(map[string]map[string]any, len(rs))
	for _, row := range rs {
		cc, _ := row["country"].(string)
		out[cc] = map[string]any{"today": row["today"], "total": row["total"]}
	}
	writeJSON(w, out)
}

func (h *Hive) mapPoints(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, _ := rangeSince(r)
	rs, err := h.rows(ctx, `SELECT key, MAX(label) AS label, SUM(n) AS n FROM top_hourly WHERE field = 'geo' AND hour >= ?
		GROUP BY key ORDER BY n DESC LIMIT 600`, since.UnixMilli()/3600000)
	if err != nil {
		failErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(rs))
	for _, row := range rs {
		k, _ := row["key"].(string)
		lat, lon, ok := strings.Cut(k, ",")
		if !ok {
			continue
		}
		la, _ := strconv.ParseFloat(lat, 64)
		lo, _ := strconv.ParseFloat(lon, 64)
		label, _ := row["label"].(string)
		cc, city, _ := strings.Cut(label, "|")
		out = append(out, map[string]any{"lat": la, "lon": lo, "n": row["n"], "country": cc, "city": city})
	}
	writeJSON(w, out)
}

// eventFilter baut die WHERE-Bedingung für Liste und Export.
func eventFilter(r *http.Request) (string, []any) {
	q := r.URL.Query()
	where := []string{"1=1"}
	var args []any
	if v, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil && v > 0 {
		where = append(where, "id < ?")
		args = append(args, v)
	}
	// Zeitfenster in Millisekunden (Ereignisse eines Angriffs)
	if v, err := strconv.ParseInt(q.Get("from"), 10, 64); err == nil && v > 0 {
		where = append(where, "ts >= ?")
		args = append(args, v)
	}
	if v, err := strconv.ParseInt(q.Get("to"), 10, 64); err == nil && v > 0 {
		where = append(where, "ts <= ?")
		args = append(args, v)
	}
	if v, err := strconv.Atoi(q.Get("dst_port")); err == nil && v > 0 {
		where = append(where, "dst_port = ?")
		args = append(args, v)
	}
	for _, f := range []string{"service", "type", "country", "session", "src_ip", "sensor"} {
		if v := q.Get(f); v != "" {
			where = append(where, f+" = ?")
			args = append(args, v)
		}
	}
	search := strings.TrimSpace(q.Get("q"))
	if q.Get("range") != "" || search != "" {
		// Volltextsuche nur über einen Zeitraum (Standard 7 Tage), sonst liest sie die ganze Tabelle
		where = append(where, "ts >= ?")
		args = append(args, time.Now().Add(-rangeDur(q.Get("range"), 7*24*time.Hour)).UnixMilli())
	}
	if search != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(search) + "%"
		where = append(where, `(src_ip LIKE ? ESCAPE '\' OR username LIKE ? ESCAPE '\' OR password LIKE ? ESCAPE '\' OR data LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	if q.Get("hide_noise") == "1" {
		where = append(where, "type NOT IN ('connect','disconnect')")
	}
	return strings.Join(where, " AND "), args
}

// sendRowsNoOwn: neueste Ereignisse ohne die eigener Tests (ownnet.go). Ob eine Adresse als eigen gilt, weiß nur
// der Code, nicht die Datenbank; darum werden weitere Seiten gelesen, bis limit Zeilen zusammen sind.
func (h *Hive) sendRowsNoOwn(w http.ResponseWriter, r *http.Request, where string, args []any, limit int) {
	ctx, cancel := qctx(r)
	defer cancel()
	out := []map[string]any{}
	cursor := int64(math.MaxInt64)
	for round := 0; round < 20 && len(out) < limit; round++ {
		a := append(append([]any{}, args...), cursor, limit*2)
		rows, err := h.rows(ctx, `SELECT `+evCols+` FROM events WHERE `+where+` AND id < ? ORDER BY id DESC LIMIT ?`, a...)
		if err != nil {
			failErr(w, err)
			return
		}
		for _, row := range rows {
			id, _ := row["id"].(int64)
			cursor = id
			if ownHidden(fmt.Sprint(row["src_ip"])) {
				continue
			}
			out = append(out, row)
			if len(out) >= limit {
				break
			}
		}
		if len(rows) < limit*2 {
			break
		}
	}
	writeJSON(w, out)
}

func (h *Hive) events(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.URL.Query().Get("q")) != "" { // Volltext über data: teuer
		ctx, cancel := qctx(r)
		release, err := acquireHeavy(ctx)
		cancel()
		if err != nil {
			httpErr(w, 503, err.Error())
			return
		}
		defer release()
	}
	where, args := eventFilter(r)
	limit := qInt(r, "limit", 100, 500)
	// Gemeinsame Filter der Seite "Angriffe" (attackfilter.go): nur Ereignisse passender Angriffe
	f := parseAttackFilter(r, "aq")
	f.service, f.from, f.to = "", 0, 0 // Dienst und Zeitfenster filtert eventFilter schon je Ereignis
	f.active = len(f.terms) > 0 || len(f.stufe) > 0
	showOwn := r.URL.Query().Get("own") == "1" // eigene Tests nur auf Wunsch, wie bei den Angriffen
	if !f.active {
		if showOwn {
			args = append(args, limit)
			h.sendRows(w, r, `SELECT `+evCols+` FROM events WHERE `+where+` ORDER BY id DESC LIMIT ?`, args...)
			return
		}
		h.sendRowsNoOwn(w, r, where, args, limit)
		return
	}
	ctx, cancel := qctx(r)
	defer cancel()
	attacks, err := h.matchingAttacks(ctx, r, f)
	if err != nil {
		failErr(w, err)
		return
	}
	win := attackWindows(attacks)
	if len(win) == 0 {
		writeJSON(w, []map[string]any{})
		return
	}
	ips := make([]any, 0, len(win))
	for ip := range win {
		if len(ips) >= 900 { // Grenze der SQL-Parameter; die neuesten Angriffe zuerst
			break
		}
		ips = append(ips, ip)
	}
	args = append(args, ips...)
	args = append(args, limit*5)
	rows, err := h.rows(ctx, `SELECT `+evCols+` FROM events WHERE `+where+` AND src_ip IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",")+`) ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		failErr(w, err)
		return
	}
	out := rows[:0]
	for _, row := range rows {
		ts, _ := row["ts"].(int64)
		if win.has(fmt.Sprint(row["src_ip"]), ts) {
			out = append(out, row)
			if len(out) >= limit {
				break
			}
		}
	}
	writeJSON(w, out)
}

func (h *Hive) attacker(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	ip := r.PathValue("ip")
	info, err := h.rows(ctx, `SELECT * FROM attackers WHERE ip = ?`, ip)
	if err != nil {
		failErr(w, err)
		return
	}
	if len(info) == 0 {
		httpErr(w, 404, "unbekannte IP")
		return
	}
	// Ports aus allen Ereignissen, nicht nur aus Verbindungsaufbauten: Live-Check 0.9.6 zeigte
	// die Angriffskarte „SSH und Telnet“, die Liste aber nur Port 23 (SSH-Sitzungen ohne eigenes
	// connect-Ereignis, etwa aus Cowrie nach einem Neustart). Gezählt werden Verbindungen, ersatzweise
	// Sitzungen, mindestens eins.
	// Die Ereignisse zuerst: Sie kommen direkt aus dem Index (src_ip, ts). Reicht die Zeit für den Rest
	// nicht, fehlt nur der, und die Seite sagt es.
	evs, err1 := h.rows(ctx, `SELECT `+evCols+` FROM events WHERE src_ip = ? ORDER BY ts DESC, id DESC LIMIT 300`, ip)
	ports, err2 := h.rows(ctx, `SELECT dst_port, service, MAX(SUM(type = 'connect'), COUNT(DISTINCT NULLIF(session, '')), 1) AS n
		FROM events WHERE src_ip = ? AND type != 'condensed' AND dst_port > 0 GROUP BY dst_port, service ORDER BY n DESC`, ip)
	// +type: sonst nimmt SQLite den Index nach Art und liest die Logins aller Angreifer
	creds, err3 := h.rows(ctx, `SELECT username, password, COUNT(*) AS n FROM events WHERE src_ip = ? AND +type='login' GROUP BY username, password ORDER BY n DESC LIMIT 50`, ip)
	ports, creds, condensed := h.mergeCondensed(ctx, ip, ports, creds) // Dauer-Brute-Force (bruteforce.go)
	out := map[string]any{"info": info[0], "ports": ports, "creds": creds, "events": evs, "condensed": condensed,
		"brute_limit": h.bruteLimit(), "brute_bans": h.bruteBansFor([]string{ip})}
	if err := errors.Join(err1, err2, err3); err != nil {
		log.Printf("Angreifer-Profil unvollständig: %v", err)
		out["partial"] = true
	}
	// Verlauf über alle Angriffe dieser IP (history.go); nur diese IP, über den Index
	from := time.Now().AddDate(0, 0, -max(h.retentionDays(), 1))
	if list, tr, err := h.loadAttacks(ctx, from, []string{ip}); err == nil {
		hs := buildHistory(list, tr)
		hs.uebersetzen(anfrageSprache(r))
		out["history"] = hs
		// „Befehle“ wie auf den Angriffskarten zählen: nur ausgeführte (einstufung.go). Der Zähler
		// der Tabelle attackers nimmt jedes command-Ereignis, auch Protokoll-Befehle und leere
		// Eingaben (Live-Check 0.9.6: 52 gegen „51 Befehle ausgeführt“). Nur wenn die Rohdaten die
		// ganze Geschichte der IP enthalten; sonst bleibt der Gesamtzähler.
		first, _ := info[0]["first_seen"].(int64)
		if !tr && first >= from.UnixMilli() {
			n := 0
			for _, a := range list {
				n += a.Counts["command"]
			}
			info[0]["commands_all"], info[0]["commands"] = info[0]["commands"], n
		}
	}
	if rel := h.relatedNow(ctx); rel != nil { // zusammengehörige IPs (related.go)
		if g, others := rel.related(ip); g != nil {
			out["group"], out["related"] = g, others
		}
	}
	writeJSON(w, out)
}

// recentSessions: die neuesten max Sitzungen mit Login, Befehl oder Download, vom jüngsten Ereignis
// rückwärts gelesen. Vorher wurden alle Sitzungen des Zeitraums zusammengefasst und danach auf max
// gekürzt; auf dem Pi reichte dafür bei einer Million Ereignissen die Frist nicht.
func (h *Hive) recentSessions(ctx context.Context, since time.Time, max int) ([]any, error) {
	rs, err := h.st.db.QueryContext(ctx, `SELECT session FROM events WHERE ts >= ? AND session != '' AND +type IN ('login','command','download') ORDER BY ts DESC`, since.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	seen := map[string]bool{}
	var out []any
	for rs.Next() && len(out) < max {
		var s string
		if err := rs.Scan(&s); err != nil {
			return nil, err
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, rs.Err()
}

func (h *Hive) sessionsList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, _ := rangeSince(r)
	if r.URL.Query().Get("range") == "all" {
		since = time.Now().AddDate(0, 0, -max(h.retentionDays(), 1))
	}
	// Gemeinsame Filter der Seite "Angriffe" (attackfilter.go); die Angriffe liefern auch Stufe und Art
	f := parseAttackFilter(r, "aq")
	attacks, err := h.matchingAttacks(ctx, r, f)
	if err != nil {
		failErr(w, err)
		return
	}
	bySess := sessionAttacks(attacks)
	limit := qInt(r, "limit", 200, 1000)
	scan := limit
	if f.active {
		scan = 5000
	}
	recent, err := h.recentSessions(ctx, since, scan)
	if err != nil {
		failErr(w, err)
		return
	}
	rows, err := h.rows(ctx, `SELECT session, MIN(ts) AS start, MAX(ts) AS last, MAX(src_ip) AS src_ip, MAX(service) AS service,
		MAX(dst_port) AS dst_port, MAX(country) AS country,
		SUM(type='login') AS logins, SUM(type='command') AS commands, SUM(type='download') AS downloads,
		MAX(CASE WHEN type='login' AND json_extract(data,'$.success') = 1 THEN 1 ELSE 0 END) AS success,
		MAX(tarpit) AS tarpit
		FROM events WHERE session != '' AND session IN (`+strings.TrimSuffix(strings.Repeat("?,", len(recent)), ",")+`)
		GROUP BY session ORDER BY last DESC`, recent...)
	if err != nil {
		failErr(w, err)
		return
	}
	out := rows[:0]
	var ids []any
	for _, row := range rows {
		id := fmt.Sprint(row["session"])
		start, _ := row["start"].(int64)
		a := bySess.find(id, fmt.Sprint(row["src_ip"]), start)
		if f.active && a == nil {
			continue
		}
		if a != nil {
			row["profile"], row["attack_stufe"], row["attack"] = a.Profile, a.Stufe, a.ID
		}
		out = append(out, row)
		ids = append(ids, id)
		if len(out) >= limit {
			break
		}
	}
	// Befehle je Sitzung (die ersten 8), damit die Liste zeigt, was getippt wurde
	if len(ids) > 0 {
		cmds := map[string][]string{}
		if rs, err := h.rows(ctx, `SELECT session, json_extract(data, '$.input') AS input FROM events WHERE +type = 'command' AND session != '' AND session IN (`+
			strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`) ORDER BY id`, ids...); err == nil {
			for _, c := range rs {
				id, in := fmt.Sprint(c["session"]), strings.TrimSpace(fmt.Sprint(c["input"]))
				if in != "" && in != "<nil>" && len(cmds[id]) < 8 {
					cmds[id] = append(cmds[id], clip(in, 200))
				}
			}
		}
		for _, row := range out {
			row["cmds"] = cmds[fmt.Sprint(row["session"])]
		}
	}
	writeJSON(w, out)
}

func (h *Hive) sessionDetail(w http.ResponseWriter, r *http.Request) {
	h.sendRows(w, r, `SELECT `+evCols+` FROM events WHERE session = ? AND session != '' ORDER BY id LIMIT 2000`, r.PathValue("id"))
}

func (h *Hive) tarpit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, dur := rangeSince(r)
	ms := since.UnixMilli()
	var total, count int64
	h.st.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(tarpit_ms),0) FROM hourly WHERE hour >= ?`, ms/3600000).Scan(&total)
	h.st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events INDEXED BY ev_tarpit WHERE type='disconnect' AND tarpit=1 AND ts >= ?`, ms).Scan(&count)
	longest, _ := h.rows(ctx, `SELECT ts, src_ip, service, dst_port, tarpit_ms, country FROM events INDEXED BY ev_tarpit
		WHERE type='disconnect' AND tarpit=1 AND ts >= ? ORDER BY tarpit_ms DESC LIMIT 15`, ms)
	byIP, _ := h.rows(ctx, `SELECT src_ip, MAX(country) AS country, MAX(as_org) AS as_org, MAX(service) AS service, SUM(tarpit_ms) AS tarpit_ms, COUNT(*) AS n FROM events INDEXED BY ev_tarpit
		WHERE type='disconnect' AND tarpit=1 AND ts >= ? GROUP BY src_ip ORDER BY tarpit_ms DESC LIMIT 15`, ms)
	byPort, _ := h.rows(ctx, `SELECT service, dst_port, SUM(tarpit_ms) AS tarpit_ms, COUNT(*) AS n FROM events INDEXED BY ev_tarpit
		WHERE type='disconnect' AND tarpit=1 AND ts >= ? GROUP BY service, dst_port ORDER BY tarpit_ms DESC`, ms)
	// Wer gerade festgehalten wird: Herkunft aus der Angreifer-Tabelle ergänzen
	held, complete := h.sensors.Held()
	if len(held) > 0 {
		ips, seen := []any{}, map[string]bool{}
		for _, x := range held {
			if ip := x["ip"].(string); !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
		info := map[string]map[string]any{}
		if rs, err := h.rows(ctx, `SELECT ip, country, country_name, city, asn, as_org FROM attackers WHERE ip IN (`+
			strings.TrimSuffix(strings.Repeat("?,", len(ips)), ",")+`)`, ips...); err == nil {
			for _, r := range rs {
				info[r["ip"].(string)] = r
			}
		}
		for _, x := range held {
			if r := info[x["ip"].(string)]; r != nil {
				for _, k := range []string{"country", "country_name", "city", "asn", "as_org"} {
					x[k] = r[k]
				}
			}
		}
	}
	if held == nil {
		held = []map[string]any{}
	}
	out := map[string]any{
		"held": held, "held_complete": complete,
		"total_ms": total, "connections": count, "active": h.sensors.ActiveTarpits(),
		"longest": longest, "by_ip": byIP, "by_port": byPort, "sensors": h.sensors.All(),
	}
	for k, v := range h.tarpitExtras(ctx, since, dur, byIP) { // Verlauf, Haltedauer, Zeitleiste (auswertung.go)
		out[k] = v
	}
	writeJSON(w, out)
}

// ---- Export ----

func (h *Hive) exportEvents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	// Schreib-Zeitgrenze (N7): Ein Client, der nichts abnimmt, hält Verbindung und Platz nicht ewig
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	wctx, wcancel := qctx(r)
	release, err := acquireHeavy(wctx)
	wcancel()
	if err != nil {
		httpErr(w, 503, err.Error())
		return
	}
	defer release()
	where, args := eventFilter(r)
	if r.URL.Query().Get("range") == "" && r.URL.Query().Get("q") == "" {
		where += " AND ts >= ?"
		args = append(args, time.Now().Add(-7*24*time.Hour).UnixMilli())
	}
	rs, err := h.st.db.QueryContext(ctx, `SELECT `+evCols+` FROM events WHERE `+where+` ORDER BY id LIMIT 200000`, args...)
	if err != nil {
		failErr(w, err)
		return
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	format := r.URL.Query().Get("format")
	stamp := hiveNow().Format("20060102-1504")
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	str := func(v any) string {
		switch t := v.(type) {
		case nil:
			return ""
		case []byte:
			return string(t)
		case int64:
			return strconv.FormatInt(t, 10)
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
		return fmt.Sprint(v)
	}
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="hivornet-events-`+stamp+`.csv"`)
		cw := csv.NewWriter(w)
		cw.Write(cols)
		for rs.Next() {
			rs.Scan(ptrs...)
			rec := make([]string, len(cols))
			for i, v := range vals {
				s := str(v)
				if cols[i] == "ts" {
					if ms, err := strconv.ParseInt(s, 10, 64); err == nil {
						s = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
					}
				}
				// Schutz gegen Formel-Injection beim Öffnen in Excel/LibreOffice
				if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
					s = "'" + s
				}
				rec[i] = s
			}
			cw.Write(rec)
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="hivornet-events-`+stamp+`.jsonl"`)
	enc := json.NewEncoder(w)
	for rs.Next() {
		rs.Scan(ptrs...)
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			if c == "data" {
				if s, ok := v.(string); ok && json.Valid([]byte(s)) {
					v = json.RawMessage(s)
				}
			}
			if c == "ts" {
				if ms, ok := v.(int64); ok {
					v = time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
				}
			}
			m[c] = v
		}
		enc.Encode(m)
	}
}

// blocklist liefert Angreifer-IPs als Textliste (eine pro Zeile), z. B. für Firewall-Regeln. Gleiche
// Schutzregeln wie die abonnierte Liste (feed.go): ohne UDP (Absender fälschbar), eigene und geschützte Adressen.
func (h *Hive) blocklist(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	since, _ := rangeSince(r)
	minEvents := qInt(r, "min", 1, 1000000)
	untrusted := h.untrustedSensors()
	list, _, err := h.loadAttacksSkip(ctx, since, nil, untrusted)
	if err != nil {
		failErr(w, err)
		return
	}
	events := map[string]int{}
	for _, a := range list {
		events[a.IP] += a.Events
	}
	c := h.feedConfig()
	c.MinStufe = 0
	ips := feedIPs(list, c, func(a *Attack) bool {
		return events[a.IP] < minEvents || !trustedAttack(a, untrusted) || h.neverBlock(a.IP)
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="hivornet-blocklist.txt"`)
	fmt.Fprintf(w, "# %s\n", trans(h.downloadSprache(r), "Hivornet Blockliste, %s, Zeitraum %s, mindestens %d Ereignisse", time.Now().Format(time.RFC3339), r.URL.Query().Get("range"), minEvents))
	for _, ip := range ips {
		io.WriteString(w, ip+"\n")
	}
}

// ---- Einstellungen ----

// Öffentliche Ports laut .env: Container-Port -> Variable
var publishedPorts = map[int]string{
	21: "PORT_FTP", 80: "PORT_HTTP", 443: "PORT_HTTPS", 2375: "PORT_DOCKER", 2222: "PORT_SSH_TARPIT",
	3306: "PORT_MYSQL", 6379: "PORT_REDIS", 5900: "PORT_RAW", 8080: "PORT_HTTP_ALT",
	25: "PORT_SMTP", 2323: "PORT_TELNET_ALT", 3389: "PORT_RDP", 5060: "PORT_SIP", 161: "PORT_SNMP", 53: "PORT_DNS",
	5555: "PORT_ADB", 1883: "PORT_MQTT", 5432: "PORT_POSTGRES", 9200: "PORT_ELASTIC", 11434: "PORT_OLLAMA", 6443: "PORT_K8S", 10250: "PORT_KUBELET",
	1080: "PORT_SOCKS", 3128: "PORT_PROXY", 110: "PORT_POP3", 143: "PORT_IMAP",
	1433: "PORT_MSSQL", 502: "PORT_MODBUS", 102: "PORT_S7",
	27017: "PORT_MONGODB", 7860: "PORT_LANGFLOW", 8188: "PORT_COMFYUI", 4000: "PORT_LITELLM", 5678: "PORT_N8N",
	123: "PORT_NTP", 1900: "PORT_SSDP", 11211: "PORT_MEMCACHED", 389: "PORT_CLDAP",
}

func (h *Hive) getSettings(w http.ResponseWriter, r *http.Request) {
	sensor := r.URL.Query().Get("sensor")
	cfg, own := h.SensorConfigFor(sensor)
	pub := map[string]any{}
	for p, envName := range publishedPorts {
		pub[strconv.Itoa(p)] = map[string]string{"env": envName, "host": os.Getenv(envName)}
	}
	// Ohne Docker (Raspberry-Pi-Image) lauscht der Honeypot direkt auf den echten Ports.
	direct := os.Getenv("HIVE_DIRECT_PORTS") == "1"
	var names []string
	for _, s := range h.sensors.All() {
		names = append(names, s.Sensor)
	}
	writeJSON(w, map[string]any{
		"sensor": sensor, "sensors": names, "own_config": own,
		"sensor_config": cfg, "retention_days": h.retentionDays(), "published": pub, "direct_ports": direct,
		"services": knownServices, "modes": knownModes, "max_tarpit_conns": maxTarpitConns,
		"default_ports": defaultPorts, "reserved_ports": reservedPorts(), "profiles": knownProfiles,
		"cowrie":        map[string]string{"ssh": os.Getenv("PORT_SSH"), "telnet": os.Getenv("PORT_TELNET")},
		"allowed_hosts": nonNil(h.uiAllowedHosts()), "allowed_hosts_env": nonNil(h.hosts.env),
		"db_limit": h.dbLimitInfo(),
	})
}

func (h *Hive) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Sensor        string        `json:"sensor"`
		SensorConfig  *SensorConfig `json:"sensor_config"`
		ResetOwn      bool          `json:"reset_own"`
		RetentionDays int           `json:"retention_days"`
		AllowedHosts  *[]string     `json:"allowed_hosts"`
		DBLimitMB     *int64        `json:"db_limit_mb"` // 0 = Vorgabe (dblimit.go)
		DBAutoGrow    *bool         `json:"db_autogrow"`
	}
	if err := readJSON(w, r, &req); err != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	req.Sensor = clip(req.Sensor, 64)
	if req.AllowedHosts != nil {
		hosts, err := normalizeHosts(*req.AllowedHosts)
		if err != nil {
			httpErr(w, 400, err.Error())
			return
		}
		h.st.SetKV(kvAllowedHosts, strings.Join(hosts, "\n"))
		h.reloadHosts()
		writeJSON(w, map[string]any{"ok": true, "allowed_hosts": nonNil(hosts)})
		return
	}
	if req.DBLimitMB != nil || req.DBAutoGrow != nil {
		in, err := h.setDBLimit(req.DBLimitMB, req.DBAutoGrow)
		if err != nil {
			httpErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true, "db_limit": in})
		return
	}
	switch {
	case req.ResetOwn && req.Sensor != "":
		h.st.DelKV(configKey(req.Sensor))
	case req.SensorConfig != nil:
		if err := req.SensorConfig.Validate(); err != nil {
			httpErr(w, 400, err.Error())
			return
		}
		// Hostname nur prüfen, wenn er sich ändert: ein älterer, ungültiger Name soll das
		// Speichern der Ports nicht blockieren (die UI weist dort auf ihn hin).
		var old struct {
			Hostname string `json:"hostname"`
		}
		if raw, _ := h.SensorConfigFor(req.Sensor); raw != nil {
			json.Unmarshal(raw, &old)
		}
		if req.SensorConfig.Hostname != old.Hostname {
			if err := hostnameError(req.SensorConfig.Hostname); err != nil {
				httpErr(w, 400, err.Error())
				return
			}
		}
		b, _ := json.Marshal(req.SensorConfig)
		h.st.SetKV(configKey(req.Sensor), string(b))
	}
	if req.RetentionDays != 0 {
		if req.RetentionDays < 1 || req.RetentionDays > 3650 {
			httpErr(w, 400, "Aufbewahrung muss zwischen 1 und 3650 Tagen liegen")
			return
		}
		h.st.SetKV("retention_days", strconv.Itoa(req.RetentionDays))
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (h *Hive) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Current, New string }
	if readJSON(w, r, &req) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	user, ip := h.auth.User(r), clientIP(r)
	// Konten ohne Passwort (über OIDC angelegt) bekommen hier keins: Ein altes Passwort gibt es
	// nicht, und ein Setzen ohne Prüfung machte aus einer gestohlenen Sitzung einen dauerhaften
	// Zugang am Anbieter vorbei.
	if _, hasPW := h.userOIDC(user); !hasPW {
		httpErr(w, 400, "Dieses Konto hat kein Passwort, die Anmeldung läuft über SSO. Ein Passwort lässt sich hier nicht setzen.")
		return
	}
	if !h.auth.attempt(ip) { // N4 des dritten Audits: gleiche Drossel wie beim Login
		httpErr(w, 429, "zu viele Fehlversuche, bitte 15 Minuten warten")
		return
	}
	if len(req.Current) > maxPasswordLen || !h.auth.Check(user, req.Current) {
		httpErr(w, 403, "aktuelles Passwort ist falsch")
		return
	}
	h.auth.success(ip)
	if err := h.auth.SetPassword(user, req.New); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	h.auth.DropOtherSessions(r)
	writeJSON(w, map[string]bool{"ok": true})
}

// ---- System, Warnungen, Metriken ----

type warning struct {
	Level string `json:"level"` // warn | critical
	Text  string `json:"text"`
	satz  satz   // für die Ausgabe in anderen Sprachen (i18n.go)
}

func neueWarnung(level string, s satz) warning { return warning{level, s.String(), s} }

// warningsIn: Warnungen mit übersetztem Text.
func (h *Hive) warningsIn(lang string) []warning {
	out := h.warnings()
	for i := range out {
		out[i].Text = out[i].satz.in(lang)
	}
	return out
}

func (h *Hive) warnings() []warning {
	var out []warning
	add := func(level, f string, a ...any) { out = append(out, neueWarnung(level, satz{f, a})) }
	sensors := h.sensors.All()
	if len(sensors) == 0 && time.Since(h.started) > 2*time.Minute {
		add("critical", N("Kein Sensor hat sich gemeldet. Läuft der Honeypot-Container?"))
	}
	for _, s := range sensors {
		if time.Since(s.Seen) > 2*time.Minute {
			add("critical", N("Sensor %s meldet sich seit %s nicht mehr."), s.Sensor, time.Since(s.Seen).Round(time.Minute))
		}
		if s.Egress == "offen" {
			add("critical", N("Sensor %s kann ins Internet verbinden: Die Netzsperre fehlt (tools/firewall.sh, siehe README)."), s.Sensor)
		}
		if s.ProxiedConns > 0 {
			add("warn", N("Sensor %s: %d Verbindungen kamen scheinbar aus dem eigenen Docker-Netz. Vermutlich gehen die echten Angreifer-IPs verloren (Userland-Proxy, siehe README)."), s.Sensor, s.ProxiedConns)
		}
		if s.EventsDropped > 0 {
			add("warn", N("Sensor %s hat %d Ereignisse verworfen (Warteschlange voll oder vom Hive abgelehnt)."), s.Sensor, s.EventsDropped)
		}
		out = append(out, listenerWarnings(s)...)
	}
	out = append(out, h.silentWarnings(time.Now())...)
	if n := h.writer.dropped.Load(); n > 0 {
		add("critical", N("Der Hive konnte %d Ereignisse nicht speichern: %s"), n, h.writer.lastErr.Load())
	}
	if p := h.retention().Pressure; p != "" {
		add("warn", N("Speicher knapp (%s): älteste Ereignisse wurden vorzeitig gelöscht."), fertig(p))
	}
	out = append(out, h.dbWarnings()...)
	if free := diskFree(h.dbPath); free >= 0 && free < 1<<30 {
		add("warn", N("Nur noch %d MB frei auf dem Datenträger."), free>>20)
	}
	if t := piNetStatus().mgmtWarning(); t != "" {
		add("critical", "%s", fertig(t))
	}
	if st, _ := h.geo.Status(); strings.HasPrefix(st, "Download fehlgeschlagen") {
		add("warn", N("GeoIP: %s"), fertig(st))
	}
	if h.cowrie != nil {
		found, last := h.cowrieLast()
		ci := cowrieInstallStatus()
		if ci.outdated() && ci.State == "failed" {
			grund := ci.reasonText()
			if grund == "" {
				grund = N("Einzelheiten auf der Seite Protokolle")
			}
			add("warn", N("Cowrie konnte nicht auf Version %s aktualisiert werden: %s. Version %s läuft weiter, der Pi versucht es stündlich erneut."), ci.Target, fertig(grund), ci.Installed)
		}
		switch {
		case found, ci.outdated() && ci.State == "failed":
		case ci != nil && ci.State == "running":
			add("warn", N("Cowrie wird gerade installiert: %s (seit %d Min.). Auf dem Raspberry Pi dauert das 10 bis 20 Minuten."), ci.Text, int(time.Since(ci.Since).Minutes()))
		case ci != nil && ci.State == "failed":
			add("warn", N("Cowrie-Installation gescheitert: %s"), ci.Text)
		case time.Since(h.started) < 2*time.Minute:
		case ci != nil && ci.State == "ok":
			add("warn", N("Cowrie ist installiert, schreibt aber kein Log. Den Grund zeigt die Seite Protokolle (Quelle Cowrie)."))
		case logsEnabled():
			add("warn", N("Cowrie-Log nicht gefunden. Cowrie wird nach dem ersten Start mit Internet installiert; den Stand zeigt die Seite Protokolle."))
		default:
			add("warn", N("Cowrie-Log nicht gefunden. Läuft der Cowrie-Container (COMPOSE_PROFILES=cowrie)?"))
		}
		if found && !last.IsZero() && time.Since(last) > 48*time.Hour {
			add("warn", N("Seit %s kein Cowrie-Ereignis. Ist Port 22 im Router weitergeleitet?"), time.Since(last).Round(time.Hour))
		}
		out = append(out, h.probe.warnings()...)
		if logsEnabled() && cowrieAcceptsAll(cowrieCfgPath) && !h.cowrieAllChosen() {
			add("warn", N("Cowrie nimmt jede SSH- und Telnet-Anmeldung schon beim ersten Versuch an; geübte Bots erkennen daran den Honeypot. Umstellen unter Einstellungen → SSH und Telnet (Cowrie)."))
		}
	}
	return out
}

// cowrieCfgPath: Cowrie-Einstellungen auf dem Raspberry Pi (Docker setzt sie über Umgebungsvariablen).
var cowrieCfgPath = env("HIVE_COWRIE_CFG", "/etc/hivornet/cowrie.cfg")

// cowrieAcceptsAll: Die Datei existiert, legt aber keine Anmelderegel fest. Dann gilt Cowries
// mitgelieferte Benutzerliste, die jede Kombination sofort annimmt.
func cowrieAcceptsAll(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "auth_class") && !strings.HasPrefix(l, "auth_class_") {
			return false
		}
	}
	return true
}

func (h *Hive) system(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := qctx(r)
	defer cancel()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	file, used := h.st.Size()
	dl := h.dbLimitInfo()
	var evMax, evMin sql.NullInt64
	// Zwei Unterabfragen: Für MIN und MAX zusammen liest SQLite die ganze Tabelle.
	h.st.db.QueryRowContext(ctx, `SELECT (SELECT MIN(id) FROM events), (SELECT MAX(id) FROM events)`).Scan(&evMin, &evMax)
	var attackers int64
	h.st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attackers`).Scan(&attackers)
	geoStatus, geoUpdated := h.geo.Status()
	cow := map[string]any{"enabled": h.cowrie != nil}
	if h.cowrie != nil {
		found, last := h.cowrieLast()
		cow["found"], cow["last_event"] = found, last
		cow["volumes"] = h.cowrieVolumes()
		ci := cowrieInstallStatus()
		cow["install"] = ci
		if t := ci.reasonText(); t != "" {
			cow["install_reason"] = S(t).in(anfrageSprache(r))
		}
		cow["ports"] = h.probe.Results()
	}
	evStored := int64(0)
	if evMax.Valid {
		evStored = evMax.Int64 - evMin.Int64 + 1
	}
	writeJSON(w, map[string]any{
		"warnings": h.warningsIn(anfrageSprache(r)),
		"hive": map[string]any{
			"version": version, "uptime_s": int64(time.Since(h.started).Seconds()), "mem_bytes": ms.Sys,
			"goroutines": runtime.NumGoroutine(), "db_bytes": file, "db_used_bytes": used, "disk_free": diskFree(h.dbPath),
			"events_stored": evStored, "attackers": attackers, "queue": h.writer.QueueLen(), "retention_days": h.retentionDays(),
			"max_db_bytes": dl.Limit, "db_limit": dl, "written": h.writer.written.Load(), "dropped": h.writer.dropped.Load(),
			"duplicates": h.writer.dupes.Load(), "retention": h.retention(), "snapshot": h.snap.status(),
		},
		"geoip":   map[string]any{"status": geoStatus, "updated": geoUpdated},
		"notify":  h.notifier.Status(),
		"update":  h.updateStatus(),
		"cowrie":  cow,
		"network": piNetStatus(),
		"sensors": h.sensors.All(),
	})
}

// metrics liefert Kennzahlen im Prometheus-Textformat (nur mit HIVE_METRICS_TOKEN).
func (h *Hive) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	ctx, cancel := qctx(r)
	defer cancel()
	p := func(name, help, typ string, v any, labels string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s%s %v\n", name, help, name, typ, name, labels, v)
	}
	rs, _ := h.rows(ctx, `SELECT type, SUM(cnt) AS n FROM hourly GROUP BY type ORDER BY type`)
	fmt.Fprintf(w, "# HELP hivornet_events_total Gespeicherte Ereignisse nach Typ\n# TYPE hivornet_events_total counter\n")
	for _, row := range rs {
		fmt.Fprintf(w, "hivornet_events_total{type=%q} %v\n", row["type"], row["n"])
	}
	file, used := h.st.Size()
	p("hivornet_db_file_bytes", "Größe der Datenbankdateien", "gauge", file, "")
	p("hivornet_db_used_bytes", "Belegter Platz in der Datenbank", "gauge", used, "")
	p("hivornet_disk_free_bytes", "Freier Speicher", "gauge", diskFree(h.dbPath), "")
	p("hivornet_events_dropped_total", "Vom Hive verworfene Ereignisse", "counter", h.writer.dropped.Load(), "")
	p("hivornet_events_written_total", "Seit Start geschriebene Ereignisse", "counter", h.writer.written.Load(), "")
	p("hivornet_tarpits_active", "Gerade festgehaltene Verbindungen", "gauge", h.sensors.ActiveTarpits(), "")
	p("hivornet_warnings", "Anzahl aktueller Warnungen", "gauge", len(h.warnings()), "")
	fmt.Fprintf(w, "# HELP hivornet_sensor_last_seen_seconds Sekunden seit dem letzten Lebenszeichen\n# TYPE hivornet_sensor_last_seen_seconds gauge\n")
	for _, s := range h.sensors.All() {
		fmt.Fprintf(w, "hivornet_sensor_last_seen_seconds{sensor=%q} %d\n", s.Sensor, int64(time.Since(s.Seen).Seconds()))
	}
}

func (h *Hive) retentionDays() int {
	if v, ok := h.st.GetKV("retention_days"); ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return h.defaultRetention
}

func (h *Hive) policy() RetentionPolicy {
	return RetentionPolicy{Days: h.retentionDays(), MaxDBBytes: h.dbLimit(), MinFreeBytes: h.minFreeBytes}
}

// cowrieVolumes zählt den Platz in den Cowrie-Volumes (zwischengespeichert, alle 10 Minuten neu).
func (h *Hive) cowrieVolumes() map[string]int64 {
	h.volMu.Lock()
	defer h.volMu.Unlock()
	if time.Since(h.volAt) < 10*time.Minute && h.vol != nil {
		return h.vol
	}
	h.vol = map[string]int64{}
	for name, dir := range map[string]string{"log": h.cowrieLogDir, "lib": h.cowrieLibDir} {
		if dir != "" {
			h.vol[name] = dirSize(dir, 200000)
		}
	}
	h.volAt = time.Now()
	return h.vol
}
