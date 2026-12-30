package main

// Gestohlene Köder: Der Web-Honeypot gibt unter /.env, /backup/ usw. Dateien mit Zugangsdaten
// heraus, jede mit eigener Kennung (honeypot/lures_loot.go, lootcode.go). Hier entsteht daraus die
// Spur: wer die Datei wann geholt hat (Diebstahl) und wer die Daten darin wann an welchem Dienst
// ausprobiert hat (Benutzung), auch Wochen später und von einer anderen Adresse.
//
// Der Writer lässt jedes Ereignis einmal durch annotate laufen. Findet sich darin ein Wert mit der
// Kennung eines bekannten Diebstahls, bekommt es data.bait_ref; baitUsed (bait.go) erkennt es daran.
// Kennungen ohne bekannten Diebstahl zählen nicht: Der Prüfwert in den kurzen Codes hat nur 24 Bit,
// ein Zufallstreffer in Angreifertext wäre sonst irgendwann dabei.

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	lootMaxThefts = 20000 // darüber fallen die ältesten unbenutzten weg
	lootMaxUses   = 20000
	lootUsesPerID = 50                   // Adresse und Dienst je Diebstahl; danach bringt ein weiterer nichts Neues
	lootKeep      = 365 * 24 * time.Hour // unbenutzte Diebstähle; benutzte bleiben
)

type lootTheft struct {
	TS      time.Time
	IP      string
	File    string
	SSH     string // öffentlicher Schlüssel (Base64), nur bei File "ssh"
	Country string
}

type lootTracker struct {
	mu   sync.RWMutex
	m    map[string]lootTheft       // Kennung (8 Hexzeichen)
	ssh  map[string]string          // öffentlicher Schlüssel → Kennung
	uses map[string]map[string]bool // Kennung → IP und Dienst: schon gemeldet
}

// lootFileName: Dateiname für Meldungen (technisch, wird nicht übersetzt).
func lootFileName(f string) string {
	return map[string]string{"env": ".env", "php": "config.php", "git": ".git/config", "aws": ".aws/credentials", "ssh": "id_ed25519", "compose": "docker-compose.yml", "backup": "Backup"}[f]
}

var lootIDRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

// Dateiarten, die der Honeypot meldet (lootKind); alles andere wird "env".
var lootFiles = map[string]bool{"env": true, "php": true, "git": true, "aws": true, "ssh": true, "compose": true, "backup": true}

func newLootTracker(db *sql.DB) (*lootTracker, error) {
	t := &lootTracker{m: map[string]lootTheft{}, ssh: map[string]string{}, uses: map[string]map[string]bool{}}
	rows, err := db.Query(`SELECT id, ts, ip, file, country FROM loot_thefts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var ts int64
		var x lootTheft
		if err := rows.Scan(&id, &ts, &x.IP, &x.File, &x.Country); err != nil {
			return nil, err
		}
		x.TS = time.UnixMilli(ts)
		t.add(id, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ur, err := db.Query(`SELECT id, ip, service FROM loot_uses`)
	if err != nil {
		return nil, err
	}
	defer ur.Close()
	for ur.Next() {
		var id, ip, svc string
		if err := ur.Scan(&id, &ip, &svc); err != nil {
			return nil, err
		}
		t.use(id, ip+" "+svc)
	}
	return t, ur.Err()
}

// use merkt sich eine Benutzung; neu = noch nicht gemeldet. Aufrufer hält die Sperre oder ist allein.
func (t *lootTracker) use(id, key string) bool {
	m := t.uses[id]
	if m[key] || len(m) >= lootUsesPerID {
		return false
	}
	if m == nil {
		m = map[string]bool{}
		t.uses[id] = m
	}
	m[key] = true
	return true
}

// add merkt sich einen Diebstahl (Aufrufer hält die Sperre oder ist allein).
func (t *lootTracker) add(id string, x lootTheft) {
	if x.File == "ssh" {
		if b, err := hex.DecodeString(id); err == nil && len(b) == 4 {
			x.SSH = base64.StdEncoding.EncodeToString(lootSSHPublic(lootSSHKey(lootID(b))))
			t.ssh[x.SSH] = id
		}
	}
	t.m[id] = x
}

func (t *lootTracker) theft(id string) (lootTheft, bool) {
	if t == nil {
		return lootTheft{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	x, ok := t.m[id]
	return x, ok
}

// sshRef: Kennung zu einem angebotenen SSH-Schlüssel ("" = keiner von uns).
func (t *lootTracker) sshRef(key string) string {
	if t == nil {
		return ""
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, f := range strings.Fields(key) {
		if id := t.ssh[f]; id != "" {
			return id
		}
	}
	return ""
}

func (t *lootTracker) forget(ids []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range ids {
		delete(t.ssh, t.m[id].SSH)
		delete(t.m, id)
		delete(t.uses, id)
	}
}

// baitRefKey: So steht die Kennung im JSON. In Angreifertext käme sie nur mit maskierten
// Anführungszeichen vor.
const baitRefKey = `"bait_ref":"`

func baitRef(e *Event) string {
	_, rest, ok := strings.Cut(string(e.Data), baitRefKey)
	if !ok || len(rest) < 9 || rest[8] != '"' || !lootIDRe.MatchString(rest[:8]) {
		return ""
	}
	return rest[:8]
}

// lootText: der Teil eines Ereignisses, in dem gestohlene Werte stehen können.
func lootText(e *Event) string {
	switch e.Type {
	case "login":
		return e.Username + " " + e.Password + " " + string(e.Data)
	case "request", "command", "payload":
		return string(e.Data)
	}
	return ""
}

// annotate trägt neue Diebstähle ein und markiert Ereignisse, die gestohlene Daten benutzen.
func (t *lootTracker) annotate(batch []*Event) {
	if t == nil {
		return
	}
	for _, e := range batch {
		if e.Type == "request" && (e.Service == "http" || e.Service == "https") {
			if id := dataString(e.Data, "bait_id"); lootIDRe.MatchString(id) {
				t.mu.Lock()
				if _, ok := t.m[id]; !ok && len(t.m) < 2*lootMaxThefts {
					f := dataString(e.Data, "bait_file")
					if !lootFiles[f] {
						f = "env"
					}
					t.add(id, lootTheft{TS: e.TS, IP: e.SrcIP, File: f, Country: e.Country})
				}
				t.mu.Unlock()
			}
		}
		if udpServices[e.Service] { // Absender fälschbar: Wer benutzt hat, stünde nicht fest
			continue
		}
		ref := baitRef(e)
		if ref == "" {
			text := lootText(e)
			if text == "" {
				continue
			}
			for _, id := range lootFindAll(text) {
				if _, ok := t.theft(id.String()); ok {
					ref = id.String()
					break
				}
			}
			if ref == "" {
				continue
			}
			e.Data = addJSONField(e.Data, "bait_ref", ref)
		} else if _, ok := t.theft(ref); !ok {
			continue
		}
		t.mu.Lock()
		e.baitNew = t.use(ref, e.SrcIP+" "+e.Service)
		t.mu.Unlock()
	}
}

// addJSONField setzt ein Textfeld an den Anfang eines JSON-Objekts.
func addJSONField(data json.RawMessage, key, val string) json.RawMessage {
	field := strconv.Quote(key) + ":" + strconv.Quote(val)
	s := strings.TrimSpace(string(data))
	if len(s) < 2 || s[0] != '{' {
		return json.RawMessage("{" + field + "}")
	}
	if strings.TrimSpace(s[1:len(s)-1]) == "" {
		return json.RawMessage("{" + field + "}")
	}
	return json.RawMessage("{" + field + "," + s[1:])
}

// lootWhat: Womit die Daten benutzt wurden, für die Anzeige.
func lootWhat(e *Event) string {
	switch {
	case dataString(e.Data, "lure") == "loot":
		return "admin"
	case dataBool(e.Data, "ssh_key"):
		return "ssh_key"
	case e.Type == "login":
		return "login"
	}
	return "request"
}

// record schreibt Diebstahl und Benutzung in die Datenbank (im selben Schreibvorgang wie das Ereignis).
func (t *lootTracker) record(tx *sql.Tx, e *Event) error {
	if t == nil {
		return nil
	}
	ms := e.TS.UnixMilli()
	if e.Type == "request" {
		if id := dataString(e.Data, "bait_id"); lootIDRe.MatchString(id) {
			if x, ok := t.theft(id); ok {
				if _, err := tx.Exec(`INSERT INTO loot_thefts(id,ts,last,n,ip,country,as_org,sensor,port,path,file,user_agent) VALUES(?,?,?,1,?,?,?,?,?,?,?,?)
					ON CONFLICT(id) DO UPDATE SET n=n+1, last=max(last,excluded.last)`, id, ms, ms, e.SrcIP, e.Country, clip(e.ASOrg, 120), e.Sensor, e.DstPort,
					clip(dataString(e.Data, "path"), 256), x.File, clip(dataString(e.Data, "user_agent"), 256)); err != nil {
					return err
				}
			}
		}
	}
	ref := baitRef(e)
	if ref == "" {
		return nil
	}
	if _, ok := t.theft(ref); !ok {
		return nil
	}
	t.mu.RLock()
	known := t.uses[ref][e.SrcIP+" "+e.Service]
	t.mu.RUnlock()
	if !known { // über der Grenze je Diebstahl
		return nil
	}
	_, err := tx.Exec(`INSERT INTO loot_uses(id,ip,service,port,what,first,last,n,country,as_org) VALUES(?,?,?,?,?,?,?,1,?,?)
		ON CONFLICT(id,ip,service) DO UPDATE SET n=n+1, last=max(last,excluded.last), what=CASE WHEN what='admin' OR excluded.what='request' THEN what ELSE excluded.what END`,
		ref, e.SrcIP, e.Service, e.DstPort, lootWhat(e), ms, ms, e.Country, clip(e.ASOrg, 120))
	return err
}

// prune: alte, nie benutzte Diebstähle löschen. Über der Grenze verliert zuerst die Adresse mit den
// meisten Einträgen ihre ältesten; sonst könnte eine einzelne die Spuren aller anderen verdrängen.
func (t *lootTracker) prune(db *sql.DB, now time.Time) {
	if t == nil {
		return
	}
	var ids []string
	collect := func(q string, args ...any) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
	}
	collect(`SELECT id FROM loot_thefts WHERE ts < ? AND id NOT IN (SELECT id FROM loot_uses)`, now.Add(-lootKeep).UnixMilli())
	collect(`SELECT id FROM (SELECT id, ts, ROW_NUMBER() OVER (PARTITION BY ip ORDER BY ts DESC) AS r FROM loot_thefts)
		ORDER BY r, ts DESC LIMIT -1 OFFSET ?`, lootMaxThefts)
	if len(ids) > 0 {
		tx, err := db.Begin()
		if err != nil {
			return
		}
		defer tx.Rollback()
		for _, id := range ids {
			if _, err := tx.Exec(`DELETE FROM loot_uses WHERE id = ?`, id); err != nil {
				return
			}
			if _, err := tx.Exec(`DELETE FROM loot_thefts WHERE id = ?`, id); err != nil {
				return
			}
		}
		if tx.Commit() != nil {
			return
		}
		t.forget(ids)
	}
	db.Exec(`DELETE FROM loot_uses WHERE rowid IN (SELECT rowid FROM (SELECT rowid, last, ROW_NUMBER() OVER (PARTITION BY ip ORDER BY last DESC) AS r FROM loot_uses)
		ORDER BY r, last DESC LIMIT -1 OFFSET ?)`, lootMaxUses)
}

// ---- Abfrage für die Seite „Gestohlene Köder“ ----

type lootUseView struct {
	IP      string    `json:"ip"`
	Country string    `json:"country,omitempty"`
	ASOrg   string    `json:"as_org,omitempty"`
	Service string    `json:"service"`
	Port    int       `json:"port"`
	What    string    `json:"what"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	N       int       `json:"n"`
	Same    bool      `json:"same"` // dieselbe Adresse wie beim Diebstahl
}

type lootView struct {
	ID        string        `json:"id"`
	TS        time.Time     `json:"ts"`
	Last      time.Time     `json:"last"`
	N         int           `json:"n"`
	IP        string        `json:"ip"`
	Country   string        `json:"country,omitempty"`
	ASOrg     string        `json:"as_org,omitempty"`
	Sensor    string        `json:"sensor"`
	Port      int           `json:"port"`
	Path      string        `json:"path"`
	File      string        `json:"file"`
	UserAgent string        `json:"user_agent,omitempty"`
	Own       bool          `json:"own,omitempty"`
	Uses      []lootUseView `json:"uses"`
}

const lootPage = 100

func (h *Hive) lootAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	onlyUsed := q.Get("used") == "1"
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	if before <= 0 {
		before = 1 << 62
	}
	out := struct {
		Thefts  int            `json:"thefts"`
		Used    int            `json:"used"`
		IPs     int            `json:"ips"`
		OtherIP int            `json:"other_ip"` // von einer anderen Adresse benutzt als gestohlen
		Files   map[string]int `json:"files"`
		Items   []*lootView    `json:"items"`
		More    bool           `json:"more"`
	}{Files: map[string]int{}, Items: []*lootView{}}
	db := h.st.db
	fail := func(err error) { httpErr(w, 500, err.Error()) }
	if err := db.QueryRowContext(r.Context(), `SELECT COUNT(*), COUNT(DISTINCT ip), (SELECT COUNT(DISTINCT id) FROM loot_uses),
		0 FROM loot_thefts`).Scan(&out.Thefts, &out.IPs, &out.Used, &out.OtherIP); err != nil {
		fail(err)
		return
	}
	// Vergleich in Go statt in SQL: Ein IPv6-Anschluss wechselt seine Adresse innerhalb des /64
	or, err := db.QueryContext(r.Context(), `SELECT u.id, u.ip, t.ip FROM loot_uses u JOIN loot_thefts t ON t.id = u.id WHERE u.ip != t.ip`)
	if err != nil {
		fail(err)
		return
	}
	other := map[string]bool{}
	for or.Next() {
		var id, a, b string
		if or.Scan(&id, &a, &b) == nil && failKey(a) != failKey(b) {
			other[id] = true
		}
	}
	or.Close()
	out.OtherIP = len(other)
	fr, err := db.QueryContext(r.Context(), `SELECT file, COUNT(*) FROM loot_thefts GROUP BY file`)
	if err != nil {
		fail(err)
		return
	}
	for fr.Next() {
		var f string
		var n int
		if fr.Scan(&f, &n) == nil {
			out.Files[f] = n
		}
	}
	fr.Close()
	where := ""
	if onlyUsed {
		where = " AND id IN (SELECT id FROM loot_uses)"
	}
	rows, err := db.QueryContext(r.Context(), `SELECT id,ts,last,n,ip,country,as_org,sensor,port,path,file,user_agent FROM loot_thefts WHERE ts < ?`+where+` ORDER BY ts DESC LIMIT ?`, before, lootPage+1)
	if err != nil {
		fail(err)
		return
	}
	byID := map[string]*lootView{}
	for rows.Next() {
		v := &lootView{Uses: []lootUseView{}}
		var ts, last int64
		if err := rows.Scan(&v.ID, &ts, &last, &v.N, &v.IP, &v.Country, &v.ASOrg, &v.Sensor, &v.Port, &v.Path, &v.File, &v.UserAgent); err != nil {
			rows.Close()
			fail(err)
			return
		}
		if len(out.Items) == lootPage {
			out.More = true
			break
		}
		v.TS, v.Last, v.Own = time.UnixMilli(ts), time.UnixMilli(last), isOwnIP(v.IP)
		byID[v.ID] = v
		out.Items = append(out.Items, v)
	}
	rows.Close()
	for _, v := range out.Items {
		ur, err := db.QueryContext(r.Context(), `SELECT ip,country,as_org,service,port,what,first,last,n FROM loot_uses WHERE id = ? ORDER BY first LIMIT 50`, v.ID)
		if err != nil {
			fail(err)
			return
		}
		for ur.Next() {
			var u lootUseView
			var first, last int64
			if ur.Scan(&u.IP, &u.Country, &u.ASOrg, &u.Service, &u.Port, &u.What, &first, &last, &u.N) == nil {
				u.First, u.Last, u.Same = time.UnixMilli(first), time.UnixMilli(last), failKey(u.IP) == failKey(v.IP)
				v.Uses = append(v.Uses, u)
			}
		}
		ur.Close()
	}
	writeJSON(w, out)
}
