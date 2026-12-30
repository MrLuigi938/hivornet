package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func theftEv(id lootID, ip, path, file string, ts time.Time) *Event {
	e := evAt(ts, "request", "http", ip, 80, map[string]any{"method": "GET", "path": path, "user_agent": "scan/1", "lure": "loot", "bait_id": id.String(), "bait_file": file})
	e.Sensor = "s1"
	return e
}

func lootHive(t *testing.T) (*Hive, *Writer, *[]*Event) {
	t.Helper()
	setLootSecret("test-token")
	t.Cleanup(func() { lootSecret.Store(nil) })
	h := testHive(t)
	var pub []*Event
	w, err := NewWriter(h.st, func(e *Event) { pub = append(pub, e) })
	if err != nil {
		t.Fatal(err)
	}
	if w.loot, err = newLootTracker(h.st.db); err != nil {
		t.Fatal(err)
	}
	return h, w, &pub
}

type lootReply struct {
	Thefts, Used, IPs int
	OtherIP           int `json:"other_ip"`
	Items             []lootView
	More              bool
}

func lootGet(t *testing.T, h *Hive, q string) lootReply {
	t.Helper()
	rec := httptest.NewRecorder()
	h.lootAPI(rec, httptest.NewRequest("GET", "/api/koeder"+q, nil))
	var r lootReply
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &r) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return r
}

// Vom Diebstahl bis zur Benutzung von einer anderen Adresse, in jeder Form, in der die Daten auftauchen können.
func TestLootTrace(t *testing.T) {
	h, w, pub := lootHive(t)
	id, other := lootID{1, 2, 3, 4}, lootID{9, 9, 9, 9}
	t0 := time.Now().Add(-48 * time.Hour).Truncate(time.Millisecond)
	w.flush([]*Event{theftEv(id, "192.0.2.10", "/.env", "env", t0), theftEv(other, "192.0.2.11", "/backup/x.sql", "backup", t0)})
	w.flush([]*Event{theftEv(id, "192.0.2.10", "/.env", "env", t0.Add(time.Minute))}) // noch einmal dieselbe Datei

	now := t0.Add(40 * time.Hour)
	login := func(svc, ip, user, pass string) *Event {
		e := evAt(now, "login", svc, ip, 3306, map[string]any{"accepted": false})
		e.Username, e.Password = user, pass
		return e
	}
	uses := []*Event{
		login("mysql", "198.51.100.1", "app_"+lootCode(id, lootUser), ""),                  // nur der Benutzername ist lesbar
		login("redis", "198.51.100.2", "default", strings.ToUpper(lootCode(id, lootPass))), // Schreibweise egal
		login("mysql", "198.51.100.1", "app_"+lootCode(id, lootUser), "x"),                 // Wiederholung
		evAt(now, "request", "http", "198.51.100.3", 80, map[string]any{"path": "/api", "headers": "Authorization: Bearer sk_" + "live_51xx" + lootCode(id, lootKey)}),
		evAt(now, "command", "redis", "198.51.100.4", 6379, map[string]any{"input": "SET k " + lootHex(id, lootWallet)}),
		evAt(now, "command", "http", "192.0.2.10", 80, map[string]any{"input": "admin GET /", "lure": "loot", "bait_ref": id.String()}),
	}
	w.flush(uses)
	for i, e := range uses {
		if baitRef(e) != id.String() || !baitUsed(e) || e.baitNew != (i != 2) {
			t.Errorf("Ereignis %d: ref %q neu %v", i, baitRef(e), e.baitNew)
		}
		if !json.Valid(e.Data) {
			t.Errorf("Ereignis %d: ungültiges JSON %s", i, e.Data)
		}
	}
	// nichts davon: fremde Texte, gültiger Code ohne bekannten Diebstahl, nachgemachte Kennung im Angreifertext
	none := []*Event{
		login("mysql", "198.51.100.9", "root", "abcdefghijkl"),
		login("mysql", "198.51.100.9", "app_"+lootCode(lootID{7, 7, 7, 7}, lootUser), ""),
		evAt(now, "command", "ssh", "198.51.100.9", 22, map[string]any{"input": `{"bait_ref":"` + id.String() + `"}`}),
	}
	w.flush(none)
	for i, e := range none {
		if baitRef(e) != "" || e.baitNew {
			t.Errorf("fälschlich erkannt: %d %s", i, e.Data)
		}
	}
	if len(*pub) != 3+len(uses)+len(none) {
		t.Fatalf("%d Ereignisse veröffentlicht", len(*pub))
	}
	r := lootGet(t, h, "")
	if r.Thefts != 2 || r.Used != 1 || r.IPs != 2 || r.OtherIP != 1 || len(r.Items) != 2 {
		t.Fatalf("Übersicht: %+v", r)
	}
	r = lootGet(t, h, "?used=1")
	if len(r.Items) != 1 {
		t.Fatalf("%d benutzte", len(r.Items))
	}
	v := r.Items[0]
	if v.ID != id.String() || !v.TS.Equal(t0) || v.N != 2 || v.IP != "192.0.2.10" || v.Path != "/.env" || v.File != "env" || len(v.Uses) != 5 {
		t.Fatalf("Diebstahl: %+v", v)
	}
	same, what := 0, map[string]int{}
	for _, u := range v.Uses {
		what[u.What] += u.N
		if u.Same {
			same++
		}
	}
	if same != 1 || what["login"] != 3 || what["request"] != 2 || what["admin"] != 1 {
		t.Errorf("Benutzungen: %d eigene, %v", same, what)
	}
	// Neustart: Die Spur steht in der Datenbank, eine bekannte Benutzung wird nicht erneut gemeldet.
	tr, err := newLootTracker(h.st.db)
	if err != nil {
		t.Fatal(err)
	}
	again := login("mysql", "198.51.100.1", "app_"+lootCode(id, lootUser), "")
	fresh := login("ftp", "198.51.100.1", "app_"+lootCode(id, lootUser), "")
	tr.annotate([]*Event{again, fresh})
	if baitRef(again) == "" || again.baitNew || !fresh.baitNew {
		t.Error("Stand nach dem Neustart falsch")
	}
}

func TestLootSSHKey(t *testing.T) {
	_, w, _ := lootHive(t)
	id := lootID{5, 6, 7, 8}
	w.flush([]*Event{theftEv(id, "192.0.2.10", "/backup/prod/config/id_ed25519", "ssh", time.Now())})
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(lootSSHPublic(lootSSHKey(id)))
	var got []*Event
	c := NewCowrieTail("", "s1", nil, func(e *Event) { got = append(got, e) })
	c.loot = w.loot
	line := func(k string) []byte {
		b, _ := json.Marshal(map[string]any{"eventid": "cowrie.client.fingerprint", "session": "a", "src_ip": "198.51.100.7", "username": "deploy", "key": k, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
		return b
	}
	c.handle(line("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIfremd"))
	c.handle(line(key))
	if len(got) != 1 || got[0].Username != "deploy" || baitRef(got[0]) != id.String() {
		t.Fatalf("SSH-Schlüssel nicht erkannt: %+v", got)
	}
}

func TestLootNotify(t *testing.T) {
	_, w, _ := lootHive(t)
	id := lootID{1, 2, 3, 4}
	w.flush([]*Event{theftEv(id, "192.0.2.10", "/.env", "env", time.Now())})
	n := NewNotifier(func() NotifyConfig { return NotifyConfig{Enabled: true, OnSevere: true, OnLogin: true, MaxPerHour: 10} })
	n.loot = w.loot
	for range 3 {
		e := loginEv("ftp", "app_"+lootCode(id, lootUser), lootCode(id, lootPass), nil)
		e.SrcIP, e.TS = "198.51.100.1", time.Now()
		w.loot.annotate([]*Event{e})
		n.OnEvent(e)
	}
	if len(n.ch) != 1 {
		t.Fatalf("%d Meldungen statt einer", len(n.ch))
	}
	nt := <-n.ch
	if !strings.Contains(nt.Text, "192.0.2.10") || !strings.Contains(nt.Text, "198.51.100.1") || !strings.Contains(nt.Text, ".env") {
		t.Errorf("Meldung: %s", nt.Text)
	}
}

func TestLootPrune(t *testing.T) {
	h, w, _ := lootHive(t)
	old, used, young := lootID{1}, lootID{2}, lootID{3}
	long := time.Now().Add(-lootKeep - time.Hour)
	w.flush([]*Event{theftEv(old, "192.0.2.1", "/.env", "env", long), theftEv(used, "192.0.2.2", "/.env", "ssh", long), theftEv(young, "192.0.2.3", "/.env", "env", time.Now())})
	w.flush([]*Event{func() *Event {
		e := evAt(long, "login", "ftp", "192.0.2.2", 21, map[string]any{})
		e.Password = lootCode(used, lootPass)
		return e
	}()})
	w.loot.prune(h.st.db, time.Now())
	if r := lootGet(t, h, ""); r.Thefts != 2 || r.Used != 1 {
		t.Fatalf("nach dem Aufräumen: %+v", r)
	}
	if _, ok := w.loot.theft(old.String()); ok {
		t.Error("alter Diebstahl noch im Speicher")
	}
}

func FuzzLootText(f *testing.F) {
	f.Add("app_"+lootCode(lootID{1, 2, 3, 4}, lootUser), `{"a":1}`)
	f.Fuzz(func(t *testing.T, s, data string) {
		lootFindAll(s)
		if json.Valid([]byte(data)) && strings.HasPrefix(strings.TrimSpace(data), "{") && !json.Valid(addJSONField(json.RawMessage(data), "bait_ref", "00000000")) {
			t.Fatalf("%q", data)
		}
	})
}

// Gefälschte UDP-Absender sind keine Benutzer, und eine Adresse kann weder die Spuren anderer
// verdrängen noch das Kontingent der Meldungen verbrauchen.
func TestLootAbuse(t *testing.T) {
	h, w, _ := lootHive(t)
	id := lootID{1, 2, 3, 4}
	w.flush([]*Event{theftEv(id, "192.0.2.10", "/.env", "env", time.Now())})
	sip := evAt(time.Now(), "request", "sip", "203.0.113.200", 5060, map[string]any{"text": "REGISTER " + lootCode(id, lootPass)})
	w.flush([]*Event{sip})
	if baitRef(sip) != "" || sip.baitNew || lootGet(t, h, "").Used != 0 {
		t.Error("UDP als Benutzung gezählt")
	}
	// viele Diebstähle einer Adresse, danach fällt nur deren Überschuss weg
	tx, _ := h.st.db.Begin()
	for i := range lootMaxThefts + 50 {
		tx.Exec(`INSERT INTO loot_thefts(id,ts,last,ip,sensor,port,path,file) VALUES(?,?,?,'198.51.100.66','s',80,'/x.env','env')`, fmt.Sprintf("f%07x", i), time.Now().Add(time.Hour).UnixMilli(), 0)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	w.loot.prune(h.st.db, time.Now())
	if r := lootGet(t, h, ""); r.Thefts != lootMaxThefts || r.IPs != 2 {
		t.Errorf("nach dem Aufräumen: %d Diebstähle, %d Adressen", r.Thefts, r.IPs)
	}
	n := NewNotifier(func() NotifyConfig { return NotifyConfig{Enabled: true, OnSevere: true, OnLogin: true, MaxPerHour: 20} })
	n.loot = w.loot
	for i := range 20 {
		x := lootID{7, byte(i)}
		w.loot.annotate([]*Event{theftEv(x, "198.51.100.66", "/.env", "env", time.Now())})
		e := loginEv("ftp", "a", lootCode(x, lootPass), nil)
		e.SrcIP, e.TS = "198.51.100.66", time.Now()
		w.loot.annotate([]*Event{e})
		n.OnEvent(e)
	}
	if len(n.ch) != 3 {
		t.Errorf("%d Meldungen statt 3", len(n.ch))
	}
	// Ohne „Schwere Muster“ meldet ein angenommener Login mit gestohlenen Daten wie jeder andere.
	n = NewNotifier(func() NotifyConfig { return NotifyConfig{Enabled: true, OnLogin: true, MaxPerHour: 20} })
	n.loot = w.loot
	e := loginEv("ftp", "a", lootCode(id, lootPass), map[string]any{"success": true})
	e.SrcIP, e.TS = "198.51.100.1", time.Now()
	w.loot.annotate([]*Event{e})
	n.OnEvent(e)
	if len(n.ch) != 1 {
		t.Error("angenommener Login nicht gemeldet")
	}
	for i := range 80 {
		u := loginEv("ftp", "a", lootCode(id, lootPass), nil)
		u.SrcIP, u.TS = fmt.Sprintf("198.51.100.%d", i+100), time.Now()
		w.flush([]*Event{u})
	}
	if got := len(w.loot.uses[id.String()]); got != lootUsesPerID {
		t.Errorf("%d Benutzungen je Diebstahl", got)
	}
}

// Ein IPv6-Anschluss wechselt seine Adresse; das ist keine Weitergabe.
func TestLootSameIPv6(t *testing.T) {
	h, w, _ := lootHive(t)
	id := lootID{4, 4, 4, 4}
	w.flush([]*Event{theftEv(id, "2001:db8:1:2::a", "/.env", "env", time.Now())})
	e := loginEv("ftp", "a", lootCode(id, lootPass), nil)
	e.SrcIP, e.TS = "2001:db8:1:2::b", time.Now()
	w.flush([]*Event{e})
	r := lootGet(t, h, "")
	if r.Used != 1 || r.OtherIP != 0 || !r.Items[0].Uses[0].Same {
		t.Errorf("%+v", r)
	}
}

// Der Köderschlüssel entsteht einmal, bleibt gespeichert und geht an jeden Sensor, auch ohne Konfiguration.
func TestBaitKey(t *testing.T) {
	h := testHive(t)
	k := h.baitKey()
	h2 := &Hive{st: h.st}
	if len(k) != 64 || h2.baitKey() != k {
		t.Fatalf("Schlüssel %q", k)
	}
	rec := httptest.NewRecorder()
	h.sensorConfig(rec, httptest.NewRequest("GET", "/api/sensor/config", nil))
	if rec.Header().Get(baitKeyHeader) != k {
		t.Error("Schlüssel fehlt in der Antwort")
	}
	setBaitSecret(k, "token")
	defer baitCur.Store(nil)
	for _, s := range []string{k, "token"} {
		if e := loginEv("ftp", "a", deriveBait(s).Pass, nil); !baitUsed(e) {
			t.Errorf("Köder aus %q nicht erkannt", s[:5])
		}
	}
}
