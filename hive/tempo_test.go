package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Umbau für große Datenbanken (vor 1.0.0): gleiche Ergebnisse wie vorher, nur schneller.

func TestFamiliesSameAsPairwise(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	var list []*Attack
	for i := range 1500 {
		a := &Attack{IP: fmt.Sprintf("192.0.2.%d", i%250), First: int64(i), Last: int64(i)}
		v := r.Intn(110)
		for c := range r.Intn(9) {
			a.Commands = append(a.Commands, fmt.Sprintf("cmd%d --opt%d x%d", (v*3+c)%200, v%9, c))
		}
		list = append(list, a)
	}
	// Bezug: jeder Angriff gegen jede Familie
	type fam struct {
		rep map[string]bool
		n   int
	}
	var ref []*fam
	for _, a := range list {
		if len(a.Commands) == 0 {
			continue
		}
		toks := commandTokens(a.Commands)
		var best, closest *fam
		bestSim, closestSim := familyThreshold, -1.0
		for _, f := range ref {
			in := 0
			for k := range toks {
				if f.rep[k] {
					in++
				}
			}
			s := familySim(len(toks), len(f.rep), in)
			if s >= bestSim {
				best, bestSim = f, s
			}
			if s > closestSim {
				closest, closestSim = f, s
			}
		}
		if best == nil && len(ref) >= maxFamilies {
			best = closest
		}
		if best == nil {
			best = &fam{rep: toks}
			ref = append(ref, best)
		}
		best.n++
	}
	want, got := map[int]int{}, map[int]int{}
	for _, f := range ref {
		want[f.n]++
	}
	fams := buildFamilies(context.Background(), list, time.Now())
	for _, f := range fams {
		got[f.Attacks]++
	}
	if len(ref) < 50 || len(fams) != len(ref) || fmt.Sprint(want) != fmt.Sprint(got) {
		t.Fatalf("%d gegen %d Familien\n%v\n%v", len(ref), len(fams), want, got)
	}
}

func TestFirstSeenCompute(t *testing.T) {
	h := testHive(t)
	for _, x := range []struct {
		hour int
		key  string
		n    int
	}{{10, "alt", 5}, {100, "alt", 50}, {100, "neu", 3}, {101, "neu", 4}, {102, "neu2", 9}} {
		if _, err := h.st.db.Exec(`INSERT INTO top_hourly(hour,field,key,label,n) VALUES(?,'password',?,'',?)`, x.hour, x.key, x.n); err != nil {
			t.Fatal(err)
		}
	}
	d, err := h.firstSeenCompute(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	p := d["password"]
	if len(p) != 2 || p[0]["key"] != "neu2" || p[1]["key"] != "neu" || toInt64(p[1]["n"]) != 7 || toInt64(p[1]["first"]) != 100*3600000 {
		t.Fatalf("%v", p)
	}
	if d["cve"] == nil {
		t.Error("leeres Feld wäre null im JSON")
	}
}

func TestLoginIndexUsed(t *testing.T) {
	h := testHive(t)
	plan := func(q string, args ...any) string {
		rows, err := h.rows(context.Background(), "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(rows)
		return string(b)
	}
	if p := plan(`SELECT src_ip FROM events INDEXED BY ev_login_ok WHERE ts >= ? AND type = 'login' AND `+loginOK, 1); !strings.Contains(p, "ev_login_ok") {
		t.Error(p)
	}
	if p := plan(`SELECT src_ip FROM events INDEXED BY ev_tarpit WHERE type='disconnect' AND tarpit=1 AND ts >= ?`, 1); !strings.Contains(p, "ev_tarpit") {
		t.Error(p)
	}
	if p := plan(`SELECT id FROM events WHERE session = ? AND session != ''`, "x"); !strings.Contains(p, "ev_session") {
		t.Error(p)
	}
	// Eine Zeile mit kaputtem JSON darf das Schreiben nicht verhindern.
	if _, err := h.st.db.Exec(`INSERT INTO events(ts,sensor,service,type,src_ip,data) VALUES(1,'s','ssh','login','192.0.2.1','{kaputt')`); err != nil {
		t.Error(err)
	}
}

func TestAttacksLong(t *testing.T) {
	h := testHive(t)
	w, err := NewWriter(h.st, func(*Event) {})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var evs []*Event
	for i := range 400 { // 20 Tage, 40 Adressen; dazu einer quer über den Rand des Schnappschusses
		evs = append(evs, evAt(now.Add(-time.Duration(i)*72*time.Minute), "login", "ssh", fmt.Sprintf("192.0.2.%d", i%40), 22, nil))
	}
	for m := -60; m <= 60; m += 5 {
		evs = append(evs, evAt(now.Add(-snapWindow+time.Duration(m)*time.Minute), "login", "ssh", "198.51.100.1", 22, nil))
	}
	w.flush(evs)
	since := now.Add(-15 * 24 * time.Hour)
	key := func(l []*Attack) string {
		m := map[string]int{}
		for _, a := range l {
			m[fmt.Sprint(a.IP, a.First, a.Last, a.Counts["login"])]++
		}
		return fmt.Sprint(m)
	}
	want, _, err := h.loadAttacks(context.Background(), since, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // zweimal: aufgebaut und aus dem Speicher
		got, _, err := h.attacksSince(context.Background(), since)
		if err != nil || len(want) < 100 || key(got) != key(want) {
			t.Fatalf("%d gegen %d Angriffe, %v", len(got), len(want), err)
		}
	}
	// Neues erscheint, ohne die alten Tage neu zu lesen
	w.flush([]*Event{evAt(time.Now(), "login", "ssh", "203.0.113.5", 22, nil)})
	h.snap.mu.Lock()
	h.snap.checkAt = time.Time{}
	h.snap.mu.Unlock()
	if got, _, _ := h.attacksSince(context.Background(), since); len(got) != len(want)+1 {
		t.Errorf("neuer Angriff fehlt: %d", len(got))
	}
	// Wer nicht warten will, bekommt 503 mit Retry-After; der Aufbau läuft weiter.
	h.snap.invalidate()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	h.attacks(rec, httptest.NewRequest("GET", "/api/attacks?range=30d", nil).WithContext(ctx))
	if rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
		t.Errorf("%d %v", rec.Code, rec.Header())
	}
	if _, _, err := h.attacksSince(context.Background(), since); err != nil {
		t.Error(err)
	}
}

func TestRecentSessions(t *testing.T) {
	h := testHive(t)
	w, err := NewWriter(h.st, func(*Event) {})
	if err != nil {
		t.Fatal(err)
	}
	var evs []*Event
	for i := range 30 {
		e := evAt(time.Now().Add(-time.Duration(i)*time.Minute), "login", "ssh", "192.0.2.1", 22, map[string]any{"success": i == 3})
		e.Session = fmt.Sprintf("s%02d", i/3)
		evs = append(evs, e)
	}
	w.flush(evs)
	rec := httptest.NewRecorder()
	h.sessionsList(rec, httptest.NewRequest("GET", "/api/sessions?range=24h&limit=4", nil))
	var d []map[string]any
	if json.Unmarshal(rec.Body.Bytes(), &d) != nil || len(d) != 4 || d[0]["session"] != "s00" || d[1]["success"] != 1.0 || d[0]["logins"] != 3.0 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
