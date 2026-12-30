package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Läuft die Zeit einer Abfrage ab, bleibt das Ergebnis eine leere Liste. Als null im JSON brach die
// Seite einer IP mit „Cannot read properties of null (reading 'length')“ ab.
func TestRowsNeverNil(t *testing.T) {
	h := testHive(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := h.rows(ctx, `SELECT 1`)
	if err == nil || rows == nil {
		t.Fatalf("rows %v, err %v", rows, err)
	}
	if b, _ := json.Marshal(rows); string(b) != "[]" {
		t.Errorf("JSON: %s", b)
	}
}

func TestAttackerPage(t *testing.T) {
	h := testHive(t)
	h.auth = NewAuth(h.st, "t", false)
	w, err := NewWriter(h.st, func(*Event) {})
	if err != nil {
		t.Fatal(err)
	}
	var evs []*Event
	for i := range 5 {
		e := evAt(time.Now().Add(-time.Duration(i)*time.Second), "login", "ssh", "192.0.2.7", 22, map[string]any{})
		e.Username, e.Password = "root", "x"
		evs = append(evs, e)
	}
	w.flush(evs)
	r := httptest.NewRequest("GET", "/api/attackers/192.0.2.7", nil)
	r.SetPathValue("ip", "192.0.2.7")
	rec := httptest.NewRecorder()
	h.attacker(rec, r)
	var d struct {
		Ports, Creds, Events []map[string]any
		Partial              bool
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &d) != nil || len(d.Events) != 5 || len(d.Creds) != 1 || len(d.Ports) != 1 || d.Partial {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if first, last := d.Events[0]["ts"].(float64), d.Events[4]["ts"].(float64); first < last {
		t.Error("neueste Ereignisse nicht zuerst")
	}
	// Nicht über den Index nach Art: der liest die Logins aller Angreifer.
	plan, err := h.rows(context.Background(), `EXPLAIN QUERY PLAN SELECT username, COUNT(*) FROM events WHERE src_ip = ? AND +type='login' GROUP BY username`, "192.0.2.7")
	if b, _ := json.Marshal(plan); err != nil || !strings.Contains(string(b), "ev_ip") {
		t.Errorf("Abfrageplan: %s %v", b, err)
	}
}
