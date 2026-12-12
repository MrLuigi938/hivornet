package main

// Zusammenhang einer Datei für MalwareBazaar (samplecollect.go): Statt eines festen Satzes steht im
// Kommentar, wie die Datei in die Falle kam: Nachlade-Adresse (entschärft), Zeitraum, Zahl der
// Angriffe und Quellen, Dienste, der Befehl, mit dem sie geholt wurde, und was für eine Datei es ist.
// Nie darin: eigene Adressen und Namen des Honeypots, Angreifer-IPs, Passwörter.

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const bazaarCommentMax = 600

type bazaarCtx struct {
	First, Last time.Time
	Sources     int      // verschiedene Absender
	Attacks     int      // Ereignisse mit dieser Adresse
	Services    []string // Dienste, über die sie kam
	Command     string   // erster Befehl, der sie enthielt
}

// bazaarContext sucht die Ereignisse der letzten 7 Tage, in denen die Adresse vorkam.
func (h *Hive) bazaarContext(ctx context.Context, srcURL string) bazaarCtx {
	var c bazaarCtx
	if srcURL == "" {
		return c
	}
	// Höchstens 7 Tage und 10 s: auf einem vollen Raspberry Pi soll das Hochladen nicht an dieser Suche hängen
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rs, err := h.st.db.QueryContext(ctx, `SELECT ts, service, src_ip, type, data FROM events
		WHERE type IN ('command','download') AND ts >= ? AND instr(data, ?) > 0 ORDER BY id LIMIT 500`,
		time.Now().Add(-7*24*time.Hour).UnixMilli(), srcURL)
	if err != nil {
		return c
	}
	defer rs.Close()
	ips, svcs := map[string]bool{}, map[string]bool{}
	for rs.Next() {
		var ts int64
		var svc, ip, typ string
		var data []byte
		if rs.Scan(&ts, &svc, &ip, &typ, &data) != nil {
			continue
		}
		t := time.UnixMilli(ts).UTC()
		if c.First.IsZero() || t.Before(c.First) {
			c.First = t
		}
		if t.After(c.Last) {
			c.Last = t
		}
		c.Attacks++
		ips[ip] = true
		if svc != "" {
			svcs[svc] = true
		}
		if c.Command == "" && typ == "command" {
			c.Command = dataString(data, "input")
		}
	}
	c.Sources = len(ips)
	for s := range svcs {
		c.Services = append(c.Services, s)
	}
	sort.Strings(c.Services)
	return c
}

// bazaarComment baut den Kommentar; marks sind die eigenen Marken (ownMarkers).
func bazaarComment(si SampleInfo, srcURL string, c bazaarCtx, marks []string) string {
	hide := func(s string) string {
		for _, m := range marks {
			s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(m)).ReplaceAllString(s, "[honeypot]")
		}
		return s
	}
	// Reihenfolge: eigene Marken ersetzen, dann kürzen, dann entschärfen (sonst passt die Marke nicht mehr).
	// Enthält die Adresse oder der Befehl eine eigene Marke, fällt der Teil ganz weg.
	san := func(s string, n int) string { return abuseDefang(clip(hide(s), n)) }
	mine := func(s string) bool { return containsMarker(s, marks) }
	var parts []string
	head := "Collected by a honeypot"
	if srcURL != "" && !mine(srcURL) {
		head += " from " + san(srcURL, 150)
	}
	parts = append(parts, head)
	if !c.First.IsZero() {
		t := "Seen " + c.First.Format("2006-01-02 15:04")
		if c.Last.Sub(c.First) >= time.Minute {
			t += " to " + c.Last.Format("2006-01-02 15:04")
		}
		t += " UTC"
		if c.Attacks > 0 {
			t += fmt.Sprintf(" in %d attack event(s) from %d source(s)", c.Attacks, c.Sources)
		}
		if len(c.Services) > 0 {
			var n []string
			for _, s := range c.Services {
				if v, ok := abuseSvcName[s]; ok {
					n = append(n, v)
				} else {
					n = append(n, strings.ToUpper(s))
				}
			}
			t += " via " + strings.Join(n, ", ")
		}
		parts = append(parts, t)
	}
	// Befehle, die Passwörter setzen (passwd, chpasswd …), bleiben ganz draußen
	if cmd := strings.Join(strings.Fields(c.Command), " "); cmd != "" && !strings.Contains(strings.ToLower(cmd), "passw") && !mine(cmd) {
		parts = append(parts, "Dropper command: "+san(cmd, 220))
	}
	var file []string
	if si.Type != "" {
		file = append(file, clip(si.Type, 40))
	}
	if si.Arch != "" && !strings.HasPrefix(si.Arch, "unbekannt") {
		file = append(file, clip(si.Arch, 40))
	}
	if si.Static {
		file = append(file, "statically linked")
	}
	if si.Packed != "" {
		file = append(file, "packed with "+clip(si.Packed, 20))
	}
	if len(file) > 0 {
		parts = append(parts, "File: "+strings.Join(file, ", "))
	}
	out := ""
	for _, p := range parts {
		next := p
		if out != "" {
			next = out + ". " + p
		}
		if len(next) > bazaarCommentMax {
			continue
		}
		out = next
	}
	// Umlaute aus deutschen Bezeichnungen (Arch, Typ) für die englische Plattform umschreiben
	return strings.NewReplacer("ä", "ae", "ö", "oe", "ü", "ue", "Ä", "Ae", "Ö", "Oe", "Ü", "Ue", "ß", "ss").Replace(out) + "."
}
