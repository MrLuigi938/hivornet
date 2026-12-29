package main

// Aussehen der Anmeldeseite (Rasterglas, KONZEPT.md Abschnitt 8 „Anmeldeseite“): Ein Admin stellt es ein,
// alle sehen es vor der Anmeldung. Gespeichert werden die Werte der Personalisierung (personal.js),
// Position des Formulars, Titel und ein Satz darunter, dazu eigene Hintergrundbilder.
//
//   GET    /api/anmeldung/aussehen        ohne Anmeldung: { werte, position, titel, text }
//   PUT    /api/anmeldung/aussehen        Admin: dieselbe Form; Ungültiges wird verworfen bzw. abgelehnt
//   GET    /api/anmeldung/bilder          ohne Anmeldung: [{ id, name }]
//   GET    /api/anmeldung/bilder/{id}     ohne Anmeldung: das Bild (nur JPEG, PNG, WebP)
//   POST   /api/anmeldung/bilder?name=…   Admin: Body ist das Bild, Antwort { id, name }
//   DELETE /api/anmeldung/bilder/{id}     Admin
//
// Öffentlich ist nur, was die Anmeldeseite ohnehin jedem zeigt. Bilder werden nie als SVG oder HTML
// ausgeliefert (kein Skript über einen Umweg), der Typ kommt aus dem Inhalt, nicht vom Hochladenden.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	loginLookKey      = "login_look"
	loginImgMaxBytes  = 4 << 20 // personal.js verkleinert auf 2560 px JPEG, das passt deutlich darunter
	loginImgMaxCount  = 12
	loginTitleMaxLen  = 60
	loginTextMaxLen   = 200
	loginNameMaxRunes = 60
)

var loginImgID = regexp.MustCompile(`^[a-z0-9]{8,40}$`)

// loginImgSem: höchstens so viele Bilder gleichzeitig ausliefern. Jede Auslieferung hält das Bild (bis 4 MB)
// im Speicher; ohne Grenze könnten langsam lesende Verbindungen den Speicher eines Pi füllen (Audit B8).
var loginImgSem = make(chan struct{}, 8)

// Erlaubte Werte, gleich wie in personal.js (AUSWAHL und BEREICH). Alles andere wird verworfen.
var loginChoices = map[string][]string{
	"modus":       {"dunkel", "hell", "system"},
	"hintergrund": {"raster", "bild"},
	"grund":       {"licht", "puls", "atem", "still"},
	"punktlicht":  {"an", "aus"},
	"motiv":       {"zustand", "ecken", "formen", "aus"},
	"wechsel":     {"seite", "60", "300", "900", "3600", "86400"},
	"ecken":       {"rund", "normal", "eckig"},
	"dichte":      {"normal", "kompakt"},
	"bewegung":    {"an", "aus"},
}
var loginRanges = map[string][2]float64{
	"farbton": {0, 360}, "ton": {0, 360}, "satt": {0, 1.4}, "licht": {-.03, .03},
	"tiefe": {0, 1}, "ausbreitung": {0, 1}, "dimmen": {.35, .9}, "weich": {0, 24},
}
var loginBildID = regexp.MustCompile(`^[\w-]{1,64}$`)

type loginLook struct {
	Werte    map[string]any `json:"werte"`
	Position string         `json:"position"`
	Titel    string         `json:"titel"`
	Text     string         `json:"text"`
}

// cleanLoginWerte behält nur bekannte Schlüssel mit gültigen Werten (wie gueltig() in personal.js).
func cleanLoginWerte(in map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		if opts, ok := loginChoices[k]; ok {
			if s, ok := v.(string); ok {
				for _, o := range opts {
					if s == o {
						out[k] = s
					}
				}
			}
			continue
		}
		if rg, ok := loginRanges[k]; ok {
			if v == nil && (k == "farbton" || k == "ton") {
				out[k] = nil // null = Farbe des Programms
				continue
			}
			if f, ok := v.(float64); ok && f >= rg[0] && f <= rg[1] {
				out[k] = f
			}
			continue
		}
		if k == "bilder" {
			list, ok := v.([]any)
			if !ok || len(list) > 40 {
				continue
			}
			ids := []string{}
			for _, x := range list {
				if s, ok := x.(string); ok && loginBildID.MatchString(s) {
					ids = append(ids, s)
				}
			}
			out[k] = ids
		}
	}
	return out
}

func (h *Hive) loginLookGet(w http.ResponseWriter, r *http.Request) {
	look := loginLook{Werte: map[string]any{}, Position: "links"}
	if raw, ok := h.st.GetKV(loginLookKey); ok {
		_ = json.Unmarshal([]byte(raw), &look)
		look.Werte = cleanLoginWerte(look.Werte)
	}
	writeJSON(w, look)
}

func (h *Hive) loginLookPut(w http.ResponseWriter, r *http.Request) {
	var in loginLook
	if readJSON(w, r, &in) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	switch in.Position {
	case "", "links":
		in.Position = "links"
	case "mitte", "rechts":
	default:
		httpErr(w, 400, "Position muss links, mitte oder rechts sein")
		return
	}
	in.Titel, in.Text = strings.TrimSpace(in.Titel), strings.TrimSpace(in.Text)
	if utf8.RuneCountInString(in.Titel) > loginTitleMaxLen || utf8.RuneCountInString(in.Text) > loginTextMaxLen {
		httpErr(w, 400, "Titel höchstens 60 Zeichen, Satz höchstens 200 Zeichen")
		return
	}
	if strings.ContainsAny(in.Titel+in.Text, "\x00\r\n") {
		httpErr(w, 400, "Titel und Satz dürfen keine Zeilenumbrüche enthalten")
		return
	}
	in.Werte = cleanLoginWerte(in.Werte)
	b, _ := json.Marshal(in)
	if err := h.st.SetKV(loginLookKey, string(b)); err != nil {
		httpErr(w, 500, "Speichern fehlgeschlagen")
		return
	}
	writeJSON(w, in)
}

func (h *Hive) loginImgList(w http.ResponseWriter, r *http.Request) {
	rows, err := h.st.db.QueryContext(r.Context(), `SELECT id, name FROM login_images ORDER BY created`)
	if err != nil {
		httpErr(w, 500, "Bilder nicht abrufbar")
		return
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var id, name string
		if rows.Scan(&id, &name) == nil {
			out = append(out, map[string]string{"id": id, "name": name})
		}
	}
	writeJSON(w, out)
}

func (h *Hive) loginImgGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !loginImgID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	// Bilder ändern sich nie (neue ID je Bild): Der Browser darf sie behalten und fragt nur per ETag nach
	etag := `"` + id + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	select {
	case loginImgSem <- struct{}{}:
		defer func() { <-loginImgSem }()
	case <-time.After(5 * time.Second):
		http.Error(w, "beschäftigt", http.StatusServiceUnavailable)
		return
	}
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	var mime string
	var data []byte
	if err := h.st.db.QueryRowContext(r.Context(), `SELECT mime, data FROM login_images WHERE id=?`, id).Scan(&mime, &data); err != nil {
		http.NotFound(w, r)
		return
	}
	if !loginImgMimeOK(mime) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=86400, immutable") // ID ist zufällig und neu je Bild
	w.Header().Set("Content-Disposition", "inline")
	w.Write(data)
}

func loginImgMimeOK(m string) bool {
	return m == "image/jpeg" || m == "image/png" || m == "image/webp"
}

func (h *Hive) loginImgPost(w http.ResponseWriter, r *http.Request) {
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(60 * time.Second))
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, loginImgMaxBytes+1))
	if err != nil || len(data) > loginImgMaxBytes {
		httpErr(w, 413, "Das Bild ist zu groß (höchstens 4 MB).")
		return
	}
	mime := http.DetectContentType(data)
	if !loginImgMimeOK(mime) {
		httpErr(w, 415, "Nur JPEG, PNG oder WebP.")
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if !utf8.ValidString(name) || strings.ContainsAny(name, "\x00\r\n<>") {
		name = ""
	}
	if utf8.RuneCountInString(name) > loginNameMaxRunes {
		name = string([]rune(name)[:loginNameMaxRunes])
	}
	if name == "" {
		name = N("Eigenes Bild")
	}
	raw := make([]byte, 12)
	rand.Read(raw)
	id := hex.EncodeToString(raw)
	// Obergrenze in derselben Anweisung prüfen, damit gleichzeitige Uploads sie nicht überschreiten
	res, err := h.st.db.Exec(`INSERT INTO login_images(id, name, mime, data, created)
		SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM login_images) < ?`,
		id, name, mime, data, time.Now().Unix(), loginImgMaxCount)
	if err != nil {
		httpErr(w, 500, "Speichern fehlgeschlagen")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpErr(w, 400, "Höchstens 12 Bilder für die Anmeldeseite. Lösche zuerst eines.")
		return
	}
	writeJSON(w, map[string]string{"id": id, "name": name})
}

func (h *Hive) loginImgDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !loginImgID.MatchString(id) {
		httpErr(w, 404, "unbekanntes Bild")
		return
	}
	if _, err := h.st.db.Exec(`DELETE FROM login_images WHERE id=?`, id); err != nil {
		httpErr(w, 500, "Löschen fehlgeschlagen")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
