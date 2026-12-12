package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Aussehen der Anmeldeseite: Werte werden wie in personal.js gefiltert, Bilder nur als JPEG/PNG/WebP,
// ändern dürfen nur Admins.

func lookRoutes(t *testing.T) (*Hive, *http.ServeMux) {
	t.Helper()
	h := testHive(t)
	h.auth = NewAuth(h.st, "", false)
	ui, _ := h.routes(false, "", http.NotFoundHandler())
	return h, ui
}

func lookReq(ui http.Handler, method, path string, body []byte, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.Header.Set("X-Requested-With", "hivornet")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	ui.ServeHTTP(w, r)
	return w
}

func lookSession(t *testing.T, h *Hive, user, role string) *http.Cookie {
	t.Helper()
	if err := h.auth.CreateUser(user, "langgenug123", role); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.auth.startSession(w, httptest.NewRequest("POST", "/api/login", nil), user)
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatal("kein Sitzungscookie")
	return nil
}

func TestLoginLookFiltersValues(t *testing.T) {
	got := cleanLoginWerte(map[string]any{
		"modus": "hell", "grund": "wirbel", "ton": 220.0, "farbton": nil, "tiefe": 3.0,
		"bilder": []any{"nebel", "../x", "abc123"}, "__proto__": "x", "unbekannt": 1.0,
	})
	if got["modus"] != "hell" || got["ton"] != 220.0 {
		t.Fatalf("gültige Werte fehlen: %v", got)
	}
	if v, ok := got["farbton"]; !ok || v != nil {
		t.Fatalf("farbton null muss bleiben: %v", got)
	}
	for _, k := range []string{"grund", "tiefe", "__proto__", "unbekannt"} {
		if _, ok := got[k]; ok {
			t.Fatalf("%s hätte verworfen werden müssen: %v", k, got)
		}
	}
	if ids := got["bilder"].([]string); len(ids) != 2 || ids[0] != "nebel" || ids[1] != "abc123" {
		t.Fatalf("bilder: %v", ids)
	}
}

func TestLoginLookRoundtripAndRights(t *testing.T) {
	h, ui := lookRoutes(t)
	admin := lookSession(t, h, "chefin", "admin")
	viewer := lookSession(t, h, "gast", "viewer")
	body := []byte(`{"werte":{"modus":"hell","ton":220},"position":"rechts","titel":"Willkommen","text":"Nur für das Team."}`)

	if w := lookReq(ui, "PUT", "/api/anmeldung/aussehen", body, nil); w.Code != 401 {
		t.Fatalf("ohne Anmeldung: %d", w.Code)
	}
	if w := lookReq(ui, "PUT", "/api/anmeldung/aussehen", body, viewer); w.Code != 403 {
		t.Fatalf("Leserolle darf nicht ändern: %d", w.Code)
	}
	if w := lookReq(ui, "PUT", "/api/anmeldung/aussehen", body, admin); w.Code != 200 {
		t.Fatalf("Admin: %d %s", w.Code, w.Body)
	}
	w := lookReq(ui, "GET", "/api/anmeldung/aussehen", nil, nil) // öffentlich
	var look loginLook
	json.Unmarshal(w.Body.Bytes(), &look)
	if w.Code != 200 || look.Position != "rechts" || look.Titel != "Willkommen" || look.Werte["modus"] != "hell" {
		t.Fatalf("GET: %d %+v", w.Code, look)
	}
	for _, bad := range []string{`{"position":"oben"}`, `{"titel":"` + strings.Repeat("x", 61) + `"}`, `{"text":"a\nb"}`} {
		if w := lookReq(ui, "PUT", "/api/anmeldung/aussehen", []byte(bad), admin); w.Code != 400 {
			t.Fatalf("%s: erwartet 400, war %d", bad, w.Code)
		}
	}
}

func TestLoginImages(t *testing.T) {
	h, ui := lookRoutes(t)
	admin := lookSession(t, h, "chefin", "admin")
	viewer := lookSession(t, h, "gast", "viewer")
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(1, 1, color.RGBA{200, 10, 10, 255})
	var jp bytes.Buffer
	jpeg.Encode(&jp, img, nil)

	if w := lookReq(ui, "POST", "/api/anmeldung/bilder?name=Wald", jp.Bytes(), viewer); w.Code != 403 {
		t.Fatalf("Leserolle darf nicht hochladen: %d", w.Code)
	}
	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	if w := lookReq(ui, "POST", "/api/anmeldung/bilder", svg, admin); w.Code != 415 {
		t.Fatalf("SVG muss abgelehnt werden: %d", w.Code)
	}
	w := lookReq(ui, "POST", "/api/anmeldung/bilder?name=%3Cb%3EWald", jp.Bytes(), admin)
	var up map[string]string
	json.Unmarshal(w.Body.Bytes(), &up)
	if w.Code != 200 || !loginImgID.MatchString(up["id"]) || up["name"] != "Eigenes Bild" {
		t.Fatalf("Hochladen: %d %v", w.Code, up)
	}
	g := lookReq(ui, "GET", "/api/anmeldung/bilder/"+up["id"], nil, nil)
	if g.Code != 200 || g.Header().Get("Content-Type") != "image/jpeg" || !bytes.Equal(g.Body.Bytes(), jp.Bytes()) {
		t.Fatalf("Abrufen: %d %s", g.Code, g.Header().Get("Content-Type"))
	}
	if g := lookReq(ui, "GET", "/api/anmeldung/bilder/..%2Fx", nil, nil); g.Code != 404 {
		t.Fatalf("ungültige ID: %d", g.Code)
	}
	if d := lookReq(ui, "DELETE", "/api/anmeldung/bilder/"+up["id"], nil, admin); d.Code != 200 {
		t.Fatalf("Löschen: %d", d.Code)
	}
	if g := lookReq(ui, "GET", "/api/anmeldung/bilder/"+up["id"], nil, nil); g.Code != 404 {
		t.Fatalf("gelöscht, trotzdem da: %d", g.Code)
	}
}

func TestLoginImagesLimitAndETag(t *testing.T) {
	h, ui := lookRoutes(t)
	admin := lookSession(t, h, "chefin", "admin")
	var jp bytes.Buffer
	jpeg.Encode(&jp, image.NewRGBA(image.Rect(0, 0, 2, 2)), nil)
	var last map[string]string
	for i := 0; i < loginImgMaxCount; i++ {
		w := lookReq(ui, "POST", "/api/anmeldung/bilder", jp.Bytes(), admin)
		if w.Code != 200 {
			t.Fatalf("Bild %d: %d", i, w.Code)
		}
		json.Unmarshal(w.Body.Bytes(), &last)
	}
	if w := lookReq(ui, "POST", "/api/anmeldung/bilder", jp.Bytes(), admin); w.Code != 400 {
		t.Fatalf("über der Grenze: %d", w.Code)
	}
	g := lookReq(ui, "GET", "/api/anmeldung/bilder/"+last["id"], nil, nil)
	r := httptest.NewRequest("GET", "/api/anmeldung/bilder/"+last["id"], nil)
	r.Header.Set("If-None-Match", g.Header().Get("ETag"))
	w := httptest.NewRecorder()
	ui.ServeHTTP(w, r)
	if g.Header().Get("ETag") == "" || w.Code != 304 {
		t.Fatalf("ETag %q, Antwort %d", g.Header().Get("ETag"), w.Code)
	}
}
