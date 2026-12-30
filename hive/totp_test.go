package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// RFC 6238, Anhang B (SHA-1), auf sechs Stellen gekürzt
func TestTOTPVectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got, err := totpAt(secret, ts/totpStep); err != nil || got != want {
			t.Errorf("%d: %s, erwartet %s (%v)", ts, got, want, err)
		}
	}
}

type totpEnv struct {
	h      *Hive
	ui     http.Handler
	cookie *http.Cookie
	secret string
	step   int64 // Zeitschritt der Einrichtung
	codes  []string
}

func totpSetup(t *testing.T) *totpEnv {
	t.Helper()
	h, ui := lookRoutes(t)
	e := &totpEnv{h: h, ui: ui, cookie: lookSession(t, h, "chefin", "admin")}
	w := e.do("POST", "/api/totp/start", `{"password":"langgenug123"}`)
	var s struct {
		Secret string
		QR     []string
	}
	json.Unmarshal(w.Body.Bytes(), &s)
	if w.Code != 200 || len(s.Secret) != 32 || len(s.QR) < 21 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	e.secret, e.step = s.Secret, time.Now().Unix()/totpStep
	w = e.do("POST", "/api/totp/confirm", `{"code":"`+e.code(0)+`"}`)
	var c struct{ Codes []string }
	json.Unmarshal(w.Body.Bytes(), &c)
	if w.Code != 200 || len(c.Codes) != totpCodes {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	e.codes = c.Codes
	return e
}
func (e *totpEnv) do(method, path, body string) *httptest.ResponseRecorder {
	return lookReq(e.ui, method, path, []byte(body), e.cookie)
}

// code: gerechnet ab der Einrichtung, nicht ab jetzt. Sonst ist „derselbe Code noch einmal“ ein anderer,
// wenn dazwischen ein neues 30-Sekunden-Fenster beginnt (so in der CI geschehen).
func (e *totpEnv) code(d int64) string {
	c, _ := totpAt(e.secret, e.step+d)
	return c
}
func (e *totpEnv) login(code string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(map[string]string{"username": "chefin", "password": "langgenug123", "code": code})
	return lookReq(e.ui, "POST", "/api/login", b, nil)
}
func hasSession(w *httptest.ResponseRecorder) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName && c.Value != "" {
			return true
		}
	}
	return false
}

func TestTOTPLogin(t *testing.T) {
	e := totpSetup(t)
	if w := e.login(""); w.Code != 200 || hasSession(w) || !strings.Contains(w.Body.String(), "totp_required") {
		t.Fatalf("ohne Code: %d %s", w.Code, w.Body)
	}
	if w := e.login(e.code(0)); w.Code != 401 || hasSession(w) { // bei der Einrichtung schon verbraucht
		t.Fatalf("benutzter Code: %d", w.Code)
	}
	if w := e.login(e.code(1)); w.Code != 200 || !hasSession(w) {
		t.Fatalf("gültiger Code: %d %s", w.Code, w.Body)
	}
	if w := e.login(e.code(1)); w.Code != 401 || hasSession(w) {
		t.Fatalf("derselbe Code noch einmal: %d", w.Code)
	}
	low := strings.ToLower(strings.ReplaceAll(e.codes[0], "-", " "))
	if w := e.login(low); w.Code != 200 || !hasSession(w) {
		t.Fatalf("Notfallcode: %d %s", w.Code, w.Body)
	}
	if w := e.login(e.codes[0]); w.Code != 401 {
		t.Fatalf("Notfallcode zweimal: %d", w.Code)
	}
	var raw string
	e.h.st.db.QueryRow(`SELECT totp_codes FROM users WHERE username='chefin'`).Scan(&raw)
	if strings.Contains(raw, strings.ReplaceAll(e.codes[1], "-", "")) {
		t.Fatal("Notfallcodes stehen im Klartext in der Datenbank")
	}
	if w := e.do("GET", "/api/me", ""); strings.Contains(w.Body.String(), e.secret) || !strings.Contains(w.Body.String(), `"totp":true`) {
		t.Fatalf("me: %s", w.Body)
	}
}

func TestTOTPRecoveryRace(t *testing.T) {
	e := totpSetup(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.h.auth.checkTOTP("chefin", e.codes[3]) {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Fatalf("Notfallcode galt %d-mal", n)
	}
}

func TestTOTPLimitsAndRights(t *testing.T) {
	e := totpSetup(t)
	for i := 0; i < totpFailsPerAcc; i++ {
		e.h.auth.totp.fail("chefin")
	}
	e.h.auth.success("192.0.2.1")
	if w := e.login(e.code(1)); w.Code != 429 {
		t.Fatalf("Grenze je Konto: %d", w.Code)
	}
	e.h.auth.totp.clear("chefin")
	if w := e.do("DELETE", "/api/totp", `{"password":"falschfalsch","code":"`+e.codes[1]+`"}`); w.Code != 403 {
		t.Fatalf("Ausschalten mit falschem Passwort: %d", w.Code)
	}
	if w := e.do("DELETE", "/api/totp", `{"password":"langgenug123"}`); w.Code != 400 || e.h.auth.totpSecret("chefin") == "" {
		t.Fatalf("Ausschalten ohne Code: %d", w.Code)
	}
	if w := e.do("DELETE", "/api/users/chefin/totp", ""); w.Code != 400 {
		t.Fatalf("eigenes Konto über den Admin-Weg: %d", w.Code)
	}
	gast := lookSession(t, e.h, "gast", "viewer")
	if w := lookReq(e.ui, "DELETE", "/api/users/chefin/totp", nil, gast); w.Code != 403 {
		t.Fatalf("Leserolle setzt fremden Faktor zurück: %d", w.Code)
	}
	if w := lookReq(e.ui, "POST", "/api/totp/start", []byte(`{"password":"langgenug123"}`), gast); w.Code != 200 {
		t.Fatalf("Leserolle richtet eigenen Faktor ein: %d", w.Code)
	}
	if w := e.do("DELETE", "/api/totp", `{"password":"langgenug123","code":"`+e.codes[1]+`"}`); w.Code != 200 || e.h.auth.totpSecret("chefin") != "" {
		t.Fatalf("Ausschalten: %d %s", w.Code, w.Body)
	}
	if w := e.login(""); !hasSession(w) {
		t.Fatalf("Anmeldung ohne zweiten Faktor: %d", w.Code)
	}
}
