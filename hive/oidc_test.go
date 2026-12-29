package main

// Tests der OIDC-Anmeldung (oidc.go, oidcjwt.go) gegen einen nachgebauten Anbieter.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- nachgebauter Anbieter ----------

type fakeCode struct{ nonce, challenge string }

type fakeIdP struct {
	t           *testing.T
	srv         *httptest.Server
	rsaKey      *rsa.PrivateKey
	ecKey       *ecdsa.PrivateKey
	discIssuer  string   // "" = URL des Servers
	authMethods []string // token_endpoint_auth_methods_supported
	edit        func(hdr, claims map[string]any)
	post        func(tok string) string
	userinfo    map[string]any

	mu       sync.Mutex
	codes    map[string]fakeCode
	jwksHits int
	gotAuth  string
}

var (
	testRSAOnce sync.Once
	testRSAKey  *rsa.PrivateKey
)

func newFakeIdP(t *testing.T) *fakeIdP {
	testRSAOnce.Do(func() { testRSAKey, _ = rsa.GenerateKey(rand.Reader, 2048) })
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeIdP{t: t, rsaKey: testRSAKey, ecKey: ec, codes: map[string]fakeCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss := f.discIssuer
		if iss == "" {
			iss = f.srv.URL
		}
		d := map[string]any{"issuer": iss, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "userinfo_endpoint": f.srv.URL + "/userinfo", "code_challenge_methods_supported": []string{"S256"}}
		if f.authMethods != nil {
			d["token_endpoint_auth_methods_supported"] = f.authMethods
		}
		json.NewEncoder(w).Encode(d)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.jwksHits++
		f.mu.Unlock()
		enc := base64.RawURLEncoding.EncodeToString
		pub := f.ecKey.PublicKey
		ecb, _ := pub.Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			{"kty": "RSA", "kid": "rsa1", "use": "sig", "alg": "RS256", "n": enc(f.rsaKey.N.Bytes()), "e": enc(big.NewInt(int64(f.rsaKey.E)).Bytes())},
			{"kty": "RSA", "kid": "rsa-ps", "use": "sig", "n": enc(f.rsaKey.N.Bytes()), "e": enc(big.NewInt(int64(f.rsaKey.E)).Bytes())},
			{"kty": "EC", "kid": "ec1", "use": "sig", "crv": "P-256", "x": enc(ecb[1:33]), "y": enc(ecb[33:])},
			{"kty": "oct", "kid": "sym", "k": enc([]byte("geheim"))}, // muss übersprungen werden
		}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		c, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		if u, p, basic := r.BasicAuth(); basic {
			f.gotAuth = "basic:" + u + ":" + p
		} else if r.PostForm.Get("client_secret") != "" {
			f.gotAuth = "post:" + r.PostForm.Get("client_id") + ":" + r.PostForm.Get("client_secret")
		} else {
			f.gotAuth = "public:" + r.PostForm.Get("client_id")
		}
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || r.PostForm.Get("grant_type") != "authorization_code" || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge ||
			r.PostForm.Get("redirect_uri") != "https://hive.example/api/oidc/callback" {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"id_token": f.mint(c.nonce), "access_token": "at-123", "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at-123" || f.userinfo == nil {
			w.WriteHeader(401)
			return
		}
		json.NewEncoder(w).Encode(f.userinfo)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) claims(nonce string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": f.srv.URL, "sub": "sub-1", "aud": "hive", "exp": now + 300, "iat": now, "nonce": nonce,
		"preferred_username": "luis", "groups": []string{"leute"}}
}

func (f *fakeIdP) mint(nonce string) string {
	hdr := map[string]any{"alg": "RS256", "kid": "rsa1", "typ": "JWT"}
	cl := f.claims(nonce)
	if f.edit != nil {
		f.edit(hdr, cl)
	}
	tok := f.sign(hdr, cl)
	if f.post != nil {
		tok = f.post(tok)
	}
	return tok
}

func (f *fakeIdP) sign(hdr, cl map[string]any) string {
	enc := base64.RawURLEncoding.EncodeToString
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(cl)
	input := enc(hb) + "." + enc(cb)
	digest := sha256.Sum256([]byte(input))
	var sig []byte
	switch hdr["alg"] {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, f.rsaKey, crypto.SHA256, digest[:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, f.rsaKey, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, f.ecKey, digest[:])
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "HS256": // Verwechslung der Verfahren: öffentlicher Schlüssel als HMAC-Geheimnis
		der, _ := x509.MarshalPKIXPublicKey(&f.rsaKey.PublicKey)
		m := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		m.Write([]byte(input))
		sig = m.Sum(nil)
	case "none":
	}
	return input + "." + enc(sig)
}

// ---------- Hive mit OIDC ----------

type oidcEnv struct {
	h   *Hive
	mux http.Handler
	idp *fakeIdP
}

func newOIDCEnv(t *testing.T, mutate func(*OIDCConfig)) *oidcEnv {
	t.Helper()
	h := testHive(t)
	h.auth = NewAuth(h.st, "tok", false)
	h.auth.EnsureAdmin("admin", "langgenug123")
	h.oidc = newOIDCState(h.st)
	idp := newFakeIdP(t)
	c := defaultOIDCConfig()
	c.Enabled, c.Issuer, c.ClientID, c.ClientSecret, c.RedirectURL = true, idp.srv.URL, "hive", "geheim", "https://hive.example/api/oidc/callback"
	if mutate != nil {
		mutate(&c)
	}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if err := h.oidc.setConfig(c); err != nil {
		t.Fatal(err)
	}
	ui, _ := h.routes(false, "", http.NotFoundHandler())
	return &oidcEnv{h: h, mux: ui, idp: idp}
}

func (e *oidcEnv) do(method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.Header.Set("X-Requested-With", "hivornet")
	req.Host = "hive.example" // Host der Redirect-URL
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, req)
	return w
}

func cookieOf(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

// begin startet eine Anmeldung und lässt den Anbieter einen Code ausstellen.
func (e *oidcEnv) begin(t *testing.T, mode string, session *http.Cookie) (state, code string, cookie *http.Cookie) {
	t.Helper()
	var w *httptest.ResponseRecorder
	var target string
	if mode == "link" { // Verknüpfen nur per POST mit Passwort
		w = e.do("POST", "/api/oidc/link", `{"password":"langgenug123"}`, session)
		var res struct{ URL string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("Verknüpfen starten: %d %s", w.Code, w.Body)
		}
		target = res.URL
	} else {
		w = e.do("GET", "/api/oidc/start?mode="+mode, "", session)
		if w.Code != 302 {
			t.Fatalf("Start: %d %s", w.Code, w.Body)
		}
		target = w.Header().Get("Location")
	}
	loc, err := url.Parse(target)
	if err != nil || !strings.HasPrefix(loc.String(), e.idp.srv.URL+"/auth?") {
		t.Fatalf("Start leitet nicht zum Anbieter: %s", target)
	}
	q := loc.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "hive" || q.Get("code_challenge_method") != "S256" ||
		q.Get("redirect_uri") != "https://hive.example/api/oidc/callback" || q.Get("scope") != "openid profile email" || len(q.Get("nonce")) < 43 {
		t.Fatalf("Parameter: %v", q)
	}
	cookie = cookieOf(w, oidcCookie)
	if cookie == nil || cookie.Value != q.Get("state") || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/api/oidc/" {
		t.Fatalf("Cookie: %+v", cookie)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("Start ohne no-store")
	}
	code = randB64(16)
	e.idp.mu.Lock()
	e.idp.codes[code] = fakeCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	e.idp.mu.Unlock()
	return q.Get("state"), code, cookie
}

func (e *oidcEnv) callback(state, code string, cookie *http.Cookie) *httptest.ResponseRecorder {
	return e.do("GET", "/api/oidc/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), "", cookie)
}

// flow: ganze Anmeldung; liefert Ziel der Weiterleitung und das Sitzungs-Cookie.
func (e *oidcEnv) flow(t *testing.T, mode string, session *http.Cookie) (string, *http.Cookie) {
	t.Helper()
	state, code, c := e.begin(t, mode, session)
	w := e.callback(state, code, c)
	if w.Code != 302 {
		t.Fatalf("Callback: %d", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("Callback ohne no-store/no-referrer")
	}
	return w.Header().Get("Location"), cookieOf(w, cookieName)
}

func (e *oidcEnv) linkUser(t *testing.T, user, sub string) {
	t.Helper()
	if _, err := e.h.st.db.Exec(`UPDATE users SET oidc_iss = ?, oidc_sub = ? WHERE username = ?`, e.idp.srv.URL, sub, user); err != nil {
		t.Fatal(err)
	}
}

func (e *oidcEnv) passwordSession(t *testing.T, user string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := e.h.auth.startSession(rec, httptest.NewRequest("GET", "/", nil), user); err != nil {
		t.Fatal(err)
	}
	return rec.Result().Cookies()[0]
}

func (e *oidcEnv) me(t *testing.T, s *http.Cookie) map[string]any {
	t.Helper()
	w := e.do("GET", "/api/me", "", s)
	if w.Code != 200 {
		t.Fatalf("/api/me: %d", w.Code)
	}
	var m map[string]any
	json.Unmarshal(w.Body.Bytes(), &m)
	return m
}

func (e *oidcEnv) role(user string) string {
	var r string
	e.h.st.db.QueryRow(`SELECT role FROM users WHERE username = ?`, user).Scan(&r)
	return r
}

// ---------- Tests ----------

func TestOIDCLoginLinked(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AdminGroup = "hive-admins" })
	e.h.auth.CreateUser("luis", "langgenug123", "admin")
	e.linkUser(t, "luis", "sub-1")
	loc, s := e.flow(t, "login", nil)
	if loc != "/" || s == nil {
		t.Fatalf("Ziel %q, Sitzung %v", loc, s)
	}
	m := e.me(t, s)
	if m["username"] != "luis" || m["oidc_linked"] != true || m["has_password"] != true {
		t.Fatalf("/api/me: %v", m)
	}
	if e.role("luis") != "admin" {
		t.Fatal("Rolle eines verknüpften Kontos geändert")
	}
	if !strings.HasPrefix(e.idp.gotAuth, "basic:hive:geheim") {
		t.Fatalf("Client-Authentisierung: %s", e.idp.gotAuth)
	}
}

func TestOIDCClientAuthVariants(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "admin")
	e.linkUser(t, "luis", "sub-1")
	e.idp.authMethods = []string{"client_secret_post"}
	if loc, _ := e.flow(t, "login", nil); loc != "/" || e.idp.gotAuth != "post:hive:geheim" {
		t.Fatalf("post: %s %s", loc, e.idp.gotAuth)
	}
	c := e.h.oidc.config()
	c.ClientSecret = ""
	e.h.oidc.setConfig(c)
	if loc, _ := e.flow(t, "login", nil); loc != "/" || e.idp.gotAuth != "public:hive" {
		t.Fatalf("öffentlich: %s %s", loc, e.idp.gotAuth)
	}
}

func TestOIDCAutoCreateAdminGroupAndRoleSync(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate, c.AdminGroup = true, "hive-admins" })
	e.idp.edit = func(_, cl map[string]any) {
		cl["groups"] = []string{"leute", "hive-admins"}
		cl["preferred_username"] = " Luis "
	}
	loc, s := e.flow(t, "login", nil)
	if loc != "/" || s == nil {
		t.Fatalf("Ziel %q", loc)
	}
	if e.role("luis") != "admin" {
		t.Fatalf("Rolle %q statt admin", e.role("luis"))
	}
	m := e.me(t, s)
	if m["oidc_linked"] != true || m["has_password"] != false {
		t.Fatalf("/api/me: %v", m)
	}
	// Passwortanmeldung für das Konto ohne Passwort gelingt nie und bricht nichts ab
	for _, pw := range []string{"", "x", "langgenug123"} {
		if e.h.auth.Check("luis", pw) {
			t.Fatalf("Passwort %q angenommen", pw)
		}
	}
	w := e.do("POST", "/api/login", `{"username":"luis","password":""}`)
	if w.Code != 401 {
		t.Fatalf("Login ohne Passwort: %d", w.Code)
	}
	if w := e.do("POST", "/api/password", `{"current":"","new":"neuespasswort1"}`, s); w.Code != 400 {
		t.Fatalf("Passwort setzen ohne altes: %d", w.Code)
	}
	// Lösen der Verknüpfung ohne Passwort verweigert
	if w := e.do("DELETE", "/api/oidc/link", "", s); w.Code != 400 {
		t.Fatalf("Lösen ohne Passwort: %d", w.Code)
	}
	// Rolle wird angeglichen: nicht mehr in der Admin-Gruppe
	e.idp.edit = func(_, cl map[string]any) { cl["groups"] = "leute" }
	if loc, _ := e.flow(t, "login", nil); loc != "/" || e.role("luis") != "viewer" {
		t.Fatalf("Ziel %q, Rolle %q", loc, e.role("luis"))
	}
	e.idp.edit = func(_, cl map[string]any) { cl["groups"] = "hive-admins" }
	if e.flow(t, "login", nil); e.role("luis") != "admin" {
		t.Fatal("Rolle nicht wieder admin")
	}
	// Benutzerliste
	w = e.do("GET", "/api/users", "", e.passwordSession(t, "admin"))
	var users []map[string]any
	json.Unmarshal(w.Body.Bytes(), &users)
	found := false
	for _, u := range users {
		if u["username"] == "luis" {
			found = u["oidc"] == true && u["oidc_auto"] == true && u["has_password"] == false
		}
		if u["username"] == "admin" && (u["oidc"] != false || u["has_password"] != true) {
			t.Fatalf("admin: %v", u)
		}
	}
	if !found {
		t.Fatalf("Benutzerliste: %s", w.Body)
	}
}

func TestOIDCAutoCreateDefaultRoleAndUserinfo(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate, c.AdminGroup = true, "hive-admins" })
	// Name und Gruppen fehlen im ID-Token, kommen aus der Userinfo
	e.idp.edit = func(_, cl map[string]any) { delete(cl, "preferred_username"); delete(cl, "groups") }
	e.idp.userinfo = map[string]any{"sub": "sub-1", "preferred_username": "anna", "groups": []string{"hive-admins"}}
	if loc, _ := e.flow(t, "login", nil); loc != "/" || e.role("anna") != "admin" {
		t.Fatalf("Ziel %q, Rolle %q", loc, e.role("anna"))
	}
	// Userinfo mit anderem sub wird nicht verwendet
	e2 := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	e2.idp.edit = func(_, cl map[string]any) { delete(cl, "preferred_username") }
	e2.idp.userinfo = map[string]any{"sub": "anderer", "preferred_username": "admin2"}
	if loc, _ := e2.flow(t, "login", nil); loc != "/?oidc=name-ungueltig" {
		t.Fatalf("Ziel %q", loc)
	}
	// ohne Admin-Gruppe: Standardrolle viewer
	e3 := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	if loc, _ := e3.flow(t, "login", nil); loc != "/" || e3.role("luis") != "viewer" {
		t.Fatalf("Ziel %q, Rolle %q", loc, e3.role("luis"))
	}
}

func TestOIDCNameTakenAndNoAccount(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	e.idp.edit = func(_, cl map[string]any) { cl["preferred_username"] = "admin" }
	loc, s := e.flow(t, "login", nil)
	if loc != "/?oidc=name-vergeben" || s != nil {
		t.Fatalf("Ziel %q", loc)
	}
	var sub string
	e.h.st.db.QueryRow(`SELECT oidc_sub FROM users WHERE username = 'admin'`).Scan(&sub)
	if sub != "" {
		t.Fatal("Konto über den Namen verknüpft")
	}
	e2 := newOIDCEnv(t, nil) // ohne auto_create
	if loc, s := e2.flow(t, "login", nil); loc != "/?oidc=kein-konto" || s != nil {
		t.Fatalf("Ziel %q", loc)
	}
}

func TestOIDCStateChecks(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "admin")
	e.linkUser(t, "luis", "sub-1")
	state, code, c := e.begin(t, "login", nil)
	// fehlendes Cookie
	if w := e.callback(state, code, nil); w.Header().Get("Location") != "/?oidc=abgelaufen" {
		t.Fatalf("ohne Cookie: %s", w.Header().Get("Location"))
	}
	// Cookie mit anderem state
	_, _, c2 := e.begin(t, "login", nil)
	if w := e.callback(state, code, c2); w.Header().Get("Location") != "/?oidc=abgelaufen" {
		t.Fatalf("anderer state: %s", w.Header().Get("Location"))
	}
	// richtig: gelingt einmal, Wiederholung nicht
	if w := e.callback(state, code, c); w.Header().Get("Location") != "/" || cookieOf(w, cookieName) == nil {
		t.Fatalf("Anmeldung: %s", w.Header().Get("Location"))
	}
	if w := e.callback(state, code, c); w.Header().Get("Location") != "/?oidc=abgelaufen" {
		t.Fatalf("state wiederverwendet: %s", w.Header().Get("Location"))
	}
	// Fehler vom Anbieter
	state, _, c = e.begin(t, "login", nil)
	w := e.do("GET", "/api/oidc/callback?error=access_denied&state="+state, "", c)
	if w.Header().Get("Location") != "/?oidc=idp" {
		t.Fatalf("Fehler vom Anbieter: %s", w.Header().Get("Location"))
	}
	// abgelaufener Eintrag
	state, code, c = e.begin(t, "login", nil)
	e.h.oidc.mu.Lock()
	e.h.oidc.pending[state].created = time.Now().Add(-11 * time.Minute)
	e.h.oidc.mu.Unlock()
	if w := e.callback(state, code, c); w.Header().Get("Location") != "/?oidc=abgelaufen" {
		t.Fatalf("abgelaufen: %s", w.Header().Get("Location"))
	}
}

func TestOIDCTokenRejected(t *testing.T) {
	cases := []struct {
		name string
		edit func(hdr, cl map[string]any)
		post func(string) string
		ok   bool
	}{
		{name: "falsche nonce", edit: func(_, cl map[string]any) { cl["nonce"] = "falsch" }},
		{name: "falsches aud", edit: func(_, cl map[string]any) { cl["aud"] = "andere-app" }},
		{name: "mehrere aud ohne azp", edit: func(_, cl map[string]any) { cl["aud"] = []string{"hive", "andere-app"} }},
		{name: "mehrere aud mit azp", edit: func(_, cl map[string]any) { cl["aud"] = []string{"hive", "andere-app"}; cl["azp"] = "hive" }, ok: true},
		{name: "azp fremd", edit: func(_, cl map[string]any) { cl["azp"] = "andere-app" }},
		{name: "abgelaufen", edit: func(_, cl map[string]any) { cl["exp"] = time.Now().Add(-2 * time.Minute).Unix() }},
		{name: "knapp abgelaufen (Toleranz)", edit: func(_, cl map[string]any) { cl["exp"] = time.Now().Add(-30 * time.Second).Unix() }, ok: true},
		{name: "ohne exp", edit: func(_, cl map[string]any) { delete(cl, "exp") }},
		{name: "iat in der Zukunft", edit: func(_, cl map[string]any) { cl["iat"] = time.Now().Add(time.Hour).Unix() }},
		{name: "falscher iss", edit: func(_, cl map[string]any) { cl["iss"] = "https://boese.example" }},
		{name: "ohne sub", edit: func(_, cl map[string]any) { cl["sub"] = "" }},
		{name: "alg none", edit: func(hdr, _ map[string]any) { hdr["alg"] = "none" }},
		{name: "HS256 mit öffentlichem Schlüssel", edit: func(hdr, _ map[string]any) { hdr["alg"] = "HS256" }},
		{name: "HS256 mit kid sym", edit: func(hdr, _ map[string]any) { hdr["alg"] = "HS256"; hdr["kid"] = "sym" }},
		{name: "unbekanntes kid", edit: func(hdr, _ map[string]any) { hdr["kid"] = "unbekannt" }},
		{name: "kid passt nicht zum Verfahren", edit: func(hdr, _ map[string]any) { hdr["kid"] = "ec1" }},
		{name: "crit", edit: func(hdr, _ map[string]any) { hdr["crit"] = []string{"exp"} }},
		{name: "ES256", edit: func(hdr, _ map[string]any) { hdr["alg"] = "ES256"; hdr["kid"] = "ec1" }, ok: true},
		{name: "PS256", edit: func(hdr, _ map[string]any) { hdr["alg"] = "PS256"; hdr["kid"] = "rsa-ps" }, ok: true},
		{name: "ohne kid", edit: func(hdr, _ map[string]any) { delete(hdr, "kid") }, ok: true},
		{name: "Signatur manipuliert", post: func(tok string) string {
			p := strings.Split(tok, ".")
			sig, _ := base64.RawURLEncoding.DecodeString(p[2])
			sig[10] ^= 1
			return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
		}},
		{name: "Nutzlast manipuliert", post: func(tok string) string {
			p := strings.Split(tok, ".")
			b, _ := base64.RawURLEncoding.DecodeString(p[1])
			b = []byte(strings.Replace(string(b), `"sub-1"`, `"sub-2"`, 1))
			return p[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + p[2]
		}},
		{name: "kein JWS", post: func(string) string { return "abc.def" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newOIDCEnv(t, nil)
			e.h.auth.CreateUser("luis", "langgenug123", "admin")
			e.linkUser(t, "luis", "sub-1")
			e.idp.edit, e.idp.post = tc.edit, tc.post
			loc, s := e.flow(t, "login", nil)
			if tc.ok && (loc != "/" || s == nil) {
				t.Fatalf("abgelehnt: %s", loc)
			}
			if !tc.ok && (loc != "/?oidc=token" || s != nil) {
				t.Fatalf("angenommen: %s", loc)
			}
		})
	}
}

// Unbekanntes kid: das JWKS wird höchstens einmal pro Minute neu geladen.
func TestOIDCJWKSRefreshLimited(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "admin")
	e.linkUser(t, "luis", "sub-1")
	e.flow(t, "login", nil) // lädt das JWKS
	e.idp.edit = func(hdr, _ map[string]any) { hdr["kid"] = "neu" }
	for i := 0; i < 5; i++ {
		e.flow(t, "login", nil)
	}
	if e.idp.jwksHits != 1 {
		t.Fatalf("JWKS %d-mal geladen", e.idp.jwksHits)
	}
	e.h.oidc.mu.Lock()
	e.h.oidc.keysAt = time.Now().Add(-2 * time.Minute)
	e.h.oidc.mu.Unlock()
	e.flow(t, "login", nil)
	if e.idp.jwksHits != 2 {
		t.Fatalf("nach einer Minute nicht neu geladen: %d", e.idp.jwksHits)
	}
}

func TestOIDCLinkFlow(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "viewer")
	e.h.auth.CreateUser("anna", "langgenug123", "viewer")
	// Verknüpfen per GET gibt es nicht mehr
	w := e.do("GET", "/api/oidc/start?mode=link", "", e.passwordSession(t, "luis"))
	if w.Code != 302 || w.Header().Get("Location") != "/?oidc=passwort-noetig#/settings/zugang" || cookieOf(w, oidcCookie) != nil {
		t.Fatalf("GET mode=link: %d %s", w.Code, w.Header().Get("Location"))
	}
	// ohne Sitzung
	if w := e.do("POST", "/api/oidc/link", `{"password":"langgenug123"}`); w.Code != 401 {
		t.Fatalf("ohne Sitzung: %d", w.Code)
	}
	s := e.passwordSession(t, "luis")
	if loc, _ := e.flow(t, "link", s); loc != "/?oidc=verknuepft#/settings/zugang" {
		t.Fatalf("Verknüpfen: %s", loc)
	}
	if m := e.me(t, s); m["oidc_linked"] != true || m["has_password"] != true {
		t.Fatalf("/api/me: %v", m)
	}
	// jetzt klappt die Anmeldung als luis, die Rolle bleibt
	if loc, s2 := e.flow(t, "login", nil); loc != "/" || e.me(t, s2)["username"] != "luis" || e.role("luis") != "viewer" {
		t.Fatalf("Anmeldung nach Verknüpfen: %s", loc)
	}
	// dieselbe Identität für ein anderes Konto
	if loc, _ := e.flow(t, "link", e.passwordSession(t, "anna")); loc != "/?oidc=schon-verknuepft#/settings/zugang" {
		t.Fatalf("zweites Konto: %s", loc)
	}
	// Lösen (auch als Leserolle erlaubt)
	if w := e.do("DELETE", "/api/oidc/link", "", s); w.Code != 200 {
		t.Fatalf("Lösen: %d %s", w.Code, w.Body)
	}
	if m := e.me(t, s); m["oidc_linked"] != false {
		t.Fatal("Verknüpfung nicht gelöst")
	}
	if loc, _ := e.flow(t, "login", nil); loc != "/?oidc=kein-konto" {
		t.Fatalf("nach dem Lösen: %s", loc)
	}
	// Konto zwischen Start und Rückkehr gelöscht
	state, code, c := e.begin(t, "link", e.passwordSession(t, "anna"))
	e.h.st.db.Exec(`DELETE FROM users WHERE username = 'anna'`)
	if w := e.callback(state, code, c); w.Header().Get("Location") != "/?oidc=kein-konto#/settings/zugang" {
		t.Fatalf("gelöschtes Konto: %s", w.Header().Get("Location"))
	}
}

func TestOIDCConfigAPI(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("leser", "langgenug123", "viewer")
	viewer, admin := e.passwordSession(t, "leser"), e.passwordSession(t, "admin")
	if w := e.do("GET", "/api/oidc/config", "", viewer); w.Code != 403 {
		t.Fatalf("Leserolle liest Einstellungen: %d", w.Code)
	}
	if w := e.do("PUT", "/api/oidc/config", `{"enabled":false}`, viewer); w.Code != 403 {
		t.Fatalf("Leserolle schreibt: %d", w.Code)
	}
	if w := e.do("POST", "/api/oidc/test", "", viewer); w.Code != 403 {
		t.Fatalf("Leserolle testet: %d", w.Code)
	}
	if w := e.do("GET", "/api/oidc/config", ""); w.Code != 401 {
		t.Fatalf("ohne Anmeldung: %d", w.Code)
	}
	w := e.do("GET", "/api/oidc/config", "", admin)
	var m map[string]any
	json.Unmarshal(w.Body.Bytes(), &m)
	if w.Code != 200 || strings.Contains(w.Body.String(), "geheim") || m["secret_set"] != true || m["client_id"] != "hive" || m["scopes"] != "openid profile email" {
		t.Fatalf("GET: %d %s", w.Code, w.Body)
	}
	if _, ok := m["client_secret"]; ok {
		t.Fatal("client_secret in der Antwort")
	}
	// leeres Secret: unverändert; Antwort ohne Secret
	w = e.do("PUT", "/api/oidc/config", `{"label":"Mit Authentik anmelden","client_secret":""}`, admin)
	if w.Code != 200 || strings.Contains(w.Body.String(), "geheim") || e.h.oidc.config().ClientSecret != "geheim" || e.h.oidc.config().Label != "Mit Authentik anmelden" {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	w = e.do("PUT", "/api/oidc/config", `{"client_secret":"neu-geheim"}`, admin)
	if w.Code != 200 || strings.Contains(w.Body.String(), "neu-geheim") || e.h.oidc.config().ClientSecret != "neu-geheim" {
		t.Fatalf("Secret ändern: %d %s", w.Code, w.Body)
	}
	if w = e.do("PUT", "/api/oidc/config", `{"clear_secret":true}`, admin); e.h.oidc.config().ClientSecret != "" || !strings.Contains(w.Body.String(), `"secret_set":false`) {
		t.Fatalf("Secret löschen: %s", w.Body)
	}
	e.do("PUT", "/api/oidc/config", `{"client_secret":"x"}`, admin)
	if e.do("PUT", "/api/oidc/config", `{"client_secret":"-"}`, admin); e.h.oidc.config().ClientSecret != "" {
		t.Fatal("Secret mit - nicht gelöscht")
	}
	// Validierung
	bad := []string{
		`{"issuer":"http://idp.example"}`,
		`{"issuer":"ftp://idp.example"}`,
		`{"issuer":"https://user:pw@idp.example"}`,
		`{"issuer":"https://idp.example/#x"}`,
		`{"redirect_url":"http://hive.example/api/oidc/callback"}`,
		`{"redirect_url":"https://hive.example/anders"}`,
		`{"scopes":"profile email"}`,
		`{"username_claim":"Preferred-Username"}`,
		`{"groups_claim":"a.b"}`,
		`{"default_role":"root"}`,
		`{"label":"` + strings.Repeat("x", 41) + `"}`,
		`{"enabled":true,"client_id":""}`,
	}
	for _, b := range bad {
		if w := e.do("PUT", "/api/oidc/config", b, admin); w.Code != 400 {
			t.Errorf("%s: %d", b, w.Code)
		}
	}
	for _, b := range []string{`{"issuer":"http://localhost:9000/realms/x"}`, `{"issuer":"http://[::1]:9000"}`, `{"redirect_url":"http://127.0.0.1:8088/api/oidc/callback"}`} {
		if w := e.do("PUT", "/api/oidc/config", b, admin); w.Code != 200 {
			t.Errorf("%s: %d %s", b, w.Code, w.Body)
		}
	}
	// Vorgaben für leere Felder
	e.do("PUT", "/api/oidc/config", `{"scopes":"","username_claim":"","label":"","default_role":""}`, admin)
	if c := e.h.oidc.config(); c.Scopes != "openid profile email" || c.UsernameClaim != "preferred_username" || c.Label != oidcDefaultLabel || c.DefaultRole != "viewer" {
		t.Fatalf("Vorgaben: %+v", c)
	}
}

func TestOIDCInfo(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.Label = "Mit Pocket ID" })
	w := e.do("GET", "/api/oidc/info", "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"enabled":true,"label":"Mit Pocket ID"}` {
		t.Fatalf("info: %d %s", w.Code, w.Body)
	}
	c := e.h.oidc.config()
	c.Enabled = false
	e.h.oidc.setConfig(c)
	if w := e.do("GET", "/api/oidc/info", ""); !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("info aus: %s", w.Body)
	}
	if w := e.do("GET", "/api/oidc/start?mode=login", ""); w.Header().Get("Location") != "/?oidc=aus" {
		t.Fatalf("Start aus: %s", w.Header().Get("Location"))
	}
}

func TestOIDCDiscoveryChecks(t *testing.T) {
	e := newOIDCEnv(t, nil)
	admin := e.passwordSession(t, "admin")
	w := e.do("POST", "/api/oidc/test", "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) || !strings.Contains(w.Body.String(), `"keys":3`) {
		t.Fatalf("Test: %d %s", w.Code, w.Body)
	}
	e.idp.discIssuer = e.idp.srv.URL + "/anders"
	w = e.do("POST", "/api/oidc/test", "", admin)
	if w.Code != 502 || !strings.Contains(w.Body.String(), "Issuer") {
		t.Fatalf("falscher Issuer im Test: %d %s", w.Code, w.Body)
	}
	e.h.oidc.setConfig(e.h.oidc.config()) // Zwischenspeicher verwerfen
	if w := e.do("GET", "/api/oidc/start?mode=login", ""); w.Header().Get("Location") != "/?oidc=nicht-erreichbar" {
		t.Fatalf("Start mit falschem Issuer: %s", w.Header().Get("Location"))
	}
	if w := e.do("POST", "/api/oidc/test", `{"issuer":"http://idp.example"}`, admin); w.Code != 400 {
		t.Fatalf("http-Issuer im Test: %d", w.Code)
	}
	// Endpunkte der Discovery über http außerhalb von localhost
	if _, err := oidcURL("http://idp.example/token", "token_endpoint"); err == nil {
		t.Fatal("http-Endpunkt angenommen")
	}
	// Weiterleitung auf einen anderen Host wird nicht verfolgt
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/x", http.StatusFound)
	}))
	defer redir.Close()
	var v any
	if err := e.h.oidc.getJSON(t.Context(), redir.URL, &v); err == nil {
		t.Fatal("Weiterleitung auf anderen Host verfolgt")
	}
}

func TestOIDCCallbackThrottled(t *testing.T) {
	e := newOIDCEnv(t, nil)
	codes := map[string]int{}
	for i := 0; i < failsPerIP+2; i++ {
		state, _, c := e.begin(t, "login", nil) // gültiges Cookie, erfundener Code
		w := e.callback(state, "erfunden", c)
		codes[w.Header().Get("Location")]++
	}
	if codes["/?oidc=zu-viele"] != 2 {
		t.Fatalf("Drossel: %v", codes)
	}
}

func TestOIDCPendingLimits(t *testing.T) {
	o := newOIDCState(testStore(t))
	for i := 0; i < oidcPendingMax+50; i++ {
		o.addPending(randB64(8), &oidcPending{created: time.Now().Add(-time.Minute)})
	}
	if len(o.pending) != oidcPendingMax {
		t.Fatalf("Obergrenze: %d", len(o.pending))
	}
	n := 0
	for i := 0; i < oidcStartsPerIP+5; i++ {
		if o.startAllowed("203.0.113.7") {
			n++
		}
	}
	if n != oidcStartsPerIP || !o.startAllowed("203.0.113.8") {
		t.Fatalf("Starts je Adresse: %d", n)
	}
	// IPv6: je /64 20, je /48 zusammen 60
	n = 0
	for i := 0; i < 200; i++ {
		if o.startAllowed(fmt.Sprintf("2001:db8:5:%x::1", i)) {
			n++
		}
	}
	if n != oidcStartsPer48 || !o.startAllowed("2001:db8:6::1") {
		t.Fatalf("Starts je /48: %d", n)
	}
	// Obergrenze der Tabelle: neue Adressen abgewiesen, abgelaufene Einträge geräumt
	o.mu.Lock()
	for i := 0; len(o.starts) < oidcStartsMax; i++ {
		o.starts[fmt.Sprintf("x%d", i)] = &failInfo{n: 1, first: time.Now()}
	}
	o.mu.Unlock()
	if o.startAllowed("198.51.100.1") {
		t.Fatal("volle Tabelle nimmt neue Adressen an")
	}
	o.mu.Lock()
	for _, f := range o.starts {
		f.first = time.Now().Add(-time.Hour)
	}
	o.mu.Unlock()
	if !o.startAllowed("198.51.100.1") || len(o.starts) > 10 {
		t.Fatalf("nicht aufgeräumt: %d", len(o.starts))
	}
}

// B3: Eine Flut von Starts aus vielen Adressen verdrängt nur ältere Einträge, der echte
// Nutzer kommt danach durch.
func TestOIDCPendingFloodEvicts(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "admin")
	e.linkUser(t, "luis", "sub-1")
	for i := 0; i < oidcPendingMax+20; i++ {
		req := httptest.NewRequest("GET", "/api/oidc/start?mode=login", nil)
		req.Host = "hive.example"
		req.RemoteAddr = fmt.Sprintf("10.%d.%d.1:1234", i/250, i%250)
		w := httptest.NewRecorder()
		e.mux.ServeHTTP(w, req)
		if w.Code != 302 || !strings.HasPrefix(w.Header().Get("Location"), e.idp.srv.URL) {
			t.Fatalf("Start %d: %s", i, w.Header().Get("Location"))
		}
	}
	if loc, s := e.flow(t, "login", nil); loc != "/" || s == nil {
		t.Fatalf("echter Nutzer: %s", loc)
	}
}

func (e *oidcEnv) serve(req *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req.Header.Set("X-Requested-With", "hivornet")
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, req)
	return w
}

// B1: Verknüpfen braucht das Passwort. Eine gestohlene Sitzung allein verknüpft nichts.
func TestOIDCLinkNeedsPassword(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	e.h.auth.CreateUser("luis", "langgenug123", "viewer")
	stolen := e.passwordSession(t, "luis")
	for _, body := range []string{`{}`, `{"password":""}`, `{"password":"falschfalsch"}`} {
		w := e.do("POST", "/api/oidc/link", body, stolen)
		if w.Code != 401 || !strings.Contains(w.Body.String(), "Passwort falsch") || cookieOf(w, oidcCookie) != nil {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	e.h.oidc.mu.Lock()
	n := len(e.h.oidc.pending)
	e.h.oidc.mu.Unlock()
	if n != 0 {
		t.Fatal("offene Anmeldung ohne Passwort angelegt")
	}
	var sub string
	e.h.st.db.QueryRow(`SELECT oidc_sub FROM users WHERE username = 'luis'`).Scan(&sub)
	if sub != "" {
		t.Fatal("verknüpft")
	}
	// Drossel wie beim Login
	codes := map[int]int{}
	for i := 0; i < failsPerIP; i++ {
		codes[e.do("POST", "/api/oidc/link", `{"password":"falschfalsch"}`, stolen).Code]++
	}
	if codes[429] == 0 {
		t.Fatalf("keine Drossel: %v", codes)
	}
	// Konto ohne Passwort (über OIDC angelegt)
	e2 := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	_, s := e2.flow(t, "login", nil)
	if w := e2.do("POST", "/api/oidc/link", `{"password":""}`, s); w.Code != 400 {
		t.Fatalf("Konto ohne Passwort: %d", w.Code)
	}
	// SSO aus
	c := e2.h.oidc.config()
	c.Enabled = false
	e2.h.oidc.setConfig(c)
	e2.h.auth.CreateUser("anna", "langgenug123", "viewer")
	if w := e2.do("POST", "/api/oidc/link", `{"password":"langgenug123"}`, e2.passwordSession(t, "anna")); w.Code != 400 {
		t.Fatalf("SSO aus: %d", w.Code)
	}
	// ohne Header (CSRF)
	req := httptest.NewRequest("POST", "/api/oidc/link", strings.NewReader(`{"password":"langgenug123"}`))
	req.Host = "hive.example"
	req.AddCookie(stolen)
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("ohne Header: %d", w.Code)
	}
}

// B2: Ist die Sitzung, die das Verknüpfen begann, weg oder abgelaufen, wird nicht verknüpft.
func TestOIDCLinkSessionGone(t *testing.T) {
	for _, kill := range []string{`DELETE FROM auth_sessions`, `UPDATE auth_sessions SET expires = 1`} {
		e := newOIDCEnv(t, nil)
		e.h.auth.CreateUser("luis", "langgenug123", "viewer")
		state, code, c := e.begin(t, "link", e.passwordSession(t, "luis"))
		e.h.st.db.Exec(kill)
		if w := e.callback(state, code, c); w.Header().Get("Location") != "/?oidc=nicht-angemeldet#/settings/zugang" {
			t.Fatalf("%s: %s", kill, w.Header().Get("Location"))
		}
		var sub string
		e.h.st.db.QueryRow(`SELECT oidc_sub FROM users WHERE username = 'luis'`).Scan(&sub)
		if sub != "" {
			t.Fatal("trotzdem verknüpft")
		}
	}
}

func TestOIDCAdminUnlink(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	e.h.auth.CreateUser("luis", "langgenug123", "viewer")
	e.linkUser(t, "luis", "sub-9")
	e.h.st.db.Exec(`UPDATE users SET oidc_auto = 1 WHERE username = 'luis'`)
	admin := e.passwordSession(t, "admin")
	if w := e.do("DELETE", "/api/users/luis/oidc", "", e.passwordSession(t, "luis")); w.Code != 403 {
		t.Fatalf("Leserolle: %d", w.Code)
	}
	if w := e.do("DELETE", "/api/users/niemand/oidc", "", admin); w.Code != 404 {
		t.Fatalf("unbekannt: %d", w.Code)
	}
	if w := e.do("DELETE", "/api/users/luis/oidc", "", admin); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
		t.Fatalf("Lösen: %d %s", w.Code, w.Body)
	}
	var sub string
	var auto int
	e.h.st.db.QueryRow(`SELECT oidc_sub, oidc_auto FROM users WHERE username = 'luis'`).Scan(&sub, &auto)
	if sub != "" || auto != 0 {
		t.Fatalf("nicht gelöst: %q %d", sub, auto)
	}
	e.idp.edit = func(_, cl map[string]any) { cl["preferred_username"] = "nurso" }
	e.flow(t, "login", nil)
	if w := e.do("DELETE", "/api/users/nurso/oidc", "", admin); w.Code != 400 {
		t.Fatalf("Konto ohne Passwort: %d", w.Code)
	}
}

// B4: Fehlt der Gruppen-Claim, bleibt die Rolle eines Auto-Kontos; B8: der letzte Admin bleibt.
func TestOIDCRoleSyncNeedsGroups(t *testing.T) {
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate, c.AdminGroup = true, "hive-admins" })
	e.idp.edit = func(_, cl map[string]any) { cl["groups"] = []string{"hive-admins"} }
	e.flow(t, "login", nil)
	if e.role("luis") != "admin" {
		t.Fatal("nicht admin")
	}
	e.idp.edit = func(_, cl map[string]any) { delete(cl, "groups") } // keine Userinfo hinterlegt
	if loc, _ := e.flow(t, "login", nil); loc != "/" || e.role("luis") != "admin" {
		t.Fatalf("ohne Gruppen-Claim herabgestuft: %s %s", loc, e.role("luis"))
	}
	e.idp.userinfo = map[string]any{"sub": "sub-1", "groups": []string{"leute"}} // Userinfo liefert Gruppen
	if e.flow(t, "login", nil); e.role("luis") != "viewer" {
		t.Fatal("Gruppen aus der Userinfo nicht verwendet")
	}
	// letzter Admin
	e.idp.edit, e.idp.userinfo = func(_, cl map[string]any) { cl["groups"] = "hive-admins" }, nil
	e.flow(t, "login", nil)
	e.h.st.db.Exec(`UPDATE users SET role = 'viewer' WHERE username = 'admin'`)
	e.idp.edit = func(_, cl map[string]any) { cl["groups"] = "leute" }
	if e.flow(t, "login", nil); e.role("luis") != "admin" {
		t.Fatal("letzten Admin herabgestuft")
	}
}

// B5: Der Name aus dem Claim muss vor dem Kleinschreiben ASCII sein.
func TestOIDCUsernameASCII(t *testing.T) {
	for _, name := range []string{"Kate", "ädmin", "ADMİN", "a", "1abc", "luis@example.org"} {
		e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
		e.idp.edit = func(_, cl map[string]any) { cl["preferred_username"] = name }
		if loc, _ := e.flow(t, "login", nil); loc != "/?oidc=name-ungueltig" {
			t.Fatalf("%q: %s", name, loc)
		}
	}
	e := newOIDCEnv(t, func(c *OIDCConfig) { c.AutoCreate = true })
	e.idp.edit = func(_, cl map[string]any) { cl["preferred_username"] = "Kate.M" }
	if loc, _ := e.flow(t, "login", nil); loc != "/" || e.role("kate.m") != "viewer" {
		t.Fatalf("Kate.M: %s", loc)
	}
}

// B6: Start unter einem anderen Host wird auf den Host der Redirect-URL umgeleitet.
func TestOIDCHostMismatch(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "viewer")
	req := httptest.NewRequest("GET", "/api/oidc/start?mode=login&x=https://boese.example", nil)
	req.Host = "192.168.1.5:8088"
	w := e.serve(req)
	if w.Code != 302 || w.Header().Get("Location") != "https://hive.example/api/oidc/start?mode=login&umgeleitet=1" || cookieOf(w, oidcCookie) != nil {
		t.Fatalf("Umleitung: %d %s", w.Code, w.Header().Get("Location"))
	}
	req = httptest.NewRequest("GET", "/api/oidc/start?mode=login&umgeleitet=1", nil)
	req.Host = "192.168.1.5:8088"
	if w := e.serve(req); w.Header().Get("Location") != "/?oidc=andere-adresse" {
		t.Fatalf("Schleife: %s", w.Header().Get("Location"))
	}
	req = httptest.NewRequest("POST", "/api/oidc/link", strings.NewReader(`{"password":"langgenug123"}`))
	req.Host = "192.168.1.5:8088"
	w = e.serve(req, e.passwordSession(t, "luis"))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "https://hive.example") {
		t.Fatalf("Verknüpfen unter anderem Host: %d %s", w.Code, w.Body)
	}
}

// Cookie: über https __Host-hv_oidc mit Path=/ und Secure; der Callback liest genau dieses.
func TestOIDCHostCookie(t *testing.T) {
	e := newOIDCEnv(t, nil)
	e.h.auth.CreateUser("luis", "langgenug123", "admin")
	e.linkUser(t, "luis", "sub-1")
	req := httptest.NewRequest("GET", "/api/oidc/start?mode=login", nil)
	req.Host = "hive.example"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := e.serve(req)
	c := cookieOf(w, oidcCookieHost)
	if w.Code != 302 || c == nil || c.Path != "/" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || cookieOf(w, oidcCookie) != nil {
		t.Fatalf("Cookie: %+v", c)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	q := loc.Query()
	code := randB64(16)
	e.idp.mu.Lock()
	e.idp.codes[code] = fakeCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	e.idp.mu.Unlock()
	cb := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/oidc/callback?code="+code+"&state="+q.Get("state"), nil)
		req.Host = "hive.example"
		req.Header.Set("X-Forwarded-Proto", "https")
		return e.serve(req, cookie)
	}
	// dasselbe state als hv_oidc zählt über https nicht
	if w := cb(&http.Cookie{Name: oidcCookie, Value: q.Get("state")}); w.Header().Get("Location") != "/?oidc=abgelaufen" {
		t.Fatalf("hv_oidc über https: %s", w.Header().Get("Location"))
	}
	// der Eintrag wird erst nach passendem Cookie entnommen, das richtige Cookie gelingt also noch
	if w := cb(c); w.Header().Get("Location") != "/" || cookieOf(w, cookieName) == nil {
		t.Fatalf("__Host-Cookie: %s", w.Header().Get("Location"))
	}
}
