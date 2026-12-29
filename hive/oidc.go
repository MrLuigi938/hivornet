package main

// Anmeldung über OpenID Connect (Authorization Code Flow mit PKCE), z. B. mit Authentik,
// Keycloak oder Pocket ID. Konten werden nur über Issuer und Subject zugeordnet, nie über
// den Benutzernamen: Ein Nutzer beim Anbieter könnte sich sonst "admin" nennen und das
// Konto übernehmen. Prüfung der ID-Tokens in oidcjwt.go, Beschreibung in docs/OIDC.md.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	oidcCookie       = "hv_oidc"
	oidcCookieHost   = "__Host-hv_oidc" // über https
	oidcPendingTTL   = 10 * time.Minute
	oidcPendingMax   = 500
	oidcStartsPerIP  = 20    // Anmeldestarts je Adresse (IPv6 je /64) in zehn Minuten
	oidcStartsPer48  = 60    // zusätzlich je IPv6-/48
	oidcStartsMax    = 20000 // Einträge der Startgrenze
	oidcDiscoveryTTL = time.Hour
	oidcJWKSRefresh  = time.Minute // unbekannte kid: höchstens einmal pro Minute neu laden
	oidcMaxBody      = 1 << 20
	oidcTimeout      = 10 * time.Second
	oidcLabelMax     = 40
)

// oidcDefaultLabel: Beschriftung des Knopfs, solange der Admin keine eigene einträgt.
var oidcDefaultLabel = N("Mit SSO anmelden")

var (
	oidcClaimRe   = regexp.MustCompile(`^[a-z_]{1,64}$`)
	oidcRawNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{1,31}$`) // Benutzername aus dem Claim vor dem Kleinschreiben
)

// OIDCConfig liegt als JSON im kv-Eintrag "oidc". Das Client-Secret gibt die API nie heraus.
type OIDCConfig struct {
	Enabled       bool   `json:"enabled"`
	Issuer        string `json:"issuer"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	RedirectURL   string `json:"redirect_url"`
	Scopes        string `json:"scopes"`
	UsernameClaim string `json:"username_claim"`
	AutoCreate    bool   `json:"auto_create"`
	DefaultRole   string `json:"default_role"`
	GroupsClaim   string `json:"groups_claim"`
	AdminGroup    string `json:"admin_group"`
	Label         string `json:"label"`
}

func defaultOIDCConfig() OIDCConfig {
	return OIDCConfig{Scopes: "openid profile email", UsernameClaim: "preferred_username", DefaultRole: "viewer",
		GroupsClaim: "groups", Label: oidcDefaultLabel}
}

// ready: eingeschaltet und vollständig genug für eine Anmeldung.
func (c OIDCConfig) ready() bool {
	return c.Enabled && c.Issuer != "" && c.ClientID != "" && c.RedirectURL != ""
}

func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// oidcURL prüft eine URL: https, außer für localhost, 127.0.0.1 und [::1]; ohne
// Benutzerangaben und Fragment.
func oidcURL(raw, what string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" || hasCtl(raw) {
		return nil, fmt.Errorf("%s ist keine gültige URL", what)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s darf keine Benutzerangaben enthalten", what)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, fmt.Errorf("%s darf kein Fragment (#) enthalten", what)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if h := u.Hostname(); h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return nil, fmt.Errorf("%s muss mit https:// beginnen (http:// nur für localhost)", what)
		}
	default:
		return nil, fmt.Errorf("%s muss mit https:// beginnen", what)
	}
	return u, nil
}

// normalize prüft die Einstellungen und setzt Vorgaben für leere Felder.
func (c *OIDCConfig) normalize() error {
	c.Issuer = strings.TrimSpace(c.Issuer)
	c.ClientID = strings.TrimSpace(c.ClientID)
	c.RedirectURL = strings.TrimSpace(c.RedirectURL)
	c.AdminGroup = strings.TrimSpace(c.AdminGroup)
	c.Label = strings.TrimSpace(c.Label)
	if c.Issuer != "" {
		if len(c.Issuer) > 512 {
			return errors.New("Issuer ist zu lang")
		}
		u, err := oidcURL(c.Issuer, "Issuer")
		if err != nil {
			return err
		}
		if u.RawQuery != "" || strings.Contains(c.Issuer, "?") {
			return errors.New("Issuer darf keine Abfrage (?) enthalten")
		}
	}
	if c.RedirectURL != "" {
		if len(c.RedirectURL) > 512 {
			return errors.New("Redirect-URL ist zu lang")
		}
		u, err := oidcURL(c.RedirectURL, "Redirect-URL")
		if err != nil {
			return err
		}
		if u.RawQuery != "" || !strings.HasSuffix(u.Path, "/api/oidc/callback") {
			return errors.New("Redirect-URL muss auf /api/oidc/callback enden, z. B. https://hive.example/api/oidc/callback")
		}
	}
	if len(c.ClientID) > 256 || hasCtl(c.ClientID) {
		return errors.New("Client-ID ist zu lang oder enthält Steuerzeichen")
	}
	if len(c.ClientSecret) > 1024 || hasCtl(c.ClientSecret) {
		return errors.New("Client-Secret ist zu lang oder enthält Steuerzeichen")
	}
	scopes := strings.Fields(c.Scopes)
	if len(scopes) == 0 {
		scopes = strings.Fields(defaultOIDCConfig().Scopes)
	}
	if len(scopes) > 20 {
		return errors.New("zu viele Scopes (höchstens 20)")
	}
	for _, s := range scopes {
		if len(s) > 64 || strings.ContainsAny(s, `"\`) || hasCtl(s) || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r > 0x7e }) {
			return fmt.Errorf("ungültiger Scope %q", trunc(s, 40))
		}
	}
	if !slices.Contains(scopes, "openid") {
		return errors.New("Die Scopes müssen openid enthalten")
	}
	c.Scopes = strings.Join(slices.Compact(scopes), " ")
	if c.UsernameClaim = strings.TrimSpace(c.UsernameClaim); c.UsernameClaim == "" {
		c.UsernameClaim = "preferred_username"
	}
	if !oidcClaimRe.MatchString(c.UsernameClaim) {
		return errors.New("Claim für den Benutzernamen: nur Kleinbuchstaben und Unterstrich, höchstens 64 Zeichen")
	}
	if c.GroupsClaim = strings.TrimSpace(c.GroupsClaim); c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	if !oidcClaimRe.MatchString(c.GroupsClaim) {
		return errors.New("Claim für die Gruppen: nur Kleinbuchstaben und Unterstrich, höchstens 64 Zeichen")
	}
	if c.DefaultRole == "" {
		c.DefaultRole = "viewer"
	}
	if c.DefaultRole != "viewer" && c.DefaultRole != "admin" {
		return errors.New("Standardrolle muss viewer oder admin sein")
	}
	if len(c.AdminGroup) > 256 || hasCtl(c.AdminGroup) {
		return errors.New("Admin-Gruppe ist zu lang oder enthält Steuerzeichen")
	}
	if c.Label == "" {
		c.Label = oidcDefaultLabel
	}
	if utf8.RuneCountInString(c.Label) > oidcLabelMax || hasCtl(c.Label) {
		return fmt.Errorf("Knopftext: höchstens %d Zeichen", oidcLabelMax)
	}
	if c.Enabled && !c.ready() {
		return errors.New("Zum Einschalten braucht es Issuer, Client-ID und Redirect-URL")
	}
	return nil
}

// oidcDiscovery: die benötigten Felder aus /.well-known/openid-configuration.
type oidcDiscovery struct {
	Issuer           string   `json:"issuer"`
	AuthEndpoint     string   `json:"authorization_endpoint"`
	TokenEndpoint    string   `json:"token_endpoint"`
	UserinfoEndpoint string   `json:"userinfo_endpoint"`
	JWKSURI          string   `json:"jwks_uri"`
	AuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	PKCEMethods      []string `json:"code_challenge_methods_supported"`
	Algs             []string `json:"id_token_signing_alg_values_supported"`
}

type oidcPending struct {
	nonce, verifier, mode, user, issuer string
	sess                                string // beim Verknüpfen: tokenHash der Sitzung
	created                             time.Time
}

// oidcState: Einstellungen, Zwischenspeicher für Discovery und Schlüssel, offene Anmeldungen.
type oidcState struct {
	st     *Store
	client *http.Client // für Tests austauschbar

	mu          sync.Mutex
	cfg         OIDCConfig
	disc        *oidcDiscovery
	discAt      time.Time
	keys        []jwkKey
	keysAt      time.Time // letzter Abruf des JWKS
	keysFrom    string    // jwks_uri des Abrufs
	pending     map[string]*oidcPending
	starts      map[string]*failInfo
	startsSwept time.Time
}

func newOIDCState(st *Store) *oidcState {
	o := &oidcState{st: st, client: newOIDCClient(nil), pending: map[string]*oidcPending{}, starts: map[string]*failInfo{}}
	o.cfg = defaultOIDCConfig()
	if v, ok := st.GetKV("oidc"); ok {
		c := defaultOIDCConfig()
		if json.Unmarshal([]byte(v), &c) == nil {
			o.cfg = c
		}
	}
	return o
}

// newOIDCClient: Zeitgrenze, höchstens drei Weiterleitungen und nur auf denselben Host,
// nie von https auf http.
func newOIDCClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Timeout: oidcTimeout, Transport: rt, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("zu viele Weiterleitungen")
		}
		if req.URL.Host != via[0].URL.Host {
			return errors.New("Weiterleitung auf einen anderen Host")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("Weiterleitung von https auf http")
		}
		return nil
	}}
}

func (o *oidcState) config() OIDCConfig {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cfg
}

// setConfig speichert die Einstellungen und verwirft Discovery und Schlüssel.
func (o *oidcState) setConfig(c OIDCConfig) error {
	b, _ := json.Marshal(c)
	if err := o.st.SetKV("oidc", string(b)); err != nil {
		return err
	}
	o.mu.Lock()
	o.cfg, o.disc, o.keys, o.keysAt, o.keysFrom = c, nil, nil, time.Time{}, ""
	o.mu.Unlock()
	return nil
}

// fetch holt eine Antwort (höchstens oidcMaxBody) und prüft den Status.
func (o *oidcState) fetch(req *http.Request) ([]byte, int, error) {
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxBody+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(b) > oidcMaxBody {
		return nil, resp.StatusCode, errors.New("Antwort größer als 1 MiB")
	}
	return b, resp.StatusCode, nil
}

func (o *oidcState) getJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	b, code, err := o.fetch(req)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("HTTP %d", code)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errors.New("kein gültiges JSON")
	}
	return nil
}

// discoverFresh holt das Discovery-Dokument ohne Zwischenspeicher und prüft es.
func (o *oidcState) discoverFresh(ctx context.Context, issuer string) (*oidcDiscovery, error) {
	u := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	var d oidcDiscovery
	if err := o.getJSON(ctx, u, &d); err != nil {
		return nil, fmt.Errorf("Discovery-Dokument (%s) nicht abrufbar: %v", u, err)
	}
	if d.Issuer != issuer {
		return nil, fmt.Errorf("Der Anbieter meldet den Issuer %q, eingetragen ist %q. Beide müssen exakt gleich sein (auch der Schrägstrich am Ende)", trunc(d.Issuer, 200), issuer)
	}
	for _, e := range []struct{ v, name string }{{d.AuthEndpoint, "authorization_endpoint"}, {d.TokenEndpoint, "token_endpoint"}, {d.JWKSURI, "jwks_uri"}} {
		if e.v == "" {
			return nil, fmt.Errorf("Im Discovery-Dokument fehlt %s", e.name)
		}
		if _, err := oidcURL(e.v, e.name); err != nil {
			return nil, err
		}
	}
	if d.UserinfoEndpoint != "" {
		if _, err := oidcURL(d.UserinfoEndpoint, "userinfo_endpoint"); err != nil {
			return nil, err
		}
	}
	return &d, nil
}

// discover liefert das Discovery-Dokument aus dem Zwischenspeicher (eine Stunde).
func (o *oidcState) discover(ctx context.Context) (*oidcDiscovery, OIDCConfig, error) {
	o.mu.Lock()
	cfg, d, at := o.cfg, o.disc, o.discAt
	o.mu.Unlock()
	if d != nil && time.Since(at) < oidcDiscoveryTTL {
		return d, cfg, nil
	}
	d, err := o.discoverFresh(ctx, cfg.Issuer)
	if err != nil {
		return nil, cfg, err
	}
	o.mu.Lock()
	if o.cfg.Issuer == cfg.Issuer { // Einstellungen inzwischen geändert: nicht speichern
		o.disc, o.discAt = d, time.Now()
	}
	o.mu.Unlock()
	return d, cfg, nil
}

func (o *oidcState) fetchJWKS(ctx context.Context, uri string) ([]jwkKey, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	b, code, err := o.fetch(req)
	if err != nil {
		return nil, fmt.Errorf("JWKS nicht abrufbar: %v", err)
	}
	if code != 200 {
		return nil, fmt.Errorf("JWKS nicht abrufbar: HTTP %d", code)
	}
	keys, _, err := parseJWKS(b)
	return keys, err
}

// keysFor liefert die Schlüssel für einen Token-Kopf. Kennt der Zwischenspeicher keinen
// passenden Schlüssel, lädt er das JWKS neu, höchstens einmal pro Minute.
func (o *oidcState) keysFor(ctx context.Context, uri string, hdr jwtHeader) ([]jwkKey, error) {
	o.mu.Lock()
	keys, at, from := o.keys, o.keysAt, o.keysFrom
	o.mu.Unlock()
	fresh := from == uri && time.Since(at) < oidcDiscoveryTTL
	if fresh {
		if c := pickJWKs(keys, hdr); len(c) > 0 {
			return c, nil
		}
		if time.Since(at) < oidcJWKSRefresh {
			return nil, errors.New("kein passender Schlüssel im JWKS (kid unbekannt)")
		}
	}
	keys, err := o.fetchJWKS(ctx, uri)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	o.keys, o.keysAt, o.keysFrom = keys, time.Now(), uri
	o.mu.Unlock()
	if c := pickJWKs(keys, hdr); len(c) > 0 {
		return c, nil
	}
	return nil, errors.New("kein passender Schlüssel im JWKS (kid unbekannt)")
}

// verifyIDToken prüft Signatur und Claims eines ID-Tokens.
func (o *oidcState) verifyIDToken(ctx context.Context, raw string, d *oidcDiscovery, cfg OIDCConfig, nonce string) (*idClaims, error) {
	hdr, input, payload, sig, err := splitJWS(raw)
	if err != nil {
		return nil, err
	}
	keys, err := o.keysFor(ctx, d.JWKSURI, hdr)
	if err != nil {
		return nil, err
	}
	ok := false
	for _, k := range keys {
		if verifySig(hdr.Alg, k.pub, input, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, errors.New("Signatur des ID-Tokens ungültig")
	}
	return checkClaims(payload, cfg.Issuer, cfg.ClientID, nonce, time.Now())
}

// ---- Admin-Einstellungen ----

// oidcConfigView: Einstellungen ohne Client-Secret, dafür secret_set.
func oidcConfigView(c OIDCConfig) map[string]any {
	return map[string]any{"enabled": c.Enabled, "issuer": c.Issuer, "client_id": c.ClientID, "secret_set": c.ClientSecret != "",
		"redirect_url": c.RedirectURL, "scopes": c.Scopes, "username_claim": c.UsernameClaim, "auto_create": c.AutoCreate,
		"default_role": c.DefaultRole, "groups_claim": c.GroupsClaim, "admin_group": c.AdminGroup, "label": c.Label}
}

func (h *Hive) oidcConfigGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, oidcConfigView(h.oidc.config()))
}

// oidcConfigPut: Felder, die fehlen, bleiben unverändert. client_secret: leer = unverändert,
// "-" oder clear_secret = löschen.
func (h *Hive) oidcConfigPut(w http.ResponseWriter, r *http.Request) {
	old := h.oidc.config()
	var req struct {
		OIDCConfig
		ClearSecret bool `json:"clear_secret"`
	}
	req.OIDCConfig = old
	req.ClientSecret = ""
	if readJSON(w, r, &req) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	c := req.OIDCConfig
	switch s := strings.TrimSpace(c.ClientSecret); {
	case req.ClearSecret || s == "-":
		c.ClientSecret = ""
	case s == "":
		c.ClientSecret = old.ClientSecret
	default:
		c.ClientSecret = s
	}
	if err := c.normalize(); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	if err := h.oidc.setConfig(c); err != nil {
		httpErr(w, 500, err.Error())
		return
	}
	log.Printf("OIDC: Einstellungen geändert von %s (eingeschaltet: %v)", h.auth.User(r), c.Enabled)
	writeJSON(w, oidcConfigView(c))
}

// oidcTest führt die Discovery aus und holt die Schlüssel. Ohne Body oder mit leerem issuer
// gilt der gespeicherte Issuer, sonst der übergebene (Prüfen vor dem Speichern).
func (h *Hive) oidcTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Issuer string `json:"issuer"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			httpErr(w, 400, "ungültige Anfrage")
			return
		}
	}
	issuer := strings.TrimSpace(req.Issuer)
	if issuer == "" {
		issuer = h.oidc.config().Issuer
	}
	if issuer == "" {
		httpErr(w, 400, "Kein Issuer eingetragen")
		return
	}
	c := defaultOIDCConfig()
	c.Issuer = issuer
	if err := c.normalize(); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*oidcTimeout)
	defer cancel()
	d, err := h.oidc.discoverFresh(ctx, c.Issuer)
	if err != nil {
		httpErr(w, 502, err.Error())
		return
	}
	keys, err := h.oidc.fetchJWKS(ctx, d.JWKSURI)
	if err != nil {
		httpErr(w, 502, err.Error())
		return
	}
	if len(keys) == 0 {
		httpErr(w, 502, "Das JWKS des Anbieters enthält keinen brauchbaren Signaturschlüssel (RSA ab 2048 Bit, EC P-256/384/521 oder Ed25519)")
		return
	}
	pkce := len(d.PKCEMethods) == 0 || slices.Contains(d.PKCEMethods, "S256")
	writeJSON(w, map[string]any{"ok": true, "issuer": d.Issuer, "authorization_endpoint": d.AuthEndpoint, "token_endpoint": d.TokenEndpoint,
		"userinfo": d.UserinfoEndpoint != "", "pkce_s256": pkce, "auth_method": tokenAuthMethod(d), "keys": len(keys)})
}

// ---- Öffentliche Info und Ablauf ----

func (h *Hive) oidcInfo(w http.ResponseWriter, r *http.Request) {
	c := h.oidc.config()
	writeJSON(w, map[string]any{"enabled": c.ready(), "label": c.Label})
}

func randB64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// startKeys: Schlüssel der Startgrenze mit ihrer Grenze. IPv4 je Adresse, IPv6 je /64 und
// zusätzlich je /48 (sonst hätte ein Angreifer mit einem /48 65536 eigene Kontingente).
func startKeys(ip string) map[string]int {
	keys := map[string]int{failKey(ip): oidcStartsPerIP}
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		keys[p.Mask(net.CIDRMask(48, 128)).String()+"/48"] = oidcStartsPer48
	}
	return keys
}

// startAllowed begrenzt die Anmeldestarts. Abgelaufene Einträge räumt es höchstens einmal
// pro Minute auf; ist die Tabelle trotzdem voll, gibt es keine neuen Starts von neuen
// Adressen (bekannte Adressen zählen weiter).
func (o *oidcState) startAllowed(ip string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	if now.Sub(o.startsSwept) > time.Minute || len(o.starts) >= oidcStartsMax {
		o.startsSwept = now
		for k, f := range o.starts {
			if now.Sub(f.first) > oidcPendingTTL {
				delete(o.starts, k)
			}
		}
	}
	keys := startKeys(ip)
	for k, max := range keys {
		f := o.starts[k]
		if f != nil && now.Sub(f.first) > oidcPendingTTL {
			f = nil
		}
		if f == nil && len(o.starts)+len(keys) > oidcStartsMax {
			return false
		}
		if f != nil && f.n >= max {
			return false
		}
	}
	for k := range keys {
		f := o.starts[k]
		if f == nil || now.Sub(f.first) > oidcPendingTTL {
			f = &failInfo{first: now}
			o.starts[k] = f
		}
		f.n++
	}
	return true
}

// addPending legt eine offene Anmeldung an. Ist die Obergrenze erreicht, fallen zuerst die
// abgelaufenen und dann der älteste Eintrag weg (eine Flut von Starts kann neue Anmeldungen
// so nicht verhindern, nur ältere verdrängen).
func (o *oidcState) addPending(state string, p *oidcPending) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.pending) >= oidcPendingMax {
		for k, v := range o.pending {
			if time.Since(v.created) > oidcPendingTTL {
				delete(o.pending, k)
			}
		}
	}
	for len(o.pending) >= oidcPendingMax {
		oldest := ""
		var at time.Time
		for k, v := range o.pending {
			if oldest == "" || v.created.Before(at) {
				oldest, at = k, v.created
			}
		}
		delete(o.pending, oldest)
	}
	o.pending[state] = p
}

// takePending entnimmt eine offene Anmeldung (nur einmal verwendbar).
func (o *oidcState) takePending(state string) *oidcPending {
	o.mu.Lock()
	defer o.mu.Unlock()
	p := o.pending[state]
	delete(o.pending, state)
	if p == nil || time.Since(p.created) > oidcPendingTTL {
		return nil
	}
	return p
}

// oidcDone leitet auf ein festes Ziel weiter (kein Ziel aus Parametern).
func oidcDone(w http.ResponseWriter, r *http.Request, link bool, code string) {
	dst := "/"
	switch {
	case code == "" && link:
		dst = "/?oidc=verknuepft#/settings/zugang"
	case code != "" && link:
		dst = "/?oidc=" + code + "#/settings/zugang"
	case code != "":
		dst = "/?oidc=" + code
	}
	w.Header().Set("Location", dst)
	w.WriteHeader(http.StatusFound)
}

func oidcNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// Cookie mit dem state: über https als __Host-hv_oidc (Path=/, Secure, an genau diesen Host
// gebunden), ohne https (nur localhost) als hv_oidc mit Path=/api/oidc/.
func (h *Hive) oidcCookieSecure(r *http.Request) bool { return h.auth.secureCookie || viaHTTPS(r) }

func (h *Hive) oidcCookieName(r *http.Request) (name, path string) {
	if h.oidcCookieSecure(r) {
		return oidcCookieHost, "/"
	}
	return oidcCookie, "/api/oidc/"
}

func (h *Hive) setOIDCCookie(w http.ResponseWriter, r *http.Request, state string) {
	name, path := h.oidcCookieName(r)
	maxAge := int(oidcPendingTTL / time.Second)
	if state == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: state, Path: path, MaxAge: maxAge, HttpOnly: true,
		Secure: h.oidcCookieSecure(r), SameSite: http.SameSiteLaxMode})
}

// redirectOrigin: Schema und Host der Redirect-URL, z. B. https://hive.example
func redirectOrigin(cfg OIDCConfig) (origin, host string) {
	u, err := url.Parse(cfg.RedirectURL)
	if err != nil {
		return "", ""
	}
	return u.Scheme + "://" + u.Host, u.Host
}

// sameHost: Kam die Anfrage unter dem Host der Redirect-URL? Sonst läge das state-Cookie
// unter einem anderen Host als die Rückkehr vom Anbieter.
func sameHost(r *http.Request, cfg OIDCConfig) bool {
	_, host := redirectOrigin(cfg)
	return host != "" && strings.EqualFold(r.Host, host)
}

// oidcBegin legt die offene Anmeldung an, setzt das Cookie und liefert die Adresse beim
// Anbieter; sonst einen Fehlercode.
func (h *Hive) oidcBegin(w http.ResponseWriter, r *http.Request, mode, user, sess string) (string, string) {
	d, cfg, err := h.oidc.discover(r.Context())
	if err != nil {
		log.Printf("OIDC: Discovery fehlgeschlagen: %v", err)
		return "", "nicht-erreichbar"
	}
	au, err := url.Parse(d.AuthEndpoint)
	if err != nil {
		return "", "nicht-erreichbar"
	}
	state, nonce, verifier := randB64(32), randB64(32), randB64(32)
	h.oidc.addPending(state, &oidcPending{nonce: nonce, verifier: verifier, mode: mode, user: user, sess: sess, issuer: cfg.Issuer, created: time.Now()})
	sum := sha256.Sum256([]byte(verifier))
	q := au.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", cfg.RedirectURL)
	q.Set("scope", cfg.Scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	au.RawQuery = q.Encode()
	h.setOIDCCookie(w, r, state)
	return au.String(), ""
}

// oidcStart: GET /api/oidc/start?mode=login (Anmeldung). Verknüpfen läuft nur noch über
// POST /api/oidc/link mit Passwort; mode=link leitet auf den Hinweis passwort-noetig.
func (h *Hive) oidcStart(w http.ResponseWriter, r *http.Request) {
	oidcNoStore(w)
	q := r.URL.Query()
	switch q.Get("mode") {
	case "", "login":
	case "link":
		oidcDone(w, r, true, "passwort-noetig")
		return
	default:
		httpErr(w, 400, "mode muss login sein")
		return
	}
	cfg := h.oidc.config()
	if !cfg.ready() {
		oidcDone(w, r, false, "aus")
		return
	}
	if !sameHost(r, cfg) {
		if q.Get("umgeleitet") != "" { // Host stimmt auch nach der Umleitung nicht (Proxy schreibt ihn um)
			log.Printf("OIDC: Host der Anfrage passt nicht zur Redirect-URL, auch nach der Umleitung")
			oidcDone(w, r, false, "andere-adresse")
			return
		}
		origin, _ := redirectOrigin(cfg)
		w.Header().Set("Location", origin+"/api/oidc/start?mode=login&umgeleitet=1")
		w.WriteHeader(http.StatusFound)
		return
	}
	if !h.oidc.startAllowed(clientIP(r)) {
		oidcDone(w, r, false, "zu-viele")
		return
	}
	u, code := h.oidcBegin(w, r, "login", "", "")
	if code != "" {
		oidcDone(w, r, false, code)
		return
	}
	w.Header().Set("Location", u)
	w.WriteHeader(http.StatusFound)
}

// oidcLinkStart: POST /api/oidc/link {"password":"..."} beginnt das Verknüpfen des eigenen
// Kontos. Das Passwort verhindert, dass eine gestohlene Sitzung eine fremde Identität dauerhaft
// an das Konto bindet. Antwort {"url":"<Adresse beim Anbieter>"}.
func (h *Hive) oidcLinkStart(w http.ResponseWriter, r *http.Request) {
	oidcNoStore(w)
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"` // nur mit zweitem Faktor (totp.go)
	}
	if readJSON(w, r, &req) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	cfg := h.oidc.config()
	if !cfg.ready() {
		httpErr(w, 400, "Die Anmeldung über SSO ist nicht eingeschaltet.")
		return
	}
	if !sameHost(r, cfg) {
		origin, _ := redirectOrigin(cfg)
		httpErr(w, 400, "Bitte öffne den Hive unter "+origin+" (der Adresse der Redirect-URL) und verknüpfe dort.")
		return
	}
	user := h.auth.User(r)
	c, err := r.Cookie(cookieName)
	if user == "" || err != nil {
		httpErr(w, 401, "nicht angemeldet")
		return
	}
	if _, hasPW := h.userOIDC(user); !hasPW {
		httpErr(w, 400, "Dieses Konto hat kein Passwort; es ist schon über SSO verknüpft.")
		return
	}
	ip := clientIP(r)
	if !h.auth.attempt(ip) {
		httpErr(w, 429, "zu viele Fehlversuche, bitte 15 Minuten warten")
		return
	}
	if len(req.Password) > maxPasswordLen || !h.auth.Check(user, req.Password) {
		time.Sleep(300 * time.Millisecond)
		httpErr(w, 401, "Passwort falsch")
		return
	}
	if !h.auth.secondFactor(w, user, req.Code) { // sonst umginge die Verknüpfung den zweiten Faktor dauerhaft
		return
	}
	h.auth.success(ip)
	if !h.oidc.startAllowed(ip) {
		httpErr(w, 429, "zu viele Versuche, bitte später noch einmal")
		return
	}
	u, code := h.oidcBegin(w, r, "link", user, tokenHash(c.Value))
	if code != "" {
		httpErr(w, 502, "Der Anbieter ist nicht erreichbar (Discovery fehlgeschlagen).")
		return
	}
	writeJSON(w, map[string]string{"url": u})
}

// tokenAuthMethod: client_secret_basic, außer der Anbieter kennt nur client_secret_post.
func tokenAuthMethod(d *oidcDiscovery) string {
	if len(d.AuthMethods) > 0 && !slices.Contains(d.AuthMethods, "client_secret_basic") && slices.Contains(d.AuthMethods, "client_secret_post") {
		return "client_secret_post"
	}
	return "client_secret_basic"
}

type oidcTokens struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

// exchange tauscht den Code am Token-Endpunkt.
func (o *oidcState) exchange(ctx context.Context, d *oidcDiscovery, cfg OIDCConfig, code, verifier string) (*oidcTokens, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cfg.RedirectURL}, "code_verifier": {verifier}}
	basic := false
	switch {
	case cfg.ClientSecret == "":
		form.Set("client_id", cfg.ClientID) // öffentlicher Client
	case tokenAuthMethod(d) == "client_secret_post":
		form.Set("client_id", cfg.ClientID)
		form.Set("client_secret", cfg.ClientSecret)
	default:
		basic = true
	}
	req, err := http.NewRequestWithContext(ctx, "POST", d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basic { // RFC 6749 2.3.1: beide Teile form-kodiert
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	b, status, err := o.fetch(req)
	if err != nil {
		return nil, fmt.Errorf("Token-Endpunkt nicht erreichbar: %v", err)
	}
	if status != 200 {
		var e struct {
			Error string `json:"error"`
			Desc  string `json:"error_description"`
		}
		json.Unmarshal(b, &e)
		return nil, fmt.Errorf("Token-Endpunkt: HTTP %d %s %s", status, trunc(e.Error, 60), trunc(e.Desc, 200))
	}
	var t oidcTokens
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, errors.New("Antwort des Token-Endpunkts ist kein JSON")
	}
	if t.IDToken == "" {
		return nil, errors.New("Antwort des Token-Endpunkts ohne id_token (Scope openid?)")
	}
	return &t, nil
}

// userinfo holt Claims vom Userinfo-Endpunkt; nur mit gleichem sub verwendbar.
func (o *oidcState) userinfo(ctx context.Context, d *oidcDiscovery, access, sub string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", d.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Accept", "application/json")
	b, status, err := o.fetch(req)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("kein JSON (signierte Userinfo wird nicht unterstützt)")
	}
	if s, _ := m["sub"].(string); s != sub {
		return nil, errors.New("sub der Userinfo passt nicht zum ID-Token")
	}
	return m, nil
}

// claimStrings liest einen Claim als Liste: String oder Liste von Strings.
func claimStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// oidcRoleFor: admin, wenn die Admin-Gruppe gesetzt ist und im Gruppen-Claim steht.
func oidcRoleFor(cfg OIDCConfig, claims map[string]any) string {
	if cfg.AdminGroup != "" && slices.Contains(claimStrings(claims[cfg.GroupsClaim]), cfg.AdminGroup) {
		return "admin"
	}
	return cfg.DefaultRole
}

// oidcCallback: GET /api/oidc/callback. Antwortet immer mit einer Weiterleitung auf ein
// festes Ziel; Einzelheiten nur ins Server-Log (ohne Tokens und Secrets).
func (h *Hive) oidcCallback(w http.ResponseWriter, r *http.Request) {
	oidcNoStore(w)
	cname, _ := h.oidcCookieName(r)
	h.setOIDCCookie(w, r, "") // löschen
	ip := clientIP(r)
	q := r.URL.Query()
	cfg := h.oidc.config()
	if !cfg.ready() {
		oidcDone(w, r, false, "aus")
		return
	}
	state := q.Get("state")
	c, err := r.Cookie(cname)
	if err != nil || state == "" || len(state) > 128 || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		log.Printf("OIDC: Rückkehr von %s ohne passendes Cookie oder state", ip)
		oidcDone(w, r, false, "abgelaufen")
		return
	}
	p := h.oidc.takePending(state)
	if p == nil || p.issuer != cfg.Issuer {
		log.Printf("OIDC: Rückkehr von %s mit unbekanntem oder abgelaufenem state", ip)
		oidcDone(w, r, false, "abgelaufen")
		return
	}
	// Gleiche Drossel wie beim Passwort-Login, aber erst hier: Vor der Prüfung von Cookie und state könnte
	// jede fremde Webseite mit ein paar eingebetteten Bildern die Anmeldung für diese Adresse sperren.
	if !h.auth.attempt(ip) {
		oidcDone(w, r, false, "zu-viele")
		return
	}
	link := p.mode == "link"
	if e := q.Get("error"); e != "" {
		log.Printf("OIDC: Anbieter meldet Fehler %q: %s", trunc(e, 60), trunc(q.Get("error_description"), 200))
		oidcDone(w, r, link, "idp")
		return
	}
	if iss := q.Get("iss"); iss != "" && iss != cfg.Issuer { // RFC 9207: Schutz vor Verwechslung der Anbieter
		log.Printf("OIDC: iss in der Rückkehr passt nicht zum Issuer")
		oidcDone(w, r, link, "idp")
		return
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		log.Printf("OIDC: Rückkehr ohne gültigen code")
		oidcDone(w, r, link, "idp")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*oidcTimeout)
	defer cancel()
	d, cfg, err := h.oidc.discover(ctx)
	if err != nil {
		log.Printf("OIDC: Discovery fehlgeschlagen: %v", err)
		oidcDone(w, r, link, "nicht-erreichbar")
		return
	}
	tok, err := h.oidc.exchange(ctx, d, cfg, code, p.verifier)
	if err != nil {
		log.Printf("OIDC: Tausch des Codes fehlgeschlagen: %v", err)
		oidcDone(w, r, link, "token")
		return
	}
	idc, err := h.oidc.verifyIDToken(ctx, tok.IDToken, d, cfg, p.nonce)
	if err != nil {
		log.Printf("OIDC: ID-Token abgelehnt: %v", err)
		oidcDone(w, r, link, "token")
		return
	}
	claims := idc.all
	_, hasName := claims[cfg.UsernameClaim]
	_, hasGroups := claims[cfg.GroupsClaim]
	needName := !hasName && !link && cfg.AutoCreate
	needGroups := !hasGroups && !link && cfg.AdminGroup != ""
	if (needName || needGroups) && d.UserinfoEndpoint != "" && tok.AccessToken != "" {
		if ui, err := h.oidc.userinfo(ctx, d, tok.AccessToken, idc.Sub); err != nil {
			log.Printf("OIDC: Userinfo nicht verwendbar: %v", err)
		} else {
			for _, k := range []string{cfg.UsernameClaim, cfg.GroupsClaim} {
				if _, ok := claims[k]; !ok && ui[k] != nil {
					claims[k] = ui[k]
				}
			}
		}
	}
	_, hasGroups = claims[cfg.GroupsClaim]
	if link {
		if !h.sessionAlive(p.user, p.sess) { // B2: die Sitzung, die das Verknüpfen begann, gilt noch
			log.Printf("OIDC: Verknüpfen für %q abgebrochen, die Sitzung gilt nicht mehr", p.user)
			oidcDone(w, r, true, "nicht-angemeldet")
			return
		}
		code = h.oidcLink(p.user, cfg.Issuer, idc.Sub)
		if code == "" {
			h.auth.success(ip)
			log.Printf("OIDC: Konto %q mit dem Anbieter verknüpft", p.user)
		}
		oidcDone(w, r, true, code)
		return
	}
	user, code := h.oidcLoginUser(cfg, idc.Sub, claims, hasGroups)
	if code != "" {
		oidcDone(w, r, false, code)
		return
	}
	if err := h.auth.startSession(w, r, user); err != nil {
		log.Printf("OIDC: Sitzung für %q nicht angelegt: %v", user, err)
		oidcDone(w, r, false, "fehler")
		return
	}
	h.auth.success(ip)
	log.Printf("OIDC: Anmeldung von %q über %s", user, ip)
	oidcDone(w, r, false, "")
}

// oidcLink verknüpft das Konto aus der offenen Anmeldung mit (iss, sub).
func (h *Hive) oidcLink(user, iss, sub string) string {
	db := h.st.db
	var other string
	err := db.QueryRow(`SELECT username FROM users WHERE oidc_iss = ? AND oidc_sub = ?`, iss, sub).Scan(&other)
	if err == nil && other != user {
		log.Printf("OIDC: Verknüpfen für %q abgelehnt, die Identität gehört schon zu %q", user, other)
		return "schon-verknuepft"
	}
	if err == nil {
		return "" // schon mit diesem Konto verknüpft
	}
	res, err := db.Exec(`UPDATE users SET oidc_iss = ?, oidc_sub = ?, oidc_auto = 0 WHERE username = ?`, iss, sub, user)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "schon-verknuepft"
		}
		log.Printf("OIDC: Verknüpfen fehlgeschlagen: %v", err)
		return "fehler"
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "kein-konto" // Konto inzwischen gelöscht
	}
	return ""
}

// oidcLoginUser sucht das Konto zu (iss, sub) oder legt es an. Liefert Benutzer oder Fehlercode.
// groupsKnown: Der Gruppen-Claim lag vor (ID-Token oder Userinfo). Nur dann wird die Rolle
// eines Auto-Kontos angeglichen; ein fehlender Claim heißt nicht "in keiner Gruppe".
func (h *Hive) oidcLoginUser(cfg OIDCConfig, sub string, claims map[string]any, groupsKnown bool) (string, string) {
	db := h.st.db
	var user, role string
	var auto bool
	err := db.QueryRow(`SELECT username, role, oidc_auto FROM users WHERE oidc_iss = ? AND oidc_sub = ?`, cfg.Issuer, sub).Scan(&user, &role, &auto)
	if err == nil {
		switch {
		case !auto || cfg.AdminGroup == "": // nur selbst angelegte Konten; verknüpfte nie
		case !groupsKnown:
			log.Printf("OIDC: Gruppen-Claim %s fehlt, Rolle von %q bleibt %s", cfg.GroupsClaim, user, role)
		default:
			if want := oidcRoleFor(cfg, claims); want != role {
				// Eine Anweisung: Herabstufen nur, solange ein anderer Admin bleibt (kein Wettlauf
				// zweier gleichzeitiger Anmeldungen um den letzten Admin).
				res, err := db.Exec(`UPDATE users SET role = ? WHERE username = ? AND (? = 'admin'
					OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND username != ?))`, want, user, want, user)
				var n int64
				if err == nil {
					n, _ = res.RowsAffected()
				}
				if n > 0 {
					log.Printf("OIDC: Rolle von %q auf %s angeglichen", user, want)
				} else {
					log.Printf("OIDC: %q bleibt admin, sonst gäbe es keinen Admin mehr", user)
				}
			}
		}
		return user, ""
	}
	if !cfg.AutoCreate {
		log.Printf("OIDC: kein verknüpftes Konto für diese Identität, automatisches Anlegen ist aus")
		return "", "kein-konto"
	}
	raw, _ := claims[cfg.UsernameClaim].(string)
	raw = strings.TrimSpace(raw)
	name := strings.ToLower(raw)
	// Rohwert vor dem Kleinschreiben prüfen: nur ASCII (ToLower bildet sonst z. B. das
	// Kelvin-Zeichen auf k ab, und aus einem fremden Namen würde "admin")
	if !oidcRawNameRe.MatchString(raw) || !userNameRe.MatchString(name) {
		log.Printf("OIDC: Benutzername aus dem Claim %s fehlt oder passt nicht zu den Regeln: %q", cfg.UsernameClaim, trunc(name, 80))
		return "", "name-ungueltig"
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM users WHERE username = ?`, name).Scan(&n)
	if n > 0 {
		log.Printf("OIDC: Benutzername %q ist schon vergeben, keine automatische Verknüpfung", name)
		return "", "name-vergeben"
	}
	role = oidcRoleFor(cfg, claims)
	if _, err := db.Exec(`INSERT INTO users(username, hash, role, oidc_iss, oidc_sub, oidc_auto) VALUES(?, '', ?, ?, ?, 1)`, name, role, cfg.Issuer, sub); err != nil {
		log.Printf("OIDC: Konto %q nicht angelegt: %v", name, err)
		return "", "name-vergeben"
	}
	log.Printf("OIDC: Konto %q mit Rolle %s angelegt", name, role)
	return name, ""
}

// oidcUnlink: DELETE /api/oidc/link entfernt die eigene Verknüpfung. Ohne Passwort nicht,
// sonst könnte sich niemand mehr an diesem Konto anmelden.
func (h *Hive) oidcUnlink(w http.ResponseWriter, r *http.Request) {
	user := h.auth.User(r)
	var hash string
	if h.st.db.QueryRow(`SELECT hash FROM users WHERE username = ?`, user).Scan(&hash) != nil {
		httpErr(w, 404, "unbekannter Benutzer")
		return
	}
	if hash == "" {
		httpErr(w, 400, "Dieses Konto hat kein Passwort. Ohne Verknüpfung könnte sich niemand mehr damit anmelden.")
		return
	}
	h.st.db.Exec(`UPDATE users SET oidc_iss = '', oidc_sub = '', oidc_auto = 0 WHERE username = ?`, user)
	log.Printf("OIDC: Verknüpfung von %q entfernt", user)
	writeJSON(w, map[string]bool{"ok": true})
}

// userOIDC: Ist das Konto verknüpft, hat es ein Passwort?
func (h *Hive) userOIDC(user string) (linked, hasPassword bool) {
	var sub, hash string
	h.st.db.QueryRow(`SELECT oidc_sub, hash FROM users WHERE username = ?`, user).Scan(&sub, &hash)
	return sub != "", hash != ""
}

// sessionAlive: Gibt es die Sitzung (tokenHash) dieses Benutzers noch, und ist sie nicht abgelaufen?
func (h *Hive) sessionAlive(user, sess string) bool {
	if user == "" || sess == "" {
		return false
	}
	var n int
	h.st.db.QueryRow(`SELECT COUNT(*) FROM auth_sessions WHERE token = ? AND username = ? AND expires >= ?`, sess, user, time.Now().Unix()).Scan(&n)
	return n > 0
}

// usersUnlinkOIDC: DELETE /api/users/{name}/oidc (nur Admin) löst die Verknüpfung eines Kontos.
// Konten ohne Passwort nicht, sie kämen sonst nicht mehr hinein (dann besser löschen).
func (h *Hive) usersUnlinkOIDC(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var hash string
	if h.st.db.QueryRow(`SELECT hash FROM users WHERE username = ?`, name).Scan(&hash) != nil {
		httpErr(w, 404, "unbekannter Benutzer")
		return
	}
	if hash == "" {
		httpErr(w, 400, "Dieses Konto hat kein Passwort. Ohne Verknüpfung könnte sich niemand mehr damit anmelden; lösche es stattdessen.")
		return
	}
	h.st.db.Exec(`UPDATE users SET oidc_iss = '', oidc_sub = '', oidc_auto = 0 WHERE username = ?`, name)
	log.Printf("OIDC: Verknüpfung von %q durch %s entfernt", name, h.auth.User(r))
	writeJSON(w, map[string]bool{"ok": true})
}
