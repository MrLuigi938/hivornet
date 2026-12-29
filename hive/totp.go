package main

// Zweiter Faktor (TOTP nach RFC 6238: SHA-1, 6 Stellen, 30 s, wie alle gängigen Authenticator-Apps).
//
//	POST   /api/totp/start    {password}        → {secret, uri, qr: ["1010…", …]}; noch nicht aktiv
//	POST   /api/totp/confirm  {code}            → {codes: [10 Notfallcodes]}; ab jetzt aktiv
//	DELETE /api/totp          {password, code}  → aus
//	DELETE /api/users/{name}/totp               → Admin setzt den Faktor eines anderen Kontos zurück
//
// Die Anmeldung mit Passwort (auth.go, Login) verlangt dann zusätzlich "code": einen Code aus der App oder
// einen Notfallcode (jeder gilt einmal). Ohne oder mit falschem Code zählt der Versuch als Fehlversuch der IP;
// dazu kommt eine Grenze je Konto, denn wer hier rät, kennt das Passwort schon. Ein Code gilt nur einmal
// (totp_last), auch innerhalb seiner 30 Sekunden. Die Anmeldung über OIDC fragt nicht danach: Dort ist der
// Anbieter für weitere Faktoren zuständig. Notausgang: ein anderer Admin oder HIVE_RESET_ADMIN=1.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	totpStep        = 30
	totpPendingTTL  = 10 * time.Minute
	totpFailsPerAcc = 10 // falsche Codes je Konto in 15 Minuten, danach Pause
	totpCodes       = 10
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

type totpState struct {
	mu      sync.Mutex
	pending map[string]totpPending // Benutzer → Geheimnis, bis es bestätigt ist
	fails   map[string]failInfo    // Benutzer → falsche Codes
}
type totpPending struct {
	secret  string
	expires time.Time
}

func totpAt(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(secret)
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	o := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[o:])&0x7fffffff)%1_000_000), nil
}

// totpMatch: Zeitschritt, zu dem der Code passt (einer davor und danach zählt wegen ungenauer Uhren), 0 = keiner.
func totpMatch(secret, code string, now time.Time) int64 {
	cur, hit := now.Unix()/totpStep, int64(0)
	for d := int64(-1); d <= 1; d++ {
		if want, err := totpAt(secret, cur+d); err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			hit = cur + d
		}
	}
	return hit
}

func cleanCode(s string) string {
	return strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(s)))
}

func (a *Auth) totpSecret(user string) string {
	var s string
	a.st.db.QueryRow(`SELECT totp_secret FROM users WHERE username = ?`, user).Scan(&s)
	return s
}

// checkTOTP prüft Code oder Notfallcode und verbraucht ihn. Nur nach geprüftem Passwort aufrufen.
func (a *Auth) checkTOTP(user, code string) bool {
	secret, code := a.totpSecret(user), cleanCode(code)
	if secret == "" || code == "" || len(code) > 32 {
		return false
	}
	if step := totpMatch(secret, code, time.Now()); step > 0 {
		// nur, wenn noch kein Code dieses oder eines späteren Schritts galt (Mitlesen, Doppelklick)
		res, err := a.st.db.Exec(`UPDATE users SET totp_last = ? WHERE username = ? AND totp_last < ?`, step, user, step)
		if err != nil {
			return false
		}
		n, _ := res.RowsAffected()
		return n == 1
	}
	return a.useRecoveryCode(user, code)
}

func (a *Auth) useRecoveryCode(user, code string) bool {
	tx, err := a.st.db.Begin()
	if err != nil {
		return false
	}
	defer tx.Rollback()
	var raw string
	if tx.QueryRow(`SELECT totp_codes FROM users WHERE username = ?`, user).Scan(&raw) != nil {
		return false
	}
	var hashes, rest []string
	json.Unmarshal([]byte(raw), &hashes)
	want, hit := tokenHash(code), false
	for _, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			hit = true
		} else {
			rest = append(rest, h)
		}
	}
	if !hit {
		return false
	}
	b, _ := json.Marshal(rest)
	// "AND totp_codes = ?": Zwei gleichzeitige Anmeldungen mit demselben Code: nur eine gewinnt
	res, err := tx.Exec(`UPDATE users SET totp_codes = ? WHERE username = ? AND totp_codes = ?`, string(b), user, raw)
	if err != nil {
		return false
	}
	if n, _ := res.RowsAffected(); n != 1 || tx.Commit() != nil {
		return false
	}
	log.Printf("Zweiter Faktor: %s hat einen Notfallcode benutzt, %d übrig", user, len(rest))
	return true
}

func (t *totpState) blocked(user string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.fails[user]
	if ok && time.Since(f.first) > 15*time.Minute {
		delete(t.fails, user)
		return false
	}
	return f.n >= totpFailsPerAcc
}
func (t *totpState) fail(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.fails[user]
	if !ok || time.Since(f.first) > 15*time.Minute {
		f = failInfo{first: time.Now()}
	}
	f.n++
	t.fails[user] = f // nur für bestehende Konten nach richtigem Passwort: bleibt klein
}
func (t *totpState) clear(user string) {
	t.mu.Lock()
	delete(t.fails, user)
	delete(t.pending, user)
	t.mu.Unlock()
}

func newTOTPState() *totpState {
	return &totpState{pending: map[string]totpPending{}, fails: map[string]failInfo{}}
}

// secondFactor: Schritt nach dem Passwort. ok = weiter; sonst ist die Antwort schon geschrieben.
func (a *Auth) secondFactor(w http.ResponseWriter, user, code string) bool {
	if a.totpSecret(user) == "" {
		return true
	}
	if strings.TrimSpace(code) == "" {
		writeJSON(w, map[string]bool{"totp_required": true})
		return false
	}
	if a.totp.blocked(user) {
		httpErr(w, 429, "zu viele falsche Codes, bitte 15 Minuten warten")
		return false
	}
	if !a.checkTOTP(user, code) {
		a.totp.fail(user)
		time.Sleep(300 * time.Millisecond)
		httpErr(w, 401, "Der Code stimmt nicht oder wurde schon benutzt.")
		return false
	}
	a.totp.clear(user)
	return true
}

// confirmPassword: aktuelles Passwort des angemeldeten Kontos prüfen (mit der Drossel der Anmeldung).
func (h *Hive) confirmPassword(w http.ResponseWriter, r *http.Request, password string) (string, bool) {
	user := h.auth.User(r)
	if _, hasPW := h.userOIDC(user); !hasPW {
		httpErr(w, 400, "Dieses Konto hat kein Passwort. Um weitere Faktoren kümmert sich der Anmeldedienst.")
		return "", false
	}
	if !h.auth.attempt(clientIP(r)) {
		httpErr(w, 429, "zu viele Fehlversuche, bitte 15 Minuten warten")
		return "", false
	}
	if len(password) > maxPasswordLen || !h.auth.Check(user, password) {
		time.Sleep(300 * time.Millisecond)
		httpErr(w, 403, "Passwort falsch")
		return "", false
	}
	return user, true
}

func (h *Hive) totpStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if readJSON(w, r, &req) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	user, ok := h.confirmPassword(w, r, req.Password)
	if !ok {
		return
	}
	h.auth.success(clientIP(r))
	if h.auth.totpSecret(user) != "" {
		httpErr(w, 409, "Der zweite Faktor ist schon eingerichtet.")
		return
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		httpErr(w, 500, "Zufallszahlen nicht verfügbar")
		return
	}
	secret := b32.EncodeToString(raw)
	uri := "otpauth://totp/" + url.PathEscape("Hivornet:"+user) + "?secret=" + secret + "&issuer=Hivornet"
	m, err := qrEncode(uri)
	if err != nil {
		httpErr(w, 500, "QR-Code ließ sich nicht erzeugen")
		return
	}
	rows := make([]string, len(m))
	for i, row := range m {
		b := make([]byte, len(row))
		for j, dark := range row {
			b[j] = '0'
			if dark {
				b[j] = '1'
			}
		}
		rows[i] = string(b)
	}
	t := h.auth.totp
	t.mu.Lock()
	t.pending[user] = totpPending{secret, time.Now().Add(totpPendingTTL)}
	t.mu.Unlock()
	writeJSON(w, map[string]any{"secret": secret, "uri": uri, "qr": rows})
}

func (h *Hive) totpConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if readJSON(w, r, &req) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	user, t := h.auth.User(r), h.auth.totp
	t.mu.Lock()
	p, ok := t.pending[user]
	t.mu.Unlock()
	if !ok || time.Now().After(p.expires) {
		httpErr(w, 400, "Die Einrichtung ist abgelaufen. Beginne noch einmal.")
		return
	}
	step := totpMatch(p.secret, cleanCode(req.Code), time.Now())
	if step == 0 {
		time.Sleep(300 * time.Millisecond)
		httpErr(w, 400, "Der Code stimmt nicht. Prüfe, ob die Uhrzeit auf deinem Handy und auf dem Hive richtig ist.")
		return
	}
	var codes, hashes []string
	for i := 0; i < totpCodes; i++ {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			httpErr(w, 500, "Zufallszahlen nicht verfügbar")
			return
		}
		c := b32.EncodeToString(raw)[:12]
		codes, hashes = append(codes, c[:4]+"-"+c[4:8]+"-"+c[8:]), append(hashes, tokenHash(c))
	}
	b, _ := json.Marshal(hashes)
	res, err := h.st.db.Exec(`UPDATE users SET totp_secret = ?, totp_last = ?, totp_codes = ? WHERE username = ? AND totp_secret = ''`, p.secret, step, string(b), user)
	if err != nil {
		httpErr(w, 500, "Speichern fehlgeschlagen")
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		httpErr(w, 409, "Der zweite Faktor ist schon eingerichtet.")
		return
	}
	t.clear(user)
	h.auth.DropOtherSessions(r) // offene Sitzungen ohne zweiten Faktor beenden
	log.Printf("Zweiter Faktor eingeschaltet: %s", user)
	writeJSON(w, map[string]any{"codes": codes})
}

func (h *Hive) totpOff(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if readJSON(w, r, &req) != nil {
		httpErr(w, 400, "ungültige Anfrage")
		return
	}
	user, ok := h.confirmPassword(w, r, req.Password)
	if !ok {
		return
	}
	if h.auth.totpSecret(user) == "" {
		httpErr(w, 400, "Der zweite Faktor ist nicht eingerichtet.")
		return
	}
	if strings.TrimSpace(req.Code) == "" {
		httpErr(w, 400, "Bitte auch einen Code aus der App oder einen Notfallcode eingeben.")
		return
	}
	if !h.auth.secondFactor(w, user, req.Code) {
		return
	}
	h.auth.success(clientIP(r))
	if err := h.clearTOTP(user); err != nil {
		httpErr(w, 500, "Speichern fehlgeschlagen")
		return
	}
	log.Printf("Zweiter Faktor ausgeschaltet: %s", user)
	writeJSON(w, map[string]bool{"ok": true})
}

func (h *Hive) clearTOTP(user string) error {
	_, err := h.st.db.Exec(`UPDATE users SET totp_secret = '', totp_last = 0, totp_codes = '[]' WHERE username = ?`, user)
	h.auth.totp.clear(user)
	return err
}

// totpAdminOff: Ein Admin hilft jemandem, der sein Handy und die Notfallcodes verloren hat.
func (h *Hive) totpAdminOff(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if h.auth.totpSecret(name) == "" {
		httpErr(w, 404, "Für dieses Konto ist kein zweiter Faktor eingerichtet.")
		return
	}
	if name == h.auth.User(r) {
		httpErr(w, 400, "Dein eigenes Konto änderst du unter „Zweiter Faktor“, mit Passwort und Code.")
		return
	}
	if err := h.clearTOTP(name); err != nil {
		httpErr(w, 500, "Speichern fehlgeschlagen")
		return
	}
	log.Printf("Zweiter Faktor von %s durch %s zurückgesetzt", name, h.auth.User(r))
	writeJSON(w, map[string]bool{"ok": true})
}
