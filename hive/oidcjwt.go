package main

// Prüfung der ID-Tokens der OIDC-Anmeldung (oidc.go) mit der Standardbibliothek: JWS in
// kompakter Form, Schlüssel aus dem JWKS des Anbieters. Erlaubt sind nur asymmetrische
// Verfahren (RS*, PS*, ES*, EdDSA). "none" und HS* lehnt die Prüfung ab, ebenso Schlüssel
// aus dem Token selbst (Kopffelder jwk, jku, x5u werden nie verwendet).

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	maxIDTokenLen = 64 << 10         // so große ID-Tokens gibt es nicht
	jwtLeeway     = 60 * time.Second // Zeitabweichung zwischen Hive und Anbieter
	jwtIatFuture  = 5 * time.Minute  // iat darf höchstens so weit in der Zukunft liegen
	minRSABits    = 2048
)

// jwtAlgs: erlaubte Verfahren mit Hash (EdDSA signiert die Nachricht selbst).
var jwtAlgs = map[string]crypto.Hash{
	"RS256": crypto.SHA256, "RS384": crypto.SHA384, "RS512": crypto.SHA512,
	"PS256": crypto.SHA256, "PS384": crypto.SHA384, "PS512": crypto.SHA512,
	"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512,
	"EdDSA": 0,
}

// jwkKey ist ein geprüfter öffentlicher Schlüssel aus dem JWKS.
type jwkKey struct {
	kid, use, alg string
	pub           crypto.PublicKey // *rsa.PublicKey, *ecdsa.PublicKey oder ed25519.PublicKey
}

type rawJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseJWKS liest die Schlüssel eines JWKS. Unbrauchbare Schlüssel (andere Typen,
// Verschlüsselung, zu kurz) werden übersprungen; ihre Zahl kommt als skipped zurück.
func parseJWKS(b []byte) (keys []jwkKey, skipped int, err error) {
	var doc struct {
		Keys []rawJWK `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, 0, errors.New("JWKS ist kein gültiges JSON")
	}
	for _, k := range doc.Keys {
		pub, err := k.public()
		if err != nil || (k.Use != "" && k.Use != "sig") {
			skipped++
			continue
		}
		keys = append(keys, jwkKey{kid: k.Kid, use: k.Use, alg: k.Alg, pub: pub})
	}
	return keys, skipped, nil
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func (k rawJWK) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err1 := b64(k.N)
		e, err2 := b64(k.E)
		if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("RSA-Schlüssel unlesbar")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < minRSABits || pub.E < 3 || pub.E%2 == 0 {
			return nil, errors.New("RSA-Schlüssel zu schwach")
		}
		return pub, nil
	case "EC":
		c := ecCurve(k.Crv)
		if c == nil {
			return nil, errors.New("unbekannte Kurve")
		}
		size := (c.Params().BitSize + 7) / 8
		x, err1 := b64(k.X)
		y, err2 := b64(k.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("EC-Schlüssel unlesbar")
		}
		return ecdsa.ParseUncompressedPublicKey(c, append(append([]byte{4}, x...), y...)) // prüft, ob der Punkt auf der Kurve liegt
	case "OKP":
		x, err := b64(k.X)
		if k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("OKP-Schlüssel unbrauchbar")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, errors.New("Schlüsseltyp nicht unterstützt")
}

func ecCurve(crv string) elliptic.Curve {
	switch crv {
	case "P-256":
		return elliptic.P256()
	case "P-384":
		return elliptic.P384()
	case "P-521":
		return elliptic.P521()
	}
	return nil
}

// fits: Passt der Schlüssel zum Verfahren aus dem Kopf des Tokens?
func (k jwkKey) fits(alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch p := k.pub.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")
	case *ecdsa.PublicKey:
		want := map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg]
		return want != "" && p.Curve.Params().Name == want
	case ed25519.PublicKey:
		return alg == "EdDSA"
	}
	return false
}

// verifySig prüft die Signatur über signingInput (Kopf.Nutzlast).
func verifySig(alg string, pub crypto.PublicKey, signingInput, sig []byte) bool {
	hash, ok := jwtAlgs[alg]
	if !ok {
		return false
	}
	var digest []byte
	if hash != 0 {
		hh := hash.New()
		hh.Write(signingInput)
		digest = hh.Sum(nil)
	}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(p, hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(p, hash, digest, sig) == nil
	case *ecdsa.PublicKey:
		size := (p.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		return ecdsa.Verify(p, digest, r, s)
	case ed25519.PublicKey:
		return ed25519.Verify(p, signingInput, sig)
	}
	return false
}

// jwtHeader ist der Kopf eines JWS.
type jwtHeader struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Crit json.RawMessage `json:"crit"`
}

// splitJWS zerlegt ein kompaktes JWS und liest den Kopf.
func splitJWS(raw string) (hdr jwtHeader, signingInput, payload, sig []byte, err error) {
	if len(raw) > maxIDTokenLen {
		return hdr, nil, nil, nil, errors.New("ID-Token zu groß")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return hdr, nil, nil, nil, errors.New("ID-Token ist kein JWS in kompakter Form")
	}
	hb, err1 := b64(parts[0])
	pb, err2 := b64(parts[1])
	sb, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return hdr, nil, nil, nil, errors.New("ID-Token: ungültiges Base64")
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return hdr, nil, nil, nil, errors.New("ID-Token: Kopf unlesbar")
	}
	if len(hdr.Crit) > 0 {
		return hdr, nil, nil, nil, errors.New("ID-Token: kritische Erweiterungen (crit) werden nicht unterstützt")
	}
	if _, ok := jwtAlgs[hdr.Alg]; !ok {
		return hdr, nil, nil, nil, fmt.Errorf("ID-Token: Verfahren %q nicht erlaubt", hdr.Alg)
	}
	return hdr, []byte(parts[0] + "." + parts[1]), pb, sb, nil
}

// pickJWKs liefert die Kandidaten für die Prüfung: mit kid genau diese Schlüssel, ohne kid
// alle verträglichen.
func pickJWKs(keys []jwkKey, hdr jwtHeader) []jwkKey {
	var out []jwkKey
	for _, k := range keys {
		if (hdr.Kid == "" || k.kid == hdr.Kid) && k.fits(hdr.Alg) {
			out = append(out, k)
		}
	}
	return out
}

// idClaims sind die geprüften Angaben aus dem ID-Token; all enthält alle Claims für den
// Benutzernamen und die Gruppen.
type idClaims struct {
	Iss   string   `json:"iss"`
	Sub   string   `json:"sub"`
	Aud   audience `json:"aud"`
	Azp   string   `json:"azp"`
	Exp   *float64 `json:"exp"`
	Iat   *float64 `json:"iat"`
	Nbf   *float64 `json:"nbf"`
	Nonce string   `json:"nonce"`
	all   map[string]any
}

// audience: aud ist ein String oder eine Liste von Strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = audience{s}
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil {
		return errors.New("aud weder String noch Liste")
	}
	*a = l
	return nil
}

// checkClaims prüft Aussteller, Empfänger, Zeiten und Nonce.
func checkClaims(payload []byte, issuer, clientID, nonce string, now time.Time) (*idClaims, error) {
	var c idClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, errors.New("Claims unlesbar")
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&c.all); err != nil {
		return nil, errors.New("Claims unlesbar")
	}
	if c.Iss != issuer {
		return nil, fmt.Errorf("iss %q passt nicht zum Issuer", trunc(c.Iss, 120))
	}
	if c.Sub == "" || len(c.Sub) > 255 {
		return nil, errors.New("sub fehlt oder ist zu lang")
	}
	found := false
	for _, a := range c.Aud {
		if a == clientID {
			found = true
		}
	}
	if !found {
		return nil, errors.New("aud enthält die Client-ID nicht")
	}
	if (len(c.Aud) > 1 || c.Azp != "") && c.Azp != clientID {
		return nil, errors.New("azp fehlt oder passt nicht zur Client-ID")
	}
	unix := func(f float64) time.Time { return time.Unix(int64(f), 0) }
	if c.Exp == nil || now.After(unix(*c.Exp).Add(jwtLeeway)) {
		return nil, errors.New("ID-Token abgelaufen oder ohne exp")
	}
	if c.Iat == nil || unix(*c.Iat).After(now.Add(jwtIatFuture)) {
		return nil, errors.New("iat fehlt oder liegt in der Zukunft")
	}
	if c.Nbf != nil && unix(*c.Nbf).After(now.Add(jwtLeeway)) {
		return nil, errors.New("ID-Token noch nicht gültig (nbf)")
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return nil, errors.New("nonce passt nicht")
	}
	return &c, nil
}

func trunc(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
