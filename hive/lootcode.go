package main

// Verfolgbare Köderdaten („Beute“): Jede ausgelieferte Datei bekommt eine eigene Kennung (4 Bytes),
// und jeder Wert darin trägt sie verschlüsselt in sich. Taucht ein Benutzername, ein Passwort oder
// ein API-Schlüssel später irgendwo am Honeypot auf, liest der Hive die Kennung wieder heraus und
// weiß, wer die Datei wann geholt hat. Weder Sensor noch Hive müssen dafür Werte speichern, und
// ohne den Köderschlüssel lassen sich weder Kennungen erkennen noch gültige Werte erfinden. Den
// Schlüssel erzeugt der Hive einmal je Installation und gibt ihn an seine Sensoren aus.
//
// Aufbau eines Codes: Kennung + 3 Byte HMAC, als 12 Zeichen Base32. Die Maske über der Kennung hängt
// vom HMAC ab; eine feste Maske fiele beim Vergleich zweier Dateien heraus und verriete den Köder.
// Diese Datei ist im Honeypot und im Hive gleich (TestLootCodeInSync).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"regexp"
	"strings"
	"sync/atomic"
)

type lootID [4]byte

func (id lootID) String() string { return hex.EncodeToString(id[:]) }

// Zwecke: Zwei Werte derselben Datei sollen sich nicht ähneln, sonst fiele der gemeinsame Code auf.
const (
	lootUser   = "u" // Benutzername der Datenbank
	lootPass   = "p" // ihr Passwort
	lootAdminP = "a" // Passwort der Verwaltungsseite
	lootKey    = "k" // Stripe
	lootHook   = "h" // Stripe-Webhook
	lootAWSID  = "i"
	lootAWSKey = "s"
	lootAPI    = "x"
	lootJWT    = "j" // 64 Hexzeichen
	lootWallet = "w" // 64 Hexzeichen
)

const lootCodeLen = 12

var lootPurposes = []string{lootUser, lootPass, lootAdminP, lootKey, lootHook, lootAWSID, lootAWSKey, lootAPI}

var lootEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

var lootSecret atomic.Pointer[[]byte]

func setLootSecret(key string) {
	k := sha256.Sum256([]byte("hivornet-beute-v1\x00" + key))
	b := k[:]
	lootSecret.Store(&b)
}

func lootMAC(parts ...string) []byte {
	key := []byte("test")
	if p := lootSecret.Load(); p != nil {
		key = *p
	}
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// lootSeal: maskierte Kennung und n Byte Prüfwert.
func lootSeal(id lootID, purpose string, n int) []byte {
	tag := lootMAC("mac", purpose, string(id[:]))[:n]
	mask := lootMAC("mask", purpose, string(tag))
	for i := range id {
		id[i] ^= mask[i]
	}
	return append(id[:], tag...)
}

// lootOpen ist die Umkehrung; ok nur bei passendem Prüfwert.
func lootOpen(b []byte, purpose string) (id lootID, ok bool) {
	tag := b[4:]
	mask := lootMAC("mask", purpose, string(tag))
	for i := range id {
		id[i] = b[i] ^ mask[i]
	}
	return id, hmac.Equal(tag, lootMAC("mac", purpose, string(id[:]))[:len(tag)])
}

// lootCode: 12 Zeichen a-z und 2-7.
func lootCode(id lootID, purpose string) string {
	return strings.ToLower(lootEnc.EncodeToString(lootSeal(id, purpose, 3)))
}

// lootHex: 64 Hexzeichen (JWT-Geheimnis, Wallet-Schlüssel).
func lootHex(id lootID, purpose string) string {
	return hex.EncodeToString(lootSeal(id, purpose, 28))
}

// lootDecode liest die Kennung aus einem Wert; Groß- und Kleinschreibung zählt nicht.
func lootDecode(token string) (lootID, bool) {
	if len(token) >= 64 { // auch mit "0x" davor
		if b, err := hex.DecodeString(token[len(token)-64:]); err == nil {
			for _, p := range []string{lootJWT, lootWallet} {
				if id, ok := lootOpen(b, p); ok {
					return id, true
				}
			}
		}
	}
	if len(token) < lootCodeLen {
		return lootID{}, false
	}
	b, err := lootEnc.DecodeString(strings.ToUpper(token[len(token)-lootCodeLen:]))
	if err != nil || len(b) != 7 {
		return lootID{}, false
	}
	for _, p := range lootPurposes {
		if id, ok := lootOpen(b, p); ok {
			return id, true
		}
	}
	return lootID{}, false
}

var lootTokenRe = regexp.MustCompile(`[A-Za-z0-9]{12,128}`)

const lootMaxTokens = 200 // je Text; lange Texte sollen den Hive nicht aufhalten

// lootFindAll liest alle Kennungen aus einem Text.
func lootFindAll(text string) []lootID {
	var out []lootID
	for _, t := range lootTokenRe.FindAllString(text, lootMaxTokens) {
		if id, ok := lootDecode(t); ok {
			out = append(out, id)
		}
	}
	return out
}

// lootSSHKey: Schlüsselpaar für id_ed25519, aus der Kennung abgeleitet.
func lootSSHKey(id lootID) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(lootMAC("ssh", string(id[:])))
}

func sshString(b *bytes.Buffer, v []byte) {
	n := len(v)
	b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	b.Write(v)
}

// lootSSHPublic: öffentlicher Schlüssel im SSH-Format (so steht er in Base64 hinter „ssh-ed25519“).
func lootSSHPublic(k ed25519.PrivateKey) []byte {
	var b bytes.Buffer
	sshString(&b, []byte("ssh-ed25519"))
	sshString(&b, k.Public().(ed25519.PublicKey))
	return b.Bytes()
}
