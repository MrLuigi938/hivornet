package main

// Verfolgbare Köderdaten („Beute“): Jede ausgelieferte Datei bekommt eine eigene Kennung (4 Bytes),
// und jeder Wert darin trägt sie verschlüsselt in sich. Taucht ein Benutzername, ein Passwort oder
// ein API-Schlüssel später irgendwo am Honeypot auf, liest der Hive die Kennung wieder heraus und
// weiß, wer die Datei wann geholt hat. Weder Sensor noch Hive müssen dafür Werte speichern, und
// ohne das Sensor-Token lassen sich weder Kennungen erkennen noch gültige Werte erfinden.
//
// Aufbau eines Codes: Kennung + 3 Byte HMAC, je Zweck anders maskiert, als 12 Zeichen Base32.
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

// Zwecke: Ein Benutzername soll nicht aussehen wie das Passwort dazu.
const (
	lootUser   = "u"
	lootPass   = "p"
	lootKey    = "k"
	lootJWT    = "j" // 64 Hexzeichen
	lootWallet = "w" // 64 Hexzeichen
)

const lootCodeLen = 12

var lootEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

var lootSecret atomic.Pointer[[]byte]

func setLootSecret(token string) {
	k := sha256.Sum256([]byte("hivornet-beute-v1\x00" + token))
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

// lootCode: 12 Zeichen a-z und 2-7.
func lootCode(id lootID, purpose string) string {
	mask := lootMAC("mask", purpose)
	b := append(id[:], lootMAC("mac", purpose, string(id[:]))[:3]...)
	for i := range b {
		b[i] ^= mask[i]
	}
	return strings.ToLower(lootEnc.EncodeToString(b))
}

// lootHex: 64 Hexzeichen (JWT-Geheimnis, Wallet-Schlüssel).
func lootHex(id lootID, purpose string) string {
	mask := lootMAC("mask", purpose)
	b := append([]byte{}, id[:]...)
	for i := range b {
		b[i] ^= mask[i]
	}
	return hex.EncodeToString(append(b, lootMAC("mac", purpose, string(id[:]))[:28]...))
}

// lootDecode liest die Kennung aus einem Wert; Groß- und Kleinschreibung zählt nicht.
func lootDecode(token string) (id lootID, ok bool) {
	if len(token) == 64 {
		if b, err := hex.DecodeString(token); err == nil {
			for _, p := range []string{lootJWT, lootWallet} {
				mask := lootMAC("mask", p)
				for i := range id {
					id[i] = b[i] ^ mask[i]
				}
				if hmac.Equal(b[4:], lootMAC("mac", p, string(id[:]))[:28]) {
					return id, true
				}
			}
			return lootID{}, false
		}
	}
	if len(token) < lootCodeLen {
		return id, false
	}
	b, err := lootEnc.DecodeString(strings.ToUpper(token[len(token)-lootCodeLen:]))
	if err != nil || len(b) != 7 {
		return id, false
	}
	for _, p := range []string{lootUser, lootPass, lootKey} {
		mask := lootMAC("mask", p)
		var c [7]byte
		for i := range c {
			c[i] = b[i] ^ mask[i]
		}
		copy(id[:], c[:4])
		if hmac.Equal(c[4:], lootMAC("mac", p, string(id[:]))[:3]) {
			return id, true
		}
	}
	return lootID{}, false
}

var lootTokenRe = regexp.MustCompile(`[A-Za-z0-9]{12,64}`)

const lootMaxTokens = 200 // je Text; lange Texte sollen den Hive nicht aufhalten

// lootFind sucht die erste Kennung in einem Text.
func lootFind(text string) (lootID, bool) {
	for _, t := range lootTokenRe.FindAllString(text, lootMaxTokens) {
		if id, ok := lootDecode(t); ok {
			return id, true
		}
	}
	return lootID{}, false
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
