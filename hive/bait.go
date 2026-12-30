package main

// Köder (Gegenstück zu honeypot/bait.go): Der HTTP-Honeypot verteilt in /.env,
// /.git/config usw. erfundene Zugangsdaten, abgeleitet aus dem Köderschlüssel. Der Hive
// leitet dieselben Werte ab und erkennt ihre Verwendung: ein Login mit dem Köder-Passwort
// (oder mit data.bait, das der Honeypot bei MySQL aus dem Hash erkennt) oder eine Anfrage
// bzw. ein Befehl, der Passwort oder API-Schlüssel enthält. Das Muster "bait_used" hat
// Schweregrad 3 (Benachrichtigung) und hebt den Angriff mindestens auf die Stufe
// "Login angenommen".
//
// deriveBait muss mit honeypot/bait.go übereinstimmen (TestBaitDerivation in beiden).

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"strings"
	"sync/atomic"
)

type baitCreds struct {
	User   string
	Pass   string
	DBName string
	APIKey string
}

const baitAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

var baitUsers = []string{"backup", "nasadmin", "svc_backup", "dbadmin", "deploy", "sync"}

func deriveBait(secret string) baitCreds {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("hivornet-koeder-v1"))
	s := mac.Sum(nil)
	var p strings.Builder
	for _, b := range s[2:16] {
		p.WriteByte(baitAlphabet[int(b)%len(baitAlphabet)])
	}
	pass := p.String()
	pass = pass[:4] + "-" + pass[4:9] + "!" + pass[9:]
	return baitCreds{
		User:   baitUsers[int(s[0])%len(baitUsers)],
		Pass:   pass,
		DBName: []string{"backup", "nas", "files", "app"}[int(s[1])%4],
		APIKey: hex.EncodeToString(s[16:32]),
	}
}

var baitCur atomic.Pointer[[]baitCreds]

// setBaitSecret: gültige Köder-Geheimnisse, der Köderschlüssel der Installation und das Sensor-Token.
// Aus dem Token leiten Sensoren ab, solange sie den Schlüssel noch nicht haben (Version 0.9 und älter
// oder kurz nach dem Start).
func setBaitSecret(secrets ...string) {
	var all []baitCreds
	for _, s := range secrets {
		all = append(all, deriveBait(s))
	}
	baitCur.Store(&all)
}

const (
	baitKeyKV     = "bait_key"
	baitKeyHeader = "X-Hivornet-Koeder"
)

// baitKey: Köderschlüssel der Installation. Alle Sensoren bekommen ihn mit ihrer Konfiguration, auch
// solche mit eigenem Token. Er liegt in der Datenbank und damit in jeder Sicherung, sodass alte
// Diebstähle auch nach einem Umzug oder Tokenwechsel erkannt werden. Ein übernommener Sensor gewinnt
// damit nichts: Er könnte Ereignisse mit bekannter Kennung auch so melden, und fremde Kennungen kennt er nicht.
func (h *Hive) baitKey() string {
	h.baitKeyOnce.Do(func() {
		k, ok := h.st.GetKV(baitKeyKV)
		if !ok || len(k) != 64 {
			b := make([]byte, 32)
			rand.Read(b)
			k = hex.EncodeToString(b)
			if err := h.st.SetKV(baitKeyKV, k); err != nil {
				log.Printf("Köderschlüssel nicht gespeichert: %v", err)
			}
		}
		h.baitKeyVal = k
	})
	return h.baitKeyVal
}

// baitUsed: Das Ereignis verwendet Köder-Zugangsdaten.
func baitUsed(e *Event) bool {
	if baitRef(e) != "" { // verfolgbare Köderdaten (loot.go)
		return true
	}
	if e.Type == "login" && dataBool(e.Data, "bait") {
		return true
	}
	all := baitCur.Load()
	if all == nil {
		return false
	}
	for _, b := range *all {
		switch e.Type {
		case "login":
			if e.Password != "" && (e.Password == b.Pass || e.Password == b.APIKey) {
				return true
			}
		case "request", "command", "payload":
			// nicht in der Antwort des Honeypots, nur in dem, was der Angreifer schickt
			if s := string(e.Data); strings.Contains(s, b.Pass) || strings.Contains(s, b.APIKey) {
				return true
			}
		}
	}
	return false
}

// eventPatterns: erkannte Muster eines Ereignisses (Regeln aus analyze.go, entschlüsselte
// Inhalte, Köder).
func eventPatterns(e *Event, text, on string, revealed []string) []string {
	var ids []string
	if text != "" {
		ids = analyzeText(text, on).ids // revealed ist dort dasselbe (analysisText)
	}
	if baitUsed(e) {
		ids = append(ids, "bait_used")
	}
	if e.Type == "download" && dataBool(e.Data, "upload") {
		ids = append(ids, "file_upload")
	}
	if e.Type == "request" && dataString(e.Data, "forward_to") != "" {
		ids = append(ids, "ssh_tunnel")
	}
	return ids
}
