package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
)

// Merkmale je Installation. Trügen alle Hivornet-Sensoren denselben Hostnamen, ließen sie sich
// mit einer einzigen Suche bei Shodan oder Censys finden; und ein TLS-Zertifikat, das nach
// jedem Neustart ein anderes ist, passt zu keinem echten Gerät. Beides wird deshalb aus dem
// Sensor-Token abgeleitet: je Installation verschieden, über Neustarts gleich, ohne dass der
// Sensor etwas speichern muss (sein Dateisystem ist schreibgeschützt).

const defaultHost = "nas-backup01" // ohne Token (Tests)

// identityRounds: Der öffentliche Schlüssel des Zertifikats steht im Netz. Wer ein kurzes,
// selbst gewähltes Token benutzt, soll es daraus nicht billig erraten lassen.
const identityRounds = 200_000

var identity struct {
	sync.RWMutex
	seed []byte
}

// setIdentity wird beim Start mit dem Sensor-Token aufgerufen.
func setIdentity(token string) {
	var seed []byte
	if token != "" {
		seed, _ = pbkdf2.Key(sha256.New, token, []byte("hivornet-identity-v1"), identityRounds, 32)
	}
	identity.Lock()
	identity.seed = seed
	identity.Unlock()
}

// identityHash: 32 Bytes für einen Zweck; ok = false ohne Token.
func identityHash(purpose string) (h [32]byte, ok bool) {
	identity.RLock()
	defer identity.RUnlock()
	if identity.seed == nil {
		return h, false
	}
	return sha256.Sum256(append([]byte(purpose+"\x00"), identity.seed...)), true
}

var (
	hostRoles = []string{"backup", "files", "data", "media", "storage", "archiv", "share", "office", "home", "video"}
	hostKinds = []string{"nas", "srv", "ds", "fs", "san", "store"}
)

// autoHostname: unauffälliger Gerätename, z. B. "ds-media07".
func autoHostname() string {
	h, ok := identityHash("hostname")
	if !ok {
		return defaultHost
	}
	return fmt.Sprintf("%s-%s%02d", hostKinds[int(h[0])%len(hostKinds)], hostRoles[int(h[1])%len(hostRoles)], 1+binary.BigEndian.Uint16(h[2:])%40)
}

// identityKey: beständiger Schlüssel für das Zertifikat eines Hostnamens; nil ohne Token.
func identityKey(host string) *ecdsa.PrivateKey {
	for i := range 4 { // ein Wert außerhalb der Kurvenordnung ist praktisch ausgeschlossen
		h, ok := identityHash(fmt.Sprintf("tls-key-%d-%s", i, host))
		if !ok {
			return nil
		}
		if k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), h[:]); err == nil {
			return k
		}
	}
	return nil
}
