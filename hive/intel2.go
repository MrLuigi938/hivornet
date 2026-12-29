package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ---- GreyNoise (Community-API) ----
//
// GreyNoise sagt, ob eine IP als Massen-Scanner bekannt ist ("noise"), zu einem
// harmlosen, bekannten Dienst gehört ("riot", z. B. Suchmaschinen-Crawler) und
// wie sie eingestuft wird (benign, malicious, unknown). Die Community-API geht
// ohne Schlüssel (mit knappem Tageskontingent); ein kostenloser Schlüssel erhöht es.
// Abfrage nur auf Knopfdruck, Ergebnis 24 Stunden in "lookups".

// greynoiseBase ist die Adresse der API; in Tests überschrieben.
var greynoiseBase = "https://api.greynoise.io"

func (h *Hive) greynoise(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.PathValue("ip"))
	if ip == nil {
		httpErr(w, 400, "ungültige IP")
		return
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		httpErr(w, 400, "Private Adressen werden nicht abgefragt.")
		return
	}
	subject := "ip:" + ip.String()
	if data, at, ok := h.st.lookupGet(subject, "greynoise", 24*time.Hour); ok {
		writeJSON(w, map[string]any{"data": json.RawMessage(data), "at": at, "cached": true})
		return
	}
	ctx, cancel := qctx(r)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", greynoiseBase+"/v3/community/"+ip.String(), nil)
	req.Header.Set("Accept", "application/json")
	if k := h.Extras().GreyNoiseKey; k != "" {
		req.Header.Set("key", k)
	}
	resp, err := intelHTTP.Do(req)
	if err != nil {
		httpErr(w, 502, "GreyNoise nicht erreichbar")
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var out map[string]any
	// 404 heißt hier: Die IP ist GreyNoise nicht als Scanner bekannt. Das ist eine gültige Antwort.
	if (resp.StatusCode != 200 && resp.StatusCode != 404) || json.Unmarshal(raw, &out) != nil {
		msg := N("GreyNoise antwortet " + resp.Status)
		if resp.StatusCode == 429 {
			msg = N("Tageskontingent von GreyNoise erschöpft; mit kostenlosem Schlüssel (Einstellungen) gibt es mehr.")
		}
		httpErr(w, 502, msg)
		return
	}
	keep := map[string]any{"found": resp.StatusCode == 200}
	for _, k := range []string{"noise", "riot", "classification", "name", "last_seen", "message"} {
		if v, ok := out[k]; ok {
			keep[k] = v
		}
	}
	b, _ := json.Marshal(keep)
	h.st.lookupPut(subject, "greynoise", string(b))
	writeJSON(w, map[string]any{"data": json.RawMessage(b), "at": time.Now(), "cached": false})
}

// ---- STIX-Hilfen ----
//
// Der Export selbst (STIX 2.1 und MISP) steht in export.go.

func stixID(typ string) string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40 // UUID Version 4
	b[8] = b[8]&0x3f | 0x80
	x := hex.EncodeToString(b)
	return fmt.Sprintf("%s--%s-%s-%s-%s-%s", typ, x[0:8], x[8:12], x[12:16], x[16:20], x[20:32])
}

// stixString maskiert einen Wert für ein STIX-Muster (in einfachen Anführungszeichen).
func stixString(s string) string {
	return strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s)
}
