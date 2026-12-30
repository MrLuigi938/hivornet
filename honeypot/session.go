package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand/v2"
	"net"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Größenbudget für Inhalte in Ereignissen (Zeichen nach printable/clip).
const (
	budgetText    = 2048 // Body, Payload, Header-Block
	budgetPath    = 1024
	budgetShort   = 256 // Host, SNI, Pfad im Login usw.
	budgetCommand = 2048
)

// Session ist eine einzelne Verbindung eines Angreifers.
type Session struct {
	m       *Manager
	rl      *runListener
	Conn    net.Conn
	Service string
	Mode    string
	ID      string
	SrcIP   string
	SrcPort int
	DstPort int
	Start   time.Time

	tarpitted   bool
	inTarpit    atomic.Bool // für die Gesamtfrist in handle (anderer Goroutine)
	tarpitStart time.Time
	bytesOut    int64
	after       func() // läuft nach dem Handler, ohne dessen Puffer (lures_loot.go)
	announced   bool   // das connect-Ereignis kam durch die Drossel
}

// tarpitCounts: ab dieser Haltezeit (ms) wird das Ende immer gemeldet.
const tarpitCounts = 5000

func (s *Session) Emit(ev Event) {
	ev.Service = s.Service
	ev.SrcIP, ev.SrcPort, ev.DstPort, ev.Session = s.SrcIP, s.SrcPort, s.DstPort, s.ID
	// Drossel pro IP. Das Ende einer festgehaltenen Verbindung zählt für die Statistik auch
	// darüber hinaus, aber nur, wenn schon ihr Anfang gemeldet wurde oder sie wirklich gehalten
	// hat. Sonst käme ein Absender mit schnellen Verbindungen an der Drossel vorbei (Audit 5).
	held := ev.Type == "disconnect" && ev.Tarpit && (s.announced || ev.TarpitMs >= tarpitCounts)
	if !held && !s.m.rate.Allow(s.SrcIP) && !ev.must {
		s.m.em.throttled.Add(1)
		return
	}
	if ev.Type == "connect" {
		s.announced = true
	}
	s.m.em.Emit(ev)
}

func (s *Session) Login(user, pass string, data map[string]any) {
	if isBaitPass(pass) { // Zugangsdaten aus einer Köderdatei (bait.go)
		if data == nil {
			data = map[string]any{}
		}
		data["bait"] = true
	}
	s.Emit(Event{Type: "login", Username: cleanCred(user), Password: cleanCred(pass), Data: data})
}

// cleanCred: Zugangsdaten ohne Steuer-, Richtungs- und unsichtbare Zeichen (Hinweis aus dem
// dritten Audit: FTP, Redis, MQTT, PostgreSQL und HTTP gaben sie roh weiter; die UI ersetzt
// sie zwar, Exporte und Meldungen aber nicht). Sie werden als \u-Folge sichtbar. Gültiges
// UTF-8 (Umlaute) und Backslashes bleiben, die Funktion ändert schon bereinigte Werte nicht
// (Telnet und MySQL bereinigen vorher mit printable).
func cleanCred(s string) string {
	s = strings.ToValidUTF8(clip(s, 256), "?")
	if strings.IndexFunc(s, hiddenRune) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if hiddenRune(r) {
			fmt.Fprintf(&b, "\\u%04x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hiddenRune: Steuerzeichen (C0, DEL, C1), Richtungs- und unsichtbare Formatzeichen.
func hiddenRune(r rune) bool {
	return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x061c || r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x2069 || r == 0xfeff
}

func (s *Session) Command(input string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["input"] = clip(input, budgetCommand)
	s.Emit(Event{Type: "command", Data: data})
}

func (s *Session) Write(b []byte) error {
	s.Conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	n, err := s.Conn.Write(b)
	s.bytesOut += int64(n)
	return err
}

func (s *Session) WriteString(str string) error { return s.Write([]byte(str)) }

func (s *Session) ReadDeadline(d time.Duration) { s.Conn.SetReadDeadline(time.Now().Add(d)) }

// tlsHelloMax: so viele Bytes eines TLS-ClientHello werden höchstens behalten
// (als Hex im Ereignis doppelt so viele Zeichen, deutlich unter dem Größenbudget).
const tlsHelloMax = 3072

// sniffTLS erkennt einen TLS-Handshake auf einem Klartext-Port (Scanner probieren
// FTPS, Redis mit TLS usw.). Beginnt die erste Eingabe mit einem TLS-Record vom Typ
// Handshake (0x16, Version 3.x), liest es diesen Record (höchstens tlsHelloMax Bytes
// werden behalten, der Rest des Records verworfen), meldet ihn als Ereignis "tls" mit
// plain=true und den Rohdaten als Hex (für Fingerabdrücke im Hive) und liefert true.
// Der Aufrufer beendet dann die Verbindung, wie es ein Klartext-Dienst täte.
// Die Lesefrist setzt der Aufrufer vorher.
func (s *Session) sniffTLS(br *bufio.Reader) bool {
	if b, err := br.Peek(1); err != nil || b[0] != 0x16 {
		return false
	}
	h, err := br.Peek(5)
	if err != nil || h[1] != 3 || h[2] > 4 {
		return false
	}
	n := int(h[3])<<8 | int(h[4])
	if n == 0 || n > 18432 { // größer als ein TLS-Record sein darf
		return false
	}
	keep := min(5+n, tlsHelloMax)
	rec := make([]byte, keep)
	got, _ := io.ReadFull(br, rec)
	if rest := int64(5 + n - keep); got == keep && rest > 0 {
		io.CopyN(io.Discard, br, rest)
	}
	data := map[string]any{"plain": true, "client_hello": hex.EncodeToString(rec[:got]), "bytes": 5 + n}
	if got < 5+n {
		data["truncated"] = true
	}
	s.Emit(Event{Type: "tls", Data: data})
	return true
}

// Tarpit hält die Verbindung fest: erst prefix, dann in jedem Intervall ein
// kleines Stück aus next(). Blockiert, bis der Angreifer aufgibt, das Limit
// greift oder die maximale Dauer erreicht ist.
func (s *Session) Tarpit(prefix []byte, next func() []byte) {
	leave, ok := s.enterTarpit()
	if !ok {
		return // zu viele festgehaltene Verbindungen: einfach schließen
	}
	defer leave()

	// Eingaben des Angreifers verwerfen und erkennen, wann er auflegt.
	gone := make(chan struct{})
	go func() {
		s.Conn.SetReadDeadline(time.Time{})
		buf := make([]byte, 512)
		for {
			if _, err := s.Conn.Read(buf); err != nil {
				close(gone)
				return
			}
		}
	}()

	if len(prefix) > 0 && s.Write(prefix) != nil {
		return
	}
	until := s.tarpitUntil()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		timer.Reset(s.tarpitDelay(1))
		select {
		case <-gone:
			return
		case <-timer.C:
		}
		if !until.IsZero() && time.Now().After(until) {
			return
		}
		if s.Write(next()) != nil {
			return
		}
	}
}

// enterTarpit belegt einen Tarpit-Platz und meldet die Verbindung als festgehalten
// (Zähler, Liste „Gerade festgehalten“, keine Gesamtfrist). leave gibt alles wieder frei.
// Auch der langsame VNC-Desktop (proto_vncdesk.go) läuft so.
func (s *Session) enterTarpit() (leave func(), ok bool) {
	if !s.m.limits.AcquireTarpit(s.SrcIP) {
		return nil, false
	}
	s.rl.tarpitting.Add(1)
	s.tarpitted = true
	s.inTarpit.Store(true)
	s.tarpitStart = time.Now()
	s.m.pits.Store(s, TarpitConn{IP: s.SrcIP, SrcPort: s.SrcPort, Port: s.DstPort, Service: s.Service, Mode: s.Mode, Since: s.tarpitStart})
	return func() {
		s.m.pits.Delete(s)
		s.rl.tarpitting.Add(-1)
		s.m.limits.ReleaseTarpit(s.SrcIP)
	}, true
}

// tarpitUntil: Ende der erlaubten Haltezeit (Null = unbegrenzt).
func (s *Session) tarpitUntil() time.Time {
	if mx := s.m.TarpitCfg().MaxDurationMin; mx > 0 {
		return s.tarpitStart.Add(time.Duration(mx) * time.Minute)
	}
	return time.Time{}
}

// tarpitDelay: ein Intervall des Tarpits mit ±20 % Zufall, damit es nicht maschinell aussieht.
func (s *Session) tarpitDelay(div int) time.Duration {
	iv := int64(s.m.TarpitCfg().IntervalMs) / int64(div)
	return time.Duration(iv)*time.Millisecond*8/10 + time.Duration(rand.Int64N(iv*4/10+1))*time.Millisecond
}

// ---- Hilfsfunktionen ----

func randHex(n int) string {
	b := make([]byte, n)
	crand.Read(b)
	return hex.EncodeToString(b)
}

const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randWord(min, max int) string {
	n := min + rand.IntN(max-min+1)
	b := make([]byte, n)
	for i := range b {
		b[i] = alnum[rand.IntN(len(alnum))]
	}
	return string(b)
}

// clip kürzt auf höchstens n Bytes. Am Schnitt wird höchstens ein angeschnittenes
// UTF-8-Zeichen entfernt; ungültige Bytes im Text werden ersetzt statt den Text abzuschneiden.
func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
		for k := 0; k < 3 && len(s) > 0; k++ {
			r, size := utf8.DecodeLastRuneInString(s)
			if r != utf8.RuneError || size != 1 {
				break
			}
			s = s[:len(s)-1]
		}
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return s
}

// printable macht beliebige Bytes anzeigbar (nicht druckbare Zeichen als \xNN).
// maxOut begrenzt die LÄNGE DER AUSGABE, nicht der Eingabe; gekürzt wird mit "…".
func printable(b []byte, maxOut int) string {
	var sb strings.Builder
	for _, c := range b {
		if sb.Len() >= maxOut-4 {
			sb.WriteString("…")
			break
		}
		switch {
		case c == '\n':
			sb.WriteString("\\n")
		case c == '\r':
			sb.WriteString("\\r")
		case c == '\t':
			sb.WriteString("\\t")
		case c == '\\':
			sb.WriteString("\\\\")
		case c >= 32 && c < 127:
			sb.WriteByte(c)
		default:
			sb.WriteString("\\x")
			sb.WriteString(hex.EncodeToString([]byte{c}))
		}
	}
	return sb.String()
}

var errLineTooLong = errors.New("Zeile zu lang")

func readLine(br *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			if err == io.EOF && sb.Len() > 0 {
				return sb.String(), nil
			}
			return "", err
		}
		sb.Write(frag)
		if sb.Len() > max {
			return "", errLineTooLong
		}
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

// capReader begrenzt, wie viele Bytes insgesamt gelesen werden dürfen (pro Anfrage
// neu gesetzt). Ist das Budget erschöpft, liefert er EOF statt weiter zu puffern.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.n {
		p = p[:c.n]
	}
	n, err := c.r.Read(p)
	c.n -= int64(n)
	return n, err
}

func selfSignedTLS(host string) (*tls.Config, time.Time, error) {
	serial, _ := crand.Int(crand.Reader, big.NewInt(1<<62))
	notBefore, notAfter := time.Now().Add(-30*24*time.Hour), time.Now().Add(365*24*time.Hour)
	random := crand.Reader
	key := identityKey(host)
	if key != nil {
		// Je Installation beständig, wie bei einem Gerät mit eigenem Zertifikat ab Werk (identity.go).
		// Ohne Zufallsquelle entsteht die Signatur deterministisch (RFC 6979), der Fingerabdruck bleibt gleich.
		h, _ := identityHash("tls-cert-" + host)
		serial = new(big.Int).SetBytes(h[:8])
		notBefore = time.Date(2023, 3, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(binary.BigEndian.Uint32(h[8:])%(900*86400)) * time.Second)
		notAfter = notBefore.AddDate(20, 0, 0)
		random = nil
	} else {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), crand.Reader); err != nil {
			return nil, time.Time{}, err
		}
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{host}},
		DNSNames:     []string{host},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(random, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, time.Time{}, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS10,
	}, notAfter, nil
}
