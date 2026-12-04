package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// runProtoDirect startet einen Handler an einer Pipe, ohne ihn in handlers einzutragen
// (wie run, aber ohne connect/disconnect).
func runProtoDirect(t *testing.T, m *Manager, service, mode string, port int, h func(*Session)) (net.Conn, chan struct{}) {
	t.Helper()
	c1, c2 := net.Pipe()
	rl := &runListener{}
	lc := ListenerConfig{Service: service, Port: port, Mode: mode, Enabled: true}
	rl.cfg.Store(&lc)
	s := &Session{m: m, rl: rl, Conn: c2, Service: service, Mode: mode, ID: randHex(6),
		SrcIP: "192.0.2.7", SrcPort: 40000, DstPort: port, Start: time.Now()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c2.Close()
		h(s)
	}()
	t.Cleanup(func() { c1.Close() })
	return c1, done
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

// specPrelogin: PRELOGIN aus dem Beispiel der MS-TDS-Spezifikation (Client 9.0, MARS an);
// enc ist der Wert der Option ENCRYPTION.
func specPrelogin(enc byte) []byte {
	b := mustHex("1201002f00000100 0000 1a0006 0100200001 0200210001 0300220004 0400260001 ff 090000000000 01 00 b80d0000 01")
	b[8+32] = enc
	return b
}

func tdsScramble(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		for _, b := range []byte{byte(c), byte(c >> 8)} {
			out = append(out, (b<<4|b>>4)^0xa5)
		}
	}
	return out
}

func utf16le(s string) []byte {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

// buildLogin7 baut ein LOGIN7 (TDS 7.4) wie ein ODBC-Treiber: fester Teil 94 Bytes, dann die Felder.
func buildLogin7(host, user, pass, app, server, lib, db string) []byte {
	fixed := make([]byte, 94)
	binary.LittleEndian.PutUint32(fixed[4:], 0x74000004)
	binary.LittleEndian.PutUint32(fixed[8:], 4096)
	binary.LittleEndian.PutUint32(fixed[12:], 0x07000000)
	binary.LittleEndian.PutUint32(fixed[16:], 4242)
	fixed[24], fixed[25], fixed[26] = 0xe0, 0x03, 0x00
	binary.LittleEndian.PutUint32(fixed[32:], 0x0409)
	var data []byte
	put := func(at int, b []byte, chars int) {
		binary.LittleEndian.PutUint16(fixed[at:], uint16(94+len(data)))
		binary.LittleEndian.PutUint16(fixed[at+2:], uint16(chars))
		data = append(data, b...)
	}
	n := func(s string) int { return len(utf16.Encode([]rune(s))) }
	put(36, utf16le(host), n(host))
	put(40, utf16le(user), n(user))
	put(44, tdsScramble(pass), n(pass))
	put(48, utf16le(app), n(app))
	put(52, utf16le(server), n(server))
	put(56, nil, 0)
	put(60, utf16le(lib), n(lib))
	put(64, utf16le("us_english"), 10)
	put(68, utf16le(db), n(db))
	put(78, nil, 0) // SSPI
	put(82, nil, 0)
	put(86, nil, 0)
	out := append(fixed, data...)
	binary.LittleEndian.PutUint32(out, uint32(len(out)))
	return out
}

func tdsWrap(typ byte, body []byte) []byte {
	h := []byte{typ, 1, 0, 0, 0, 0, 1, 0}
	binary.BigEndian.PutUint16(h[2:], uint16(8+len(body)))
	return append(h, body...)
}

func readTDSReply(t *testing.T, c net.Conn) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [8]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatalf("Antwort fehlt: %v", err)
	}
	if h[0] != tdsReply || h[1]&1 == 0 {
		t.Fatalf("Kopf %x", h)
	}
	body := make([]byte, int(binary.BigEndian.Uint16(h[2:]))-8)
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestTDSUnscramble(t *testing.T) {
	// "sa" als UTF-16LE: 73 00 61 00, verschleiert wie in Mitschnitten 92 a5 b3 a5
	if got := tdsUnscramble(mustHex("92a5b3a5")); !bytes.Equal(got, []byte{0x73, 0, 0x61, 0}) {
		t.Fatalf("entschlüsselt %x", got)
	}
	if got := tdsUTF16(tdsUnscramble(tdsScramble("Pässwörd!"))); got != "Pässwörd!" {
		t.Fatalf("Rundweg %q", got)
	}
}

func TestMSSQLLoginFailed(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "mssql", "emulate", 1433, handleMSSQL)
	c.Write(specPrelogin(0)) // ENCRYPT_OFF
	pre := readTDSReply(t, c)
	info, ok := parsePrelogin(pre)
	if !ok || info.Encryption != 2 || info.Version != "15.0.2000.0" {
		t.Fatalf("PRELOGIN-Antwort %x: %+v", pre, info)
	}
	c.Write(tdsWrap(tdsLogin7, buildLogin7("KALI", "sa", "P@ssw0rd!", "sqlmap", "10.0.0.5", "ODBC", "master")))
	resp := readTDSReply(t, c)
	if resp[0] != 0xaa || binary.LittleEndian.Uint32(resp[3:]) != 18456 || resp[7] != 1 || resp[8] != 14 {
		t.Fatalf("kein ERROR 18456: %x", resp[:12])
	}
	if !bytes.Contains(resp, utf16le("Login failed for user 'sa'.")) || !bytes.Contains(resp, utf16le("NAS-BACKUP01")) {
		t.Fatalf("Meldung fehlt: %x", resp)
	}
	if resp[len(resp)-13] != 0xfd || resp[len(resp)-12] != 0x02 {
		t.Fatalf("DONE fehlt: %x", resp[len(resp)-13:])
	}
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	l := find(evs, "login")
	if l == nil || l.Username != "sa" || l.Password != "P@ssw0rd!" {
		t.Fatalf("Login %+v", l)
	}
	for k, v := range map[string]any{"client_name": "KALI", "application": "sqlmap", "server": "10.0.0.5", "library": "ODBC", "database": "master", "tds_version": "7.4", "success": false} {
		if l.Data[k] != v {
			t.Errorf("%s = %v, erwartet %v", k, l.Data[k], v)
		}
	}
	cv := find(evs, "client_version")
	if cv == nil || cv.Data["version"] != "sqlmap / ODBC (TDS 7.4)" || cv.Data["encryption"] != "off" || cv.Data["prelogin_version"] != "9.0.0.0" {
		t.Fatalf("client_version %+v", cv)
	}
}

// Ohne PRELOGIN (alte Werkzeuge) und mit LOGIN7 über zwei Pakete.
func TestMSSQLLoginSplitPackets(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "mssql", "emulate", 1433, handleMSSQL)
	login := buildLogin7("WIN-X", "admin", "geheim", "", "", "", "")
	p1, p2 := tdsWrap(tdsLogin7, login[:50]), tdsWrap(tdsLogin7, login[50:])
	p1[1] = 0 // kein EOM
	c.Write(append(p1, p2...))
	readTDSReply(t, c)
	waitDone(t, done, 5*time.Second)
	l := find(events(m), "login")
	if l == nil || l.Username != "admin" || l.Password != "geheim" {
		t.Fatalf("Login %+v", l)
	}
}

func TestMSSQLEncryptionRequired(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "mssql", "emulate", 1433, handleMSSQL)
	c.Write(specPrelogin(1)) // ENCRYPT_ON: der Client bricht nach NOT_SUP ab
	readTDSReply(t, c)
	c.Close()
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	if find(evs, "login") != nil {
		t.Fatal("Login ohne LOGIN7")
	}
	cv := find(evs, "client_version")
	if cv == nil || cv.Data["encryption"] != "on" || cv.Data["version"] != "TDS-Client 9.0.0.0" {
		t.Fatalf("client_version %+v", cv)
	}
}

func TestMSSQLRejectsBadInput(t *testing.T) {
	for name, in := range map[string][]byte{
		"zu groß":       {0x12, 0x01, 0xff, 0xff, 0, 0, 1, 0},
		"zu kurz":       {0x10, 0x01, 0x00, 0x04, 0, 0, 1, 0},
		"LOGIN7 kaputt": tdsWrap(tdsLogin7, append(binary.LittleEndian.AppendUint32(nil, 0xffff), make([]byte, 90)...)),
		"Batch":         tdsWrap(0x01, utf16le("select @@version")),
	} {
		m := testManager()
		c, done := runProtoDirect(t, m, "mssql", "emulate", 1433, handleMSSQL)
		go io.Copy(io.Discard, c)
		c.Write(in)
		waitDone(t, done, 5*time.Second)
		evs := events(m)
		if find(evs, "login") != nil || find(evs, "payload") == nil {
			t.Errorf("%s: %+v", name, evs)
		}
	}
}

// Felder außerhalb der Nachricht werden ausgelassen, nicht gelesen.
func TestParseLogin7Bounds(t *testing.T) {
	login := buildLogin7("h", "user", "pw", "a", "s", "l", "d")
	binary.LittleEndian.PutUint16(login[44:], uint16(len(login)-1)) // Passwort ragt hinaus
	l, ok := parseLogin7(login)
	if !ok || l.Pass != "" || !l.Bad || l.User != "user" {
		t.Fatalf("%+v %v", l, ok)
	}
}

func TestMSSQLModes(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "mssql", "hybrid", 1433, handleMSSQL)
	c.Write(tdsWrap(tdsLogin7, buildLogin7("h", "sa", "123", "", "", "", "")))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err != nil { // Tarpit tropft
		t.Fatal(err)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	if l := find(events(m), "login"); l == nil || l.Password != "123" {
		t.Fatalf("Login %+v", l)
	}
}

// Größenbudget wie TestNewProtocolsSizeBudget für die neuen Dienste.
func TestNewServicesSizeBudget(t *testing.T) {
	bin := make([]byte, 16<<10)
	for i := range bin {
		bin[i] = byte(i*7 + 3)
	}
	big := strings.Repeat("\x01ü", 200)
	inputs := map[string][]byte{
		"mssql": append(specPrelogin(0), tdsWrap(tdsLogin7, buildLogin7(big, big, big, big, big, big, big))...),
		"modbus": append(mustHex("000100000009011000000001020102"),
			mbADU(1, 0x10, append(mustHex("0000007bf6"), make([]byte, 246)...))...),
		"s7": bin,
	}
	for svc, h := range map[string]func(*Session){"mssql": handleMSSQL, "modbus": handleModbus, "s7": handleS7} {
		for _, in := range [][]byte{bin, inputs[svc]} {
			m := testManager()
			c, done := runProtoDirect(t, m, svc, "emulate", 1, h)
			go io.Copy(io.Discard, c)
			go func() { c.Write(in); c.Close() }()
			waitDone(t, done, 10*time.Second)
			for _, b := range rawEvents(m) {
				var e struct{ Data json.RawMessage }
				json.Unmarshal(b, &e)
				if len(b) > maxEventBytes || len(e.Data) > hiveDataLimit {
					t.Errorf("%s: Ereignis %d Bytes, data %d Bytes", svc, len(b), len(e.Data))
				}
			}
		}
	}
}

func FuzzTDSLogin7(f *testing.F) {
	f.Add(buildLogin7("KALI", "sa", "P@ssw0rd!", "sqlmap", "10.0.0.5", "ODBC", "master"))
	f.Add(specPrelogin(0))
	f.Add(tdsWrap(tdsLogin7, buildLogin7("a", "b", "c", "", "", "", "")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if l, ok := parseLogin7(b); ok {
			out := tdsLoginFailed(clip(l.User, 128), "SRV", l.TDSVersion, 60)
			if int(binary.BigEndian.Uint16(out[2:])) != len(out) || len(out) > 2048 {
				t.Fatalf("Antwort %d Bytes", len(out))
			}
		}
		parsePrelogin(b)
		r := bytes.NewReader(b)
		for i := 0; i < 4; i++ {
			_, msg, err := readTDS(r)
			if len(msg) > tdsMaxMessage+8 {
				t.Fatalf("Nachricht %d Bytes", len(msg))
			}
			if err != nil {
				break
			}
			if l, ok := parseLogin7(msg); ok && (len(l.User) > 4*tdsMaxField || len(l.Pass) > 4*tdsMaxField) {
				t.Fatal("Feld zu lang")
			}
		}
	})
}
