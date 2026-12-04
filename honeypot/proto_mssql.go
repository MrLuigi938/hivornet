package main

// Microsoft SQL Server (Port 1433, TDS). Beantwortet PRELOGIN wie ein SQL Server 2019 ohne
// Verschlüsselung (ENCRYPT_NOT_SUP), damit das folgende LOGIN7 im Klartext kommt, und liest
// daraus Rechnername, Benutzer, Passwort (TDS-Verschleierung umgekehrt), Anwendung, Servername,
// Bibliothek und Datenbank. Die Anmeldung scheitert immer mit Fehler 18456, wie bei einem
// Brute-Force auf "sa" üblich. Clients, die Verschlüsselung zwingend verlangen, brechen nach
// der PRELOGIN-Antwort ab oder schicken einen TLS-Handshake im TDS-Paket; dort endet die Sitzung.
//
// Grenzen: kein TLS, keine integrierte Anmeldung (SSPI/NTLM wird nur vermerkt), keine Abfragen.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	tdsPrelogin = 0x12
	tdsLogin7   = 0x10
	tdsReply    = 0x04 // Tabular Result

	tdsMaxPacket  = 8 << 10  // größtes angenommenes TDS-Paket (Kopf eingeschlossen)
	tdsMaxMessage = 16 << 10 // größte zusammengesetzte Nachricht
	tdsMaxPackets = 8        // höchstens so viele Pakete je Nachricht (Status-Bit EOM)
	tdsMaxField   = 256      // höchstens so viele UTF-16-Zeichen je Feld im LOGIN7
	tdsLoginFixed = 86       // fester Teil von LOGIN7 bis ibAtchDBFile (TDS 7.0)
)

var errTDS = errors.New("kein TDS")

// tdsServerVersion: SQL Server 2019 RTM (15.0.2000), wie er in PRELOGIN und Scannern erscheint.
var tdsServerVersion = []byte{15, 0, 0x07, 0xd0, 0, 0}

// readTDS liest eine TDS-Nachricht aus einem oder mehreren Paketen, bis das Status-Bit EOM
// gesetzt ist. Länge je Paket, Gesamtgröße und Anzahl der Pakete sind begrenzt. Bei errTDS
// enthält msg, was bis dahin gelesen wurde (Kopf eingeschlossen), zum Aufzeichnen.
func readTDS(r io.Reader) (typ byte, msg []byte, err error) {
	for i := 0; i < tdsMaxPackets; i++ {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			if i > 0 {
				return typ, msg, errTDS
			}
			return 0, nil, err
		}
		n := int(binary.BigEndian.Uint16(h[2:4]))
		if i == 0 {
			typ = h[0]
		}
		if n < 8 || n > tdsMaxPacket || h[0] != typ || len(msg)+n-8 > tdsMaxMessage {
			return typ, append(msg, h[:]...), errTDS
		}
		body, err := readN(r, n-8)
		msg = append(msg, body...)
		if err != nil {
			return typ, msg, errTDS
		}
		if h[1]&0x01 != 0 { // EOM
			return typ, msg, nil
		}
	}
	return typ, msg, errTDS
}

// tdsPacket verpackt eine Antwort in ein einzelnes TDS-Paket (Status EOM).
func tdsPacket(typ byte, spid uint16, body []byte) []byte {
	b := make([]byte, 8, 8+len(body))
	b[0], b[1] = typ, 0x01
	binary.BigEndian.PutUint16(b[2:], uint16(8+len(body)))
	binary.BigEndian.PutUint16(b[4:], spid)
	b[6] = 1
	return append(b, body...)
}

type tdsPreloginInfo struct {
	Version    string // Version der Client-Bibliothek, z. B. "9.0.0.0"
	Encryption int    // 0 OFF, 1 ON, 2 NOT_SUP, 3 REQ; -1 = fehlt
	Instance   string
}

// parsePrelogin liest die Optionen einer PRELOGIN-Nachricht (Token, Offset, Länge; Ende 0xFF).
func parsePrelogin(p []byte) (tdsPreloginInfo, bool) {
	info := tdsPreloginInfo{Encryption: -1}
	for i := 0; i < 32; i++ {
		at := i * 5
		if at >= len(p) {
			return info, false
		}
		if p[at] == 0xff {
			return info, true
		}
		if at+5 > len(p) {
			return info, false
		}
		off, n := int(binary.BigEndian.Uint16(p[at+1:])), int(binary.BigEndian.Uint16(p[at+3:]))
		if off+n > len(p) {
			return info, false
		}
		v := p[off : off+n]
		switch p[at] {
		case 0: // VERSION
			if n >= 6 {
				info.Version = fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], binary.BigEndian.Uint16(v[2:]), binary.BigEndian.Uint16(v[4:]))
			}
		case 1: // ENCRYPTION
			if n >= 1 {
				info.Encryption = int(v[0])
			}
		case 2: // INSTOPT: Instanzname, nullterminiert
			if j := strings.IndexByte(string(v), 0); j >= 0 {
				v = v[:j]
			}
			info.Instance = printable(v, budgetShort)
		}
	}
	return info, false
}

func tdsEncName(e int) string {
	switch e {
	case 0:
		return "off"
	case 1:
		return "on"
	case 2:
		return "not_sup"
	case 3:
		return "req"
	case -1:
		return ""
	}
	return fmt.Sprintf("0x%02x", e)
}

// tdsPreloginReply: Antwort des Servers mit VERSION, ENCRYPTION (NOT_SUP), INSTOPT, THREADID, MARS.
func tdsPreloginReply() []byte {
	opts := []struct {
		tok byte
		val []byte
	}{{0, tdsServerVersion}, {1, []byte{2}}, {2, []byte{0}}, {3, nil}, {4, []byte{0}}}
	off := len(opts)*5 + 1
	var hdr, data []byte
	for _, o := range opts {
		hdr = append(hdr, o.tok, byte(off>>8), byte(off), 0, byte(len(o.val)))
		data = append(data, o.val...)
		off += len(o.val)
	}
	return tdsPacket(tdsReply, 0, append(append(hdr, 0xff), data...))
}

type tdsLogin struct {
	TDSVersion uint32
	Host       string
	User       string
	Pass       string
	App        string
	Server     string
	Library    string
	Language   string
	Database   string
	SSPI       bool
	Bad        bool // ein Feld lag außerhalb der Nachricht und wurde ausgelassen
}

// tdsUnscramble kehrt die Verschleierung des Passworts um: XOR 0xA5, dann Nibbles tauschen.
func tdsUnscramble(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		c ^= 0xa5
		out[i] = c<<4 | c>>4
	}
	return out
}

func tdsUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// parseLogin7 liest ein LOGIN7 (ohne TDS-Kopf). Alle Offsets und Längen werden gegen die
// angegebene und die tatsächliche Länge geprüft; ungültige Felder bleiben leer.
func parseLogin7(p []byte) (tdsLogin, bool) {
	var l tdsLogin
	if len(p) < tdsLoginFixed {
		return l, false
	}
	total := int(binary.LittleEndian.Uint32(p))
	if total < tdsLoginFixed || total > len(p) {
		return l, false
	}
	p = p[:total]
	l.TDSVersion = binary.LittleEndian.Uint32(p[4:])
	field := func(at int, scramble bool) string {
		off, n := int(binary.LittleEndian.Uint16(p[at:])), int(binary.LittleEndian.Uint16(p[at+2:]))
		if n == 0 {
			return ""
		}
		if n > tdsMaxField || off < 36 || off+2*n > len(p) {
			l.Bad = true
			return ""
		}
		b := p[off : off+2*n]
		if scramble {
			b = tdsUnscramble(b)
		}
		return tdsUTF16(b)
	}
	l.Host = field(36, false)
	l.User = field(40, false)
	l.Pass = field(44, true)
	l.App = field(48, false)
	l.Server = field(52, false)
	l.Library = field(60, false)
	l.Language = field(64, false)
	l.Database = field(68, false)
	l.SSPI = binary.LittleEndian.Uint16(p[80:]) > 0
	return l, true
}

// tdsVersionName: TDS-Version aus LOGIN7 (Little Endian gelesen, z. B. 0x74000004 = 7.4).
func tdsVersionName(v uint32) string {
	if v>>24 >= 0x70 && v>>24 <= 0x7f {
		return fmt.Sprintf("7.%d", v>>24-0x70)
	}
	return fmt.Sprintf("0x%08x", v)
}

func tdsUSVarchar(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := binary.LittleEndian.AppendUint16(nil, uint16(len(u)))
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func tdsBVarchar(s string) []byte {
	u := utf16.Encode([]rune(s))
	if len(u) > 255 {
		u = u[:255]
	}
	b := []byte{byte(len(u))}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

// tdsLoginFailed: ERROR-Token 18456 (Klasse 14, Status 1) und DONE mit Fehlerbit, wie SQL Server
// es nach einem falschen Passwort schickt. Ab TDS 7.2 sind Zeilennummer und Zeilenzahl länger.
func tdsLoginFailed(user, server string, tdsVer uint32, spid uint16) []byte {
	long := tdsVer>>24 >= 0x72
	body := binary.LittleEndian.AppendUint32(nil, 18456)
	body = append(body, 1, 14)
	body = append(body, tdsUSVarchar("Login failed for user '"+user+"'.")...)
	body = append(body, tdsBVarchar(server)...)
	body = append(body, 0) // kein Prozedurname
	if long {
		body = binary.LittleEndian.AppendUint32(body, 1)
	} else {
		body = binary.LittleEndian.AppendUint16(body, 1)
	}
	out := binary.LittleEndian.AppendUint16([]byte{0xaa}, uint16(len(body)))
	out = append(out, body...)
	out = append(out, 0xfd, 0x02, 0x00, 0x00, 0x00) // DONE: Status DONE_ERROR, CurCmd 0
	if long {
		out = append(out, 0, 0, 0, 0, 0, 0, 0, 0)
	} else {
		out = append(out, 0, 0, 0, 0)
	}
	return tdsPacket(tdsReply, spid, out)
}

// tdsServerName: Servername in Fehlermeldungen, wie bei SQL Server der Rechnername in Großbuchstaben.
func tdsServerName(host string) string {
	if i := strings.IndexByte(host, '.'); i > 0 {
		host = host[:i]
	}
	return strings.ToUpper(clip(host, 63))
}

func handleMSSQL(s *Session) {
	drip := func() []byte { return []byte{byte(rand.IntN(256))} }
	if s.Mode == "tarpit" {
		s.Tarpit(nil, drip)
		return
	}
	raw := func(p []byte) {
		if len(p) > 0 {
			s.Emit(Event{Type: "payload", Data: map[string]any{"text": printable(p, budgetText), "bytes": len(p)}})
		}
	}
	br := bufio.NewReader(s.Conn)
	s.ReadDeadline(30 * time.Second)
	if kind, _ := s.sniffForeign(br, false); kind != "" {
		return
	}
	spid := uint16(51 + rand.IntN(40))
	// Angaben aus PRELOGIN und LOGIN7 gehen als ein client_version-Ereignis hinaus.
	ver := map[string]any{}
	var pre *tdsPreloginInfo
	sent := false
	flush := func() {
		if sent || pre == nil && ver["tds_version"] == nil {
			return
		}
		sent = true
		if pre != nil {
			ver["prelogin_version"] = pre.Version
			if e := tdsEncName(pre.Encryption); e != "" {
				ver["encryption"] = e
			}
			if pre.Instance != "" {
				ver["instance"] = pre.Instance
			}
		}
		if ver["version"] == nil {
			ver["version"] = "TDS-Client " + pre.Version
		}
		s.Emit(Event{Type: "client_version", Data: ver})
	}
	defer flush()
	for i := 0; i < 4; i++ {
		s.ReadDeadline(30 * time.Second)
		typ, msg, err := readTDS(br)
		if err != nil {
			if errors.Is(err, errTDS) {
				raw(msg)
			}
			return
		}
		switch typ {
		case tdsPrelogin:
			if pre != nil {
				// zweites PRELOGIN: TLS-Handshake im TDS-Paket, der Client besteht auf Verschlüsselung
				ver["tls_attempt"] = true
				return
			}
			info, _ := parsePrelogin(msg)
			pre = &info
			if s.Write(tdsPreloginReply()) != nil {
				return
			}
		case tdsLogin7:
			l, ok := parseLogin7(msg)
			if !ok {
				raw(msg)
				return
			}
			tv := tdsVersionName(l.TDSVersion)
			ver["tds_version"] = tv
			name := strings.TrimSpace(strings.Join(tdsNonEmpty(l.App, l.Library), " / "))
			if name == "" {
				name = "TDS-Client"
			}
			ver["version"] = printable([]byte(name+" (TDS "+tv+")"), budgetShort)
			if l.Library != "" {
				ver["library"] = printable([]byte(l.Library), budgetShort)
			}
			data := map[string]any{"success": false, "tds_version": tv}
			for k, v := range map[string]string{"client_name": l.Host, "application": l.App, "server": l.Server,
				"library": l.Library, "database": l.Database, "language": l.Language} {
				if v != "" {
					data[k] = printable([]byte(v), budgetShort)
				}
			}
			if l.SSPI {
				data["sspi"] = true
			}
			if l.Bad {
				data["malformed"] = true
			}
			flush()
			s.Login(l.User, l.Pass, data)
			if s.Mode == "hybrid" {
				s.Tarpit(nil, drip)
				return
			}
			s.Write(tdsLoginFailed(clip(l.User, 128), tdsServerName(s.m.Hostname()), l.TDSVersion, spid))
			return
		default: // SQL-Batch, RPC usw. vor der Anmeldung: aufzeichnen und beenden
			raw(append([]byte{typ}, msg...))
			return
		}
	}
}

func tdsNonEmpty(v ...string) []string {
	var out []string
	for _, s := range v {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
