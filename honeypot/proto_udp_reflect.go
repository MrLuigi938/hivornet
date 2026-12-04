package main

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// ---------------- UDP: NTP, SSDP, memcached, CLDAP ----------------
//
// Das sind die klassischen Reflexions- und Verstärkungsdienste. Wie bei SIP/SNMP/DNS
// (proto_udp.go) wird NUR aufgezeichnet und NIE geantwortet: eine Antwort auf ein
// gefälschtes Paket wäre ein Angriff auf Dritte (NTP monlist, memcached stats und
// CLDAP rootDSE verstärken um das 50- bis 50000-fache).
//
// Jedes Ereignis ist ein "request" mit
//   method     was das Paket will, z. B. "NTP monlist", "memcached stats", "CLDAP rootDSE"
//   reflection true, wenn es nach einem Reflexions-Scan oder -Angriff aussieht
//              (Anfrage, die eine viel größere Antwort erzeugen würde)
//   bytes      Paketgröße
//   hex        die ersten udpHexBytes Bytes als Hex
// dazu je Dienst ein paar Felder. Alles läuft über pr/printable, die Größe bleibt
// durch die Paketgrenze (udpMaxPacket) und die Budgets begrenzt.

const udpHexBytes = 64

// reflectBase füllt die gemeinsamen Felder.
func reflectBase(p []byte, method string, reflection bool) map[string]any {
	h := p
	if len(h) > udpHexBytes {
		h = h[:udpHexBytes]
	}
	return map[string]any{"method": method, "reflection": reflection, "bytes": len(p), "hex": hex.EncodeToString(h)}
}

// ---- NTP ----

var ntpMode7 = map[byte]string{1: "peer_list", 2: "peer_list_sum", 3: "peer_info", 4: "peer_stats", 5: "sys_info",
	6: "sys_stats", 7: "io_stats", 8: "mem_stats", 9: "loop_info", 10: "timer_stats", 20: "monlist", 42: "monlist"}

var ntpMode6 = map[byte]string{1: "readstat", 2: "readvar", 3: "writevar", 4: "readclock", 5: "writeclock",
	6: "settrap", 7: "asyncmsg", 8: "configure", 9: "saveconfig", 10: "mru", 11: "ordlist", 12: "nonce", 31: "unsettrap"}

func ntpEvent(p []byte) Event {
	if len(p) < 8 {
		return rawEvent(p)
	}
	vn := int(p[0]>>3) & 7
	mode := p[0] & 7
	switch mode {
	case 7: // privater Modus (ntpdc): 0x17 0x00 <impl> <reqcode>
		name, ok := ntpMode7[p[3]]
		if !ok {
			name = fmt.Sprintf("reqcode %d", p[3])
		}
		d := reflectBase(p, "NTP "+name, name == "monlist" || name == "peer_list" || name == "peer_list_sum" || name == "sys_stats")
		d["ntp_mode"], d["ntp_version"], d["implementation"], d["reqcode"] = 7, vn, p[2], p[3]
		return Event{Type: "request", Data: d}
	case 6: // Steuerung (ntpq): readvar, readstat, mru ...
		if len(p) < 12 || p[1]&0x80 != 0 { // Antwort-Bit gesetzt oder zu kurz
			return rawEvent(p)
		}
		op := p[1] & 0x1f
		name, ok := ntpMode6[op]
		if !ok {
			name = fmt.Sprintf("opcode %d", op)
		}
		d := reflectBase(p, "NTP "+name, op == 1 || op == 2 || op == 10 || op == 11)
		d["ntp_mode"], d["ntp_version"], d["opcode"] = 6, vn, op
		if cnt := int(p[10])<<8 | int(p[11]); cnt > 0 && 12+cnt <= len(p) {
			d["ntp_data"] = pr(string(p[12:12+cnt]), budgetShort)
		}
		return Event{Type: "request", Data: d}
	case 3, 1, 2, 5:
		if len(p) < 48 {
			return rawEvent(p)
		}
		name := map[byte]string{3: "client", 1: "symmetric active", 2: "symmetric passive", 5: "broadcast"}[mode]
		d := reflectBase(p, "NTP "+name, false)
		d["ntp_mode"], d["ntp_version"] = int(mode), vn
		return Event{Type: "request", Data: d}
	}
	return rawEvent(p) // Modus 0, 4 (Server-Antwort), 8 ...
}

// ---- SSDP ----

func ssdpEvent(p []byte) Event {
	head := string(p)
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head = head[:i]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	f := strings.Fields(lines[0])
	if len(f) < 2 {
		return rawEvent(p)
	}
	verb := strings.ToUpper(f[0])
	if verb != "M-SEARCH" && verb != "NOTIFY" && verb != "SUBSCRIBE" {
		return rawEvent(p)
	}
	hdr := map[string]string{}
	for _, l := range lines[1:] {
		if k, v, ok := strings.Cut(l, ":"); ok {
			k = strings.ToLower(strings.TrimSpace(k))
			if _, dup := hdr[k]; !dup && len(hdr) < 32 {
				hdr[k] = strings.TrimSpace(v)
			}
		}
	}
	man := strings.Trim(hdr["man"], `" `)
	st := hdr["st"]
	// Ein M-SEARCH mit ssdp:discover von außen ist Reflexions-Scan (jedes Gerät antwortet groß).
	refl := verb == "M-SEARCH" && strings.EqualFold(man, "ssdp:discover")
	method := "SSDP " + verb
	if verb == "M-SEARCH" && st != "" {
		method += " " + pr(st, 64)
	}
	d := reflectBase(p, method, refl)
	d["path"] = pr(f[1], budgetShort)
	if st != "" {
		d["st"] = pr(st, budgetShort)
	}
	if man != "" {
		d["man"] = pr(man, 64)
	}
	if v := hdr["mx"]; v != "" {
		d["mx"] = pr(v, 16)
	}
	if v := hdr["user-agent"]; v != "" {
		d["user_agent"] = pr(v, budgetShort)
	}
	if v := hdr["host"]; v != "" {
		d["host"] = pr(v, budgetShort)
	}
	if v := hdr["nt"]; v != "" {
		d["nt"] = pr(v, budgetShort)
	}
	return Event{Type: "request", Data: d}
}

// ---- memcached (UDP) ----

var memcachedCmds = map[string]bool{"stats": true, "get": true, "gets": true, "set": true, "add": true, "replace": true,
	"append": true, "prepend": true, "cas": true, "delete": true, "incr": true, "decr": true, "touch": true, "gat": true,
	"gats": true, "flush_all": true, "version": true, "verbosity": true, "shutdown": true, "quit": true}

func memcachedEvent(p []byte) Event {
	body := p
	d := map[string]any{}
	// UDP-Rahmenkopf: Anfrage-ID, laufende Nummer, Anzahl Pakete, reserviert (je 2 Bytes).
	framed := len(p) >= 8 && p[6] == 0 && p[7] == 0 && (p[4] != 0 || p[5] != 0)
	if framed {
		body = p[8:]
		d["request_id"] = int(p[0])<<8 | int(p[1])
	}
	if len(body) > 0 && body[0] == 0x80 { // binäres Protokoll
		ev := reflectBase(p, "memcached binär", len(body) > 1 && body[1] == 0x10) // 0x10 = stat
		for k, v := range d {
			ev[k] = v
		}
		return Event{Type: "request", Data: ev}
	}
	line := string(body)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	f := strings.Fields(line)
	if len(f) == 0 || len(f[0]) > 16 || !memcachedCmds[strings.ToLower(f[0])] {
		return rawEvent(p)
	}
	cmd := strings.ToLower(f[0])
	// stats/get erzeugen große Antworten; set belegt einen großen Wert zum späteren Abruf.
	refl := cmd == "stats" || cmd == "get" || cmd == "gets" || cmd == "gat" || cmd == "set" || cmd == "add" || cmd == "replace"
	ev := reflectBase(p, "memcached "+cmd, refl)
	for k, v := range d {
		ev[k] = v
	}
	ev["framed"] = framed
	if len(f) > 1 {
		ev["path"] = pr(f[1], budgetShort)
	}
	if cmd == "set" || cmd == "add" || cmd == "replace" {
		if len(f) >= 5 {
			ev["value_len"] = pr(f[4], 12)
		}
	}
	return Event{Type: "request", Data: ev}
}

// ---- CLDAP (LDAP über UDP 389) ----

// berOK liest ein TLV mit dem erwarteten Typ.
func berOK(b []byte, i int, want byte) (val []byte, next int, ok bool) {
	tag, v, n, err := berTLV(b, i)
	if err != nil || tag != want {
		return nil, 0, false
	}
	return v, n, true
}

func cldapEvent(p []byte) Event {
	tag, msg, _, err := berTLV(p, 0)
	if err != nil || tag != 0x30 {
		return rawEvent(p)
	}
	_, i, ok := berOK(msg, 0, 0x02) // messageID
	if !ok {
		return rawEvent(p)
	}
	op, _, ok2 := berTLVop(msg, i)
	if !ok2 {
		return rawEvent(p)
	}
	if op != 0x63 { // kein searchRequest (z. B. bindRequest 0x60)
		d := reflectBase(p, fmt.Sprintf("CLDAP op 0x%02x", op), false)
		return Event{Type: "request", Data: d}
	}
	_, req, _, _ := berTLV(msg, i)
	base, j, ok := berOK(req, 0, 0x04)
	if !ok {
		return rawEvent(p)
	}
	scope, j, ok := berOK(req, j, 0x0a)
	if !ok || len(scope) != 1 {
		return rawEvent(p)
	}
	if _, j, ok = berOK(req, j, 0x0a); !ok { // derefAliases
		return rawEvent(p)
	}
	if _, j, ok = berOK(req, j, 0x02); !ok { // sizeLimit
		return rawEvent(p)
	}
	if _, j, ok = berOK(req, j, 0x02); !ok { // timeLimit
		return rawEvent(p)
	}
	if _, j, ok = berOK(req, j, 0x01); !ok { // typesOnly
		return rawEvent(p)
	}
	filter := "?"
	if ftag, fv, nj, err := berTLV(req, j); err == nil {
		filter = ldapFilter(ftag, fv)
		j = nj
	} else {
		return rawEvent(p)
	}
	var attrs []string
	if av, _, ok := berOK(req, j, 0x30); ok {
		for k := 0; k < len(av) && len(attrs) < 16; {
			t, v, nk, err := berTLV(av, k)
			if err != nil || t != 0x04 {
				break
			}
			attrs = append(attrs, pr(string(v), 48))
			k = nk
		}
	}
	rootDSE := len(base) == 0 && scope[0] == 0
	netlogon := false
	for _, a := range attrs {
		if strings.EqualFold(a, "netlogon") {
			netlogon = true
		}
	}
	method := "CLDAP search"
	switch {
	case rootDSE:
		method = "CLDAP rootDSE"
	case netlogon:
		method = "CLDAP netlogon"
	}
	// CLDAP ist praktisch nur als Reflexionsziel im Netz: rootDSE, netlogon oder leere Attributliste.
	d := reflectBase(p, method, rootDSE || netlogon || len(attrs) == 0)
	d["path"] = pr(string(base), budgetShort)
	d["scope"] = int(scope[0])
	d["filter"] = pr(filter, budgetShort)
	d["attributes"] = strings.Join(attrs, ",")
	return Event{Type: "request", Data: d}
}

// berTLVop liefert nur das Typbyte des TLV an Position i.
func berTLVop(b []byte, i int) (tag byte, next int, ok bool) {
	t, _, n, err := berTLV(b, i)
	return t, n, err == nil
}

// ldapFilter macht aus dem Filter einen kurzen lesbaren Text (nur oberste Ebene).
func ldapFilter(tag byte, v []byte) string {
	switch tag {
	case 0x87: // present
		return "(" + string(v) + "=*)"
	case 0xa3: // equalityMatch
		if a, j, ok := berOK(v, 0, 0x04); ok {
			if val, _, ok := berOK(v, j, 0x04); ok {
				return "(" + string(a) + "=" + string(val) + ")"
			}
		}
	case 0xa0:
		return "(&...)"
	case 0xa1:
		return "(|...)"
	case 0xa2:
		return "(!...)"
	}
	return fmt.Sprintf("filter 0x%02x", tag)
}
