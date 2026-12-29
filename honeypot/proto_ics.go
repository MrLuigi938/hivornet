package main

// Industriesteuerungen: Modbus/TCP (Port 502) und Siemens S7comm (Port 102).
//
// Modbus gibt sich als Schneider Electric Modicon M340 (BMX P34 2020) aus: Lesebefehle bekommen
// feste, je Sensor stabile Werte, Read Device Identification (0x2B/0x0E) und Report Server ID
// (0x11) nennen Hersteller und Produkt. Schreibbefehle sind die eigentlichen Angriffe: Sie werden
// mit Adresse und Werten aufgezeichnet, zum Schein ausgeführt (spätere Lesebefehle derselben
// Sitzung sehen den Wert) und bestätigt.
//
// S7comm gibt sich als SIMATIC S7-300 (CPU 315-2 PN/DP) aus: COTP-Verbindung, Setup
// Communication und SZL-Lesen 0x0011/0x001C, wie nmap s7-info und Shodan sie schicken. Variablen
// lesen liefert stabile Werte, Schreiben, Stopp, Start und Bausteintransfers werden aufgezeichnet.
// S7comm-plus (S7-1200/1500, Kennung 0x72) wird nur aufgezeichnet.
//
// In beiden Diensten geht am Ende ein fingerprint-Ereignis mit der Folge der ersten Anfragen
// hinaus; daran lassen sich Scanner unterscheiden. Lesebefehle werden je Sitzung nur einmal je
// Art und Adresse und höchstens icsMaxReadEvents-mal aufgezeichnet, Schreibbefehle immer.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"strings"
	"time"
)

const (
	icsMaxRequests   = 500 // Anfragen je Sitzung, danach wird getrennt
	icsMaxReadEvents = 64  // aufgezeichnete Lesebefehle je Sitzung
	icsSeqMax        = 16  // so viele Anfragen stehen im fingerprint
	icsMaxHex        = 256 // Bytes geschriebener Daten, die als Hex aufgezeichnet werden
	icsMaxMemory     = 1024
)

// icsHash: je Sensor stabile Pseudozufallszahl für eine Adresse.
func icsHash(seed string, parts ...any) uint32 {
	h := fnv.New32a()
	h.Write([]byte(seed))
	fmt.Fprint(h, parts...)
	return h.Sum32()
}

func icsHex(b []byte) string {
	if len(b) > icsMaxHex {
		return hex.EncodeToString(b[:icsMaxHex]) + "…"
	}
	return hex.EncodeToString(b)
}

// icsLog: gemeinsame Buchführung beider Dienste (Folge der Anfragen, doppelte Lesebefehle).
type icsLog struct {
	seq      []string
	requests int
	reads    map[string]bool
}

func (l *icsLog) note(step string) {
	l.requests++
	if len(l.seq) < icsSeqMax {
		l.seq = append(l.seq, step)
	}
}

// recordRead meldet, ob ein Lesebefehl aufgezeichnet werden soll (neu und unter der Grenze).
func (l *icsLog) recordRead(key string) bool {
	if l.reads == nil {
		l.reads = map[string]bool{}
	}
	if l.reads[key] || len(l.reads) >= icsMaxReadEvents {
		return false
	}
	l.reads[key] = true
	return true
}

func (l *icsLog) fingerprint(extra map[string]any) map[string]any {
	if extra == nil {
		extra = map[string]any{}
	}
	extra["sequence"] = strings.Join(l.seq, ",")
	extra["requests"] = l.requests
	return extra
}

// ---------------- Modbus/TCP ----------------

const (
	mbMaxLen     = 254 // MBAP-Länge: Unit-ID + PDU (höchstens 253 Bytes)
	mbRegisters  = 10000
	mbConformity = 0x82 // Regular, Einzelzugriff möglich
)

// mbDeviceID: Objekte für Read Device Identification (0 bis 2 Basic, 3 bis 6 Regular).
var mbDeviceID = []string{"Schneider Electric", "BMX P34 2020", "v2.8", "http://www.schneider-electric.com", "Modicon M340", "BMX P34 2020", ""}

// icsPlants: Anlagennamen; welcher gilt, hängt vom Hostnamen ab. Ein fester Name wäre ein
// Erkennungsmerkmal für alle Installationen.
var icsPlants = []string{"Pumpwerk Ost", "Pumpwerk 2", "Klaerwerk Nord", "Hochbehaelter Sued", "Heizzentrale", "Halle 3", "Linie 4", "Druckerhoehung West", "Kaelteanlage", "BHKW 1", "Foerderband 7", "Mischanlage"}

func mbObject(seed string, i int) string {
	if i == 6 { // UserApplicationName
		return icsPlant(seed)
	}
	return mbDeviceID[i]
}

func icsPlant(seed string) string { return icsPlants[icsHash(seed, "plant")%uint32(len(icsPlants))] }

var mbNames = map[byte]string{
	0x01: "read_coils", 0x02: "read_discrete_inputs", 0x03: "read_holding_registers", 0x04: "read_input_registers",
	0x05: "write_single_coil", 0x06: "write_single_register", 0x07: "read_exception_status", 0x08: "diagnostics",
	0x0b: "get_comm_event_counter", 0x0c: "get_comm_event_log", 0x0f: "write_multiple_coils", 0x10: "write_multiple_registers",
	0x11: "report_server_id", 0x14: "read_file_record", 0x15: "write_file_record", 0x16: "mask_write_register",
	0x17: "read_write_multiple_registers", 0x18: "read_fifo_queue", 0x2b: "encapsulated_interface", 0x5a: "umas",
}

func mbName(fc byte) string {
	if n := mbNames[fc&0x7f]; n != "" {
		return n
	}
	return fmt.Sprintf("function_0x%02x", fc)
}

// mbState: Zustand einer Modbus-Sitzung. Geschriebene Werte gelten bis zum Ende der Sitzung.
type mbState struct {
	seed    string
	holding map[uint16]uint16
	coils   map[uint16]bool
}

// mbRecord beschreibt eine Anfrage für das command-Ereignis.
type mbRecord struct {
	Input string
	Data  map[string]any
	Write bool
	Key   string // für Lesebefehle: Art und Adresse (doppelte werden nicht erneut gemeldet)
	Step  string // Eintrag im fingerprint
}

func (st *mbState) register(table byte, a uint16) uint16 {
	if table == 3 {
		if v, ok := st.holding[a]; ok {
			return v
		}
	}
	h := icsHash(st.seed, "mb", table, a)
	switch h % 4 { // Prozesswerte: viele kleine Zahlen, einige Zähler, einige Nullen
	case 0:
		return 0
	case 1:
		return uint16(h >> 8 % 100)
	case 2:
		return uint16(h >> 8 % 1000)
	}
	return uint16(h >> 8 % 32768)
}

func (st *mbState) coil(table byte, a uint16) bool {
	if table == 1 {
		if v, ok := st.coils[a]; ok {
			return v
		}
	}
	return icsHash(st.seed, "co", table, a)%3 == 0
}

func mbExc(fc, code byte) []byte { return []byte{fc | 0x80, code} }

// handle beantwortet eine Modbus-PDU (Funktionscode und Daten, ohne MBAP-Kopf).
func (st *mbState) handle(unit byte, pdu []byte) ([]byte, mbRecord) {
	fc := pdu[0]
	d := pdu[1:]
	rec := mbRecord{Data: map[string]any{"function": int(fc), "function_name": mbName(fc), "unit": int(unit)}, Step: fmt.Sprintf("%02x", fc)}
	rec.Input = mbName(fc)
	addrQty := func() (uint16, uint16, bool) {
		if len(d) < 4 {
			return 0, 0, false
		}
		a, q := binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:])
		rec.Data["address"], rec.Data["quantity"] = int(a), int(q)
		rec.Input += fmt.Sprintf(" unit=%d addr=%d qty=%d", unit, a, q)
		return a, q, true
	}
	switch fc {
	case 0x01, 0x02: // Coils / Discrete Inputs lesen
		a, q, ok := addrQty()
		rec.Key = fmt.Sprintf("%d/%d/%d/%d", fc, unit, a, q)
		if !ok {
			return mbExc(fc, 3), rec
		}
		if q < 1 || q > 2000 {
			return mbExc(fc, 3), rec
		}
		if int(a)+int(q) > mbRegisters {
			return mbExc(fc, 2), rec
		}
		out := make([]byte, 2+(int(q)+7)/8)
		out[0], out[1] = fc, byte(len(out)-2)
		for i := 0; i < int(q); i++ {
			if st.coil(fc, a+uint16(i)) {
				out[2+i/8] |= 1 << (i % 8)
			}
		}
		return out, rec
	case 0x03, 0x04: // Holding / Input Registers lesen
		a, q, ok := addrQty()
		rec.Key = fmt.Sprintf("%d/%d/%d/%d", fc, unit, a, q)
		if !ok || q < 1 || q > 125 {
			return mbExc(fc, 3), rec
		}
		if int(a)+int(q) > mbRegisters {
			return mbExc(fc, 2), rec
		}
		out := []byte{fc, byte(2 * q)}
		for i := 0; i < int(q); i++ {
			out = binary.BigEndian.AppendUint16(out, st.register(fc, a+uint16(i)))
		}
		return out, rec
	case 0x05: // Write Single Coil
		rec.Write = true
		if len(d) < 4 {
			return mbExc(fc, 3), rec
		}
		a, v := binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:])
		rec.Data["address"], rec.Data["values"] = int(a), []int{int(v)}
		rec.Input += fmt.Sprintf(" unit=%d addr=%d value=0x%04x", unit, a, v)
		if v != 0xff00 && v != 0 {
			return mbExc(fc, 3), rec
		}
		if int(a) >= mbRegisters {
			return mbExc(fc, 2), rec
		}
		st.setCoil(a, v == 0xff00)
		return pdu[:5], rec
	case 0x06: // Write Single Register
		rec.Write = true
		if len(d) < 4 {
			return mbExc(fc, 3), rec
		}
		a, v := binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:])
		rec.Data["address"], rec.Data["values"] = int(a), []int{int(v)}
		rec.Input += fmt.Sprintf(" unit=%d addr=%d value=%d", unit, a, v)
		if int(a) >= mbRegisters {
			return mbExc(fc, 2), rec
		}
		st.setReg(a, v)
		return pdu[:5], rec
	case 0x0f, 0x10: // Write Multiple Coils / Registers
		rec.Write = true
		a, q, ok := addrQty()
		if !ok || len(d) < 5 {
			return mbExc(fc, 3), rec
		}
		n := int(d[4])
		vals := d[5:]
		if n > len(vals) {
			n = len(vals)
		}
		vals = vals[:n]
		if fc == 0x0f {
			rec.Data["hex"] = icsHex(vals)
			rec.Input += " data=" + icsHex(vals)
			if q < 1 || q > 1968 || n != (int(q)+7)/8 {
				return mbExc(fc, 3), rec
			}
		} else {
			var regs []int
			for i := 0; i+1 < len(vals); i += 2 {
				regs = append(regs, int(binary.BigEndian.Uint16(vals[i:])))
			}
			rec.Data["values"] = regs
			rec.Input += fmt.Sprintf(" values=%v", regs)
			if q < 1 || q > 123 || n != 2*int(q) {
				return mbExc(fc, 3), rec
			}
		}
		if int(a)+int(q) > mbRegisters {
			return mbExc(fc, 2), rec
		}
		for i := 0; i < int(q); i++ {
			if fc == 0x0f {
				st.setCoil(a+uint16(i), vals[i/8]&(1<<(i%8)) != 0)
			} else {
				st.setReg(a+uint16(i), binary.BigEndian.Uint16(vals[2*i:]))
			}
		}
		return pdu[:5], rec
	case 0x16: // Mask Write Register
		rec.Write = true
		if len(d) < 6 {
			return mbExc(fc, 3), rec
		}
		a, and, or := binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint16(d[4:])
		rec.Data["address"], rec.Data["values"] = int(a), []int{int(and), int(or)}
		rec.Input += fmt.Sprintf(" unit=%d addr=%d and=0x%04x or=0x%04x", unit, a, and, or)
		if int(a) >= mbRegisters {
			return mbExc(fc, 2), rec
		}
		st.setReg(a, st.register(3, a)&and|or&^and)
		return pdu[:7], rec
	case 0x17: // Read/Write Multiple Registers: erst schreiben, dann lesen
		rec.Write = true
		if len(d) < 9 {
			return mbExc(fc, 3), rec
		}
		ra, rq := binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:])
		wa, wq, n := binary.BigEndian.Uint16(d[4:]), binary.BigEndian.Uint16(d[6:]), int(d[8])
		vals := d[9:]
		var regs []int
		for i := 0; i+1 < len(vals) && i+1 < n; i += 2 {
			regs = append(regs, int(binary.BigEndian.Uint16(vals[i:])))
		}
		rec.Data["address"], rec.Data["quantity"], rec.Data["values"] = int(wa), int(wq), regs
		rec.Data["read_address"], rec.Data["read_quantity"] = int(ra), int(rq)
		rec.Input += fmt.Sprintf(" unit=%d read=%d/%d write=%d values=%v", unit, ra, rq, wa, regs)
		if rq < 1 || rq > 125 || wq < 1 || wq > 121 || n != 2*int(wq) || len(regs) != int(wq) {
			return mbExc(fc, 3), rec
		}
		if int(ra)+int(rq) > mbRegisters || int(wa)+int(wq) > mbRegisters {
			return mbExc(fc, 2), rec
		}
		for i, v := range regs {
			st.setReg(wa+uint16(i), uint16(v))
		}
		out := []byte{fc, byte(2 * rq)}
		for i := 0; i < int(rq); i++ {
			out = binary.BigEndian.AppendUint16(out, st.register(3, ra+uint16(i)))
		}
		return out, rec
	case 0x11: // Report Server ID
		rec.Input += fmt.Sprintf(" unit=%d", unit)
		rec.Key = fmt.Sprintf("%d/%d", fc, unit)
		id := append([]byte("Schneider Electric BMX P34 2020"), 0xff) // Kennung, Run-Anzeige an
		return append([]byte{fc, byte(len(id))}, id...), rec
	case 0x2b:
		if len(d) < 1 || d[0] != 0x0e {
			if len(d) > 0 {
				rec.Data["mei_type"] = int(d[0])
			}
			return mbExc(fc, 1), rec
		}
		rec.Step = "2b0e"
		if len(d) < 3 {
			return mbExc(fc, 3), rec
		}
		code, obj := d[1], d[2]
		rec.Data["read_device_id"], rec.Data["object_id"] = int(code), int(obj)
		rec.Input = fmt.Sprintf("read_device_identification unit=%d code=%d object=%d", unit, code, obj)
		rec.Key = fmt.Sprintf("2b0e/%d/%d/%d", unit, code, obj)
		return mbDeviceIdent(st.seed, code, obj), rec
	case 0x5a: // UMAS (Schneider): nur aufzeichnen
		rec.Data["hex"] = icsHex(d)
		rec.Input += " data=" + icsHex(d)
		rec.Key = "5a/" + icsHex(d)
		return mbExc(fc, 1), rec
	}
	rec.Data["hex"] = icsHex(d)
	rec.Input += fmt.Sprintf(" unit=%d data=%s", unit, icsHex(d))
	rec.Key = fmt.Sprintf("%d/%s", fc, icsHex(d))
	return mbExc(fc, 1), rec
}

func (st *mbState) setReg(a, v uint16) {
	if st.holding == nil {
		st.holding = map[uint16]uint16{}
	}
	if _, ok := st.holding[a]; ok || len(st.holding) < icsMaxMemory {
		st.holding[a] = v
	}
}

func (st *mbState) setCoil(a uint16, v bool) {
	if st.coils == nil {
		st.coils = map[uint16]bool{}
	}
	if _, ok := st.coils[a]; ok || len(st.coils) < icsMaxMemory {
		st.coils[a] = v
	}
}

// mbDeviceIdent: Antwort auf Read Device Identification (Code 1 Basic, 2 Regular, 3 Extended, 4 einzeln).
func mbDeviceIdent(seed string, code, obj byte) []byte {
	var first, last int
	switch code {
	case 1:
		first, last = 0, 2
	case 2, 3: // Extended gibt es nicht, es kommen die Regular-Objekte
		first, last = 0, len(mbDeviceID)-1
	case 4:
		if int(obj) >= len(mbDeviceID) {
			return mbExc(0x2b, 2)
		}
		first, last = int(obj), int(obj)
	default:
		return mbExc(0x2b, 3)
	}
	if code != 4 && int(obj) > first && int(obj) <= last {
		first = int(obj)
	}
	out := []byte{0x2b, 0x0e, code, mbConformity, 0, 0, byte(last - first + 1)}
	for i := first; i <= last; i++ {
		out = append(append(out, byte(i), byte(len(mbObject(seed, i)))), mbObject(seed, i)...)
	}
	return out
}

// readMBAP liest eine Modbus/TCP-Nachricht. Bei Fehlern im Kopf enthält die Antwort die
// gelesenen Bytes zum Aufzeichnen.
func readMBAP(r io.Reader) (hdr [7]byte, pdu []byte, err error) {
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(hdr[4:]))
	if hdr[2] != 0 || hdr[3] != 0 || n < 2 || n > mbMaxLen {
		return hdr, nil, errICS
	}
	pdu = make([]byte, n-1)
	_, err = io.ReadFull(r, pdu)
	return
}

var errICS = errors.New("Kopf ungültig")

func mbFrame(hdr [7]byte, pdu []byte) []byte {
	out := append([]byte{}, hdr[:]...)
	binary.BigEndian.PutUint16(out[4:], uint16(len(pdu)+1))
	return append(out, pdu...)
}

func handleModbus(s *Session) {
	drip := func() []byte { return []byte{byte(rand.IntN(256))} }
	if s.Mode == "tarpit" {
		s.Tarpit(nil, drip)
		return
	}
	br := bufio.NewReader(s.Conn)
	s.ReadDeadline(30 * time.Second)
	if kind, _ := s.sniffForeign(br, false); kind != "" {
		return
	}
	st := &mbState{seed: s.m.Hostname()}
	var lg icsLog
	units := map[int]bool{}
	defer func() {
		if lg.requests == 0 {
			return
		}
		var us []int
		for u := 0; u < 256 && len(us) < 16; u++ {
			if units[u] {
				us = append(us, u)
			}
		}
		s.Emit(Event{Type: "fingerprint", Data: lg.fingerprint(map[string]any{"protocol": "modbus", "units": us, "unit_count": len(units)})})
	}()
	for i := 0; i < icsMaxRequests; i++ {
		s.ReadDeadline(60 * time.Second)
		hdr, pdu, err := readMBAP(br)
		if err != nil {
			if errors.Is(err, errICS) {
				s.Emit(Event{Type: "payload", Data: map[string]any{"text": printable(hdr[:], budgetText), "bytes": len(hdr)}})
			}
			return
		}
		resp, rec := st.handle(hdr[6], pdu)
		units[int(hdr[6])] = true
		lg.note(rec.Step)
		if rec.Write || rec.Key == "" || lg.recordRead(rec.Key) {
			if rec.Write {
				rec.Data["write"] = true
			}
			s.Command(rec.Input, rec.Data)
		}
		if s.Write(mbFrame(hdr, resp)) != nil {
			return
		}
		if rec.Write && s.Mode == "hybrid" {
			s.Tarpit(nil, drip)
			return
		}
	}
}

// ---------------- Siemens S7comm ----------------

const (
	s7MaxTPKT  = 2048 // TPKT-Länge (Kopf eingeschlossen); S7-300 verhandelt 240 Bytes je PDU
	s7MaxFrags = 8    // COTP-Fragmente je PDU
	s7PDUSize  = 240
)

// s7Ident: Angaben der nachgebildeten CPU (eigene Werte, nicht die Conpot-Vorgabe).
var s7Ident = struct {
	Order                         string
	FwMajor, FwMinor, FwPatch     byte
	ASName, Module, Copy, ModType string
}{
	Order: "6ES7 315-2EH14-0AB0 ", FwMajor: 3, FwMinor: 2, FwPatch: 6,
	ASName: "SIMATIC 300(1)", Module: "CPU 315-2 PN/DP", Copy: "Original Siemens Equipment", ModType: "CPU 315-2 PN/DP",
}

// s7Serial: je Sensor stabile Seriennummer im Format der S7-300 ("S C-X4U421302009").
func s7Serial(seed string) string {
	h := icsHash(seed, "s7serial")
	const letters = "ABCDEFGHJKLMNPRSTUVWXYZ"
	return fmt.Sprintf("S C-%c%d%c%d%08d", letters[h%23], h>>5%10, letters[h>>9%23], h>>14%10, icsHash(seed, "s7nr")%100000000)
}

// readTPKTMax liest ein TPKT-Paket (03 00 Länge) mit eigener Obergrenze.
func readTPKTMax(r io.Reader, max int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if hdr[0] != 3 || n < 7 || n > max {
		return hdr[:], errICS
	}
	return readN(r, n-4)
}

// s7ReadCOTP liest die nächste COTP-Einheit. Bei Daten (DT) werden Fragmente bis zum Bit EOT
// begrenzt zusammengesetzt; code ist der TPDU-Typ (0xE0 CR, 0xF0 DT, 0x80 DR …).
func s7ReadCOTP(r io.Reader) (code byte, p []byte, err error) {
	for i := 0; i < s7MaxFrags; i++ {
		t, err := readTPKTMax(r, s7MaxTPKT)
		if err != nil {
			return 0, t, err
		}
		li := int(t[0])
		if li < 1 || 1+li > len(t) {
			return 0, t, errICS
		}
		c := t[1] & 0xf0
		if c != 0xf0 {
			if i > 0 {
				return 0, p, errICS
			}
			return c, t, nil
		}
		if li < 2 || len(p)+len(t)-1-li > s7MaxTPKT {
			return 0, t, errICS
		}
		p = append(p, t[1+li:]...)
		if t[2]&0x80 != 0 { // EOT
			return 0xf0, p, nil
		}
	}
	return 0, p, errICS
}

type s7CR struct {
	SrcRef           [2]byte
	SrcTSAP, DstTSAP []byte
	TPDUSize         byte
}

// parseS7CR liest ein COTP Connection Request (TPKT-Inhalt).
func parseS7CR(t []byte) (s7CR, bool) {
	var cr s7CR
	if len(t) < 7 || t[1]&0xf0 != 0xe0 || int(t[0])+1 > len(t) || t[0] < 6 {
		return cr, false
	}
	copy(cr.SrcRef[:], t[4:6])
	ps := t[7 : 1+int(t[0])]
	for len(ps) >= 2 {
		code, n := ps[0], int(ps[1])
		if 2+n > len(ps) {
			break
		}
		v := ps[2 : 2+n]
		switch code {
		case 0xc1:
			cr.SrcTSAP = append([]byte{}, v...)
		case 0xc2:
			cr.DstTSAP = append([]byte{}, v...)
		case 0xc0:
			if n == 1 {
				cr.TPDUSize = v[0]
			}
		}
		ps = ps[2+n:]
	}
	return cr, true
}

func tpkt(p []byte) []byte {
	out := []byte{3, 0, 0, 0}
	binary.BigEndian.PutUint16(out[2:], uint16(4+len(p)))
	return append(out, p...)
}

// s7Confirm baut das COTP Connection Confirm zur Anfrage (TSAPs und TPDU-Größe gespiegelt).
func s7Confirm(cr s7CR) []byte {
	b := []byte{0, 0xd0, cr.SrcRef[0], cr.SrcRef[1], 0x00, 0x01, 0x00}
	size := cr.TPDUSize
	if size == 0 || size > 0x0a {
		size = 0x0a
	}
	b = append(b, 0xc0, 1, size)
	if n := len(cr.SrcTSAP); n > 0 && n <= 8 {
		b = append(append(b, 0xc1, byte(n)), cr.SrcTSAP...)
	}
	if n := len(cr.DstTSAP); n > 0 && n <= 8 {
		b = append(append(b, 0xc2, byte(n)), cr.DstTSAP...)
	}
	b[0] = byte(len(b) - 1)
	return tpkt(b)
}

// s7Frame verpackt eine S7-PDU in COTP DT und TPKT.
func s7Frame(pdu []byte) []byte { return tpkt(append([]byte{2, 0xf0, 0x80}, pdu...)) }

// s7Header: S7-Kopf; ROSCTR 2/3 (Ack, Ack_Data) mit Fehlerklasse und -code.
func s7Header(rosctr byte, ref []byte, param, data []byte, errClass, errCode byte) []byte {
	h := []byte{0x32, rosctr, 0, 0, ref[0], ref[1], 0, 0, 0, 0}
	binary.BigEndian.PutUint16(h[6:], uint16(len(param)))
	binary.BigEndian.PutUint16(h[8:], uint16(len(data)))
	if rosctr == 2 || rosctr == 3 {
		h = append(h, errClass, errCode)
	}
	return append(append(h, param...), data...)
}

// s7UserResp: Antwort auf eine Userdata-Anfrage (Gruppe, Unterfunktion, Folgenummer).
func s7UserResp(ref []byte, group, sub, seq byte, errCode uint16, data []byte) []byte {
	param := []byte{0, 1, 0x12, 8, 0x12, 0x80 | group, sub, seq, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(param[10:], errCode)
	return s7Header(7, ref, param, data, 0, 0)
}

// s7SZL liefert die Datensätze einer Systemzustandsliste (nil = unbekannt).
func s7SZL(id, index uint16, seed string) (recLen int, recs [][]byte) {
	text := func(idx uint16, s string, n int) []byte {
		b := binary.BigEndian.AppendUint16(nil, idx)
		t := make([]byte, n)
		copy(t, s)
		return append(b, t...)
	}
	module := func(idx uint16, order string, ausbg, ausbe uint16) []byte {
		b := binary.BigEndian.AppendUint16(nil, idx)
		b = append(b, order...)
		b = append(b, 0, 0) // BGTyp
		b = binary.BigEndian.AppendUint16(b, ausbg)
		return binary.BigEndian.AppendUint16(b, ausbe)
	}
	switch id & 0x00ff {
	case 0x11: // Baugruppenidentifikation: Baugruppe, Hardware, Firmware
		all := [][]byte{
			module(1, s7Ident.Order, 0x0004, 0x0001),
			module(6, s7Ident.Order, 0x0004, 0x0001),
			module(7, strings.Repeat(" ", 20), 0x5600|uint16(s7Ident.FwMajor), uint16(s7Ident.FwMinor)<<8|uint16(s7Ident.FwPatch)),
		}
		return 28, s7Pick(id, index, all)
	case 0x1c: // Komponentenidentifikation: Name, Baugruppe, Anlage, Copyright, Seriennummer
		all := [][]byte{
			text(1, s7Ident.ASName, 32), text(2, s7Ident.Module, 32), text(3, icsPlant(seed), 32),
			text(4, s7Ident.Copy, 32), text(5, s7Serial(seed), 32),
		}
		return 34, s7Pick(id, index, all)
	}
	return 0, nil
}

// s7Pick: Teilliste 0x00xx = alle Datensätze, 0x01xx = nur der mit dem Index.
func s7Pick(id, index uint16, all [][]byte) [][]byte {
	if id>>8 == 0 {
		return all
	}
	if id>>8 != 1 {
		return nil
	}
	for _, r := range all {
		if binary.BigEndian.Uint16(r) == index {
			return [][]byte{r}
		}
	}
	return nil
}

// s7State: Zustand einer S7-Sitzung.
type s7State struct {
	seed    string
	pduSize int
}

type s7Record struct {
	Input string
	Data  map[string]any
	Write bool   // Schreiben, Stopp, Start, Bausteintransfer: eigentlicher Angriff
	Key   string // Lesebefehle: einmal je Sitzung melden
	Step  string
	Login *[2]string // Passwort über Userdata (Gruppe 5)
	End   bool       // Antwort senden, dann trennen
}

var s7Areas = map[byte]string{0x81: "I", 0x82: "Q", 0x83: "M", 0x84: "DB", 0x1c: "C", 0x1d: "T", 0x80: "P"}

// s7Item: Variablenangabe (12 Bytes ab 0x12 0x0A 0x10) als Text, z. B. "DB1.10.0 len=2".
type s7Item struct {
	TS    byte
	Len   int
	DB    uint16
	Area  byte
	Byte  int
	Bit   int
	Valid bool
}

func (it s7Item) String() string {
	a := s7Areas[it.Area]
	if a == "" {
		a = fmt.Sprintf("0x%02x", it.Area)
	}
	if it.Area == 0x84 {
		a = fmt.Sprintf("DB%d", it.DB)
	}
	return fmt.Sprintf("%s.%d.%d len=%d", a, it.Byte, it.Bit, it.Len)
}

func parseS7Items(param []byte) []s7Item {
	if len(param) < 2 {
		return nil
	}
	n := int(param[1])
	var items []s7Item
	p := param[2:]
	for i := 0; i < n && i < 20 && len(p) >= 12; i++ {
		var it s7Item
		if p[0] == 0x12 && p[1] == 0x0a && p[2] == 0x10 {
			it = s7Item{TS: p[3], Len: int(binary.BigEndian.Uint16(p[4:])), DB: binary.BigEndian.Uint16(p[6:]), Area: p[8], Valid: true}
			addr := int(p[9])<<16 | int(p[10])<<8 | int(p[11])
			it.Byte, it.Bit = addr>>3, addr&7
		}
		items = append(items, it)
		p = p[12:]
	}
	return items
}

// s7ItemBytes: Länge eines Elements in Bytes je Transportgröße (Bit, Byte, Wort, …).
func s7ItemBytes(it s7Item) int {
	switch it.TS {
	case 1:
		return 1
	case 4, 5, 0x1c, 0x1d: // Wort, Int, Zähler, Zeit
		return 2 * it.Len
	case 6, 7, 8: // DWord, DInt, Real
		return 4 * it.Len
	}
	return it.Len
}

// handle beantwortet eine S7-PDU (ab 0x32) und liefert die Antwort-PDU.
func (st *s7State) handle(pdu []byte) ([]byte, s7Record) {
	rec := s7Record{Data: map[string]any{}}
	if len(pdu) < 10 || pdu[0] != 0x32 {
		rec.End = true
		rec.Step = "raw"
		return nil, rec
	}
	rosctr, ref := pdu[1], pdu[4:6]
	pl, dl := int(binary.BigEndian.Uint16(pdu[6:])), int(binary.BigEndian.Uint16(pdu[8:]))
	hl := 10
	if rosctr == 2 || rosctr == 3 {
		hl = 12
	}
	if hl+pl+dl > len(pdu) || pl == 0 {
		rec.End, rec.Step = true, "bad"
		return nil, rec
	}
	param, data := pdu[hl:hl+pl], pdu[hl+pl:hl+pl+dl]
	rec.Data["rosctr"] = int(rosctr)
	fail := func(cls, code byte) []byte { return s7Header(3, ref, param[:1], nil, cls, code) }
	switch rosctr {
	case 1: // Job
		fc := param[0]
		rec.Data["function"] = int(fc)
		rec.Step = fmt.Sprintf("job:%02x", fc)
		switch fc {
		case 0xf0: // Setup Communication
			if len(param) < 8 {
				rec.End = true
				return fail(0x81, 0x04), rec
			}
			req := int(binary.BigEndian.Uint16(param[6:]))
			st.pduSize = min(max(req, 64), s7PDUSize)
			rec.Input = fmt.Sprintf("setup_communication pdu=%d", req)
			rec.Data["pdu_size"] = req
			rec.Key = "setup"
			p := []byte{0xf0, 0, 0, 1, 0, 1, 0, 0}
			binary.BigEndian.PutUint16(p[6:], uint16(st.pduSize))
			return s7Header(3, ref, p, nil, 0, 0), rec
		case 0x04: // Variablen lesen
			items := parseS7Items(param)
			var names []string
			out := []byte{}
			for i, it := range items {
				names = append(names, it.String())
				n := s7ItemBytes(it)
				if len(out) > s7PDUSize { // passt ohnehin nicht mehr: gar nicht erst ausrechnen
					break
				}
				if !it.Valid || n > st.pduSize {
					out = append(out, 0x0a, 0, 0, 0) // Objekt nicht vorhanden
					continue
				}
				ts, bits := byte(4), n*8
				if it.TS == 1 {
					ts, bits = 3, 1
				}
				out = append(out, 0xff, ts, byte(bits>>8), byte(bits))
				for k := 0; k < n; k++ {
					out = append(out, byte(icsHash(st.seed, "s7", it.Area, it.DB, it.Byte+k)%7*(icsHash(st.seed, "s7v", it.Area, it.DB, it.Byte+k)%37)))
				}
				if n%2 == 1 && i < len(items)-1 {
					out = append(out, 0)
				}
			}
			rec.Input = "read_var " + strings.Join(names, " ")
			rec.Data["items"] = names
			rec.Key = rec.Input
			if 14+len(out) > max(st.pduSize, s7PDUSize) {
				return fail(0x85, 0x00), rec
			}
			return s7Header(3, ref, []byte{0x04, byte(len(items))}, out, 0, 0), rec
		case 0x05: // Variablen schreiben
			rec.Write = true
			items := parseS7Items(param)
			var names []string
			d := data
			res := []byte{}
			for _, it := range items {
				s := it.String()
				if len(d) >= 4 {
					n := int(binary.BigEndian.Uint16(d[2:]))
					if d[1] == 3 || d[1] == 4 || d[1] == 5 { // Länge in Bits
						n = (n + 7) / 8
					}
					v := d[4:min(4+n, len(d))]
					s += " data=" + icsHex(v)
					d = d[min(4+n+n%2, len(d)):]
				}
				names = append(names, s)
				res = append(res, 0xff)
			}
			rec.Input = "write_var " + strings.Join(names, " ")
			rec.Data["items"] = names
			return s7Header(3, ref, []byte{0x05, byte(len(items))}, res, 0, 0), rec
		case 0x28: // PI-Dienst (Start, Kaltstart, Komprimieren …)
			rec.Write = true
			svc := ""
			if i := strings.Index(string(param), "P_"); i >= 0 {
				svc = printable(param[i:], 64)
			}
			rec.Input = "plc_control " + svc
			rec.Data["service"] = svc
			return s7Header(3, ref, []byte{0x28, 0}, nil, 0, 0), rec
		case 0x29: // Stopp
			rec.Write = true
			rec.Input = "plc_stop"
			return s7Header(3, ref, []byte{0x29}, nil, 0, 0), rec
		case 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f: // Bausteine laden oder auslesen
			rec.Write = fc <= 0x1c
			names := map[byte]string{0x1a: "request_download", 0x1b: "download_block", 0x1c: "download_ended", 0x1d: "start_upload", 0x1e: "upload", 0x1f: "end_upload"}
			rec.Input = names[fc] + " " + printable(param[1:], 128)
			rec.Data["hex"] = icsHex(param)
			rec.End = true
			return fail(0xd2, 0x09), rec
		}
		rec.Input = fmt.Sprintf("job_0x%02x %s", fc, icsHex(param))
		rec.Data["hex"] = icsHex(param)
		rec.End = true
		return fail(0x81, 0x04), rec
	case 7: // Userdata
		if len(param) < 8 || param[0] != 0 || param[1] != 1 || param[2] != 0x12 {
			rec.End, rec.Step = true, "ud:bad"
			return nil, rec
		}
		tg, sub, seq := param[5], param[6], param[7]
		group := tg & 0x0f
		rec.Data["group"], rec.Data["subfunction"] = int(group), int(sub)
		rec.Step = fmt.Sprintf("ud:%d/%d", group, sub)
		switch {
		case group == 4 && sub == 1 && len(data) >= 8: // SZL lesen
			id, index := binary.BigEndian.Uint16(data[4:]), binary.BigEndian.Uint16(data[6:])
			rec.Step = fmt.Sprintf("szl:%04x", id)
			rec.Input = fmt.Sprintf("read_szl 0x%04x index 0x%04x", id, index)
			rec.Data["szl_id"], rec.Data["szl_index"] = fmt.Sprintf("0x%04x", id), fmt.Sprintf("0x%04x", index)
			rec.Key = rec.Input
			l, recs := s7SZL(id, index, st.seed)
			if recs == nil {
				return s7UserResp(ref, group, sub, seq, 0xd401, []byte{0x0a, 0, 0, 0}), rec
			}
			out := []byte{0xff, 0x09, 0, 0}
			out = binary.BigEndian.AppendUint16(out, id)
			out = binary.BigEndian.AppendUint16(out, index)
			out = binary.BigEndian.AppendUint16(out, uint16(l))
			out = binary.BigEndian.AppendUint16(out, uint16(len(recs)))
			for _, r := range recs {
				out = append(out, r...)
			}
			binary.BigEndian.PutUint16(out[2:], uint16(len(out)-4))
			return s7UserResp(ref, group, sub, seq, 0, out), rec
		case group == 5 && sub == 1 && len(data) >= 12: // Passwort setzen (Schutzstufe)
			pw := s7Unscramble(data[4:12])
			rec.Login = &[2]string{"", strings.TrimRight(string(pw), " \x00")}
			rec.Input = "set_password"
			return s7UserResp(ref, group, sub, seq, 0, []byte{0xff, 0x09, 0, 0}), rec
		}
		rec.Input = fmt.Sprintf("userdata group=%d sub=%d %s", group, sub, icsHex(data))
		rec.Key = rec.Input
		return s7UserResp(ref, group, sub, seq, 0x8104, []byte{0x0a, 0, 0, 0}), rec
	}
	rec.End, rec.Step = true, fmt.Sprintf("rosctr:%d", rosctr)
	return nil, rec
}

// s7Unscramble kehrt die Verschleierung des S7-300-Passworts um (XOR 0x55, ab dem dritten
// Zeichen zusätzlich mit dem verschleierten Byte zwei Stellen davor).
func s7Unscramble(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ 0x55
		if i >= 2 {
			out[i] ^= b[i-2]
		}
	}
	return out
}

func handleS7(s *Session) {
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
	var lg icsLog
	fp := map[string]any{"protocol": "s7"}
	defer func() {
		if lg.requests > 0 {
			s.Emit(Event{Type: "fingerprint", Data: lg.fingerprint(fp)})
		}
	}()
	code, t, err := s7ReadCOTP(br)
	if err != nil {
		if errors.Is(err, errICS) {
			raw(t)
		}
		return
	}
	cr, ok := parseS7CR(t)
	if code != 0xe0 || !ok {
		raw(t)
		return
	}
	lg.note("cr")
	fp["tsap_src"], fp["tsap_dst"] = icsHex(cr.SrcTSAP), icsHex(cr.DstTSAP)
	if s.Write(s7Confirm(cr)) != nil {
		return
	}
	st := &s7State{seed: s.m.Hostname(), pduSize: s7PDUSize}
	for i := 0; i < icsMaxRequests; i++ {
		s.ReadDeadline(60 * time.Second)
		code, p, err := s7ReadCOTP(br)
		if err != nil {
			if errors.Is(err, errICS) {
				raw(p)
			}
			return
		}
		if code != 0xf0 { // Abbau (DR) oder Unbekanntes
			return
		}
		if len(p) > 0 && p[0] == 0x72 {
			lg.note("s7plus")
			s.Command("s7comm_plus "+icsHex(p), map[string]any{"protocol": "s7comm-plus", "hex": icsHex(p)})
			return
		}
		resp, rec := st.handle(p)
		lg.note(rec.Step)
		if v, ok := rec.Data["pdu_size"]; ok {
			fp["pdu_size"] = v
		}
		if rec.Login != nil {
			s.Login(rec.Login[0], rec.Login[1], map[string]any{"protocol": "s7"})
		}
		switch {
		case rec.Input == "":
			raw(p)
		case rec.Write || rec.Key == "" || lg.recordRead(rec.Key):
			if rec.Write {
				rec.Data["write"] = true
			}
			s.Command(rec.Input, rec.Data) // Bestandteile sind schon Hex, Zahlen oder printable
		}
		if resp != nil && s.Write(s7Frame(resp)) != nil {
			return
		}
		if rec.End {
			return
		}
		if rec.Write && s.Mode == "hybrid" {
			s.Tarpit(nil, drip)
			return
		}
	}
}
