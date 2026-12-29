package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// mbADU baut eine Modbus/TCP-Anfrage (Transaktion 0x0102).
func mbADU(unit, fc byte, data []byte) []byte {
	b := []byte{0x01, 0x02, 0, 0, 0, 0, unit, fc}
	binary.BigEndian.PutUint16(b[4:], uint16(2+len(data)))
	return append(b, data...)
}

func mbRead(t *testing.T, c net.Conn) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [7]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatalf("Antwort fehlt: %v", err)
	}
	if h[0] != 0x01 || h[1] != 0x02 || h[2] != 0 || h[3] != 0 {
		t.Fatalf("Kopf %x", h)
	}
	p := make([]byte, int(binary.BigEndian.Uint16(h[4:]))-1)
	if _, err := io.ReadFull(c, p); err != nil {
		t.Fatal(err)
	}
	return p
}

func icsCommands(evs []Event) []Event {
	var out []Event
	for _, e := range evs {
		if e.Type == "command" {
			out = append(out, e)
		}
	}
	return out
}

func TestModbusScanAndWrite(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "modbus", "emulate", 502, handleModbus)
	// nmap modbus-discover: Read Device Identification (Basic), dann Report Server ID
	c.Write(mbADU(1, 0x2b, []byte{0x0e, 0x01, 0x00}))
	p := mbRead(t, c)
	if p[0] != 0x2b || p[1] != 0x0e || p[6] != 3 || !bytes.Contains(p, []byte("Schneider Electric")) || !bytes.Contains(p, []byte("BMX P34 2020")) {
		t.Fatalf("Device ID %q", p)
	}
	c.Write(mbADU(1, 0x2b, []byte{0x0e, 0x04, 0x04})) // einzeln: ProductName
	if p := mbRead(t, c); p[6] != 1 || !bytes.HasSuffix(p, []byte("Modicon M340")) {
		t.Fatalf("Objekt 4 %q", p)
	}
	c.Write(mbADU(0, 0x11, nil))
	if p := mbRead(t, c); p[0] != 0x11 || !bytes.Contains(p, []byte("BMX P34")) || p[len(p)-1] != 0xff {
		t.Fatalf("Server ID %q", p)
	}
	// Holding Registers lesen: zweimal gleich (stabil), aber nur ein Ereignis
	c.Write(mbADU(1, 0x03, []byte{0, 0, 0, 10}))
	r1 := mbRead(t, c)
	c.Write(mbADU(1, 0x03, []byte{0, 0, 0, 10}))
	r2 := mbRead(t, c)
	if len(r1) != 22 || r1[1] != 20 || !bytes.Equal(r1, r2) {
		t.Fatalf("Register %x / %x", r1, r2)
	}
	// Schreiben: Echo, danach liest man den neuen Wert
	c.Write(mbADU(1, 0x06, []byte{0, 5, 0x04, 0xd2}))
	if p := mbRead(t, c); !bytes.Equal(p, []byte{0x06, 0, 5, 0x04, 0xd2}) {
		t.Fatalf("Echo %x", p)
	}
	c.Write(mbADU(1, 0x10, []byte{0, 7, 0, 2, 4, 0, 1, 0, 2}))
	if p := mbRead(t, c); !bytes.Equal(p, []byte{0x10, 0, 7, 0, 2}) {
		t.Fatalf("Write Multiple %x", p)
	}
	c.Write(mbADU(1, 0x05, []byte{0, 3, 0xff, 0}))
	mbRead(t, c)
	c.Write(mbADU(1, 0x03, []byte{0, 5, 0, 4}))
	if p := mbRead(t, c); !bytes.Equal(p[2:], []byte{0x04, 0xd2, r1[2+12], r1[2+13], 0, 1, 0, 2}) {
		t.Fatalf("nach dem Schreiben %x", p)
	}
	c.Write(mbADU(1, 0x01, []byte{0, 0, 0, 8}))
	if p := mbRead(t, c); p[0] != 1 || p[1] != 1 || p[2]&0x08 == 0 {
		t.Fatalf("Coils %x", p)
	}
	// Fehlerfälle: unbekannte Funktion, Menge 0, Adresse zu groß
	for _, x := range []struct {
		fc   byte
		data []byte
		want []byte
	}{{0x41, []byte{1, 2}, []byte{0xc1, 1}}, {0x03, []byte{0, 0, 0, 0}, []byte{0x83, 3}}, {0x04, []byte{0x27, 0x0f, 0, 2}, []byte{0x84, 2}}, {0x06, []byte{1}, []byte{0x86, 3}}} {
		c.Write(mbADU(1, x.fc, x.data))
		if p := mbRead(t, c); !bytes.Equal(p, x.want) {
			t.Errorf("Funktion %#x: %x, erwartet %x", x.fc, p, x.want)
		}
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	var writes, reads03 int
	for _, e := range icsCommands(evs) {
		if e.Data["write"] == true {
			writes++
		}
		if e.Data["function"] == float64(3) && e.Data["address"] == float64(0) && e.Data["quantity"] == float64(10) {
			reads03++
		}
	}
	if writes != 4 || reads03 != 1 { // 0x06, 0x10, 0x05, fehlerhaftes 0x06
		t.Fatalf("Schreiben %d, Lesen %d: %+v", writes, reads03, icsCommands(evs))
	}
	w := icsCommands(evs)
	found := false
	for _, e := range w {
		if strings.HasPrefix(e.Data["input"].(string), "write_multiple_registers unit=1 addr=7 qty=2 values=[1 2]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("Write Multiple fehlt: %+v", w)
	}
	fp := find(evs, "fingerprint")
	if fp == nil || !strings.HasPrefix(fp.Data["sequence"].(string), "2b0e,2b0e,11,03,03,06,10,05") || fp.Data["protocol"] != "modbus" {
		t.Fatalf("fingerprint %+v", fp)
	}
}

func TestModbusBadHeaderAndHybrid(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "modbus", "emulate", 502, handleModbus)
	go io.Copy(io.Discard, c)
	c.Write([]byte{0, 1, 0, 7, 0xff, 0xff, 1}) // Protokoll 7, Länge 65535
	waitDone(t, done, 5*time.Second)
	if find(events(m), "payload") == nil {
		t.Fatal("kein payload")
	}

	m = testManager()
	c, done = runProtoDirect(t, m, "modbus", "hybrid", 502, handleModbus)
	c.Write(mbADU(1, 0x03, []byte{0, 0, 0, 1}))
	mbRead(t, c)
	c.Write(mbADU(1, 0x06, []byte{0, 1, 0, 1}))
	mbRead(t, c)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != nil { // Tarpit nach dem Schreiben
		t.Fatal(err)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	if n := len(icsCommands(events(m))); n != 2 {
		t.Fatalf("%d Befehle", n)
	}
}

// Anfragen von nmap s7-info (und gleichlautend Shodan).
var (
	nmapS7CR    = mustHex("0300001611e00000001400c1020100c2020102c0010a")
	nmapS7Setup = mustHex("0300001902f08032010000000000080000f0000001000101e0")
	nmapS7SZL11 = mustHex("0300002102f080320700000000000800080001120411440100ff09000400110001")
	nmapS7SZL1C = mustHex("0300002102f080320700000000000800080001120411440100ff090004001c0001")
)

func s7Read(t *testing.T, c net.Conn) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		t.Fatalf("Antwort fehlt: %v", err)
	}
	if h[0] != 3 {
		t.Fatalf("kein TPKT %x", h)
	}
	p := make([]byte, int(binary.BigEndian.Uint16(h[2:]))-4)
	if _, err := io.ReadFull(c, p); err != nil {
		t.Fatal(err)
	}
	return append(h[:], p...)
}

// cstr liest wie Lua string.unpack("z", r, pos) (pos ab 1).
func luaZ(r []byte, pos int) string {
	b := r[pos-1:]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func s7Job(ref uint16, param, data []byte) []byte {
	h := []byte{0x32, 1, 0, 0, byte(ref >> 8), byte(ref), 0, 0, 0, 0}
	binary.BigEndian.PutUint16(h[6:], uint16(len(param)))
	binary.BigEndian.PutUint16(h[8:], uint16(len(data)))
	return s7Frame(append(append(h, param...), data...))
}

func s7Userdata(group, sub byte, data []byte) []byte {
	param := []byte{0, 1, 0x12, 4, 0x11, 0x40 | group, sub, 0}
	h := []byte{0x32, 7, 0, 0, 0, 9, 0, 8, 0, 0}
	binary.BigEndian.PutUint16(h[8:], uint16(len(data)))
	return s7Frame(append(append(h, param...), data...))
}

func TestS7NmapInfo(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "s7", "emulate", 102, handleS7)
	c.Write(nmapS7CR)
	cc := s7Read(t, c)
	if cc[5] != 0xd0 || cc[6] != 0x00 || cc[7] != 0x14 || !bytes.Contains(cc, []byte{0xc1, 2, 1, 0}) || !bytes.Contains(cc, []byte{0xc2, 2, 1, 2}) {
		t.Fatalf("Connection Confirm %x", cc)
	}
	c.Write(nmapS7Setup)
	r := s7Read(t, c)
	if r[7] != 0x32 || r[8] != 3 || r[17] != 0 || r[18] != 0 || r[19] != 0xf0 || binary.BigEndian.Uint16(r[25:]) != 240 {
		t.Fatalf("Setup %x", r)
	}
	// Auswertung wie in s7-info.nse (Positionen ab 1)
	c.Write(nmapS7SZL11)
	r = s7Read(t, c)
	if r[7] != 0x32 || luaZ(r, 44) != "6ES7 315-2EH14-0AB0 " || luaZ(r, 72) != "6ES7 315-2EH14-0AB0 " {
		t.Fatalf("SZL 0x11 %x", r)
	}
	if v := fmt.Sprintf("%d.%d.%d", r[122], r[123], r[124]); v != "3.2.6" {
		t.Fatalf("Version %s", v)
	}
	c.Write(nmapS7SZL1C)
	r = s7Read(t, c)
	off := 4 // s7-info prüft Byte 31 (immer 0x09), also gilt immer der Versatz 4
	if luaZ(r, 40+off) != "SIMATIC 300(1)" || luaZ(r, 74+off) != "CPU 315-2 PN/DP" || luaZ(r, 108+off) != icsPlant("nas-backup01") ||
		luaZ(r, 142+off) != "Original Siemens Equipment" || !strings.HasPrefix(luaZ(r, 176+off), "S C-") || len(luaZ(r, 176+off)) != 16 {
		t.Fatalf("SZL 0x1c %q", r)
	}
	if len(r)-7 > 240 {
		t.Fatalf("PDU %d Bytes größer als verhandelt", len(r)-7)
	}
	serial := luaZ(r, 180)
	c.Write(nmapS7SZL1C) // doppelt: kein zweites Ereignis
	s7Read(t, c)
	c.Write(s7Userdata(4, 1, mustHex("ff09000404240000"))) // unbekannte SZL
	if r := s7Read(t, c); r[27] != 0xd4 || r[28] != 0x01 || r[29] != 0x0a {
		t.Fatalf("unbekannte SZL %x", r)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	if n := len(icsCommands(evs)); n != 4 { // Setup, 0x11, 0x1c, 0x0424
		t.Fatalf("%d Befehle: %+v", n, icsCommands(evs))
	}
	fp := find(evs, "fingerprint")
	if fp == nil || fp.Data["sequence"] != "cr,job:f0,szl:0011,szl:001c,szl:001c,szl:0424" || fp.Data["tsap_src"] != "0100" || fp.Data["tsap_dst"] != "0102" || fp.Data["pdu_size"] != float64(480) {
		t.Fatalf("fingerprint %+v", fp)
	}
	// Seriennummer je Sensor stabil
	if s7Serial("nas-backup01") != serial || s7Serial("anderer") == serial {
		t.Fatalf("Seriennummer %q", serial)
	}
}

func TestS7WriteStopAndPassword(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "s7", "emulate", 102, handleS7)
	c.Write(nmapS7CR)
	s7Read(t, c)
	c.Write(nmapS7Setup)
	s7Read(t, c)
	// DB1.DBW10 lesen (2 Bytes)
	item := mustHex("120a10020002000184000050")
	c.Write(s7Job(1, append([]byte{0x04, 1}, item...), nil))
	if r := s7Read(t, c); r[8] != 3 || r[19] != 4 || r[21] != 0xff || r[22] != 4 || binary.BigEndian.Uint16(r[23:]) != 16 {
		t.Fatalf("Read Var %x", r)
	}
	// DB1.DBW10 schreiben
	c.Write(s7Job(2, append([]byte{0x05, 1}, item...), mustHex("000400100102")))
	if r := s7Read(t, c); r[19] != 5 || r[21] != 0xff {
		t.Fatalf("Write Var %x", r)
	}
	// Passwort "secret" (verschleiert wie STEP 7)
	pw := []byte("secret  ")
	enc := make([]byte, 8)
	for i := range pw {
		enc[i] = pw[i] ^ 0x55
		if i >= 2 {
			enc[i] ^= enc[i-2]
		}
	}
	c.Write(s7Userdata(5, 1, append(mustHex("ff090008"), enc...)))
	s7Read(t, c)
	// Stopp
	c.Write(s7Job(3, append([]byte{0x29, 0, 0, 0, 0, 0, 9}, "P_PROGRAM"...), nil))
	if r := s7Read(t, c); r[19] != 0x29 {
		t.Fatalf("Stopp %x", r)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	var inputs []string
	for _, e := range icsCommands(evs) {
		inputs = append(inputs, e.Data["input"].(string))
	}
	all := strings.Join(inputs, "\n")
	for _, want := range []string{"read_var DB1.10.0 len=2", "write_var DB1.10.0 len=2 data=0102", "plc_stop", "set_password"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q fehlt in\n%s", want, all)
		}
	}
	if l := find(evs, "login"); l == nil || l.Password != "secret" {
		t.Fatalf("Login %+v", l)
	}
}

func TestS7PlusAndGarbage(t *testing.T) {
	m := testManager()
	c, done := runProtoDirect(t, m, "s7", "emulate", 102, handleS7)
	c.Write(nmapS7CR)
	s7Read(t, c)
	c.Write(s7Frame(mustHex("72010034310000")))
	waitDone(t, done, 5*time.Second)
	if cmd := find(events(m), "command"); cmd == nil || cmd.Data["protocol"] != "s7comm-plus" {
		t.Fatalf("%+v", cmd)
	}
	for _, in := range [][]byte{{3, 0, 0xff, 0xff}, {3, 0, 0, 5, 0}, mustHex("0300000702f080"), []byte("\x00\x00\x00\x00\x00\x00")} {
		m := testManager()
		c, done := runProtoDirect(t, m, "s7", "emulate", 102, handleS7)
		go io.Copy(io.Discard, c)
		c.Write(in)
		c.Close()
		waitDone(t, done, 5*time.Second)
	}
}

func FuzzModbus(f *testing.F) {
	f.Add(mbADU(1, 0x2b, []byte{0x0e, 0x01, 0x00}))
	f.Add(append(mbADU(0, 0x11, nil), mbADU(1, 0x03, []byte{0, 0, 0, 125})...))
	f.Add(mbADU(1, 0x10, []byte{0, 7, 0, 2, 4, 0, 1, 0, 2}))
	f.Add(mbADU(1, 0x17, []byte{0, 0, 0, 2, 0, 5, 0, 1, 2, 0, 9}))
	f.Add(mbADU(1, 0x0f, []byte{0, 0, 0, 10, 2, 0xff, 3}))
	f.Fuzz(func(t *testing.T, b []byte) {
		st := &mbState{seed: "x"}
		r := bytes.NewReader(b)
		for i := 0; i < 50; i++ {
			hdr, pdu, err := readMBAP(r)
			if err != nil {
				return
			}
			resp, rec := st.handle(hdr[6], pdu)
			if len(resp) < 2 || len(resp) > 253 || resp[0]&0x7f != pdu[0]&0x7f || rec.Input == "" {
				t.Fatalf("Antwort %x auf %x", resp, pdu)
			}
			if len(st.holding) > icsMaxMemory || len(st.coils) > icsMaxMemory {
				t.Fatal("Speicher wächst")
			}
		}
	})
}

func FuzzS7(f *testing.F) {
	f.Add(append(append(append([]byte{}, nmapS7CR...), nmapS7Setup...), nmapS7SZL11...))
	f.Add(nmapS7SZL1C)
	f.Add(s7Job(2, append([]byte{0x05, 1}, mustHex("120a10020002000184000050")...), mustHex("000400100102")))
	f.Add(s7Job(1, append([]byte{0x04, 2}, mustHex("120a10020002000184000050120a10010001000083000000")...), nil))
	f.Add(s7Userdata(5, 1, mustHex("ff0900083a3b3c3d3e3f4041")))
	f.Fuzz(func(t *testing.T, b []byte) {
		st := &s7State{seed: "x", pduSize: s7PDUSize}
		r := bytes.NewReader(b)
		for i := 0; i < 50; i++ {
			code, p, err := s7ReadCOTP(r)
			if err != nil {
				return
			}
			switch code {
			case 0xe0:
				if cr, ok := parseS7CR(p); ok {
					if cc := s7Confirm(cr); len(cc) > 64 {
						t.Fatalf("CC %d Bytes", len(cc))
					}
				}
			case 0xf0:
				resp, rec := st.handle(p)
				if len(resp) > 14+s7PDUSize || rec.Data == nil {
					t.Fatalf("Antwort %d Bytes auf %x", len(resp), p)
				}
			}
		}
	})
}
