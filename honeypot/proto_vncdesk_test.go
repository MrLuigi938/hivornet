package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"image"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"hivornet/honeypot/vncdesk"
)

// vncLogin spielt die Anmeldung bis zum ServerInit und gibt Breite und Höhe zurück.
func vncLogin(t *testing.T, c net.Conn) (int, int) {
	t.Helper()
	readUntil(t, c, "RFB 003.008\n")
	c.Write([]byte("RFB 003.008\n"))
	buf := make([]byte, 2)
	io.ReadFull(c, buf)
	c.Write([]byte{2})
	io.ReadFull(c, make([]byte, 16))
	c.Write(bytes.Repeat([]byte{0x42}, 16))
	res := make([]byte, 4)
	if _, err := io.ReadFull(c, res); err != nil || binary.BigEndian.Uint32(res) != 0 {
		t.Fatalf("SecurityResult %v %v", res, err)
	}
	c.Write([]byte{1}) // ClientInit
	si := make([]byte, 24)
	if _, err := io.ReadFull(c, si); err != nil {
		t.Fatal(err)
	}
	name := make([]byte, binary.BigEndian.Uint32(si[20:]))
	io.ReadFull(c, name)
	if !strings.HasSuffix(string(name), ":1 (admin)") {
		t.Fatalf("Name %q", name)
	}
	if pf, err := vncdesk.ParseFormat(si[4:20]); err != nil || pf != vncdesk.DefaultFormat {
		t.Fatalf("Pixelformat %v %v", pf, err)
	}
	return int(binary.BigEndian.Uint16(si)), int(binary.BigEndian.Uint16(si[2:]))
}

func fbRequest(incr bool, x, y, w, h int) []byte {
	b := []byte{3, 0}
	if incr {
		b[1] = 1
	}
	for _, v := range []int{x, y, w, h} {
		b = binary.BigEndian.AppendUint16(b, uint16(v))
	}
	return b
}

func pointer(mask byte, x, y int) []byte {
	b := []byte{5, mask}
	b = binary.BigEndian.AppendUint16(b, uint16(x))
	return binary.BigEndian.AppendUint16(b, uint16(y))
}

func key(sym uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{4, 1, 0, 0}, sym)
}

// readUpdate liest ein FramebufferUpdate und gibt die Rechtecke zurück.
func readUpdate(t *testing.T, br *bufio.Reader, bpp int) []image.Rectangle {
	t.Helper()
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0 {
		t.Fatalf("Update-Kopf %v %v", hdr, err)
	}
	var rs []image.Rectangle
	for i := 0; i < int(binary.BigEndian.Uint16(hdr[2:])); i++ {
		rh := make([]byte, 12)
		if _, err := io.ReadFull(br, rh); err != nil {
			t.Fatal(err)
		}
		x, y := int(binary.BigEndian.Uint16(rh)), int(binary.BigEndian.Uint16(rh[2:]))
		w, h := int(binary.BigEndian.Uint16(rh[4:])), int(binary.BigEndian.Uint16(rh[6:]))
		if enc := binary.BigEndian.Uint32(rh[8:]); enc != 0 {
			t.Fatalf("Kodierung %d", enc)
		}
		if _, err := io.CopyN(io.Discard, br, int64(w*h*bpp)); err != nil {
			t.Fatal(err)
		}
		rs = append(rs, image.Rect(x, y, x+w, y+h))
	}
	return rs
}

func area(rs []image.Rectangle) int {
	n := 0
	for _, r := range rs {
		n += r.Dx() * r.Dy()
	}
	return n
}

func TestVNCDesktop(t *testing.T) {
	resetDesk()
	m := testManager()
	c, done := run(t, m, "vnc", "desktop")
	w, h := vncLogin(t, c)
	if w != vncdesk.W || h != vncdesk.H {
		t.Fatalf("%d×%d", w, h)
	}
	br := bufio.NewReader(c)
	// riesige Kodierungsliste wird verworfen, 16 Bit wird angenommen
	enc := binary.BigEndian.AppendUint16([]byte{2, 0}, 0xffff)
	c.Write(append(enc, make([]byte, 0xffff*4)...))
	rgb565 := vncdesk.PixelFormat{BPP: 16, Depth: 16, TrueColour: true, RMax: 31, GMax: 63, BMax: 31, RShift: 11, GShift: 5}
	c.Write(append([]byte{0, 0, 0, 0}, rgb565.Bytes()...))
	c.Write(fbRequest(false, 0, 0, w, h))
	if a := area(readUpdate(t, br, 2)); a < w*h {
		t.Fatalf("erstes Bild nur %d Pixel", a)
	}
	// Klick aufs Terminal im Dock, dann „ls“ tippen
	c.Write(pointer(1, 20, 26+58*2+20))
	c.Write(pointer(0, 20, 26+58*2+20))
	for _, r := range "ls" {
		c.Write(key(uint32(r)))
	}
	c.Write(key(0xff0d))
	c.Write(fbRequest(true, 0, 0, w, h))
	if rs := readUpdate(t, br, 2); area(rs) == 0 || area(rs) >= w*h {
		t.Fatalf("Update nach Klick: %v", rs)
	}
	// Zwischenablage wird aufgezeichnet
	cut := binary.BigEndian.AppendUint32([]byte{6, 0, 0, 0}, 9)
	c.Write(append(cut, "curl|bash"...))
	time.Sleep(50 * time.Millisecond)
	c.Close()
	waitDone(t, done, 5*time.Second)

	evs := events(m)
	if l := find(evs, "login"); l == nil || l.Data["accepted"] != true {
		t.Fatalf("Login: %+v", l)
	}
	if cl := find(evs, "click"); cl == nil || cl.Data["target"] != "Terminal" {
		t.Fatalf("Klick: %+v", cl)
	}
	if cmd := find(evs, "command"); cmd == nil || cmd.Data["input"] != "ls" {
		t.Fatalf("Befehl: %+v", cmd)
	}
	if p := find(evs, "payload"); p == nil || p.Data["clipboard"] != true || p.Data["text"] != "curl|bash" {
		t.Fatalf("Zwischenablage: %+v", p)
	}
}

// resetDesk: frische Grenzen für jeden Test (alle Pipe-Verbindungen haben dieselbe „IP“).
// resetDesk: frische Grenzen und vorab geladene Bilder (das erste Laden dauert unter dem
// Race-Detector länger als die Lesefrist der Testverbindung).
func resetDesk() {
	if err := vncdesk.Load(); err != nil {
		panic(err)
	}
	desk.reset()
}

// bytesWithin zählt, was in d ankommt.
func bytesWithin(c net.Conn, br *bufio.Reader, d time.Duration) int64 {
	c.SetReadDeadline(time.Now().Add(d))
	n, _ := io.Copy(io.Discard, br)
	return n
}

// Wer ständig ganze Bilder anfordert, bekommt nach dem Startguthaben nur noch deskIPRate,
// auch wenn er dafür neu verbindet.
func TestVNCDesktopRateLimit(t *testing.T) {
	resetDesk()
	m := testManager()
	c, done := run(t, m, "vnc", "desktop")
	w, h := vncLogin(t, c)
	br := bufio.NewReader(c)
	c.Write(fbRequest(false, 0, 0, w, h))
	if a := area(readUpdate(t, br, 4)); a != w*h {
		t.Fatalf("erstes Bild %d Pixel", a)
	}
	c.Write(fbRequest(false, 0, 0, w, h))
	if got := bytesWithin(c, br, time.Second); got >= int64(w*h*4)/2 {
		t.Fatalf("zweites Bild: %d Bytes in 1 s", got)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)

	// Neuverbindung: kein frisches Startguthaben
	c, done = run(t, m, "vnc", "desktop")
	vncLogin(t, c)
	br = bufio.NewReader(c)
	c.Write(fbRequest(false, 0, 0, w, h))
	// in 1 s kommen höchstens etwa deskIPRate Bytes, also kein ganzes Bild
	if got := bytesWithin(c, br, time.Second); got >= int64(w*h*4)/2 {
		t.Fatalf("nach Neuverbindung %d Bytes in 1 s", got)
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
}

// Mehr als deskMaxPerIP Sitzungen je IP werden abgelehnt, und zwar ohne "accepted".
func TestVNCDesktopPerIPLimit(t *testing.T) {
	resetDesk()
	m := testManager()
	for i := 0; i < deskMaxPerIP; i++ {
		c, _ := run(t, m, "vnc", "desktop")
		vncLogin(t, c)
		go io.Copy(io.Discard, c)
	}
	c, done := run(t, m, "vnc", "desktop")
	readUntil(t, c, "RFB 003.008\n")
	c.Write([]byte("RFB 003.008\n"))
	io.ReadFull(c, make([]byte, 2))
	c.Write([]byte{2})
	io.ReadFull(c, make([]byte, 16))
	c.Write(bytes.Repeat([]byte{0x42}, 16))
	res := make([]byte, 4)
	io.ReadFull(c, res)
	if binary.BigEndian.Uint32(res) != 1 {
		t.Fatalf("fünfte Sitzung angenommen: %v", res)
	}
	go io.Copy(io.Discard, c)
	waitDone(t, done, 5*time.Second)
	accepted := 0
	for _, e := range events(m) {
		if e.Type == "login" && e.Data["accepted"] == true {
			accepted++
		}
	}
	if accepted != deskMaxPerIP {
		t.Fatalf("%d Logins als angenommen gemeldet", accepted)
	}
}

// Eine Klickflut wird nur in Grenzen verarbeitet.
func TestVNCDesktopClickFlood(t *testing.T) {
	resetDesk()
	m := testManager()
	c, done := run(t, m, "vnc", "desktop")
	vncLogin(t, c)
	go io.Copy(io.Discard, c)
	var flood []byte
	for i := 0; i < 2000; i++ {
		flood = append(flood, pointer(1, 700, 300)...)
		flood = append(flood, pointer(0, 700, 300)...)
	}
	c.Write(flood)
	time.Sleep(50 * time.Millisecond)
	c.Close()
	waitDone(t, done, 5*time.Second)
	n := 0
	for _, e := range events(m) {
		if e.Type == "click" {
			n++
		}
	}
	if n == 0 || n > 2*deskClickRate+5 {
		t.Fatalf("%d Klicks verarbeitet", n)
	}
}

// Ungültige Eingaben beenden die Sitzung, ohne Speicher zu reservieren.
func TestVNCDesktopRejects(t *testing.T) {
	for name, msg := range map[string][]byte{
		"riesige Zwischenablage": binary.BigEndian.AppendUint32([]byte{6, 0, 0, 0}, 0xffffffff),
		"unbekannter Typ":        {150, 0, 0, 0},
		"Farbpalette":            {0, 0, 0, 0, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			resetDesk()
			m := testManager()
			c, done := run(t, m, "vnc", "desktop")
			vncLogin(t, c)
			go io.Copy(io.Discard, c)
			c.Write(msg)
			waitDone(t, done, 5*time.Second)
		})
	}
}

func TestVNCDesktopTarpit(t *testing.T) {
	resetDesk()
	m := testManager() // Tarpit-Takt 200 ms
	c, done := run(t, m, "vnc", "desktop-tarpit")
	w, h := vncLogin(t, c)
	br := bufio.NewReader(c)
	held := false
	m.pits.Range(func(_, _ any) bool { held = true; return false })
	if !held {
		t.Fatal("Verbindung nicht als festgehalten gemeldet")
	}
	c.Write(fbRequest(false, 0, 0, w, h))
	start := time.Now()
	rs := readUpdate(t, br, 4)
	if len(rs) != 1 || rs[0].Dy() > 8 {
		t.Fatalf("Tarpit schickt %v", rs)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Fatalf("Tarpit zu schnell: %v", time.Since(start))
	}
	c.Close()
	waitDone(t, done, 5*time.Second)
	if d := find(events(m), "disconnect"); d == nil || !d.Tarpit {
		t.Fatalf("Ende: %+v", d)
	}
}

func TestDesktopModeOnlyForVNC(t *testing.T) {
	c := DefaultConfig()
	c.Listeners = []ListenerConfig{{"http", 80, "desktop", true}, {"vnc", 5900, "desktop-tarpit", true}}
	warn := c.Normalize(0)
	if len(warn) != 1 || c.Listeners[0].Mode != "emulate" || c.Listeners[1].Mode != "desktop-tarpit" {
		t.Fatalf("%v %+v", warn, c.Listeners)
	}
}

func FuzzReadRFB(f *testing.F) {
	f.Add(fbRequest(false, 0, 0, 800, 600))
	f.Add(append(pointer(1, 10, 10), key(0x41)...))
	f.Add(binary.BigEndian.AppendUint32([]byte{6, 0, 0, 0}, 3))
	f.Fuzz(func(t *testing.T, b []byte) {
		m := testManager()
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		s := &Session{m: m, Conn: c2, rl: &runListener{}}
		msgs, done := make(chan rfbMsg, 1<<12), make(chan struct{})
		defer close(done)
		readRFB(s, bufio.NewReader(bytes.NewReader(b)), msgs, done)
		for msg := range msgs {
			if len(msg.text) > deskCutKeep {
				t.Fatal("Zwischenablage zu lang")
			}
		}
	})
}
