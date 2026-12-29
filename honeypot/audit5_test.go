package main

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Regressionstests zum fünften Audit (Sensor).

// H1: Eine einzige Anfrage mit verschachtelten „cmd cmd cmd …“ rechnete über eine Minute.
func TestA5IISBudget(t *testing.T) {
	m := testManager()
	s := &Session{m: m, SrcIP: "192.0.2.1"}
	start := time.Now()
	iisShell(s, strings.Repeat("cmd ", 8<<10)+"x")
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("iisShell brauchte %v", d)
	}
	for _, code := range []string{
		"a=request.form(0)\nb=\"\"" + strings.Repeat("&shell(a)", 200),
		"Response.Write(x" + strings.Repeat(".trim()", 31<<10/7) + ")",
		"Response.Write(" + strings.Repeat("request.form(0)&", 15<<10/16) + "0)",
		strings.Repeat("shell(a)", 4000),
	} {
		r, _ := http.NewRequest("POST", "http://x/", nil)
		vm := &iisVM{s: s, req: r, body: []byte("0=" + strings.Repeat("cmd+", 8000) + "x"), host: "X", vars: map[string]string{}, hdr: aspHdr()}
		start := time.Now()
		vm.run(code)
		if d := time.Since(start); d > 2*time.Second { // Budget 200 ms, reichlich Luft für langsame Rechner
			t.Fatalf("%.40q brauchte %v", code, d)
		}
		if vm.nCmd > iisMaxCmds {
			t.Fatalf("%d Befehle aus einer Anfrage", vm.nCmd)
		}
	}
	for in, want := range map[string]string{
		`cmd /c whoami`: iisIdentity, `cmd.exe /c "whoami"`: iisIdentity, `C:\Windows\System32\cmd.exe /q /c whoami`: iisIdentity,
		`cmd /c cmd /c whoami`: iisIdentity, `cmd /c powershell -c whoami`: iisIdentity,
	} {
		if got := iisShell(s, in); !strings.Contains(got, want) {
			t.Errorf("%s = %q", in, got)
		}
	}
}

// M1: schnelle Verbindungen an einen Tarpit umgingen die Drossel mit ihren disconnects.
func TestA5TarpitThrottle(t *testing.T) {
	m := testManager()
	m.rate = &RateLimiter{buckets: map[string]*bucket{}, rate: 0, burst: 5, max: 100}
	for range 50 {
		s := &Session{m: m, SrcIP: "192.0.2.1"}
		s.Emit(Event{Type: "connect"})
		s.Emit(Event{Type: "disconnect", Tarpit: true, TarpitMs: 3})
	}
	if n := len(events(m)); n > 10 {
		t.Fatalf("%d Ereignisse trotz Drossel", n)
	}
	s := &Session{m: m, SrcIP: "192.0.2.1"}
	s.Emit(Event{Type: "disconnect", Tarpit: true, TarpitMs: 60000})
	ev := events(m)
	if len(ev) == 0 || ev[len(ev)-1].TarpitMs != 60000 {
		t.Fatal("lange gehaltene Verbindung fehlt in der Statistik")
	}
}

// M2: nicht festgehaltene Verbindungen insgesamt und IPv6 je /48 begrenzen.
func TestA5ConnLimits(t *testing.T) {
	l := NewLimits()
	n := 0
	for i := range 3000 {
		if l.AcquireConn(fmt.Sprintf("10.0.%d.%d", i/256, i%256)) {
			n++
		}
	}
	if n != maxFree {
		t.Fatalf("%d freie Verbindungen", n)
	}
	l = NewLimits()
	n = 0
	for i := range 1000 {
		if l.AcquireConn(fmt.Sprintf("2001:db8:1:%x::1", i)) {
			n++
		}
	}
	if n != per48*(32+extraConnsPerIP) {
		t.Fatalf("%d Verbindungen aus einem /48", n)
	}
	for i := range n {
		l.ReleaseConn(fmt.Sprintf("2001:db8:1:%x::1", i))
	}
	if len(l.conns48) != 0 || len(l.conns) != 0 || l.connTotal != 0 {
		t.Fatalf("Zähler nicht zurückgegeben: %d %d %d", len(l.conns48), len(l.conns), l.connTotal)
	}
}

// M3: Ein einzelner UDP-Absender verbrauchte das Kontingent aller.
func TestA5UDPFairness(t *testing.T) {
	m := testManager()
	m.udpIPs = &RateLimiter{buckets: map[string]*bucket{}, rate: 0, burst: 20, max: 100}
	m.udpRate = &RateLimiter{buckets: map[string]*bucket{}, rate: 0, burst: 100, max: 100}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	rl := &runListener{pc: pc}
	rl.cfg.Store(&ListenerConfig{Service: "sip", Port: 5060, Mode: "emulate", Enabled: true})
	go m.serveUDP(rl)
	c, _ := net.Dial("udp", pc.LocalAddr().String())
	defer c.Close()
	for range 500 {
		c.Write([]byte("x"))
	}
	waitFor(t, func() bool { return rl.total.Load() > 200 })
	if !m.udpRate.Allow("") {
		t.Fatal("gemeinsames Kontingent aufgebraucht")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Zeit abgelaufen")
}

// M7: Hostname und Zertifikat sind je Installation verschieden und über Neustarts gleich.
func TestA5Identity(t *testing.T) {
	defer setIdentity("")
	cert := func(host string) []byte {
		c, until, err := selfSignedTLS(host)
		if err != nil {
			t.Fatal(err)
		}
		x, err := x509.ParseCertificate(c.Certificates[0].Certificate[0])
		if err != nil || time.Until(until) < 365*24*time.Hour || time.Now().Before(x.NotBefore) || x.CheckSignature(x.SignatureAlgorithm, x.RawTBSCertificate, x.Signature) != nil {
			t.Fatalf("Zertifikat: %v, gültig %v bis %v", err, x.NotBefore, until)
		}
		return x.Raw
	}
	setIdentity("token-a")
	nameA, a1, a2, other := autoHostname(), cert("nas"), cert("nas"), cert("nas2")
	if !bytes.Equal(a1, a2) || bytes.Equal(a1, other) {
		t.Fatal("Zertifikat nicht beständig oder nicht vom Namen abhängig")
	}
	setIdentity("token-b")
	if bytes.Equal(a1, cert("nas")) || nameA == autoHostname() {
		t.Fatalf("Installationen nicht unterscheidbar (%s)", nameA)
	}
	c := Config{Hostname: "auto"}
	c.Normalize(0)
	if c.Hostname != autoHostname() {
		t.Fatalf("auto ergab %q", c.Hostname)
	}
}

// N1: Geschriebenes muss sich in der Sitzung wiederfinden.
func TestA5SessionMemory(t *testing.T) {
	f := telnetFiles{}
	p := profiles["router"]
	steps := [][2]string{
		{"echo abc > /tmp/x; cat /tmp/x", "abc\r\n"},
		{"echo -n de >> /tmp/x", ""},
		{"cat /tmp/x", "abc\r\nde"},
		{">/tmp/y; cp /tmp/x /tmp/z; rm /tmp/x; cat /tmp/z", "abc\r\nde"},
		{"cat /tmp/x", "cat: can't open '/tmp/x': No such file or directory\r\n"},
		{"echo hi > /dev/null", ""},
	}
	for _, s := range steps {
		if got := f.reply(p, "h", s[0]); got != s[1] {
			t.Errorf("%s = %q, erwartet %q", s[0], got, s[1])
		}
	}
	m := testManager()
	c, _ := run(t, m, "redis", "emulate")
	br := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	for _, s := range [][2]string{
		{"SET probe 42", "+OK"}, {"GET probe", "$2"}, {"", "42"}, {"EXISTS probe", ":1"}, {"DBSIZE", fmt.Sprintf(":%d", redisKeys+1)},
		{"DEL probe", ":1"}, {"GET probe", "$-1"}, {"FLUSHALL", "+OK"}, {"KEYS *", "*0"}, {"DBSIZE", ":0"},
	} {
		if s[0] != "" {
			fmt.Fprintf(c, "%s\r\n", s[0])
		}
		if got, _ := br.ReadString('\n'); strings.TrimSpace(got) != s[1] {
			t.Fatalf("%s = %q, erwartet %q", s[0], got, s[1])
		}
	}
	var d redisDB
	for i := range 1000 {
		d.put(fmt.Sprint(i), strings.Repeat("x", 4000))
	}
	if d.size > redisMaxBytes || len(d.set) > redisMaxKeys {
		t.Fatalf("Speicher je Sitzung: %d Bytes, %d Schlüssel", d.size, len(d.set))
	}
}
