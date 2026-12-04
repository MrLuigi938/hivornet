package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Tests für den offenen Proxy (proto_proxy.go). Der Dienst steht (noch) nicht in handlers;
// runDirect startet den Handler deshalb direkt an einer Pipe, wie manager.handle es täte.

func runDirect(t *testing.T, m *Manager, service, mode string, h func(*Session)) (net.Conn, chan struct{}) {
	t.Helper()
	c1, c2 := net.Pipe()
	rl := &runListener{}
	lc := ListenerConfig{Service: service, Port: 1080, Mode: mode, Enabled: true}
	rl.cfg.Store(&lc)
	s := &Session{m: m, rl: rl, Conn: c2, Service: service, Mode: mode, ID: randHex(6), SrcIP: "192.0.2.7", SrcPort: 40000, DstPort: 1080, Start: time.Now()}
	done := make(chan struct{})
	go func() { defer close(done); defer c2.Close(); h(s) }()
	t.Cleanup(func() { c1.Close() })
	return c1, done
}

func readExact(t *testing.T, c net.Conn, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("erwarte %d Bytes: %v", n, err)
	}
	return b
}

func TestProxySOCKS5Auth(t *testing.T) {
	m := testManager()
	c, done := runDirect(t, m, "proxy", "emulate", handleProxy)
	c.Write([]byte{5, 2, 0, 2})
	if got := readExact(t, c, 2); !bytes.Equal(got, []byte{5, 2}) {
		t.Fatalf("Methodenwahl %x", got)
	}
	c.Write(append(append([]byte{1, 5}, "admin"...), append([]byte{6}, "geheim"...)...))
	if got := readExact(t, c, 2); !bytes.Equal(got, []byte{1, 0}) {
		t.Fatalf("Anmeldung %x", got)
	}
	req := append([]byte{5, 1, 0, 3, 11}, "example.com"...)
	c.Write(append(req, 0x01, 0xbb))
	if got := readExact(t, c, 10); got[1] != 0 {
		t.Fatalf("Antwort %x", got)
	}
	c.Write(clientHello(t, "secret.example"))
	waitDone(t, done, 15*time.Second)
	evs := events(m)
	l := find(evs, "login")
	if l == nil || l.Username != "admin" || l.Password != "geheim" || l.Data["accepted"] != true {
		t.Fatalf("Login fehlt: %+v", l)
	}
	r := find(evs, "request")
	if r == nil || r.Data["host"] != "example.com" || r.Data["port"] != float64(443) || r.Data["proxy"] != "socks5" || r.Data["method"] != "CONNECT" {
		t.Fatalf("Ziel fehlt: %+v", r)
	}
	tl := find(evs, "tls")
	if tl == nil || tl.Data["sni"] != "secret.example" || tl.Data["tunnel"] != true || tl.Data["target"] != "example.com:443" {
		t.Fatalf("Tunnel-TLS fehlt: %+v", tl)
	}
}

func TestProxySOCKS5NoAuthIPv6(t *testing.T) {
	m := testManager()
	c, done := runDirect(t, m, "proxy", "emulate", handleProxy)
	c.Write([]byte{5, 1, 0})
	if got := readExact(t, c, 2); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatalf("Methodenwahl %x", got)
	}
	ip := net.ParseIP("2001:db8::1")
	c.Write(append(append([]byte{5, 1, 0, 4}, ip...), 0, 25))
	readExact(t, c, 10)
	c.Write([]byte("EHLO spam\r\n"))
	waitDone(t, done, 15*time.Second)
	evs := events(m)
	if r := find(evs, "request"); r == nil || r.Data["host"] != "2001:db8::1" || r.Data["port"] != float64(25) {
		t.Fatalf("Ziel: %+v", r)
	}
	if p := find(evs, "payload"); p == nil || p.Data["text"] != `EHLO spam\r\n` || p.Data["target"] != "[2001:db8::1]:25" {
		t.Fatalf("Tunnel: %+v", p)
	}
}

func TestProxySOCKS4a(t *testing.T) {
	m := testManager()
	c, done := runDirect(t, m, "proxy", "emulate", handleProxy)
	c.Write(append([]byte{4, 1, 0, 80, 0, 0, 0, 1, 'b', 'o', 't', 0}, "ziel.example\x00"...))
	if got := readExact(t, c, 8); got[1] != 0x5a {
		t.Fatalf("Antwort %x", got)
	}
	c.Write([]byte("GET / HTTP/1.1\r\nHost: ziel.example\r\n\r\n"))
	waitDone(t, done, 15*time.Second)
	r := find(events(m), "request")
	if r == nil || r.Data["proxy"] != "socks4a" || r.Data["host"] != "ziel.example" || r.Data["user"] != "bot" || r.Data["port"] != float64(80) {
		t.Fatalf("Ziel: %+v", r)
	}
}

func TestProxyHTTPConnect(t *testing.T) {
	m := testManager()
	c, done := runDirect(t, m, "proxy", "emulate", handleProxy)
	auth := base64.StdEncoding.EncodeToString([]byte("proxyuser:pw1"))
	c.Write([]byte("CONNECT mail.example:465 HTTP/1.1\r\nHost: mail.example:465\r\nProxy-Authorization: Basic " + auth + "\r\n\r\n"))
	readUntil(t, c, "200 Connection established\r\n\r\n")
	c.Write([]byte("hallo"))
	waitDone(t, done, 15*time.Second)
	evs := events(m)
	r := find(evs, "request")
	if r == nil || r.Data["proxy"] != "http" || r.Data["host"] != "mail.example" || r.Data["port"] != float64(465) {
		t.Fatalf("Ziel: %+v", r)
	}
	if l := find(evs, "login"); l == nil || l.Username != "proxyuser" || l.Password != "pw1" {
		t.Fatalf("Login: %+v", l)
	}
	if p := find(evs, "payload"); p == nil || p.Data["text"] != "hallo" {
		t.Fatalf("Tunnel: %+v", p)
	}
}

func TestProxyHTTPAbsoluteAndDirect(t *testing.T) {
	m := testManager()
	c, done := runDirect(t, m, "proxy", "emulate", handleProxy)
	c.Write([]byte("GET http://judge.example/azenv.php HTTP/1.1\r\nHost: judge.example\r\n\r\n"))
	readUntil(t, c, "200 OK")
	waitDone(t, done, 5*time.Second)
	r := find(events(m), "request")
	if r == nil || r.Data["path"] != "http://judge.example/azenv.php" || r.Data["port"] != float64(80) || r.Data["method"] != "GET" {
		t.Fatalf("Ziel: %+v", r)
	}

	// gewöhnliche Anfrage ohne Proxy-Ziel: 400 wie Squid, kein proxy-Feld
	c, done = runDirect(t, m, "proxy", "emulate", handleProxy)
	c.Write([]byte("GET /.env HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n"))
	readUntil(t, c, "400 Bad Request")
	waitDone(t, done, 5*time.Second)
	r = find(events(m), "request")
	if r == nil || r.Data["path"] != "/.env" || r.Data["proxy"] != nil {
		t.Fatalf("Direkt: %+v", r)
	}
}

func TestProxyHybridAndTarpit(t *testing.T) {
	m := testManager()
	c, done := runDirect(t, m, "proxy", "hybrid", handleProxy)
	c.Write([]byte{5, 1, 0})
	readExact(t, c, 2)
	c.Write([]byte{5, 1, 0, 1, 10, 0, 0, 1, 0, 22})
	readExact(t, c, 1) // Tarpit tropft
	c.Close()
	waitDone(t, done, 5*time.Second)
	if r := find(events(m), "request"); r == nil || r.Data["host"] != "10.0.0.1" {
		t.Fatalf("Ziel: %+v", r)
	}

	c, done = runDirect(t, m, "proxy", "tarpit", handleProxy)
	readUntil(t, c, "HTTP/1.1 200 OK\r\n")
	c.Close()
	waitDone(t, done, 5*time.Second)
}

// Binärmüll und überlange Felder: Ereignisse bleiben im Budget, der Handler endet.
func TestProxySizeBudget(t *testing.T) {
	bin := make([]byte, 16<<10)
	for i := range bin {
		bin[i] = byte(i*7 + 3)
	}
	for _, first := range [][]byte{{5}, {4}, {0x16, 3, 1, 0x40, 0}, {0x80}, []byte("CONNECT ")} {
		m := testManager()
		c, done := runDirect(t, m, "proxy", "emulate", handleProxy)
		go io.Copy(io.Discard, c)
		go func() { c.Write(append(append([]byte{}, first...), bin...)); c.Close() }()
		waitDone(t, done, 15*time.Second)
		for _, b := range rawEvents(m) {
			if len(b) > maxEventBytes {
				t.Errorf("%x: Ereignis %d Bytes", first, len(b))
			}
		}
	}
}

func TestTLSSNI(t *testing.T) {
	if got := tlsSNI(clientHello(t, "a.example")); got != "a.example" {
		t.Fatalf("SNI %q", got)
	}
	if tlsSNI(nil) != "" || tlsSNI([]byte{0x16, 3, 1, 0, 1, 1}) != "" {
		t.Fatal("kaputte Daten ergeben SNI")
	}
}

func FuzzProxyRequest(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 3, 3, 'a', 'b', 'c', 0, 80})
	f.Add([]byte{5, 1, 2, 1, 1, 'u', 1, 'p', 5, 1, 0, 1, 1, 2, 3, 4, 0, 80})
	f.Add([]byte("\x04\x01\x00\x50\x00\x00\x00\x01bot\x00host\x00"))
	hello, _ := hex.DecodeString("16030100310100002d0303" + strings.Repeat("00", 32) + "000002002f01000005000000030000")
	f.Add(hello)
	f.Fuzz(func(t *testing.T, data []byte) {
		br := bufio.NewReader(bytes.NewReader(data))
		if len(data) > 0 && data[0] == 5 {
			if _, err := socks5Greeting(br); err == nil {
				socks5Auth(br)
				socks5Request(br)
			}
		} else {
			if tg, err := socks4Request(br); err == nil && (len(tg.user) > proxyCStringMax || len(tg.host) > proxyCStringMax) {
				t.Fatal("SOCKS4-Feld zu lang")
			}
		}
		sni := tlsSNI(data)
		if len(sni) > len(data) {
			t.Fatal("SNI länger als die Eingabe")
		}
		proxyBasic(string(data))
		tunnelComplete(data)
	})
}
