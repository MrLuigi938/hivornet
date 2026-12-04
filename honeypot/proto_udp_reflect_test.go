package main

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Tests für NTP, SSDP, memcached und CLDAP (proto_udp_reflect.go).

// NTP mode 7 (ntpdc), Version 2, implementation 3, reqcode 0x2a (MON_GETLIST_1).
var ntpMonlist = []byte{0x17, 0x00, 0x03, 0x2a, 0, 0, 0, 0}

// NTP mode 6 readvar (ntpq -c rv): Version 2, opcode 2, Folge 1, Status 0, assoc 0, offset 0, count 0.
var ntpReadvar = []byte{0x16, 0x02, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}

var ssdpSearch = crlf("M-SEARCH * HTTP/1.1\nHOST: 239.255.255.250:1900\nMAN: \"ssdp:discover\"\nMX: 2\nST: ssdp:all\nUSER-AGENT: zgrab/0.x\n\n")

var memcachedStats = []byte("\x00\x01\x00\x00\x00\x01\x00\x00stats\r\n")

// CLDAP searchRequest auf die rootDSE: Basis "", Scope base, Filter (objectClass=*), leere Attributliste.
var cldapRootDSE = []byte{
	0x30, 0x25, 0x02, 0x01, 0x01,
	0x63, 0x20,
	0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
	0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
	0x30, 0x00,
}

func TestNTPEvent(t *testing.T) {
	e := ntpEvent(ntpMonlist)
	if e.Type != "request" || e.Data["method"] != "NTP monlist" || e.Data["reflection"] != true || e.Data["ntp_mode"] != 7 {
		t.Fatalf("%+v", e)
	}
	e = ntpEvent(ntpReadvar)
	if e.Data["method"] != "NTP readvar" || e.Data["reflection"] != true || e.Data["ntp_mode"] != 6 {
		t.Fatalf("%+v", e)
	}
	client := make([]byte, 48)
	client[0] = 0x1b // v3, Modus 3
	e = ntpEvent(client)
	if e.Data["method"] != "NTP client" || e.Data["reflection"] != false {
		t.Fatalf("%+v", e)
	}
	resp := append([]byte(nil), ntpReadvar...)
	resp[1] |= 0x80
	if e := ntpEvent(resp); e.Type != "payload" {
		t.Fatalf("Antwort: %+v", e)
	}
	if e := ntpEvent([]byte{0x17}); e.Type != "payload" {
		t.Fatalf("kurz: %+v", e)
	}
}

func TestSSDPEvent(t *testing.T) {
	e := ssdpEvent(ssdpSearch)
	if e.Type != "request" || e.Data["method"] != "SSDP M-SEARCH ssdp:all" || e.Data["st"] != "ssdp:all" ||
		e.Data["man"] != "ssdp:discover" || e.Data["reflection"] != true || e.Data["user_agent"] != "zgrab/0.x" {
		t.Fatalf("%+v", e)
	}
	n := ssdpEvent(crlf("NOTIFY * HTTP/1.1\nNT: upnp:rootdevice\n\n"))
	if n.Data["method"] != "SSDP NOTIFY" || n.Data["reflection"] != false {
		t.Fatalf("%+v", n)
	}
	if e := ssdpEvent([]byte("HTTP/1.1 200 OK\r\n\r\n")); e.Type != "payload" {
		t.Fatalf("Unsinn: %+v", e)
	}
}

func TestMemcachedEvent(t *testing.T) {
	e := memcachedEvent(memcachedStats)
	if e.Type != "request" || e.Data["method"] != "memcached stats" || e.Data["reflection"] != true || e.Data["framed"] != true {
		t.Fatalf("%+v", e)
	}
	e = memcachedEvent([]byte("\x00\x02\x00\x00\x00\x01\x00\x00set injected 0 3600 1024\r\n"))
	if e.Data["method"] != "memcached set" || e.Data["path"] != "injected" || e.Data["value_len"] != "1024" {
		t.Fatalf("%+v", e)
	}
	e = memcachedEvent([]byte("version\r\n"))
	if e.Data["method"] != "memcached version" || e.Data["reflection"] != false {
		t.Fatalf("%+v", e)
	}
	if e := memcachedEvent([]byte("GET / HTTP/1.1\r\n")); e.Data["method"] != "memcached get" {
		// "GET" ist auch ein memcached-Befehl; entscheidend ist nur, dass nichts abstürzt.
		t.Logf("%+v", e)
	}
	if e := memcachedEvent([]byte{1, 2, 3}); e.Type != "payload" {
		t.Fatalf("Unsinn: %+v", e)
	}
}

func TestCLDAPEvent(t *testing.T) {
	e := cldapEvent(cldapRootDSE)
	if e.Type != "request" || e.Data["method"] != "CLDAP rootDSE" || e.Data["reflection"] != true ||
		e.Data["filter"] != "(objectClass=*)" || e.Data["scope"] != 0 {
		t.Fatalf("%+v", e)
	}
	if e := cldapEvent([]byte{0x30, 0x03, 0x02, 0x01, 0x01}); e.Type != "payload" {
		t.Fatalf("kurz: %+v", e)
	}
}

// Die Ereignisgröße bleibt auch bei vollem Paket innerhalb des Budgets.
func TestUDPReflectSize(t *testing.T) {
	big := append([]byte("M-SEARCH * HTTP/1.1\r\nST: "), []byte(strings.Repeat("A", udpMaxPacket))...)
	for name, p := range map[string][]byte{
		"ssdp": big[:udpMaxPacket], "memcached": append([]byte("stats "), big...)[:udpMaxPacket],
		"ntp": append([]byte{0x16, 0x02, 0, 1, 0, 0, 0, 0, 0, 0, 0x07, 0xff}, big...)[:udpMaxPacket],
	} {
		ev := udpHandlers[name](p)
		if out, _ := marshalEvent(ev); len(out) > maxEventBytes {
			t.Fatalf("%s: %d Bytes", name, len(out))
		}
	}
}

// Die vier Reflexionsdienste antworten nie, auch nicht auf passende Anfragen.
func TestUDPReflectNeverReplies(t *testing.T) {
	for _, c := range []struct {
		svc string
		pkt []byte
	}{{"ntp", ntpMonlist}, {"ssdp", ssdpSearch}, {"memcached", memcachedStats}, {"cldap", cldapRootDSE}} {
		m := testManager()
		l, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.LocalAddr().(*net.UDPAddr).Port
		l.Close()
		if !m.Apply(Config{Listeners: []ListenerConfig{{c.svc, port, "emulate", true}}}) {
			t.Fatalf("%s: Konfiguration nicht übernommen", c.svc)
		}
		cc, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		cc.Write(c.pkt)
		cc.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if n, err := cc.Read(make([]byte, 100)); err == nil || n > 0 {
			t.Fatalf("%s hat geantwortet (%d Bytes)", c.svc, n)
		}
		var got *Event
		for i := 0; i < 20 && got == nil; i++ {
			got = find(events(m), "request")
			time.Sleep(50 * time.Millisecond)
		}
		if got == nil || got.Service != c.svc || got.Data["reflection"] != true {
			t.Fatalf("%s Ereignis: %+v", c.svc, got)
		}
		cc.Close()
		m.StopAll()
	}
}
