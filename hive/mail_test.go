package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// fakeSMTP: kleiner Server für genau eine Zustellung; liefert Dialog und Nachricht.
func fakeSMTP(t *testing.T, direct, offerTLS bool) (addr string, pool *x509.CertPool, got chan []string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		secure := direct
		if direct {
			c = tls.Server(c, cfg)
		}
		r := bufio.NewReader(c)
		say := func(s string) { c.Write([]byte(s + "\r\n")) }
		var lines []string
		defer func() { got <- lines }()
		say("220 test")
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			l = strings.TrimRight(l, "\r\n")
			lines = append(lines, l)
			switch cmd := strings.ToUpper(strings.SplitN(l, " ", 2)[0]); cmd {
			case "EHLO":
				if offerTLS && !secure {
					say("250-test\r\n250 STARTTLS")
				} else {
					say("250-test\r\n250 AUTH " + map[bool]string{true: "LOGIN", false: "PLAIN LOGIN"}[direct])
				}
			case "STARTTLS":
				say("220 ok")
				c = tls.Server(c, cfg)
				r, secure = bufio.NewReader(c), true
			case "AUTH":
				for _, q := range []string{"VXNlcm5hbWU6", "UGFzc3dvcmQ6"} {
					if l != "AUTH LOGIN" {
						break
					}
					say("334 " + q)
					a, _ := r.ReadString('\n')
					b, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(a))
					lines = append(lines, "LOGIN "+string(b))
				}
				say("235 ok")
			case "DATA":
				say("354 los")
				for {
					d, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if d == ".\r\n" {
						break
					}
					lines = append(lines, "> "+strings.TrimRight(d, "\r\n"))
				}
				say("250 ok")
			case "QUIT":
				say("221 tschüss")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().String(), pool, got
}

func TestSendMail(t *testing.T) {
	nt := notice{Title: "Login von root\r\nBcc: opfer@example.org", Text: "Zeile 1\n.\nمرحبا 你好 äöü", Kind: "login"}
	for _, mode := range []string{"starttls", "tls"} {
		addr, pool, got := fakeSMTP(t, mode == "tls", mode == "starttls")
		c := NotifyConfig{EmailTo: "Luis <a@example.org>, b@example.org", EmailFrom: "hive@example.org", EmailHost: addr, EmailTLS: mode, EmailUser: "nutzer", EmailPassword: "geheim"}
		if err := c.validateMail(); err != nil {
			t.Fatal(err)
		}
		if err := sendMail(c, nt, pool); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		lines := <-got
		all := strings.Join(lines, "\n")
		auth := "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00nutzer\x00geheim"))
		if mode == "tls" { // Server ohne PLAIN
			auth = "LOGIN nutzer\nLOGIN geheim"
		}
		for _, want := range []string{"RCPT TO:<a@example.org>", "RCPT TO:<b@example.org>", auth} {
			if !strings.Contains(all, want) {
				t.Errorf("%s: fehlt %q in\n%s", mode, want, all)
			}
		}
		var msg strings.Builder
		for _, l := range lines {
			if m, ok := strings.CutPrefix(l, "> "); ok {
				msg.WriteString(m + "\r\n")
			}
		}
		m, err := mail.ReadMessage(strings.NewReader(msg.String()))
		if err != nil {
			t.Fatal(err)
		}
		if m.Header.Get("Bcc") != "" {
			t.Error("Kopfzeile eingeschleust")
		}
		subj, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
		if subj != "Hivornet: Login von root Bcc: opfer@example.org" {
			t.Errorf("Betreff %q", subj)
		}
		body := make([]byte, 4096)
		n, _ := base64.NewDecoder(base64.StdEncoding, m.Body).Read(body)
		if !strings.Contains(string(body[:n]), "مرحبا 你好 äöü") {
			t.Errorf("Text: %q", body[:n])
		}
	}
}

func TestSendMailRefusesPlaintext(t *testing.T) {
	addr, pool, got := fakeSMTP(t, false, false) // Server ohne STARTTLS (oder jemand streicht es unterwegs heraus)
	c := NotifyConfig{EmailTo: "a@example.org", EmailFrom: "a@example.org", EmailHost: addr, EmailTLS: "starttls", EmailUser: "nutzer", EmailPassword: "geheim"}
	if err := sendMail(c, notice{Title: "x"}, pool); err == nil {
		t.Fatal("ohne STARTTLS gesendet")
	}
	if all := strings.Join(<-got, "\n"); strings.Contains(all, "AUTH") || strings.Contains(all, "MAIL") {
		t.Fatalf("Daten im Klartext: %s", all)
	}
	addr, _, _ = fakeSMTP(t, true, false)
	c.EmailHost, c.EmailTLS = addr, "tls"
	if err := sendMail(c, notice{Title: "x"}, nil); err == nil {
		t.Fatal("fremdes Zertifikat angenommen")
	}
}

func TestMailValidate(t *testing.T) {
	ok := NotifyConfig{EmailTo: "a@example.org", EmailHost: "smtp.example.org"}
	if err := ok.validateMail(); err != nil || ok.EmailFrom != "a@example.org" || ok.mailAddr() != "smtp.example.org:587" {
		t.Fatalf("%v %+v", err, ok)
	}
	for name, c := range map[string]NotifyConfig{
		"Empfänger":     {EmailTo: "kein", EmailHost: "h"},
		"Server fehlt":  {EmailTo: "a@example.org"},
		"Server mit /":  {EmailTo: "a@example.org", EmailHost: "http://h"},
		"Klartext+Name": {EmailTo: "a@example.org", EmailHost: "h", EmailTLS: "none", EmailUser: "u"},
	} {
		if c.validateMail() == nil {
			t.Errorf("%s: angenommen", name)
		}
	}
}
