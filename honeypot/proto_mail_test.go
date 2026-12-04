package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"strings"
	"testing"
	"time"
)

// Tests für POP3 und IMAP (proto_mail.go). Start über runDirect (proto_proxy_test.go).

// Einmal vor allen Tests: Handler laufen nach dem Ende eines Tests teils noch weiter;
// ein Zurücksetzen der Variablen in Cleanup wäre ein Datenwettlauf (Race-Detector).
func init() { mailFailDelay = func() time.Duration { return 0 } }

func noMailDelay(t *testing.T) {}

func logins(m *Manager) []Event {
	var out []Event
	for _, e := range events(m) {
		if e.Type == "login" {
			out = append(out, e)
		}
	}
	return out
}

func TestPOP3Logins(t *testing.T) {
	noMailDelay(t)
	m := testManager()
	c, done := runDirect(t, m, "pop3", "emulate", handlePOP3)
	readUntil(t, c, "+OK Dovecot (Ubuntu) ready.\r\n")
	step := func(send, want string) {
		t.Helper()
		c.Write([]byte(send + "\r\n"))
		readUntil(t, c, want)
	}
	step("CAPA", "SASL PLAIN LOGIN\r\n.\r\n")
	step("USER root", "+OK\r\n")
	step("PASS toor", "-ERR [AUTH] Authentication failed.\r\n")
	step("APOP mrose c4c9334bac560ecc979e58001b3e22fb", "-ERR [AUTH]")
	step("AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00info@x.de\x00pw2")), "-ERR [AUTH]")
	step("AUTH LOGIN", "+ VXNlcm5hbWU6\r\n")
	step(base64.StdEncoding.EncodeToString([]byte("admin")), "+ UGFzc3dvcmQ6\r\n")
	step(base64.StdEncoding.EncodeToString([]byte("pw3")), "-ERR [AUTH]")
	step("STLS", "-ERR TLS support isn't enabled.\r\n")
	step("STAT", "-ERR Unknown command.\r\n")
	step("NOOP", "+OK\r\n")
	step("QUIT", "+OK Logging out\r\n")
	waitDone(t, done, 5*time.Second)
	evs := events(m)
	var got []string
	for _, e := range evs {
		if e.Type == "login" {
			if e.Data["accepted"] != false {
				t.Errorf("Login angenommen: %+v", e)
			}
			got = append(got, e.Username+"/"+e.Password+"/"+e.Data["mech"].(string))
		}
	}
	want := "root/toor/user mrose//apop info@x.de/pw2/plain admin/pw3/login"
	if strings.Join(got, " ") != want {
		t.Fatalf("Logins %q, erwartet %q", strings.Join(got, " "), want)
	}
	var cmds []string
	for _, e := range evs {
		if e.Type == "command" {
			cmds = append(cmds, e.Data["input"].(string))
		}
	}
	if strings.Join(cmds, ",") != "STLS,STAT" {
		t.Fatalf("Befehle %q", cmds)
	}
}

func TestIMAPLogins(t *testing.T) {
	noMailDelay(t)
	m := testManager()
	c, done := runDirect(t, m, "imap", "emulate", handleIMAP)
	readUntil(t, c, "Dovecot (Ubuntu) ready.\r\n")
	step := func(send, want string) {
		t.Helper()
		c.Write([]byte(send))
		readUntil(t, c, want)
	}
	step("a1 CAPABILITY\r\n", "a1 OK Pre-login")
	step("a2 LOGIN admin \"pa ss\\\"wort\"\r\n", "a2 NO [AUTHENTICATIONFAILED]")
	step("a3 LOGIN {4}\r\n", "+ OK\r\n")
	step("user {3+}\r\n", "")
	step("pw4\r\n", "a3 NO [AUTHENTICATIONFAILED]")
	step("a4 AUTHENTICATE PLAIN\r\n", "+ \r\n")
	step(base64.StdEncoding.EncodeToString([]byte("\x00plain\x00pw5"))+"\r\n", "a4 NO [AUTH")
	step("a5 AUTHENTICATE PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00ir\x00pw6"))+"\r\n", "a5 NO [AUTH")
	step("a6 LOGIN nurEins\r\n", "a6 BAD")
	step("a7 STARTTLS\r\n", "a7 BAD TLS support isn't enabled.\r\n")
	step("a8 SELECT INBOX\r\n", "a8 BAD")
	step("a9 NOOP\r\n", "a9 OK")
	step("b1 LOGOUT\r\n", "b1 OK Logout completed.\r\n")
	waitDone(t, done, 5*time.Second)
	var got []string
	for _, e := range logins(m) {
		got = append(got, e.Username+"/"+e.Password)
	}
	want := `admin/pa ss"wort user/pw4 plain/pw5 ir/pw6`
	if strings.Join(got, " ") != want {
		t.Fatalf("Logins %q, erwartet %q", strings.Join(got, " "), want)
	}
}

// Ein zu großes Literal beendet die Verbindung, bevor Daten gelesen werden.
func TestIMAPLiteralLimit(t *testing.T) {
	noMailDelay(t)
	m := testManager()
	c, done := runDirect(t, m, "imap", "emulate", handleIMAP)
	readUntil(t, c, "ready.\r\n")
	c.Write([]byte("a LOGIN {999999999}\r\n"))
	readUntil(t, c, "a BAD")
	waitDone(t, done, 5*time.Second)
	if len(logins(m)) != 0 {
		t.Fatal("Login trotz Grenze")
	}
}

func TestMailHybridTarpitAndProfile(t *testing.T) {
	noMailDelay(t)
	m := testManager()
	c, done := runDirect(t, m, "imap", "hybrid", handleIMAP)
	readUntil(t, c, "ready.\r\n")
	c.Write([]byte("x LOGIN a b\r\n"))
	readUntil(t, c, "* OK ")
	c.Close()
	waitDone(t, done, 5*time.Second)
	if len(logins(m)) != 1 {
		t.Fatal("Login fehlt")
	}
	c, done = runDirect(t, m, "pop3", "tarpit", handlePOP3)
	readUntil(t, c, "+OK ")
	c.Close()
	waitDone(t, done, 5*time.Second)

	if dovecotName(profileByName("nas")) != "Dovecot (Debian)" || dovecotName(profileByName("router")) != "Dovecot" {
		t.Fatal("Banner passt nicht zum Profil")
	}
}

func TestMailSizeBudget(t *testing.T) {
	noMailDelay(t)
	bin := make([]byte, 16<<10)
	for i := range bin {
		bin[i] = byte(i*7 + 3)
	}
	long := []byte("a LOGIN \"" + strings.Repeat("x", 3000) + "\" \"" + strings.Repeat("\x01", 1000) + "\"\r\n")
	for _, h := range []func(*Session){handlePOP3, handleIMAP} {
		for _, in := range [][]byte{bin, long, []byte("USER " + strings.Repeat("\x7f", 3000) + "\r\nPASS x\r\n")} {
			m := testManager()
			c, done := runDirect(t, m, "mail", "emulate", h)
			go io.Copy(io.Discard, c)
			go func() { c.Write(in); c.Close() }()
			waitDone(t, done, 10*time.Second)
			for _, b := range rawEvents(m) {
				if len(b) > maxEventBytes {
					t.Errorf("Ereignis %d Bytes", len(b))
				}
			}
		}
	}
}

func TestIMAPParse(t *testing.T) {
	args, lit, plus, err := imapParse(`"a\\b" atom {12+}`)
	if err != nil || len(args) != 2 || args[0] != `a\b` || args[1] != "atom" || lit != 12 || !plus {
		t.Fatalf("%q %d %v %v", args, lit, plus, err)
	}
	for _, bad := range []string{`"offen`, `{12} x`, `{}`, `{1a}`, `{1234567890}`} {
		if _, _, _, err := imapParse(bad); err == nil {
			t.Errorf("%q: kein Fehler", bad)
		}
	}
}

func FuzzMailCommand(f *testing.F) {
	f.Add([]byte("admin \"pw\"\n"))
	f.Add([]byte("{5}\nadmin {2+}\npw\n"))
	f.Add([]byte("\"a\\\"b\" {3}\nxyz\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		line, rest, _ := bytes.Cut(data, []byte("\n"))
		br := bufio.NewReader(bytes.NewReader(rest))
		args, err := imapCollect(br, string(line), func() error { return nil }, func() (string, error) { return readLine(br, mailMaxLine) })
		if err == nil {
			if len(args) > imapMaxArgs {
				t.Fatalf("%d Argumente", len(args))
			}
			for _, a := range args {
				if len(a) > max(len(data), imapMaxLiteral) {
					t.Fatalf("Argument länger als erlaubt: %d", len(a))
				}
			}
		}
		pop3Split(string(data))
		imapTagOK(string(line))
		smtpPlain(string(line))
	})
}
