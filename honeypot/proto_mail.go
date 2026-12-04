package main

import (
	"bufio"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ---------------- POP3 und IMAP ----------------
//
// Gibt sich als Dovecot aus (POP3 und IMAP im Klartext, ohne TLS), der die Anmeldung im
// Klartext erlaubt. Jede Anmeldung schlägt fehl ("accepted": false), wie bei einem
// Postfach, dessen Passwort der Angreifer nicht kennt; Dovecot wartet dabei etwa zwei
// Sekunden (auth_failure_delay). Aufgezeichnet werden Zugangsdaten (POP3 USER/PASS, APOP,
// AUTH; IMAP LOGIN, AUTHENTICATE) und unbekannte Befehle. STLS/STARTTLS lehnt der Dienst
// ab, wie ein Dovecot ohne Zertifikat ("TLS support isn't enabled").

const (
	mailMaxCommands = 40   // Befehle pro Sitzung
	mailMaxBad      = 10   // Dovecot trennt nach zehn ungültigen Befehlen
	mailMaxLine     = 4096 // Zeilenlänge (POP3, IMAP ohne Literale)
	imapMaxLiteral  = 1024 // Länge eines Literals {n}
	imapMaxLiterals = 4    // Literale je Befehl
	imapMaxArgs     = 16   // Argumente je Befehl
)

// mailFailDelay: Wartezeit vor "Authentication failed" (in Tests auf 0 gesetzt).
var mailFailDelay = func() time.Duration { return pause(1500*time.Millisecond, 2500*time.Millisecond) }

// dovecotName: Kennung im Banner passend zum Geräteprofil (Dovecot nennt die Distribution).
func dovecotName(p deviceProfile) string {
	switch {
	case strings.HasPrefix(p.OSName, "Ubuntu"):
		return "Dovecot (Ubuntu)"
	case strings.HasPrefix(p.OSName, "Debian"):
		return "Dovecot (Debian)"
	}
	return "Dovecot"
}

// mailLogin zeichnet eine (immer abgelehnte) Anmeldung auf.
func mailLogin(s *Session, user, pass, mech string, extra map[string]any) {
	data := map[string]any{"accepted": false, "mech": mech}
	for k, v := range extra {
		data[k] = v
	}
	s.Login(user, pass, data)
}

// mailHold: Modus hybrid, nach der ersten Anmeldung festhalten.
func mailHold(s *Session, prefix string) {
	s.Tarpit(nil, func() []byte { return []byte(prefix + randWord(10, 40) + "\r\n") })
}

// mailFail wartet wie Dovecot und meldet die gescheiterte Anmeldung.
func mailFail(s *Session, reply string) error {
	if d := mailFailDelay(); d > 0 {
		time.Sleep(d)
	}
	return s.WriteString(reply)
}

// ---------- POP3 ----------

func handlePOP3(s *Session) {
	if s.Mode == "tarpit" { // Begrüßung, die nie fertig wird
		s.Tarpit([]byte("+OK "), func() []byte { return []byte(randWord(1, 3)) })
		return
	}
	if s.WriteString("+OK "+dovecotName(s.m.prof())+" ready.\r\n") != nil {
		return
	}
	br := bufio.NewReaderSize(s.Conn, 4096)
	read := func() (string, bool) {
		s.ReadDeadline(60 * time.Second)
		line, err := readLine(br, mailMaxLine)
		return line, err == nil
	}
	user, bad := "", 0
	for i := 0; i < mailMaxCommands; i++ {
		s.ReadDeadline(60 * time.Second)
		if kind, _ := s.sniffForeign(br, true); kind != "" {
			if kind != "tls" {
				s.WriteString("-ERR Unknown command.\r\n")
			}
			return
		}
		line, ok := read()
		if !ok {
			return
		}
		cmd, arg := pop3Split(line)
		reply := "-ERR Unknown command.\r\n"
		login := false // nach einer Anmeldung: hybrid hält fest, sonst Dovecot-Wartezeit
		switch cmd {
		case "":
			continue
		case "CAPA":
			reply = "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nUSER\r\nSASL PLAIN LOGIN\r\n.\r\n"
		case "USER":
			user, reply = arg, "+OK\r\n"
		case "PASS":
			if user == "" {
				reply = "-ERR No username given.\r\n"
				break
			}
			mailLogin(s, user, arg, "user", nil)
			user, login = "", true
		case "APOP": // APOP name digest: MD5 über Zeitstempel und Passwort, nur der Hash kommt an
			name, digest, _ := strings.Cut(arg, " ")
			mailLogin(s, name, "", "apop", map[string]any{"password_hashed": true, "response": pr(digest, 64)})
			login = true
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			mech = strings.ToUpper(mech)
			switch mech {
			case "":
				reply = "+OK\r\nPLAIN\r\nLOGIN\r\n.\r\n"
			case "PLAIN", "LOGIN":
				u, p, ok, alive := mailSASL(s, read, mech, initial, "+ ")
				if !alive {
					return
				}
				if !ok {
					reply = "-ERR Authentication aborted.\r\n" // "*" oder leere Antwort
					break
				}
				mailLogin(s, u, p, strings.ToLower(mech), nil)
				login = true
			default:
				s.Command(pr(line, 512), nil)
				reply = "-ERR Unsupported authentication mechanism.\r\n"
			}
		case "STLS":
			s.Command(pr(line, 512), nil)
			reply = "-ERR TLS support isn't enabled.\r\n"
		case "NOOP":
			reply = "+OK\r\n"
		case "QUIT":
			s.WriteString("+OK Logging out\r\n")
			return
		default:
			s.Command(pr(line, 512), nil)
			if bad++; bad >= mailMaxBad {
				s.WriteString("-ERR Too many bad commands.\r\n")
				return
			}
		}
		if login {
			if s.Mode == "hybrid" {
				mailHold(s, "-ERR ")
				return
			}
			if mailFail(s, "-ERR [AUTH] Authentication failed.\r\n") != nil {
				return
			}
			continue
		}
		if s.WriteString(reply) != nil {
			return
		}
	}
}

// pop3Split: Befehl (groß) und Argument einer POP3-Zeile.
func pop3Split(line string) (string, string) {
	cmd, arg, _ := strings.Cut(strings.TrimSpace(line), " ")
	return strings.ToUpper(cmd), strings.TrimSpace(arg)
}

// mailSASL führt AUTH PLAIN bzw. LOGIN (base64) durch; cont ist die Fortsetzungsanfrage
// ("+ " bei POP3 und IMAP). ok=false bei Abbruch durch den Client ("*"), alive=false,
// wenn die Verbindung endet.
func mailSASL(s *Session, read func() (string, bool), mech, initial, cont string) (user, pass string, ok, alive bool) {
	ask := func(challenge string) (string, bool, bool) {
		if s.WriteString(cont+challenge+"\r\n") != nil {
			return "", false, false
		}
		line, alive := read()
		if !alive {
			return "", false, false
		}
		line = strings.TrimSpace(line)
		return line, line != "*", true
	}
	switch mech {
	case "PLAIN":
		if initial == "" || initial == "=" {
			if initial, ok, alive = ask(""); !ok {
				return "", "", false, alive
			}
		}
		user, pass = smtpPlain(initial)
		return user, pass, true, true
	default: // LOGIN
		if initial == "" {
			if initial, ok, alive = ask("VXNlcm5hbWU6"); !ok { // "Username:"
				return "", "", false, alive
			}
		}
		user = b64(initial)
		p, ok, alive := ask("UGFzc3dvcmQ6") // "Password:"
		if !ok {
			return "", "", false, alive
		}
		return user, b64(p), true, true
	}
}

// ---------- IMAP ----------

const imapCaps = "IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ AUTH=PLAIN AUTH=LOGIN"

var (
	errIMAPSyntax = errors.New("IMAP-Syntaxfehler")
	errIMAPLimit  = errors.New("IMAP-Grenze überschritten")
)

func handleIMAP(s *Session) {
	if s.Mode == "tarpit" {
		s.Tarpit([]byte("* OK "), func() []byte { return []byte(randWord(1, 3)) })
		return
	}
	if s.WriteString("* OK [CAPABILITY "+imapCaps+"] "+dovecotName(s.m.prof())+" ready.\r\n") != nil {
		return
	}
	br := bufio.NewReaderSize(s.Conn, 4096)
	read := func() (string, bool) {
		s.ReadDeadline(60 * time.Second)
		line, err := readLine(br, mailMaxLine)
		return line, err == nil
	}
	bad := 0
	for i := 0; i < mailMaxCommands; i++ {
		s.ReadDeadline(60 * time.Second)
		if kind, _ := s.sniffForeign(br, true); kind != "" {
			if kind != "tls" {
				s.WriteString("* BAD Error in IMAP command received by server.\r\n")
			}
			return
		}
		line, ok := read()
		if !ok {
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		tag, rest, _ := strings.Cut(line, " ")
		cmd, args, _ := strings.Cut(rest, " ")
		cmd = strings.ToUpper(cmd)
		if !imapTagOK(tag) || cmd == "" {
			s.Command(pr(line, 512), nil)
			if bad++; bad >= mailMaxBad {
				s.WriteString("* BYE Too many invalid IMAP commands.\r\n")
				return
			}
			if s.WriteString("* BAD Error in IMAP command received by server.\r\n") != nil {
				return
			}
			continue
		}
		reply := tag + " BAD Error in IMAP command received by server.\r\n"
		login := false
		switch cmd {
		case "CAPABILITY":
			reply = "* CAPABILITY " + imapCaps + "\r\n" + tag + " OK Pre-login capabilities listed, post-login capabilities have more.\r\n"
		case "NOOP":
			reply = tag + " OK NOOP completed.\r\n"
		case "LOGOUT":
			s.WriteString("* BYE Logging out\r\n" + tag + " OK Logout completed.\r\n")
			return
		case "ID": // Kennung des Clients, z. B. ("name" "Thunderbird")
			s.Command(pr(line, 512), nil)
			reply = "* ID (\"name\" \"Dovecot\")\r\n" + tag + " OK ID completed.\r\n"
		case "STARTTLS":
			s.Command(pr(line, 512), nil)
			reply = tag + " BAD TLS support isn't enabled.\r\n"
		case "LOGIN":
			list, err := imapCollect(br, args, func() error {
				s.ReadDeadline(60 * time.Second)
				return s.WriteString("+ OK\r\n")
			}, func() (string, error) {
				s.ReadDeadline(60 * time.Second)
				return readLine(br, mailMaxLine)
			})
			switch {
			case err == errIMAPLimit:
				s.WriteString(tag + " BAD Error in IMAP command LOGIN: Too long argument.\r\n")
				return // mit LITERAL+ kämen die Daten trotzdem: Verbindung beenden
			case err == errIMAPSyntax || err == nil && len(list) != 2:
				reply = tag + " BAD Error in IMAP command LOGIN: Invalid arguments.\r\n"
			case err != nil:
				return
			default:
				mailLogin(s, list[0], list[1], "login", nil)
				login = true
			}
		case "AUTHENTICATE":
			mech, initial, _ := strings.Cut(strings.TrimSpace(args), " ")
			mech = strings.ToUpper(mech)
			if mech != "PLAIN" && mech != "LOGIN" {
				s.Command(pr(line, 512), nil)
				reply = tag + " NO Unsupported authentication mechanism.\r\n"
				break
			}
			u, p, ok, alive := mailSASL(s, read, mech, initial, "+ ")
			if !alive {
				return
			}
			if !ok {
				reply = tag + " BAD Authentication aborted by client.\r\n"
				break
			}
			mailLogin(s, u, p, strings.ToLower(mech), nil)
			login = true
		default:
			s.Command(pr(line, 512), nil)
			if bad++; bad >= mailMaxBad {
				s.WriteString("* BYE Too many invalid IMAP commands.\r\n")
				return
			}
		}
		if login {
			if s.Mode == "hybrid" {
				mailHold(s, "* OK ")
				return
			}
			if mailFail(s, tag+" NO [AUTHENTICATIONFAILED] Authentication failed.\r\n") != nil {
				return
			}
			continue
		}
		if s.WriteString(reply) != nil {
			return
		}
	}
}

// imapTagOK: Tag aus druckbaren ASCII-Zeichen ohne IMAP-Sonderzeichen (wie Dovecot).
func imapTagOK(tag string) bool {
	if tag == "" || len(tag) > 64 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`(){%*"\+]`, c) >= 0 {
			return false
		}
	}
	return true
}

// imapCollect liest die Argumente eines Befehls samt Literalen {n} bzw. {n+}. Bei einem
// synchronisierenden Literal ruft es cont auf (Antwort "+ OK"); next liest die Zeile, die
// nach den Literal-Daten folgt. Höchstens imapMaxLiterals Literale je imapMaxLiteral Bytes.
func imapCollect(br *bufio.Reader, line string, cont func() error, next func() (string, error)) ([]string, error) {
	var all []string
	for k := 0; ; k++ {
		args, lit, plus, err := imapParse(line)
		if err != nil {
			return nil, err
		}
		all = append(all, args...)
		if len(all) > imapMaxArgs {
			return nil, errIMAPLimit
		}
		if lit < 0 {
			return all, nil
		}
		if lit > imapMaxLiteral || k >= imapMaxLiterals {
			return nil, errIMAPLimit
		}
		if !plus {
			if err := cont(); err != nil {
				return nil, err
			}
		}
		data, err := readN(br, lit)
		if err != nil {
			return nil, err
		}
		all = append(all, string(data))
		if line, err = next(); err != nil {
			return nil, err
		}
	}
}

// imapParse zerlegt eine Zeile in Argumente (Atome und Strings in Anführungszeichen).
// Endet sie mit einem Literal {n} oder {n+}, liefert es n (sonst -1) und ob es nicht
// synchronisierend ist (LITERAL+).
func imapParse(line string) (args []string, lit int, plus bool, err error) {
	lit = -1
	i := 0
	for i < len(line) {
		switch c := line[i]; {
		case c == ' ':
			i++
		case c == '"':
			var sb strings.Builder
			i++
			for {
				if i >= len(line) {
					return nil, -1, false, errIMAPSyntax
				}
				c := line[i]
				if c == '\\' && i+1 < len(line) {
					sb.WriteByte(line[i+1])
					i += 2
					continue
				}
				i++
				if c == '"' {
					break
				}
				sb.WriteByte(c)
			}
			args = append(args, sb.String())
		case c == '{':
			end := strings.IndexByte(line[i:], '}')
			if end < 0 || i+end != len(line)-1 { // ein Literal steht immer am Zeilenende
				return nil, -1, false, errIMAPSyntax
			}
			num := line[i+1 : i+end]
			if plus = strings.HasSuffix(num, "+"); plus {
				num = num[:len(num)-1]
			}
			if num == "" || len(num) > 9 || strings.Trim(num, "0123456789") != "" {
				return nil, -1, false, errIMAPSyntax
			}
			lit, _ = strconv.Atoi(num)
			return args, lit, plus, nil
		default:
			end := strings.IndexByte(line[i:], ' ')
			if end < 0 {
				end = len(line) - i
			}
			args = append(args, line[i:i+end])
			i += end
		}
		if len(args) > imapMaxArgs {
			return nil, -1, false, errIMAPLimit
		}
	}
	return args, -1, false, nil
}
