package main

// Benachrichtigungen per E-Mail über einen SMTP-Server des Betreibers (notify.go). Verschlüsselt mit STARTTLS
// (587) oder TLS (465); unverschlüsselt nur auf ausdrückliche Wahl und dann ohne Anmeldung, damit das Passwort
// nie im Klartext durchs Netz geht. Zertifikate werden geprüft. Betreff und Text enthalten Angreiferdaten:
// Kopfzeilen werden kodiert (keine Zeilenumbrüche möglich), der Text ist reiner Text in base64.

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"slices"
	"strings"
	"time"
)

const mailTimeout = 30 * time.Second

func (c *NotifyConfig) validateMail() error {
	c.EmailTo, c.EmailFrom, c.EmailHost, c.EmailUser = strings.TrimSpace(c.EmailTo), strings.TrimSpace(c.EmailFrom), strings.TrimSpace(c.EmailHost), strings.TrimSpace(c.EmailUser)
	if c.EmailTLS == "" {
		c.EmailTLS = "starttls"
	}
	if c.EmailTo == "" {
		return nil
	}
	to, err := mail.ParseAddressList(c.EmailTo)
	if err != nil || len(to) > 10 || len(c.EmailTo) > 500 {
		return errors.New("E-Mail-Empfänger: bitte eine oder mehrere Adressen, mit Komma getrennt (höchstens 10)")
	}
	if c.EmailFrom == "" {
		c.EmailFrom = to[0].Address
	}
	if _, err := mail.ParseAddress(c.EmailFrom); err != nil || len(c.EmailFrom) > 200 {
		return errors.New("E-Mail-Absender: bitte eine gültige Adresse angeben")
	}
	if c.EmailTLS != "starttls" && c.EmailTLS != "tls" && c.EmailTLS != "none" {
		return errors.New("E-Mail-Verschlüsselung: STARTTLS, TLS oder keine")
	}
	if c.EmailHost == "" || len(c.EmailHost) > 260 || strings.ContainsAny(c.EmailHost, " /\\@\r\n") {
		return errors.New("SMTP-Server: bitte einen Namen angeben, auf Wunsch mit Port, z. B. smtp.example.de:587")
	}
	if _, _, err := net.SplitHostPort(c.mailAddr()); err != nil {
		return errors.New("SMTP-Server: bitte einen Namen angeben, auf Wunsch mit Port, z. B. smtp.example.de:587")
	}
	if len(c.EmailUser) > 200 || strings.ContainsAny(c.EmailUser, "\r\n") {
		return errors.New("Eingabe zu lang")
	}
	if c.EmailTLS == "none" && c.EmailUser != "" {
		return errors.New("Ohne Verschlüsselung ist keine Anmeldung am SMTP-Server möglich, sonst ginge das Passwort im Klartext durchs Netz.")
	}
	return nil
}

// mailAddr: Server mit Port; ohne Angabe der übliche Port der gewählten Verschlüsselung.
func (c NotifyConfig) mailAddr() string {
	if _, _, err := net.SplitHostPort(c.EmailHost); err == nil {
		return c.EmailHost
	}
	port := map[string]string{"tls": "465", "none": "25"}[c.EmailTLS]
	if port == "" {
		port = "587"
	}
	return net.JoinHostPort(strings.Trim(c.EmailHost, "[]"), port)
}

func mailMessage(from string, to []*mail.Address, nt notice) []byte {
	var rcpt []string
	for _, a := range to {
		rcpt = append(rcpt, a.String())
	}
	id := make([]byte, 12)
	rand.Read(id)
	var b strings.Builder
	head := func(k, v string) {
		b.WriteString(k + ": " + strings.NewReplacer("\r", " ", "\n", " ").Replace(v) + "\r\n")
	}
	head("From", (&mail.Address{Name: "Hivornet", Address: from}).String())
	head("To", strings.Join(rcpt, ", "))
	head("Subject", mime.BEncoding.Encode("utf-8", clip(strings.Join(strings.Fields("Hivornet: "+nt.Title), " "), 180)))
	head("Date", time.Now().Format(time.RFC1123Z))
	head("Message-ID", "<"+hex.EncodeToString(id)+"@hivornet.invalid>")
	head("Auto-Submitted", "auto-generated")
	head("MIME-Version", "1.0")
	head("Content-Type", "text/plain; charset=utf-8")
	head("Content-Transfer-Encoding", "base64")
	b.WriteString("\r\n")
	body := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(nt.Title+"\n\n"+nt.Text+"\n", "\n", "\r\n")))
	for len(body) > 76 {
		b.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	b.WriteString(body + "\r\n")
	return []byte(b.String())
}

// sendMail verschickt eine Meldung. roots ist nur für Tests gesetzt.
func sendMail(c NotifyConfig, nt notice, roots *x509.CertPool) error {
	to, err := mail.ParseAddressList(c.EmailTo)
	if err != nil {
		return errors.New("Empfänger ungültig")
	}
	from, err := mail.ParseAddress(c.EmailFrom)
	if err != nil {
		return errors.New("Absender ungültig")
	}
	addr := c.mailAddr()
	host, _, _ := net.SplitHostPort(addr)
	tc := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).Dial("tcp", addr)
	if err != nil {
		return errors.New("SMTP-Server nicht erreichbar")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(mailTimeout))
	if c.EmailTLS == "tls" {
		conn = tls.Client(conn, tc)
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return mailError(N("Verbindung"), err)
	}
	defer cl.Close()
	if c.EmailTLS != "tls" && c.EmailTLS != "none" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("Der SMTP-Server bietet kein STARTTLS an. Nimm TLS (meist Port 465).")
		}
		if err := cl.StartTLS(tc); err != nil {
			return mailError(N("STARTTLS"), err)
		}
	}
	if c.EmailUser != "" && c.EmailTLS != "none" {
		if err := cl.Auth(mailAuth(cl, c.EmailUser, c.EmailPassword, host)); err != nil {
			return mailError(N("Anmeldung"), err)
		}
	}
	if err := cl.Mail(from.Address); err != nil {
		return mailError(N("Absender"), err)
	}
	for _, a := range to {
		if err := cl.Rcpt(a.Address); err != nil {
			return mailError(N("Empfänger"), err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return mailError(N("Senden"), err)
	}
	if _, err := io.Copy(w, strings.NewReader(string(mailMessage(from.Address, to, nt)))); err != nil {
		return mailError(N("Senden"), err)
	}
	if err := w.Close(); err != nil {
		return mailError(N("Senden"), err)
	}
	cl.Quit()
	return nil
}

func mailError(step string, err error) error {
	return fmt.Errorf("%s: %s", step, clip(strings.Join(strings.Fields(err.Error()), " "), 200))
}

// mailAuth: PLAIN, sonst LOGIN; manche Anbieter bieten nur das alte Verfahren an. Beide schicken das
// Passwort lesbar, deshalb kommt der Aufruf nur nach TLS oder STARTTLS (sendMail).
func mailAuth(cl *smtp.Client, user, pass, host string) smtp.Auth {
	_, mechs := cl.Extension("AUTH")
	list := strings.Fields(strings.ToUpper(mechs))
	if slices.Contains(list, "LOGIN") && !slices.Contains(list, "PLAIN") {
		return &loginAuth{user, pass, 0}
	}
	return smtp.PlainAuth("", user, pass, host)
}

type loginAuth struct {
	user, pass string
	step       int
}

func (a *loginAuth) Start(s *smtp.ServerInfo) (string, []byte, error) {
	if !s.TLS {
		return "", nil, errors.New("Anmeldung ohne Verschlüsselung abgelehnt")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.pass), nil
	}
	return nil, errors.New("unerwartete Rückfrage bei der Anmeldung")
}
