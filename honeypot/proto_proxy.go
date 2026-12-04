package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------- Offener Proxy ----------------
//
// Gibt sich als offener Proxy aus: HTTP-Proxy (CONNECT host:port und absolute URIs wie
// "GET http://…") sowie SOCKS4, SOCKS4a und SOCKS5 (ohne Anmeldung oder mit Benutzername
// und Passwort nach RFC 1929). Welches Protokoll gesprochen wird, zeigt das erste Byte.
//
// Es wird NIE weitergeleitet und NIE eine ausgehende Verbindung geöffnet. Der Honeypot
// meldet Erfolg, liest die ersten Bytes des Verkehrs, der durch den Tunnel sollte
// (höchstens proxyTunnelMax, mit Frist), und legt auf. So zeigt sich, wofür Angreifer
// offene Proxys suchen: Ziel (Host, Port), Zugangsdaten und der Anfang des Verkehrs –
// bei TLS das ClientHello samt SNI.
//
// Ereignisse: "request" (Ziel; data.proxy = Protokoll), "login" (SOCKS5-Anmeldung,
// Proxy-Authorization), "payload" bzw. "tls" mit tunnel=true (Anfang des Tunnelverkehrs).

const (
	proxyTunnelMax   = tlsHelloMax // so viel Tunnelverkehr wird höchstens gelesen
	proxySOCKSMax    = 1024        // Budget für Begrüßung, Anmeldung und Anfrage bei SOCKS
	proxyCStringMax  = 256         // Benutzerkennung bzw. Hostname bei SOCKS4/4a
	proxyFirstWait   = 30 * time.Second
	proxyTunnelWait  = 10 * time.Second // auf den ersten Tunnelverkehr warten
	proxyTunnelMore  = time.Second      // danach nur noch kurz auf weitere Stücke
	proxyHTTPBodyMax = 2048
)

var errProxySyntax = errors.New("ungültige Proxy-Anfrage")

// proxyTarget ist das Ziel, zu dem der Angreifer verbunden werden will.
type proxyTarget struct {
	proto string // http, socks4, socks4a, socks5
	cmd   string // CONNECT, BIND, UDP, bzw. HTTP-Methode
	host  string
	port  int
	user  string // SOCKS4-Benutzerkennung
}

func (t proxyTarget) addr() string { return net.JoinHostPort(t.host, strconv.Itoa(t.port)) }

// event: Grunddaten des Ereignisses "request" für ein Proxy-Ziel.
func (t proxyTarget) event() map[string]any {
	d := map[string]any{
		"proxy":  t.proto,
		"method": pr(t.cmd, 16),
		"host":   pr(t.host, budgetShort),
		"port":   t.port,
		"path":   pr(t.addr(), budgetPath),
	}
	if t.user != "" {
		d["user"] = pr(t.user, budgetShort)
	}
	return d
}

// proxyHold hält die Verbindung fest (Modus hybrid): bei HTTP mit Kopfzeilen, bei SOCKS
// mit zufälligen Bytes.
func proxyHold(s *Session, web bool) {
	if web {
		httpTarpit(s)
		return
	}
	s.Tarpit(nil, func() []byte { return []byte{byte(rand.IntN(256))} })
}

func handleProxy(s *Session) {
	if s.Mode == "tarpit" { // Clients sprechen zuerst; festhalten wie ein zäher HTTP-Proxy
		httpTarpit(s)
		return
	}
	cr := &capReader{r: s.Conn, n: maxHTTPHeader}
	br := bufio.NewReaderSize(cr, 4096)
	s.ReadDeadline(proxyFirstWait)
	b, err := br.Peek(1)
	if err != nil {
		return
	}
	switch {
	case b[0] == 0x05:
		cr.n = proxySOCKSMax
		proxySOCKS5(s, br, cr)
	case b[0] == 0x04:
		cr.n = proxySOCKSMax
		proxySOCKS4(s, br, cr)
	case b[0] == 0x16:
		s.sniffTLS(br) // TLS direkt am Proxy-Port: Scanner, kein Proxy-Client
	case binaryStart(b[0]):
		s.recordForeign(br, "binary")
	default:
		proxyHTTP(s, br, cr)
	}
}

// ---------- SOCKS5 ----------

func proxySOCKS5(s *Session, br *bufio.Reader, cr *capReader) {
	methods, err := socks5Greeting(br)
	if err != nil {
		return
	}
	// Bietet der Client Benutzername/Passwort an, wählt der Proxy das (so werden die
	// Zugangsdaten sichtbar), sonst ohne Anmeldung. Anderes (GSSAPI …) wird abgelehnt.
	method := byte(0xff)
	switch {
	case bytes.IndexByte(methods, 0x02) >= 0:
		method = 0x02
	case bytes.IndexByte(methods, 0x00) >= 0:
		method = 0x00
	}
	if s.Write([]byte{0x05, method}) != nil || method == 0xff {
		return
	}
	if method == 0x02 {
		s.ReadDeadline(proxyFirstWait)
		user, pass, err := socks5Auth(br)
		if err != nil {
			return
		}
		s.Login(user, pass, map[string]any{"accepted": true, "proxy": "socks5"})
		if s.Write([]byte{0x01, 0x00}) != nil {
			return
		}
	}
	s.ReadDeadline(proxyFirstWait)
	t, err := socks5Request(br)
	if err != nil {
		return
	}
	s.Emit(Event{Type: "request", Data: t.event()})
	if t.cmd != "CONNECT" { // BIND und UDP ASSOCIATE: "Command not supported"
		s.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if s.Mode == "hybrid" {
		proxyHold(s, false)
		return
	}
	// Erfolg; gebundene Adresse 0.0.0.0:0 (verrät keine interne Adresse, Clients ignorieren sie)
	if s.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) != nil {
		return
	}
	proxyTunnel(s, br, cr, t)
}

// socks5Greeting liest VER NMETHODS METHODS und liefert die angebotenen Methoden.
func socks5Greeting(br *bufio.Reader) ([]byte, error) {
	h := make([]byte, 2)
	if _, err := io.ReadFull(br, h); err != nil {
		return nil, err
	}
	if h[0] != 0x05 || h[1] == 0 {
		return nil, errProxySyntax
	}
	return readN(br, int(h[1]))
}

// socks5Auth liest die Anmeldung nach RFC 1929: VER(1) ULEN UNAME PLEN PASSWD.
func socks5Auth(br *bufio.Reader) (string, string, error) {
	v, err := br.ReadByte()
	if err != nil {
		return "", "", err
	}
	if v != 0x01 {
		return "", "", errProxySyntax
	}
	user, err := readPString(br)
	if err != nil {
		return "", "", err
	}
	pass, err := readPString(br)
	return user, pass, err
}

// readPString: ein Längenbyte, dann so viele Bytes (höchstens 255).
func readPString(br *bufio.Reader) (string, error) {
	n, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	b, err := readN(br, int(n))
	return string(b), err
}

// socks5Request liest VER CMD RSV ATYP DST.ADDR DST.PORT.
func socks5Request(br *bufio.Reader) (proxyTarget, error) {
	t := proxyTarget{proto: "socks5"}
	h := make([]byte, 4)
	if _, err := io.ReadFull(br, h); err != nil {
		return t, err
	}
	if h[0] != 0x05 {
		return t, errProxySyntax
	}
	switch h[1] {
	case 1:
		t.cmd = "CONNECT"
	case 2:
		t.cmd = "BIND"
	case 3:
		t.cmd = "UDP"
	default:
		t.cmd = "0x" + hex.EncodeToString(h[1:2])
	}
	switch h[3] {
	case 1, 4: // IPv4, IPv6
		n := 4
		if h[3] == 4 {
			n = 16
		}
		ip, err := readN(br, n)
		if err != nil {
			return t, err
		}
		t.host = net.IP(ip).String()
	case 3: // Domainname
		name, err := readPString(br)
		if err != nil {
			return t, err
		}
		t.host = name
	default:
		return t, errProxySyntax
	}
	p, err := readN(br, 2)
	if err != nil {
		return t, err
	}
	t.port = int(binary.BigEndian.Uint16(p))
	return t, nil
}

// ---------- SOCKS4 / SOCKS4a ----------

func proxySOCKS4(s *Session, br *bufio.Reader, cr *capReader) {
	t, err := socks4Request(br)
	if err != nil {
		return
	}
	s.Emit(Event{Type: "request", Data: t.event()})
	if t.cmd != "CONNECT" {
		s.Write([]byte{0x00, 0x5b, 0, 0, 0, 0, 0, 0}) // 0x5B: abgelehnt
		return
	}
	if s.Mode == "hybrid" {
		proxyHold(s, false)
		return
	}
	if s.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0}) != nil { // 0x5A: gewährt
		return
	}
	proxyTunnel(s, br, cr, t)
}

// socks4Request liest VER CMD DSTPORT DSTIP USERID\0 [HOST\0] (SOCKS4a: DSTIP 0.0.0.x).
func socks4Request(br *bufio.Reader) (proxyTarget, error) {
	t := proxyTarget{proto: "socks4"}
	h := make([]byte, 8)
	if _, err := io.ReadFull(br, h); err != nil {
		return t, err
	}
	if h[0] != 0x04 {
		return t, errProxySyntax
	}
	switch h[1] {
	case 1:
		t.cmd = "CONNECT"
	case 2:
		t.cmd = "BIND"
	default:
		t.cmd = "0x" + hex.EncodeToString(h[1:2])
	}
	t.port = int(binary.BigEndian.Uint16(h[2:4]))
	t.host = net.IP(h[4:8]).String()
	var err error
	if t.user, err = readCString(br, proxyCStringMax); err != nil {
		return t, err
	}
	if h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] != 0 { // SOCKS4a: Hostname folgt
		t.proto = "socks4a"
		if t.host, err = readCString(br, proxyCStringMax); err != nil {
			return t, err
		}
	}
	return t, nil
}

// readCString liest bis zum Nullbyte (höchstens max Bytes davor).
func readCString(br *bufio.Reader, max int) (string, error) {
	var b []byte
	for {
		c, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if c == 0 {
			return string(b), nil
		}
		if len(b) >= max {
			return "", errProxySyntax
		}
		b = append(b, c)
	}
}

// ---------- HTTP-Proxy ----------

// proxyServer: Kennung des HTTP-Proxys passend zum Geräteprofil (Squid der Distribution).
func proxyServer(p deviceProfile) string {
	switch {
	case strings.HasPrefix(p.OSName, "Ubuntu 24"):
		return "squid/6.13"
	case strings.HasPrefix(p.OSName, "Ubuntu"):
		return "squid/5.9"
	case strings.Contains(p.OSName, "bullseye"):
		return "squid/4.13"
	case strings.Contains(p.OSName, "Debian"):
		return "squid/5.7"
	}
	return "tinyproxy/1.11.1" // Router, Kamera: kleiner Proxy statt Squid
}

func proxyHTTP(s *Session, br *bufio.Reader, cr *capReader) {
	server := proxyServer(s.m.prof())
	order := headerOrder(br)
	req, err := http.ReadRequest(br)
	if err != nil {
		if err != io.EOF && !errors.Is(err, io.ErrUnexpectedEOF) && !isTimeout(err) {
			if n := br.Buffered(); n > 0 {
				b, _ := br.Peek(min(n, 4096))
				s.Emit(Event{Type: "payload", Data: map[string]any{"text": printable(b, budgetText), "bytes": n}})
			}
			proxyError(s, server, 400, "ERR_INVALID_REQ")
		}
		return
	}
	cr.n = proxyHTTPBodyMax + 1
	body, _ := io.ReadAll(io.LimitReader(req.Body, proxyHTTPBodyMax))

	t := proxyTarget{proto: "http", cmd: req.Method}
	connect := req.Method == "CONNECT"
	hostport := req.Host
	if !connect {
		hostport = req.URL.Host
	}
	h, p, err := net.SplitHostPort(hostport)
	if err != nil { // ohne Port
		h, p = hostport, "80"
		if strings.EqualFold(req.URL.Scheme, "https") {
			p = "443"
		}
	}
	t.host = h
	t.port, _ = strconv.Atoi(p)

	info := t.event()
	if !connect {
		info["path"] = pr(req.URL.String(), budgetPath)
	}
	info["user_agent"] = pr(req.UserAgent(), budgetShort)
	info["version"] = pr(req.Proto, 16)
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var hdr strings.Builder
	for _, k := range keys {
		hdr.WriteString(k + ": " + strings.Join(req.Header[k], ", ") + "\n")
	}
	info["headers"] = pr(strings.TrimSuffix(hdr.String(), "\n"), httpBudgetHdr)
	if order != "" {
		info["header_order"] = order
	}
	if len(body) > 0 {
		info["body"] = printable(body, httpBudgetBdy)
	}
	if req.ContentLength > proxyHTTPBodyMax || len(body) >= proxyHTTPBodyMax {
		info["body_truncated"] = true
	}
	if !connect && req.URL.Host == "" {
		// keine Proxy-Anfrage, sondern ein gewöhnlicher Web-Scanner: wie Squid ablehnen
		delete(info, "proxy")
		info["path"] = pr(req.URL.RequestURI(), budgetPath)
		info["host"] = pr(req.Host, budgetShort)
		delete(info, "port")
		s.Emit(Event{Type: "request", Data: info})
		proxyError(s, server, 400, "ERR_INVALID_URL")
		return
	}
	s.Emit(Event{Type: "request", Data: info})

	if user, pass, ok := proxyBasic(req.Header.Get("Proxy-Authorization")); ok {
		s.Login(user, pass, map[string]any{"accepted": true, "proxy": "http"})
	}
	if s.Mode == "hybrid" {
		proxyHold(s, true)
		return
	}
	if !connect {
		// Die Anfrage selbst ist der Verkehr; Antwort: leere Seite, als käme sie vom Ziel.
		s.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n" +
			"Via: 1.1 " + s.m.Hostname() + " (" + server + ")\r\n\r\n")
		return
	}
	if s.WriteString("HTTP/1.1 200 Connection established\r\n\r\n") != nil {
		return
	}
	proxyTunnel(s, br, cr, t)
}

// proxyBasic: Benutzername und Passwort aus "Proxy-Authorization: Basic …".
func proxyBasic(v string) (string, string, bool) {
	scheme, cred, ok := strings.Cut(strings.TrimSpace(v), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return "", "", false
	}
	user, pass, ok := strings.Cut(string(b), ":")
	return user, pass, ok
}

// proxyError antwortet mit einer kurzen Fehlerseite wie Squid und schließt.
func proxyError(s *Session, server string, code int, squidErr string) {
	body := "<html><head><title>ERROR: The requested URL could not be retrieved</title></head><body>" +
		"<h1>ERROR</h1><h2>The requested URL could not be retrieved</h2></body></html>\n"
	head := "HTTP/1.1 " + strconv.Itoa(code) + " " + http.StatusText(code) + "\r\nServer: " + server +
		"\r\nMime-Version: 1.0\r\nDate: " + time.Now().UTC().Format(http.TimeFormat) +
		"\r\nContent-Type: text/html;charset=utf-8\r\nContent-Length: " + strconv.Itoa(len(body))
	if strings.HasPrefix(server, "squid") {
		head += "\r\nX-Squid-Error: " + squidErr + " 0"
	}
	s.WriteString(head + "\r\nConnection: close\r\n\r\n" + body)
}

// ---------- Tunnel ----------

// proxyTunnel liest den Anfang des getunnelten Verkehrs und meldet ihn: TLS als "tls"
// (ClientHello als Hex, SNI), sonst als "payload". Danach legt der Aufrufer auf.
func proxyTunnel(s *Session, br *bufio.Reader, cr *capReader, t proxyTarget) {
	cr.n = proxyTunnelMax
	data := readTunnel(s, br, proxyTunnelMax)
	if len(data) == 0 {
		return
	}
	target := pr(t.addr(), budgetShort)
	if data[0] == 0x16 && len(data) >= 5 && data[1] == 3 {
		ev := map[string]any{"tunnel": true, "target": target, "client_hello": hex.EncodeToString(data), "bytes": len(data)}
		if sni := tlsSNI(data); sni != "" {
			ev["sni"] = pr(sni, budgetShort)
		}
		if n := 5 + (int(data[3])<<8 | int(data[4])); n > len(data) {
			ev["truncated"] = true
		}
		s.Emit(Event{Type: "tls", Data: ev})
		return
	}
	ev := map[string]any{"tunnel": true, "target": target, "text": printable(data, budgetText), "bytes": len(data)}
	if len(data) >= proxyTunnelMax {
		ev["truncated"] = true
	}
	s.Emit(Event{Type: "payload", Data: ev})
}

// readTunnel liest höchstens max Bytes: auf das erste Stück wird proxyTunnelWait
// gewartet, auf weitere nur proxyTunnelMore. Ein vollständiger TLS-Record oder ein
// vollständiger HTTP-Kopf beendet das Lesen sofort.
func readTunnel(s *Session, br *bufio.Reader, max int) []byte {
	data := make([]byte, 0, 1024)
	tmp := make([]byte, 1024)
	s.ReadDeadline(proxyTunnelWait)
	for len(data) < max {
		n, err := br.Read(tmp[:min(len(tmp), max-len(data))])
		data = append(data, tmp[:n]...)
		if err != nil || tunnelComplete(data) {
			break
		}
		s.ReadDeadline(proxyTunnelMore)
	}
	return data
}

// tunnelComplete: data enthält schon einen ganzen TLS-Record bzw. HTTP-Kopf.
func tunnelComplete(data []byte) bool {
	if len(data) >= 5 && data[0] == 0x16 {
		return len(data) >= 5+(int(data[3])<<8|int(data[4]))
	}
	return bytes.Contains(data, []byte("\r\n\r\n"))
}

// tlsSNI liest den Servernamen (Erweiterung server_name) aus einem TLS-ClientHello
// (ab dem Record-Kopf). Leer, wenn keiner da ist oder die Daten nicht reichen.
func tlsSNI(rec []byte) string {
	if len(rec) < 5 || rec[0] != 0x16 {
		return ""
	}
	b := rec[5:]
	if len(b) < 4 || b[0] != 0x01 { // Handshake-Typ ClientHello
		return ""
	}
	b = b[4:]
	if len(b) < 34 { // Version (2) und Random (32)
		return ""
	}
	b = b[34:]
	skip := func(lenBytes int) bool { // Feld mit vorangestellter Länge überspringen
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(b[i])
		}
		if len(b) < lenBytes+n {
			return false
		}
		b = b[lenBytes+n:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) { // Session-ID, Cipher-Suites, Kompression
		return ""
	}
	if len(b) < 2 {
		return ""
	}
	ext := b[2:min(len(b), 2+int(binary.BigEndian.Uint16(b)))]
	for len(ext) >= 4 {
		typ, n := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+n {
			return ""
		}
		body := ext[4 : 4+n]
		ext = ext[4+n:]
		if typ != 0 { // nicht server_name
			continue
		}
		if len(body) < 2 {
			return ""
		}
		list := body[2:min(len(body), 2+int(binary.BigEndian.Uint16(body)))]
		for len(list) >= 3 {
			kind, l := list[0], int(binary.BigEndian.Uint16(list[1:]))
			if len(list) < 3+l {
				return ""
			}
			if kind == 0 { // host_name
				return string(list[3 : 3+l])
			}
			list = list[3+l:]
		}
		return ""
	}
	return ""
}
