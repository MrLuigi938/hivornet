package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"image"
	"io"
	"log"
	"sync"
	"time"

	"hivornet/honeypot/vncdesk"
)

// ---------------- VNC: falscher Desktop ----------------
//
// Nach der (immer angenommenen) VNC-Anmeldung zeigt der Honeypot eine nachgebaute
// Oberfläche im Stil von Ubuntu (Paket vncdesk). Hinter ihr läuft nichts: Klicks
// öffnen und schließen nur gezeichnete Fenster, Eingaben im Terminal bekommen
// erfundene Antworten. Aufgezeichnet werden Klicks (Ereignis "click"), Zeilen im
// Terminal ("command") und eingefügter Text aus der Zwischenablage ("payload").
//
// Modus "desktop": Bildschirm in normaler Geschwindigkeit.
// Modus "desktop-tarpit": dieselbe Oberfläche, aber jede Änderung kommt nur in
// schmalen Streifen im Takt des Tarpits an; die Verbindung zählt als festgehalten.
//
// Schutz: nur bekannte Nachrichten fester Länge, Längenfelder mit Obergrenzen, strenge
// Prüfung des Pixelformats, Bandbreite je IP und insgesamt (gilt über Neuverbindungen
// hinweg), Grenzen für Klicks und Tasten pro Sekunde, Byte-Budget, Leerlauf-Ende und
// Obergrenzen gleichzeitiger Sitzungen insgesamt und je IP.

const (
	deskMaxSessions = 64  // gleichzeitig im schnellen Modus
	deskMaxTarpits  = 256 // gleichzeitig im Desktop-Tarpit
	deskMaxPerIP    = 4   // gleichzeitig je IP bzw. IPv6-/64, beide Modi zusammen
	deskIdle        = 5 * time.Minute
	deskBudget      = 48 << 20 // Bytes pro Sitzung
	deskMinGap      = 100 * time.Millisecond
	deskTick        = 200 * time.Millisecond
	deskIPRate      = 512 << 10 // Bytes/s je IP, über alle ihre Sitzungen
	deskIPBurst     = 2 << 20   // Startguthaben je IP: etwa ein ganzes Bild
	deskAllRate     = 2 << 20   // Bytes/s für alle Desktop-Sitzungen zusammen
	deskAllBurst    = 8 << 20
	deskStripRows   = 64 // Zeilen pro Rechteck im schnellen Modus
	deskTarpitRows  = 8  // Zeilen pro Update im Tarpit
	deskMinTarpitIv = 300 * time.Millisecond
	deskClickRate   = 20 // verarbeitete Klicks pro Sekunde (Rest wird verworfen)
	deskKeyRate     = 100
	deskMaxClicks   = 200     // aufgezeichnete Klicks pro Sitzung
	deskMaxPastes   = 20      // aufgezeichnete Zwischenablagen pro Sitzung
	deskCutKeep     = 1024    // so viel eingefügter Text wird aufgezeichnet
	deskCutMax      = 1 << 20 // längere Zwischenablagen beenden die Verbindung
	deskMaxIPs      = 8192    // gemerkte IPs, danach werden volle Einträge vergessen
)

// deskBucket ist ein Token-Bucket (Bytes, Klicks oder Tasten).
type deskBucket struct {
	tokens float64
	at     time.Time
}

func (b *deskBucket) refill(now time.Time, rate, burst float64) {
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*rate)
	}
	b.at = now
}

// take nimmt n Tokens, wenn genug da sind.
func (b *deskBucket) take(now time.Time, rate, burst, n float64) bool {
	b.refill(now, rate, burst)
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// deskLimiter begrenzt Sitzungen und Bandbreite aller Desktop-Sitzungen. Die Einträge
// je IP bleiben nach dem Trennen erhalten, bis ihr Guthaben wieder voll ist: Wer neu
// verbindet, bekommt also kein frisches Startguthaben.
type deskLimiter struct {
	mu         sync.Mutex
	all        deskBucket
	ip         map[string]*deskIP
	fast, slow int
	gen        int // erhöht reset; Freigaben aus einer älteren Generation zählen nicht
}

// reset leert alle Zähler und Guthaben (für Tests). Der Zeiger desk bleibt derselbe, damit
// noch laufende Sitzungen ihn ohne Datenwettlauf lesen.
func (l *deskLimiter) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all, l.ip, l.fast, l.slow = deskBucket{}, map[string]*deskIP{}, 0, 0
	l.gen++
}

type deskIP struct {
	b deskBucket
	n int // offene Sitzungen
}

var desk = &deskLimiter{ip: map[string]*deskIP{}}

func (l *deskLimiter) acquire(ip string, slow bool) (gen int, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := limitKey(ip)
	e := l.ip[k]
	if e == nil {
		if len(l.ip) >= deskMaxIPs {
			l.prune(time.Now())
		}
		if len(l.ip) >= deskMaxIPs {
			return 0, false
		}
		e = &deskIP{}
		l.ip[k] = e
	}
	if e.n >= deskMaxPerIP || slow && l.slow >= deskMaxTarpits || !slow && l.fast >= deskMaxSessions {
		return 0, false
	}
	e.n++
	if slow {
		l.slow++
	} else {
		l.fast++
	}
	return l.gen, true
}

func (l *deskLimiter) release(ip string, slow bool, gen int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if gen != l.gen {
		return
	}
	if e := l.ip[limitKey(ip)]; e != nil && e.n > 0 {
		e.n--
	}
	if slow {
		l.slow--
	} else {
		l.fast--
	}
}

// prune vergisst IPs ohne offene Sitzung, deren Guthaben ohnehin wieder voll wäre.
func (l *deskLimiter) prune(now time.Time) {
	for k, e := range l.ip {
		if e.n == 0 && (e.b.at.IsZero() || e.b.tokens+now.Sub(e.b.at).Seconds()*deskIPRate >= deskIPBurst) {
			delete(l.ip, k)
		}
	}
}

// take bucht n Bytes bei der IP und beim Gesamtguthaben, wenn beide reichen.
func (l *deskLimiter) take(ip string, n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.ip[limitKey(ip)]
	if e == nil {
		return false
	}
	now := time.Now()
	e.b.refill(now, deskIPRate, deskIPBurst)
	l.all.refill(now, deskAllRate, deskAllBurst)
	if e.b.tokens < float64(n) || l.all.tokens < float64(n) {
		return false
	}
	e.b.tokens -= float64(n)
	l.all.tokens -= float64(n)
	return true
}

// rfbMsg ist eine gelesene Client-Nachricht (RFC 6143, 7.5).
type rfbMsg struct {
	typ  byte
	pf   vncdesk.PixelFormat
	incr bool
	r    image.Rectangle
	key  uint32
	down bool
	mask byte
	x, y int
	text []byte
	n    int // volle Länge der Zwischenablage
}

// acquireDesktop belegt vor der Antwort auf die Anmeldung einen Platz. Ohne Platz
// (oder ohne Bilder) wird die Anmeldung abgelehnt; nur mit Platz gilt sie als
// angenommen. release gibt alles wieder frei.
func acquireDesktop(s *Session, slow bool) (l *deskLimiter, release func(), ok bool) {
	if vncdesk.Load() != nil {
		return nil, nil, false
	}
	s.ReadDeadline(20 * time.Second) // das erste Laden der Bilder kann auf dem Pi dauern
	l = desk
	gen, ok := l.acquire(s.SrcIP, slow)
	if !ok {
		return nil, nil, false
	}
	if !slow {
		return l, func() { l.release(s.SrcIP, false, gen) }, true
	}
	leave, ok := s.enterTarpit()
	if !ok {
		l.release(s.SrcIP, true, gen)
		return nil, nil, false
	}
	return l, func() { leave(); l.release(s.SrcIP, true, gen) }, true
}

// preloadDesktop lädt die Bilder im Hintergrund, sobald ein Desktop-Modus konfiguriert ist.
func preloadDesktop(c Config) {
	for _, l := range c.Listeners {
		if l.Enabled && desktopMode(l.Mode) {
			go func() {
				if err := vncdesk.Load(); err != nil {
					log.Printf("VNC-Desktop: Bilder nicht ladbar: %v", err)
				}
			}()
			return
		}
	}
}

// runDesktop übernimmt nach der angenommenen Anmeldung (Platz per acquireDesktop).
func runDesktop(s *Session, br *bufio.Reader, slow bool, l *deskLimiter) {
	if s.Write([]byte{0, 0, 0, 0}) != nil { // SecurityResult: OK
		return
	}
	if _, err := br.ReadByte(); err != nil { // ClientInit (geteilt ja/nein)
		return
	}
	host := s.m.Hostname()
	name := fmt.Sprintf("%s:1 (admin)", host)
	init := binary.BigEndian.AppendUint16(nil, vncdesk.W)
	init = binary.BigEndian.AppendUint16(init, vncdesk.H)
	init = append(init, vncdesk.DefaultFormat.Bytes()...)
	init = binary.BigEndian.AppendUint32(init, uint32(len(name)))
	init = append(init, name...)
	if s.Write(init) != nil {
		return
	}

	b := bait()
	d := vncdesk.New(vncdesk.Options{Host: host, BaitUser: b.User, BaitPass: b.Pass}, time.Now())
	msgs, done := make(chan rfbMsg, 32), make(chan struct{})
	go readRFB(s, br, msgs, done)
	defer s.Conn.Close() // beendet auch readRFB
	defer close(done)

	var (
		pf       = vncdesk.DefaultFormat
		pending  bool
		buttons  byte
		clicks   int
		pastes   int
		sent     int
		lastIn   = time.Now()
		lastSend time.Time
		until    time.Time
		clickB   deskBucket // Klicks und Tasten pro Sekunde (gegen Eingabefluten)
		keyB     deskBucket
	)
	if slow {
		until = s.tarpitUntil()
	}
	next := func() time.Duration {
		if !slow {
			return deskTick
		}
		return max(s.tarpitDelay(5), deskMinTarpitIv)
	}
	timer := time.NewTimer(next())
	defer timer.Stop()

	// send nimmt geänderte Streifen, solange Guthaben und Budget reichen, und schickt sie.
	// Was nicht passt, bleibt für später markiert.
	send := func(rows, maxRects int) bool {
		var rs []image.Rectangle
		for len(rs) < maxRects {
			r, ok := d.TakeDirty(rows)
			if !ok {
				break
			}
			n := r.Dx() * r.Dy() * pf.BytesPerPixel()
			if sent+n > deskBudget {
				return false // Budget der Sitzung verbraucht: Verbindung beenden
			}
			if !l.take(s.SrcIP, n) {
				d.Invalidate(r)
				break
			}
			sent += n
			rs = append(rs, r)
		}
		if len(rs) == 0 {
			return true
		}
		pending, lastSend = false, time.Now()
		return sendRects(s, d, pf, rs) == nil
	}

	for {
		select {
		case m, ok := <-msgs:
			if !ok {
				return
			}
			lastIn = time.Now()
			switch m.typ {
			case 0:
				pf = m.pf
				d.Invalidate(image.Rect(0, 0, vncdesk.W, vncdesk.H))
			case 3:
				pending = true
				if !m.incr {
					d.Invalidate(m.r)
				}
			case 4:
				if !m.down || !keyB.take(lastIn, deskKeyRate, 2*deskKeyRate, 1) {
					break
				}
				if line, ok := d.Key(m.key); ok {
					s.Command(line, map[string]any{"desktop": "terminal"})
				}
			case 5:
				pressed := m.mask &^ buttons
				buttons = m.mask
				if pressed&1 == 0 || !clickB.take(lastIn, deskClickRate, 2*deskClickRate, 1) { // nur die linke Taste klickt
					break
				}
				target := d.Click(m.x, m.y)
				if clicks++; clicks <= deskMaxClicks {
					s.Emit(Event{Type: "click", Data: map[string]any{"target": clip(target, budgetShort), "x": m.x, "y": m.y}})
				}
			case 6:
				if pastes++; pastes <= deskMaxPastes {
					s.Emit(Event{Type: "payload", Data: map[string]any{"clipboard": true, "text": printable(m.text, budgetText), "bytes": m.n}})
				}
			}
		case now := <-timer.C:
			d.SetTime(now)
			if !slow && now.Sub(lastIn) > deskIdle {
				return
			}
			if slow && !until.IsZero() && now.After(until) {
				return
			}
			if slow && pending && d.HasDirty() && !send(deskTarpitRows, 1) {
				return
			}
			timer.Reset(next())
		}
		if !slow && pending && d.HasDirty() && time.Since(lastSend) >= deskMinGap && !send(deskStripRows, 0xffff) {
			return
		}
	}
}

// sendRects schickt ein FramebufferUpdate mit den Bereichen rs in Raw-Kodierung.
func sendRects(s *Session, d *vncdesk.Desktop, pf vncdesk.PixelFormat, rs []image.Rectangle) error {
	hdr := []byte{0, 0}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(rs)))
	if err := s.Write(hdr); err != nil {
		return err
	}
	var buf []byte
	for _, r := range rs {
		buf = buf[:0]
		for _, v := range []int{r.Min.X, r.Min.Y, r.Dx(), r.Dy()} {
			buf = binary.BigEndian.AppendUint16(buf, uint16(v))
		}
		buf = binary.BigEndian.AppendUint32(buf, 0) // Raw
		buf = pf.Append(buf, d.Render(r))
		if err := s.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

// readRFB liest Client-Nachrichten, bis die Verbindung endet oder etwas Unbekanntes
// kommt, und schließt dann msgs. Alle Längen sind fest oder begrenzt. Endet runDesktop
// zuerst, beendet done das Warten auf einen freien Platz in msgs.
func readRFB(s *Session, br *bufio.Reader, msgs chan<- rfbMsg, done <-chan struct{}) {
	defer close(msgs)
	defer func() { // läuft außerhalb des recover im Manager: ein Fehler darf nicht den Prozess beenden
		if r := recover(); r != nil {
			log.Printf("Fehler beim Lesen von VNC: %v", r)
			s.Conn.Close()
		}
	}()
	s.Conn.SetReadDeadline(time.Time{}) // Leerlauf und Haltezeit prüft runDesktop
	emit := func(text string, n int) {
		select {
		case <-done: // Sitzung schon beendet: nichts mehr melden
		default:
			s.Emit(Event{Type: "payload", Data: map[string]any{"text": text, "bytes": n}})
		}
	}
	var b [20]byte
	for {
		typ, err := br.ReadByte()
		if err != nil {
			return
		}
		m := rfbMsg{typ: typ}
		switch typ {
		case 0: // SetPixelFormat: 3 Füllbytes, 16 Byte Format
			if _, err := io.ReadFull(br, b[:19]); err != nil {
				return
			}
			if m.pf, err = vncdesk.ParseFormat(b[3:19]); err != nil {
				emit("unsupported pixel format "+printable(b[3:19], 64), 16)
				return
			}
		case 2: // SetEncodings: nur Raw wird benutzt, die Liste wird verworfen
			if _, err := io.ReadFull(br, b[:3]); err != nil {
				return
			}
			n := int64(binary.BigEndian.Uint16(b[1:3])) * 4
			if _, err := io.CopyN(io.Discard, br, n); err != nil {
				return
			}
			continue
		case 3: // FramebufferUpdateRequest
			if _, err := io.ReadFull(br, b[:9]); err != nil {
				return
			}
			m.incr = b[0] != 0
			x, y := int(binary.BigEndian.Uint16(b[1:])), int(binary.BigEndian.Uint16(b[3:]))
			w, h := int(binary.BigEndian.Uint16(b[5:])), int(binary.BigEndian.Uint16(b[7:]))
			m.r = image.Rect(x, y, x+w, y+h)
		case 4: // KeyEvent
			if _, err := io.ReadFull(br, b[:7]); err != nil {
				return
			}
			m.down, m.key = b[0] != 0, binary.BigEndian.Uint32(b[3:])
		case 5: // PointerEvent
			if _, err := io.ReadFull(br, b[:5]); err != nil {
				return
			}
			m.mask, m.x, m.y = b[0], int(binary.BigEndian.Uint16(b[1:])), int(binary.BigEndian.Uint16(b[3:]))
		case 6: // ClientCutText: 3 Füllbytes, Länge, Text
			if _, err := io.ReadFull(br, b[:7]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(b[3:])
			if n > deskCutMax {
				return
			}
			keep := min(int(n), deskCutKeep)
			m.text, m.n = make([]byte, keep), int(n)
			if _, err := io.ReadFull(br, m.text); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, br, int64(n)-int64(keep)); err != nil {
				return
			}
		default: // nicht angekündigte Erweiterungen: Verbindung beenden
			emit(fmt.Sprintf("unknown RFB message type %d", typ), 1)
			return
		}
		select {
		case msgs <- m:
		case <-done:
			return
		}
	}
}
