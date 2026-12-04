package vncdesk

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math"
	"math/rand/v2"
	"strings"
	"time"
)

// Abmessungen des Bildschirms und der festen Leisten.
const (
	W, H      = screenW, screenH
	topH      = 26 // obere Leiste
	dockW     = 64 // Dock links
	titleH    = 30 // Titelleiste eines Fensters
	maxWins   = 7
	maxLines  = 100 // Zeilen im Terminal-Verlauf
	maxInput  = 200 // Zeichen in der Eingabezeile
	maxDirty  = 8   // danach werden geänderte Bereiche zusammengefasst
	promptFmt = "admin@%s:~$ "
)

var screen = image.Rect(0, 0, W, H)

func rgb(v uint32) color.RGBA { return color.RGBA{uint8(v >> 16), uint8(v >> 8), uint8(v), 255} }

var (
	colBar      = rgb(0x1D1D1D)
	colDock     = rgb(0x262626)
	colWhite    = rgb(0xFFFFFF)
	colText     = rgb(0x2B2B2B)
	colMuted    = rgb(0x707070)
	colBorder   = rgb(0x1E1E1E)
	colHeader   = rgb(0xE8E8E7)
	colBody     = rgb(0xFAFAFA)
	colLine     = rgb(0xCDCDCD)
	colOrange   = rgb(0xE95420)
	colTerm     = rgb(0x300A24)
	colTermText = rgb(0xEEEEEC)
	colPrompt   = rgb(0x8AE234)
	colStatus   = rgb(0xEFEFEF)
)

// Options beschreibt, was der Desktop über „seinen“ Rechner erzählt.
type Options struct {
	Host     string // Hostname in Terminal und Titel
	BaitUser string // Köder-Zugangsdaten in passwords_FINAL_v3.txt (leer = Spaßwerte)
	BaitPass string
}

// Desktop ist der Zustand einer Sitzung. Er ist klein (wenige KB); Bilder teilen sich
// alle Sitzungen. Nicht nebenläufig benutzen.
type Desktop struct {
	opt      Options
	base     *image.Paletted // gewählter Hintergrund samt Leisten (geteilt, nur lesen)
	wins     []*win          // von unten nach oben
	dirty    []image.Rectangle
	clock    string
	lines    []string
	input    []rune
	meme     int
	toggles  [5]bool
	reloads  int
	nextDlgY int
}

type win struct {
	id, kind, title string
	r               image.Rectangle
	msg             []string // Dialogtext
	status          string   // Statuszeile unten (Antwort auf Klicks)
}

// hot ist eine Klickfläche.
type hot struct {
	r     image.Rectangle
	act   string
	label string
}

// New legt einen Desktop an; Load muss vorher erfolgreich gewesen sein.
func New(opt Options, now time.Time) *Desktop {
	if opt.Host == "" {
		opt.Host = "ubuntu"
	}
	d := &Desktop{opt: opt, toggles: [5]bool{true, true, true, false, false}}
	d.base = assets.bases[rand.IntN(len(assets.bases))]
	d.clock = clockText(now)
	d.lines = []string{
		"Welcome to Ubuntu-ish 24.04 LTS (GNU/Linux 6.8.0-85-generic x86_64)",
		"",
		" * Documentation:  have you tried reading it?",
		" * Support:        turn it off and on again",
		"",
		"482 updates can be applied immediately.",
		"Last login: Thu Jan  1 00:00:00 1970 from the future",
	}
	d.open("updater")
	d.dirty = []image.Rectangle{screen}
	return d
}

// ---- geänderte Bereiche ----

func (d *Desktop) mark(r image.Rectangle) {
	r = r.Intersect(screen)
	if r.Empty() {
		return
	}
	for _, o := range d.dirty {
		if r.In(o) {
			return
		}
	}
	d.dirty = append(d.dirty, r)
	if len(d.dirty) > maxDirty {
		u := d.dirty[0]
		for _, o := range d.dirty[1:] {
			u = u.Union(o)
		}
		d.dirty = append(d.dirty[:0], u)
	}
}

// Invalidate markiert r als neu zu senden (für eine nicht-inkrementelle Anfrage).
func (d *Desktop) Invalidate(r image.Rectangle) { d.mark(r) }

// HasDirty: Gibt es etwas Neues zu senden?
func (d *Desktop) HasDirty() bool { return len(d.dirty) > 0 }

// TakeDirty nimmt den nächsten geänderten Streifen von höchstens maxRows Zeilen
// (0 = ganzer Bereich) aus der Liste.
func (d *Desktop) TakeDirty(maxRows int) (image.Rectangle, bool) {
	for len(d.dirty) > 0 {
		r := d.dirty[0]
		if r.Empty() {
			d.dirty = d.dirty[1:]
			continue
		}
		if maxRows > 0 && r.Dy() > maxRows {
			s := r
			s.Max.Y = s.Min.Y + maxRows
			d.dirty[0].Min.Y = s.Max.Y
			return s, true
		}
		d.dirty = d.dirty[1:]
		return r, true
	}
	return image.Rectangle{}, false
}

// ---- Uhr ----

var clockR = image.Rect(300, 0, 500, topH)

func clockText(t time.Time) string { return t.Format("Mon Jan 2  15:04") }

// SetTime stellt die Uhr in der oberen Leiste (neu gezeichnet nur, wenn sich die Minute ändert).
func (d *Desktop) SetTime(t time.Time) {
	if s := clockText(t); s != d.clock {
		d.clock = s
		d.mark(clockR)
	}
}

// ---- Zeichnen ----

// Render zeichnet den Ausschnitt r des Bildschirms.
func (d *Desktop) Render(r image.Rectangle) *image.RGBA {
	r = r.Intersect(screen)
	img := image.NewRGBA(r)
	blitPaletted(img, r, d.base, r.Min)
	c := &Canvas{img: img}
	if r.Overlaps(clockR) {
		c.Fill(clockR, colBar)
		c.CText(assets.bold, clockR, d.clock, colWhite)
	}
	for _, w := range d.wins {
		if w.r.Overlaps(r) {
			d.drawWindow(c, w)
		}
	}
	return img
}

// drawBase zeichnet alles, was sich nie ändert, einmal für alle Sitzungen.
func drawBase(a *assetSet, wallpaper *image.RGBA) *image.Paletted {
	img := image.NewRGBA(screen)
	if wallpaper != nil {
		draw.Draw(img, screen, wallpaper, image.Point{}, draw.Src)
	} else {
		stops := []color.RGBA{rgb(0x2C001E), rgb(0x77216F), rgb(0xE95420)}
		for y := 0; y < H; y++ {
			for x := 0; x < W; x++ {
				t := (float64(x)*0.5 + float64(y)) / (W*0.5 + H)
				t += 0.04 * math.Sin(float64(x)/90+float64(y)/140)
				t = min(max(t, 0), 1) * 2
				i := min(int(t), 1)
				f := t - float64(i)
				c0, c1 := stops[i], stops[i+1]
				p := img.Pix[y*img.Stride+x*4:]
				p[0] = uint8(float64(c0.R) + (float64(c1.R)-float64(c0.R))*f)
				p[1] = uint8(float64(c0.G) + (float64(c1.G)-float64(c0.G))*f)
				p[2] = uint8(float64(c0.B) + (float64(c1.B)-float64(c0.B))*f)
				p[3] = 255
			}
		}
		c := &Canvas{img: img}
		lr := a.logo.Rect.Size()
		c.ImageAlpha(a.logo, image.Pt((W+dockW-lr.X)/2, (H-lr.Y)/2), 90)
	}
	c := &Canvas{img: img}
	// obere Leiste
	c.Fill(image.Rect(0, 0, W, topH), colBar)
	c.Text(a.bold, 12, (topH-a.bold.H)/2, "Activities", colWhite)
	x := 712
	for i, h := range []int{4, 7, 10} { // Netz
		c.Fill(image.Rect(x+i*4, 18-h, x+i*4+3, 18), colWhite)
	}
	c.Fill(image.Rect(732, 10, 736, 16), colWhite) // Lautsprecher
	c.Fill(image.Rect(736, 8, 739, 18), colWhite)
	c.Frame(image.Rect(750, 8, 768, 18), colWhite) // Akku
	c.Fill(image.Rect(768, 11, 770, 15), colWhite)
	c.Fill(image.Rect(752, 10, 753, 16), rgb(0xEF2929))
	c.Text(a.sans, 774, (topH-a.sans.H)/2, "3%", colWhite)
	// Dock
	c.Fill(image.Rect(0, topH, dockW, H), colDock)
	c.Fill(image.Rect(dockW-1, topH, dockW, H), rgb(0x3A3A3A))
	for _, it := range dockItems() {
		c.Image(a.icons[it.icon], it.r.Min)
	}
	// Desktop-Icons
	for _, it := range desktopItems() {
		c.Image(a.icons[it.icon], image.Pt(it.r.Min.X+(it.r.Dx()-48)/2, it.r.Min.Y))
		ls := lines2(a.sans.Wrap(it.label, it.r.Dx()-8), 2)
		lw := 0
		for _, l := range ls {
			lw = max(lw, a.sans.Width(l))
		}
		// dunkles Schild hinter der Beschriftung, damit sie auf jedem Hintergrund lesbar ist
		sh := image.Rect(it.r.Min.X+(it.r.Dx()-lw)/2-4, it.r.Min.Y+50, it.r.Min.X+(it.r.Dx()+lw)/2+4, it.r.Min.Y+54+len(ls)*a.sans.H)
		draw.Draw(img, sh, image.NewUniform(color.RGBA{0, 0, 0, 150}), image.Point{}, draw.Over)
		for i, l := range ls {
			lx, ly := it.r.Min.X+(it.r.Dx()-a.sans.Width(l))/2, it.r.Min.Y+52+i*a.sans.H
			c.Text(a.sans, lx, ly, l, colWhite)
		}
	}
	// Leisten und Icons ohne Fehlerstreuung, damit Schrift und Flächen ruhig bleiben
	keep := []image.Rectangle{image.Rect(0, 0, W, topH), image.Rect(0, topH, dockW, H)}
	for _, it := range desktopItems() {
		keep = append(keep, it.r.Inset(-6))
	}
	return quantize(img, keep)
}

func lines2(ls []string, n int) []string {
	if len(ls) > n {
		ls = ls[:n]
		ls[n-1] += "…"
	}
	return ls
}

type item struct {
	icon, act, label string
	r                image.Rectangle
}

func dockItems() []item {
	var out []item
	for i, it := range []item{
		{icon: "browser", act: "open:browser", label: "Web Browser"},
		{icon: "folder", act: "open:files", label: "Files"},
		{icon: "terminal", act: "open:terminal", label: "Terminal"},
		{icon: "image", act: "open:memes", label: "Image Viewer"},
		{icon: "settings", act: "open:settings", label: "Settings"},
		{icon: "trash", act: "open:trash", label: "Trash"},
	} {
		it.r = image.Rect(8, topH+10+i*58, 56, topH+58+i*58)
		out = append(out, it)
	}
	out = append(out, item{icon: "apps", act: "open:apps", label: "Show Applications", r: image.Rect(8, H-56, 56, H-8)})
	return out
}

func desktopItems() []item {
	var out []item
	for i, it := range []item{
		{icon: "folder", act: "open:files", label: "Home"},
		{icon: "text", act: "open:editor", label: "passwords_FINAL_v3.txt"},
		{icon: "wallet", act: "open:wallet", label: "definitely_not_a_wallet.dat"},
		{icon: "folder", act: "open:memes", label: "Memes"},
		{icon: "folder", act: "open:steuer", label: "Steuer 2019 (nicht öffnen)"},
	} {
		it.r = image.Rect(690, 40+i*100, 790, 40+i*100+84)
		out = append(out, it)
	}
	return out
}

func baseHots() []hot {
	hs := []hot{
		{r: image.Rect(0, 0, 100, topH), act: "open:activities", label: "Activities"},
		{r: clockR, act: "open:calendar", label: "Clock"},
		{r: image.Rect(700, 0, W, topH), act: "open:power", label: "System menu"},
	}
	for _, it := range append(dockItems(), desktopItems()...) {
		hs = append(hs, hot{r: it.r, act: it.act, label: it.label})
	}
	return hs
}

// ---- Fenster ----

var winRects = map[string]image.Rectangle{
	"updater":    image.Rect(220, 190, 580, 370),
	"terminal":   image.Rect(90, 50, 610, 380),
	"files":      image.Rect(130, 90, 630, 410),
	"memes":      image.Rect(170, 60, 630, 440),
	"editor":     image.Rect(150, 120, 570, 380),
	"wallet":     image.Rect(210, 160, 570, 380),
	"settings":   image.Rect(190, 80, 610, 410),
	"trash":      image.Rect(240, 130, 620, 390),
	"browser":    image.Rect(110, 70, 650, 440),
	"installing": image.Rect(210, 230, 590, 370),
}

var dialogs = map[string][2]string{
	"steuer":     {"Steuer 2019", "Nicht öffnen heißt nicht öffnen. Der Ordner wurde trotzdem gemeldet: beim Finanzamt deines Vertrauens."},
	"activities": {"Activities", "Current activities: browsing memes, avoiding updates, being a honeypot."},
	"calendar":   {"Calendar", "No events today. Only deadlines, and they are all yesterday."},
	"power":      {"Power Off", "Shutdown denied. I'm a server, not a quitter."},
	"apps":       {"Applications", "Installed applications: 0. Installed memes: plenty."},
}

var titles = map[string]string{
	"updater": "Software Updater", "files": "Home", "memes": "Image Viewer",
	"editor": "passwords_FINAL_v3.txt — Text Editor", "wallet": "Wallet", "settings": "Settings",
	"trash": "Trash", "browser": "Web Browser", "installing": "Installing Updates",
}

func (d *Desktop) find(id string) int {
	for i, w := range d.wins {
		if w.id == id {
			return i
		}
	}
	return -1
}

func (d *Desktop) raise(i int) {
	w := d.wins[i]
	if i == len(d.wins)-1 {
		return
	}
	d.wins = append(append(d.wins[:i:i], d.wins[i+1:]...), w)
	d.mark(w.r)
}

func (d *Desktop) open(kind string) {
	if i := d.find(kind); i >= 0 {
		d.raise(i)
		return
	}
	w := &win{id: kind, kind: kind, title: titles[kind], r: winRects[kind]}
	switch kind {
	case "terminal":
		w.title = fmt.Sprintf("admin@%s: ~", d.opt.Host)
	default:
		if dl, ok := dialogs[kind]; ok {
			w.kind, w.title = "dialog", dl[0]
			w.msg = assets.sans.Wrap(dl[1], 300)
			off := d.nextDlgY % 60
			d.nextDlgY += 20
			w.r = image.Rect(230+off, 215+off, 570+off, 215+off+110+len(w.msg)*assets.sans.H)
		}
	}
	if w.r.Empty() {
		return
	}
	if len(d.wins) >= maxWins {
		d.mark(d.wins[0].r)
		d.wins = d.wins[1:]
	}
	d.wins = append(d.wins, w)
	d.mark(w.r)
}

func (d *Desktop) close(w *win) {
	if i := d.find(w.id); i >= 0 {
		d.wins = append(d.wins[:i], d.wins[i+1:]...)
		d.mark(w.r)
	}
}

func (d *Desktop) setStatus(w *win, s string) {
	w.status = s
	d.mark(w.r)
}

// button zeichnet eine Schaltfläche und gibt ihre Klickfläche zurück.
func button(c *Canvas, r image.Rectangle, label, act string, primary bool) hot {
	if primary {
		c.Fill(r, colOrange)
		c.CText(assets.bold, r, label, colWhite)
	} else {
		c.Fill(r, colWhite)
		c.Frame(r, colLine)
		c.CText(assets.sans, r, label, colText)
	}
	return hot{r: r, act: act, label: label}
}

// drawWindow zeichnet w (mit c == nil nur die Klickflächen) und liefert die Klickflächen.
func (d *Desktop) drawWindow(c *Canvas, w *win) []hot {
	a := assets
	r := w.r
	dark := w.kind == "terminal"
	c.Fill(r, colBorder)
	head := image.Rect(r.Min.X+1, r.Min.Y+1, r.Max.X-1, r.Min.Y+titleH)
	body := image.Rect(r.Min.X+1, r.Min.Y+titleH, r.Max.X-1, r.Max.Y-1)
	tc := colText
	if dark {
		c.Fill(head, rgb(0x303030))
		tc = colWhite
	} else {
		c.Fill(head, colHeader)
	}
	c.CText(a.bold, image.Rect(head.Min.X+40, head.Min.Y, head.Max.X-40, head.Max.Y), w.title, tc)
	cb := image.Rect(r.Max.X-28, r.Min.Y+6, r.Max.X-10, r.Min.Y+24)
	if dark {
		c.Fill(cb, rgb(0x4A4A4A))
	} else {
		c.Fill(cb, rgb(0xD5D5D5))
	}
	c.CText(a.bold, cb, "×", tc)
	hs := []hot{{r: cb, act: "close", label: "Close"}}

	if dark {
		c.Fill(body, colTerm)
	} else {
		c.Fill(body, colBody)
	}
	in := body.Inset(14)
	switch w.kind {
	case "terminal":
		d.drawTerminal(c, body)
	case "dialog":
		for i, l := range w.msg {
			c.Text(a.sans, in.Min.X+6, in.Min.Y+4+i*a.sans.H, l, colText)
		}
		hs = append(hs, button(c, image.Rect(in.Max.X-90, in.Max.Y-30, in.Max.X, in.Max.Y), "OK", "close", true))
	case "updater":
		c.Image(a.icons["update"], in.Min)
		c.Text(a.bold, in.Min.X+64, in.Min.Y+4, "482 updates are available.", colText)
		for i, l := range []string{"It works on my machine,", "so there is no rush."} {
			c.Text(a.sans, in.Min.X+64, in.Min.Y+26+i*a.sans.H, l, colMuted)
		}
		hs = append(hs,
			button(c, image.Rect(in.Max.X-270, in.Max.Y-30, in.Max.X-130, in.Max.Y), "Remind Me in 2038", "close", false),
			button(c, image.Rect(in.Max.X-120, in.Max.Y-30, in.Max.X, in.Max.Y), "Install Now", "install", true))
	case "installing":
		c.Text(a.bold, in.Min.X, in.Min.Y, "Installing updates… 99%", colText)
		bar := image.Rect(in.Min.X, in.Min.Y+26, in.Max.X, in.Min.Y+40)
		c.Fill(bar, rgb(0xDDDDDD))
		c.Fill(image.Rect(bar.Min.X, bar.Min.Y, bar.Min.X+bar.Dx()*99/100, bar.Max.Y), colOrange)
		c.Text(a.sans, in.Min.X, in.Min.Y+50, "Estimated time remaining: 3 business decades", colMuted)
		hs = append(hs, button(c, image.Rect(in.Max.X-90, in.Max.Y-28, in.Max.X, in.Max.Y), "Cancel", "status:Cancelling… also 99%.", false))
	case "files":
		hs = append(hs, d.drawFiles(c, in)...)
	case "memes":
		hs = append(hs, d.drawMemes(c, body)...)
	case "editor":
		pass, user := "hunter2", "root"
		if d.opt.BaitPass != "" {
			user, pass = d.opt.BaitUser, d.opt.BaitPass
		}
		for i, l := range []string{
			"# NICHT LÖSCHEN!!! (Backup vom Backup)",
			"",
			"root      : correct horse battery staple?",
			user + " : " + pass,
			"wlan      : PrettyFlyForAWiFi",
			"admin     : admin (temporarily, since 2017)",
			"",
			"# TODO: change before going to production",
		} {
			c.Text(a.mono, in.Min.X, in.Min.Y+i*(a.mono.H+3), l, colText)
		}
	case "wallet":
		c.Image(a.icons["wallet"], in.Min)
		c.Text(a.big, in.Min.X+64, in.Min.Y+4, "0.00000042 BTC", colText)
		c.Text(a.sans, in.Min.X+64, in.Min.Y+34, "≈ 2 cups of coffee (2013 prices)", colMuted)
		hs = append(hs,
			button(c, image.Rect(in.Min.X, in.Min.Y+80, in.Min.X+120, in.Min.Y+110), "Send", "status:Insufficient funds. Story of my life.", true),
			button(c, image.Rect(in.Min.X+130, in.Min.Y+80, in.Min.X+250, in.Min.Y+110), "Receive", "status:Waiting for donations since 2013.", false))
	case "settings":
		hs = append(hs, d.drawSettings(c, in)...)
	case "trash":
		for i, l := range []string{"excuses_for_missing_backups.txt", "my_social_life/", "windows_license.key", "TODO_list_2016.odt", "the_last_working_build.tar.gz"} {
			c.Text(a.sans, in.Min.X, in.Min.Y+i*(a.sans.H+6), "•  "+l, colText)
		}
		hs = append(hs, button(c, image.Rect(in.Max.X-120, in.Max.Y-58, in.Max.X, in.Max.Y-28), "Empty Trash", "status:Trash can't be emptied: it's load-bearing.", true))
	case "browser":
		url := image.Rect(in.Min.X, in.Min.Y-4, in.Max.X-90, in.Min.Y+22)
		c.Fill(url, colWhite)
		c.Frame(url, colLine)
		c.Text(a.sans, url.Min.X+8, url.Min.Y+(url.Dy()-a.sans.H)/2, "http://localhost:8080/admin", colText)
		hs = append(hs, button(c, image.Rect(in.Max.X-80, in.Min.Y-4, in.Max.X, in.Min.Y+22), "Reload", "reload", false))
		c.CText(a.big, image.Rect(in.Min.X, in.Min.Y+60, in.Max.X, in.Min.Y+100), "418 I'm a teapot", colOrange)
		c.CText(a.sans, image.Rect(in.Min.X, in.Min.Y+110, in.Max.X, in.Min.Y+130), "This server refuses to brew coffee because it is, permanently, a teapot.", colText)
		c.CText(a.sans, image.Rect(in.Min.X, in.Min.Y+132, in.Max.X, in.Min.Y+152), "Please try again with a different beverage.", colMuted)
	}
	if w.status != "" {
		sb := image.Rect(body.Min.X, body.Max.Y-24, body.Max.X, body.Max.Y)
		c.Fill(sb, colStatus)
		c.Text(a.sans, sb.Min.X+10, sb.Min.Y+(sb.Dy()-a.sans.H)/2, a.sans.Clip(w.status, sb.Dx()-20), colText)
	}
	return hs
}

var folderNotes = map[string]string{
	"Desktop":      "You are already looking at it.",
	"Documents":    "Empty. Like my will to write documentation.",
	"Downloads":    "347 copies of setup.exe. On Linux.",
	"Music":        "Only one song. You know which one.",
	"Pictures":     "All pictures moved to Memes.",
	"Secret Plans": "Step 1: honeypot. Step 2: ??? Step 3: profit.",
	"Videos":       "cat_videos (4 TB)",
}

func (d *Desktop) drawFiles(c *Canvas, in image.Rectangle) []hot {
	a := assets
	var hs []hot
	names := []string{"Desktop", "Documents", "Downloads", "Memes", "Music", "Pictures", "Secret Plans", "Videos"}
	for i, n := range names {
		x, y := in.Min.X+(i%4)*116, in.Min.Y+(i/4)*100
		cell := image.Rect(x, y, x+104, y+84)
		c.Image(a.icons["folder"], image.Pt(x+28, y))
		c.CText(a.sans, image.Rect(x, y+52, x+104, y+70), n, colText)
		act := "status:" + folderNotes[n]
		if n == "Memes" {
			act = "open:memes"
		}
		hs = append(hs, hot{r: cell, act: act, label: n})
	}
	return hs
}

func (d *Desktop) drawMemes(c *Canvas, body image.Rectangle) []hot {
	a := assets
	n := len(a.memes)
	if n == 0 {
		c.CText(a.sans, body, "No memes found. That is the saddest thing on this server.", colText)
		return nil
	}
	m := a.memes[d.meme%n]
	area := image.Rect(body.Min.X, body.Min.Y, body.Max.X, body.Max.Y-44)
	c.Fill(area, rgb(0x202020))
	sz := m.Rect.Size()
	c.Paletted(m, image.Pt(area.Min.X+(area.Dx()-sz.X)/2, area.Min.Y+(area.Dy()-sz.Y)/2))
	bar := image.Rect(body.Min.X+10, body.Max.Y-38, body.Max.X-10, body.Max.Y-8)
	c.CText(a.sans, image.Rect(bar.Min.X+90, bar.Min.Y, bar.Max.X-90, bar.Max.Y), fmt.Sprintf("%d / %d", d.meme%n+1, n), colText)
	return []hot{
		button(c, image.Rect(bar.Min.X, bar.Min.Y, bar.Min.X+80, bar.Max.Y), "< Prev", "meme:-1", false),
		button(c, image.Rect(bar.Max.X-80, bar.Min.Y, bar.Max.X, bar.Max.Y), "Next >", "meme:+1", true),
	}
}

var toggleNames = [5][3]string{
	{"Dark mode", "Always. Even at noon.", "Light mode? In this economy?"},
	{"Firewall", "Probably on.", "Firewall disabled. Just kidding."},
	{"Automatic memes", "Highly recommended.", "Memes cannot be disabled."},
	{"Telemetry", "We already know anyway.", "Telemetry on. Hello!"},
	{"Bluetooth", "Pairing with the coffee machine…", "Bluetooth off. Headphones sad."},
}

func (d *Desktop) drawSettings(c *Canvas, in image.Rectangle) []hot {
	a := assets
	var hs []hot
	c.Image(a.logoSmall, in.Min)
	c.Text(a.bold, in.Min.X+26, in.Min.Y+1, "Ubuntu-ish 24.04 LTS „Meme Mantis“", colText)
	for i, t := range toggleNames {
		y := in.Min.Y + 32 + i*44
		c.Text(a.bold, in.Min.X, y, t[0], colText)
		c.Text(a.sans, in.Min.X, y+17, t[1], colMuted)
		sw := image.Rect(in.Max.X-54, y+4, in.Max.X-8, y+26)
		if d.toggles[i] {
			c.Fill(sw, colOrange)
			c.Fill(image.Rect(sw.Max.X-20, sw.Min.Y+2, sw.Max.X-2, sw.Max.Y-2), colWhite)
		} else {
			c.Fill(sw, rgb(0xBDBDBD))
			c.Fill(image.Rect(sw.Min.X+2, sw.Min.Y+2, sw.Min.X+20, sw.Max.Y-2), colWhite)
		}
		hs = append(hs, hot{r: image.Rect(in.Min.X, y, in.Max.X, y+40), act: fmt.Sprintf("toggle:%d", i), label: t[0]})
	}
	return hs
}

// ---- Terminal ----

func (d *Desktop) termCols() int {
	cw := assets.mono.Width(" ")
	if cw <= 0 {
		return 60
	}
	return (winRects["terminal"].Dx() - 2 - 16) / cw
}

func (d *Desktop) drawTerminal(c *Canvas, body image.Rectangle) {
	f := assets.mono
	lh := f.H + 1
	rows := (body.Dy() - 12) / lh
	prompt := fmt.Sprintf(promptFmt, d.opt.Host)
	cur := prompt + string(d.input)
	cols := d.termCols()
	if rs := []rune(cur); len(rs) > cols-1 {
		cur = string(rs[len(rs)-(cols-1):])
	}
	lines := d.lines
	if len(lines) > rows-1 {
		lines = lines[len(lines)-(rows-1):]
	}
	x, y := body.Min.X+8, body.Min.Y+6
	for _, l := range lines {
		if strings.HasPrefix(l, prompt) {
			pw := c.Text(f, x, y, prompt, colPrompt)
			c.Text(f, x+pw, y, l[len(prompt):], colTermText)
		} else {
			c.Text(f, x, y, l, colTermText)
		}
		y += lh
	}
	pw := 0
	if strings.HasPrefix(cur, prompt) {
		pw = c.Text(f, x, y, prompt, colPrompt)
		cur = cur[len(prompt):]
	}
	w := c.Text(f, x+pw, y, cur, colTermText)
	c.Fill(image.Rect(x+pw+w, y, x+pw+w+f.Width(" "), y+f.H), colTermText)
}

func (d *Desktop) addLine(s string) {
	cols := d.termCols()
	rs := []rune(s)
	for {
		if len(rs) <= cols {
			d.lines = append(d.lines, string(rs))
			break
		}
		d.lines = append(d.lines, string(rs[:cols]))
		rs = rs[cols:]
	}
	if len(d.lines) > maxLines {
		d.lines = d.lines[len(d.lines)-maxLines:]
	}
}

// Keysyms (X11) für Sondertasten.
const (
	ksBackSpace = 0xff08
	ksReturn    = 0xff0d
	ksKPEnter   = 0xff8d
)

// Key verarbeitet eine gedrückte Taste. Ist das Terminal vorn, landet sie dort; mit
// Enter gibt Key die eingegebene Zeile zurück (zum Aufzeichnen als Befehl).
func (d *Desktop) Key(sym uint32) (line string, entered bool) {
	if len(d.wins) == 0 || d.wins[len(d.wins)-1].kind != "terminal" {
		return "", false
	}
	w := d.wins[len(d.wins)-1]
	switch {
	case sym == ksReturn || sym == ksKPEnter:
		line = string(d.input)
		d.input = d.input[:0]
		d.addLine(fmt.Sprintf(promptFmt, d.opt.Host) + line)
		for _, l := range d.respond(line) {
			d.addLine(l)
		}
		d.mark(w.r)
		return line, strings.TrimSpace(line) != ""
	case sym == ksBackSpace:
		if len(d.input) > 0 {
			d.input = d.input[:len(d.input)-1]
			d.mark(w.r)
		}
	case sym >= 0x20 && sym <= 0x7e || sym >= 0xa1 && sym <= 0xff && sym != 0xad: // ASCII und Latin-1 ohne unsichtbare Zeichen (NBSP, weicher Trennstrich)
		if len(d.input) < maxInput {
			d.input = append(d.input, rune(sym))
			d.mark(w.r)
		}
	}
	return "", false
}

// respond erfindet die Ausgabe eines Befehls. Ausgeführt wird nichts.
func (d *Desktop) respond(line string) []string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return nil
	}
	cmd := f[0]
	if cmd == "sudo" && len(f) > 1 {
		return []string{"[sudo] password for admin: ", "admin is not in the sudoers file. This incident will be reported.", "(Santa has been notified. You're on the naughty list now.)"}
	}
	switch cmd {
	case "ls", "ll", "dir":
		return []string{"Desktop  Documents  Downloads  Memes  passwords_FINAL_v3.txt  definitely_not_a_wallet.dat"}
	case "pwd":
		return []string{"/home/admin (probably)"}
	case "whoami":
		return []string{"admin. Or are you?"}
	case "id":
		return []string{"uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo),1337(memes)"}
	case "uname":
		return []string{fmt.Sprintf("Linux %s 6.8.0-85-generic #85-Ubuntu SMP x86_64 GNU/Linux", d.opt.Host)}
	case "hostname":
		return []string{d.opt.Host}
	case "uptime":
		return []string{" 13:37:00 up 1337 days,  1 user,  load average: 9000.01, 9000.01, 9000.01"}
	case "sudo", "su":
		return []string{"su: Authentication failure. Have you tried asking nicely?"}
	case "rm":
		if strings.Contains(line, "-rf") || strings.Contains(line, "-fr") {
			return []string{"rm: it is dangerous to operate recursively on '/'", "rm: also, rude."}
		}
		return []string{"rm: cannot remove: file is emotionally attached"}
	case "cat", "less", "more", "head", "tail":
		if strings.Contains(strings.ToLower(line), "passw") {
			if d.opt.BaitPass != "" {
				return []string{d.opt.BaitUser + ":" + d.opt.BaitPass}
			}
			return []string{"root:hunter2"}
		}
		return []string{cmd + ": meow"}
	case "exit", "logout", "quit":
		return []string{"There is no escape. Only memes."}
	case "help", "man", "info":
		return []string{"Have you tried turning it off and on again?"}
	case "wget", "curl", "fetch", "tftp", "ftp":
		return []string{"Connecting to the internet… the internet said no."}
	case "ping":
		return []string{"64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=1337 ms", "64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=still 1337 ms"}
	case "history":
		return []string{"    1  sudo make it work", "    2  git push --force", "    3  echo 'TODO: rotate passwords' >> todo.txt"}
	case "apt", "apt-get", "snap", "dpkg":
		return []string{"E: Could not get lock. Someone is running the Software Updater (99%)."}
	case "reboot", "shutdown", "poweroff", "halt", "init":
		return []string{"Reboot denied. Uptime is sacred."}
	case "vim", "vi", "nano", "emacs":
		return []string{"Nobody has ever left " + cmd + ". Aborted for your own safety."}
	case "python", "python3", "perl", "ruby", "node":
		return []string{">>> import antigravity", "Fly safe."}
	case "docker", "kubectl", "podman":
		return []string{"Cannot connect to the daemon. It is on vacation."}
	case "hack", "hackerman", "matrix":
		return []string{"ACCESS GRANTED", "(not really)"}
	case "sl":
		return []string{"choo choo"}
	case "fortune", "cowsay":
		return []string{"You will find honey where you least expect it."}
	case "clear", "reset":
		d.lines = nil
		return nil
	}
	return []string{d.clip(cmd) + ": command not found. Did you mean: memes?"}
}

func (d *Desktop) clip(s string) string {
	if rs := []rune(s); len(rs) > 40 {
		return string(rs[:40]) + "…"
	}
	return s
}

// ---- Klicks ----

// Click verarbeitet einen Mausklick und gibt zurück, worauf geklickt wurde
// (zum Aufzeichnen, z. B. "Settings: Firewall").
func (d *Desktop) Click(x, y int) string {
	p := image.Pt(x, y)
	if !p.In(screen) {
		return "outside"
	}
	for i := len(d.wins) - 1; i >= 0; i-- {
		w := d.wins[i]
		if !p.In(w.r) {
			continue
		}
		d.raise(i)
		for _, h := range d.drawWindow(nil, w) {
			if p.In(h.r) {
				d.act(w, h.act)
				return w.title + ": " + h.label
			}
		}
		return w.title
	}
	for _, h := range baseHots() {
		if p.In(h.r) {
			d.act(nil, h.act)
			return h.label
		}
	}
	return "Desktop"
}

func (d *Desktop) act(w *win, act string) {
	verb, arg, _ := strings.Cut(act, ":")
	switch verb {
	case "open":
		d.open(arg)
	case "close":
		d.close(w)
	case "install":
		d.close(w)
		d.open("installing")
	case "status":
		d.setStatus(w, arg)
	case "meme":
		if n := len(assets.memes); n > 0 {
			if arg == "-1" {
				d.meme = (d.meme + n - 1) % n
			} else {
				d.meme = (d.meme + 1) % n
			}
			d.mark(w.r)
		}
	case "toggle":
		var i int
		fmt.Sscan(arg, &i)
		if i >= 0 && i < len(d.toggles) {
			d.toggles[i] = !d.toggles[i]
			msg := toggleNames[i][2]
			if i == 2 { // Memes lassen sich nicht abschalten
				d.toggles[i] = true
			}
			d.setStatus(w, msg)
		}
	case "reload":
		d.reloads++
		d.setStatus(w, fmt.Sprintf("Reloaded %d times. Still a teapot.", d.reloads))
	}
}
