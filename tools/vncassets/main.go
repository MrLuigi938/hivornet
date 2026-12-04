// vncassets erzeugt die Bilder des VNC-Desktops (honeypot/vncdesk/assets):
// Schrift-Atlanten aus den Go-Schriften (BSD-Lizenz), das Ubuntu-Logo und Icons. Der Honeypot bettet nur die fertigen PNG-Dateien ein und
// braucht dadurch keine Abhängigkeit für Schrift oder Vektorgrafik.
//
//	cd tools/vncassets && go run . -out ../../honeypot/vncdesk/assets
//	cd tools/vncassets && go run . -shrink ../../honeypot/vncdesk   # eigene Bilder verkleinern
package main

import (
	"encoding/json"
	"flag"
	"image"
	"image/color"
	"image/png"
	"log"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

// Zeichen der Atlanten: druckbares ASCII und die Sonderzeichen, die die Texte brauchen.
const charset = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~äöüÄÖÜß°…–—€×·≈„“”’•"

var out string

func main() {
	flag.StringVar(&out, "out", "../../honeypot/vncdesk/assets", "Zielordner")
	shrinkDir := flag.String("shrink", "", "statt zu erzeugen: eigene Memes und Hintergründe in diesem Ordner verkleinern (z. B. ../../honeypot/vncdesk)")
	flag.Parse()
	if *shrinkDir != "" {
		shrink(*shrinkDir)
		return
	}
	must(os.MkdirAll(out, 0o755))

	atlas("sans", goregular.TTF, 13)
	atlas("bold", gobold.TTF, 13)
	atlas("big", gobold.TTF, 22)
	atlas("mono", gomono.TTF, 12)

	save("logo.png", logo(96))
	save("logo_small.png", logo(18))
	icons()
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func save(name string, img image.Image) {
	f, err := os.Create(filepath.Join(out, name))
	must(err)
	defer f.Close()
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	must(enc.Encode(f, img))
}

func face(ttf []byte, size float64) font.Face {
	fnt, err := opentype.Parse(ttf)
	must(err)
	f, err := opentype.NewFace(fnt, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingFull})
	must(err)
	return f
}

// ---- Schrift ----

type atlasMeta struct {
	CellW   int    `json:"cell_w"`
	CellH   int    `json:"cell_h"`
	Ascent  int    `json:"ascent"`
	Columns int    `json:"columns"`
	Chars   string `json:"chars"`
	Adv     []int  `json:"adv"`
}

func atlas(name string, ttf []byte, size float64) {
	f := face(ttf, size)
	m := f.Metrics()
	asc, desc := m.Ascent.Ceil(), m.Descent.Ceil()
	runes := []rune(charset)
	meta := atlasMeta{CellH: asc + desc, Ascent: asc, Columns: 16, Chars: charset}
	for _, r := range runes {
		a, _ := f.GlyphAdvance(r)
		meta.Adv = append(meta.Adv, a.Round())
		if w := a.Ceil() + 2; w > meta.CellW {
			meta.CellW = w
		}
	}
	rows := (len(runes) + meta.Columns - 1) / meta.Columns
	img := image.NewGray(image.Rect(0, 0, meta.Columns*meta.CellW, rows*meta.CellH))
	d := font.Drawer{Dst: img, Src: image.White, Face: f}
	for i, r := range runes {
		x, y := (i%meta.Columns)*meta.CellW, (i/meta.Columns)*meta.CellH
		d.Dot = fixed.P(x, y+asc)
		d.DrawString(string(r))
	}
	save("font_"+name+".png", img)
	b, err := json.Marshal(meta)
	must(err)
	must(os.WriteFile(filepath.Join(out, "font_"+name+".json"), b, 0o644))
}

// ---- Zeichenhilfen ----

type pen struct {
	img *image.RGBA
	z   *vector.Rasterizer
}

func newPen(w, h int) *pen {
	return &pen{img: image.NewRGBA(image.Rect(0, 0, w, h)), z: vector.NewRasterizer(w, h)}
}

func (p *pen) fill(c color.Color) {
	p.z.Draw(p.img, p.img.Bounds(), image.NewUniform(c), image.Point{})
	p.z.Reset(p.img.Bounds().Dx(), p.img.Bounds().Dy())
}

func (p *pen) circle(cx, cy, r float64, c color.Color) {
	const n = 64
	for i := 0; i <= n; i++ {
		a := 2 * math.Pi * float64(i) / n
		x, y := float32(cx+r*math.Cos(a)), float32(cy+r*math.Sin(a))
		if i == 0 {
			p.z.MoveTo(x, y)
		} else {
			p.z.LineTo(x, y)
		}
	}
	p.z.ClosePath()
	p.fill(c)
}

func (p *pen) ellipse(cx, cy, rx, ry float64, c color.Color) {
	const n = 64
	for i := 0; i <= n; i++ {
		a := 2 * math.Pi * float64(i) / n
		x, y := float32(cx+rx*math.Cos(a)), float32(cy+ry*math.Sin(a))
		if i == 0 {
			p.z.MoveTo(x, y)
		} else {
			p.z.LineTo(x, y)
		}
	}
	p.z.ClosePath()
	p.fill(c)
}

func (p *pen) poly(c color.Color, pts ...float64) {
	p.z.MoveTo(float32(pts[0]), float32(pts[1]))
	for i := 2; i+1 < len(pts); i += 2 {
		p.z.LineTo(float32(pts[i]), float32(pts[i+1]))
	}
	p.z.ClosePath()
	p.fill(c)
}

func (p *pen) rrect(x0, y0, x1, y1, r float64, c color.Color) {
	const n = 8
	corner := func(cx, cy, a0 float64, first bool) {
		for i := 0; i <= n; i++ {
			a := a0 + math.Pi/2*float64(i)/n
			x, y := float32(cx+r*math.Cos(a)), float32(cy+r*math.Sin(a))
			if first && i == 0 {
				p.z.MoveTo(x, y)
			} else {
				p.z.LineTo(x, y)
			}
		}
	}
	corner(x1-r, y0+r, -math.Pi/2, true)
	corner(x1-r, y1-r, 0, false)
	corner(x0+r, y1-r, math.Pi/2, false)
	corner(x0+r, y0+r, math.Pi, false)
	p.z.ClosePath()
	p.fill(c)
}

// line zeichnet eine Linie der Breite w als Viereck.
func (p *pen) line(x0, y0, x1, y1, w float64, c color.Color) {
	dx, dy := x1-x0, y1-y0
	l := math.Hypot(dx, dy)
	nx, ny := -dy/l*w/2, dx/l*w/2
	p.poly(c, x0+nx, y0+ny, x1+nx, y1+ny, x1-nx, y1-ny, x0-nx, y0-ny)
}

func hex(v uint32) color.RGBA {
	return color.RGBA{uint8(v >> 16), uint8(v >> 8), uint8(v), 255}
}

var (
	orange = hex(0xE95420)
	white  = hex(0xFFFFFF)
)

// ---- Logo ----

// logo zeichnet den „Circle of Friends“ in einem orangefarbenen Kreis.
func logo(size int) *image.RGBA {
	p := newPen(size, size)
	s := float64(size)
	c := s / 2
	p.circle(c, c, s/2, orange)
	ringR, ringW := s*0.27, s*0.075
	// Ring als dicker Kreis: außen weiß, innen wieder orange
	p.circle(c, c, ringR+ringW/2, white)
	p.circle(c, c, ringR-ringW/2, orange)
	for i := 0; i < 3; i++ {
		a := -math.Pi/2 + float64(i)*2*math.Pi/3 + math.Pi/6
		hx, hy := c+ringR*1.12*math.Cos(a), c+ringR*1.12*math.Sin(a)
		p.circle(hx, hy, s*0.12, orange) // Lücke im Ring um den Kopf
		p.circle(hx, hy, s*0.085, white) // Kopf
	}
	return p.img
}

// ---- Icons (48×48) ----

func icons() {
	const n = 48
	// Terminal
	p := newPen(n, n)
	p.rrect(3, 6, 45, 42, 5, hex(0x3A3A3A))
	p.rrect(5, 11, 43, 40, 3, hex(0x300A24))
	p.line(11, 18, 18, 24, 2.6, white)
	p.line(18, 24, 11, 30, 2.6, white)
	p.line(21, 31, 31, 31, 2.6, white)
	save("icon_terminal.png", p.img)

	// Ordner
	p = newPen(n, n)
	p.rrect(4, 9, 22, 18, 3, hex(0xC34113))
	p.rrect(4, 13, 44, 40, 4, orange)
	p.rrect(4, 18, 44, 40, 4, hex(0xF0753F))
	save("icon_folder.png", p.img)

	// Papierkorb
	p = newPen(n, n)
	p.rrect(10, 8, 38, 13, 2, hex(0x9A9A9A))
	p.rrect(20, 4, 28, 9, 2, hex(0x9A9A9A))
	p.poly(hex(0xBDBDBD), 12, 14, 36, 14, 34, 43, 14, 43)
	for _, x := range []float64{19, 24, 29} {
		p.line(x, 18, x, 39, 2, hex(0x8A8A8A))
	}
	save("icon_trash.png", p.img)

	// Einstellungen (Zahnrad)
	p = newPen(n, n)
	for i := 0; i < 8; i++ {
		a := float64(i) * math.Pi / 4
		p.line(24+10*math.Cos(a), 24+10*math.Sin(a), 24+19*math.Cos(a), 24+19*math.Sin(a), 7, hex(0x8C8C8C))
	}
	p.circle(24, 24, 14, hex(0x8C8C8C))
	p.circle(24, 24, 6, white)
	save("icon_settings.png", p.img)

	// Browser (Globus)
	p = newPen(n, n)
	p.circle(24, 24, 20, hex(0x2A7FD4))
	p.ellipse(24, 24, 9, 20, hex(0x4C9BE8))
	p.ellipse(24, 24, 3, 20, hex(0x2A7FD4))
	p.line(4, 24, 44, 24, 2, hex(0x9CCBF5))
	p.line(8, 14, 40, 14, 1.6, hex(0x9CCBF5))
	p.line(8, 34, 40, 34, 1.6, hex(0x9CCBF5))
	p.poly(orange, 30, 6, 44, 18, 40, 30, 34, 16)
	save("icon_browser.png", p.img)

	// Textdatei
	p = newPen(n, n)
	p.poly(white, 10, 4, 30, 4, 39, 13, 39, 44, 10, 44)
	p.poly(hex(0xD0D0D0), 30, 4, 39, 13, 30, 13)
	for y := 19.0; y <= 37; y += 6 {
		p.line(15, y, 34, y, 2, hex(0x9A9A9A))
	}
	save("icon_text.png", p.img)

	// Geldbörse
	p = newPen(n, n)
	p.rrect(5, 12, 43, 40, 5, hex(0x7A4A24))
	p.rrect(26, 20, 45, 32, 4, hex(0x9C6234))
	p.circle(33, 26, 3, hex(0xF5C542))
	save("icon_wallet.png", p.img)

	// Alle Anwendungen (Punkteraster)
	p = newPen(n, n)
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			p.circle(12+float64(i)*12, 12+float64(j)*12, 3.5, white)
		}
	}
	save("icon_apps.png", p.img)

	// Bildbetrachter
	p = newPen(n, n)
	p.rrect(4, 8, 44, 40, 4, hex(0x3E8E5E))
	p.poly(hex(0x2D6B47), 6, 38, 18, 20, 28, 32, 34, 26, 42, 38)
	p.circle(33, 16, 4, hex(0xF5C542))
	save("icon_image.png", p.img)

	// Aktualisierung (Pfeil nach unten in orangem Kreis)
	p = newPen(n, n)
	p.circle(24, 24, 20, orange)
	p.line(24, 11, 24, 30, 4, white)
	p.poly(white, 15, 25, 33, 25, 24, 36)
	save("icon_update.png", p.img)
}
