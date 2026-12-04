// Paket vncdesk zeichnet den falschen Desktop des VNC-Honeypots: eine leichte, nur
// nachgebaute Oberfläche im Stil von Ubuntu mit Fenstern, auf die man klicken kann, und
// versteckten Memes. Hinter der Oberfläche läuft nichts: Klicks und Tasten ändern nur
// den Zustand dieser Struktur, nichts wird ausgeführt, nichts wird nachgeladen.
//
// Bilder kommen fest eingebettet aus drei Ordnern:
//   - assets/       vom Generator tools/vncassets erzeugt (Schrift, Logo, Icons)
//   - memes/        Meme-Bilder (PNG, JPEG oder GIF), erscheinen im Bildbetrachter
//   - hintergrund/  optional eigene Hintergrundbilder (jede Sitzung bekommt zufällig eines)
//
// Neue Bilder wirken erst nach dem nächsten Bauen des Honeypots.
package vncdesk

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/color/palette"
	"image/draw"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
)

//go:embed assets
var assetFS embed.FS

//go:embed memes hintergrund
var userFS embed.FS

// Grenzen für eingebettete Bilder (auch eigene sollen den Pi nicht überfordern).
const (
	maxImageBytes = 5 << 20 // Dateigröße
	maxImageSide  = 2048    // Breite und Höhe vor dem Verkleinern (Speicherspitze beim Laden)
	maxMemes      = 40
	maxWallpapers = 8 // je Hintergrund 1,9 MB Speicher
	memeW, memeH  = 420, 300
	screenW       = 800
	screenH       = 600
	fontFallback  = '?'
	glyphNotFound = -1
)

// Font ist ein Schrift-Atlas aus dem Generator: Graustufen-Maske mit festen Zellen.
type Font struct {
	mask    *image.Alpha
	cellW   int
	H       int
	Ascent  int
	columns int
	index   map[rune]int
	adv     []int
}

type assetSet struct {
	sans, bold, big, mono *Font
	logo, logoSmall       *image.RGBA
	icons                 map[string]*image.RGBA
	memes                 []*image.Paletted // 256 Farben: ein Viertel des Speichers
	memeNames             []string
	bases                 []*image.Paletted // je Hintergrund: Bild, Leisten, Dock und Desktop-Icons
}

var (
	loadOnce sync.Once
	assets   *assetSet
	loadErr  error
)

// Load lädt die Bilder einmal und baut den gemeinsamen Hintergrund. Mehrfach aufrufbar.
func Load() error {
	loadOnce.Do(func() {
		a, wps, err := loadAssets()
		if err == nil {
			if len(wps) == 0 {
				wps = []*image.RGBA{nil} // eingebauter Verlauf mit Logo
			}
			for _, wp := range wps {
				a.bases = append(a.bases, drawBase(a, wp))
			}
		}
		assets, loadErr = a, err
	})
	return loadErr
}

func loadAssets() (*assetSet, []*image.RGBA, error) {
	a := &assetSet{icons: map[string]*image.RGBA{}}
	var err error
	for _, f := range []struct {
		dst  **Font
		name string
	}{{&a.sans, "sans"}, {&a.bold, "bold"}, {&a.big, "big"}, {&a.mono, "mono"}} {
		if *f.dst, err = loadFont(f.name); err != nil {
			return nil, nil, err
		}
	}
	if a.logo, err = loadPNG("assets/logo.png"); err != nil {
		return nil, nil, err
	}
	if a.logoSmall, err = loadPNG("assets/logo_small.png"); err != nil {
		return nil, nil, err
	}
	for _, n := range []string{"terminal", "folder", "trash", "settings", "browser", "text", "wallet", "apps", "image", "update"} {
		if a.icons[n], err = loadPNG("assets/icon_" + n + ".png"); err != nil {
			return nil, nil, err
		}
	}
	// Memes aus memes/ in alphabetischer Reihenfolge
	for _, name := range imageFiles(userFS, "memes") {
		if len(a.memes) >= maxMemes {
			break
		}
		img, err := decodeLimited(userFS, path.Join("memes", name))
		if err != nil {
			continue // ein kaputtes Bild soll den Desktop nicht verhindern
		}
		a.memes = append(a.memes, quantize(fit(img, memeW, memeH), nil))
		a.memeNames = append(a.memeNames, name)
	}
	// Eigene Hintergründe: jede Sitzung bekommt zufällig einen davon
	var wps []*image.RGBA
	for _, name := range imageFiles(userFS, "hintergrund") {
		if len(wps) >= maxWallpapers {
			break
		}
		if img, err := decodeLimited(userFS, path.Join("hintergrund", name)); err == nil {
			wps = append(wps, cover(img, screenW, screenH))
		}
	}
	return a, wps, nil
}

func loadFont(name string) (*Font, error) {
	var meta struct {
		CellW   int    `json:"cell_w"`
		CellH   int    `json:"cell_h"`
		Ascent  int    `json:"ascent"`
		Columns int    `json:"columns"`
		Chars   string `json:"chars"`
		Adv     []int  `json:"adv"`
	}
	b, err := assetFS.ReadFile("assets/font_" + name + ".json")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return nil, fmt.Errorf("font_%s.json: %w", name, err)
	}
	img, err := loadPNG("assets/font_" + name + ".png")
	if err != nil {
		return nil, err
	}
	gray := image.NewAlpha(img.Bounds())
	for i := 0; i < len(gray.Pix); i++ {
		gray.Pix[i] = img.Pix[i*4] // weiß auf schwarz: der Rotanteil ist die Deckkraft
	}
	f := &Font{mask: gray, cellW: meta.CellW, H: meta.CellH, Ascent: meta.Ascent, columns: meta.Columns, index: map[rune]int{}, adv: meta.Adv}
	for i, r := range []rune(meta.Chars) {
		f.index[r] = i
	}
	if len(f.adv) != len(f.index) || f.columns <= 0 {
		return nil, fmt.Errorf("font_%s: Metriken passen nicht zum Atlas", name)
	}
	return f, nil
}

func loadPNG(name string) (*image.RGBA, error) {
	img, err := decodeLimited(assetFS, name)
	if err != nil {
		return nil, err
	}
	return toRGBA(img), nil
}

// imageFiles listet Bilddateien eines Ordners in natürlicher Reihenfolge (2.jpg vor
// 10.jpg, Groß- und Kleinschreibung egal), ohne README und Unterordner.
func imageFiles(fsys fs.FS, dir string) []string {
	ents, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		n := strings.ToLower(e.Name())
		if e.IsDir() || !(strings.HasSuffix(n, ".png") || strings.HasSuffix(n, ".jpg") || strings.HasSuffix(n, ".jpeg") || strings.HasSuffix(n, ".gif")) {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Slice(out, func(i, j int) bool { return naturalLess(out[i], out[j]) })
	return out
}

// decodeLimited liest ein Bild nur, wenn Datei und Abmessungen in den Grenzen liegen
// (Schutz vor Dekomprimierungsbomben, auch bei eigenen Bildern).
func decodeLimited(fsys fs.FS, name string) (image.Image, error) {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	if len(b) > maxImageBytes {
		return nil, fmt.Errorf("%s: größer als %d Bytes", name, maxImageBytes)
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxImageSide || cfg.Height > maxImageSide {
		return nil, fmt.Errorf("%s: %d×%d ist zu groß", name, cfg.Width, cfg.Height)
	}
	img, _, err := image.Decode(bytes.NewReader(b))
	return img, err
}

func toRGBA(img image.Image) *image.RGBA {
	if r, ok := img.(*image.RGBA); ok && r.Rect.Min == (image.Point{}) {
		return r
	}
	b := img.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(out, out.Rect, img, b.Min, draw.Src)
	return out
}

// fit verkleinert img so, dass es in w×h passt (Seitenverhältnis bleibt, nie vergrößert
// über das Doppelte).
func fit(img image.Image, w, h int) *image.RGBA {
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	scale := min(float64(w)/float64(sw), float64(h)/float64(sh), 2)
	dw, dh := max(1, int(float64(sw)*scale)), max(1, int(float64(sh)*scale))
	return resample(img, b, dw, dh)
}

// cover füllt w×h ganz aus und schneidet den Rest mittig ab.
func cover(img image.Image, w, h int) *image.RGBA {
	b := img.Bounds()
	scale := max(float64(w)/float64(b.Dx()), float64(h)/float64(b.Dy()))
	cw, ch := int(float64(w)/scale), int(float64(h)/scale)
	x0, y0 := b.Min.X+(b.Dx()-cw)/2, b.Min.Y+(b.Dy()-ch)/2
	return resample(img, image.Rect(x0, y0, x0+cw, y0+ch), w, h)
}

// resample skaliert den Ausschnitt src auf dw×dh: beim Verkleinern Mittelwert über die
// Quellpixel (Box-Filter), beim Vergrößern nächster Nachbar. Alpha wird auf Weiß
// verrechnet, das Ergebnis ist deckend.
func resample(img image.Image, src image.Rectangle, dw, dh int) *image.RGBA {
	in := toRGBA(img)
	off := img.Bounds().Min
	src = src.Sub(off)
	out := image.NewRGBA(image.Rect(0, 0, dw, dh))
	sw, sh := src.Dx(), src.Dy()
	for y := 0; y < dh; y++ {
		y0 := src.Min.Y + y*sh/dh
		y1 := max(y0+1, src.Min.Y+(y+1)*sh/dh)
		for x := 0; x < dw; x++ {
			x0 := src.Min.X + x*sw/dw
			x1 := max(x0+1, src.Min.X+(x+1)*sw/dw)
			var r, g, bl, n uint32
			for yy := y0; yy < y1; yy++ {
				p := in.Pix[yy*in.Stride+x0*4:]
				for xx := x0; xx < x1; xx++ {
					a := uint32(p[3])
					r += (uint32(p[0])*a + 255*(255-a)) / 255
					g += (uint32(p[1])*a + 255*(255-a)) / 255
					bl += (uint32(p[2])*a + 255*(255-a)) / 255
					n++
					p = p[4:]
				}
			}
			o := out.Pix[y*out.Stride+x*4:]
			o[0], o[1], o[2], o[3] = uint8(r/n), uint8(g/n), uint8(bl/n), 255
		}
	}
	return out
}

// ---- Schrift ----

func (f *Font) glyph(r rune) int {
	if i, ok := f.index[r]; ok {
		return i
	}
	if i, ok := f.index[fontFallback]; ok {
		return i
	}
	return glyphNotFound
}

// Width ist die Breite von s in Pixeln.
func (f *Font) Width(s string) int {
	w := 0
	for _, r := range s {
		if i := f.glyph(r); i >= 0 {
			w += f.adv[i]
		}
	}
	return w
}

// Clip kürzt s auf höchstens w Pixel (mit „…“ am Ende, wenn gekürzt wurde).
func (f *Font) Clip(s string, w int) string {
	if f.Width(s) <= w {
		return s
	}
	rs := []rune(s)
	for len(rs) > 0 && f.Width(string(rs)+"…") > w {
		rs = rs[:len(rs)-1]
	}
	return string(rs) + "…"
}

// Wrap bricht s an Leerzeichen (notfalls mitten im Wort) auf Zeilen von höchstens w Pixeln.
func (f *Font) Wrap(s string, w int) []string {
	var lines []string
	cur := ""
	for _, word := range strings.Fields(s) {
		try := word
		if cur != "" {
			try = cur + " " + word
		}
		if f.Width(try) <= w {
			cur = try
			continue
		}
		if cur != "" {
			lines = append(lines, cur)
		}
		for f.Width(word) > w { // überlanges Wort hart trennen
			rs := []rune(word)
			n := len(rs)
			for n > 1 && f.Width(string(rs[:n])) > w {
				n--
			}
			lines = append(lines, string(rs[:n]))
			word = string(rs[n:])
		}
		cur = word
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// ---- Zeichenfläche ----

// Canvas zeichnet in einen Ausschnitt des Bildschirms. Mit img == nil wird nichts
// gezeichnet; so liefern dieselben Funktionen nur die Klickflächen.
type Canvas struct {
	img *image.RGBA
}

func (c *Canvas) on(r image.Rectangle) bool {
	return c != nil && c.img != nil && r.Overlaps(c.img.Rect)
}

func (c *Canvas) Fill(r image.Rectangle, col color.RGBA) {
	if c.on(r) {
		draw.Draw(c.img, r, image.NewUniform(col), image.Point{}, draw.Src)
	}
}

// Frame zeichnet einen Rahmen von 1 px.
func (c *Canvas) Frame(r image.Rectangle, col color.RGBA) {
	c.Fill(image.Rect(r.Min.X, r.Min.Y, r.Max.X, r.Min.Y+1), col)
	c.Fill(image.Rect(r.Min.X, r.Max.Y-1, r.Max.X, r.Max.Y), col)
	c.Fill(image.Rect(r.Min.X, r.Min.Y, r.Min.X+1, r.Max.Y), col)
	c.Fill(image.Rect(r.Max.X-1, r.Min.Y, r.Max.X, r.Max.Y), col)
}

// Image zeichnet img mit seiner Transparenz an die Stelle at.
func (c *Canvas) Image(img *image.RGBA, at image.Point) {
	r := image.Rectangle{at, at.Add(img.Rect.Size())}
	if c.on(r) {
		draw.Draw(c.img, r, img, img.Rect.Min, draw.Over)
	}
}

// ImageAlpha zeichnet img mit zusätzlicher Deckkraft a (0–255).
func (c *Canvas) ImageAlpha(img *image.RGBA, at image.Point, a uint8) {
	r := image.Rectangle{at, at.Add(img.Rect.Size())}
	if c.on(r) {
		draw.DrawMask(c.img, r, img, img.Rect.Min, image.NewUniform(color.Alpha{a}), image.Point{}, draw.Over)
	}
}

// Text schreibt s mit der Oberkante bei y und gibt die Breite zurück.
func (c *Canvas) Text(f *Font, x, y int, s string, col color.RGBA) int {
	w := f.Width(s)
	if !c.on(image.Rect(x, y, x+w, y+f.H)) {
		return w
	}
	src := image.NewUniform(col)
	for _, r := range s {
		i := f.glyph(r)
		if i < 0 {
			continue
		}
		if r != ' ' {
			mp := image.Pt((i%f.columns)*f.cellW, (i/f.columns)*f.H)
			draw.DrawMask(c.img, image.Rect(x, y, x+f.cellW, y+f.H), src, image.Point{}, f.mask, mp, draw.Over)
		}
		x += f.adv[i]
	}
	return w
}

// CText schreibt s waagrecht zentriert in r (senkrecht mittig).
func (c *Canvas) CText(f *Font, r image.Rectangle, s string, col color.RGBA) {
	s = f.Clip(s, r.Dx())
	c.Text(f, r.Min.X+(r.Dx()-f.Width(s))/2, r.Min.Y+(r.Dy()-f.H)/2, s, col)
}

// naturalLess vergleicht Dateinamen so, wie man sie nummeriert: Ziffernfolgen als Zahlen,
// alles andere ohne Rücksicht auf Groß- und Kleinschreibung.
func naturalLess(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	for a != "" && b != "" {
		da, db := digitPrefix(a), digitPrefix(b)
		if da != "" && db != "" {
			na, nb := strings.TrimLeft(da, "0"), strings.TrimLeft(db, "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			a, b = a[len(da):], b[len(db):]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digitPrefix(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// ---- 256 Farben ----

// uiColors kommen exakt in die Palette (Leisten, Dock, Text, Orange).
var uiColors = []color.Color{
	color.RGBA{0x1D, 0x1D, 0x1D, 255}, color.RGBA{0x26, 0x26, 0x26, 255}, color.RGBA{0x3A, 0x3A, 0x3A, 255},
	color.RGBA{0xFF, 0xFF, 0xFF, 255}, color.RGBA{0, 0, 0, 255}, color.RGBA{0xE9, 0x54, 0x20, 255},
	color.RGBA{0xEF, 0x29, 0x29, 255}, color.RGBA{0x80, 0x80, 0x80, 255}, color.RGBA{0xC0, 0xC0, 0xC0, 255},
}

var desktopPalette = func() color.Palette {
	p := append(color.Palette{}, uiColors...)
	for _, c := range palette.Plan9 {
		if len(p) == 256 {
			break
		}
		if p.Convert(c) != c {
			p = append(p, c)
		}
	}
	return p
}()

// quantize wandelt ein Bild in 256 Farben (ein Byte je Pixel statt vier). Fotos werden
// mit Fehlerstreuung (Floyd-Steinberg) gerastert; die Bereiche keep nur auf die nächste
// Farbe gesetzt, damit Schrift und Flächen dort nicht flimmern.
func quantize(img *image.RGBA, keep []image.Rectangle) *image.Paletted {
	out := image.NewPaletted(img.Rect, desktopPalette)
	draw.FloydSteinberg.Draw(out, out.Rect, img, img.Rect.Min)
	for _, r := range keep {
		r = r.Intersect(img.Rect)
		draw.Draw(out, r, img, r.Min, draw.Src)
	}
	return out
}

// blitPaletted kopiert den Ausschnitt r aus src (ab sp) nach dst, deutlich schneller
// als draw.Draw für Palettenbilder.
func blitPaletted(dst *image.RGBA, r image.Rectangle, src *image.Paletted, sp image.Point) {
	orig := r.Min
	if r = r.Intersect(dst.Rect); r.Empty() {
		return
	}
	sp = sp.Add(r.Min.Sub(orig))
	sr := image.Rectangle{sp, sp.Add(r.Size())}.Intersect(src.Rect)
	if sr.Empty() {
		return
	}
	r.Min = r.Min.Add(sr.Min.Sub(sp))
	r.Max = r.Min.Add(sr.Size())
	sp = sr.Min
	var lut [256][4]byte
	for i, c := range src.Palette {
		cr, cg, cb, ca := c.RGBA()
		lut[i] = [4]byte{byte(cr >> 8), byte(cg >> 8), byte(cb >> 8), byte(ca >> 8)}
	}
	for y := 0; y < r.Dy(); y++ {
		si := src.PixOffset(sp.X, sp.Y+y)
		di := dst.PixOffset(r.Min.X, r.Min.Y+y)
		for x := 0; x < r.Dx(); x++ {
			copy(dst.Pix[di+x*4:di+x*4+4], lut[src.Pix[si+x]][:])
		}
	}
}

// Paletted zeichnet ein deckendes 256-Farben-Bild an die Stelle at.
func (c *Canvas) Paletted(img *image.Paletted, at image.Point) {
	r := image.Rectangle{at, at.Add(img.Rect.Size())}
	if !c.on(r) {
		return
	}
	cl := r.Intersect(c.img.Rect)
	blitPaletted(c.img, cl, img, img.Rect.Min.Add(cl.Min.Sub(at)))
}
