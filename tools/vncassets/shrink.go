package main

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"

	xdraw "golang.org/x/image/draw"
)

// shrink verkleinert die eigenen Bilder des VNC-Desktops auf die Größe, in der der
// Honeypot sie zeigt, und speichert JPEG mit Qualität 70 neu. Eine Datei wird nur
// ersetzt, wenn sie dadurch kleiner wird.
//
//	go run . -shrink ../../honeypot/vncdesk
func shrink(dir string) {
	for _, job := range []struct {
		sub   string
		w, h  int
		cover bool // Bildschirm ganz füllen (Hintergrund) statt einpassen (Meme)
	}{{"memes", 420, 300, false}, {"hintergrund", 800, 600, true}} {
		files, _ := filepath.Glob(filepath.Join(dir, job.sub, "*"))
		for _, f := range files {
			shrinkFile(f, job.w, job.h, job.cover)
		}
	}
}

func shrinkFile(f string, w, h int, cover bool) {
	ext := strings.ToLower(filepath.Ext(f))
	if ext != ".jpg" && ext != ".jpeg" && ext != ".png" {
		return
	}
	old, err := os.ReadFile(f)
	must(err)
	img, _, err := image.Decode(bytes.NewReader(old))
	if err != nil {
		fmt.Printf("%s: übersprungen (%v)\n", f, err)
		return
	}
	b := img.Bounds()
	src := b
	sw, sh := float64(b.Dx()), float64(b.Dy())
	scale := min(float64(w)/sw, float64(h)/sh)
	if cover {
		scale = max(float64(w)/sw, float64(h)/sh)
	}
	dw, dh := int(sw*scale+0.5), int(sh*scale+0.5)
	if cover {
		// Ausschnitt, der nach dem Skalieren genau w×h ergibt
		cw, ch := int(float64(w)/scale), int(float64(h)/scale)
		x0, y0 := b.Min.X+(b.Dx()-cw)/2, b.Min.Y+(b.Dy()-ch)/2
		src, dw, dh = image.Rect(x0, y0, x0+cw, y0+ch), w, h
	}
	out := img
	if scale < 1 {
		dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
		xdraw.CatmullRom.Scale(dst, dst.Rect, img, src, xdraw.Src, nil)
		out = dst
	}
	var buf bytes.Buffer
	if ext == ".png" {
		must((&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&buf, out))
	} else {
		must(jpeg.Encode(&buf, out, &jpeg.Options{Quality: 70}))
	}
	if buf.Len() >= len(old) {
		fmt.Printf("%-50s %7d Bytes, bleibt\n", filepath.Base(f), len(old))
		return
	}
	must(os.WriteFile(f, buf.Bytes(), 0o644))
	fmt.Printf("%-50s %7d -> %6d Bytes (%d×%d)\n", filepath.Base(f), len(old), buf.Len(), out.Bounds().Dx(), out.Bounds().Dy())
}
