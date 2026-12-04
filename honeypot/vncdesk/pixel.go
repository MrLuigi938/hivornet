package vncdesk

import (
	"encoding/binary"
	"errors"
	"image"
	"math/bits"
)

// PixelFormat ist das RFB-Pixelformat (RFC 6143, 7.4). Unterstützt werden nur
// Echtfarben mit 8, 16 oder 32 Bit pro Pixel; Farbpaletten nicht.
type PixelFormat struct {
	BPP, Depth             uint8
	BigEndian, TrueColour  bool
	RMax, GMax, BMax       uint16
	RShift, GShift, BShift uint8
}

// DefaultFormat: 32 Bit, 24 Bit Farbtiefe, Little Endian (wie die meisten VNC-Server).
var DefaultFormat = PixelFormat{BPP: 32, Depth: 24, TrueColour: true, RMax: 255, GMax: 255, BMax: 255, RShift: 16, GShift: 8, BShift: 0}

// Bytes ist die 16-Byte-Darstellung für ServerInit.
func (pf PixelFormat) Bytes() []byte {
	b := make([]byte, 16)
	b[0], b[1] = pf.BPP, pf.Depth
	if pf.BigEndian {
		b[2] = 1
	}
	if pf.TrueColour {
		b[3] = 1
	}
	binary.BigEndian.PutUint16(b[4:], pf.RMax)
	binary.BigEndian.PutUint16(b[6:], pf.GMax)
	binary.BigEndian.PutUint16(b[8:], pf.BMax)
	b[10], b[11], b[12] = pf.RShift, pf.GShift, pf.BShift
	return b
}

var errPixelFormat = errors.New("nicht unterstütztes Pixelformat")

// ParseFormat liest ein Pixelformat aus SetPixelFormat und prüft es streng: Jeder
// Kanal muss mit seiner Verschiebung in die Pixelbreite passen.
func ParseFormat(b []byte) (PixelFormat, error) {
	if len(b) < 16 {
		return PixelFormat{}, errPixelFormat
	}
	pf := PixelFormat{
		BPP: b[0], Depth: b[1], BigEndian: b[2] != 0, TrueColour: b[3] != 0,
		RMax: binary.BigEndian.Uint16(b[4:]), GMax: binary.BigEndian.Uint16(b[6:]), BMax: binary.BigEndian.Uint16(b[8:]),
		RShift: b[10], GShift: b[11], BShift: b[12],
	}
	if pf.BPP != 8 && pf.BPP != 16 && pf.BPP != 32 || !pf.TrueColour {
		return PixelFormat{}, errPixelFormat
	}
	for _, ch := range [3]struct {
		max   uint16
		shift uint8
	}{{pf.RMax, pf.RShift}, {pf.GMax, pf.GShift}, {pf.BMax, pf.BShift}} {
		if ch.max == 0 || int(ch.shift)+bits.Len16(ch.max) > int(pf.BPP) {
			return PixelFormat{}, errPixelFormat
		}
	}
	return pf, nil
}

// BytesPerPixel für die Größenberechnung.
func (pf PixelFormat) BytesPerPixel() int { return int(pf.BPP) / 8 }

// Append hängt die Pixel von img im Format pf an dst an (Raw-Kodierung).
func (pf PixelFormat) Append(dst []byte, img *image.RGBA) []byte {
	r := img.Rect
	for y := r.Min.Y; y < r.Max.Y; y++ {
		row := img.Pix[(y-r.Min.Y)*img.Stride:]
		for x := 0; x < r.Dx(); x++ {
			p := row[x*4:]
			v := (uint32(p[0])*uint32(pf.RMax)+127)/255<<pf.RShift |
				(uint32(p[1])*uint32(pf.GMax)+127)/255<<pf.GShift |
				(uint32(p[2])*uint32(pf.BMax)+127)/255<<pf.BShift
			switch pf.BPP {
			case 8:
				dst = append(dst, byte(v))
			case 16:
				if pf.BigEndian {
					dst = binary.BigEndian.AppendUint16(dst, uint16(v))
				} else {
					dst = binary.LittleEndian.AppendUint16(dst, uint16(v))
				}
			default:
				if pf.BigEndian {
					dst = binary.BigEndian.AppendUint32(dst, v)
				} else {
					dst = binary.LittleEndian.AppendUint32(dst, v)
				}
			}
		}
	}
	return dst
}
