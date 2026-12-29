package main

// Kleiner BSON-Leser und -Schreiber für proto_mongo.go. Der Leser nimmt nur, was MongoDB auch
// annähme, und hat feste Grenzen: Größe gibt der Aufrufer vor, Tiefe bsonMaxDepth, Felder je
// Nachricht bsonMaxElems (alle Ebenen zusammen).

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	bsonMaxDepth = 32
	bsonMaxElems = 4000
)

type (
	bElem struct {
		k string
		v any
	}
	bDoc  []bElem // Reihenfolge der Felder zählt (das erste ist der Befehl)
	bArr  []any
	bOID  [12]byte
	bDate int64 // Millisekunden
	bBin  struct {
		sub byte
		b   []byte
	}
	bRaw struct { // seltene Typen: unverändert durchgereicht
		t byte
		b []byte
	}
)

var errBSON = errors.New("ungültiges BSON")

func (d bDoc) get(k string) any {
	for _, e := range d {
		if e.k == k {
			return e.v
		}
	}
	return nil
}

func (d bDoc) str(k string) string { s, _ := d.get(k).(string); return s }
func (d bDoc) doc(k string) bDoc   { s, _ := d.get(k).(bDoc); return s }
func (d bDoc) arr(k string) bArr   { s, _ := d.get(k).(bArr); return s }

// num liest eine Zahl beliebigen Typs (Grenzen: ±1<<31, NaN wird 0).
func (d bDoc) num(k string) int {
	const lim = 1 << 30
	switch x := d.get(k).(type) {
	case int32:
		return int(max(-lim, min(lim, x)))
	case int64:
		return int(max(-lim, min(lim, x)))
	case float64:
		if x > -lim && x < lim {
			return int(x)
		}
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

// bsonLen: angekündigte Länge des Dokuments am Anfang von b, 0 bei Unsinn.
func bsonLen(b []byte) int {
	if len(b) < 5 {
		return 0
	}
	n := binary.LittleEndian.Uint32(b)
	if n < 5 || uint64(n) > uint64(len(b)) || b[n-1] != 0 {
		return 0
	}
	return int(n)
}

type bsonReader struct{ elems int }

// bsonParse liest ein Dokument am Anfang von b und liefert den Rest dahinter.
func (r *bsonReader) parse(b []byte) (bDoc, []byte, error) {
	n := bsonLen(b)
	if n == 0 {
		return nil, nil, errBSON
	}
	d, err := r.doc(b[4:n-1], 0)
	return d, b[n:], err
}

func (r *bsonReader) doc(b []byte, depth int) (bDoc, error) {
	if depth > bsonMaxDepth {
		return nil, errBSON
	}
	d := bDoc{}
	for len(b) > 0 {
		if r.elems++; r.elems > bsonMaxElems {
			return nil, errBSON
		}
		t := b[0]
		i := bytes.IndexByte(b[1:], 0)
		if i < 0 {
			return nil, errBSON
		}
		k := string(b[1 : 1+i])
		v, n, err := r.value(t, b[i+2:], depth)
		if err != nil {
			return nil, err
		}
		d = append(d, bElem{k, v})
		b = b[i+2+n:]
	}
	return d, nil
}

func (r *bsonReader) value(t byte, b []byte, depth int) (any, int, error) {
	fixed := map[byte]int{0x01: 8, 0x06: 0, 0x07: 12, 0x08: 1, 0x09: 8, 0x0A: 0, 0x10: 4, 0x11: 8, 0x12: 8, 0x13: 16, 0x7F: 0, 0xFF: 0}
	if n, ok := fixed[t]; ok {
		if len(b) < n {
			return nil, 0, errBSON
		}
		switch t {
		case 0x01:
			return math.Float64frombits(binary.LittleEndian.Uint64(b)), n, nil
		case 0x07:
			return bOID(b[:12]), n, nil
		case 0x08:
			return b[0] != 0, n, nil
		case 0x09:
			return bDate(binary.LittleEndian.Uint64(b)), n, nil
		case 0x0A:
			return nil, n, nil
		case 0x10:
			return int32(binary.LittleEndian.Uint32(b)), n, nil
		case 0x12:
			return int64(binary.LittleEndian.Uint64(b)), n, nil
		}
		return bRaw{t, bytes.Clone(b[:n])}, n, nil
	}
	switch t {
	case 0x02, 0x0D, 0x0E: // Text, JavaScript, Symbol
		if len(b) < 5 {
			return nil, 0, errBSON
		}
		n := binary.LittleEndian.Uint32(b)
		if n < 1 || uint64(n) > uint64(len(b)-4) || b[3+n] != 0 {
			return nil, 0, errBSON
		}
		return string(b[4 : 3+n]), 4 + int(n), nil
	case 0x03, 0x04, 0x0F: // Dokument, Liste, JavaScript mit Gültigkeitsbereich
		if t == 0x0F {
			if len(b) < 4 {
				return nil, 0, errBSON
			}
			n := binary.LittleEndian.Uint32(b)
			if n < 14 || uint64(n) > uint64(len(b)) {
				return nil, 0, errBSON
			}
			return bRaw{t, bytes.Clone(b[:n])}, int(n), nil
		}
		n := bsonLen(b)
		if n == 0 {
			return nil, 0, errBSON
		}
		d, err := r.doc(b[4:n-1], depth+1)
		if err != nil {
			return nil, 0, err
		}
		if t == 0x03 {
			return d, n, nil
		}
		a := make(bArr, len(d))
		for i, e := range d {
			a[i] = e.v
		}
		return a, n, nil
	case 0x05:
		if len(b) < 5 {
			return nil, 0, errBSON
		}
		n := binary.LittleEndian.Uint32(b)
		if uint64(n) > uint64(len(b)-5) {
			return nil, 0, errBSON
		}
		return bBin{b[4], bytes.Clone(b[5 : 5+n])}, 5 + int(n), nil
	case 0x0B: // regulärer Ausdruck: zwei nullterminierte Texte
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return nil, 0, errBSON
		}
		j := bytes.IndexByte(b[i+1:], 0)
		if j < 0 {
			return nil, 0, errBSON
		}
		return bRaw{t, bytes.Clone(b[:i+j+2])}, i + j + 2, nil
	}
	return nil, 0, errBSON
}

// bsonEnc hängt d an b an.
func bsonEnc(b []byte, d bDoc) []byte {
	start := len(b)
	b = append(b, 0, 0, 0, 0)
	for _, e := range d {
		b = bsonElem(b, e.k, e.v)
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b[start:], uint32(len(b)-start))
	return b
}

func bsonElem(b []byte, k string, v any) []byte {
	le := binary.LittleEndian
	at := len(b)
	b = append(append(append(b, 0x0A), k...), 0)
	t := byte(0x0A)
	switch x := v.(type) {
	case nil:
	case float64:
		t, b = 0x01, le.AppendUint64(b, math.Float64bits(x))
	case string:
		t, b = 0x02, append(append(le.AppendUint32(b, uint32(len(x)+1)), x...), 0)
	case bDoc:
		t, b = 0x03, bsonEnc(b, x)
	case mongoRaw: // fertiges Dokument
		t, b = 0x03, append(b, x...)
	case bArr:
		start := len(b)
		b = append(b, 0, 0, 0, 0)
		for i, e := range x {
			b = bsonElem(b, strconv.Itoa(i), e)
		}
		b = append(b, 0)
		le.PutUint32(b[start:], uint32(len(b)-start))
		t = 0x04
	case bBin:
		t, b = 0x05, append(append(le.AppendUint32(b, uint32(len(x.b))), x.sub), x.b...)
	case bOID:
		t, b = 0x07, append(b, x[:]...)
	case bool:
		t = 0x08
		if x {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	case bDate:
		t, b = 0x09, le.AppendUint64(b, uint64(x))
	case int32:
		t, b = 0x10, le.AppendUint32(b, uint32(x))
	case int:
		t, b = 0x10, le.AppendUint32(b, uint32(x))
	case int64:
		t, b = 0x12, le.AppendUint64(b, uint64(x))
	case bRaw:
		t, b = x.t, append(b, x.b...)
	}
	b[at] = t
	return b
}

// bsonJSON schreibt einen Wert lesbar (wie mongosh), höchstens etwa max Zeichen.
func bsonJSON(v any, max int) string {
	var b strings.Builder
	bsonText(&b, v, max)
	return clip(b.String(), max)
}

func bsonText(b *strings.Builder, v any, max int) {
	if b.Len() > max {
		return
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		b.WriteString(jstr(clip(x, max)))
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case int32:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		b.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
	case bOID:
		b.WriteString(`ObjectId("` + hex.EncodeToString(x[:]) + `")`)
	case bDate:
		b.WriteString(`ISODate("` + time.UnixMilli(int64(x)).UTC().Format("2006-01-02T15:04:05.000Z") + `")`)
	case bBin:
		b.WriteString(`BinData(` + strconv.Itoa(int(x.sub)) + `, "` + hex.EncodeToString(x.b[:min(len(x.b), 64)]) + `")`)
	case bRaw:
		b.WriteString(`{"$type":` + strconv.Itoa(int(x.t)) + `}`)
	case bArr:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			if bsonText(b, e, max); b.Len() > max {
				return
			}
		}
		b.WriteByte(']')
	case bDoc:
		b.WriteByte('{')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(jstr(clip(e.k, 256)) + ": ")
			if bsonText(b, e.v, max); b.Len() > max {
				return
			}
		}
		b.WriteByte('}')
	}
}
