package main

// Kleiner QR-Code-Erzeuger (Byte-Modus, Fehlerkorrektur M, Versionen 1–10) für die Einrichtung des
// zweiten Faktors (totp.go). Eigene Umsetzung nach ISO/IEC 18004, damit weder eine Abhängigkeit noch
// ein fremder Dienst das Geheimnis zu sehen bekommt. Ergebnis: Matrix, true = dunkel.

import "errors"

// je Version (Index 1–10): Fehlerkorrektur-Codewörter je Block, dann Gruppen {Blöcke, Daten je Block}
var qrBlocks = [...]struct {
	ecc    int
	groups [2][2]int
}{
	{}, {10, [2][2]int{{1, 16}}}, {16, [2][2]int{{1, 28}}}, {26, [2][2]int{{1, 44}}}, {18, [2][2]int{{2, 32}}}, {24, [2][2]int{{2, 43}}},
	{16, [2][2]int{{4, 27}}}, {18, [2][2]int{{4, 31}}}, {22, [2][2]int{{2, 38}, {2, 39}}}, {22, [2][2]int{{3, 36}, {2, 37}}}, {26, [2][2]int{{4, 43}, {1, 44}}},
}
var qrAlign = [...][]int{nil, nil, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50}}

var qrExp, qrLog = func() (exp [512]byte, log [256]byte) {
	x := 1
	for i := 0; i < 255; i++ {
		exp[i], exp[i+255], log[x] = byte(x), byte(x), byte(i)
		if x <<= 1; x > 255 {
			x ^= 0x11d
		}
	}
	return
}()

func qrMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return qrExp[int(qrLog[a])+int(qrLog[b])]
}

// qrRS: Reed-Solomon-Prüfwörter der Länge n
func qrRS(data []byte, n int) []byte {
	gen := []byte{1}
	for i := 0; i < n; i++ {
		next := make([]byte, len(gen)+1)
		for j, g := range gen {
			next[j] ^= g
			next[j+1] ^= qrMul(g, qrExp[i])
		}
		gen = next
	}
	rem := make([]byte, n)
	for _, d := range data {
		f := d ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for j := range rem {
			rem[j] ^= qrMul(gen[j+1], f)
		}
	}
	return rem
}

func qrEncode(text string) ([][]bool, error) {
	version, capacity := 0, 0
	for v := 1; v < len(qrBlocks); v++ {
		b, total := qrBlocks[v], 0
		for _, g := range b.groups {
			total += g[0] * g[1]
		}
		head := 12 // Modus (4 Bit) und Länge (8 Bit, ab Version 10 16 Bit)
		if v >= 10 {
			head = 20
		}
		if head+8*len(text) <= 8*total {
			version, capacity = v, total
			break
		}
	}
	if version == 0 {
		return nil, errors.New("Text zu lang für den QR-Code")
	}
	// Datenbits
	var bits []bool
	put := func(v, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, v>>i&1 == 1)
		}
	}
	put(4, 4)
	if version >= 10 {
		put(len(text), 16)
	} else {
		put(len(text), 8)
	}
	for i := 0; i < len(text); i++ {
		put(int(text[i]), 8)
	}
	for i := 0; i < 4 && len(bits) < 8*capacity; i++ {
		bits = append(bits, false)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	for pad := 0xEC; len(bits) < 8*capacity; pad ^= 0xEC ^ 0x11 {
		put(pad, 8)
	}
	data := make([]byte, capacity)
	for i, b := range bits {
		if b {
			data[i/8] |= 0x80 >> (i % 8)
		}
	}
	// in Blöcke teilen, Prüfwörter anhängen, verschränken
	var blocks, checks [][]byte
	longest := 0
	for _, g := range qrBlocks[version].groups {
		for i := 0; i < g[0]; i++ {
			blocks = append(blocks, data[:g[1]])
			checks = append(checks, qrRS(data[:g[1]], qrBlocks[version].ecc))
			data = data[g[1]:]
			longest = max(longest, g[1])
		}
	}
	var out []byte
	for i := 0; i < longest; i++ {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := 0; i < qrBlocks[version].ecc; i++ {
		for _, c := range checks {
			out = append(out, c[i])
		}
	}

	// feste Muster
	size := 17 + 4*version
	m, fixed := make([][]bool, size), make([][]bool, size)
	for i := range m {
		m[i], fixed[i] = make([]bool, size), make([]bool, size)
	}
	set := func(x, y int, dark bool) {
		if x >= 0 && y >= 0 && x < size && y < size {
			m[y][x], fixed[y][x] = dark, true
		}
	}
	for i := 0; i < size; i++ {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				d := max(abs(dx), abs(dy))
				set(c[0]+dx, c[1]+dy, d != 2 && d != 4)
			}
		}
	}
	al := qrAlign[version]
	for i, ay := range al {
		for j, ax := range al {
			if i == 0 && j == 0 || i == 0 && j == len(al)-1 || i == len(al)-1 && j == 0 {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					set(ax+dx, ay+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	format := func(mask int) {
		v := mask // Fehlerkorrektur M = 00
		rem := v
		for i := 0; i < 10; i++ {
			rem = rem<<1 ^ (rem>>9)*0x537
		}
		f := (v<<10 | rem) ^ 0x5412
		bit := func(i int) bool { return f>>i&1 == 1 }
		for i := 0; i <= 5; i++ {
			set(8, i, bit(i))
		}
		set(8, 7, bit(6))
		set(8, 8, bit(7))
		set(7, 8, bit(8))
		for i := 9; i < 15; i++ {
			set(14-i, 8, bit(i))
		}
		for i := 0; i < 8; i++ {
			set(size-1-i, 8, bit(i))
		}
		for i := 8; i < 15; i++ {
			set(8, size-15+i, bit(i))
		}
		set(8, size-8, true)
	}
	format(0)
	if version >= 7 {
		rem := version
		for i := 0; i < 12; i++ {
			rem = rem<<1 ^ (rem>>11)*0x1F25
		}
		v := version<<12 | rem
		for i := 0; i < 18; i++ {
			a, b := size-11+i%3, i/3
			set(a, b, v>>i&1 == 1)
			set(b, a, v>>i&1 == 1)
		}
	}
	// Daten im Zickzack
	n := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x, y := right-j, vert
				if (right+1)&2 == 0 {
					y = size - 1 - vert
				}
				if !fixed[y][x] && n < 8*len(out) {
					m[y][x] = out[n/8]>>(7-n%8)&1 == 1
					n++
				}
			}
		}
	}
	// Maske mit der kleinsten Strafe
	masks := [...]func(x, y int) bool{
		func(x, y int) bool { return (x+y)%2 == 0 }, func(x, y int) bool { return y%2 == 0 },
		func(x, y int) bool { return x%3 == 0 }, func(x, y int) bool { return (x+y)%3 == 0 },
		func(x, y int) bool { return (x/3+y/2)%2 == 0 }, func(x, y int) bool { return x*y%2+x*y%3 == 0 },
		func(x, y int) bool { return (x*y%2+x*y%3)%2 == 0 }, func(x, y int) bool { return ((x+y)%2+x*y%3)%2 == 0 },
	}
	apply := func(k int) {
		for y := range m {
			for x := range m[y] {
				if !fixed[y][x] && masks[k](x, y) {
					m[y][x] = !m[y][x]
				}
			}
		}
	}
	best, bestPenalty := 0, 1<<30
	for k := range masks {
		apply(k)
		format(k)
		if p := qrPenalty(m); p < bestPenalty {
			best, bestPenalty = k, p
		}
		apply(k)
	}
	apply(best)
	format(best)
	return m, nil
}

func qrPenalty(m [][]bool) int {
	size, p, dark := len(m), 0, 0
	at := func(x, y int, turn bool) bool {
		if turn {
			return m[x][y]
		}
		return m[y][x]
	}
	finder := [...]bool{true, false, true, true, true, false, true}
	for _, turn := range []bool{false, true} {
		for y := 0; y < size; y++ {
			run := 1
			for x := 1; x <= size; x++ {
				if x < size && at(x, y, turn) == at(x-1, y, turn) {
					run++
					continue
				}
				if run >= 5 {
					p += run - 2
				}
				run = 1
			}
			for x := 0; x+7 <= size; x++ {
				hit := true
				for i, f := range finder {
					hit = hit && at(x+i, y, turn) == f
				}
				if !hit {
					continue
				}
				light := func(from int) bool {
					for i := from; i < from+4; i++ {
						if i >= 0 && i < size && at(i, y, turn) {
							return false
						}
					}
					return true
				}
				if light(x-4) || light(x+7) {
					p += 40
				}
			}
		}
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if m[y][x] {
				dark++
			}
			if x+1 < size && y+1 < size && m[y][x] == m[y][x+1] && m[y][x] == m[y+1][x] && m[y][x] == m[y+1][x+1] {
				p += 3
			}
		}
	}
	return p + abs(dark*20-size*size*10)/(size*size)*10
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
