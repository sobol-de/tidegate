package main

import "errors"

// Kleiner QR-Encoder: Byte-Modus, Fehlerkorrektur L, Version 1 bis 20.
// Reicht für WireGuard-Konfigurationen und spart eine Abhängigkeit.

var (
	qrEC     = [...]int{0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28}
	qrBlocks = [...]int{0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8}
)

func qrRaw(v int) int { // Datenmodule inklusive Fehlerkorrektur
	n := (16*v+128)*v + 64
	if v >= 2 {
		a := v/7 + 2
		n -= (25*a-10)*a - 55
		if v >= 7 {
			n -= 36
		}
	}
	return n
}

func gfMul(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11d
		z ^= int(y>>i&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(n int) []byte {
	r := make([]byte, n)
	r[n-1] = 1
	root := byte(1)
	for i := 0; i < n; i++ {
		for j := range r {
			r[j] = gfMul(r[j], root)
			if j+1 < n {
				r[j] ^= r[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return r
}

func rsRemainder(data, div []byte) []byte {
	r := make([]byte, len(div))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= gfMul(div[i], f)
		}
	}
	return r
}

func qrMask(m, x, y int) bool {
	switch m {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	}
	return ((x+y)%2+x*y%3)%2 == 0
}

// qrEncode liefert die Module zeilenweise als Text aus 0 und 1.
func qrEncode(text string) ([]string, error) {
	v, data := 1, 0
	for ; v <= 20; v++ {
		data = qrRaw(v)/8 - qrEC[v]*qrBlocks[v]
		head := 12
		if v >= 10 {
			head = 20
		}
		if head+8*len(text) <= data*8 {
			break
		}
	}
	if v > 20 {
		return nil, errors.New("Text ist zu lang für einen QR-Code")
	}
	var bits []bool
	put := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, val>>i&1 == 1)
		}
	}
	put(4, 4)
	if v < 10 {
		put(len(text), 8)
	} else {
		put(len(text), 16)
	}
	for i := 0; i < len(text); i++ {
		put(int(text[i]), 8)
	}
	put(0, min(4, data*8-len(bits)))
	put(0, (8-len(bits)%8)%8)
	for pad := 0xec; len(bits) < data*8; pad ^= 0xec ^ 0x11 {
		put(pad, 8)
	}
	cw := make([]byte, data)
	for i, b := range bits {
		if b {
			cw[i/8] |= 1 << (7 - i%8)
		}
	}
	// Blöcke bilden und verschränken
	nb, ec, raw := qrBlocks[v], qrEC[v], qrRaw(v)/8
	short, slen := nb-raw%nb, raw/nb-ec
	div := rsDivisor(ec)
	var blocks, ecs [][]byte
	for i, k := 0, 0; i < nb; i++ {
		n := slen
		if i >= short {
			n++
		}
		blocks = append(blocks, cw[k:k+n])
		ecs = append(ecs, rsRemainder(cw[k:k+n], div))
		k += n
	}
	var all []byte
	for i := 0; i <= slen; i++ {
		for _, b := range blocks {
			if i < len(b) {
				all = append(all, b[i])
			}
		}
	}
	for i := 0; i < ec; i++ {
		for _, b := range ecs {
			all = append(all, b[i])
		}
	}
	// Feste Muster
	size := v*4 + 17
	grid := func() [][]bool {
		g := make([][]bool, size)
		for i := range g {
			g[i] = make([]bool, size)
		}
		return g
	}
	m, fix := grid(), grid()
	set := func(x, y int, on bool) { m[y][x], fix[y][x] = on, true }
	for i := 0; i < size; i++ {
		set(6, i, i%2 == 0)
		set(i, 6, i%2 == 0)
	}
	cheb := func(a, b int) int { return max(a, -a, b, -b) }
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				if x, y := c[0]+dx, c[1]+dy; x >= 0 && y >= 0 && x < size && y < size {
					d := cheb(dx, dy)
					set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	if v >= 2 {
		na := v/7 + 2
		step := (v*8 + na*3 + 5) / (na*4 - 4) * 2
		pos := []int{6}
		for i := na - 2; i >= 0; i-- {
			pos = append(pos, size-7-i*step)
		}
		for i, x := range pos {
			for j, y := range pos {
				if i == 0 && j == 0 || i == 0 && j == na-1 || i == na-1 && j == 0 {
					continue
				}
				for dy := -2; dy <= 2; dy++ {
					for dx := -2; dx <= 2; dx++ {
						set(x+dx, y+dy, cheb(dx, dy) != 1)
					}
				}
			}
		}
	}
	format := func(mask int) {
		d := 1<<3 | mask // Stufe L
		r := d
		for i := 0; i < 10; i++ {
			r = r<<1 ^ (r>>9)*0x537
		}
		b := (d<<10 | r) ^ 0x5412
		bit := func(i int) bool { return b>>i&1 == 1 }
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
	if v >= 7 {
		r := v
		for i := 0; i < 12; i++ {
			r = r<<1 ^ (r>>11)*0x1f25
		}
		b := v<<12 | r
		for i := 0; i < 18; i++ {
			on := b>>i&1 == 1
			set(size-11+i%3, i/3, on)
			set(i/3, size-11+i%3, on)
		}
	}
	// Daten im Zickzack
	k := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for i := 0; i < size; i++ {
			for j := 0; j < 2; j++ {
				x, y := right-j, i
				if (right+1)&2 == 0 {
					y = size - 1 - i
				}
				if !fix[y][x] && k < len(all)*8 {
					m[y][x] = all[k/8]>>(7-k%8)&1 == 1
					k++
				}
			}
		}
	}
	flip := func(mask int) {
		for y := range m {
			for x := range m {
				if !fix[y][x] && qrMask(mask, x, y) {
					m[y][x] = !m[y][x]
				}
			}
		}
	}
	best, low := 0, 1<<30
	for i := 0; i < 8; i++ {
		flip(i)
		format(i)
		if p := qrPenalty(m); p < low {
			best, low = i, p
		}
		flip(i)
	}
	flip(best)
	format(best)
	out := make([]string, size)
	for y := range m {
		row := make([]byte, size)
		for x, on := range m[y] {
			row[x] = '0'
			if on {
				row[x] = '1'
			}
		}
		out[y] = string(row)
	}
	return out, nil
}

func qrPenalty(m [][]bool) (p int) {
	n, dark := len(m), 0
	at := func(t bool, a, b int) bool {
		if t {
			return m[b][a]
		}
		return m[a][b]
	}
	for _, t := range []bool{false, true} {
		for a := 0; a < n; a++ {
			run := 0
			for b := 0; b < n; b++ {
				if b > 0 && at(t, a, b) == at(t, a, b-1) {
					run++
				} else {
					run = 1
				}
				if run == 5 {
					p += 3
				} else if run > 5 {
					p++
				}
				if b >= 10 { // Muster, die wie ein Suchmuster aussehen
					w := 0
					for i := 0; i < 11; i++ {
						w <<= 1
						if at(t, a, b-10+i) {
							w |= 1
						}
					}
					if w == 0b10111010000 || w == 0b00001011101 {
						p += 40
					}
				}
			}
		}
	}
	for y := range m {
		for x := range m {
			if m[y][x] {
				dark++
			}
			if x > 0 && y > 0 && m[y][x] == m[y-1][x] && m[y][x] == m[y][x-1] && m[y][x] == m[y-1][x-1] {
				p += 3
			}
		}
	}
	d := dark*20 - n*n*10
	return p + max(d, -d)/(n*n)*10
}
