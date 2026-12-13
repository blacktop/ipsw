package tui

import (
	"fmt"
	"image/color"
	"strings"
)

// hexShape is how a hex dump is laid out: how many bytes a line shows and
// how many digits its offset has.
type hexShape struct{ perRow, digits int }

// width is the cells a full line takes: a cell of margin, the offset, the hex
// cells with one more between the halves of a 16-byte row, and the text.
func (h hexShape) width() int { return 1 + h.digits + 2 + h.perRow*3 + h.perRow/9 + 1 + h.perRow }

// hexShapeFor lays out a dump of size bytes for a pane inner cells wide. The
// offsets have as many digits as the last one needs, and at least four. A
// line shows the most of 16, 8 and 4 bytes that fits with its text column.
func hexShapeFor(size, inner int) hexShape {
	h := hexShape{digits: 4}
	for size > 1<<(4*h.digits) {
		h.digits += 2
	}
	for _, h.perRow = range []int{16, 8, 4} {
		if h.width() <= inner {
			break
		}
	}
	return h
}

// hexClass is what a byte of a hex dump is, for colouring.
type hexClass uint8

const (
	hexZero  hexClass = iota // 00, which is mostly padding
	hexText                  // printable ASCII
	hexOther                 // any other byte
)

func hexClassOf(b byte) hexClass {
	switch {
	case b == 0:
		return hexZero
	case b >= 0x20 && b < 0x7f:
		return hexText
	}
	return hexOther
}

// hexRuns joins neighbouring cells of one class, so that a row of zeros is
// styled once and not once a byte.
type hexRuns struct {
	out   strings.Builder
	run   strings.Builder
	class hexClass
	tones [3]color.Color // by hexClass
}

func (r *hexRuns) write(cell string, class hexClass) {
	if class != r.class {
		r.flush()
		r.class = class
	}
	r.run.WriteString(cell)
}

func (r *hexRuns) flush() {
	if r.run.Len() > 0 {
		r.out.WriteString(fg(r.tones[r.class]).Render(r.run.String()))
		r.run.Reset()
	}
}

// hexLine draws the row of a hex dump that starts at offset off: the offset,
// the bytes in hex and the bytes as text. Zero bytes are faint in both
// columns, so content stands out from the padding around it. A row shorter
// than the shape's leaves its missing cells blank.
func (s exploreStyles) hexLine(off int, row []byte, shape hexShape) string {
	perRow := shape.perRow
	const digits = "0123456789abcdef"
	hex := hexRuns{tones: [3]color.Color{s.faint, s.text, s.text}}
	text := hexRuns{tones: [3]color.Color{s.faint, s.accent2, s.muted}}
	for i := range perRow {
		class, cell := hexZero, "   "
		if i < len(row) {
			b := row[i]
			class, cell = hexClassOf(b), string([]byte{digits[b>>4], digits[b&0xf], ' '})
			if class == hexText {
				text.write(string(rune(b)), class)
			} else {
				text.write(".", class)
			}
		}
		if i == 7 && perRow > 8 {
			cell += " " // between the halves of a 16-byte row
		}
		hex.write(cell, min(class, hexText)) // the hex column tells zeros from the rest only
	}
	hex.flush()
	text.flush()
	return fg(s.muted).Render(fmt.Sprintf("%0*x  ", shape.digits, off)) + hex.out.String() + " " + text.out.String()
}
