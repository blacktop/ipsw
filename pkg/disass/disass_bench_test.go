package disass

import (
	"bytes"
	"testing"
)

var benchmarkListing string

// BenchmarkDisassemble lists 1,000 instructions of common forms.
func BenchmarkDisassemble(b *testing.B) {
	data := bytes.Repeat(encodeWords(
		0xb0000010, // adrp x16, …
		0xf9408210, // ldr  x16, [x16, #0x100]
		0xd2800020, // mov  x0, #0x1
		0xd503201f, // nop
		0xd65f03c0, // ret
	), 200)
	for _, bc := range []struct {
		name   string
		asJSON bool
	}{{"text", false}, {"json", true}} {
		b.Run(bc.name, func(b *testing.B) {
			d := stubDisass{data: data, startAddr: 0x100000000, asJSON: bc.asJSON}
			b.ReportAllocs()
			for b.Loop() {
				benchmarkListing = Disassemble(d)
			}
		})
	}
}
