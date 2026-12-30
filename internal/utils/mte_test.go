package utils

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

// mteFixture returns a Mach-O whose only section holds code.
func mteFixture(t *testing.T, addr uint64, code []byte) *macho.File {
	t.Helper()
	const offset = 0x100
	seg := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 152, Addr: addr,
		Memsz: 0x1000, Filesz: offset + uint64(len(code)), Nsect: 1}
	copy(seg.Name[:], "__TEXT")
	sec := types.Section64{Addr: addr + offset, Size: uint64(len(code)), Offset: offset,
		Flags: types.PURE_INSTRUCTIONS}
	copy(sec.Name[:], "__text")
	copy(sec.Seg[:], "__TEXT")
	var file bytes.Buffer
	for _, part := range []any{
		types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
			NCommands: 1, SizeCommands: seg.Len},
		seg, sec,
	} {
		if err := binary.Write(&file, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	file.Write(make([]byte, offset-file.Len()))
	file.Write(code)
	m, err := macho.NewFile(bytes.NewReader(file.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestHasMTEInstructions(t *testing.T) {
	const (
		base = uint64(0x100000000)
		nop  = uint32(0xd503201f)
		bad  = uint32(0xffffffff)
		irg  = uint32(0x9adf1000) // irg x0, x0
	)
	for _, tc := range []struct {
		name string
		code []uint32
		want uint64
	}{
		{"none", []uint32{nop, bad, nop}, 0},
		{"first of two, after a bad word", []uint32{nop, bad, irg, irg}, base + 0x108},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var code []byte
			for _, word := range tc.code {
				code = binary.LittleEndian.AppendUint32(code, word)
			}
			m := mteFixture(t, base, append(code, 0xaa, 0xbb))
			defer m.Close()
			if ok, addr := HasMTEInstructions(m); ok != (tc.want != 0) || addr != tc.want {
				t.Fatalf("HasMTEInstructions() = %t, %#x; want %#x", ok, addr, tc.want)
			}
		})
	}
}
