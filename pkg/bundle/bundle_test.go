package bundle

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseType4ConfigFromUrstRange(t *testing.T) {
	config, err := asn1.Marshal(Config{
		Unk1: 1,
		Unk2: 2,
		Assets: []Asset{
			{
				Name:   rawString("__MACHOHEADERLC"),
				Type:   2,
				Offset: 0x1000,
				Size:   0x100,
			},
		},
		TOC: []TocEntry{{Index: 1}},
		Compartments: []Compartment{
			{
				AppUID: 1,
				Metadata: []metadata{
					{Key: rawString("__COMPONENTNAME"), Value: rawString("kernel")},
					{Key: rawString("__COMPONENTTYPE"), Value: rawString("SYSTEM")},
					{Key: rawString("__MACHOHEADEROFF"), Value: rawUint(0x1000)},
					{Key: rawString("__MACHOHEADERSZ"), Value: rawUint(0x100)},
					{Key: rawString("__MACHO__TEXTOFF"), Value: rawUint(0x2000)},
					{Key: rawString("__MACHO__TEXTSZ"), Value: rawUint(0x3000)},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("failed to marshal test config: %v", err)
	}

	var data bytes.Buffer
	header := Header{
		Unknown1: 0x200,
		Unknown2: 0x1400,
		Magic:    [4]byte{'D', 'N', 'U', 'B'},
		Type:     4,
	}

	urstOffset := uint64(binary.Size(header) + binary.Size(Type4{}) + 0x100)
	configOffset := uint64(0x40)
	t4 := Type4{
		ConfigOff: configOffset,
		ConfigPad: 0x100,
		ConfigSz:  uint64(len(config)),
	}
	t4.Ranges[0] = typ4Range{
		Type:   21,
		Name:   [4]byte{'t', 's', 'r', 'u'},
		Offset: urstOffset,
		Size:   0x200,
	}

	if err := binary.Write(&data, binary.LittleEndian, header); err != nil {
		t.Fatalf("failed to write test bundle header: %v", err)
	}
	if err := binary.Write(&data, binary.LittleEndian, t4); err != nil {
		t.Fatalf("failed to write test bundle type 4 header: %v", err)
	}
	data.Write(make([]byte, int(urstOffset+configOffset)-data.Len()))
	data.Write(config)

	bn, err := Parse(bytes.NewReader(data.Bytes()))
	if err != nil {
		t.Fatalf("failed to parse type 4 bundle: %v", err)
	}
	if bn.Type != 4 {
		t.Fatalf("expected type 4 bundle, got %d", bn.Type)
	}
	if len(bn.Files) != 1 {
		t.Fatalf("expected 1 parsed file, got %d", len(bn.Files))
	}
	if bn.Files[0].Name != "kernel" {
		t.Fatalf("expected parsed file name kernel, got %q", bn.Files[0].Name)
	}
	if bn.Files[0].Segment("HEADER") == nil {
		t.Fatal("expected parsed HEADER segment")
	}
}

func TestParseFilesRejectsMistypedMetadata(t *testing.T) {
	long := rawString("nine byte")
	for _, md := range []metadata{
		{Key: rawString("__componentname"), Value: rawString("kernel")},
		{Key: rawString("__componenttype"), Value: rawString("SYSTEM")},
		{Key: rawString("__MACHO__TEXTOFF"), Value: long},
		{Key: rawString("__MACHO__TEXTSZ"), Value: long},
		{Key: rawString("__MACHOTEXTOFF"), Value: long},
		{Key: rawString("__MACHOTEXTSZ"), Value: long},
		{Key: rawString("X__ENDPOINT__1"), Value: rawUint(1)},
	} {
		key := string(md.Key.Bytes)
		b := Bundle{Config: Config{Compartments: []Compartment{{Metadata: []metadata{md}}}}}
		if err := b.ParseFiles(); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s: error = %v, want one that names the key", key, err)
		}
	}
}

func TestType4WithoutHeader(t *testing.T) {
	b := Bundle{Header: Header{Type: 4}}
	if got := b.String(); !strings.Contains(got, "Type: 4") {
		t.Errorf("String() = %q", got)
	}
	if err := b.DumpFiles(t.TempDir()); err == nil {
		t.Error("DumpFiles succeeded")
	}
}

func TestDumpFilesStaysInOutputAndBundle(t *testing.T) {
	for _, tt := range []struct {
		name string
		size uint64
		want string // the content of rtxt.bin; empty if the dump fails
	}{
		{"rtxt", 4, "data"},
		{"../a", 4, ""},
		{"rtxt", 5, ""},
		{"rtxt", math.MaxInt64, ""},
	} {
		base := t.TempDir()
		out := filepath.Join(base, "out")
		if err := os.Mkdir(out, 0o750); err != nil {
			t.Fatal(err)
		}
		rng := typ4Range{Offset: 1, Size: tt.size}
		copy(rng.Name[:], tt.name)
		slices.Reverse(rng.Name[:])
		b := Bundle{Header: Header{Type: 4}, r: strings.NewReader("-data")}
		b.TypeHeader = Type4{Ranges: [0xD]typ4Range{rng}}

		err := b.DumpFiles(out)
		got, _ := os.ReadFile(filepath.Join(out, "rtxt.bin"))
		if (err == nil) != (tt.want != "") || string(got) != tt.want {
			t.Errorf("%s, %#x bytes: %q, %v; want %q", tt.name, tt.size, got, err, tt.want)
		}
		if entries, err := os.ReadDir(base); err != nil || len(entries) != 1 {
			t.Errorf("%s: wrote outside the output folder: %v, %v", tt.name, entries, err)
		}
	}
}

func TestParseRejectsConfigOutsideBundle(t *testing.T) {
	const huge = math.MaxInt64 // make panics on this length
	type4 := func(offset, configOff, size uint64) Type4 {
		t4 := Type4{ConfigOff: configOff, ConfigSz: size}
		t4.Ranges[0] = typ4Range{
			Name: [4]byte{'t', 's', 'r', 'u'}, Offset: offset, Size: math.MaxUint64,
		}
		return t4
	}
	for _, tt := range []struct {
		name    string
		typ     uint16
		header  any
		wantErr string
	}{
		{"type 3 size", 3, Type3{FooterOffset: 16, FooterSz: huge}, "exceed the"},
		{"type 3 size past end", 3, Type3{FooterOffset: 16, FooterSz: 17}, "exceed the"},
		{"type 3 offset", 3, Type3{FooterOffset: huge, FooterSz: 16}, "footer offset"},
		{"type 4 size", 4, type4(0, 0, huge), "exceed the"},
		{"type 4 offset", 4, type4(huge, 0, 16), "exceed the"},
		{"type 4 offset overflow", 4, type4(math.MaxUint64, 1, 16), "overflows"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var data bytes.Buffer
			header := Header{Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: tt.typ}
			for _, v := range []any{header, tt.header} {
				if err := binary.Write(&data, binary.LittleEndian, v); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Parse(bytes.NewReader(data.Bytes()))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func rawString(value string) asn1.RawValue {
	return asn1.RawValue{
		Tag:   asn1.TagOctetString,
		Bytes: []byte(value),
	}
}

func rawUint(value uint64) asn1.RawValue {
	var out []byte
	for shift := 56; shift >= 0; shift -= 8 {
		b := byte(value >> uint(shift))
		if len(out) > 0 || b != 0 {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		out = []byte{0}
	}
	return asn1.RawValue{
		Tag:   asn1.TagOctetString,
		Bytes: out,
	}
}
