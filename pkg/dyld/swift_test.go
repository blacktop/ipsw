package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/types"
)

func TestSwiftOptimizationReadersRejectAbsentFields(t *testing.T) {
	uuid := types.UUID{1}
	f := &File{UUID: uuid, IsDyld4: true, Headers: map[types.UUID]CacheHeader{
		uuid: {MappingOffset: 0x140, SwiftOptsOffset: 0x5000, SwiftOptsSize: 0x1000},
	}}
	for name, kind := range map[string]swiftHashTableType{
		"type": TypeConformance, "metadata": MetadataConformance, "foreign type": ForeignTypeConformance,
	} {
		t.Run(name, func(t *testing.T) {
			table, err := f.getSwiftHashTable(kind)
			if table != nil || err == nil || err.Error() != "no swift optimization header" {
				t.Fatalf("absent Swift opts = %v, %v", table, err)
			}
		})
	}
}

func TestSwiftHashTableRead(t *testing.T) {
	tables := []byte{1, 2, 3, 4, 0xfb, 0xff, 0xff, 0xff, 6, 0, 0, 0}
	for _, tt := range []struct {
		name     string
		capacity uint32
		present  int
		wantErr  string
	}{
		{"complete", 2, 12, ""},
		{"partial offsets", 2, 11, "failed to read swift hash offsets final byte: unexpected EOF"},
		{"no offsets", 2, 4, "failed to read swift hash offsets final byte: EOF"},
		{"partial check bytes", 2, 3, "failed to read swift hash check bytes final byte: unexpected EOF"},
		{"partial tab", 2, 1, "failed to read swift hash tab final byte: unexpected EOF"},
		{"huge capacity", 1 << 20, 12,
			"failed to read swift hash check bytes final byte: unexpected EOF"},
	} {
		data, err := binary.Append(nil, binary.LittleEndian,
			swiftHashTable{Capacity: tt.capacity, Mask: 1})
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, tables[:tt.present]...)
		s := &SwiftHashTable{}
		err = s.Read(io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data))))
		if tt.wantErr != "" {
			if err == nil || err.Error() != tt.wantErr || errors.Unwrap(err) != nil {
				t.Errorf("%s: Read() = %v, want unwrapped %q", tt.name, err, tt.wantErr)
			}
			if s.Tab != nil || s.CheckBytes != nil || s.Offsets != nil {
				t.Errorf("%s: Read() kept tables %v %v %v", tt.name, s.Tab, s.CheckBytes, s.Offsets)
			}
			continue
		}
		if err != nil || !slices.Equal(s.Tab, []byte{1, 2}) ||
			!slices.Equal(s.CheckBytes, []byte{3, 4}) || !slices.Equal(s.Offsets, []int32{-5, 6}) {
			t.Errorf("%s: Read() = %v, tables %v %v %v", tt.name, err, s.Tab, s.CheckBytes, s.Offsets)
		}
	}
}

func TestDumpSwiftOffsetsWithoutSelectorTable(t *testing.T) {
	f := &File{}                          // no ObjC optimization, so no selector table
	f.dumpSwiftOffsets(&SwiftHashTable{}) // must not panic
}
