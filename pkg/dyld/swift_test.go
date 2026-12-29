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
	for _, tc := range []struct {
		name string
		read func() (*SwiftHashTable, error)
	}{
		{"type", f.getSwiftTypeHashTable},
		{"metadata", f.getSwiftMetadataTable},
		{"foreign type", f.getSwiftForeignTypeHashTable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if table, err := tc.read(); table != nil || err == nil || err.Error() != "no swift optimization header" {
				t.Fatalf("absent Swift opts = %v, %v", table, err)
			}
		})
	}
}

// swiftHashTableFixture ends with Tab[2], CheckBytes[2] and Offsets[2]int32.
func swiftHashTableFixture(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	header := swiftHashTable{Capacity: 2, Mask: 1}
	for _, v := range []any{header, []byte{1, 2}, []byte{3, 4}, []int32{-5, 6}} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func readSwiftHashTable(data []byte) (*SwiftHashTable, error) {
	s := &SwiftHashTable{}
	return s, s.Read(io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data))))
}

func TestSwiftHashTableReadSlices(t *testing.T) {
	s, err := readSwiftHashTable(swiftHashTableFixture(t))
	want := []int32{-5, 6}
	if err != nil || !slices.Equal(s.Tab, []byte{1, 2}) || !slices.Equal(s.Offsets, want) {
		t.Fatalf("Read() = %v, tables %v %v", err, s.Tab, s.Offsets)
	}
}

func TestSwiftHashTableReadTruncated(t *testing.T) {
	data := swiftHashTableFixture(t)
	for _, tc := range []struct {
		name    string
		missing int
		want    string
	}{
		{"partial Offsets", 1, "failed to read []int32: unexpected EOF"},
		{"no Offsets", 8, "failed to read []int32: EOF"},
		{"partial CheckBytes", 9, "failed to read []uint8: unexpected EOF"},
		{"no CheckBytes", 10, "failed to read []uint8: EOF"},
		{"partial Tab", 11, "failed to read []uint8: unexpected EOF"},
		{"no Tab", 12, "failed to read []uint8: EOF"},
	} {
		s, err := readSwiftHashTable(data[:len(data)-tc.missing])
		if err == nil || err.Error() != tc.want || errors.Is(err, io.EOF) {
			t.Errorf("%s: Read() = %v, want unwrapped %q", tc.name, err, tc.want)
		}
		if s.Tab != nil || s.CheckBytes != nil || s.Offsets != nil {
			t.Errorf("%s: Read() allocated tables", tc.name)
		}
	}
}

func TestDumpSwiftOffsetsWithoutSelectorTable(t *testing.T) {
	f := &File{}                          // no ObjC optimization, so no selector table
	f.dumpSwiftOffsets(&SwiftHashTable{}) // must not panic
}

func TestSwiftHashTableReadOversizedCapacity(t *testing.T) {
	var buf bytes.Buffer
	header := swiftHashTable{Capacity: 1 << 20, Mask: 1}
	for _, v := range []any{header, []byte{1, 2}} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	s := &SwiftHashTable{}
	err := s.Read(io.NewSectionReader(bytes.NewReader(buf.Bytes()), 0, int64(buf.Len())))
	if err == nil || s.Tab != nil || s.CheckBytes != nil {
		t.Fatalf("Read() = %v, allocated %d and %d bytes", err, len(s.Tab), len(s.CheckBytes))
	}
}
