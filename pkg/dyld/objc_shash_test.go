package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"
)

func TestStringHashRead(t *testing.T) {
	encode := func(capacity, mask uint32, tables ...any) []byte {
		data, err := binary.Append(nil, binary.LittleEndian, stringHash{Capacity: capacity, Mask: mask})
		for _, table := range tables {
			if err == nil {
				data, err = binary.Append(data, binary.LittleEndian, table)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	tab, check, offsets := []byte{1, 2}, []byte{3, 4}, []int32{-5, 6}
	full := encode(2, 1, tab, check, offsets)
	duplicates := func(count uint32, present int) []byte {
		return encode(2, 1, tab, check, offsets, make([]ObjectData, 2), count,
			make([]ObjectData, present))
	}

	for _, tt := range []struct {
		name       string
		kind       strHashType
		data       []byte
		duplicates int
		wantErr    error
		wantTable  string
	}{
		{name: "valid", kind: selopt, data: full},
		{name: "no capacity", kind: selopt, data: encode(0, 1, tab)},
		{name: "huge mask", kind: selopt, data: encode(2, math.MaxUint32, tab),
			wantErr: io.ErrUnexpectedEOF, wantTable: "tab"},
		{name: "huge capacity", kind: selopt, data: encode(1<<20, 1, tab, check, offsets),
			wantErr: io.ErrUnexpectedEOF, wantTable: "check bytes"},
		{name: "short offsets", kind: selopt, data: full[:len(full)-1],
			wantErr: io.ErrUnexpectedEOF, wantTable: "offsets"},
		{name: "missing offsets", kind: selopt, data: full[:len(full)-8],
			wantErr: io.EOF, wantTable: "offsets"},
		{name: "no object offsets", kind: clsopt, data: full, wantErr: io.EOF},
		{name: "partial object offsets are absent", kind: clsopt, data: append(full, 0)},
		{name: "duplicate offsets", kind: clsopt, data: duplicates(3, 3), duplicates: 3},
		{name: "huge duplicate count", kind: clsopt, data: duplicates(1<<20, 1),
			wantErr: io.ErrUnexpectedEOF, wantTable: "duplicate offsets"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &StringHash{Type: tt.kind, opt: &ObjcOptT{Version: 15}}
			err := s.Read(bytes.NewReader(tt.data))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), tt.wantTable) {
					t.Fatalf("Read() = %v, want %s %v", err, tt.wantTable, tt.wantErr)
				}
				if tt.kind == selopt && (s.Tab != nil || s.CheckBytes != nil || s.Offsets != nil) {
					t.Errorf("Read() kept tables %v %v %v", s.Tab, s.CheckBytes, s.Offsets)
				}
				return
			}
			if err != nil || len(s.DuplicateOffsets) != tt.duplicates {
				t.Fatalf("Read() = %v with %d duplicates, want %d",
					err, len(s.DuplicateOffsets), tt.duplicates)
			}
			got := fmt.Sprint(s.Tab, s.CheckBytes, s.Offsets)
			if want := fmt.Sprint(tab, check, offsets); s.Capacity() != 0 && got != want {
				t.Errorf("tables = %s, want %s", got, want)
			}
		})
	}
}
