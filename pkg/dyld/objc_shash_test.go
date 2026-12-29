package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// stringHashBytes is a table header followed by tables zero bytes.
func stringHashBytes(t *testing.T, capacity, mask uint32, tables int) []byte {
	t.Helper()
	var buf bytes.Buffer
	hdr := stringHash{Capacity: capacity, Mask: mask}
	if err := binary.Write(&buf, binary.LittleEndian, hdr); err != nil {
		t.Fatal(err)
	}
	buf.Write(make([]byte, tables))
	return buf.Bytes()
}

func TestStringHashReadRejectsBeforeAllocating(t *testing.T) {
	for _, tt := range []struct {
		name     string
		capacity uint32
		mask     uint32
		tables   int
		want     error
	}{
		{"max mask, no tables", 4, 0xffffffff, 0, io.EOF},
		{"max mask, short table", 4, 0xffffffff, 16, io.ErrUnexpectedEOF},
		{"huge capacity, no check bytes", 0xffffffff, 3, 4, io.EOF},
		{"huge capacity, short check bytes", 0xffffffff, 3, 8, io.ErrUnexpectedEOF},
		{"short offsets", 4, 3, 10, io.ErrUnexpectedEOF},
		{"no offsets", 4, 3, 8, io.EOF},
		{"complete", 4, 3, 24, nil},
		{"empty capacity", 0, 3, 4, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &StringHash{Type: selopt, opt: &ObjcOptT{Version: 15}}
			err := s.Read(bytes.NewReader(stringHashBytes(t, tt.capacity, tt.mask, tt.tables)))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Read() = %v, want %v", err, tt.want)
			}
			// A rejected table must leave nothing allocated; a complete one is read.
			got := len(s.Tab) + len(s.CheckBytes) + len(s.Offsets)
			if want := tableLen(tt.want, tt.capacity, tt.mask); got != want {
				t.Fatalf("table entries = %d, want %d", got, want)
			}
		})
	}
}

func tableLen(err error, capacity, mask uint32) int {
	if err != nil {
		return 0
	}
	return int(mask) + 1 + 2*int(capacity)
}

func TestStringHashReadDuplicateOffsets(t *testing.T) {
	for _, tt := range []struct {
		name    string
		count   uint32
		present int
		want    error
	}{
		{"complete", 2, 2, nil},
		{"none present", 1 << 20, 0, io.EOF},
		{"short", 3, 1, io.ErrUnexpectedEOF},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// 24 bytes of hash tables, then an 8 byte object offset for each of 4 slots.
			data := stringHashBytes(t, 4, 3, 24+4*8)
			data = binary.LittleEndian.AppendUint32(data, tt.count)
			data = append(data, make([]byte, 8*tt.present)...)

			s := &StringHash{Type: clsopt, opt: &ObjcOptT{Version: 15}}
			if err := s.Read(bytes.NewReader(data)); !errors.Is(err, tt.want) {
				t.Fatalf("Read() = %v, want %v", err, tt.want)
			}
			want := 0
			if tt.want == nil {
				want = int(tt.count)
			}
			if got := len(s.DuplicateOffsets); got != want {
				t.Fatalf("duplicate offsets = %d, want %d", got, want)
			}
		})
	}
}
