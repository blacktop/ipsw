package pbzx

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

func chunkHeaders(sizes ...uint64) []byte {
	out := binary.BigEndian.AppendUint64([]byte("pbzx"), 1<<24)
	for _, size := range sizes {
		out = binary.BigEndian.AppendUint64(out, size)
		out = binary.BigEndian.AppendUint64(out, 0)
	}
	return out
}

func TestDecodedSize(t *testing.T) {
	stored := append(chunkHeaders(5), 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c')
	for _, tc := range []struct {
		name string
		data []byte
		want int64 // or -1 for an error
	}{
		{"no chunks", chunkHeaders(), 0},
		{"stored data is skipped", stored, 8},
		{"largest", chunkHeaders(math.MaxInt64-1, 1), math.MaxInt64},
		{"sum overflows", chunkHeaders(math.MaxInt64, 1), -1},
		{"chunk overflows", chunkHeaders(math.MaxInt64 + 1), -1},
		{"short header", chunkHeaders(1)[:20], -1},
		{"other magic", []byte("pbzz\x00\x00\x00\x00\x00\x00\x00\x00"), -1},
		{"empty", nil, -1},
	} {
		got, err := DecodedSize(bytes.NewReader(tc.data))
		if tc.want < 0 && err == nil {
			t.Errorf("%s: got %d, want an error", tc.name, got)
		}
		if tc.want >= 0 && (err != nil || got != tc.want) {
			t.Errorf("%s: got %d, %v, want %d", tc.name, got, err, tc.want)
		}
	}
}
