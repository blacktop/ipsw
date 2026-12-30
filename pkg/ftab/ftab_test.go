package ftab

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/blacktop/lzfse-cgo"
)

// compressedEntry returns an entry that declares originalSize for its LZFSE data.
func compressedEntry(t *testing.T, plain []byte, originalSize uint32) *Entry {
	t.Helper()
	enc := lzfse.EncodeBuffer(plain)
	if !bytes.HasPrefix(enc, []byte("bvx2")) {
		t.Fatalf("sample starts with %q, want a bvx2 block", enc[:4])
	}
	data, err := binary.Append(nil, binary.LittleEndian, CompressedEntry{
		OriginalSize: originalSize, CompressedSize: uint32(len(enc)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return entryOf(append(data, enc...))
}

func entryOf(data []byte) *Entry {
	return &Entry{EntryHeader: EntryHeader{Size: uint32(len(data))}, r: bytes.NewReader(data)}
}

func TestIsCompressedStopsAtEntrySize(t *testing.T) {
	data := append(make([]byte, 12), "bvx2"...)
	for size, want := range map[uint32]bool{0: false, 11: false, 12: false, 15: false, 16: true} {
		entry := entryOf(data)
		entry.Size = size
		if _, got := entry.IsCompressed(); got != want {
			t.Errorf("IsCompressed() of a %d-byte entry = %t, want %t", size, got, want)
		}
	}
}

func TestDecompress(t *testing.T) {
	plain := bytes.Repeat([]byte("ftab entry payload "), 1000) // 19000 bytes
	for _, tt := range []struct {
		name         string
		originalSize uint32
		wantErr      string
	}{
		{"exact size", 19000, ""},
		{"undeclared size", 0, ""},
		{"output too short", 19001, "expected 19001 bytes, got 19000"},
		{"output too long", 18999, "expected 18999 bytes, got 19000"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := compressedEntry(t, plain, tt.originalSize).Decompress()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Decompress() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("Decompress() = %d bytes, %v; want the %d-byte sample",
					len(got), err, len(plain))
			}
		})
	}
}

func TestDecompressRejectsShortPayload(t *testing.T) {
	for left := range int64(16) {
		entry := entryOf(append(make([]byte, 12), "bvx2 and more data"...))
		// An earlier Read leaves less than a header and a magic for Decompress.
		if _, err := io.CopyN(io.Discard, entry, int64(entry.Size)-left); err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Decompress(); err == nil || !strings.Contains(err.Error(), "too short") {
			t.Errorf("Decompress() with %d bytes left: error = %v, want too short", left, err)
		}
	}
	if _, err := entryOf(append(make([]byte, 12), "bvx"...)).Decompress(); err == nil {
		t.Error("Decompress() of a truncated entry succeeded")
	}
}
