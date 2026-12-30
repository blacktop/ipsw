//go:build cgo

package sep

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/lzfse-cgo"
)

func writeImage(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sep.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// lzvnHeader returns size zero bytes with the LZVN magic at its fixed offset.
func lzvnHeader(size int) []byte {
	data := make([]byte, size)
	copy(data[8:], lzvnMagic)
	return data
}

func TestParseRejectsShortImages(t *testing.T) {
	const noLegion = "failed to find sep firmware magic"
	for _, tt := range []struct {
		name string
		data []byte
		want string
	}{
		{"empty", nil, noLegion},
		{"15 bytes", make([]byte, 15), noLegion},
		{"16 bytes", make([]byte, 16), noLegion},
		{"16 bytes with LZVN magic", lzvnHeader(16), "too short: 16 bytes"},
		{"65535 bytes with LZVN magic", lzvnHeader(0xffff), "too short: 65535 bytes"},
		{"65536 bytes with LZVN magic", lzvnHeader(0x10000), "too short: 65536 bytes"},
		{"corrupt LZVN data", append(lzvnHeader(0x10000), 0x1e), "failed to decompress 1 bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(writeImage(t, tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Parse() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestDecompressLZVNKeepsOtherData(t *testing.T) {
	for _, size := range []int{0, 15, 16} {
		data := make([]byte, size) // unlike a file's bytes, without spare capacity
		if got, err := decompressLZVN(data); err != nil || !bytes.Equal(got, data) {
			t.Errorf("decompressLZVN() of %d bytes = %x, %v; want them unchanged", size, got, err)
		}
	}
}

func TestParseDecompressesHighRatioLZVN(t *testing.T) {
	image := make([]byte, 4<<20)
	copy(image[hdr64v2Offset:], legionStr)
	binary.LittleEndian.PutUint32(image[0x104c:], 0x2000) // offset of the empty Header64
	image[len(image)-1] = 0xa5

	enc := make([]byte, len(image))
	enc = enc[:lzfse.EncodeLZVNBuffer(image, enc)]
	file := append(lzvnHeader(lzvnDataOffset), enc...)
	if len(enc) == 0 || len(image) <= 4*len(file) {
		t.Fatalf("sample of %d bytes expands to only %d", len(file), len(image))
	}
	in := writeImage(t, file)
	cwd := t.TempDir()
	t.Chdir(cwd)

	got, err := Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.data, image) {
		t.Errorf("decompressed %d bytes, want %d matching bytes", len(got.data), len(image))
	}
	if entries, err := os.ReadDir(cwd); err != nil || len(entries) != 0 {
		t.Errorf("working directory holds %v (error %v), want no files", entries, err)
	}
}
