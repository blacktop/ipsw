package ibootim

import (
	"bytes"
	"encoding/binary"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/blacktop/lzss"
)

func imageBytes(t *testing.T, hdr Header, data []byte) []byte {
	t.Helper()
	hdr.Magic, hdr.CompressionType = Magic, CompressionTypeLzss
	out, err := binary.Append(nil, binary.LittleEndian, hdr)
	if err != nil {
		t.Fatal(err)
	}
	return append(out, data...)
}

func pixels(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i / 5)
	}
	return out
}

func TestParseReadsPartialReads(t *testing.T) {
	grey, argb := pixels(16*8*2), pixels(16*8*4)
	var file []byte
	for _, img := range []struct {
		space ColorSpace
		data  []byte
	}{{ColorSpaceGrayscale, grey}, {ColorSpaceArgb, argb}} {
		comp := lzss.Compress(img.data)
		file = append(file, imageBytes(t, Header{
			ColorSpace: img.space, Width: 16, Height: 8, CompressedSize: uint32(len(comp)),
		}, comp)...)
	}
	r := bytes.NewReader(file)

	got, err := Parse(struct {
		io.Reader
		io.Seeker
	}{iotest.OneByteReader(r), r})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Images) != 2 || !bytes.Equal(got.Images[0].Data, grey) ||
		!bytes.Equal(got.Images[1].Data, argb) {
		t.Fatalf("Parse() = %v, want both images with their pixels", got)
	}
}

func TestParseRejectsBadSizes(t *testing.T) {
	comp := lzss.Compress(pixels(16 * 8 * 2))
	size := uint32(len(comp))
	for _, tt := range []struct {
		name string
		hdr  Header
		want string
	}{
		{"1 GiB of missing data", Header{Width: 16, Height: 8, CompressedSize: 1 << 30},
			"expected 1073741824 bytes, got "},
		{"impossible dimensions", Header{Width: 65535, Height: 65535, CompressedSize: size},
			"uncompressed size 8589672450 exceeds max"},
		{"output too short", Header{Width: 16, Height: 9, CompressedSize: size},
			"got 256 bytes, want 288"},
		{"output too long", Header{Width: 16, Height: 7, CompressedSize: size},
			"exceeds expected size 224"},
		{"truncated stream", Header{Width: 16, Height: 8, CompressedSize: size - 1},
			"unexpected EOF"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.hdr.ColorSpace = ColorSpaceGrayscale
			r := bytes.NewReader(imageBytes(t, tt.hdr, comp))
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := Parse(r)
			runtime.ReadMemStats(&after)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Parse() error = %v, want one containing %q", err, tt.want)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
				t.Errorf("Parse() allocated %d bytes for a %d-byte file", got, r.Size())
			}
		})
	}
}
