//go:build darwin && cgo

package comp

import (
	"bytes"
	"testing"
)

func TestPortableReadsSystemStreams(t *testing.T) {
	forEachSample(t, func(t *testing.T, algorithm Algorithm, data []byte) {
		stream, err := systemCompress(data, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		got, err := portableDecompress(stream, algorithm)
		mustEqual(t, got, data, err)
	})
}

func TestSystemReadsPortableStreams(t *testing.T) {
	forEachSample(t, func(t *testing.T, algorithm Algorithm, data []byte) {
		stream, err := portableCompress(data, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		// Sized up front: the LZMA decoder fails when its output does not fit.
		got := make([]byte, len(data)+1)
		n := systemDecode(got, stream, algorithm)
		mustEqual(t, got[:n], data, nil)
	})
}

func TestDecodedSizeHintAndHighRatioSystemDecompress(t *testing.T) {
	payload := bytes.Repeat([]byte("apple-firmware-zero-page-pattern-"), 4096) // ~135 KiB, >20x ratio
	for _, alg := range []Algorithm{LZFSE, LZFSE_IBOOT, LZBITMAP, LZ4} {
		t.Run(alg.String(), func(t *testing.T) {
			stream, err := systemCompress(payload, alg)
			if err != nil {
				t.Fatalf("systemCompress(%s): %v", alg, err)
			}
			hint, ok := decodedSizeHint(stream, alg)
			if !ok || hint != uint64(len(payload)) {
				t.Fatalf("decodedSizeHint(%s) = (%d, %t), want (%d, true)",
					alg, hint, ok, len(payload))
			}
			got, err := systemDecompress(stream, alg)
			mustEqual(t, got, payload, err)
		})
	}
	for _, bad := range [][]byte{
		nil,
		[]byte("bv41"),
		[]byte("bv41\xff\xff\xff\xff\xff\xff\xff\xff"),
		[]byte("bv41\xff\xff\xff\xff\x01\x00\x00\x00\x00bv4$"),
	} {
		if _, ok := lz4DecodedLen(bad); ok {
			t.Fatalf("lz4DecodedLen(%q) succeeded; want false", bad)
		}
	}
}
