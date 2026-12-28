//go:build darwin && cgo

package comp

import "testing"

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
