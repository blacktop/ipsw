//go:build darwin && cgo

package comp

/*
#cgo LDFLAGS: -L/usr/lib -lcompression
#include <compression.h>
*/
import "C"
import (
	"errors"
	"unsafe"
)

// compress compresses the given data using the specified algorithm. When libcompression
// fails, as it does for an algorithm this macOS lacks, the fallback codecs get a try.
func compress(data []byte, algorithm Algorithm) ([]byte, error) {
	out, err := systemCompress(data, algorithm)
	if err == nil {
		return out, nil
	}
	out, fallbackErr := fallbackCompress(data, algorithm)
	if errors.Is(fallbackErr, ErrUnsupported) {
		return nil, err
	}
	return out, fallbackErr
}

func systemCompress(data []byte, algorithm Algorithm) ([]byte, error) {
	destBuf := make([]byte, len(data)+256) // Allocate a buffer large enough for compressed data

	size := C.compression_encode_buffer(
		(*C.uint8_t)(unsafe.Pointer(&destBuf[0])),
		C.size_t(len(destBuf)),
		(*C.uint8_t)(unsafe.Pointer(&data[0])),
		C.size_t(len(data)),
		nil,
		C.compression_algorithm(algorithm),
	)

	if size == 0 {
		return nil, errors.New("failed to compress data")
	}

	return destBuf[:size], nil
}

// decompress decompresses the given data using the specified algorithm. When libcompression
// fails, as it does for an algorithm this macOS lacks, the fallback codecs get a try.
func decompress(data []byte, algorithm Algorithm) ([]byte, error) {
	out, err := systemDecompress(data, algorithm)
	if err == nil {
		return out, nil
	}
	out, fallbackErr := fallbackDecompress(data, algorithm)
	if errors.Is(fallbackErr, ErrUnsupported) {
		return nil, err
	}
	return out, fallbackErr
}

func systemDecompress(data []byte, algorithm Algorithm) ([]byte, error) {
	// Start with a reasonable buffer size, and grow if needed
	for size := max(len(data)*2, 4096); ; size *= 2 {
		dst := make([]byte, size)
		n := systemDecode(dst, data, algorithm)
		if n == 0 {
			return nil, errors.New("failed to decompress data")
		}
		if n < size {
			return dst[:n], nil
		}
	}
}

// systemDecode returns the number of bytes written to dst, or 0 on failure. Output that
// does not fit fills dst for some algorithms and is a failure for others.
func systemDecode(dst, src []byte, algorithm Algorithm) int {
	return int(C.compression_decode_buffer(
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
		C.size_t(len(dst)),
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		nil,
		C.compression_algorithm(algorithm),
	))
}
