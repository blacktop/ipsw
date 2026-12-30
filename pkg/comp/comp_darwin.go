//go:build darwin && cgo

package comp

/*
#cgo LDFLAGS: -L/usr/lib -lcompression
#include <compression.h>
*/
import "C"
import (
	"encoding/binary"
	"errors"
	"math"
	"unsafe"

	"github.com/blacktop/lzfse-cgo"
)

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

func systemDecompress(data []byte, algorithm Algorithm) ([]byte, error) {
	size := max(len(data)*2, 4096)
	if hint, ok := decodedSizeHint(data, algorithm); ok && hint < uint64(math.MaxInt) {
		size = int(hint) + 1
	}
	for {
		dst := make([]byte, size)
		n := systemDecode(dst, data, algorithm)
		if n == 0 {
			return nil, errors.New("failed to decompress data")
		}
		if n < size {
			return dst[:n], nil
		}
		if size > math.MaxInt/2 {
			return nil, errors.New("decompressed data exceeds maximum buffer size")
		}
		size *= 2
	}
}

func decodedSizeHint(data []byte, algorithm Algorithm) (uint64, bool) {
	switch algorithm {
	case LZFSE, LZFSE_IBOOT:
		size, _, err := lzfse.DecodedLen(data)
		return size, err == nil
	case LZBITMAP:
		status, outLen := lzfse.LzBitMapDecompressLen(data, nil)
		return uint64(max(outLen, 0)), status == 0 && outLen >= 0
	case LZ4:
		return lz4DecodedLen(data)
	default:
		return 0, false
	}
}

// lz4DecodedLen sums the uncompressed block sizes of an Apple bv41/bv4-/bv4$ frame.
func lz4DecodedLen(src []byte) (uint64, bool) {
	var total uint64
	for len(src) >= 4 {
		if string(src[:4]) == "bv4$" {
			return total, true
		}
		raw, step, ok := lz4BlockLen(src)
		if !ok || raw > math.MaxUint64-total {
			return 0, false
		}
		total += raw
		src = src[step:]
	}
	return 0, false
}

func lz4BlockLen(src []byte) (raw, step uint64, ok bool) {
	switch string(src[:4]) {
	case "bv41":
		if len(src) < 12 {
			return 0, 0, false
		}
		raw = uint64(binary.LittleEndian.Uint32(src[4:8]))
		comp := uint64(binary.LittleEndian.Uint32(src[8:12]))
		// LZ4 format maximum expansion is 255x plus at most 16 literal bytes.
		ok = comp <= uint64(len(src)-12) && raw <= comp*255+16
		return raw, 12 + comp, ok
	case "bv4-":
		if len(src) < 8 {
			return 0, 0, false
		}
		raw = uint64(binary.LittleEndian.Uint32(src[4:8]))
		return raw, 8 + raw, raw <= uint64(len(src)-8)
	default:
		return 0, 0, false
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
