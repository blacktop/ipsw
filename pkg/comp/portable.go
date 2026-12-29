package comp

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// maxDictCap accepts every dictionary size the XZ format can declare. The reader
// allocates its dictionary as output arrives, not from the declared size.
const maxDictCap = min(lzma.MaxDictCap, math.MaxInt)

// portableCompress writes the same stream formats as Apple's libcompression.
func portableCompress(data []byte, algorithm Algorithm) ([]byte, error) {
	var out bytes.Buffer
	var w io.WriteCloser
	var err error
	switch algorithm {
	case ZLIB:
		// COMPRESSION_ZLIB is raw RFC 1951: it has no zlib header.
		w, err = flate.NewWriter(&out, flate.DefaultCompression)
	case LZMA:
		// COMPRESSION_LZMA writes XZ streams without an integrity check.
		w, err = xz.WriterConfig{NoCheckSum: true}.NewWriter(&out)
	case LZFSE, LZFSE_IBOOT:
		err = compressLZFSE(&out, data, algorithm)
	default:
		err = ErrUnsupported
	}
	if err == nil && w != nil {
		if _, err = w.Write(data); err == nil {
			err = w.Close()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to compress %s data: %w", algorithm, err)
	}
	return out.Bytes(), nil
}

// portableDecompress reads the same stream formats as Apple's libcompression.
func portableDecompress(data []byte, algorithm Algorithm) ([]byte, error) {
	var out []byte
	var err error
	switch algorithm {
	case ZLIB:
		out, err = io.ReadAll(flate.NewReader(bytes.NewReader(data)))
	case LZMA:
		out, err = decompressXZ(data)
	case LZFSE, LZFSE_IBOOT:
		out, err = decompressLZFSE(data)
	default:
		err = ErrUnsupported
	}
	if err == nil && len(out) == 0 {
		err = errors.New("stream holds no data") // libcompression fails here too
	}
	if err != nil {
		return nil, fmt.Errorf("failed to decompress %s data: %w", algorithm, err)
	}
	return out, nil
}

// decompressXZ reads the stream that data starts with. Like libcompression, it
// ignores what follows the stream.
func decompressXZ(data []byte) ([]byte, error) {
	src := bytes.NewReader(data)
	config := xz.ReaderConfig{DictCap: maxDictCap, SingleStream: true}
	r, err := config.NewReader(src)
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(r)
	if err != nil {
		// The reader fails on the first byte after the stream. Damage right after an XZ
		// file stored inside the stream looks the same, so read what precedes it alone.
		if end := len(data) - src.Len() - 1; endsWithXZFooter(data[:end]) {
			return decompressXZ(data[:end])
		}
		return nil, err
	}
	// The reader takes a stream that was cut between blocks for a complete one.
	if !endsWithXZFooter(data) {
		return nil, io.ErrUnexpectedEOF
	}
	return out, nil
}

// endsWithXZFooter checks for the 12 bytes that end every XZ stream: a CRC32 of the
// next 6 bytes, those bytes and a magic.
func endsWithXZFooter(data []byte) bool {
	if len(data) < 12 {
		return false
	}
	footer := data[len(data)-12:]
	return string(footer[10:]) == "YZ" &&
		binary.LittleEndian.Uint32(footer) == crc32.ChecksumIEEE(footer[4:10])
}
