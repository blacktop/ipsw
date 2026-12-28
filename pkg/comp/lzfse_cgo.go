//go:build cgo

package comp

import (
	"errors"
	"slices"

	"github.com/blacktop/lzfse-cgo"
)

const (
	lzfseEndOfStream = "bvx$"
	// ibootChunkSize keeps every block within what COMPRESSION_LZFSE_IBOOT handles.
	// Its decoder refuses a block of over 15000 literals and its encoder ends blocks
	// before 3750 matches. A match covers at least 4 bytes, so 15000 bytes of input
	// cannot exceed either. Plain LZFSE blocks hold up to 40000 literals.
	ibootChunkSize = 15000
)

func compressLZFSE(data []byte, algorithm Algorithm) ([]byte, error) {
	if algorithm != LZFSE_IBOOT {
		return encodeLZFSE(data)
	}
	var out []byte
	for chunk := range slices.Chunk(data, ibootChunkSize) {
		stream, err := encodeLZFSE(chunk)
		if err != nil {
			return nil, err
		}
		out = append(out, stream[:len(stream)-len(lzfseEndOfStream)]...)
	}
	return append(out, lzfseEndOfStream...), nil
}

func encodeLZFSE(data []byte) ([]byte, error) {
	out := lzfse.EncodeBuffer(data)
	if len(out) < len(lzfseEndOfStream) {
		return nil, errors.New("LZFSE encoder failed")
	}
	return out, nil
}

func decompressLZFSE(data []byte) ([]byte, error) {
	return lzfse.Decode(data)
}
