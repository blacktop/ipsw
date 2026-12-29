//go:build cgo

package comp

import (
	"bytes"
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

func compressLZFSE(out *bytes.Buffer, data []byte, algorithm Algorithm) error {
	chunkSize := len(data)
	if algorithm == LZFSE_IBOOT {
		chunkSize = ibootChunkSize
	}
	for chunk := range slices.Chunk(data, chunkSize) {
		stream := lzfse.EncodeBuffer(chunk)
		if len(stream) < len(lzfseEndOfStream) {
			return errors.New("LZFSE encoder failed")
		}
		out.Write(stream[:len(stream)-len(lzfseEndOfStream)])
	}
	out.WriteString(lzfseEndOfStream)
	return nil
}

func decompressLZFSE(data []byte) ([]byte, error) {
	return lzfse.Decode(data)
}
