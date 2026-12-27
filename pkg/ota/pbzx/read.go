package pbzx

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// contextReader starts no read once its context is done. That stops the loop in
// io.ReadFull too, however few bytes each read returns.
type contextReader struct {
	ctx context.Context
	src io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

func (p *pipeline) read(ctx context.Context, src io.Reader) error {
	defer close(p.packed)
	src = contextReader{ctx, src}
	if err := readHeader(src); err != nil {
		return err
	}
	for idx := 0; ; idx++ {
		size, stored, err := readChunkHeader(src)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := send(ctx, p.slots, struct{}{}); err != nil {
			return err
		}
		if err := p.readChunk(ctx, src, idx, size, stored); err != nil {
			return err
		}
	}
}

func (p *pipeline) readChunk(ctx context.Context, src io.Reader, idx, size, stored int) error {
	next, pool := p.packed, &p.inputs
	if stored == size { // not compressed
		next, pool = p.decoded, &p.outputs
	}
	c := chunk{idx: idx, size: size, data: getBuffer(pool)}
	if err := fill(c.data, src, stored); err != nil {
		return fmt.Errorf("read error: chunk %d: %w", idx, err)
	}
	return send(ctx, next, c)
}

func readHeader(src io.Reader) error {
	var magic [4]byte
	if _, err := io.ReadFull(src, magic[:]); err != nil {
		return fmt.Errorf("read error: %w", err)
	}
	if string(magic[:]) != "pbzx" {
		return fmt.Errorf("pbzx magic mismatch")
	}
	var blockSize [8]byte
	if _, err := io.ReadFull(src, blockSize[:]); err != nil {
		return fmt.Errorf("read error: %w", err)
	}
	return nil
}

// readChunkHeader returns the decoded and the stored size of the next chunk, or
// io.EOF after the last one.
func readChunkHeader(src io.Reader) (size, stored int, err error) {
	var header [16]byte
	if _, err := io.ReadFull(src, header[:]); err == io.EOF {
		return 0, 0, err
	} else if err != nil {
		return 0, 0, fmt.Errorf("read error: %w", err)
	}
	inflated := binary.BigEndian.Uint64(header[:8])
	deflated := binary.BigEndian.Uint64(header[8:])
	if deflated > inflated || inflated > math.MaxInt {
		return 0, 0, fmt.Errorf("bad chunk header: %d bytes stored for %d", deflated, inflated)
	}
	return int(inflated), int(deflated), nil
}

// DecodedSize returns how many bytes the chunk headers of r declare, without
// decoding any. It reads r to its end and does not verify the chunks.
func DecodedSize(r io.ReadSeeker) (total int64, err error) {
	if err := readHeader(r); err != nil {
		return 0, err
	}
	for {
		size, stored, err := readChunkHeader(r)
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return 0, err
		}
		if int64(size) > math.MaxInt64-total {
			return 0, fmt.Errorf("bad chunk header: %d bytes after %d", size, total)
		}
		total += int64(size)
		if _, err := r.Seek(int64(stored), io.SeekCurrent); err != nil {
			return 0, fmt.Errorf("failed to skip a chunk of %d bytes: %w", stored, err)
		}
	}
}
