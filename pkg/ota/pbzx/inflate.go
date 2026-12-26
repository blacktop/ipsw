package pbzx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/xi2/xz"
)

// chunkDecoder keeps its XZ reader, and with it the dictionary, between chunks.
type chunkDecoder struct {
	xz *xz.Reader
}

// decode replaces the contents of out with the decoded chunk.
func (d *chunkDecoder) decode(c chunk, out *[]byte) error {
	err := d.reset(bytes.NewReader(*c.data))
	if err == nil {
		err = fill(out, d.xz, c.size)
	}
	if err == nil {
		err = d.finish()
	}
	if err != nil {
		d.xz = nil // its state after an error is undefined
		return fmt.Errorf("inflate error: chunk %d of %d bytes: %w", c.idx, c.size, err)
	}
	return nil
}

// finish reads on to the end of the stream, where its checksum is verified. The
// byte that shows an overlong chunk has storage of its own: room for it in the
// output would make a full buffer grow, and copy all of the chunk.
func (d *chunkDecoder) finish() error {
	n, err := io.ReadFull(d.xz, make([]byte, 1))
	if n > 0 {
		return errors.New("it decodes to more than its declared size")
	}
	if err != io.EOF {
		return err
	}
	return nil
}

func (d *chunkDecoder) reset(src io.Reader) (err error) {
	if d.xz == nil {
		d.xz, err = xz.NewReader(src, 0)
	} else {
		err = d.xz.Reset(src)
	}
	if err == nil {
		d.xz.Multistream(false) // Reset turns it on again
	}
	return err
}

func (p *pipeline) inflate(ctx context.Context) error {
	var decoder chunkDecoder
	for {
		var c chunk
		var ok bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case c, ok = <-p.packed:
		}
		if !ok {
			return nil
		}
		out := getBuffer(&p.outputs)
		if err := decoder.decode(c, out); err != nil {
			return err
		}
		p.inputs.Put(c.data)
		c.data = out
		if err := send(ctx, p.decoded, c); err != nil {
			return err
		}
	}
}
