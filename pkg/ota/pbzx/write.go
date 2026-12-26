package pbzx

import (
	"context"
	"fmt"
	"io"
)

// write puts the chunks in order. Only when a chunk is written does it give up
// its buffer and its slot, so slots also bound the chunks that wait here.
func (p *pipeline) write(ctx context.Context, dst io.Writer) error {
	pending := make(map[int]*[]byte)
	next := 0
	for {
		var c chunk
		var ok bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case c, ok = <-p.decoded:
		}
		if !ok {
			return nil
		}
		pending[c.idx] = c.data
		for data := pending[next]; data != nil; data = pending[next] {
			if _, err := dst.Write(*data); err != nil {
				return fmt.Errorf("write error: %w", err)
			}
			delete(pending, next)
			next++
			p.outputs.Put(data)
			<-p.slots
		}
	}
}
