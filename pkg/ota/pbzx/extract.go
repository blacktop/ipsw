package pbzx

import (
	"context"
	"errors"
	"io"
	"runtime"
	"sync"

	"golang.org/x/sync/errgroup"
)

// ErrUnsupported indicates a decoder cannot handle this stream.
var ErrUnsupported = errors.New("unsupported PBZ stream")

// Decoder writes the decoded contents of src to dst. It may return ErrUnsupported
// only if it leaves src at its original position and dst untouched.
type Decoder func(ctx context.Context, src io.Reader, dst io.Writer, workers int) error

var decoder Decoder

// RegisterDecoder sets the preferred PBZ decoder during initialization.
func RegisterDecoder(d Decoder) { decoder = d }

// RegisteredDecoder returns the configured PBZ decoder, or nil.
func RegisteredDecoder() Decoder { return decoder }

// Extract decodes src into dst. Zero workers uses the available CPUs.
func Extract(ctx context.Context, src io.Reader, dst io.Writer, numWorker int) error {
	if numWorker == 0 {
		numWorker = runtime.NumCPU()
	}
	numWorker = max(1, numWorker)
	if decoder != nil {
		err := decoder(ctx, src, dst, numWorker)
		if !errors.Is(err, ErrUnsupported) {
			return err
		}
	}
	return extract(ctx, src, dst, numWorker)
}

// pipeline carries chunks from one reader through the workers to one writer.
type pipeline struct {
	packed  chan chunk
	decoded chan chunk
	// slots holds one entry for each chunk between the reader and the end of
	// its write. The chunk due next always has one, so the others can wait.
	slots           chan struct{}
	inputs, outputs sync.Pool // of *[]byte
}

func newPipeline(workers int) *pipeline {
	return &pipeline{
		packed:  make(chan chunk, 1),
		decoded: make(chan chunk, 1),
		slots:   make(chan struct{}, 2*workers),
	}
}

func extract(ctx context.Context, src io.Reader, dst io.Writer, workers int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := newPipeline(workers)
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error {
		// After a failure decoded stays open: the writer must not take it for
		// the end of the stream, and stops with the context.
		if err := p.produce(ctx, src, workers); err != nil {
			return err
		}
		close(p.decoded)
		return nil
	})
	group.Go(func() error { return p.write(ctx, dst) })
	return group.Wait()
}

// produce returns once every chunk of src is on its way to the writer.
func (p *pipeline) produce(ctx context.Context, src io.Reader, workers int) error {
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return p.read(ctx, src) })
	for range workers {
		group.Go(func() error { return p.inflate(ctx) })
	}
	return group.Wait()
}

func send[T any](ctx context.Context, ch chan<- T, v T) error {
	select {
	case ch <- v:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
