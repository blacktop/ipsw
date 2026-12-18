package pbzx

import (
	"context"
	"errors"
	"io"
	"runtime"
	"sync"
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

func extract(ctx context.Context, src io.Reader, dst io.Writer, numWorker int) error {
	errCh := make(chan error, 1)
	inflateCh := make(chan _Chunk, 1)
	writeCh := make(chan _Chunk, 1)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cancelIfError := func(err error) {
		if err != nil {
			select {
			case errCh <- err: // do nothing
			default: // do not block
			}
			cancel()
		}
	}

	var wg1, wg2 sync.WaitGroup

	wg1.Go(func() {
		cancelIfError(read(ctx, src, inflateCh, writeCh))
	})

	wg1.Add(numWorker)
	for i := 0; i < numWorker; i += 1 {
		go func() {
			defer wg1.Done()
			cancelIfError(inflate(ctx, inflateCh, writeCh))
		}()
	}

	wg2.Go(func() {
		cancelIfError(write(ctx, writeCh, dst))
	})

	wg1.Wait()
	close(writeCh)
	wg2.Wait()

	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}
