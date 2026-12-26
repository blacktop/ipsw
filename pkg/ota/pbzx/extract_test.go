package pbzx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/ulikunitz/xz"
)

func storedStream(data string) []byte {
	stream := []byte("pbzx")
	for range 3 {
		stream = binary.BigEndian.AppendUint64(stream, uint64(len(data)))
	}
	return append(stream, data...)
}

func TestExtract(t *testing.T) {
	prev := decoder
	t.Cleanup(func() { RegisterDecoder(prev) })
	failure := errors.New("bad data")
	for _, tc := range []struct {
		name       string
		registered bool
		result     error
		want       string
		wantErr    error
	}{
		{"default", false, nil, "stored", nil},
		{"decoded", true, nil, "decoded", nil},
		{"unsupported", true, fmt.Errorf("format: %w", ErrUnsupported), "stored", nil},
		{"failed", true, failure, "", failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RegisterDecoder(nil)
			calls := 0
			if tc.registered {
				RegisterDecoder(func(_ context.Context, _ io.Reader, dst io.Writer, n int) error {
					calls++
					if n != 2 {
						t.Fatalf("workers = %d", n)
					}
					if tc.result != nil {
						return tc.result
					}
					_, err := io.WriteString(dst, "decoded")
					return err
				})
			}
			var out bytes.Buffer
			err := Extract(t.Context(), bytes.NewReader(storedStream("stored")), &out, 2)
			if !errors.Is(err, tc.wantErr) || out.String() != tc.want {
				t.Fatalf("output = %q, err = %v", out.String(), err)
			}
			if tc.registered && calls != 1 {
				t.Fatalf("decoder called %d times", calls)
			}
		})
	}
}

// testChunk is a chunk with its header, and what it decodes to.
type testChunk struct{ encoded, plain []byte }

func encodeChunk(size int, data []byte) []byte {
	out := binary.BigEndian.AppendUint64(nil, uint64(size))
	out = binary.BigEndian.AppendUint64(out, uint64(len(data)))
	return append(out, data...)
}

func storedChunk(plain []byte) testChunk {
	return testChunk{encodeChunk(len(plain), plain), plain}
}

func compress(t testing.TB, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := xz.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func xzChunk(t testing.TB, plain []byte) testChunk {
	t.Helper()
	return testChunk{encodeChunk(len(plain), compress(t, plain)), plain}
}

func joinChunks(chunks ...testChunk) (stream, plain []byte) {
	stream = binary.BigEndian.AppendUint64([]byte("pbzx"), 1<<20)
	for _, c := range chunks {
		stream = append(stream, c.encoded...)
		plain = append(plain, c.plain...)
	}
	return stream, plain
}

func text(size int, word string) []byte {
	return bytes.Repeat([]byte(word), size/len(word)+1)[:size]
}

// TestExtractMixedChunks varies the sizes, so that reused buffers are larger
// and smaller than the next chunk needs.
func TestExtractMixedChunks(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	var chunks []testChunk
	for i := range 24 {
		size := 1 + random.Intn(200<<10)
		if i%8 == 0 {
			size += 2 * minGrowth
		}
		if i%3 == 0 {
			raw := make([]byte, size)
			random.Read(raw)
			chunks = append(chunks, storedChunk(raw))
			continue
		}
		chunks = append(chunks, xzChunk(t, text(size+100, fmt.Sprintf("chunk %d ", i))))
	}
	chunks = append(chunks, storedChunk(nil), storedChunk([]byte("end")))
	stream, want := joinChunks(chunks...)
	for _, workers := range []int{1, 2, 8} {
		var out bytes.Buffer
		if err := extract(t.Context(), bytes.NewReader(stream), &out, workers); err != nil {
			t.Fatalf("%d workers: %v", workers, err)
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("%d workers: output differs", workers)
		}
	}
}

// TestSlowChunkBoundsReader holds the first chunk back. The stored chunks after
// it go to the writer at once, which must not let the reader run ahead.
func TestSlowChunkBoundsReader(t *testing.T) {
	const workers, stored = 2, 100
	chunks := []testChunk{xzChunk(t, text(4096, "slow"))}
	for i := range stored {
		chunks = append(chunks, storedChunk(text(64, fmt.Sprint(i))))
	}
	stream, want := joinChunks(chunks...)
	synctest.Test(t, func(t *testing.T) {
		p := newPipeline(workers)
		src := bytes.NewReader(stream)
		var out bytes.Buffer
		read, written := make(chan error, 1), make(chan error, 1)
		go func() { read <- p.read(t.Context(), src) }()
		go func() { written <- p.write(t.Context(), &out) }()
		slow := <-p.packed
		synctest.Wait()
		// The reader has seen one more header than it has slots.
		limit := len(chunks[0].encoded) + (2*workers-1)*(16+64) + 16
		if got := len(stream) - 12 - src.Len(); got != limit {
			t.Errorf("read %d bytes ahead of a slow chunk, want %d", got, limit)
		}
		data := new([]byte)
		decodeErr := new(chunkDecoder).decode(slow, data)
		slow.data = data
		p.decoded <- slow
		readErr := <-read
		close(p.decoded)
		if err := errors.Join(decodeErr, readErr, <-written); err != nil {
			t.Error(err)
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Errorf("wrote %d bytes, want %d", out.Len(), len(want))
		}
		if len(p.slots) != 0 {
			t.Errorf("%d slots still taken", len(p.slots))
		}
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// endless repeats a chunk, so that only a failure ends the extraction.
type endless struct{ start, chunk, rest []byte }

func (r *endless) Read(p []byte) (int, error) {
	if len(r.start) > 0 {
		n := copy(p, r.start)
		r.start = r.start[n:]
		return n, nil
	}
	if len(r.rest) == 0 {
		r.rest = r.chunk
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// TestExtractStops relies on synctest, which fails when a goroutine is left.
func TestExtractStops(t *testing.T) {
	header, _ := joinChunks()
	broken := errors.New("disk full")
	for name, encoded := range map[string][]byte{
		"xz": xzChunk(t, text(4096, "data")).encoded, "stored": storedChunk(text(64, "x")).encoded,
	} {
		for _, want := range []error{context.Canceled, broken} {
			t.Run(name+" "+want.Error(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					writes := 0
					dst := writerFunc(func(p []byte) (int, error) {
						if writes++; writes < 10 {
							return len(p), nil
						}
						if want == broken {
							return 0, broken
						}
						cancel()
						return len(p), nil
					})
					src := &endless{start: header, chunk: encoded}
					if err := extract(ctx, src, dst, 3); !errors.Is(err, want) {
						t.Errorf("stopped with %v, want %v", err, want)
					}
				})
			})
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := extract(ctx, bytes.NewReader(storedStream("data")), io.Discard, 1)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("canceled before the start: %v", err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// cancelInPayload cancels as it returns the first 4 KiB of the first payload. It
// adds the reads after that to late.
func cancelInPayload(src io.Reader, cancel func(), late *int) io.Reader {
	const header = 12 + 16 // of the stream and of the chunk
	total := 0
	return readerFunc(func(p []byte) (int, error) {
		if total >= header+4096 {
			*late++
		}
		n, err := src.Read(p[:min(len(p), 4096)])
		if total += n; total == header+4096 {
			cancel()
		}
		return n, err
	})
}

// TestExtractCanceledInPayload has the source block after a short read, or go on
// with short reads. Neither may see another read after the cancellation.
func TestExtractCanceledInPayload(t *testing.T) {
	stream, _ := joinChunks(storedChunk(make([]byte, 1<<20)))
	for _, blocks := range []bool{true, false} {
		t.Run(fmt.Sprintf("source blocks %v", blocks), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var src io.Reader = bytes.NewReader(stream)
				if blocks {
					r, w := io.Pipe()
					defer r.Close()
					go func() { _, _ = w.Write(stream[:12+16+4096]) }()
					src = r
				}
				late := 0
				src = cancelInPayload(src, cancel, &late)
				result := make(chan error, 1)
				go func() { result <- Extract(ctx, src, io.Discard, 1) }()
				synctest.Wait()
				select {
				case err := <-result:
					if !errors.Is(err, context.Canceled) {
						t.Errorf("error = %v", err)
					}
					if late != 0 {
						t.Errorf("%d reads after the cancellation", late)
					}
				default:
					t.Error("still waits for the source after the cancellation")
				}
			})
		})
	}
}

// TestExtractKeepsDecodeError has the reader stop because a worker failed.
func TestExtractKeepsDecodeError(t *testing.T) {
	start, _ := joinChunks(testChunk{encoded: encodeChunk(100, []byte("not XZ"))})
	synctest.Test(t, func(t *testing.T) {
		src := &endless{start: start, chunk: storedChunk(text(64, "x")).encoded}
		err := Extract(t.Context(), src, io.Discard, 2)
		if err == nil || !strings.Contains(err.Error(), "inflate error: chunk 0") {
			t.Errorf("error = %v", err)
		}
	})
}

func TestExtractDamagedChunks(t *testing.T) {
	plain := text(100<<10, "payload ")
	packed := compress(t, plain)
	flipped := bytes.Clone(packed)
	flipped[len(flipped)/2] ^= 0xff
	header := func(size, stored uint64) []byte {
		return binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, size), stored)
	}
	for name, tc := range map[string]struct {
		chunk []byte
		want  error
	}{
		"corrupt":        {encodeChunk(len(plain), flipped), nil},
		"truncated XZ":   {encodeChunk(len(plain), packed[:len(packed)-20]), nil},
		"not XZ":         {encodeChunk(len(plain), []byte("synthetic")), nil},
		"short output":   {encodeChunk(len(plain)+1, packed), io.ErrUnexpectedEOF},
		"long output":    {encodeChunk(len(plain)-1, packed), nil},
		"cut data":       {encodeChunk(len(plain), packed)[:100], io.ErrUnexpectedEOF},
		"cut header":     {header(100, 100)[:8], io.ErrUnexpectedEOF},
		"oversized":      {header(10, 11), nil},
		"huge stored":    {header(math.MaxInt, math.MaxInt), io.ErrUnexpectedEOF},
		"huge output":    {encodeChunk(math.MaxInt, packed), io.ErrUnexpectedEOF},
		"unusable sizes": {header(math.MaxUint64, 1), nil},
	} {
		t.Run(name, func(t *testing.T) {
			good := []testChunk{xzChunk(t, plain), storedChunk([]byte("stored"))}
			stream, want := joinChunks(append(good, testChunk{encoded: tc.chunk})...)
			synctest.Test(t, func(t *testing.T) {
				var out bytes.Buffer
				err := extract(t.Context(), bytes.NewReader(stream), &out, 2)
				if err == nil || errors.Is(err, context.Canceled) ||
					tc.want != nil && !errors.Is(err, tc.want) {
					t.Errorf("error = %v, want %v", err, tc.want)
				}
				if !bytes.HasPrefix(want, out.Bytes()) {
					t.Errorf("wrote %d bytes that are not from the good chunks", out.Len())
				}
			})
		})
	}
}

func TestDecoderAfterError(t *testing.T) {
	plain := text(4096, "again ")
	good := compress(t, plain)
	bad := bytes.Clone(good)
	bad[len(bad)/2] ^= 0xff
	var d chunkDecoder
	out := new([]byte)
	for i, data := range [][]byte{good, bad, good, good} {
		failed := i == 1
		err := d.decode(chunk{size: len(plain), data: &data}, out)
		if (err != nil) != failed || !failed && !bytes.Equal(*out, plain) {
			t.Fatalf("chunk %d: %d bytes, %v", i, len(*out), err)
		}
		if (d.xz == nil) != failed {
			t.Fatalf("chunk %d: kept decoder = %v", i, d.xz != nil)
		}
	}
}

// TestDecodeKeepsFullBuffer decodes a chunk that fills its buffer. The search for
// the end of the stream must not make that grow, which copies the whole chunk.
func TestDecodeKeepsFullBuffer(t *testing.T) {
	plain := text(4096, "exact ")
	data, out := compress(t, plain), make([]byte, len(plain))
	storage := &out[0]
	if err := new(chunkDecoder).decode(chunk{size: len(plain), data: &data}, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, plain) || &out[0] != storage {
		t.Errorf("decoded %d bytes, same buffer = %v", len(out), &out[0] == storage)
	}
}

func BenchmarkExtract(b *testing.B) {
	const chunks, size = 32, 4 << 20
	list := make([]testChunk, chunks)
	list[0] = xzChunk(b, text(size, "synthetic archive data\n"))
	for i := range list {
		list[i] = list[0]
	}
	stream, _ := joinChunks(list...)
	b.SetBytes(chunks * size)
	b.ReportAllocs()
	for b.Loop() {
		if err := extract(b.Context(), bytes.NewReader(stream), io.Discard, 4); err != nil {
			b.Fatal(err)
		}
	}
}
