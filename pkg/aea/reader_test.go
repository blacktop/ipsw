package aea

import (
	"bytes"
	"errors"
	"io"
	"math/rand"
	"slices"
	"sync"
	"testing"

	lru "github.com/hashicorp/golang-lru/v2"
)

func TestReaderSparseAuthenticatedReads(t *testing.T) {
	plain := randomPlain(4*segmentSize + 17)
	encoded, key := encryptArchive(t, plain, nil, runKey), runKey
	r, source := openRecording(t, encoded)
	offset := 2*segmentSize + 5
	checkRead(t, r, plain, offset, 64)
	if want := []readSpan{segmentSpan(r, 2, 2)}; !slices.Equal(source.spans, want) {
		t.Fatalf("source reads %v; want %v", source.spans, want)
	}
	checkRead(t, r, plain, offset, 64)
	if len(source.spans) != 1 {
		t.Fatal("segment cache missed")
	}
	if n, err := r.ReadAt(make([]byte, 64), int64(len(plain)-5)); n != 5 || err != io.EOF {
		t.Fatalf("EOF: %d %v", n, err)
	}
	damaged := bytes.Clone(encoded)
	damaged[r.segments[2].input] ^= 1
	bad, _ := openRecording(t, damaged)
	got, untouched := bytes.Repeat([]byte{0xaa}, 10), bytes.Repeat([]byte{0xaa}, 10)
	if n, err := bad.ReadAt(got, int64(2*segmentSize)); n != 0 || err == nil || !bytes.Equal(got, untouched) {
		t.Fatal("returned unauthenticated plaintext")
	}
	damaged = bytes.Clone(encoded)
	damaged[44+12] ^= 1
	if _, err := NewReader(bytes.NewReader(damaged), int64(len(damaged)), key); err == nil {
		t.Fatal("accepted modified root")
	}
	damaged = bytes.Clone(encoded)
	damaged[44+112+1] ^= 1
	if _, err := NewReader(bytes.NewReader(damaged), int64(len(damaged)), key); err == nil {
		t.Fatal("accepted modified cluster header")
	}
}

type readSpan struct{ start, end int64 }

// recordingSource records the span of every read. It is safe for concurrent use.
type recordingSource struct {
	io.ReaderAt
	mu    sync.Mutex
	spans []readSpan
}

func (s *recordingSource) ReadAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	s.spans = append(s.spans, readSpan{off, off + int64(len(p))})
	s.mu.Unlock()
	return s.ReaderAt.ReadAt(p, off)
}

var runKey = bytes.Repeat([]byte{7}, 32)

// randomPlain returns incompressible bytes, so each segment is stored whole.
func randomPlain(size int) []byte {
	plain := make([]byte, size)
	rand.New(rand.NewSource(42)).Read(plain)
	return plain
}

func openRecording(t *testing.T, archive []byte) (*Reader, *recordingSource) {
	t.Helper()
	source := &recordingSource{ReaderAt: bytes.NewReader(archive)}
	r, err := NewReader(source, int64(len(archive)), runKey)
	if err != nil {
		t.Fatal(err)
	}
	source.spans = nil
	return r, source
}

// segmentSpan is the source span of segments first through last.
func segmentSpan(r *Reader, first, last int) readSpan {
	tail := r.segments[last]
	return readSpan{r.segments[first].input, tail.input + int64(tail.header.CompressedSize)}
}

func checkRead(t *testing.T, r *Reader, plain []byte, off, size int) {
	t.Helper()
	got := make([]byte, size)
	if n, err := r.ReadAt(got, int64(off)); n != size || err != nil {
		t.Errorf("read %d at %d: n=%d err=%v", size, off, n, err)
		return
	}
	if !bytes.Equal(got, plain[off:off+size]) {
		t.Errorf("read %d at %d: wrong plaintext", size, off)
	}
}

func TestReaderCoalescesSegmentRuns(t *testing.T) {
	plain := randomPlain(6*segmentSize + 17)
	archive := encryptArchive(t, plain, nil, runKey)
	for _, test := range []struct {
		name      string
		cached    []int
		off, size int
		runs      [][2]int
	}{
		{"four segments", nil, 0, 4 * segmentSize, [][2]int{{0, 3}}},
		{"unaligned", nil, segmentSize - 8, 2*segmentSize + 16, [][2]int{{0, 3}}},
		{"over the run limit", nil, 0, len(plain), [][2]int{{0, 3}, {4, 6}}},
		{"around a cached segment", []int{2}, 0, 5 * segmentSize, [][2]int{{0, 1}, {3, 4}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, source := openRecording(t, archive)
			for _, segment := range test.cached {
				checkRead(t, r, plain, segment*segmentSize, 16)
			}
			source.spans = nil
			checkRead(t, r, plain, test.off, test.size)
			var want []readSpan
			for _, run := range test.runs {
				want = append(want, segmentSpan(r, run[0], run[1]))
			}
			if !slices.Equal(source.spans, want) {
				t.Fatalf("source reads %v; want %v", source.spans, want)
			}
		})
	}
}

func TestReaderRejectsTamperedRunSegment(t *testing.T) {
	plain := randomPlain(4 * segmentSize)
	archive := encryptArchive(t, plain, nil, runKey)
	intact, _ := openRecording(t, archive)
	archive[intact.segments[2].input] ^= 1
	r, source := openRecording(t, archive)
	got := bytes.Repeat([]byte{0xaa}, len(plain))
	n, err := r.ReadAt(got, 0)
	if err == nil || n != 2*segmentSize {
		t.Fatalf("n=%d err=%v; want %d and an error", n, err, 2*segmentSize)
	}
	want := append(slices.Clone(plain[:n]), bytes.Repeat([]byte{0xaa}, len(plain)-n)...)
	if !bytes.Equal(got, want) {
		t.Fatal("copied unauthenticated bytes")
	}
	if r.cache.Contains(2) {
		t.Fatal("cached a segment that failed authentication")
	}
	source.spans = nil
	if _, err := r.ReadAt(got[:1], 2*segmentSize); err == nil || len(source.spans) != 1 {
		t.Fatalf("second read: err=%v reads=%v", err, source.spans)
	}
}

// faultSource answers every read with at most limit bytes and err.
type faultSource struct {
	io.ReaderAt
	limit int
	err   error
}

func (s *faultSource) ReadAt(p []byte, off int64) (int, error) {
	n, err := s.ReaderAt.ReadAt(p[:min(len(p), s.limit)], off)
	if s.err != nil {
		err = s.err
	}
	return n, err
}

func TestReaderSourceFaults(t *testing.T) {
	plain := randomPlain(2 * segmentSize)
	archive := encryptArchive(t, plain, nil, runKey)
	failure := errors.New("synthetic failure")
	for _, test := range []struct {
		name  string
		limit int
		err   error
		want  error
	}{
		{"short", 100, nil, io.ErrUnexpectedEOF},
		{"short at end", 100, io.EOF, io.ErrUnexpectedEOF},
		{"failed", 100, failure, failure},
		{"complete with EOF", len(archive), io.EOF, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			// One segment is read by its decoder, a run by the Reader.
			for _, size := range []int{16, len(plain)} {
				source := &faultSource{ReaderAt: bytes.NewReader(archive), limit: len(archive)}
				r, err := NewReader(source, int64(len(archive)), runKey)
				if err != nil {
					t.Fatal(err)
				}
				source.limit, source.err = test.limit, test.err
				_, err = r.ReadAt(make([]byte, size), 0)
				if !errors.Is(err, test.want) || errors.Is(err, io.EOF) {
					t.Fatalf("read of %d: err=%v; want %v", size, err, test.want)
				}
			}
		})
	}
}

func TestReaderRunLimits(t *testing.T) {
	// Each case is the run from a segment at 0 to a second one of 10 bytes.
	for name, test := range map[string]struct {
		compressed, decoded uint32 // of the first
		second              int64
		size                uint32 // compressed, of the second
		want                int
	}{
		"adjacent":    {10, 10, 10, 10, 2},
		"header gap":  {10, 10, 10 + maxRunGap, 10, 2},
		"wide gap":    {10, 10, 11 + maxRunGap, 10, 1},
		"backward":    {10, 10, 0, 10, 1},
		"span":        {10, 10, 10, maxRunBytes - 9, 1},
		"large first": {maxAEASegmentSize, maxAEASegmentSize, maxAEASegmentSize, 10, 1},
		"expansion":   {10, decryptMemoryBudget, 10, 10, 1},
	} {
		t.Run(name, func(t *testing.T) {
			cache, err := lru.New[int, []byte](1)
			if err != nil {
				t.Fatal(err)
			}
			r := &Reader{cache: cache, segments: []decryptSegment{
				{header: SegmentHeader{CompressedSize: test.compressed, DecompressedSize: test.decoded}},
				{input: test.second, header: SegmentHeader{CompressedSize: test.size, DecompressedSize: 10}},
			}}
			if got := r.run(0, 1); len(got) != test.want {
				t.Fatalf("run of %d segments; want %d", len(got), test.want)
			}
		})
	}
}

func TestReaderConcurrentReadsWithEviction(t *testing.T) {
	// Half stored whole and half compressed, so decoders are reused across both.
	plain := append(randomPlain(4*segmentSize), bytes.Repeat([]byte("aea!"), segmentSize)...)
	r, _ := openRecording(t, encryptArchive(t, plain, nil, runKey))
	r.cache.Resize(1)
	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			random := rand.New(rand.NewSource(int64(worker)))
			checkRead(t, r, plain, 0, len(plain))
			for range 8 {
				off := random.Intn(len(plain) - 1)
				checkRead(t, r, plain, off, 1+random.Intn(min(len(plain)-off, 3*segmentSize)))
			}
		})
	}
	group.Wait()
}
