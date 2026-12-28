package aea

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/sync/errgroup"
)

// Reader authenticates cluster metadata and decrypts only requested AEA segments.
// It does not verify unread payloads, archive padding, or an external APFS seal.
// It is safe for concurrent use if its source is. The plaintext cache holds
// 32 MiB of segments, and always at least one, so a larger segment exceeds
// that. Each read in progress also holds the segments that it is decoding.
type Reader struct {
	source   io.ReaderAt
	root     RootHeader
	segments []decryptSegment
	cache    *lru.Cache[int, []byte]
	decoders sync.Pool // of *segmentDecoder
}

func (r *Reader) Size() int64 { return int64(r.root.FileSize) }

// maxIndexedSegments bounds the in-memory segment index.
const maxIndexedSegments = 1 << 20

// One source read covers a run of adjacent segments. These limits only end a
// run: a segment over them is read on its own.
const (
	// maxRunBytes matches one download.RangeReader request.
	maxRunBytes = 4 << 20
	// maxRunGap admits the cluster header between two segments, which is 18,464
	// bytes with 256 SHA-256 entries, as Encrypt writes it.
	maxRunGap = 64 << 10
)

// NewReader opens an AEA1 symmetric archive over a seekable source. Call
// ReadMetadata and Metadata.SymmetricKey to resolve a public restore-image key.
func NewReader(source io.ReaderAt, size int64, key []byte) (*Reader, error) {
	mainKey, root, clusterMAC, offset, err := readPrologue(source, size, key)
	if err != nil {
		return nil, err
	}
	checksumBytes, err := validateRoot(root, size)
	if err != nil {
		return nil, err
	}
	if (root.FileSize+uint64(root.SegmentSize)-1)/uint64(root.SegmentSize) > maxIndexedSegments {
		return nil, fmt.Errorf("AEA segment index exceeds limit")
	}
	r := &Reader{source: source, root: root}
	r.cache, err = lru.New[int, []byte](max(1, decryptMemoryBudget/int(root.SegmentSize)))
	if err != nil {
		return nil, err
	}
	// Header HMACs form a chain, so index every cluster header in order; no
	// segment data is read during indexing.
	_, _, err = walkSegments(context.Background(), source, offset, size, mainKey, clusterMAC, root, checksumBytes, func(job decryptSegment) error {
		r.segments = append(r.segments, job)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// ReadAt implements io.ReaderAt. It reads each run of adjacent uncached segments
// of the request with one source read, and never reads a segment outside it.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative AEA offset")
	}
	n := 0
	for n < len(p) && off < r.Size() {
		index := int(off / int64(r.root.SegmentSize))
		last := off + min(int64(len(p)-n), r.Size()-off) - 1
		// The slices stay here until copied, whatever the cache evicts.
		segments, err := r.load(index, int(last/int64(r.root.SegmentSize)))
		for i, data := range segments {
			count := copy(p[n:], data[off-r.segments[index+i].output:])
			n += count
			off += int64(count)
		}
		if err != nil {
			return n, err
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// load returns the plaintext of one or more segments from first, none after
// last. With an error it returns the segments before the one that failed.
func (r *Reader) load(first, last int) ([][]byte, error) {
	if data, ok := r.cache.Get(first); ok {
		return [][]byte{data}, nil
	}
	jobs := r.run(first, last)
	// A segment on its own goes straight into the buffer of its decoder.
	var source io.ReaderAt = fullReaderAt{r.source}
	if len(jobs) > 1 {
		start, tail := jobs[0].input, jobs[len(jobs)-1]
		raw := make([]byte, tail.input+int64(tail.header.CompressedSize)-start)
		if _, err := source.ReadAt(raw, start); err != nil {
			return nil, fmt.Errorf("failed to read segment data: %w", err)
		}
		for i := range jobs {
			jobs[i].input -= start
		}
		source = bytes.NewReader(raw)
	}
	plain, err := r.decodeRun(source, jobs)
	for i, data := range plain {
		r.cache.Add(first+i, data)
	}
	return plain, err
}

// run returns a copy of the segments to read at once: first, then the uncached
// ones up to last that follow closely enough. Their decoded size is held within
// the memory budget too, as compressed input may expand without bound.
func (r *Reader) run(first, last int) []decryptSegment {
	start := r.segments[first].input
	end := start + int64(r.segments[first].header.CompressedSize)
	decoded := int64(r.segments[first].header.DecompressedSize)
	next := first + 1
	for ; next <= last && !r.cache.Contains(next); next++ {
		job := r.segments[next]
		gap := job.input - end
		end = job.input + int64(job.header.CompressedSize)
		decoded += int64(job.header.DecompressedSize)
		if gap < 0 || gap > maxRunGap || end-start > maxRunBytes || decoded > decryptMemoryBudget {
			break
		}
	}
	return slices.Clone(r.segments[first:next])
}

// fullReaderAt reads all of p or fails, with io.ErrUnexpectedEOF where the
// source ends early.
type fullReaderAt struct{ source io.ReaderAt }

func (r fullReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.source.ReadAt(p, off)
	if n == len(p) {
		return n, nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// decodeRun decodes jobs, read from source, in parallel. It returns the
// segments before the first one that fails, and that error.
func (r *Reader) decodeRun(source io.ReaderAt, jobs []decryptSegment) ([][]byte, error) {
	plain := make([][]byte, len(jobs))
	errs := make([]error, len(jobs))
	if len(jobs) == 1 {
		plain[0], errs[0] = r.decode(source, jobs[0]) // no goroutine for a sparse read
	} else {
		var group errgroup.Group
		group.SetLimit(min(runtime.GOMAXPROCS(0), len(jobs)))
		for i, job := range jobs {
			group.Go(func() error {
				plain[i], errs[i] = r.decode(source, job)
				return nil // errs keeps them in segment order
			})
		}
		_ = group.Wait() // always nil
	}
	for i, err := range errs {
		if err != nil {
			return plain[:i], err
		}
	}
	return plain, nil
}

// decode reads, authenticates, decrypts, decompresses and checks one segment.
func (r *Reader) decode(source io.ReaderAt, job decryptSegment) ([]byte, error) {
	decoder, ok := r.decoders.Get().(*segmentDecoder)
	if !ok {
		decoder = new(segmentDecoder)
	}
	defer r.decoders.Put(decoder)
	data, err := decoder.decrypt(source, job, r.root.Compression, r.root.Checksum)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(data), nil // data is the decoder's buffer
}
