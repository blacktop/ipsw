package search

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/explore"
	"golang.org/x/sync/errgroup"
)

const (
	// scanRun is how many neighbors in the walk go to the same handle, which
	// then loads what they share only once.
	scanRun = 64
	// scanWindow is how many runs may be found ahead of the one whose turn it
	// is. A run that waits holds little more than its paths.
	scanWindow = 64
	// scanLeases is how many parsed Mach-Os of one handle may wait for their
	// turn before the handle stops to parse more. With fewer than a run, a
	// folder of Mach-Os holds up the search for others: a macOS 27.3 IPSW took
	// 18 s with 4 and 11 s with 64, in the same memory.
	scanLeases = scanRun
)

var scanImageOptions = explore.ImageOpenOptions{CacheBytes: 16 << 20, Threads: 1}

// MachoVisitor receives the Mach-Os of a disk image one at a time, in the
// order of a walk of the image. Paths start with a slash at the image's root.
type MachoVisitor struct {
	// Slices gets every slice of a Mach-O. They can be read until it returns.
	Slices func(path string, slices []*macho.File) error
	// Skipped is told of a thin Mach-O that cannot be parsed. It may be nil.
	Skipped func(path string, err error)
}

func (v MachoVisitor) slices(path string, slices []*macho.File) error {
	if err := v.Slices(path, slices); err != nil {
		return fmt.Errorf("failed to handle macho %s: %w", path, err)
	}
	return nil
}

func (v MachoVisitor) skipped(path string, err error) {
	if err != nil && v.Skipped != nil {
		v.Skipped(path, err)
	}
}

// imageHandle is an open image. It takes one call at a time, also from the
// files that were opened with it: after listImage, every call needs mu.
type imageHandle struct {
	explore.Image
	root uint64
	mu   *sync.Mutex
}

func openHandle(source *explore.LocalImage) (imageHandle, error) {
	image, root, err := source.Open(scanImageOptions)
	return imageHandle{image, root, new(sync.Mutex)}, err
}

// scanImage scans the image that first is a handle on, and closes first.
func scanImage(
	source *explore.LocalImage, first imageHandle, visit MachoVisitor,
) (err error) {
	handles := make([]imageHandle, explore.ImageHandles(math.MaxInt))
	handles[0] = first
	defer func() { err = withCleanup(err, closeHandles(handles)) }()
	var group errgroup.Group
	for n := range handles[1:] {
		group.Go(func() (err error) {
			handles[n+1], err = openHandle(source)
			return err
		})
	}
	if err := group.Wait(); err != nil {
		// The image was opened before, so this is no reason for a mount.
		return fmt.Errorf("failed to open another handle: %w", err)
	}
	tree, err := listImage(handles)
	if err != nil {
		return err
	}
	return scanInOrder(tree, handles, visit)
}

func closeHandles(handles []imageHandle) error {
	var err error
	for _, handle := range handles {
		if handle.Image != nil {
			err = errors.Join(err, handle.Close())
		}
	}
	return err
}

// scanJob is a run of files on its way through a parser to the visitor. The
// results come one by one, in the order of files.
type scanJob struct {
	files  []imageFile
	parsed chan parsedFile
}

// parsedFile is what became of a file. Its slices are read with the handle that
// parsed them, which stays open until lease is given back.
type parsedFile struct {
	slices  []*macho.File
	reads   *checkedReader
	lease   <-chan struct{}
	skipped error // of a malformed Mach-O
	err     error // ends the scan
}

// scanInOrder parses files with all handles at once and calls visit from this
// goroutine alone, in the order of a walk.
func scanInOrder(tree imageTree, handles []imageHandle, visit MachoVisitor) error {
	ctx, stop := context.WithCancel(context.Background())
	jobs := make(chan scanJob)
	ordered := make(chan scanJob, scanWindow)
	var group sync.WaitGroup
	defer group.Wait()
	defer stop()
	group.Go(func() {
		defer close(ordered)
		defer close(jobs)
		sendFiles(ctx, tree, jobs, ordered)
	})
	for _, handle := range handles {
		group.Go(func() { parseFiles(ctx, handle, jobs) })
	}
	for job := range ordered {
		for _, file := range job.files {
			parsed := <-job.parsed
			if err := deliver(file.path, parsed, visit); err != nil {
				return err
			}
			if parsed.slices != nil {
				<-parsed.lease
			}
		}
	}
	return nil
}

// sendFiles puts each run in ordered first: what the visitor waits for is then
// always with a parser or the next one to get there. It ends early with ctx.
func sendFiles(ctx context.Context, tree imageTree, jobs, ordered chan<- scanJob) {
	var files []imageFile
	flush := func() error {
		job := scanJob{files, make(chan parsedFile, len(files))}
		files = nil
		for _, to := range []chan<- scanJob{ordered, jobs} {
			select {
			case to <- job:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	err := tree.walk(func(file imageFile) error {
		files = append(files, file)
		if len(files) < scanRun {
			return nil
		}
		return flush()
	})
	if err == nil {
		_ = flush() // fails only when nobody waits for it
	}
}

// parseFiles waits for leases only while the visitor still has to see earlier
// files of the same handle, so the two never wait for each other.
func parseFiles(ctx context.Context, image imageHandle, jobs <-chan scanJob) {
	leases := make(chan struct{}, scanLeases)
	for job := range jobs {
		for _, file := range job.files {
			if ctx.Err() != nil {
				return
			}
			result := parseImageFile(image, file)
			result.lease = leases
			job.parsed <- result
			if result.slices == nil {
				continue
			}
			select {
			case leases <- struct{}{}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func deliver(path string, file parsedFile, visit MachoVisitor) error {
	if file.err != nil {
		return file.err
	}
	visit.skipped(path, file.skipped)
	if file.slices == nil {
		return nil
	}
	err := visit.slices(path, file.slices)
	if failed := file.reads.failure(); failed != nil {
		return errors.Join(err, fmt.Errorf("failed to read %s: %w", path, failed))
	}
	return err
}

// recoverParse turns a panic, which a malformed Mach-O can cause in the parser,
// into an error: no caller of the scan could recover from it in a goroutine. The
// value of the panic can hold internals of a reader and is not shown.
func recoverParse(path string, parsed *parsedFile) {
	if recover() != nil {
		*parsed = parsedFile{err: fmt.Errorf("failed to scan %s: reading it caused a panic", path)}
	}
}

func parseImageFile(image imageHandle, file imageFile) (parsed parsedFile) {
	defer recoverParse(file.path, &parsed)
	reads, size, err := openImageFile(image, file.id)
	if err != nil {
		return parsedFile{err: fmt.Errorf("failed to open %s: %w", file.path, err)}
	}
	if reads == nil {
		return parsedFile{}
	}
	return parseFile(file.path, reads, size)
}

func parseFile(path string, reads *checkedReader, size int64) (parsed parsedFile) {
	defer recoverParse(path, &parsed)
	slices, skipped := machoSlices(io.NewSectionReader(reads, 0, size))
	// The parser does not tell a failed read from a malformed file.
	if err := reads.failure(); err != nil {
		return parsedFile{err: fmt.Errorf("failed to read %s: %w", path, err)}
	}
	return parsedFile{slices: slices, reads: reads, skipped: skipped}
}

// openImageFile returns nil for a device, a socket or the like.
func openImageFile(image imageHandle, id uint64) (*checkedReader, int64, error) {
	image.mu.Lock()
	defer image.mu.Unlock()
	stat, err := image.Stat(id)
	if err != nil || !stat.Mode.IsRegular() {
		return nil, 0, err
	}
	file, size, err := image.Open(id)
	if err != nil {
		return nil, 0, err
	}
	if size < 0 {
		return nil, 0, fmt.Errorf("invalid size %d", size)
	}
	return &checkedReader{file: file, mu: image.mu}, size, nil
}

// machoSlices is parseMachoSlices for any file. Those of another kind have none.
func machoSlices(r io.ReaderAt) ([]*macho.File, error) {
	if ok, err := hasMachoMagic(r); !ok {
		return nil, err
	}
	return parseMachoSlices(r)
}

// checkedReader reads a file of a disk image. It keeps the first error of a read
// that lies inside the file, for callers who do not see it.
type checkedReader struct {
	file io.ReaderAt
	mu   *sync.Mutex // of the image handle; also guards err
	err  error
}

func (r *checkedReader) ReadAt(p []byte, off int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, err := r.file.ReadAt(p, off)
	if n == len(p) {
		return n, nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	r.err = cmp.Or(r.err, err)
	return n, err
}

func (r *checkedReader) failure() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}
