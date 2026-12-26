package dyld

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/explore"
	"golang.org/x/sync/errgroup"
)

const (
	// dscRangeSize is the unit of work, so that one large cache file does not
	// leave the other handles idle.
	dscRangeSize = 32 << 20
	// dscBufferSize is what one handle holds of a range at a time.
	dscBufferSize = 4 << 20
)

// dscImageOptions suit one of several handles: each reads and decodes on the
// goroutine that uses it.
var dscImageOptions = explore.ImageOpenOptions{CacheBytes: 16 << 20, Threads: 1}

// dscFile is a cache file with its place in the output.
type dscFile struct {
	dscCandidate
	name   string // host path below the output folder
	size   int64
	target *dscFile // the file or link that a link leads to
	done   bool     // in place under its name
}

// planDscFiles names and sizes the outputs. It refuses names the host cannot
// hold and files that would replace each other, before anything is written.
func planDscFiles(candidates []dscCandidate, opts LocalDscOptions, goos string) ([]dscFile, error) {
	if len(candidates) == 0 {
		return nil, ErrNoDscFound
	}
	taken := make(map[string]dscCandidate, len(candidates))
	files := make([]dscFile, 0, len(candidates))
	for _, candidate := range candidates {
		name, err := dscFileName(candidate, opts.All, goos)
		if err != nil {
			return nil, err
		}
		key := name
		if goos != "linux" { // these file systems ignore case by default
			key = strings.ToLower(name)
		}
		if other, ok := taken[key]; ok {
			return nil, fmt.Errorf("%s and %s would both be written to %s; "+
				"extract them separately by architecture", other.label(), candidate.label(), name)
		}
		taken[key] = candidate
		file := dscFile{
			dscCandidate: candidate, name: filepath.Join(opts.Folder, filepath.FromSlash(name)),
		}
		if err := file.measure(); err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	if err := joinDscLinks(files); err != nil {
		return nil, err
	}
	return files, nil
}

// joinDscLinks points each link at the output of its target. The text the link
// has in the image can pass through folders that the output lacks.
func joinDscLinks(files []dscFile) error {
	places := make(map[dscPlace]*dscFile, len(files))
	for i := range files {
		places[dscPlace{files[i].image, files[i].path}] = &files[i]
	}
	for i := range files {
		file := &files[i]
		if file.link == "" {
			continue
		}
		file.target = places[file.dscCandidate.target()]
		if file.target == nil {
			return fmt.Errorf("%s links to %s, which is not extracted", file.label(), file.link)
		}
		link, err := filepath.Rel(filepath.Dir(file.name), file.target.name)
		if err != nil {
			return fmt.Errorf("failed to link %s: %w", file.label(), err)
		}
		file.link = link
	}
	return nil
}

// dscFileName is the slash-separated name of the candidate in the output.
func dscFileName(candidate dscCandidate, all bool, goos string) (string, error) {
	name := path.Base(candidate.path)
	if all {
		name = strings.TrimPrefix(candidate.path, "/")
	}
	if err := checkHostName(name, goos); err != nil {
		return "", fmt.Errorf("cannot extract %s: %w", candidate.label(), err)
	}
	return name, nil
}

func (f *dscFile) measure() error {
	if f.link != "" {
		return nil
	}
	_, size, err := f.image.first.Open(f.id)
	if err == nil && size < 0 {
		err = fmt.Errorf("the image gives it a size of %d bytes", size)
	}
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", f.label(), err)
	}
	f.size = size
	return nil
}

// checkHostName checks a slash-separated name from an image against what the
// host's file system takes as the same path.
func checkHostName(name, goos string) error {
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part == "." || part == ".." || strings.Contains(part, "\x00") {
			return fmt.Errorf("invalid file name %q", name)
		}
		if goos == "windows" && !validWindowsName(part) {
			return fmt.Errorf("file name %q is not valid on Windows", name)
		}
	}
	return nil
}

func validWindowsName(name string) bool {
	control := func(r rune) bool { return r < ' ' }
	if strings.TrimRight(name, ". ") != name ||
		strings.ContainsAny(name, `<>:"/\|?*`) || strings.ContainsFunc(name, control) {
		return false
	}
	// A device name stays reserved with an extension.
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	if slices.Contains([]string{"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}, stem) {
		return false
	}
	port, isPort := strings.CutPrefix(stem, "COM")
	if !isPort {
		port, isPort = strings.CutPrefix(stem, "LPT")
	}
	return !isPort || !slices.Contains(strings.Split("0123456789¹²³", ""), port)
}

// publishDscFiles writes the files below output. Each file appears under its
// name only once it is complete. The result names the finished files in the
// order of files, also after an error.
func publishDscFiles(
	ctx context.Context, files []dscFile, output string,
) (finished []string, err error) {
	if err := os.MkdirAll(output, 0o750); err != nil {
		return nil, fmt.Errorf("failed to create destination directory %s: %w", output, err)
	}
	root, err := os.OpenRoot(output)
	if err != nil {
		return nil, fmt.Errorf("failed to open destination directory %s: %w", output, err)
	}
	names, err := publishByImage(ctx, root, files)
	for _, name := range names {
		finished = append(finished, filepath.Join(output, name))
	}
	if err != nil && len(finished) > 0 {
		err = fmt.Errorf("%w (%d finished files are in %s)", err, len(finished), output)
	}
	return finished, errors.Join(err, root.Close())
}

// publishByImage goes through the images one after another.
func publishByImage(
	ctx context.Context, root *os.Root, files []dscFile,
) (finished []string, err error) {
	for len(files) > 0 && err == nil {
		image := files[0].image
		n := 1
		for n < len(files) && files[n].image == image {
			n++
		}
		var done []string
		done, err = publishFromImage(ctx, root, image, files[:n])
		finished = append(finished, done...)
		files = files[n:]
	}
	return finished, err
}

// dscRange is a piece of one file for whichever handle is free next.
type dscRange struct {
	file   *dscFile
	out    io.WriterAt
	offset int64
	size   int64
	done   func(error)
}

// publishFromImage publishes files that are all in one image, the links once
// everything they can lead to is in place. It returns the names of those in
// place, in the order of files.
func publishFromImage(
	ctx context.Context, root *os.Root, image *dscImage, files []dscFile,
) ([]string, error) {
	err := copyDscFiles(ctx, root, image, files)
	if err == nil {
		err = publishLinks(ctx, root, files)
	}
	var done []string
	for _, file := range files {
		if file.done {
			done = append(done, file.name)
		}
	}
	return done, err
}

// copyDscFiles copies the files that are not links.
func copyDscFiles(ctx context.Context, root *os.Root, image *dscImage, files []dscFile) error {
	work := 0
	for _, file := range files {
		work += int((file.size + dscRangeSize - 1) / dscRangeSize)
	}
	handles := explore.ImageHandles(work)
	ranges := make(chan dscRange)

	group, ctx := errgroup.WithContext(ctx)
	for n := range handles {
		group.Go(func() error { return copyRanges(ctx, image, n == 0, ranges) })
	}
	group.Go(func() error {
		defer close(ranges)
		// Files wait here for their ranges and for the disk, so the limit is
		// also how many outputs are open at once.
		outputs, ctx := errgroup.WithContext(ctx)
		outputs.SetLimit(2 * handles)
		for i := range files {
			file := &files[i]
			if file.link != "" {
				continue
			}
			outputs.Go(func() error {
				if err := publishDscFile(ctx, root, file, ranges); err != nil {
					return fmt.Errorf("failed to extract %s: %w", file.label(), err)
				}
				file.done = true
				return nil
			})
		}
		return outputs.Wait()
	})
	return group.Wait()
}

func publishDscFile(
	ctx context.Context, root *os.Root, file *dscFile, ranges chan<- dscRange,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := root.MkdirAll(filepath.Dir(file.name), 0o750); err != nil {
		return err
	}
	mode := file.mode
	if mode == 0 {
		mode = 0o644
	}
	return atomicfile.PublishRoot(root, file.name, mode, func(out *os.File) error {
		return splitDscFile(ctx, file, out, ranges)
	})
}

// publishLinks publishes each link after what it leads to. Every chain ends at
// a file, which is in place.
func publishLinks(ctx context.Context, root *os.Root, files []dscFile) error {
	for i := range files {
		var chain []*dscFile
		for file := &files[i]; !file.done; file = file.target {
			chain = append(chain, file)
		}
		for _, file := range slices.Backward(chain) {
			err := ctx.Err()
			if err == nil {
				err = publishLink(root, file)
			}
			if err != nil {
				return fmt.Errorf("failed to extract %s: %w", file.label(), err)
			}
			file.done = true
		}
	}
	return nil
}

// publishLink puts the link in place of whatever has its name, as a file is.
func publishLink(root *os.Root, file *dscFile) error {
	if err := root.MkdirAll(filepath.Dir(file.name), 0o750); err != nil {
		return err
	}
	staged := filepath.Join(filepath.Dir(file.name), ".ipsw-"+rand.Text()+".tmp")
	if err := root.Symlink(file.link, staged); err != nil {
		return err
	}
	if err := root.Rename(staged, file.name); err != nil {
		return errors.Join(err, root.Remove(staged))
	}
	return nil
}

// splitDscFile hands the file out in ranges that do not overlap, and returns
// when no handle writes to out any more. The first range that fails ends the
// file early, and its error is returned.
func splitDscFile(
	ctx context.Context, file *dscFile, out io.WriterAt, ranges chan<- dscRange,
) error {
	var (
		pending sync.WaitGroup
		first   sync.Once
		failed  error
	)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	finish := func(err error) {
		if err != nil {
			first.Do(func() { failed = err })
			stop()
		}
		pending.Done()
	}
	send := func(piece dscRange) bool {
		pending.Add(1)
		select {
		case ranges <- piece:
			return true
		case <-ctx.Done():
			finish(ctx.Err())
			return false
		}
	}
	for offset := int64(0); offset < file.size; {
		size := min(dscRangeSize, file.size-offset)
		if !send(dscRange{file, out, offset, size, finish}) {
			break
		}
		offset += size
	}
	pending.Wait()
	return failed
}

// copyRanges copies ranges with one handle on the image until there are none
// left. The first of the goroutines uses the handle the image was searched
// with; the others open and close their own.
func copyRanges(
	ctx context.Context, image *dscImage, first bool, ranges <-chan dscRange,
) (err error) {
	handle := image.first
	if !first {
		if handle, err = image.open(); err != nil {
			return err
		}
		defer func() { err = errors.Join(err, handle.Close()) }()
	}
	c := rangeCopier{ctx: ctx, image: handle, buffer: make([]byte, dscBufferSize)}
	for {
		select {
		case piece, ok := <-ranges:
			if !ok {
				return nil
			}
			piece.done(c.copy(piece))
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

type rangeCopier struct {
	ctx    context.Context
	image  explore.Image
	buffer []byte
	// The file of the last range: opening a compressed one reads its index.
	file *dscFile
	in   io.ReaderAt
}

// copy moves exactly the range, or fails. A short read must not pass for the
// end of the file: a later range would hide the hole it leaves.
func (c *rangeCopier) copy(piece dscRange) error {
	if err := c.open(piece.file); err != nil {
		return err
	}
	for offset, end := piece.offset, piece.offset+piece.size; offset < end; {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		buffer := c.buffer[:min(int64(len(c.buffer)), end-offset)]
		if err := copyAt(piece.out, c.in, buffer, offset); err != nil {
			return err
		}
		offset += int64(len(buffer))
	}
	return nil
}

// copyAt fills buffer from offset of in and writes all of it there in out.
func copyAt(out io.WriterAt, in io.ReaderAt, buffer []byte, offset int64) error {
	n, err := in.ReadAt(buffer, offset)
	if n != len(buffer) {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return fmt.Errorf("read %d of %d bytes at offset %d: %w", n, len(buffer), offset, err)
	}
	n, err = out.WriteAt(buffer, offset)
	if err == nil && n != len(buffer) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("wrote %d of %d bytes at offset %d: %w", n, len(buffer), offset, err)
	}
	return nil
}

func (c *rangeCopier) open(file *dscFile) error {
	if c.file == file {
		return nil
	}
	in, size, err := c.image.Open(file.id)
	if err != nil {
		return err
	}
	if size != file.size {
		return fmt.Errorf("size changed from %d to %d bytes", file.size, size)
	}
	c.file, c.in = file, in
	return nil
}
