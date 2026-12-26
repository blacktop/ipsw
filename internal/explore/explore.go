// Package explore presents firmware files as one tree. An IPSW, an OTA, a disk
// image, an installer package and the archives nested inside them are all
// folders: entering a file opens it in place, without mounting it or unpacking
// it to disk. The same tree works over a local file and over a URL.
package explore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/download"
)

// Kind is what an entry is in the tree.
type Kind uint8

const (
	File Kind = iota
	Folder
	Link
)

// Entry is one row of a folder.
type Entry struct {
	Name    string
	Kind    Kind
	Size    int64 // -1 when the folder listing does not carry it; see Session.Head
	Mode    fs.FileMode
	ModTime time.Time
	Link    string

	ref any
}

// Content is the bytes of a file entry.
type Content struct {
	io.ReaderAt
	Size int64
	// Stream reads from the start, including whole-file checks such as ZIP CRCs.
	Stream func() (io.ReadCloser, error)

	sequential bool // ReaderAt must spool everything before the requested bytes
	closer     io.Closer
}

// close releases what opening the content took. A content an archive was
// opened from stays open until the session closes.
func (c *Content) close() error {
	if c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func (c *Content) stream() (io.ReadCloser, error) {
	if c.Stream != nil {
		return c.Stream()
	}
	return io.NopCloser(io.NewSectionReader(c, 0, c.Size)), nil
}

// Dir is one folder: a real one, or the root of an opened archive.
type Dir interface {
	List() ([]Entry, error)
	Enter(e Entry) (Dir, error)
	Open(e Entry) (*Content, error)
}

// statter fills in the fields a Dir leaves out of List.
type statter interface {
	Stat(e Entry) (Entry, error)
}

// ErrNotArchive means a file is not a format this package can open as a folder.
var ErrNotArchive = errors.New("not an archive or disk image")

// Options carry what opening encrypted and remote files needs.
type Options struct {
	Proxy    string
	Insecure bool
	PemDB    string // AEA private-key database
	AEAKey   string // base64 AEA symmetric key
}

// Session is one opened target. Its methods may be called from any goroutine;
// they run one at a time, because the readers underneath share state.
type Session struct {
	Name   string
	Format string
	Root   Dir

	ctx     context.Context
	mu      sync.Mutex
	opts    Options
	remote  *download.RangeReader
	closers []io.Closer
	tmp     string
}

// Open opens a local path or an http(s) URL.
func Open(target string, opts Options) (*Session, error) {
	return OpenContext(context.Background(), target, opts)
}

// OpenContext opens a target whose requests and copies stop when ctx is canceled.
func OpenContext(ctx context.Context, target string, opts Options) (*Session, error) {
	s := &Session{ctx: ctx, opts: opts}
	content, err := s.source(target)
	if err != nil {
		return nil, err
	}
	entered, err := s.open(s.Name, content)
	if err == nil && entered.Dir == nil {
		err = ErrNotArchive // a Mach-O file is not a tree to browse
	}
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("failed to open %s: %w", s.Name, err)
	}
	s.Root, s.Format = entered.Dir, entered.Format
	return s, nil
}

func (s *Session) source(target string) (*Content, error) {
	if u, err := url.Parse(target); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		remote, err := download.NewRangeReaderContext(s.ctx, target, &download.RemoteConfig{
			Proxy: s.opts.Proxy, Insecure: s.opts.Insecure,
		})
		if err != nil {
			return nil, err
		}
		s.remote, s.Name = remote, path.Base(u.Path)
		return &Content{ReaderAt: remote, Size: remote.Size()}, nil
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	s.closers = append(s.closers, f)
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	s.Name = filepath.Base(target)
	return &Content{ReaderAt: f, Size: info.Size()}, nil
}

// Close releases the target and removes the session's temp files.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, c := range s.closers {
		errs = append(errs, c.Close())
	}
	if s.tmp != "" {
		errs = append(errs, os.RemoveAll(s.tmp))
	}
	return errors.Join(errs...)
}

// Remote reports how much of a remote target has been fetched. ok is false for
// a local target.
func (s *Session) Remote() (requests, fetched, total int64, ok bool) {
	if s.remote == nil {
		return 0, 0, 0, false
	}
	requests, fetched = s.remote.Stats()
	return requests, fetched, s.remote.Size(), true
}

// List returns a folder's entries, folders first, then by name.
func (s *Session) List(d Dir) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := d.List()
	if err != nil {
		return nil, err
	}
	type keyed struct {
		folder bool
		name   string
		entry  Entry
	}
	sorted := make([]keyed, len(entries))
	for i, e := range entries {
		sorted[i] = keyed{e.Kind == Folder, strings.ToLower(e.Name), e}
	}
	slices.SortStableFunc(sorted, func(a, b keyed) int {
		if a.folder != b.folder {
			if a.folder {
				return -1
			}
			return 1
		}
		return strings.Compare(a.name, b.name)
	})
	for i := range sorted {
		entries[i] = sorted[i].entry
	}
	return entries, nil
}

// Entered is what Enter found in an entry.
type Entered struct {
	Dir    Dir     // a folder, or the root of the archive a file holds
	Format string  // what the file holds, outermost first; empty for a plain folder
	MachO  []MachO // for a Mach-O file, in place of Dir: one for each architecture
}

// Enter opens a folder, a file as the archive it holds, or a Mach-O file as
// its header and load commands. Any other file returns ErrNotArchive.
func (s *Session) Enter(d Dir, e Entry) (Entered, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.Kind == Folder {
		child, err := d.Enter(e)
		return Entered{Dir: child}, err
	}
	content, err := d.Open(e)
	if err != nil {
		return Entered{}, err
	}
	entered, err := s.open(e.Name, content)
	switch {
	case err != nil:
		return Entered{}, errors.Join(err, content.close())
	case entered.Dir == nil:
		// A Mach-O was read to the end; an archive reads its content later.
		return entered, content.close()
	case content.closer != nil:
		s.closers = append(s.closers, content.closer)
	}
	return entered, nil
}

// SlowOpen reports whether reading a file in d costs far more than the file's
// size, so a caller can wait to be asked before it reads one.
func (s *Session) SlowOpen(d Dir) bool {
	tree, ok := d.(*treeDir)
	return ok && tree.slow
}

// Stat fills in an entry's mode and link target where List left them out.
func (s *Session) Stat(d Dir, e Entry) (Entry, error) {
	st, ok := d.(statter)
	if !ok {
		return e, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.Stat(e)
}

// Head returns up to n bytes from the start of a file, and the file's size.
func (s *Session) Head(d Dir, e Entry, n int) ([]byte, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	content, err := d.Open(e)
	if err != nil {
		return nil, 0, err
	}
	defer content.close()
	head, err := probe(content, 0, max(0, min(int64(n), content.Size)))
	if err != nil {
		return nil, 0, err
	}
	return head, content.Size, nil
}

// ReadFile returns a file's bytes. The result grows as bytes arrive, so a size
// an archive declares wrongly allocates nothing.
func (s *Session) ReadFile(d Dir, e Entry) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	content, err := d.Open(e)
	if err != nil {
		return nil, err
	}
	defer content.close()
	in, err := content.stream()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	return io.ReadAll(in)
}

// maxDepth bounds Extract's recursion. macOS limits a path to 1024 bytes, so
// no reachable folder is nested deeper than this.
const maxDepth = 512

// Extract writes a file, or a folder and everything below it, into the folder
// dst. Links are left out. progress is called with each file's bytes as they
// are written. It returns the number of files written.
func (s *Session) Extract(d Dir, e Entry, dst string, progress func(n int64)) (int, error) {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	return s.extract(root, d, e, "", progress)
}

func (s *Session) extract(root *os.Root, d Dir, e Entry, rel string, progress func(int64)) (int, error) {
	name := filepath.Join(rel, filepath.Base(filepath.FromSlash(e.Name)))
	switch e.Kind {
	case Link:
		return 0, nil
	case File:
		return 1, s.extractFile(root, d, e, name, progress)
	case Folder:
	}
	// Each level below the selection adds one separator to name.
	if strings.Count(name, string(filepath.Separator)) > maxDepth {
		return 0, fmt.Errorf("folder %s is nested deeper than %d levels", name, maxDepth)
	}
	if tree, ok := d.(*treeDir); ok && tree.bulk != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		return tree.bulk(tree.node.kids[e.Name], filepath.Join(root.Name(), rel))
	}
	return s.extractEach(root, d, e, name, progress)
}

// extractEach writes the entries of folder e, one at a time, below name.
func (s *Session) extractEach(root *os.Root, d Dir, e Entry, name string, progress func(int64)) (int, error) {
	entered, err := s.Enter(d, e)
	if err != nil {
		return 0, err
	}
	child := entered.Dir
	entries, err := s.List(child)
	if err != nil {
		return 0, err
	}
	if err := root.MkdirAll(name, 0o755); err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		n, err := s.extract(root, child, entry, name, progress)
		count += n
		if err != nil {
			return count, err
		}
	}
	return count, nil
}

func (s *Session) extractFile(root *os.Root, d Dir, e Entry, name string, progress func(int64)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := d.(statter); ok {
		// The listing left out the mode; the file's own record has it.
		stat, err := st.Stat(e)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", e.Name, err)
		}
		e = stat
	}
	content, err := d.Open(e)
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", e.Name, err)
	}
	defer content.close()
	in, err := content.stream()
	if err != nil {
		return err
	}
	defer in.Close()
	reader := copyReader{ctx: s.ctx, Reader: in, progress: progress}
	return WriteFile(root, name, e.Mode, content.Size, reader)
}

type copyReader struct {
	ctx context.Context
	io.Reader
	progress func(int64)
}

func (r copyReader) Read(p []byte) (int, error) {
	if r.ctx != nil && r.ctx.Err() != nil {
		return 0, r.ctx.Err()
	}
	n, err := r.Reader.Read(p)
	if r.ctx != nil && r.ctx.Err() != nil {
		return 0, r.ctx.Err()
	}
	if r.progress != nil {
		r.progress(int64(n))
	}
	return n, err
}

// tempDir returns the session's temp folder, made on first use.
func (s *Session) tempDir() (string, error) {
	if s.tmp == "" {
		dir, err := os.MkdirTemp("", "ipsw_explore")
		if err != nil {
			return "", err
		}
		s.tmp = dir
	}
	return s.tmp, nil
}

var keyInName = regexp.MustCompile(`\[([A-Za-z0-9_\-+/]{43}=)\]`)

// aeaKey resolves an AEA archive's symmetric key: the caller's key, a key in
// the file name (as OTA downloads carry), or the key its metadata points to.
func (s *Session) aeaKey(name string, content *Content) ([]byte, error) {
	if s.opts.AEAKey != "" {
		return base64.StdEncoding.DecodeString(strings.TrimPrefix(s.opts.AEAKey, "base64:"))
	}
	if m := keyInName.FindStringSubmatch(name); m != nil {
		return base64.StdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(m[1]))
	}
	return aeaMetadataKey(content, s.opts)
}

const rangedCopyBuffer = 4 << 20

// WriteFile publishes the size bytes of in as name below root, with the
// permission bits of perm, or 0644 when it has none.
//
// os.Root confines the temporary file and the rename, including pre-existing
// symlinks in the destination. A partially decoded file is never published.
// The output never carries setuid, setgid or sticky bits.
func WriteFile(root *os.Root, name string, perm fs.FileMode, size int64, in io.Reader) error {
	name = filepath.FromSlash(name)
	if err := root.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return err
	}
	perm = perm.Perm()
	if perm == 0 {
		perm = 0644
	}
	return atomicfile.PublishRoot(root, name, perm, func(output *os.File) error {
		// PublishRoot applies the umask to a new file and keeps the bits of an
		// existing one; the image's bits win in both cases.
		if err := output.Chmod(perm); err != nil {
			return err
		}
		// A large buffer lets contiguous extents reach the range reader as single
		// requests. The wrapper hides os.File's ReadFrom, which copies in 32 KiB steps.
		buffer := make([]byte, max(1, min(size, rangedCopyBuffer)))
		written, err := io.CopyBuffer(struct{ io.Writer }{output}, in, buffer)
		if err == nil && written != size {
			err = io.ErrUnexpectedEOF
		}
		return err
	})
}
