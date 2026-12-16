package explore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// node is one entry of an archive whose listing arrives as a flat list of
// paths: a ZIP, an installer package, an OTA or a payload.
type node struct {
	entry Entry
	path  string // the node's path in its archive, without "." and ".." parts
	kids  map[string]*node
}

func newNode() *node {
	return &node{entry: Entry{Kind: Folder}, kids: map[string]*node{}}
}

// add places entry at p, creating the folders above it that the archive did
// not list.
func (n *node) add(p string, entry Entry) {
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	for i, part := range parts {
		if part == "." || part == ".." {
			continue
		}
		kid, ok := n.kids[part]
		if !ok {
			kid = newNode()
			kid.entry.Name = part
			kid.path = strings.TrimPrefix(n.path+"/"+part, "/")
			n.kids[part] = kid
		}
		if i == len(parts)-1 {
			entry.Name = part
			kid.entry = entry
		}
		n = kid
	}
}

type treeDir struct {
	node *node
	open func(Entry) (*Content, error)
	// slow marks an archive where reading one file decodes everything stored
	// before it.
	slow bool
	// bulk, when set, writes a whole folder below dst in one pass over the
	// archive and returns the number of files written.
	bulk func(folder *node, dst string) (int, error)
}

func (d *treeDir) List() ([]Entry, error) {
	entries := make([]Entry, 0, len(d.node.kids))
	for _, kid := range d.node.kids {
		entries = append(entries, kid.entry)
	}
	return entries, nil
}

func (d *treeDir) Enter(e Entry) (Dir, error) {
	kid, ok := d.node.kids[e.Name]
	if !ok {
		return nil, fmt.Errorf("no folder named %s", e.Name)
	}
	child := *d
	child.node = kid
	return &child, nil
}

func (d *treeDir) Open(e Entry) (*Content, error) {
	if e.Kind != File || e.ref == nil {
		return nil, fmt.Errorf("%s is not a regular file", e.Name)
	}
	return d.open(e)
}

// sequential wraps a source that can only be read from the start. Random
// access copies what has been read into a temp file, as far as the furthest
// byte asked for.
func (s *Session) sequential(size int64, open func() (io.ReadCloser, error)) *Content {
	spool := &spool{session: s, size: size, open: open}
	return &Content{ReaderAt: spool, Size: size, Stream: open, sequential: true, closer: spool}
}

type spool struct {
	session *Session
	size    int64
	open    func() (io.ReadCloser, error)

	mu     sync.Mutex // guards the fields below; ReadAt may be called concurrently
	in     io.ReadCloser
	file   *os.File
	filled int64
	err    error
}

func (p *spool) ReadAt(b []byte, off int64) (int, error) {
	if off >= p.size {
		return 0, io.EOF
	}
	file, err := p.fill(min(off+int64(len(b)), p.size))
	if err != nil {
		return 0, err
	}
	return file.ReadAt(b, off)
}

// fill copies the source into the temp file as far as upTo and returns the
// file, whose first upTo bytes no later call changes.
func (p *spool) fill(upTo int64) (*os.File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil {
		dir, err := p.session.tempDir()
		if err != nil {
			return nil, err
		}
		in, err := p.open()
		if err != nil {
			return nil, err
		}
		file, err := os.CreateTemp(dir, "spool")
		if err != nil {
			return nil, errors.Join(err, in.Close())
		}
		p.in, p.file = in, file
	}
	if upTo > p.filled && p.err == nil {
		p.err = p.copyTo(upTo)
	}
	return p.file, p.err
}

func (p *spool) copyTo(upTo int64) error {
	in := copyReader{ctx: p.session.ctx, Reader: p.in}
	n, err := io.Copy(p.file, io.LimitReader(in, upTo-p.filled))
	p.filled += n
	if err != nil {
		return err
	}
	if p.filled < upTo {
		return io.ErrUnexpectedEOF
	}
	if p.filled < p.size {
		return nil
	}

	// A ZIP checksum error can arrive with the last bytes or on the next read.
	// CopyN would discard the former and stop before the latter.
	var extra [1]byte
	_, err = io.ReadFull(in, extra[:])
	switch err {
	case io.EOF:
		return nil
	case nil:
		return fmt.Errorf("stream exceeds declared size of %d bytes", p.size)
	default:
		return err
	}
}

func (p *spool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil {
		return nil
	}
	name := p.file.Name()
	err := p.file.Close()
	if p.in != nil {
		_ = p.in.Close()
	}
	if rerr := os.Remove(name); err == nil {
		err = rerr
	}
	return err
}
