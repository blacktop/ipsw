package search

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
)

const testDMG = "image.dmg"

// fakeNode is a file of a fakeImage, or a link when it has a target.
type fakeNode struct {
	data   string
	link   string
	mode   fs.FileMode
	inode  uint64 // shared by hard links; 0 for one of its own
	before func() // runs before each read
	fail   error  // from opening the file
	broken error  // from reads past the first broken bytes
	sound  int64
}

// fakeImage is a disk image by absolute path. All its handles share it.
type fakeImage struct {
	nodes    map[string]*fakeNode
	fail     error // from opening the image
	sound    int32 // opens that succeed before fail
	failList string
	failShut error

	entries        map[uint64][]explore.ImageEntry
	byID           map[uint64]*fakeNode
	paths          map[uint64]string
	opened, closed atomic.Int32
	files          atomic.Int32 // files opened
}

const fakeRoot = 2

func newFakeImage(nodes map[string]*fakeNode) *fakeImage {
	v := &fakeImage{
		nodes: nodes, entries: make(map[uint64][]explore.ImageEntry),
		byID: make(map[uint64]*fakeNode), paths: map[uint64]string{fakeRoot: "/"},
	}
	folders := map[string]uint64{"/": fakeRoot}
	next := uint64(100)
	var folder func(name string) uint64
	folder = func(name string) uint64 {
		id, ok := folders[name]
		if !ok {
			next++
			id = next
			folders[name], v.paths[id] = id, name
			parent := folder(path.Dir(name))
			v.entries[parent] = append(v.entries[parent],
				explore.ImageEntry{ID: id, Name: path.Base(name), Kind: explore.Folder})
		}
		return id
	}
	for name, node := range nodes { // in no order
		next++
		entry := explore.ImageEntry{ID: next, Name: path.Base(name)}
		if node.inode != 0 {
			entry.ID = node.inode
		}
		if node.link != "" {
			entry.Kind = explore.Link
		}
		v.byID[entry.ID] = node
		parent := folder(path.Dir(name))
		v.entries[parent] = append(v.entries[parent], entry)
	}
	return v
}

// fakeContent is long enough for the headers a reader looks for.
func fakeContent(name string) []byte { return append([]byte(name), make([]byte, 64)...) }

// fakeImages opens the image that a disk image names in its content.
type fakeImages map[string]*fakeImage

func (r fakeImages) OpenImage(
	source io.ReaderAt, size int64, _ []byte,
) (explore.Image, uint64, error) {
	name := make([]byte, size)
	if _, err := source.ReadAt(name, 0); err != nil && err != io.EOF {
		return nil, 0, err
	}
	v := r[strings.TrimRight(string(name), "\x00")]
	if v.fail != nil && v.opened.Load() >= v.sound {
		return nil, 0, v.fail
	}
	v.opened.Add(1)
	return &fakeHandle{fakeImage: v}, fakeRoot, nil
}

// fakeHandle panics when two goroutines use it at once or it is used after it
// was closed.
type fakeHandle struct {
	*fakeImage
	busy atomic.Bool
	shut atomic.Bool
}

func (h *fakeHandle) enter() func() {
	if !h.busy.CompareAndSwap(false, true) || h.shut.Load() {
		panic("image handle used by two goroutines or after Close")
	}
	return func() { h.busy.Store(false) }
}

func (h *fakeHandle) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	defer h.enter()()
	if h.failList != "" && h.paths[id] == h.failList {
		return nil, errBackend
	}
	return append([]explore.ImageEntry(nil), h.entries[id]...), nil
}

func (h *fakeHandle) Stat(id uint64) (explore.ImageInfo, error) {
	defer h.enter()()
	return explore.ImageInfo{Size: -1, Mode: h.byID[id].mode}, nil
}

func (h *fakeHandle) Readlink(id uint64) (string, error) {
	defer h.enter()()
	return h.byID[id].link, nil
}

func (h *fakeHandle) Open(id uint64) (io.ReaderAt, int64, error) {
	defer h.enter()()
	h.files.Add(1)
	node := h.byID[id]
	if !node.mode.IsRegular() {
		panic("opened a special file")
	}
	return fakeFile{h, node}, int64(len(node.data)), node.fail
}

func (h *fakeHandle) Close() error {
	defer h.enter()()
	h.shut.Store(true)
	h.closed.Add(1)
	return h.failShut
}

type fakeFile struct {
	handle *fakeHandle
	node   *fakeNode
}

func (f fakeFile) ReadAt(p []byte, off int64) (int, error) {
	defer f.handle.enter()()
	if f.node.before != nil {
		f.node.before()
	}
	if f.node.broken != nil && off+int64(len(p)) > f.node.sound {
		return 0, f.node.broken
	}
	return strings.NewReader(f.node.data).ReadAt(p, off)
}

var errBackend = errors.New("synthetic read failure")

func machoNode(t *testing.T) *fakeNode {
	t.Helper()
	return &fakeNode{data: string(testutil.MachoData(t, testutil.MachoArch{
		CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Entitlements: "<synthetic/>",
	}))}
}

// useReader registers the reader, which may be nil, and sets a temp folder.
func useReader(t *testing.T, reader explore.ImageReader) {
	t.Helper()
	testutil.SetTempDir(t, t.TempDir())
	previous := explore.RegisteredImageReader()
	explore.RegisterImageReader(reader)
	t.Cleanup(func() { explore.RegisterImageReader(previous) })
}

// useImages registers the images and returns an IPSW with a member for each.
// It checks at the end that every handle was closed.
func useImages(t *testing.T, images fakeImages, identity map[string]string) string {
	t.Helper()
	useReader(t, images)
	t.Cleanup(func() {
		for name, v := range images {
			if v.opened.Load() != v.closed.Load() {
				t.Errorf("%s: opened %d handles, closed %d", name, v.opened.Load(), v.closed.Load())
			}
		}
	})
	members := make(map[string]testutil.IPSWMember)
	for name := range images {
		members[name] = testutil.IPSWMember{Data: fakeContent(name)}
	}
	return testutil.WriteIPSW(t, members, identity)
}

func openTestVolumes(t *testing.T, ipsw string) *Volumes {
	t.Helper()
	volumes, err := OpenVolumes(ipsw, "")
	if err != nil {
		t.Fatal(err)
	}
	volumes.mount = func(string) (string, func() error, error) {
		return "", nil, errors.New("unexpected mount")
	}
	t.Cleanup(func() {
		if err := volumes.Close(); err != nil {
			t.Error(err)
		}
	})
	return volumes
}
