package search

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
)

func walkedPaths(t *testing.T, image *fakeImage, handles int) ([]string, error) {
	t.Helper()
	var open []imageHandle
	for range handles {
		open = append(open, imageHandle{&fakeHandle{fakeImage: image}, fakeRoot, new(sync.Mutex)})
	}
	tree, err := listImage(open)
	if err != nil {
		return nil, err
	}
	var paths []string
	err = tree.walk(func(file imageFile) error {
		paths = append(paths, file.path)
		return nil
	})
	return paths, err
}

func linkTo(target string) *fakeNode { return &fakeNode{link: target} }

// TestImageWalkMatchesMount walks the same tree in an image and on disk.
func TestImageWalkMatchesMount(t *testing.T) {
	file := func() *fakeNode { return machoNode(t) }
	nodes := map[string]*fakeNode{
		"/aa/rebased":            linkTo("/zz/real"), // sorts before the folder it leads to
		"/aa/file":               file(),
		"/b-file":                file(),
		"/b/file":                file(),
		"/b.file":                file(),
		"/c/file link":           linkTo("../b/file"),
		"/c/dangling":            linkTo("/absent/folder"),
		"/c/escape":              linkTo("../../zz"),
		"/c/deep escape":         linkTo("../b/../../../zz"),
		"/c/self":                linkTo("self"),
		"/c/ping":                linkTo("pong"),
		"/c/pong":                linkTo("ping"),
		"/c/up":                  linkTo(".."),
		"/c/chain":               linkTo("chain 2"),
		"/c/chain 2":             linkTo("./chain 3/"),
		"/c/chain 3":             linkTo("/yy//target"),
		"/yy/target/inside":      file(),
		"/yy/target/loop":        linkTo("/yy"),
		"/xx/file":               file(), // would come after /zz if an escape led there
		"/yy/other":              file(),
		"/zz/real/inside":        file(),
		"/zz/real/deeper/inside": file(),
		"/zz/last":               file(),
	}
	want := []string{
		"/aa/file", "/zz/real/deeper/inside", "/zz/real/inside", "/b/file", "/b-file", "/b.file",
		"/yy/target/inside", "/yy/other", "/xx/file", "/zz/last",
	}
	for _, handles := range []int{1, 7} {
		got, err := walkedPaths(t, newFakeImage(nodes), handles)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%d handles: walked %q, %v, want %q", handles, got, err, want)
		}
	}
	root := writeNodes(t, nodes)
	if got := mountedPaths(t, root); !slices.Equal(got, want) {
		t.Errorf("the mount has %q, want %q", got, want)
	}
	if got, err := mountedMachos(root); err != nil || !slices.Equal(got, want) {
		t.Errorf("the scan of the mount has %q, %v, want %q", got, err, want)
	}
}

// writeNodes writes the files and links to a new folder.
func writeNodes(t *testing.T, nodes map[string]*fakeNode) string {
	t.Helper()
	root := t.TempDir()
	for name, node := range nodes {
		name = filepath.Join(root, name)
		if node.link == "" {
			mustWrite(t, name, node.data)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(node.link, name); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func mountedPaths(t *testing.T, root string) []string {
	t.Helper()
	var paths []string
	if err := walkFilesInMount(root, func(name string) error {
		paths = append(paths, filepath.ToSlash(strings.TrimPrefix(name, root)))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return paths
}

// TestImageWalkRealPaths covers links in the middle of a target, which a mount
// leaves to the host, and the names of hard links.
func TestImageWalkRealPaths(t *testing.T) {
	same := &fakeNode{data: "x", inode: 7}
	got, err := walkedPaths(t, newFakeImage(map[string]*fakeNode{
		"/a":                       linkTo("/etc/folder"),
		"/b":                       linkTo("/etc/folder/../../private"),
		"/etc":                     linkTo("private/etc"),
		"/private/etc/file":        same,
		"/private/etc/hard":        same,
		"/private/etc/folder/file": {data: "x"},
	}), 3)
	want := []string{"/private/etc/folder/file", "/private/etc/file", "/private/etc/hard"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("walked %q, %v, want %q", got, err, want)
	}
}

func TestImageWalkLinkLimit(t *testing.T) {
	for links, found := range map[int]bool{maxImageLinks: true, maxImageLinks + 1: false} {
		nodes := map[string]*fakeNode{"/z/file": {data: "x"}, "/a 1": linkTo("z")}
		for n := 2; n <= links; n++ {
			nodes[fmt.Sprintf("/a %d", n)] = linkTo(fmt.Sprintf("a %d", n-1))
		}
		handle := &fakeHandle{fakeImage: newFakeImage(nodes)}
		tree, err := listImage([]imageHandle{{handle, fakeRoot, nil}})
		if err != nil {
			t.Fatal(err)
		}
		root := &imageFolder{id: fakeRoot}
		link := imageEntry{explore.ImageEntry{Name: fmt.Sprintf("a %d", links)}, ""}
		if got := tree.resolve(root, link); (got != nil) != found {
			t.Errorf("%d links lead to %v, want a folder: %t", links, got, found)
		}
	}
}

func TestImageWalkDamaged(t *testing.T) {
	image := newFakeImage(map[string]*fakeNode{"/a/b/file": {data: "x"}, "/z": {data: "x"}})
	for id, name := range image.paths {
		if name == "/a/b" {
			image.entries[id] = append(image.entries[id],
				explore.ImageEntry{ID: id, Name: "again", Kind: explore.Folder})
		}
	}
	got, err := walkedPaths(t, image, 2)
	if want := []string{"/a/b/file", "/z"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("a folder in itself: walked %q, %v, want %q", got, err, want)
	}
	for _, name := range []string{"", ".", "..", "a/b", "a\x00"} {
		image := newFakeImage(map[string]*fakeNode{"/file": {data: "x"}})
		image.entries[fakeRoot] = append(image.entries[fakeRoot], explore.ImageEntry{ID: 9, Name: name})
		if got, err := walkedPaths(t, image, 2); err == nil {
			t.Errorf("name %q: walked %q", name, got)
		}
	}
	image.failList = "/a"
	if got, err := walkedPaths(t, image, 2); !errors.Is(err, errBackend) {
		t.Errorf("unreadable folder: walked %q, %v", got, err)
	}
}

func TestScanSkipsSpecialFiles(t *testing.T) {
	macho := machoNode(t)
	nodes := map[string]*fakeNode{"/tool": macho}
	for _, mode := range []fs.FileMode{
		fs.ModeNamedPipe, fs.ModeSocket, fs.ModeDevice, fs.ModeDevice | fs.ModeCharDevice,
		fs.ModeIrregular,
	} {
		nodes["/"+mode.String()] = &fakeNode{data: macho.data, mode: mode}
	}
	got, err := scannedPaths(t, newFakeImage(nodes))
	if err != nil || !slices.Equal(got, []string{"/tool"}) {
		t.Fatalf("scanned %q, %v", got, err)
	}
}
