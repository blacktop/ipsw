package search

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"

	"github.com/blacktop/go-macho"
)

func mountedMachos(root string) ([]string, error) {
	var paths []string
	err := walkMounted(root, MachoVisitor{Slices: func(name string, _ []*macho.File) error {
		paths = append(paths, name)
		return nil
	}})
	return paths, err
}

// deny takes the mode away from a file or folder until the test ends.
func deny(t *testing.T, name string, mode fs.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs file modes that apply")
	}
	if err := os.Chmod(name, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(name, 0o700) })
}

// TestWalkMountedDenied checks that the modes in an image do not end the walk.
func TestWalkMountedDenied(t *testing.T) {
	root := writeNodes(t, map[string]*fakeNode{
		"/a/tool": machoNode(t), "/file": machoNode(t), "/link": linkTo("list/tool"),
		"/list/tool": machoNode(t), "/search/tool": machoNode(t), "/z": machoNode(t),
	})
	deny(t, filepath.Join(root, "file"), 0o111)
	deny(t, filepath.Join(root, "list"), 0o600)
	deny(t, filepath.Join(root, "search"), 0o300)
	got, err := mountedMachos(root)
	if err != nil || !slices.Equal(got, []string{"/a/tool", "/z"}) {
		t.Errorf("visited %q, %v", got, err)
	}
}

func TestWalkMountedDeniedRoot(t *testing.T) {
	for _, mode := range []fs.FileMode{0o300, 0o600} {
		root := writeNodes(t, map[string]*fakeNode{"/tool": machoNode(t)})
		deny(t, root, mode)
		if got, err := mountedMachos(root); err == nil {
			t.Errorf("visited %q in a volume whose root has mode %o", got, mode)
		}
	}
}

// TestWalkMountedHostFolder has a link that leads through an absolute one, which
// the system follows to a folder outside of the mount.
func TestWalkMountedHostFolder(t *testing.T) {
	host := writeNodes(t, map[string]*fakeNode{"/folder/tool": machoNode(t)})
	root := writeNodes(t, map[string]*fakeNode{
		"/alias": linkTo(host), "/link": linkTo("alias/folder"), "/tool": machoNode(t),
	})
	want := []string{"/tool"}
	if got, err := mountedMachos(root); err != nil || !slices.Equal(got, want) {
		t.Errorf("visited %q, %v, want %q", got, err, want)
	}
}

func TestWalkMountedFailures(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "tool"), "text")
	w := mountWalker{root: root}
	for name, cause := range map[string]error{
		"I/O": syscall.EIO, "descriptors": syscall.EMFILE, "denied by the system": syscall.EPERM,
	} {
		path := filepath.Join(root, "tool")
		if err := w.unreadable(path, &fs.PathError{Op: "open", Path: path, Err: cause}); err == nil {
			t.Errorf("%s: skipped", name)
		}
	}
	for cause, want := range map[error]bool{
		syscall.EIO: false, syscall.EMFILE: false, syscall.ENOENT: true, syscall.ELOOP: true,
	} {
		if leadsNowhere(&fs.PathError{Op: "lstat", Path: root, Err: cause}) != want {
			t.Errorf("link that fails with %v: want skipped %t", cause, want)
		}
	}
}
