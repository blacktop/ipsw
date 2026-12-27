//go:build unix

package search

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

// lstatWalker is the reference: filepath.Walk, which reads every entry itself.
type lstatWalker struct {
	root    string
	strict  bool
	visited map[string]bool
	files   []string
}

func (w *lstatWalker) visit(path string, info os.FileInfo, err error) error {
	switch {
	case err != nil:
		return w.unreadable(path, err)
	case info.Mode()&os.ModeSymlink != 0:
		return w.link(path)
	case info.IsDir():
		return w.folder(path)
	case !w.strict || info.Mode().IsRegular():
		w.files = append(w.files, path)
	}
	return nil
}

func (w *lstatWalker) unreadable(path string, err error) error {
	if w.strict {
		return err
	}
	return skipUnreadable(path, err)
}

func (w *lstatWalker) link(path string) error {
	target, err := resolveSymlinkInRoot(w.root, path)
	if w.strict || err != nil {
		return nil
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() || w.visited[target] {
		return nil
	}
	return filepath.Walk(target, w.visit)
}

func (w *lstatWalker) folder(path string) error {
	if w.visited[path] {
		return filepath.SkipDir
	}
	w.visited[path] = true
	return nil
}

func walkFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{
		".hidden/file", "a/file", "a.b", "list/file", "list/sub/file", "search/file",
		"z/deep/er/file", "real/inside",
	} {
		mustWrite(t, filepath.Join(root, name), "x")
	}
	if err := os.Mkdir(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"0early": "/z/deep", "a/up": "..", "file-link": "a.b", "broken": "nowhere",
		"loop": "loop", "out": os.TempDir(), "to-list": "list", "list-sub": "list/sub",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// compareWalks checks one mode against the reference and returns its result.
func compareWalks(t *testing.T, root string, strict bool) ([]string, error) {
	t.Helper()
	want := lstatWalker{root: root, strict: strict, visited: make(map[string]bool)}
	wantErr := filepath.Walk(root, want.visit)
	var got []string
	err := walkFilesInRootFrom(root, root, strict, func(path string) error {
		got = append(got, path)
		return nil
	})
	if !slices.Equal(got, want.files) || fmt.Sprint(err) != fmt.Sprint(wantErr) {
		t.Errorf("strict %t:\n got %q, %v\nwant %q, %v", strict, got, err, want.files, wantErr)
	}
	return got, err
}

func TestWalkFilesMatchesLstatWalk(t *testing.T) {
	root := walkFixture(t)
	files, err := compareWalks(t, root, false)
	if err != nil || len(files) != 9 {
		t.Errorf("files = %q, %v, want 9", files, err)
	}
	if _, err := compareWalks(t, root, true); err != nil {
		t.Errorf("strict walk of a readable tree: %v", err)
	}
}

func TestWalkFilesDeniedFolderMatchesLstatWalk(t *testing.T) {
	for _, tc := range []struct {
		name, folder string
		mode         os.FileMode
		lossy        bool
	}{
		// Entries of a folder without search permission can be listed, not opened.
		{"list only", "list", 0o600, true},
		{"list only, empty", "empty", 0o600, false},
		{"search only", "search", 0o300, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := walkFixture(t)
			deny(t, filepath.Join(root, tc.folder), tc.mode)
			files, _ := compareWalks(t, root, false)
			if strings.Contains(strings.Join(files, "\n"), "/"+tc.folder+"/") {
				t.Errorf("files = %q, want none under %s", files, tc.folder)
			}
			if _, err := compareWalks(t, root, true); (err != nil) != tc.lossy {
				t.Errorf("strict walk = %v, want an error: %t", err, tc.lossy)
			}
		})
	}
}

func TestWalkSkipsPartlyListedFolder(t *testing.T) {
	root := t.TempDir()
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	w := rootWalker{root: root}
	if err := w.entry(root, info, syscall.EIO); err != fs.SkipDir {
		t.Errorf("lenient = %v, want SkipDir", err)
	}
	w.strict = true
	if err := w.entry(root, info, syscall.EIO); err != syscall.EIO {
		t.Errorf("strict = %v, want EIO", err)
	}
}

// writeUnreachable writes a file into folders under dir that are so deep that
// the system refuses the path of the file, but not that of its folder.
func writeUnreachable(t *testing.T, dir string) string {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := strings.Repeat("n", 200)
	for {
		_, err := os.Lstat(filepath.Join(dir, name))
		if errors.Is(err, syscall.ENAMETOOLONG) {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		if err := root.Mkdir(name, 0o755); err != nil {
			t.Fatal(err)
		}
		name = filepath.Join(name, strings.Repeat("n", 200))
	}
	if err := root.WriteFile(name, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func TestWalkFilesUnreachablePathMatchesLstatWalk(t *testing.T) {
	root := t.TempDir()
	path := writeUnreachable(t, root)
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 1 {
		t.Fatalf("folder lists %v, %v, want the file", entries, err)
	}
	if files, err := compareWalks(t, root, false); err != nil || len(files) != 0 {
		t.Errorf("lenient = %q, %v, want no file and no error", files, err)
	}
	files, err := compareWalks(t, root, true)
	if !errors.Is(err, syscall.ENAMETOOLONG) || len(files) != 0 {
		t.Errorf("strict = %q, %v, want no file and ENAMETOOLONG", files, err)
	}
}

func replaceWithLink(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func TestForEachMachoSlicesStrictSkipsReplacementLink(t *testing.T) {
	arch := testutil.MachoArch{CPU: types.CPUArm64}
	outside := t.TempDir()
	testutil.WriteMacho(t, filepath.Join(outside, "target"), arch)
	for _, tc := range []struct {
		name, target string
		create       func(path string) error
	}{
		{"file", filepath.Join(outside, "target"), func(path string) error {
			return os.WriteFile(path, []byte("text"), 0o644)
		}},
		{"folder", outside, func(path string) error { return os.Mkdir(path, 0o755) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			first, second := filepath.Join(root, "a"), filepath.Join(root, "b")
			testutil.WriteMacho(t, first, arch)
			if err := tc.create(second); err != nil {
				t.Fatal(err)
			}
			var seen []string
			err := ForEachMachoSlicesStrict(root, func(path string, _ []*macho.File) error {
				seen = append(seen, path)
				if path == first {
					replaceWithLink(t, second, tc.target)
				}
				return nil
			})
			if err != nil || !slices.Equal(seen, []string{first}) {
				t.Errorf("seen = %q, %v, want only %s", seen, err, first)
			}
		})
	}
}

// TestStrictOpenStaysInRoot has the links that a walk finds only if they appear
// after it read the entry and before the open.
func TestStrictOpenStaysInRoot(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "target")
	testutil.WriteMacho(t, target, testutil.MachoArch{CPU: types.CPUArm64})
	for name, to := range map[string]string{"file": target, "folder": outside} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, name := range []string{"file", "folder/target"} {
		err := withMachoSlicesInRoot(root, filepath.Join(dir, name), func([]*macho.File) error {
			t.Errorf("%s: read a file outside the root", name)
			return nil
		})
		if err == nil {
			t.Errorf("%s: escape was not reported", name)
		}
	}
}
