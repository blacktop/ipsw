package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteSyncFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Write(path, 0o644, func(f *os.File) error {
		if _, err := f.WriteString("replacement"); err != nil {
			return err
		}
		// Force the subsequent Sync to fail on a real file descriptor.
		return f.Close()
	})
	var pathErr *os.PathError
	if !errors.Is(err, os.ErrClosed) || !errors.As(err, &pathErr) || pathErr.Op != "sync" {
		t.Fatalf("Write error = %v, want a sync error on a closed file", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "previous" {
		t.Fatalf("previous output = %q, %v", got, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("failed write left unexpected files: %v, %v", entries, err)
	}
}

func wantOnlyFile(t *testing.T, dir, name, content string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(got) != content {
		t.Fatalf("%s = %q, %v, want %q", name, got, err, content)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files: %v, %v", entries, err)
	}
}

func openRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func TestPublishRoot(t *testing.T) {
	root := openRoot(t)
	publish := func(content string, perm os.FileMode) {
		t.Helper()
		err := PublishRoot(root, "output", perm, func(f *os.File) error {
			if content == "second" { // the name keeps its content until the end
				wantFile(t, root, "output", "first")
			}
			_, err := f.WriteString(content)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		wantOnlyFile(t, root.Name(), "output", content)
	}
	publish("first", 0o600)
	publish("second", 0o644)
	info, err := root.Stat("output")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("replaced file has mode %v, want the mode it had", info.Mode())
	}
}

func wantFile(t *testing.T, root *os.Root, name, content string) {
	t.Helper()
	if got, err := root.ReadFile(name); err != nil || string(got) != content {
		t.Errorf("%s = %q, %v, want %q", name, got, err, content)
	}
}

func failedOp(err error) string {
	if pathErr, ok := errors.AsType[*os.PathError](err); ok {
		return pathErr.Op
	}
	return ""
}

// TestRootFailures checks that a failure keeps the previous file, or none, and
// leaves no temporary file. A file that the callback closed fails its next use,
// which tells whether that is the flush.
func TestRootFailures(t *testing.T) {
	broken := errors.New("bad block")
	fail := func(*os.File) error { return broken }
	closed := func(f *os.File) error { return f.Close() }
	type publisher func(*os.Root, string, os.FileMode, func(*os.File) error) error
	for name, tc := range map[string]struct {
		publish publisher
		write   func(*os.File) error
		want    error
		op      string
	}{
		"publish write": {PublishRoot, fail, broken, ""},
		"publish close": {PublishRoot, closed, os.ErrClosed, "close"},
		"write write":   {WriteRoot, fail, broken, ""},
		"write sync":    {WriteRoot, closed, os.ErrClosed, "sync"},
	} {
		t.Run(name, func(t *testing.T) {
			root := openRoot(t)
			write := func(f *os.File) error {
				if _, err := f.WriteString("partial"); err != nil {
					return err
				}
				return tc.write(f)
			}
			check := func() {
				t.Helper()
				err := tc.publish(root, "output", 0o644, write)
				if !errors.Is(err, tc.want) || failedOp(err) != tc.op {
					t.Fatalf("error = %v, want %v in %q", err, tc.want, tc.op)
				}
			}
			check()
			if entries, err := os.ReadDir(root.Name()); err != nil || len(entries) != 0 {
				t.Fatalf("left %v, %v", entries, err)
			}
			if err := root.WriteFile("output", []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			check()
			wantOnlyFile(t, root.Name(), "output", "previous")
		})
	}
}

// TestPublishRootRenameFailure uses a folder as the destination.
func TestPublishRootRenameFailure(t *testing.T) {
	root := openRoot(t)
	if err := root.MkdirAll("output/child", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := PublishRoot(root, "output", 0o644, func(*os.File) error { return nil }); err == nil {
		t.Fatal("replaced a folder")
	}
	entries, err := os.ReadDir(root.Name())
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		t.Fatalf("left %v, %v", entries, err)
	}
}

func TestResolveSymlinkParentsAndLoop(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "nested", "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("nested", "child"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "output")
	if err := os.Symlink("alias"+string(os.PathSeparator)+".."+string(os.PathSeparator)+"missing", link); err != nil {
		t.Fatal(err)
	}
	got, err := Resolve(link)
	parent, parentErr := filepath.EvalSymlinks(filepath.Join(dir, "nested"))
	if err != nil || parentErr != nil || got != filepath.Join(parent, "missing") {
		t.Fatalf("Resolve = %q, %v; parent = %q, %v", got, err, parent, parentErr)
	}
	loop := filepath.Join(dir, "loop")
	if err := os.Symlink("loop", loop); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(loop); err == nil {
		t.Fatal("Resolve accepted a symlink loop")
	}
}
