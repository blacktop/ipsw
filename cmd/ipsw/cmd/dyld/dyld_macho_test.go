package dyld

import (
	"os"
	"path/filepath"
	"testing"

	dyldpkg "github.com/blacktop/ipsw/pkg/dyld"
)

func TestReexportLibraryName(t *testing.T) {
	libs := []string{"/usr/lib/libA.dylib", "/usr/lib/libB.dylib"}

	name, err := reexportLibraryName(libs, 1)
	if err != nil {
		t.Fatalf("reexportLibraryName returned error: %v", err)
	}
	if name != "/usr/lib/libA.dylib" {
		t.Fatalf("expected libA, got %s", name)
	}

	for _, ordinal := range []uint64{0, 3} {
		if _, err := reexportLibraryName(libs, ordinal); err == nil {
			t.Fatalf("expected error for ordinal %d", ordinal)
		}
	}
}

// The images have no Mach-O to write, so extract must return before that.
func TestMachoExtractionRefusesPathOutsideFolder(t *testing.T) {
	root := openTestRoot(t, linkedFolder(t))
	for name, all := range map[string]bool{
		"/../escaped": true, "/usr/../../escaped": true, "/out/new": true, "/file": true,
		"/usr/lib/..": false, "/usr/lib/file": false,
	} {
		e := machoExtraction{root: root, all: all, force: true}
		if err := e.extract(&dyldpkg.CacheImage{Name: name}, nil); err == nil {
			t.Errorf("%s: a path out of the folder was accepted", name)
		}
	}
}

func TestMachoExtractionKeepsExistingFile(t *testing.T) {
	dir := linkedFolder(t)
	old := filepath.Join(dir, "real", "old")
	if err := os.WriteFile(old, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := machoExtraction{root: openTestRoot(t, dir), all: true}
	if err := e.extract(&dyldpkg.CacheImage{Name: "/real/old"}, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(old); err != nil || string(data) != "fake" {
		t.Errorf("the file is now %q, %v", data, err)
	}
}
