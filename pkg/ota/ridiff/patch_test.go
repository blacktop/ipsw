package ridiff

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestRawImagePatch(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	for _, want := range []error{nil, fs.ErrPermission} {
		calls := 0
		RegisterPatcher(func(input, patch, output string, verbose uint32) error {
			calls++
			if input != "base" || patch != "patch" || output != "image" || verbose != 1 {
				t.Fatalf("unexpected arguments: %q %q %q %d", input, patch, output, verbose)
			}
			return want
		})
		err := RawImagePatch("base", "patch", "image", 1)
		if calls != 1 || !errors.Is(err, want) {
			t.Fatalf("got %d calls, %v; want one call, %v", calls, err, want)
		}
	}
}

func TestRawImagePatchFallback(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	missing := filepath.Join(t.TempDir(), "missing")
	RegisterPatcher(nil)
	want := RawImagePatch("", missing, "image", 0)
	if !errors.Is(want, fs.ErrNotExist) &&
		(want == nil || want.Error() != "RawImagePatch: only supported on darwin") {
		t.Fatalf("unexpected platform error: %v", want)
	}

	calls := 0
	RegisterPatcher(func(input, patch, output string, verbose uint32) error {
		calls++
		return fmt.Errorf("unsupported variant: %w", ErrUnsupported)
	})
	err := RawImagePatch("", missing, "image", 0)
	if calls != 1 || err == nil || err.Error() != want.Error() {
		t.Fatalf("got %d calls, %v; want one call followed by %v", calls, err, want)
	}
}
