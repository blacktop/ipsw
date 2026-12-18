package ridiff

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/pkg/ota/lzraven"
)

func TestRawImagePatchRegistered(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	patchPath := filepath.Join(t.TempDir(), "missing")
	for _, tc := range []struct {
		name   string
		result error
	}{
		{"success", nil},
		{"failure", fs.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			RegisterPatcher(func(input, patch, output string, verbose uint32) error {
				calls++
				if input != "base" || patch != patchPath || output != "image" || verbose != 1 {
					t.Fatalf("unexpected arguments: %q %q %q %d", input, patch, output, verbose)
				}
				return tc.result
			})
			err := RawImagePatch("base", patchPath, "image", 1)
			if calls != 1 || !errors.Is(err, tc.result) {
				t.Fatalf("got %d calls, %v; want one call, %v", calls, err, tc.result)
			}
		})
	}
}

func TestRawImagePatchWithoutPlatformSupport(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	dir := t.TempDir()
	t.Setenv("PATH", dir) // No host decoder for this format.
	patch := filepath.Join(dir, "patch")
	if err := os.WriteFile(patch, []byte("RIDIFF10pbzm"), 0o600); err != nil {
		t.Fatal(err)
	}

	RegisterPatcher(nil)
	err := RawImagePatch("", patch, "image", 0)
	if !errors.Is(err, lzraven.ErrUnsupported) &&
		(err == nil || err.Error() != "RawImagePatch: only supported on darwin") {
		t.Fatalf("unexpected platform error: %v", err)
	}

	calls := 0
	RegisterPatcher(func(input, path, output string, verbose uint32) error {
		calls++
		return fmt.Errorf("unsupported variant: %w", ErrUnsupported)
	})
	got := RawImagePatch("", patch, "image", 0)
	if calls != 1 || got == nil || got.Error() != err.Error() {
		t.Fatalf("got %d calls, %v; want one call and platform error %v", calls, got, err)
	}
}
