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

func TestFallbackPatch(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	unavailable := errors.New("platform unavailable")
	for _, tc := range []struct {
		name   string
		result error
		want   error
	}{
		{"success", nil, nil},
		{"failure", fs.ErrPermission, fs.ErrPermission},
		{"unsupported", fmt.Errorf("unsupported variant: %w", ErrUnsupported), unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			RegisterPatcher(func(input, patch, output string, verbose uint32) error {
				calls++
				if input != "base" || patch != "patch" || output != "image" || verbose != 1 {
					t.Fatalf("unexpected arguments: %q %q %q %d", input, patch, output, verbose)
				}
				return tc.result
			})
			err := fallbackPatch("base", "patch", "image", 1, unavailable)
			if calls != 1 || !errors.Is(err, tc.want) {
				t.Fatalf("got %d calls, %v; want one call, %v", calls, err, tc.want)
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

	RegisterPatcher(func(input, path, output string, verbose uint32) error {
		return fs.ErrPermission
	})
	if err := RawImagePatch("", patch, "image", 0); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("expected fallback error, got %v", err)
	}
}
