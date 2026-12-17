//go:build darwin && cgo

package ridiff

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

func TestRawImagePatchPreservesOpenError(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	RegisterPatcher(func(input, patch, output string, verbose uint32) error {
		t.Fatal("unexpected fallback on a missing patch")
		return nil
	})
	missing := filepath.Join(t.TempDir(), "missing")
	if err := RawImagePatch("", missing, "image", 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected patch open error, got %v", err)
	}
}
