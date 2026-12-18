//go:build darwin && cgo

package ridiff

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestRawImagePatchPreservesOpenError(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	missing := filepath.Join(t.TempDir(), "missing")
	RegisterPatcher(nil)
	if err := RawImagePatch("", missing, "image", 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected patch open error, got %v", err)
	}
	RegisterPatcher(func(input, patch, output string, verbose uint32) error {
		return ErrUnsupported
	})
	if err := RawImagePatch("", missing, "image", 0); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected patch open error after refusal, got %v", err)
	}
}

func TestRawImagePatchRegisteredError(t *testing.T) {
	t.Cleanup(func() { RegisterPatcher(nil) })
	RegisterPatcher(func(input, patch, output string, verbose uint32) error {
		return fs.ErrPermission
	})
	missing := filepath.Join(t.TempDir(), "missing")
	err := RawImagePatch("", missing, "image", 0)
	if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), missing) {
		t.Fatalf("expected registered error with patch path, got %v", err)
	}
}
