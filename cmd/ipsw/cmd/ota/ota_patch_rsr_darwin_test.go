//go:build darwin && cgo

package ota

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/pkg/ota/lzraven"
)

// TestRsrDeltaBaseWrapsPatchError runs the real patcher, which TestRsrDeltaBase
// stubs out, to pin that its cause survives under the base context.
func TestRsrDeltaBaseWrapsPatchError(t *testing.T) {
	const (
		base  = "AssetData/payloadv2/image_patches/cryptex-system-arm64e"
		delta = base + ".x1"
	)
	// An LZRaven base on a host whose aa rejects it fails before reaching
	// libParallelCompression, which proves the base member was staged.
	lzravenBase := "RIDIFF10" + strings.Repeat("\x00", 0x36) + "pbzm"

	// No SystemOS/arm64e_x1 input exists: the delta must not look for one.
	in := t.TempDir()
	baseDMG := filepath.Join(in, "SystemOS", "arm64e", "base.dmg")
	if err := os.MkdirAll(filepath.Dir(baseDMG), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseDMG, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	aa := []byte("#!/bin/sh\n/bin/cat >/dev/null\nexit 1\n")
	if err := os.WriteFile(filepath.Join(bin, "aa"), aa, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)

	for _, tt := range []struct {
		name     string
		inFolder string
	}{
		{name: "with input folder", inFolder: in},
		{name: "without input folder"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := rsrTestOTA(t, map[string]string{delta: "delta", base: lzravenBase})
			_, _, err := rsrDeltaBase(o, delta, tt.inFolder, map[string]string{}, 0)
			if !errors.Is(err, lzraven.ErrUnsupported) ||
				!strings.Contains(err.Error(), "failed to patch base") {
				t.Fatalf("rsrDeltaBase() error = %v", err)
			}
		})
	}
}
