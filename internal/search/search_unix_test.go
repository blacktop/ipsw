//go:build unix

package search

import (
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

func TestMachoScansStopOnFDExhaustion(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tool")
	testutil.WriteMacho(t, path, testutil.MachoArch{CPU: types.CPUArm64})
	for name, scan := range map[string]func() error{
		"walk": func() error {
			return ForEachMachoSlices(root, func(string, []*macho.File) error { return nil })
		},
		"file": func() error {
			return withMachoSlices(path, func([]*macho.File) error { return nil })
		},
	} {
		release := testutil.ExhaustFDs(t)
		err := scan()
		release()
		if !errors.Is(err, syscall.EMFILE) {
			t.Errorf("%s: got %v, want the descriptor exhaustion error", name, err)
		}
	}
}

func TestForEachMachoInMountMultiWalkFailureFailsEveryHandler(t *testing.T) {
	root := t.TempDir()
	testutil.WriteMacho(t, filepath.Join(root, "tool"), testutil.MachoArch{CPU: types.CPUArm64})
	handlers := []NamedMachoScanHandler{
		{Task: "machos", Handle: func(string, *macho.File) error { return nil }},
		{Task: "entitlements", Handle: func(string, *macho.File) error { return nil }},
		{Task: "idle"},
	}

	release := testutil.ExhaustFDs(t)
	err := ForEachMachoInMountMulti(root, handlers)
	release()

	if !errors.Is(err, syscall.EMFILE) {
		t.Fatalf("got %v, want the descriptor exhaustion error", err)
	}
	// The scan was cut short for every participating task, and only for them.
	for task, want := range map[string]bool{
		"machos: walk:": true, "entitlements: walk:": true, "idle:": false,
	} {
		if got := strings.Contains(err.Error(), task); got != want {
			t.Errorf("error names %q = %v, want %v:\n%v", task, got, want, err)
		}
	}
}

func TestWithMachoPairStopsWithoutFDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool")
	testutil.WriteMacho(t, path, testutil.MachoArch{CPU: types.CPUArm64})
	file := MachoFile{Root: openTestRoot(t, filepath.Dir(path)), Path: path}
	visit := func(_, _ []*macho.File) { t.Error("handler called") }
	restore := testutil.ExhaustFDs(t)
	oldErr := WithMachoPair(file, MachoFile{}, visit)
	newErr := WithMachoPair(MachoFile{}, file, visit)
	restore()
	if !errors.Is(oldErr, syscall.EMFILE) || !errors.Is(newErr, syscall.EMFILE) {
		t.Errorf("errors = %v and %v, want %v", oldErr, newErr, syscall.EMFILE)
	}
}
