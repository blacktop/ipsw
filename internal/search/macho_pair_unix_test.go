//go:build unix

package search

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/internal/utils"
)

func TestWithMachoPairStopsWithoutFDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool")
	testutil.WriteMacho(t, path, testutil.MachoArch{CPU: types.CPUArm64})
	file := MachoFile{Root: openTestRoot(t, filepath.Dir(path)), Path: path}
	visit := func(_, _ []*macho.File) { t.Error("handler called") }
	restore := testutil.ExhaustFDs(t)
	oldErr := WithMachoPair(file, MachoFile{}, visit)
	newErr := WithMachoPair(MachoFile{}, file, visit)
	restore()
	if !utils.IsFDExhaustion(oldErr) || !utils.IsFDExhaustion(newErr) {
		t.Errorf("errors = %v and %v, want %v", oldErr, newErr, syscall.EMFILE)
	}
}
