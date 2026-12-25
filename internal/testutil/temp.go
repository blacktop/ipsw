package testutil

import (
	"os"
	"path/filepath"
	"testing"
)

// SetTempDir makes dir the folder for temporary files, which Unix takes from
// TMPDIR and Windows from TMP or TEMP.
func SetTempDir(t testing.TB, dir string) {
	t.Helper()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
}

// WantNoTempFiles checks that nothing is left in the folder SetTempDir set.
func WantNoTempFiles(t testing.TB) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw*"))
	if err != nil || len(left) != 0 {
		t.Errorf("temp files left: %v, %v", left, err)
	}
}
