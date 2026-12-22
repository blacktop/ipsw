package testutil

import "testing"

// SetTempDir makes dir the folder for temporary files, which Unix takes from
// TMPDIR and Windows from TMP or TEMP.
func SetTempDir(t testing.TB, dir string) {
	t.Helper()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
}
