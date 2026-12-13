package explore

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestReadFile reads a stored and a compressed member of a ZIP whole.
func TestReadFile(t *testing.T) {
	want := bytes.Repeat([]byte("fake manifest "), 4096)
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, method := range map[string]uint16{"stored.plist": zip.Store, "deflated.plist": zip.Deflate} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(want); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "fake.zip")
	if err := os.WriteFile(target, archive.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	session, err := Open(target, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	entries, err := session.List(session.Root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = %+v, %v", entries, err)
	}
	for _, e := range entries {
		got, err := session.ReadFile(session.Root, e)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("ReadFile(%s) = %d bytes, %v; want %d", e.Name, len(got), err, len(want))
		}
	}
}
