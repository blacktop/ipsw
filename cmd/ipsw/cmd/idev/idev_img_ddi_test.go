//go:build darwin

package idev

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

type ddiZipEntry struct {
	name string
	body string
	mode os.FileMode
}

func writeDDIZip(t *testing.T, entries []ddiZipEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ddi.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create header %q: %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("write %q: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close zip file: %v", err)
	}
	return path
}

func TestExtractDDIZipExtractsValidTree(t *testing.T) {
	src := writeDDIZip(t, []ddiZipEntry{
		{name: "./", mode: os.ModeDir | 0o755},
		{name: "Restore/", mode: os.ModeDir | 0o755},
		{name: "Restore/BuildManifest.plist", body: "manifest"},
		{name: "./Restore/Firmware/image.dmg", body: "dmg-bytes"},
	})
	dest := t.TempDir()
	if err := extractDDIZip(src, dest); err != nil {
		t.Fatalf("extractDDIZip failed: %v", err)
	}
	for rel, want := range map[string]string{
		"Restore/BuildManifest.plist": "manifest",
		"Restore/Firmware/image.dmg":  "dmg-bytes",
	} {
		got, err := os.ReadFile(filepath.Join(dest, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(got) != want {
			t.Fatalf("%s = %q, want %q", rel, got, want)
		}
	}
}

func TestExtractDDIZipRejectsUnsafeEntries(t *testing.T) {
	cases := []struct {
		name  string
		entry ddiZipEntry
	}{
		{"parent traversal", ddiZipEntry{name: "../escape.txt", body: "boom"}},
		{"nested traversal", ddiZipEntry{name: "sub/../../escape.txt", body: "boom"}},
		{"dir traversal", ddiZipEntry{name: "../escape-dir/", mode: os.ModeDir | 0o755}},
		{"absolute path", ddiZipEntry{name: "/etc/evil", body: "boom"}},
		{"symlink entry", ddiZipEntry{name: "link", body: "/tmp", mode: os.ModeSymlink | 0o777}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dest := filepath.Join(parent, "ddi")
			if err := os.Mkdir(dest, 0o755); err != nil {
				t.Fatalf("mkdir dest: %v", err)
			}
			src := writeDDIZip(t, []ddiZipEntry{tc.entry})
			if err := extractDDIZip(src, dest); err == nil {
				t.Fatalf("extractDDIZip(%q) succeeded, want error", tc.entry.name)
			}
			for _, outside := range []string{"escape.txt", "escape-dir"} {
				if _, err := os.Lstat(filepath.Join(parent, outside)); !os.IsNotExist(err) {
					t.Fatalf("escaped path %s was created: %v", outside, err)
				}
			}
		})
	}
}
