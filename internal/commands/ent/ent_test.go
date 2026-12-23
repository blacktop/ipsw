package ent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeviceScopedDatabase(t *testing.T) {
	for _, tc := range []struct{ database, device, want string }{
		{"", "Mac18,5", ""},
		{"ents.gob", "", "ents.gob"},
		{"ents.gob", "Mac18,5", "ents.Mac18,5.gob"},
		{"/cache/ents", "j873gap", "/cache/ents.j873gap"},
	} {
		if got := deviceScopedDatabase(tc.database, tc.device); got != tc.want {
			t.Errorf("deviceScopedDatabase(%q, %q) = %q, want %q", tc.database, tc.device, got, tc.want)
		}
	}
}

func TestGetDatabaseWritesDeviceScopedBlob(t *testing.T) {
	dir := t.TempDir()
	conf := &Config{Folder: filepath.Join(dir, "root"), Database: filepath.Join(dir, "ents.gob"), Device: "Mac99,2"}
	if err := os.MkdirAll(conf.Folder, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := GetDatabase(conf); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(conf.Database); !os.IsNotExist(err) {
		t.Fatalf("unscoped cache written for a device selection: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ents.Mac99,2.gob")); err != nil {
		t.Fatalf("device-scoped cache missing: %v", err)
	}
	if _, err := GetDatabase(conf); err != nil {
		t.Fatalf("reload from device-scoped cache: %v", err)
	}
}

func TestDiffDatabasesOnlyDiffsChangedEntitlements(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\necho run >>\"" + filepath.Join(dir, "runs") + "\"\nprintf 'h1\\nh2\\nh3\\nh4\\n-<old/>\\n+<new/>\\n'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	oldDB := map[string]string{"/bin/same": "<same/>", "/bin/changed": "<old/>"}
	newDB := map[string]string{"/bin/same": "<same/>", "/bin/changed": "<new/>"}
	out, err := DiffDatabases(oldDB, newDB, &Config{Markdown: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "`/bin/changed`") || !strings.Contains(out, "+<new/>") || strings.Contains(out, "/bin/same") {
		t.Fatalf("unexpected diff:\n%s", out)
	}
	runs, err := os.ReadFile(filepath.Join(dir, "runs"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(runs), "run"); got != 1 {
		t.Fatalf("diff tool ran %d times, want 1 for the single changed file", got)
	}
}
