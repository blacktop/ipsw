package extract

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/blacktop/ipsw/internal/explore"
)

type copyTestImage struct {
	testImage
	content string
}

func (f *copyTestImage) OpenImage(
	src io.ReaderAt, size int64, key []byte,
) (explore.Image, uint64, error) {
	data, err := io.ReadAll(io.NewSectionReader(src, 0, size))
	f.content = string(data)
	return f, 42, err
}

func (f *copyTestImage) ReadDir(uint64) ([]explore.ImageEntry, error) {
	return []explore.ImageEntry{
		{ID: 1, Name: "blocked"},
		{ID: 2, Name: "shared"},
		{ID: 3, Name: "writable"},
		{ID: 4, Name: f.content},
	}, nil
}

func (f *copyTestImage) Stat(id uint64) (explore.ImageInfo, error) {
	mode := os.FileMode(0777)
	if id == 2 {
		mode = 0444
	}
	return explore.ImageInfo{Mode: mode, Size: int64(len(f.content))}, nil
}

func (f *copyTestImage) Open(uint64) (io.ReaderAt, int64, error) {
	return strings.NewReader(f.content), int64(len(f.content)), nil
}

func TestSearchImageCopies(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			prev := explore.RegisteredImageReader()
			defer explore.RegisterImageReader(prev)
			explore.RegisterImageReader(&copyTestImage{})
			archive := imageArchiveMembers(t, map[string]zipEntry{
				"Cryptex1,AppOS": {"app.dmg", []byte("first")},
				"OS":             {"os.dmg", []byte("second")},
			})
			c, _ := exclaveTestSource(t, archive, remote)
			defer c.Close()
			c.DMGs, c.Pattern = true, "^/(blocked|shared|writable|first|second)$"
			dir := t.TempDir()
			blocked := filepath.Join(dir, "blocked")
			if err := os.Mkdir(blocked, 0700); err != nil {
				t.Fatal(err)
			}
			writable := filepath.Join(dir, "writable")
			if err := os.WriteFile(writable, []byte("longer than both"), 0600); err != nil {
				t.Fatal(err)
			}
			shared := filepath.Join(dir, "shared")
			first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
			logs := captureCopyLogs(t)
			got, err := Search(c, dir)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{first, shared, writable, second, writable}
			failures := []string{blocked, blocked, shared}
			content := "first"
			// Privileged processes can overwrite 0444. Probe actual writability.
			if canWriteFile(t, shared) {
				content = "second"
				want = slices.Insert(want, 4, shared)
				failures = failures[:2]
			}
			if !slices.Equal(got, want) {
				t.Errorf("successful copies %v, want %v", got, want)
			}
			checkCopyDiagnostics(t, logs, failures)
			checkCopyBytes(t, map[string]string{
				shared: content, writable: "second", first: "first", second: "second",
			})
			checkCopyModes(t, dir)
		})
	}
}

func canWriteFile(t *testing.T, name string) bool {
	t.Helper()
	file, err := os.OpenFile(name, os.O_WRONLY, 0)
	if os.IsPermission(err) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return true
}

func checkCopyBytes(t *testing.T, want map[string]string) {
	t.Helper()
	for name, expected := range want {
		if data, err := os.ReadFile(name); err != nil || string(data) != expected {
			t.Errorf("%s contains %q, want %q, err %v", name, data, expected, err)
		}
	}
}

func captureCopyLogs(t *testing.T) *memory.Handler {
	t.Helper()
	previous := log.Log.(*log.Logger).Handler
	t.Cleanup(func() { log.SetHandler(previous) })
	logs := memory.New()
	log.SetHandler(logs)
	return logs
}

func checkCopyDiagnostics(t *testing.T, logs *memory.Handler, want []string) {
	t.Helper()
	var failed []string
	for _, entry := range logs.Entries {
		if entry.Level == log.ErrorLevel && strings.HasPrefix(entry.Message, "failed to copy ") {
			if entry.Fields["error"] == nil {
				t.Errorf("missing cause for %q", entry.Message)
			}
			msg := strings.TrimPrefix(entry.Message, "failed to copy ")
			_, dest, _ := strings.Cut(msg, " to ")
			failed = append(failed, dest)
		}
	}
	if !slices.Equal(failed, want) {
		t.Errorf("copy diagnostics %v, want %v", failed, want)
	}
}

// Apply the process umask without changing it for other tests.
func creationMode(t *testing.T, mode os.FileMode) os.FileMode {
	t.Helper()
	control := filepath.Join(t.TempDir(), "control")
	if err := os.WriteFile(control, nil, mode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(control)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode()
}

func checkCopyModes(t *testing.T, dir string) {
	t.Helper()
	for name, want := range map[string]os.FileMode{
		"writable": 0600, "first": creationMode(t, 0777), "shared": creationMode(t, 0444),
	} {
		got, err := os.Stat(filepath.Join(dir, name))
		if err != nil || got.Mode() != want {
			t.Errorf("%s stat %v, want mode %v, err %v", name, got, want, err)
		}
	}
}

type linkedTestImage struct {
	testImage
	outer, nested string
}

func (f *linkedTestImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	if id == 42 {
		return []explore.ImageEntry{
			{ID: 6, Name: "alias", Kind: explore.Link},
			{ID: 1, Name: "bin", Kind: explore.Folder},
		}, nil
	}
	return []explore.ImageEntry{
		{ID: 3, Name: "alias", Kind: explore.Link},
		{ID: 4, Name: "tool"},
	}, nil
}

func (f *linkedTestImage) Readlink(id uint64) (string, error) {
	if id == 6 {
		return f.outer, nil
	}
	return f.nested, nil
}

func linkedTree(t *testing.T) string {
	t.Helper()
	mount, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(mount, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mount, "bin", "tool"), []byte("data"), 0755); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"alias": "bin", "bin/alias": "tool"} {
		if err := os.Symlink(target, filepath.Join(mount, name)); err != nil {
			t.Fatal(err)
		}
	}
	return mount
}

func TestImageNestedLink(t *testing.T) {
	mount := linkedTree(t)
	pattern := regexp.MustCompile("^/(alias|bin)/(alias|tool)$")
	ref := t.TempDir()
	want, err := extractMountedFiles(mount, ref, pattern)
	if err != nil || len(want) != 3 {
		t.Fatalf("mounted outputs %v, err %v", want, err)
	}
	search := dmgSearch{config: &Config{}, pattern: pattern, dest: t.TempDir()}
	image := &linkedTestImage{outer: "bin", nested: "tool"}
	got, err := search.copyFiles(image, 42)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range want {
		want[i] = filepath.Join(search.dest, strings.TrimPrefix(name, ref))
	}
	if !slices.Equal(got, want) {
		t.Errorf("reader paths %v, mounted paths %v", got, want)
	}
	checkNestedLinks(t, ref, search.dest)

	search.config.Ranged = true
	search.dest = t.TempDir()
	got, err = search.copyFiles(image, 42)
	if err != nil || !slices.Equal(got, []string{filepath.Join(search.dest, "bin", "tool")}) {
		t.Fatalf("ranged outputs %v, err %v", got, err)
	}
}

func checkNestedLinks(t *testing.T, ref, dest string) {
	t.Helper()
	for _, dir := range []string{ref, dest} {
		link, err := os.Readlink(filepath.Join(dir, "bin", "alias"))
		if err != nil || link != "tool" {
			t.Errorf("%s nested link %q, err %v", dir, link, err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "bin", "tool"))
		if err != nil || string(data) != "data" {
			t.Errorf("%s target %q, err %v", dir, data, err)
		}
	}

}

func TestImageLinkBounds(t *testing.T) {
	for _, tc := range []struct {
		outer, nested string
		want          int
	}{
		{"alias", "tool", 2}, // cycle in the outer link
		{"../bin", "tool", 2},
		{"bin", "../../outside", 1},
		{"bin", "/outside", 1},
		{"bin", "../alias/tool", 3},
	} {
		search := dmgSearch{config: &Config{}, dest: t.TempDir(), pattern: regexp.MustCompile(".")}
		image := &linkedTestImage{outer: tc.outer, nested: tc.nested}
		got, err := search.copyFiles(image, 42)
		if err != nil || len(got) != tc.want {
			t.Errorf("%+v outputs %v, err %v", tc, got, err)
		}
	}
}

func TestOrdinaryImageConfinesDestination(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(outside, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "writable")); err != nil {
		t.Fatal(err)
	}
	search := dmgSearch{config: &Config{}, dest: dir, pattern: regexp.MustCompile("^writable$")}
	got, err := search.copyFiles(&copyTestImage{content: "first"}, 42)
	if err != nil || len(got) != 0 {
		t.Errorf("escaping destination returned %v, err %v", got, err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "unchanged" {
		t.Errorf("outside file contains %q, err %v", data, err)
	}
}
