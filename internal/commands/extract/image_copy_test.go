package extract

import (
	"errors"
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
		{ID: 5, Name: ".shared", Kind: explore.Link},
		{ID: 1, Name: "blocked"},
		{ID: 2, Name: "shared"},
		{ID: 3, Name: "writable"},
		{ID: 4, Name: f.content},
	}, nil
}

func (f *copyTestImage) Readlink(uint64) (string, error) { return "shared", nil }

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
			// .shared sorts first. Skipping aliases would move shared after first.
			want := []string{shared, first, writable, second, writable}
			failures := []string{blocked, shared, blocked}
			content := "first"
			// Privileged processes can overwrite 0444. Probe actual writability.
			if canWriteFile(t, shared) {
				content = "second"
				want = slices.Insert(want, 3, shared)
				failures = []string{blocked, blocked}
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

// Use a symlink in the parent, like /tmp/<name>.mount on macOS.
func mountTree(t *testing.T, linked bool) string {
	t.Helper()
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if linked {
		alias := filepath.Join(t.TempDir(), "tmp")
		if err := os.Symlink(parent, alias); err != nil {
			t.Fatal(err)
		}
		parent = alias
	}
	mount := filepath.Join(parent, "image.mount")
	if err := os.Mkdir(mount, 0755); err != nil {
		t.Fatal(err)
	}
	return mount
}

func TestImageMountBoundary(t *testing.T) {
	mount := mountTree(t, false)
	pattern := regexp.MustCompile(".")
	missing := filepath.Join(mount, "missing")
	if _, err := extractMountedFiles(missing, t.TempDir(), pattern); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing mount error %v", err)
	}
	outside := mount + ".other"
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(mount, "alias")
	if err := os.Symlink("../"+filepath.Base(outside), link); err != nil {
		t.Fatal(err)
	}
	if err := walkMountedFiles(mount, func(path string) error {
		return fmt.Errorf("walk left mount at %s", path)
	}); err != nil {
		t.Fatal(err)
	}
}

const (
	versionPath  = "System/Library/CoreServices/SystemVersion.plist"
	versionAlias = ".SystemVersionPlatform.plist"
)

type versionImage struct{ copyTestImage }

func (f *versionImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	switch id {
	case 42:
		return []explore.ImageEntry{{ID: 10, Name: "System", Kind: explore.Folder}}, nil
	case 10:
		return []explore.ImageEntry{{ID: 11, Name: "Library", Kind: explore.Folder}}, nil
	case 11:
		return []explore.ImageEntry{{ID: 12, Name: "CoreServices", Kind: explore.Folder}}, nil
	case 12:
		return []explore.ImageEntry{
			{ID: 2, Name: "SystemVersion.plist"},
			{ID: 3, Name: versionAlias, Kind: explore.Link},
		}, nil
	}
	return nil, fmt.Errorf("unexpected directory %d", id)
}

func (f *versionImage) Readlink(uint64) (string, error) {
	return "SystemVersion.plist", nil
}

func versionTree(t *testing.T, linked bool, content string) string {
	t.Helper()
	mount := mountTree(t, linked)
	file := filepath.Join(mount, versionPath)
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(content), 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(file), filepath.Join(dir, versionAlias)); err != nil {
		t.Fatal(err)
	}
	return mount
}

func TestImageVersionCopies(t *testing.T) {
	patterns := map[string]string{
		"anchored": `^/System/Library/CoreServices/SystemVersion\.plist$`,
		"suffix":   `SystemVersion[.]plist$`,
	}
	for _, linked := range []bool{false, true} {
		for label, pattern := range patterns {
			for _, writable := range []bool{false, true} {
				name := fmt.Sprintf("%s/linked=%t/writable=%t", label, linked, writable)
				t.Run(name, func(t *testing.T) {
					checkVersionWalks(t, regexp.MustCompile(pattern), linked, writable)
				})
			}
		}
	}
}

func versionDestination(t *testing.T, writable bool) string {
	t.Helper()
	dir := t.TempDir()
	if writable {
		file := filepath.Join(dir, versionPath)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("previous"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func checkVersionWalks(t *testing.T, pattern *regexp.Regexp, linked, writable bool) {
	t.Helper()
	ref := versionDestination(t, writable)
	dest := versionDestination(t, writable)
	search := dmgSearch{config: &Config{}, pattern: pattern, dest: dest}
	mode := creationMode(t, 0444)
	if writable {
		mode = 0600
	}
	for _, content := range []string{"first", "second"} {
		mount := versionTree(t, linked, content)
		image := &versionImage{copyTestImage{content: content}}
		success := content == "first" || canWriteFile(t, filepath.Join(ref, versionPath))
		checkVersionCopy(t, ref, success, func() ([]string, error) {
			return extractMountedFiles(mount, ref, pattern)
		})
		checkVersionCopy(t, dest, success, func() ([]string, error) {
			return search.copyFiles(image, 42)
		})
		expected := content
		if !success {
			expected = "first"
		}
		checkVersionOutput(t, ref, expected, mode)
		checkVersionOutput(t, dest, expected, mode)
	}
}

func checkVersionOutput(t *testing.T, dir, content string, mode os.FileMode) {
	t.Helper()
	file := filepath.Join(dir, versionPath)
	checkCopyBytes(t, map[string]string{file: content})
	if info, err := os.Lstat(file); err != nil || info.Mode() != mode {
		t.Errorf("%s stat %v, want mode %v, err %v", file, info, mode, err)
	}
}

func checkVersionCopy(
	t *testing.T, dir string, success bool, walk func() ([]string, error),
) {
	t.Helper()
	logs := captureCopyLogs(t)
	got, err := walk()
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, versionPath)
	var paths, failures []string
	if success {
		paths = []string{dst}
	} else {
		failures = []string{dst}
	}
	if !slices.Equal(got, paths) {
		t.Errorf("paths %v, want %v", got, paths)
	}
	checkCopyDiagnostics(t, logs, failures)
	for _, entry := range logs.Entries {
		if entry.Level == log.ErrorLevel {
			want := "failed to copy " + versionPath + " to " + dst
			if entry.Message != want || entry.Fields["error"] != os.ErrPermission.Error() {
				t.Errorf("diagnostic %q %v, want %q %v", entry.Message, entry.Fields,
					want, os.ErrPermission)
			}
		}
	}
}

func linkedTree(t *testing.T, linked bool) string {
	t.Helper()
	mount := mountTree(t, linked)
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
	for _, linked := range []bool{false, true} {
		mount := linkedTree(t, linked)
		for _, pattern := range []string{"^/(alias|bin)/(alias|tool)$", "bin/(alias|tool)$"} {
			t.Run(fmt.Sprintf("linked=%t/%s", linked, pattern), func(t *testing.T) {
				checkNestedWalks(t, mount, regexp.MustCompile(pattern))
			})
		}
	}
}

func checkNestedWalks(t *testing.T, mount string, pattern *regexp.Regexp) {
	t.Helper()
	logs := captureCopyLogs(t)
	ref := t.TempDir()
	mounted, err := extractMountedFiles(mount, ref, pattern)
	if err != nil {
		t.Fatal(err)
	}
	search := dmgSearch{config: &Config{}, pattern: pattern, dest: t.TempDir()}
	image := &linkedTestImage{outer: "bin", nested: "tool"}
	got, err := search.copyFiles(image, 42)
	if err != nil {
		t.Fatal(err)
	}
	checkNestedLinks(t, ref, mounted)
	checkNestedLinks(t, search.dest, got)
	checkCopyDiagnostics(t, logs, nil)

	search.config.Ranged = true
	search.dest = t.TempDir()
	got, err = search.copyFiles(image, 42)
	if err != nil || !slices.Equal(got, []string{filepath.Join(search.dest, "bin", "tool")}) {
		t.Fatalf("ranged outputs %v, err %v", got, err)
	}
}

func checkNestedLinks(t *testing.T, dir string, got []string) {
	t.Helper()
	alias, tool := filepath.Join(dir, "bin", "alias"), filepath.Join(dir, "bin", "tool")
	if !slices.Equal(got, []string{alias, tool}) {
		t.Errorf("outputs %v, want %v", got, []string{alias, tool})
	}
	if link, err := os.Readlink(alias); err != nil || link != "tool" {
		t.Errorf("%s nested link %q, err %v", dir, link, err)
	}
	checkCopyBytes(t, map[string]string{tool: "data"})
	if info, err := os.Stat(tool); err != nil || info.Mode() != creationMode(t, 0755) {
		t.Errorf("%s tool mode %v, err %v", dir, info, err)
	}
}

func TestImageLinkBounds(t *testing.T) {
	for _, tc := range []struct {
		outer, nested string
		want          int
	}{
		{"alias", "tool", 1}, // cycle in the outer link
		{"../bin", "tool", 1},
		{"bin", "../../outside", 1},
		{"bin", "/outside", 1},
		{"bin", "../alias/tool", 2},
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
