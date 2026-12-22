package dyld

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
)

const phoneCache = iosCaches + "dyld_shared_cache_arm64e"

// pattern is an endless file whose bytes tell their offset.
type pattern struct{}

func patternAt(off int64) byte { return byte(off ^ off>>9 ^ off>>20) }

func (pattern) ReadAt(p []byte, off int64) (int, error) {
	for i := range p {
		p[i] = patternAt(off + int64(i))
	}
	return len(p), nil
}

// faultAt wraps a file: reads that reach offset at get fault's result.
type faultAt struct {
	io.ReaderAt
	at    int64
	fault func(p []byte) (int, error)
}

func (f faultAt) ReadAt(p []byte, off int64) (int, error) {
	if off <= f.at && f.at < off+int64(len(p)) {
		return f.fault(p)
	}
	return f.ReaderAt.ReadAt(p, off)
}

func extractPhone(t *testing.T, files map[string]fakeFile, opts LocalDscOptions) ([]string, error) {
	t.Helper()
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: files}})
	return ExtractLocal(t.Context(), localPhone(), ipsw, opts)
}

// wantNoStaged fails when an unfinished file is left in dir.
func wantNoStaged(t *testing.T, dir string) {
	t.Helper()
	for name := range treeOf(t, dir) {
		if strings.Contains(name, ".ipsw-") {
			t.Errorf("left %s behind", name)
		}
	}
}

// TestPublishSplitsLargeFiles covers whole ranges, a short tail, an empty file
// and the bounds on the handles.
func TestPublishSplitsLargeFiles(t *testing.T) {
	sizes := map[string]int64{"": 2*dscRangeSize + 12345, ".01": dscRangeSize, ".02": 1, ".03": 0}
	files := make(map[string]fakeFile)
	for suffix, size := range sizes {
		files[phoneCache+suffix] = fakeFile{ReaderAt: pattern{}, size: size, mode: 0o644}
	}
	volume := &fakeVolume{files: files}
	ipsw := useVolumes(t, fakeVolumes{systemDMG: volume})
	output := t.TempDir()
	out, err := ExtractLocal(t.Context(), localPhone(), ipsw, LocalDscOptions{Output: output})
	if err != nil || len(out) != len(sizes) {
		t.Fatalf("extracted %v, %v", out, err)
	}
	for suffix, size := range sizes {
		wantPattern(t, filepath.Join(output, "dyld_shared_cache_arm64e"+suffix), size)
	}
	// Five ranges of work, and the one handle the caches were found with.
	if n := volume.opened.Load(); n > int32(explore.ImageHandles(5)) {
		t.Errorf("opened %d handles", n)
	}
	volume.opts.Range(func(opts, _ any) bool {
		if opts != dscImageOptions {
			t.Errorf("handle opened with %+v", opts)
		}
		return true
	})
}

func wantPattern(t *testing.T, name string, size int64) {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil || int64(len(data)) != size {
		t.Fatalf("%s: %d bytes, %v, want %d", name, len(data), err, size)
	}
	for off, b := range data {
		if b != patternAt(int64(off)) {
			t.Fatalf("%s: wrong byte at offset %d", name, off)
		}
	}
}

// TestPublishRejectsShortReads puts the fault before the last range, where a
// later write would give the file its full size with a hole in it.
func TestPublishRejectsShortReads(t *testing.T) {
	broken := errors.New("bad block")
	for name, fault := range map[string]struct{ err, want error }{
		"end of file": {io.EOF, io.ErrUnexpectedEOF},
		"no error":    {nil, io.ErrUnexpectedEOF},
		"failure":     {broken, broken},
	} {
		t.Run(name, func(t *testing.T) {
			output := t.TempDir()
			existing := filepath.Join(output, "dyld_shared_cache_arm64e")
			if err := os.WriteFile(existing, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := extractPhone(t, map[string]fakeFile{
				phoneCache: {ReaderAt: faultAt{pattern{}, 5 << 20, func(p []byte) (int, error) {
					return len(p) / 2, fault.err
				}}, size: 2 * dscRangeSize},
			}, LocalDscOptions{Output: output})
			if !errors.Is(err, fault.want) || len(out) != 0 {
				t.Fatalf("extracted %v, %v, want %v", out, err, fault.want)
			}
			want := map[string]string{"dyld_shared_cache_arm64e": "previous"}
			if got := treeOf(t, output); !maps.Equal(got, want) {
				t.Fatalf("output %v, want %v", slices.Collect(maps.Keys(got)), want)
			}
		})
	}
}

// TestPublishStopsAfterFailure checks that the rest of a file is not read once
// a range of it has failed, and that the failure is reported once.
func TestPublishStopsAfterFailure(t *testing.T) {
	const pieces = 64
	var reads atomic.Int32
	broken := errors.New("bad block")
	_, err := extractPhone(t, map[string]fakeFile{
		phoneCache: {ReaderAt: failReads{&reads, broken}, size: pieces * dscRangeSize},
	}, LocalDscOptions{Output: t.TempDir()})
	if !errors.Is(err, broken) || strings.Count(err.Error(), "failed to read a file") != 1 {
		t.Fatalf("extracted with %v, want %v once", err, broken)
	}
	if n := reads.Load(); n >= pieces {
		t.Fatalf("read %d of %d ranges after a failure", n, pieces)
	}
}

type failReads struct {
	n   *atomic.Int32
	err error
}

func (r failReads) ReadAt([]byte, int64) (int, error) {
	r.n.Add(1)
	return 0, r.err
}

type shortWriter struct{ short int }

func (w shortWriter) WriteAt(p []byte, _ int64) (int, error) { return len(p) - w.short, nil }

func TestCopyRejectsShortWrites(t *testing.T) {
	image := &fakeHandle{fakeVolume: &fakeVolume{
		files: map[string]fakeFile{"/file": {ReaderAt: pattern{}, size: 100}},
		nodes: []string{"/file"},
	}}
	c := rangeCopier{ctx: t.Context(), image: image, buffer: make([]byte, 64)}
	piece := dscRange{file: &dscFile{size: 100}, size: 100, out: shortWriter{}}
	if err := c.copy(piece); err != nil {
		t.Fatal(err)
	}
	piece.out = shortWriter{1}
	if err := c.copy(piece); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	c.file = nil
	piece.file = &dscFile{size: 99}
	if err := c.copy(piece); err == nil || !strings.Contains(err.Error(), "size changed") {
		t.Fatalf("other size: %v", err)
	}
}

func TestPublishRejectsNegativeSize(t *testing.T) {
	output := filepath.Join(t.TempDir(), "output")
	files := map[string]fakeFile{phoneCache: {size: -1}}
	out, err := extractPhone(t, files, LocalDscOptions{Output: output})
	if err == nil || len(out) != 0 || !strings.Contains(err.Error(), "size of -1 bytes") {
		t.Fatalf("extracted %v, %v", out, err)
	}
	if _, err := os.Stat(output); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created the output folder: %v", err)
	}
}

// TestPublishKeepsFinishedFiles fails in the second image and expects the
// files of the first, in order, with the error.
func TestPublishKeepsFinishedFiles(t *testing.T) {
	volumes := localMacVolumes()
	broken := errors.New("bad block")
	volumes[rosettaDMG].files[macCaches+"dyld_shared_cache_x86_64"] = fakeFile{
		ReaderAt: faultAt{pattern{}, 0, func([]byte) (int, error) { return 0, broken }}, size: 10,
	}
	ipsw := useVolumes(t, volumes)
	opts := LocalDscOptions{Output: t.TempDir(), Arches: []string{"arm64e", "x86_64"}}
	unrelated := filepath.Join(opts.Output, "unrelated")
	if err := os.WriteFile(unrelated, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := ExtractLocal(t.Context(), localMac(), ipsw, opts)
	want := []string{"dyld_shared_cache_arm64e", "dyld_shared_cache_arm64e.01"}
	if !errors.Is(err, broken) || !slices.Equal(relPaths(t, opts.Output, out), want) {
		t.Fatalf("extracted %v, %v, want %v", out, err, want)
	}
	if !strings.Contains(err.Error(), opts.Output) {
		t.Errorf("error does not say where the finished files are: %v", err)
	}
	tree := map[string]string{want[0]: "arm", want[1]: "arm 1", "unrelated": "kept"}
	if got := treeOf(t, opts.Output); !maps.Equal(got, tree) {
		t.Fatalf("output %v, want %v", got, tree)
	}
}

// TestPublishLinksAfterTargets checks that a failed target leaves no link to it,
// by way of another link or directly, and that the links of a run that worked
// are listed in the order of the names, not of their publication.
func TestPublishLinksAfterTargets(t *testing.T) {
	const main = "dyld_shared_cache_arm64e"
	broken := errors.New("bad block")
	bad := fakeFile{ReaderAt: failReads{new(atomic.Int32), broken}, size: 10}
	files := map[string]fakeFile{
		phoneCache + ".0": {link: main + ".1"}, phoneCache + ".1": {link: main + ".2"},
		phoneCache + ".2": textFile("target"), phoneCache + ".3": {link: main + ".2"},
	}
	names := []string{main + ".0", main + ".1", main + ".2", main + ".3"}
	output := t.TempDir()
	out, err := extractPhone(t, files, LocalDscOptions{Output: output})
	if err != nil || !slices.Equal(relPaths(t, output, out), names) {
		t.Fatalf("extracted %v, %v, want %v", out, err, names)
	}
	for _, name := range names {
		if data, err := os.ReadFile(filepath.Join(output, name)); string(data) != "target" {
			t.Errorf("%s holds %q, %v", name, data, err)
		}
	}
	files[phoneCache+".2"] = bad
	output = t.TempDir()
	out, err = extractPhone(t, files, LocalDscOptions{Output: output})
	if !errors.Is(err, broken) || len(out) != 0 || len(treeOf(t, output)) != 0 {
		t.Fatalf("extracted %v, %v, output %v", out, err, treeOf(t, output))
	}
}

// TestPublishLinkFailure blocks the name of the middle link of a chain.
func TestPublishLinkFailure(t *testing.T) {
	const main = "dyld_shared_cache_arm64e"
	output := t.TempDir()
	if err := os.MkdirAll(filepath.Join(output, main+".1", "full"), 0o750); err != nil {
		t.Fatal(err)
	}
	out, err := extractPhone(t, map[string]fakeFile{
		phoneCache + ".0": {link: main + ".1"}, phoneCache + ".1": {link: main + ".2"},
		phoneCache + ".2": textFile("target"),
	}, LocalDscOptions{Output: output})
	want := []string{main + ".2"}
	if err == nil || !slices.Equal(relPaths(t, output, out), want) {
		t.Fatalf("extracted %v, %v, want %v", out, err, want)
	}
	if got := treeOf(t, output); !maps.Equal(got, map[string]string{main + ".2": "target"}) {
		t.Fatalf("output %v", got)
	}
}

func TestPublishCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var reads atomic.Int32
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: map[string]fakeFile{
		phoneCache: {ReaderAt: faultAt{pattern{}, 0, func(p []byte) (int, error) {
			cancel()
			return len(p), nil
		}}, size: 64 * dscRangeSize},
		phoneCache + ".01": {ReaderAt: countReads{&reads}, size: 64 * dscRangeSize},
	}}})
	output := t.TempDir()
	out, err := ExtractLocal(ctx, localPhone(), ipsw, LocalDscOptions{Output: output})
	if !errors.Is(err, context.Canceled) || len(out) != 0 {
		t.Fatalf("extracted %v, %v", out, err)
	}
	if len(treeOf(t, output)) != 0 {
		t.Fatal("left output behind")
	}
}

type countReads struct{ n *atomic.Int32 }

func (r countReads) ReadAt(p []byte, _ int64) (int, error) {
	r.n.Add(1)
	return len(p), nil
}

func writeText(t *testing.T, name, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(name, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(name, mode); err != nil { // whatever the umask
		t.Fatal(err)
	}
}

func wantText(t *testing.T, name, want string, mode os.FileMode) {
	t.Helper()
	stat, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" { // it only keeps whether the owner can write
		mode |= 0o444 | mode&0o200>>3 | mode&0o200>>6
	}
	if stat.Mode() != mode {
		t.Errorf("%s has mode %v, want %v", name, stat.Mode(), mode)
	}
	if data, err := os.ReadFile(name); err != nil || string(data) != want {
		t.Errorf("%s holds %q, %v, want %q", name, data, err, want)
	}
}

// TestPublishReplacesDestination checks what happens to what is already there:
// a file keeps its mode, and links are replaced, not written through.
func TestPublishReplacesDestination(t *testing.T) {
	output, outside := t.TempDir(), t.TempDir()
	kept := filepath.Join(output, "dyld_shared_cache_arm64e.kept")
	hard := filepath.Join(output, "dyld_shared_cache_arm64e.hard")
	link := filepath.Join(output, "dyld_shared_cache_arm64e.link")
	victim, other := filepath.Join(outside, "victim"), filepath.Join(outside, "other name")
	writeText(t, kept, "previous", 0o604)
	writeText(t, hard, "previous", 0o600)
	writeText(t, victim, "previous", 0o600)
	if err := errors.Join(os.Symlink(victim, link), os.Link(hard, other)); err != nil {
		t.Fatal(err)
	}
	files := make(map[string]fakeFile)
	for _, suffix := range []string{".kept", ".link", ".hard"} {
		files[phoneCache+suffix] = textFile("new")
	}
	if _, err := extractPhone(t, files, LocalDscOptions{Output: output}); err != nil {
		t.Fatal(err)
	}
	wantText(t, kept, "new", 0o604)
	wantText(t, hard, "new", 0o600)
	wantText(t, link, "new", 0o640)
	wantText(t, victim, "previous", 0o600)
	wantText(t, other, "previous", 0o600)
}

func TestPublishStaysInOutput(t *testing.T) {
	files := map[string]fakeFile{phoneCache: textFile("new")}
	output, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(output, "linked")); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{"linked", "../sibling", "/absolute"} {
		out, err := extractPhone(t, files, LocalDscOptions{Output: output, Folder: folder})
		if err == nil || len(out) != 0 {
			t.Errorf("folder %s: extracted %v", folder, out)
		}
	}
	if left := treeOf(t, outside); len(left) != 0 {
		t.Fatalf("wrote outside the output: %v", left)
	}
	// The output itself may be a link, and may not exist yet.
	linked := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(outside, linked); err != nil {
		t.Fatal(err)
	}
	opts := LocalDscOptions{Output: filepath.Join(linked, "new"), Folder: "99A1"}
	if _, err := extractPhone(t, files, opts); err != nil {
		t.Fatal(err)
	}
	wantNoStaged(t, output)
}

func TestPublishRenameFailure(t *testing.T) {
	output := t.TempDir()
	full := filepath.Join(output, "dyld_shared_cache_arm64e", "full")
	if err := os.MkdirAll(full, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]fakeFile{phoneCache: textFile("new")}
	out, err := extractPhone(t, files, LocalDscOptions{Output: output})
	if err == nil || len(out) != 0 {
		t.Fatalf("replaced a folder: %v", out)
	}
	wantNoStaged(t, output)
}

func TestPlanDscFilesCollisions(t *testing.T) {
	system, rosetta := &dscImage{}, &dscImage{}
	system.Kind, rosetta.Kind = SystemOSDscDMG, RosettaOSDscDMG
	// Links have no size to read, so the images need no files.
	type pair = [2]dscCandidate
	at := func(image *dscImage, path string) dscCandidate {
		return dscCandidate{path: path, image: image, link: "x"}
	}
	for _, tc := range []struct {
		name  string
		pair  pair
		all   bool
		clash map[string]bool
	}{
		{"same name in two images", pair{at(system, "/a/x"), at(rosetta, "/b/x")}, false,
			map[string]bool{"darwin": true, "linux": true, "windows": true}},
		{"kept apart by folders", pair{at(system, "/a/x"), at(rosetta, "/b/x")}, true, nil},
		{"same path in two images", pair{at(system, "/a/x"), at(rosetta, "/a/x")}, true,
			map[string]bool{"darwin": true, "linux": true, "windows": true}},
		{"case", pair{at(system, "/a/x"), at(system, "/a/X")}, false,
			map[string]bool{"darwin": true, "windows": true}},
	} {
		for _, goos := range []string{"darwin", "linux", "windows"} {
			_, err := planDscFiles(tc.pair[:], LocalDscOptions{All: tc.all}, goos)
			if (err != nil) != tc.clash[goos] {
				t.Errorf("%s on %s: %v", tc.name, goos, err)
			}
		}
	}
}

func TestCheckHostName(t *testing.T) {
	for _, name := range []string{"", ".", "..", "a/../b", "/a", "a//b", "a\x00"} {
		if checkHostName(name, "linux") == nil {
			t.Errorf("accepted %q", name)
		}
	}
	for _, name := range []string{
		"a/CON", "nul.01", "Com1", "LPT³.txt", "conin$", "aux .x", `a\b`, "C:", "a:stream",
		"a.", "a ", "a\x01", "a?",
	} {
		if err := checkHostName(name, "linux"); err != nil {
			t.Error(err)
		}
		if checkHostName(name, "windows") == nil {
			t.Errorf("accepted %q on Windows", name)
		}
	}
	for _, name := range []string{
		"System/Library/dyld/dyld_shared_cache_arm64e.79.dyldlinkedit", "COM", "COM10", "console",
	} {
		if err := checkHostName(name, "windows"); err != nil {
			t.Error(err)
		}
	}
}

// TestPublishOpenFailure lets the caches be found, but gives no other handle.
func TestPublishOpenFailure(t *testing.T) {
	if explore.ImageHandles(8) == 1 {
		t.Skip("one handle has nothing more to open")
	}
	broken := errors.New("no more handles")
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {
		files: map[string]fakeFile{phoneCache: {ReaderAt: pattern{}, size: 8 * dscRangeSize}},
		fail:  broken, sound: 1,
	}})
	output := t.TempDir()
	out, err := ExtractLocal(t.Context(), localPhone(), ipsw, LocalDscOptions{Output: output})
	if !errors.Is(err, broken) || len(out) != 0 {
		t.Fatalf("extracted %v, %v", out, err)
	}
	if left := treeOf(t, output); len(left) != 0 {
		t.Fatal("left output behind")
	}
}
