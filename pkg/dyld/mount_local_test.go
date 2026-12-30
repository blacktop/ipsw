package dyld

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/internal/utils"
)

var errNeedsMount = fmt.Errorf("%w: HFS+", explore.ErrUnsupportedImage)

// fakeMounts has the folder that stands for the mount of each image, by the
// image's content.
type fakeMounts struct {
	folders   map[string]string
	mounted   []string
	unmounted int
	fail      error // from unmounting
	onMount   func()
}

func (m *fakeMounts) mount(dmg DscExtractionDMG) (string, func() error, error) {
	content, err := os.ReadFile(dmg.Path)
	if err != nil {
		return "", nil, err
	}
	m.mounted = append(m.mounted, string(content))
	if m.onMount != nil {
		m.onMount()
	}
	folder, ok := m.folders[string(content)]
	if !ok {
		return "", nil, fmt.Errorf("no mount for %q", content)
	}
	return folder, func() error { m.unmounted++; return m.fail }, nil
}

func (m *fakeMounts) extractor() dscExtractor {
	return dscExtractor{pick: neverPick, mount: m.mount}
}

func skipWithoutMounts(t *testing.T) {
	t.Helper()
	if err := checkCanMount(runtime.GOOS, errNeedsMount); err != nil {
		t.Skip(err)
	}
}

// mountFolder writes the files of a mount; a content of "-> x" makes a link.
func mountFolder(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		name = filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(content, "-> "); ok {
			if err := os.Symlink(target, name); err != nil {
				t.Fatal(err)
			}
			continue
		}
		writeText(t, name, content, 0o640)
	}
	return root
}

func wantNoUnpacked(t *testing.T) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw_*"))
	if err != nil || len(left) != 0 {
		t.Errorf("temp files left: %v, %v", left, err)
	}
}

// TestMountDecision checks which failures lead to a mount.
func TestMountDecision(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fail  error
		mount bool
	}{
		{"unsupported format", errNeedsMount, true},
		{"failed cleanup", errors.Join(errNeedsMount, os.ErrClosed), false},
		{"wrong key", errors.New("authentication failed"), false},
		{"damaged", io.ErrUnexpectedEOF, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipsw := useVolumes(t, fakeVolumes{systemDMG: {fail: tc.fail}})
			mounts := &fakeMounts{folders: map[string]string{
				systemDMG: mountFolder(t, map[string]string{phoneCache: "mounted"}),
			}}
			opts := LocalDscOptions{Output: t.TempDir()}
			out, err := mounts.extractor().extract(t.Context(), localPhone(), ipsw, opts)
			mount := tc.mount && runtime.GOOS != "windows"
			if (err == nil) != mount || len(mounts.mounted) > 0 != mount {
				t.Fatalf("extracted %v, %v, mounted %v, want %t", out, err, mounts.mounted, mount)
			}
			if err != nil && !errors.Is(err, tc.fail) {
				t.Fatalf("lost the cause: %v", err)
			}
			wantNoUnpacked(t)
		})
	}
}

// TestMountBuiltInReader does the same with the built-in reader: only a sound
// image of another format is mounted.
func TestMountBuiltInReader(t *testing.T) {
	skipWithoutMounts(t)
	sound := testutil.APFSContainer(16384)
	damaged := testutil.APFSContainer(16384)
	clear(damaged[36:40])
	for _, tc := range []struct {
		image []byte
		mount int
	}{{sound, 1}, {damaged, 0}} {
		previous := explore.RegisteredImageReader()
		explore.RegisterImageReader(nil)
		t.Cleanup(func() { explore.RegisterImageReader(previous) })
		ipsw := writeIPSW(t, zip.Store, map[string][]byte{systemDMG: tc.image})
		mounts := &fakeMounts{}
		_, err := mounts.extractor().extract(
			t.Context(), localPhone(), ipsw, LocalDscOptions{Output: t.TempDir()})
		if err == nil || len(mounts.mounted) != tc.mount {
			t.Errorf("mounted %d times, want %d: %v", len(mounts.mounted), tc.mount, err)
		}
		wantNoUnpacked(t)
	}
}

// TestMountKeepsMember checks that the mounted image is the one the manifest
// names, when the archive has others of a similar name on either side of it.
func TestMountKeepsMember(t *testing.T) {
	skipWithoutMounts(t)
	const other, third = "other/" + systemDMG, "third/" + systemDMG
	folders := map[string]string{
		systemDMG: mountFolder(t, map[string]string{phoneCache: "right"}),
		other:     mountFolder(t, map[string]string{phoneCache: "wrong"}),
	}
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		for _, tc := range []struct {
			order []string
			want  []string // mounted
		}{
			{[]string{systemDMG, other}, []string{systemDMG}},
			{[]string{other, systemDMG}, []string{systemDMG}},
			{[]string{other, third}, nil}, // which of them is not certain
		} {
			volumes, members := fakeVolumes{}, map[string][]byte{}
			for _, name := range tc.order {
				volumes[name] = &fakeVolume{fail: errNeedsMount}
				members[name] = []byte(name)
			}
			useVolumes(t, volumes)
			ipsw := writeOrderedIPSW(t, method, members, tc.order)
			mounts := &fakeMounts{folders: folders}
			opts := LocalDscOptions{Output: t.TempDir()}
			_, err := mounts.extractor().extract(t.Context(), localPhone(), ipsw, opts)
			if (err != nil) != (tc.want == nil) || !slices.Equal(mounts.mounted, tc.want) {
				t.Fatalf("%v: mounted %v, %v, want %v", tc.order, mounts.mounted, err, tc.want)
			}
			if err != nil {
				continue
			}
			want := map[string]string{"dyld_shared_cache_arm64e": "right"}
			if got := treeOf(t, opts.Output); !maps.Equal(got, want) {
				t.Fatalf("%v: output %v, want %v", tc.order, got, want)
			}
			wantNoUnpacked(t)
		}
	}
}

// TestMountPublication holds a mounted image to what an image that is read in
// place does: root-anchored names, link rules and one image next to another.
func TestMountPublication(t *testing.T) {
	skipWithoutMounts(t)
	const arm, x86 = "dyld_shared_cache_arm64e", "dyld_shared_cache_x86_64"
	volumes := localMacVolumes()
	volumes[systemDMG].fail = errNeedsMount
	mounts := &fakeMounts{folders: map[string]string{systemDMG: mountFolder(t, map[string]string{
		macCaches + arm:                       "arm",
		macCaches + arm + ".near":             "-> " + arm,
		macCaches + arm + ".out":              "-> /etc/passwd",
		"/Other" + macCaches + arm:            "elsewhere",
		"/System/DriverKit" + macCaches + arm: "driver",
	})}}
	outside := filepath.Join(t.TempDir(), "victim")
	writeText(t, outside, "previous", 0o600)
	opts := LocalDscOptions{Output: t.TempDir(), Arches: []string{"arm64e", "x86_64"}}
	if err := os.Symlink(outside, filepath.Join(opts.Output, arm)); err != nil {
		t.Fatal(err)
	}
	ipsw := useVolumes(t, volumes)
	out, err := mounts.extractor().extract(t.Context(), localMac(), ipsw, opts)
	want := []string{arm, arm + ".near", x86}
	if err != nil || !slices.Equal(relPaths(t, opts.Output, out), want) {
		t.Fatalf("extracted %v, %v, want %v", out, err, want)
	}
	tree := map[string]string{arm: "arm", arm + ".near": "-> " + arm, x86: "x86"}
	if got := treeOf(t, opts.Output); !maps.Equal(got, tree) {
		t.Fatalf("output %v, want %v", got, tree)
	}
	wantText(t, outside, "previous", 0o600)
	if len(mounts.mounted) != 1 || mounts.unmounted != 1 {
		t.Errorf("mounted %v, unmounted %d", mounts.mounted, mounts.unmounted)
	}
	wantNoUnpacked(t)
}

func TestMountCollision(t *testing.T) {
	skipWithoutMounts(t)
	same := map[string]string{macCaches + "dyld_shared_cache_arm64e": "x", phoneCache: "y"}
	mounts := &fakeMounts{folders: map[string]string{systemDMG: mountFolder(t, same)}}
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {fail: errNeedsMount}})
	opts := LocalDscOptions{Output: filepath.Join(t.TempDir(), "output")}
	out, err := mounts.extractor().extract(t.Context(), localPhone(), ipsw, opts)
	if err == nil || !strings.Contains(err.Error(), "would both be written") || len(out) != 0 {
		t.Fatalf("extracted %v, %v", out, err)
	}
	if _, err := os.Stat(opts.Output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created the output folder: %v", err)
	}
}

// TestMountPartialFailure has a folder in the way of the second file, and then
// a mount that cannot be detached as well.
func TestMountPartialFailure(t *testing.T) {
	skipWithoutMounts(t)
	const arm, x86 = "dyld_shared_cache_arm64e", "dyld_shared_cache_x86_64"
	for _, fail := range []error{nil, fmt.Errorf("%w: busy", utils.ErrMountCleanup)} {
		mounts := &fakeMounts{fail: fail, folders: map[string]string{
			systemDMG:  mountFolder(t, map[string]string{macCaches + arm: "arm"}),
			rosettaDMG: mountFolder(t, map[string]string{macCaches + x86: "x"}),
		}}
		ipsw := useVolumes(t, fakeVolumes{
			systemDMG: {fail: errNeedsMount}, rosettaDMG: {fail: errNeedsMount},
		})
		opts := LocalDscOptions{Output: t.TempDir(), Arches: []string{"arm64e", "x86_64"}}
		blocked := filepath.Join(opts.Output, x86, "full")
		if err := os.MkdirAll(blocked, 0o750); err != nil {
			t.Fatal(err)
		}
		out, err := mounts.extractor().extract(t.Context(), localMac(), ipsw, opts)
		if err == nil || !slices.Equal(relPaths(t, opts.Output, out), []string{arm}) {
			t.Fatalf("extracted %v, %v, want %s and an error", out, err, arm)
		}
		if mounts.unmounted != 2 {
			t.Errorf("unmounted %d of 2", mounts.unmounted)
		}
		if fail == nil {
			wantNoUnpacked(t)
		} else {
			wantKeptImages(t, err, 2)
		}
	}
}

// wantKeptImages checks that a failed unmount is reported and leaves the image.
func wantKeptImages(t *testing.T, err error, count int) {
	t.Helper()
	kept, globErr := filepath.Glob(filepath.Join(os.TempDir(), "ipsw_*", "*.dmg"))
	if !errors.Is(err, utils.ErrMountCleanup) || len(kept) != count {
		t.Errorf("mounted images left: %v, %v; error %v", kept, globErr, err)
	}
}

// TestMountNotAfterOpening lets the image be found and then calls it
// unsupported, which is too late for a mount.
func TestMountNotAfterOpening(t *testing.T) {
	if explore.ImageHandles(8) == 1 {
		t.Skip("one handle has nothing more to open")
	}
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {
		files: map[string]fakeFile{phoneCache: {ReaderAt: pattern{}, size: 8 * dscRangeSize}},
		fail:  errNeedsMount, sound: 1,
	}})
	opts := LocalDscOptions{Output: t.TempDir()}
	_, err := extractLocal(t.Context(), localPhone(), ipsw, opts, neverPick)
	if !errors.Is(err, explore.ErrUnsupportedImage) {
		t.Fatalf("extracted with %v", err)
	}
}

// TestExtractLocalCanceled cancels the request itself at each stage.
func TestExtractLocalCanceled(t *testing.T) {
	unsupported := func() fakeVolumes { return fakeVolumes{systemDMG: {fail: errNeedsMount}} }
	extract := func(
		t *testing.T, ctx context.Context, x dscExtractor, volumes fakeVolumes, mac bool,
	) {
		t.Helper()
		i := localPhone()
		if mac {
			i = localMac()
		}
		ipsw := useVolumes(t, volumes)
		opts := LocalDscOptions{Output: filepath.Join(t.TempDir(), "output")}
		out, err := x.extract(ctx, i, ipsw, opts)
		if !errors.Is(err, context.Canceled) || len(out) != 0 {
			t.Fatalf("extracted %v, %v", out, err)
		}
		if _, err := os.Stat(opts.Output); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("created the output folder: %v", err)
		}
		wantNoUnpacked(t)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	t.Run("before discovery", func(t *testing.T) {
		picker := func([]dscCandidate) ([]dscCandidate, error) {
			t.Error("asked for a selection")
			return nil, nil
		}
		extract(t, canceled, dscExtractor{pick: picker, mount: noMount}, localMacVolumes(), true)
	})
	t.Run("before a mount", func(t *testing.T) {
		mounts := &fakeMounts{}
		extract(t, canceled, mounts.extractor(), unsupported(), false)
		if len(mounts.mounted) != 0 {
			t.Error("mounted")
		}
	})
	t.Run("in the picker", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		picker := func([]dscCandidate) ([]dscCandidate, error) {
			cancel()
			return nil, nil
		}
		extract(t, ctx, dscExtractor{pick: picker, mount: noMount}, localMacVolumes(), true)
	})
	t.Run("while mounting", func(t *testing.T) {
		skipWithoutMounts(t)
		ctx, cancel := context.WithCancel(t.Context())
		mounts := &fakeMounts{onMount: cancel, folders: map[string]string{
			systemDMG: mountFolder(t, map[string]string{phoneCache: "mounted"}),
		}}
		extract(t, ctx, mounts.extractor(), unsupported(), false)
		if mounts.unmounted != 1 {
			t.Error("not unmounted")
		}
	})
}

// TestSelectDscsCanceled cancels before and during the search of an image.
func TestSelectDscsCanceled(t *testing.T) {
	x := dscExtractor{mount: noMount, pick: func([]dscCandidate) ([]dscCandidate, error) {
		t.Error("asked for a selection")
		return nil, nil
	}}
	for _, listed := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		image := &cancelingImage{cancel: cancel}
		if !listed {
			cancel()
		}
		images := []*dscImage{{first: image}}
		_, err := x.selectDscs(ctx, localMac(), images, LocalDscOptions{})
		if !errors.Is(err, context.Canceled) || image.listed != listed {
			t.Errorf("selected with %v, listed %t, want %t", err, image.listed, listed)
		}
	}
}

// cancelingImage has one cache, and cancels when it is listed.
type cancelingImage struct {
	explore.Image
	cancel context.CancelFunc
	listed bool
}

func (m *cancelingImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	m.cancel()
	m.listed = true
	path := []string{"System", "Library", "dyld", "dyld_shared_cache_arm64e"}
	entry := explore.ImageEntry{ID: id + 1, Name: path[id], Kind: explore.Folder}
	if id == 3 {
		entry.Kind = explore.File
	}
	return []explore.ImageEntry{entry}, nil
}

func (m *cancelingImage) Stat(uint64) (explore.ImageInfo, error) {
	return explore.ImageInfo{Mode: 0o644}, nil
}
