package dyld

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

const (
	armCache    = macCaches + "dyld_shared_cache_arm64e"
	x1Cache     = armCache + "_x1"
	driverCache = "/System/DriverKit" + armCache
	x86Cache    = "/System/x86Support" + macCaches + "dyld_shared_cache_x86_64"
)

var errRead = errors.New("fake read error")

// cacheFile is a cache file with the given UUID; with a layout of one subcache
// it needs the member ".01" with UUID 2.
func cacheFile(t *testing.T, id byte, layout syntheticLayout) fakeFile {
	t.Helper()
	return textFile(string(syntheticPrimaryBytes(t, layout, func(h *CacheHeader) {
		h.UUID = types.UUID{id}
	})))
}

// failingAt makes the read that reaches offset at fail.
func failingAt(f fakeFile, at int, err error) fakeFile {
	f.ReaderAt = faultAt{f.ReaderAt, int64(at), func([]byte) (int, error) { return 0, err }}
	return f
}

// headerOnly makes everything after the cache header unreadable.
func headerOnly(f fakeFile) fakeFile { return failingAt(f, binary.Size(CacheHeader{}), errRead) }

// macSystem has four caches; the first has a subcache.
func macSystem(t *testing.T) map[string]fakeFile {
	t.Helper()
	return map[string]fakeFile{
		armCache:         cacheFile(t, 1, layoutOneSubcache),
		armCache + ".01": cacheFile(t, 2, layoutSelfContained),
		x1Cache:          cacheFile(t, 5, layoutSelfContained),
		driverCache:      cacheFile(t, 6, layoutSelfContained),
		x86Cache:         cacheFile(t, 7, layoutSelfContained),
	}
}

func cacheIDs(files []*File) (ids []byte) {
	for _, f := range files {
		ids = append(ids, f.UUID[0])
	}
	return ids
}

func wantClosed(t *testing.T, files []*File) {
	t.Helper()
	for _, f := range files {
		if _, err := f.CodeSignature(f.UUID); !errors.Is(err, os.ErrClosed) {
			t.Errorf("cache %s is still open: %v", f.UUID, err)
		}
	}
}

// TestOpenLocalSelection also checks that nothing but the header is read of the
// caches that are not selected, and that the RosettaOS image stays closed.
func TestOpenLocalSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		missing string // from the image
		opts    OpenLocalOptions
		want    []byte
	}{
		{"generic system cache", "", OpenLocalOptions{}, []byte{1}},
		{"never DriverKit", armCache, OpenLocalOptions{}, []byte{5}},
		{"UUID", "", OpenLocalOptions{UUIDs: []types.UUID{{5}}}, []byte{5}},
		{"UUID over all", "", OpenLocalOptions{UUIDs: []types.UUID{{6}}, All: true}, []byte{6}},
		{"some UUIDs", "", OpenLocalOptions{UUIDs: []types.UUID{{9}, {7}, {1}}}, []byte{1, 7}},
		{"all", "", OpenLocalOptions{All: true}, []byte{6, 1, 5, 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := macSystem(t)
			delete(files, tc.missing)
			hideOthers(files, tc.want)
			ipsw := useVolumes(t, fakeVolumes{
				systemDMG: {files: files}, rosettaDMG: {fail: errors.New("opened RosettaOS")},
			})
			caches, release, err := OpenLocal(t.Context(), localMac(), ipsw, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := cacheIDs(caches); !slices.Equal(got, tc.want) {
				t.Errorf("opened caches %v, want %v", got, tc.want)
			}
			if runtime.GOOS != "windows" {
				testutil.WantNoTempFiles(t)
			}
			wantReleased(t, caches, release)
		})
	}
}

// hideOthers leaves only the header of the caches of macSystem that are not wanted.
func hideOthers(files map[string]fakeFile, wanted []byte) {
	for name, id := range map[string]byte{armCache: 1, x1Cache: 5, driverCache: 6, x86Cache: 7} {
		if f, ok := files[name]; ok && !slices.Contains(wanted, id) {
			files[name] = headerOnly(f)
		}
	}
}

// wantReleased checks that the caches can be read until release, and that
// nothing is left after it.
func wantReleased(t *testing.T, caches []*File, release func() error) {
	t.Helper()
	for _, f := range caches {
		if _, err := f.AllCodeSignatures(); err != nil {
			t.Errorf("cache %s cannot be read: %v", f.UUID, err)
		}
	}
	if err := release(); err != nil {
		t.Error(err)
	}
	wantClosed(t, caches)
	testutil.WantNoTempFiles(t)
}

// TestOpenLocalLinks checks that a link is neither taken for a cache of its own
// nor preferred to one.
func TestOpenLocalLinks(t *testing.T) {
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: map[string]fakeFile{
		iosCaches + "dyld_shared_cache_arm64e": {link: "dyld_shared_cache_arm64"},
		iosCaches + "dyld_shared_cache_arm64":  cacheFile(t, 1, layoutSelfContained),
	}}})
	for _, opts := range []OpenLocalOptions{{}, {All: true}, {UUIDs: []types.UUID{{1}}}} {
		caches, release, err := OpenLocal(t.Context(), localPhone(), ipsw, opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := cacheIDs(caches); !slices.Equal(got, []byte{1}) {
			t.Errorf("%+v: opened caches %v, want 1", opts, got)
		}
		wantReleased(t, caches, release)
	}
}

func TestOpenLocalNoMatch(t *testing.T) {
	wanted := []types.UUID{{9}, {8}}
	onlyMember := map[string]fakeFile{armCache + ".01": cacheFile(t, 2, layoutSelfContained)}
	onlyDriver := map[string]fakeFile{driverCache: cacheFile(t, 6, layoutSelfContained)}
	for _, tc := range []struct {
		name  string
		files map[string]fakeFile
		opts  OpenLocalOptions
		names []string
	}{
		{"no such UUID", macSystem(t), OpenLocalOptions{UUIDs: wanted},
			[]string{fmt.Sprint(wanted), fmt.Sprint([]types.UUID{{6}, {1}, {5}, {7}})}},
		{"no cache for the UUID", nil, OpenLocalOptions{UUIDs: wanted},
			[]string{systemDMG, fmt.Sprint(wanted), "the IPSW has []"}},
		{"no cache", nil, OpenLocalOptions{All: true}, nil},
		{"no main file", onlyMember, OpenLocalOptions{All: true}, nil},
		{"DriverKit only", onlyDriver, OpenLocalOptions{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: tc.files}, rosettaDMG: {}})
			caches, release, err := OpenLocal(t.Context(), localMac(), ipsw, tc.opts)
			if !errors.Is(err, ErrNoDscFound) || caches != nil || release != nil {
				t.Fatalf("opened %v, %v, want %v", caches, err, ErrNoDscFound)
			}
			for _, name := range tc.names {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("error %q does not name %s", err, name)
				}
			}
			testutil.WantNoTempFiles(t)
		})
	}
}

func TestOpenLocalFailures(t *testing.T) {
	const member = armCache + ".01"
	for _, tc := range []struct {
		name  string
		spoil func(files map[string]fakeFile, cancel func())
		opts  OpenLocalOptions
		want  string
	}{
		{"unreadable member", func(files map[string]fakeFile, _ func()) {
			files[member] = failingAt(files[member], 0, errRead)
		}, OpenLocalOptions{}, "failed to extract SystemOS: " + member},
		{"unreadable header", func(files map[string]fakeFile, _ func()) {
			files[x1Cache] = failingAt(files[x1Cache], 0, errRead)
		}, OpenLocalOptions{UUIDs: []types.UUID{{1}}}, "failed to read the UUID of SystemOS: " + x1Cache},
		{"other member", func(files map[string]fakeFile, _ func()) {
			files[member] = files[x1Cache]
		}, OpenLocalOptions{All: true}, "did NOT match expected UUID"},
		{"canceled before", func(_ map[string]fakeFile, cancel func()) { cancel() },
			OpenLocalOptions{}, context.Canceled.Error()},
		{"canceled while copying", func(files map[string]fakeFile, cancel func()) {
			f := files[member]
			f.ReaderAt = faultAt{f.ReaderAt, 0, func(p []byte) (int, error) {
				cancel()
				return len(p), nil
			}}
			files[member] = f
		}, OpenLocalOptions{}, context.Canceled.Error()},
		{"canceled while matching", func(files map[string]fakeFile, cancel func()) {
			f := files[x86Cache]
			header := f.ReaderAt
			f.ReaderAt = faultAt{header, 0, func(p []byte) (int, error) {
				cancel()
				return header.ReadAt(p, 0)
			}}
			files[x86Cache] = f
		}, OpenLocalOptions{UUIDs: []types.UUID{{9}}}, context.Canceled.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			files := macSystem(t)
			tc.spoil(files, cancel)
			ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: files}, rosettaDMG: {}})
			caches, release, err := OpenLocal(ctx, localMac(), ipsw, tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
			if caches != nil || release != nil {
				t.Errorf("returned %v with an error", caches)
			}
			testutil.WantNoTempFiles(t)
		})
	}
}

// TestOpenLocalCanceledMiss checks that a search that was canceled is not taken
// for an image without caches, which callers may answer by going on.
func TestOpenLocalCanceledMiss(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	images := []*dscImage{{first: &cancelingImage{cancel: cancel}}}
	x := dscExtractor{keep: OpenLocalOptions{UUIDs: []types.UUID{{9}}}.keep}
	_, err := x.selectDscs(ctx, localMac(), images, LocalDscOptions{DriverKit: true})
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrNoDscFound) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
}

// TestOpenLocalRemovesFolderLate checks that a folder that cannot be removed
// while its caches are open is left to release.
func TestOpenLocalRemovesFolderLate(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a user that folder permissions apply to")
	}
	files := macSystem(t)
	unread := files[armCache]
	files[armCache] = fakeFile{size: unread.size, ReaderAt: faultAt{
		unread, 0, func(p []byte) (int, error) {
			if err := os.Chmod(os.TempDir(), 0o500); err != nil {
				return 0, err
			}
			return unread.ReadAt(p, 0)
		},
	}}
	ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: files}, rosettaDMG: {}})
	parent := os.TempDir()
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	opts := OpenLocalOptions{UUIDs: []types.UUID{{5}}}
	caches, release, err := OpenLocal(t.Context(), localMac(), ipsw, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	wantReleased(t, caches, release)
}

// TestOpenLocalMounted checks that an image that needs a mount is unmounted
// before OpenLocal returns, with or without an error.
func TestOpenLocalMounted(t *testing.T) {
	skipWithoutMounts(t)
	read := func(f fakeFile) string {
		data, err := io.ReadAll(io.NewSectionReader(f, 0, f.size))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, member := range []byte{2, 8} {
		ipsw := useVolumes(t, fakeVolumes{systemDMG: {fail: errNeedsMount}})
		mounts := &fakeMounts{folders: map[string]string{systemDMG: mountFolder(t, map[string]string{
			phoneCache:         read(cacheFile(t, 1, layoutOneSubcache)),
			phoneCache + ".01": read(cacheFile(t, member, layoutSelfContained)),
		})}}
		var opts OpenLocalOptions
		x := dscExtractor{plan: systemDscPlan, keep: opts.keep, mount: mounts.mount}
		caches, release, err := x.openLocal(t.Context(), localPhone(), ipsw, opts)
		if (err == nil) != (member == 2) {
			t.Errorf("member %d: %v", member, err)
		}
		if len(mounts.mounted) != 1 || mounts.unmounted != 1 {
			t.Errorf("mounted %v, unmounted %d times", mounts.mounted, mounts.unmounted)
		}
		testutil.WantNoTempFiles(t)
		if err == nil {
			wantReleased(t, caches, release)
		}
	}
}

// TestOpenMainCachesClosesOnError covers a cache that fails after another was
// opened, and a cancellation between two or while the only one is opened.
func TestOpenMainCachesClosesOnError(t *testing.T) {
	two := []string{"one", "one.01", "two"}
	for _, tc := range []struct {
		paths []string
		want  error
	}{{two, errRead}, {two, context.Canceled}, {two[:1], context.Canceled}} {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var opened []*File
		open := func(name string) (*File, error) {
			if len(opened) == 1 {
				return nil, errRead
			}
			f, err := NewFile(bytes.NewReader(syntheticPrimaryBytes(t, layoutSelfContained)))
			opened = append(opened, f)
			if tc.want == context.Canceled {
				cancel()
			}
			return f, err
		}
		files, err := openMainCaches(ctx, tc.paths, open)
		if files != nil || !errors.Is(err, tc.want) {
			t.Errorf("%v: opened %v, %v, want %v", tc.paths, files, err, tc.want)
		}
		if len(opened) != 1 {
			t.Fatalf("opened %d caches, want 1", len(opened))
		}
		wantClosed(t, opened)
	}
}

func TestPreferGenericDSC(t *testing.T) {
	at := func(arches ...string) (paths []string) {
		for _, arch := range arches {
			paths = append(paths, filepath.Join("root", "dyld_shared_cache_"+arch))
		}
		return paths
	}
	for _, tc := range []struct {
		dscs []string
		want string
	}{
		{at("arm64", "arm64e_x1", "arm64e"), at("arm64e")[0]},
		{at("arm64e_x1", "arm64"), at("arm64")[0]},
		{at("x86_64h", "x86_64"), at("x86_64h")[0]},
		{nil, ""},
	} {
		if got := PreferGenericDSC(tc.dscs); got != tc.want {
			t.Errorf("PreferGenericDSC(%v) = %q, want %q", tc.dscs, got, tc.want)
		}
	}
}
