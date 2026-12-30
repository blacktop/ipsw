package dsc

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/pkg/dyld"
)

func TestGetStringsKeepsSearchAndOffsetOrder(t *testing.T) {
	f := newTestCache(t, testImage{name: "/usr/lib/a", sections: []testSection{
		cstringSection("zz one zz\x00two qq\x00zz three\x00"),
	}})
	first := uint64(testPageSize + testDataStart)
	got, err := GetStrings(f, "qq", "zz")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		str    string
		offset uint64
	}{{"two qq", first + 10}, {"zz one zz", first}, {"zz three", first + 17}}
	if len(got) != len(want) {
		t.Fatalf("GetStrings() = %+v, want %d strings", got, len(want))
	}
	for i, w := range want {
		if got[i].String != w.str || got[i].Offset != w.offset ||
			got[i].Address != testCacheBase+w.offset || got[i].Image != "a" {
			t.Errorf("GetStrings()[%d] = %+v, want %q at %#x", i, got[i], w.str, w.offset)
		}
	}
}

func TestCacheFileOrder(t *testing.T) {
	main, second, third, other := types.UUID{9}, types.UUID{8}, types.UUID{7}, types.UUID{1}
	f := &dyld.File{UUID: main, SubCacheInfo: []dyld.SubcacheEntry{{UUID: second}, {UUID: third}}}
	found := map[types.UUID][][]uint64{other: nil, third: nil, main: nil, second: nil}
	want := []types.UUID{main, second, third, other}
	if got := cacheFileOrder(f, found); !slices.Equal(got, want) {
		t.Fatalf("cacheFileOrder() = %v, want %v", got, want)
	}
}

func TestGetInfoCodeSignatures(t *testing.T) {
	f := newTestCache(t, testImage{name: "/usr/lib/libNoMeta.dylib"})
	info, err := GetInfo(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := info.CodeSignature[f.UUID.String()]; !ok || len(info.CodeSignature) != 1 {
		t.Fatalf("code signatures = %v; want one for %s", info.CodeSignature, f.UUID)
	}
	if len(info.Dylibs) != 1 || info.Dylibs[0].Name != "/usr/lib/libNoMeta.dylib" ||
		info.Dylibs[0].Version != "" || info.Dylibs[0].UUID == "" {
		t.Fatalf("dylibs = %+v; want single image with empty Version and UUID set", info.Dylibs)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := GetInfo(f); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("GetInfo on a closed cache = %v; want %v", err, os.ErrClosed)
	}
}

var errOpen, errUnmount = errors.New("bad cache"), errors.New("busy")

// fakeMount opens the first good caches and counts how often it is unmounted.
type fakeMount struct {
	t        *testing.T
	good     int
	opened   []*dyld.File
	unmounts int
}

func (m *fakeMount) open(string) (*dyld.File, error) {
	if len(m.opened) == m.good {
		return nil, errOpen
	}
	f := newTestCache(m.t)
	m.opened = append(m.opened, f)
	return f, nil
}

func (m *fakeMount) unmount() error {
	m.unmounts++
	return errUnmount
}

func (m *fakeMount) checkReleased() {
	m.t.Helper()
	if len(m.opened) != m.good || m.unmounts != 1 {
		m.t.Errorf("opened %d caches and unmounted %d times, want %d and once",
			len(m.opened), m.unmounts, m.good)
	}
	for _, f := range m.opened {
		if _, err := GetInfo(f); !errors.Is(err, os.ErrClosed) {
			m.t.Errorf("GetInfo on an opened cache = %v, want %v", err, os.ErrClosed)
		}
	}
}

func TestOpenMountedDSCsCleansUpOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		folder string // of the root, to open the caches in
		caches []string
		good   int
		want   string
	}{
		{name: "list error", folder: "missing", want: "failed to get DSC paths"},
		{name: "no caches", want: "no DSCs found"},
		{name: "second fails", caches: []string{"arm64e", "x86_64"}, good: 1, want: errOpen.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, arch := range tc.caches {
				writeCacheFile(t, root, arch)
			}
			m := &fakeMount{t: t, good: tc.good}
			fs, err := openMountedDSCs(
				filepath.Join(root, tc.folder), false, false, m.open, m.unmount)
			if fs != nil || !errors.Is(err, errUnmount) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, %v; want %q and %q", fs, err, tc.want, errUnmount)
			}
			m.checkReleased()
		})
	}
}

func TestReleaseMountKeepsBorrowedMount(t *testing.T) {
	dmg := filepath.Join(t.TempDir(), "fake.dmg")
	if err := os.WriteFile(dmg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := &mount.Context{MountPoint: t.TempDir(), DmgPath: dmg, AlreadyMounted: true}
	if err := releaseMount(ctx); err != nil {
		t.Errorf("tried to unmount a borrowed mount: %v", err)
	}
	if _, err := os.Stat(dmg); err != nil { // an unmount removes the image as well
		t.Errorf("unmounted a borrowed mount: %v", err)
	}
}

// writeCacheFile writes an empty file where a mounted system has its cache for arch.
func writeCacheFile(t *testing.T, root, arch string) {
	t.Helper()
	dir := filepath.Join(root, "System/Library/dyld")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_"+arch), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}
