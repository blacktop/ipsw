package dsc

import (
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/types"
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
