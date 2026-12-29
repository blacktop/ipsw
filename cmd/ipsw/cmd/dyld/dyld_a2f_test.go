package dyld

import (
	"errors"
	"slices"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/dyld"
)

func TestLookupFunctionKeepsBoundariesWithoutName(t *testing.T) {
	m := &macho.File{Loads: []macho.Load{
		&macho.Segment{Name: "__TEXT", Addr: 0x1000},
		&macho.FunctionStarts{},
	}}
	// Two synthetic function starts: 0x1020 and 0x1040.
	m.GetFunctions(0x20, 0x20, 0)
	for _, name := range []string{"", "_synthetic"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			fn, err := lookupFunction(m, 0x1028, func(addr uint64) string {
				calls++
				if addr != 0x1020 {
					t.Fatalf("name lookup address = %#x, want function start", addr)
				}
				return name
			})
			want := types.Function{StartAddr: 0x1020, EndAddr: 0x1040, Name: name}
			if err != nil || fn != want || calls != 1 {
				t.Fatalf("lookupFunction() = %#v, %v (%d name calls); want %#v", fn, err, calls, want)
			}
		})
	}
	if _, err := lookupFunction(m, 0x9999, func(uint64) string {
		t.Fatal("attempted naming before establishing a function")
		return ""
	}); err == nil {
		t.Fatal("expected an error for an address outside any function")
	}
}

func TestResolveByImageFollowsCacheOrder(t *testing.T) {
	images := []*dyld.CacheImage{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}}
	ptrs := map[*dyld.CacheImage][]uint64{images[3]: {4}, images[0]: {2, 1}, images[2]: {3}}
	resolve := func(img *dyld.CacheImage, ptrs []uint64) ([]dscFunc, error) {
		var fs []dscFunc
		for _, ptr := range ptrs {
			fs = append(fs, dscFunc{Addr: ptr, Image: img.Name})
		}
		return fs, nil
	}
	want := []dscFunc{
		{Addr: 2, Image: "a"}, {Addr: 1, Image: "a"}, {Addr: 3, Image: "c"}, {Addr: 4, Image: "d"},
	}
	for range 10 {
		got, err := resolveByImage(images, ptrs, resolve)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("resolveByImage() = %v, %v; want %v", got, err, want)
		}
	}
	failed := errors.New("unreadable image")
	if _, err := resolveByImage(images, ptrs, func(*dyld.CacheImage, []uint64) ([]dscFunc, error) {
		return nil, failed
	}); !errors.Is(err, failed) {
		t.Fatalf("resolveByImage() error = %v, want %v", err, failed)
	}
}

func TestFunctionContaining(t *testing.T) {
	funcs := []types.Function{{StartAddr: 0x10, EndAddr: 0x20}, {StartAddr: 0x30, EndAddr: 0x40}}
	for addr, want := range map[uint64]uint64{
		0xf: 0, 0x10: 0x10, 0x1f: 0x10, 0x20: 0, 0x30: 0x30, 0x3f: 0x30, 0x40: 0,
	} {
		fn, ok := functionContaining(funcs, addr)
		if ok != (want != 0) || fn.StartAddr != want {
			t.Errorf("functionContaining(%#x) = %#x, %v; want %#x", addr, fn.StartAddr, ok, want)
		}
	}
	if _, ok := functionContaining(nil, 1); ok {
		t.Error("functionContaining found a function in an empty list")
	}
}
