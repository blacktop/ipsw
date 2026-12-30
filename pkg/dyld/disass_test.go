package dyld

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/pkg/disass"
)

func TestJumpSymbolNameDoesNotDoublePrefix(t *testing.T) {
	t.Parallel()

	if got := jumpSymbolName("j__objc_msgSend"); got != "j__objc_msgSend" {
		t.Fatalf("jumpSymbolName double-prefixed: %q", got)
	}
	if got := jumpSymbolName("__stub_helper._objc_msgSend"); got != "j__objc_msgSend" {
		t.Fatalf("jumpSymbolName helper result=%q", got)
	}
}

func TestResolveStubSymbolUsesCachedIslandStubs(t *testing.T) {
	t.Parallel()

	f := &File{
		AddressToSymbol: NewA2STable(16),
		islandStubs: map[uint64]uint64{
			0x1000: 0x2000,
		},
	}
	f.AddressToSymbol.Set(0x2000, "_target")

	got, ok := (DyldDisass{f: f}).resolveStubSymbol(0x1000)
	if !ok {
		t.Fatal("resolveStubSymbol did not resolve cached island stub")
	}
	if got != "j__target" {
		t.Fatalf("resolveStubSymbol=%q, want j__target", got)
	}
}

func TestIsFunctionStart(t *testing.T) {
	t.Parallel()

	// function starts at +0x100, +0x110 and +0x118 of the image, as deltas
	starts := []byte{0x80, 0x02, 0x10, 0x08, 0}
	image := objcSectionImage(t, "/usr/lib/libSynthetic.dylib", "__text", starts, 0x40)
	image.m.Loads = append(image.m.Loads, &macho.FunctionStarts{
		Offset: 0x100, Size: uint32(len(starts))})
	f := &File{AddressToSymbol: NewA2STable(0), Images: []*CacheImage{image}}
	f.AddressToSymbol.Set(0x100000110, "__ZN4Fake4initEv")
	f.AddressToSymbol.Set(0x100000114, "_inside")

	for _, tt := range []struct {
		addr     uint64
		demangle bool
		start    bool
		name     string
	}{
		{addr: 0x100000100, start: true, name: "sub_100000100"},
		{addr: 0x100000110, start: true, name: "__ZN4Fake4initEv"},
		{addr: 0x100000110, demangle: true, start: true, name: "Fake::init()"},
		{addr: 0x100000114},
		{addr: 0x100000118, start: true, name: "sub_100000118"},
		{addr: 0x1000000ff},
		{addr: 0x100000200},
	} {
		d := NewDyldDisass(f, &disass.Config{Image: "libSynthetic.dylib", Demangle: tt.demangle})
		if start, name := d.IsFunctionStart(tt.addr); start != tt.start || name != tt.name {
			t.Errorf("IsFunctionStart(%#x) = %t, %q; want %t, %q",
				tt.addr, start, name, tt.start, tt.name)
		}
	}

	missing := NewDyldDisass(f, &disass.Config{Image: "libMissing.dylib"})
	start, msg := missing.IsFunctionStart(0x100000100)
	if start || !strings.Contains(msg, "libMissing") {
		t.Errorf("IsFunctionStart() in a missing image = %t, %q; want an error message", start, msg)
	}
}

func TestTriageIgnoresTrailingBytes(t *testing.T) {
	t.Parallel()

	const base = uint64(0x180000000)
	data := []byte{
		0x1f, 0x20, 0x03, 0xd5, // nop
		0x00, 0x00, 0x00, 0x14, // b . (a repeated word would add a target)
		0xaa, 0xbb,
	}
	d := NewDyldDisass(nil, &disass.Config{Data: data, StartAddress: base, Quiet: true})
	if err := d.Triage(); err != nil {
		t.Fatal(err)
	}
	if want := map[uint64]uint64{base + 4: base + 4}; !maps.Equal(d.tr.Addresses, want) {
		t.Errorf("triaged addresses = %#v, want %#v", d.tr.Addresses, want)
	}
}

func TestIsBranchLocationMatchesFullScan(t *testing.T) {
	t.Parallel()

	d := DyldDisass{tr: &disass.Triage{
		Addresses: map[uint64]uint64{0x10: 0x40, 0x14: 0x40, 0x18: 0x9000, 0x1c: 0x20, 0x24: 0x40},
		// 0x24 refers to 0x40 from another function, so it is not listed there
		Locations: map[uint64][]uint64{0x40: {0x10, 0x14}, 0x20: {0x1c}},
	}, branchLocs: map[uint64]uint64{0x10: 0x40, 0x14: 0x40, 0x1c: 0x20}}
	for addr := uint64(0); addr <= 0x44; addr += 4 {
		var want uint64
		for loc, addrs := range d.tr.Locations {
			if slices.Contains(addrs, addr) {
				want = loc
			}
		}
		if ok, loc := d.IsBranchLocation(addr); ok != (want != 0) || loc != want {
			t.Errorf("IsBranchLocation(%#x) = %t, %#x; want %#x", addr, ok, loc, want)
		}
	}
}

// TestTriageRecordsLocalBranchLocations triages three branches inside a function
// and one into the next function.
func TestTriageRecordsLocalBranchLocations(t *testing.T) {
	t.Parallel()

	const fn = uint64(0x100000100)
	payload := make([]byte, 0x40)
	copy(payload, []byte{0x80, 0x02, 0x10, 0}) // functions at +0x100 and +0x110
	image := objcSectionImage(t, "/usr/lib/libSynthetic.dylib", "__text", payload, 0x40)
	image.pm = image.m
	image.m.Loads = append(image.m.Loads, &macho.FunctionStarts{Offset: 0x100, Size: 4})
	d := NewDyldDisass(&File{Images: []*CacheImage{image}}, &disass.Config{
		StartAddress: fn,
		Data: []byte{
			0x02, 0x00, 0x00, 0x14, // b +0x8
			0x01, 0x00, 0x00, 0x14, // b +0x4
			0xfe, 0xff, 0xff, 0x17, // b -0x8
			0x02, 0x00, 0x00, 0x14, // b +0x8, into the next function
		},
	})
	if err := d.Triage(); err != nil {
		t.Fatal(err)
	}
	got := make(map[uint64]uint64)
	for addr := fn; addr <= fn+0x14; addr += 4 {
		if ok, loc := d.IsBranchLocation(addr); ok {
			got[addr] = loc
		}
	}
	want := map[uint64]uint64{fn: fn + 8, fn + 4: fn + 8, fn + 8: fn}
	if !maps.Equal(got, want) {
		t.Errorf("branch locations = %#x, want %#x", got, want)
	}
	clear(d.tr.Locations) // the lookup must not search the per-target source lists
	if ok, loc := d.IsBranchLocation(fn + 4); !ok || loc != fn+8 {
		t.Errorf("IsBranchLocation(%#x) without source lists = %t, %#x", fn+4, ok, loc)
	}
}
