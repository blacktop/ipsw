package dyld

import (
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
	image.m.Loads = append(image.m.Loads, &macho.FunctionStarts{LinkEditData: macho.LinkEditData{
		Offset: 0x100, Size: uint32(len(starts))}})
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
