package cpp

import (
	"testing"

	"github.com/blacktop/go-macho"
)

func TestResolveVtablesPrefersSymbols(t *testing.T) {
	const metaVtable = uint64(0xfffffe0007000100)
	f := newVtableInvariantFixture(t)
	f.owner.Symtab = &macho.Symtab{Syms: []macho.Symbol{
		{Name: "__ZTVN9FakeClass9MetaClassE", Value: metaVtable},
	}}
	classes := []discoveredClass{
		{Name: "FakeClass", MetaVtableAddr: 0xfffffe0007000800,
			VtableAddr: f.vtableAddr, file: f.owner},
		{Name: "FakeClass", VtableAddr: f.vtableAddr, file: f.owner},
		{Name: "FakeOther", MetaVtableAddr: 0xfffffe0007000900,
			VtableAddr: f.vtableAddr, file: f.owner},
		{Name: "FakeUnowned"},
	}
	if err := f.scanner.resolveVtables(classes); err != nil {
		t.Fatal(err)
	}
	for i, want := range []uint64{metaVtable + 16, metaVtable + 16, 0xfffffe0007000900, 0} {
		if got := classes[i].MetaVtableAddr; got != want {
			t.Errorf("class %d: MetaVtableAddr = %#x, want %#x", i, got, want)
		}
	}
}

func TestResolveRenamedMetaVtable(t *testing.T) {
	const metaVtable = uint64(0xfffffe0007000100)
	f := newVtableInvariantFixture(t)
	f.owner.Symtab = &macho.Symtab{Syms: []macho.Symbol{
		{Name: "__ZTVN9FakeClass9MetaClassE", Value: metaVtable},
	}}

	missing := discoveredClass{Name: "FakeClass", file: f.owner}
	f.scanner.resolveRenamedMetaVtable(&missing)
	if missing.MetaVtableAddr != metaVtable+16 {
		t.Errorf("missing MetaVtableAddr = %#x, want %#x", missing.MetaVtableAddr, metaVtable+16)
	}

	// a symbol lookup formats the names to look for, so it always allocates
	known := discoveredClass{Name: "FakeClass", MetaVtableAddr: f.vtableAddr, file: f.owner}
	allocs := testing.AllocsPerRun(10, func() { f.scanner.resolveRenamedMetaVtable(&known) })
	if known.MetaVtableAddr != f.vtableAddr || allocs != 0 {
		t.Errorf("known MetaVtableAddr = %#x after %v allocations, want %#x without a lookup",
			known.MetaVtableAddr, allocs, f.vtableAddr)
	}
}
