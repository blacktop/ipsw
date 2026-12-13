package dyld

import (
	"slices"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

func TestAppendNewSymbols(t *testing.T) {
	m := &macho.File{
		FileTOC: macho.FileTOC{Sections: []*types.Section{
			{SectionHeader: types.SectionHeader{Name: "__text", Seg: "__TEXT", Addr: 0x1000, Size: 0x100}},
			{SectionHeader: types.SectionHeader{Name: "__objc_data", Seg: "__DATA", Addr: 0x4000, Size: 0x50}},
		}},
		Symtab: &macho.Symtab{Syms: []macho.Symbol{
			{Name: "-[Fake exported]", Type: types.N_SECT | types.N_EXT, Sect: 1, Value: 0x1020},
		}},
	}
	locals := []macho.Symbol{
		{Name: "-[Fake local]", Type: types.N_SECT, Sect: 1, Value: 0x1010},
	}

	got := appendNewSymbols(slices.Clone(locals), m, []macho.Symbol{
		{Name: "-[Fake local]", Value: 0x1010},
		{Name: "-[Fake exported]", Value: 0x1020},
		{Name: "-[Fake added]", Value: 0x10ff},
		{Name: "-[Fake added]", Value: 0x10ff},
		{Name: "Fake", Value: 0x4000},
		{Name: "-[Fake past]", Value: 0x1100},
		{Name: "-[Fake elsewhere]", Value: 0x9000},
	})

	want := append(slices.Clone(locals),
		macho.Symbol{Name: "-[Fake added]", Type: types.N_SECT, Sect: 1, Value: 0x10ff},
		macho.Symbol{Name: "Fake", Type: types.N_SECT, Sect: 2, Value: 0x4000},
		macho.Symbol{Name: "-[Fake past]", Type: types.N_ABS, Value: 0x1100},
		macho.Symbol{Name: "-[Fake elsewhere]", Type: types.N_ABS, Value: 0x9000},
	)
	if !slices.Equal(got, want) {
		t.Fatalf("appendNewSymbols() =\n%+v\nwant\n%+v", got, want)
	}
}
