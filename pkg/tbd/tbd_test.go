package tbd

import (
	"slices"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

func TestPublicSymbolsAreSortedAndUnique(t *testing.T) {
	const external = types.N_SECT | types.N_EXT
	m := &macho.File{Symtab: &macho.Symtab{Syms: []macho.Symbol{
		{Name: "_zebra", Type: external, Value: 0x30},
		{Name: "_apple", Type: external, Value: 0x10},
		{Name: "_zebra", Type: external, Value: 0x40},
		{Name: "<redacted>", Type: external, Value: 0x20},
		{Name: "_undefined", Type: external},
		{Name: "_local", Type: types.N_SECT, Value: 0x50},
		{Name: "_mango", Type: external, Value: 0x60},
	}}}
	want := []string{"_apple", "_mango", "_zebra"}
	if got := publicSymbols(m); !slices.Equal(got, want) {
		t.Fatalf("publicSymbols() = %q, want %q", got, want)
	}
	if got := publicSymbols(&macho.File{}); len(got) != 0 {
		t.Fatalf("publicSymbols() without a symbol table = %q", got)
	}
}
