package macho

import (
	"maps"
	"testing"

	gomacho "github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/pkg/signature"
)

func TestGenerateDiffInfoSymbolMap(t *testing.T) {
	m := newTestMachO()
	m.Symtab = &gomacho.Symtab{Syms: []gomacho.Symbol{
		{Name: "_own", Value: 0x1000},
		{Name: "<redacted>", Value: 0x2000},
		{Name: "", Value: 0x3000},
	}}
	recovered := signature.SymbolMap{0x1000: "guess", 0x2000: "recovered", 0x4000: "other"}
	conf := &DiffConfig{IgnoreLoadCommands: true}

	if info := GenerateContainerDiffInfo(m, conf, recovered); info.SymbolMap != nil {
		t.Errorf("SymbolMap without function starts = %v, want none", info.SymbolMap)
	}

	conf.FuncStarts = true
	want := map[uint64]string{0x1000: "_own", 0x2000: "recovered", 0x4000: "other"}
	if info := GenerateContainerDiffInfo(m, conf, recovered); !maps.Equal(info.SymbolMap, want) {
		t.Errorf("SymbolMap = %v, want %v", info.SymbolMap, want)
	}
	if recovered[0x1000] != "guess" {
		t.Error("the shared symbol map was modified")
	}
	want = map[uint64]string{0x1000: "_own"}
	if info := GenerateDiffInfo(m, conf); !maps.Equal(info.SymbolMap, want) {
		t.Errorf("SymbolMap without a shared map = %v, want %v", info.SymbolMap, want)
	}
}
