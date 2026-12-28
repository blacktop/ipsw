package macho

import (
	"slices"
	"testing"

	"github.com/blacktop/go-macho/types"
)

type fieldChange struct {
	gate  string // the option that makes the change visible
	apply func(*DiffInfo)
}

var fieldChanges = []fieldChange{
	{"always", func(i *DiffInfo) { i.Imports = []string{"b"} }},
	{"always", func(i *DiffInfo) { i.Sections = []section{{Name: "__TEXT.__text", Size: 8}} }},
	{"always", func(i *DiffInfo) { i.Symbols = []string{"_t"} }},
	{"always", func(i *DiffInfo) { i.Functions = 2 }},
	{"never", func(i *DiffInfo) { i.Symbols = append(slices.Clone(i.Symbols), "_s.2") }},
	{"cstrings", func(i *DiffInfo) { i.CStrings = []string{"d"} }},
	{"funcstarts", func(i *DiffInfo) { i.Starts = []types.Function{{EndAddr: 8}} }},
	{"loadcmds", func(i *DiffInfo) { i.LoadCmdHash = "other" }},
	{"verbose", func(i *DiffInfo) { i.Version = "2" }},
	{"verbose", func(i *DiffInfo) { i.UUID = "v" }},
}

func applyChanges(base DiffInfo, mask int) (DiffInfo, []string) {
	var gates []string
	for bit, c := range fieldChanges {
		if mask&(1<<bit) != 0 {
			c.apply(&base)
			gates = append(gates, c.gate)
		}
	}
	return base, gates
}

func TestEquivalentEveryFieldCombination(t *testing.T) {
	base := DiffInfo{
		Version: "1", UUID: "u", LoadCmdHash: "h", Functions: 1,
		Imports: []string{"a"}, Symbols: []string{"_s.1"}, CStrings: []string{"c"},
		Sections: []section{{Name: "__TEXT.__text", Size: 4}},
		Starts:   []types.Function{{StartAddr: 0, EndAddr: 4}},
	}
	for mask := range 1 << len(fieldChanges) {
		changed, gates := applyChanges(base, mask)
		for options := range 16 {
			conf := &DiffConfig{
				CStrings: options&1 != 0, FuncStarts: options&2 != 0,
				IgnoreLoadCommands: options&4 == 0, Verbose: options&8 != 0,
			}
			enabled := map[string]bool{
				"always": true, "cstrings": conf.CStrings, "funcstarts": conf.FuncStarts,
				"loadcmds": !conf.IgnoreLoadCommands, "verbose": conf.Verbose,
			}
			want := !slices.ContainsFunc(gates, func(g string) bool { return enabled[g] })
			if got := base.Equivalent(changed, conf); got != want {
				t.Fatalf("mask %b options %b: Equivalent = %v, want %v", mask, options, got, want)
			}
		}
	}
}

func TestEquivalentSkipsNameNormalizationOnCheapMismatch(t *testing.T) {
	names := make([]string, 1000)
	for i := range names {
		names[i] = "_name"
	}
	a := DiffInfo{Functions: 1, Symbols: names, CStrings: names}
	b := DiffInfo{Functions: 2, Symbols: names[1:], CStrings: names[1:]}
	conf := &DiffConfig{CStrings: true}
	if allocs := testing.AllocsPerRun(10, func() { a.Equivalent(b, conf) }); allocs != 0 {
		t.Fatalf("Equivalent allocated %v times before reporting a cheap difference", allocs)
	}
}

func TestFormatUpdatedDiffNormalizesEachSideOnce(t *testing.T) {
	before := &DiffInfo{Symbols: []string{"_a", "_b"}, CStrings: []string{"one"}}
	after := &DiffInfo{Symbols: []string{"_a", "_c", "_d"}, CStrings: []string{"two", "six"}}
	var symbols, cstrings int
	counting := diffNormalizers{
		symbol:  func(s string) string { symbols++; return s },
		cstring: func(s string) string { cstrings++; return s },
	}
	conf := &DiffConfig{DiffTool: "go", CStrings: true}
	got, err := formatUpdatedDiff(before, after, conf, counting)
	if err != nil {
		t.Fatal(err)
	}
	if symbols != 5 || cstrings != 3 {
		t.Fatalf("normalized %d symbols and %d C strings, want 5 and 3", symbols, cstrings)
	}
	want, err := FormatUpdatedDiff(before, after, conf)
	if err != nil || got != want {
		t.Fatalf("FormatUpdatedDiff = %q, %v; want %q", want, err, got)
	}
}

func TestFormatUpdatedDiffOutput(t *testing.T) {
	before := &DiffInfo{
		Symbols: []string{"_gone", "_kept.1"}, CStrings: []string{"old"}, Functions: 1,
		Sections: []section{{Name: "__DATA.__const", Size: 8, Hash: "a"}},
		Starts:   []types.Function{{StartAddr: 0x10, EndAddr: 0x14}},
	}
	after := &DiffInfo{
		Symbols: []string{"_kept.2", "_new"}, CStrings: []string{"new"}, Functions: 1,
		Sections: []section{{Name: "__DATA.__const", Size: 8, Hash: "b"}},
		Starts:   []types.Function{{StartAddr: 0x10, EndAddr: 0x18}},
	}
	got, err := FormatUpdatedDiff(before, after,
		&DiffConfig{DiffTool: "go", CStrings: true, FuncStarts: true, Markdown: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "### Sections with Same Size but Changed Content\n\n- `__DATA.__const`\n\n" +
		"```diff\nSymbols:\n+ _new\n- _gone\nFunctions:\n~ sub_10 : 4 -> 8\n" +
		"CStrings:\n+ \"new\"\n- \"old\"\n```\n"
	if got != want {
		t.Fatalf("FormatUpdatedDiff =\n%q\nwant\n%q", got, want)
	}
}
