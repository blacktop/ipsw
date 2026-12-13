package tui

import (
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/charmbracelet/x/ansi"
)

func fakeReport() explore.MachO {
	return explore.MachO{
		Magic: "64-bit MachO", Type: "EXECUTE", CPU: "AARCH64, ARM64e", Flags: "NoUndefs, DyldLink, TwoLevel, PIE",
		LoadSize: 400,
		Commands: []explore.MachOCommand{
			{Name: "LC_SEGMENT_64", Segment: &explore.MachOSegment{
				Name: "__FAKE", Prot: "r-x", Addr: 0x100000000, MemSize: 0x8000, Offset: 0,
				Sections: []explore.MachOSection{
					{Name: "__stuff", Addr: 0x100000700, Size: 0x3c18, Offset: 0x700, Flags: "PureInstructions"},
				},
			}},
			{Name: "LC_UUID", Detail: "00112233-4455-6677-8899-AABBCCDDEEFF"},
			{Name: "LC_LOAD_DYLIB", Detail: "/fake/Library/Frameworks/Pretend.framework/Versions/A/Pretend (1.2.3)"},
			{Name: "LC_DYSYMTAB", Detail: "\n\t   Local Syms: 1 at 0\n\tExternal Syms: 2 at 1"},
			{Name: "LC_FAKE\x1b[31m", Detail: "offset=0x000010000 size=0x590"},
		},
	}
}

// plain is the report's text at one width, with the padding each line is
// filled out with removed.
func plain(t *testing.T, inner int) []string {
	t.Helper()
	lines := newExploreStyles(true).machoLines(fakeReport(), inner)
	for i, line := range lines {
		if w := ansi.StringWidth(line); w != inner {
			t.Errorf("width %d: line %d is %d cells wide: %q", inner, i, w, ansi.Strip(line))
		}
		lines[i] = strings.TrimRight(ansi.Strip(line), " ")
	}
	return lines
}

func TestMachOReportAtAWideWidth(t *testing.T) {
	text := strings.Join(plain(t, 118), "\n")
	for _, want := range []string{
		" Commands  5 (400 bytes)",
		" Flags     NoUndefs, DyldLink, TwoLevel, PIE",
		" #    segment    prot  address      size    offset  flags",
		" 000  __FAKE     r-x   0x100000000  0x8000  0x0",
		"        __stuff        0x100000700  0x3c18  0x700   PureInstructions",
		" 001  LC_UUID        00112233-4455-6677-8899-AABBCCDDEEFF",
		" 004  LC_FAKE·[31m   offset=0x000010000 size=0x590", // a control character from the file is not drawn
		" 002  LC_LOAD_DYLIB  /fake/Library/Frameworks/Pretend.framework/Versions/A/Pretend (1.2.3)",
		" 003  LC_DYSYMTAB    Local Syms: 1 at 0\n                     External Syms: 2 at 1",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report has no %q:\n%s", want, text)
		}
	}
}

// A narrow pane wraps what a load command says and loses none of it.
func TestMachOReportWrapsAtANarrowWidth(t *testing.T) {
	for _, inner := range []int{60, 34, 12} {
		joined := strings.ReplaceAll(strings.Join(plain(t, inner), ""), " ", "")
		for _, want := range []string{
			"/fake/Library/Frameworks/Pretend.framework/Versions/A/Pretend(1.2.3)",
			"00112233-4455-6677-8899-AABBCCDDEEFF", "NoUndefs,DyldLink,TwoLevel,PIE", "LocalSyms:1at0",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("width %d: report lost %q", inner, want)
			}
		}
	}
}

func TestMachOSpans(t *testing.T) {
	got := machoSpans("offset=0x10 /fake/lib (1.2.3) Tool: ld at")
	want := []span{
		{"offset=", synPunct}, {"0x10", synNumber}, {" ", synText}, {"/fake/lib", synString}, {" ", synText},
		{"(1.2.3)", synNumber}, {" ", synText}, {"Tool:", synPunct}, {" ", synText}, {"ld", synText},
		{" ", synText}, {"at", synText},
	}
	if len(got) != len(want) {
		t.Fatalf("spans = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("span %d = %v, want %v", i, got[i], want[i])
		}
	}
}

// A universal file shows one architecture at a time, and each keeps its own
// place when the other is shown.
func TestReportSwitchesArchitectures(t *testing.T) {
	s := newExploreStyles(true)
	first, second := fakeReport(), fakeReport()
	first.Arch, second.Arch = "fake64", "fake64e"
	second.Commands = second.Commands[:2]
	r := newReport("fake", explore.Entered{MachO: []explore.MachO{first, second}})
	if !r.tabbed() || newReport("thin", explore.Entered{MachO: []explore.MachO{first}}).tabbed() {
		t.Fatal("only a file of several architectures has tabs")
	}
	shown := func() string { return ansi.Strip(strings.Join(r.layout(s, 100), "\n")) }

	if text := shown(); !strings.Contains(text, "LC_DYSYMTAB") {
		t.Errorf("first architecture:\n%s", text)
	}
	r.scrollBy(5, 100)
	r.show(r.arch + 1)
	if text := shown(); r.arch != 1 || strings.Contains(text, "LC_DYSYMTAB") || !strings.Contains(text, "LC_UUID") {
		t.Errorf("after one switch, architecture %d:\n%s", r.arch, text)
	}
	if r.scroll[r.arch] != 0 {
		t.Errorf("the second architecture opens scrolled to line %d", r.scroll[r.arch])
	}
	r.show(r.arch + 1)
	if r.arch != 0 || r.scroll[0] != 5 {
		t.Errorf("past the last tab: architecture %d at line %d, want 0 at 5", r.arch, r.scroll[0])
	}
	r.show(r.arch - 1)
	if r.arch != 1 {
		t.Errorf("before the first tab: architecture %d, want 1", r.arch)
	}
	r.scrollBy(1<<30, 7)
	if r.scroll[1] != 7 || r.scroll[0] != 5 {
		t.Errorf("scrolled to lines %d and %d, want 5 and 7", r.scroll[0], r.scroll[1])
	}
}

// A command numbered past 99,999 has a label wider than its column.
func TestMachOFieldWithALabelWiderThanItsColumn(t *testing.T) {
	p := machoPage{s: newExploreStyles(true), inner: 60}
	p.field("100000  LC_UUID", 12, "value")
	if got := strings.TrimSpace(ansi.Strip(strings.Join(p.lines, "\n"))); got != "100000  LC_UUID value" {
		t.Errorf("field = %q", got)
	}
}
