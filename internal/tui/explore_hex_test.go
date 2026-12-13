package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestHexLineKeepsItsColumns(t *testing.T) {
	s := newExploreStyles(true)
	data := []byte("IM4P\x00\x00\x00\x01rdsk\xff\x00\x00\x00")
	for _, tc := range []struct {
		name   string
		row    []byte
		perRow int
		want   string
	}{
		{"8 of 8", data[:8], 8, "00000010  49 4d 34 50 00 00 00 01  IM4P...."},
		{"3 of 8", data[:3], 8, "00000010  49 4d 34                 IM4"},
		{"16 of 16", data, 16, "00000010  49 4d 34 50 00 00 00 01  72 64 73 6b ff 00 00 00  IM4P....rdsk...."},
		{"8 of 16", data[:8], 16, "00000010  49 4d 34 50 00 00 00 01                           IM4P...."},
		{"9 of 16", data[:9], 16, "00000010  49 4d 34 50 00 00 00 01  72                       IM4P....r"},
		{"2 of 16", data[:2], 16, "00000010  49 4d                                             IM"},
	} {
		if got := ansi.Strip(s.hexLine(0x10, tc.row, hexShape{tc.perRow, 8})); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestHexLineFadesZeros(t *testing.T) {
	s := newExploreStyles(true)
	line := s.hexLine(0, []byte("\x00\x00A\x01\x00\x00\x00\x00"), hexShape{8, 4})
	for _, want := range []string{
		fg(s.faint).Render("00 00 "), fg(s.text).Render("41 01 "), fg(s.faint).Render("00 00 00 00 "),
		fg(s.faint).Render(".."), fg(s.accent2).Render("A"), fg(s.muted).Render("."), fg(s.faint).Render("...."),
	} {
		if !strings.Contains(line, want) {
			t.Errorf("line %q has no run %q", line, want)
		}
	}
	if s.faint == s.text || s.faint == s.muted {
		t.Error("zeros are drawn in a colour other bytes use")
	}
}

func TestHexShapeFitsThePane(t *testing.T) {
	for _, tc := range []struct {
		size, inner int
		want        hexShape
	}{
		{16 << 10, 120, hexShape{16, 4}}, {16 << 10, 73, hexShape{16, 4}}, {16 << 10, 72, hexShape{8, 4}},
		{16 << 10, 42, hexShape{8, 4}}, {16 << 10, 40, hexShape{8, 4}}, {16 << 10, 39, hexShape{4, 4}},
		{16 << 10, 5, hexShape{4, 4}}, {0, 80, hexShape{16, 4}}, {1 << 16, 80, hexShape{16, 4}},
		{1<<16 + 1, 80, hexShape{16, 6}}, {1 << 30, 44, hexShape{8, 8}}, {1 << 30, 43, hexShape{4, 8}},
	} {
		if got := hexShapeFor(tc.size, tc.inner); got != tc.want {
			t.Errorf("hexShapeFor(%d, %d) = %v, want %v", tc.size, tc.inner, got, tc.want)
		}
	}
	// The width a shape is fitted by is the width its lines have.
	s := newExploreStyles(true)
	for _, shape := range []hexShape{{16, 4}, {8, 4}, {4, 4}, {16, 8}, {8, 6}} {
		line := " " + s.hexLine(0, make([]byte, shape.perRow), shape)
		if w := ansi.StringWidth(line); w != shape.width() {
			t.Errorf("a full line of %v is %d cells wide, want %d", shape, w, shape.width())
		}
	}
}
