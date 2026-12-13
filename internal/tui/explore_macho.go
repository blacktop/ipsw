package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/blacktop/ipsw/internal/explore"
)

// report is a Mach-O file's header and load commands, drawn over the panes.
// A universal file shows one architecture at a time, each under its own tab.
type report struct {
	name   string
	format string // what the file holds, as a crumb shows it: "IM4P › Mach-O"
	arches []explore.MachO
	arch   int   // the architecture shown
	scroll []int // where each architecture is scrolled to

	width int      // the width lines were laid out for
	lines []string // the shown architecture; nil until laid out, and again when it or the colours change
}

func newReport(name string, entered explore.Entered) *report {
	return &report{
		name: name, format: entered.Format, arches: entered.MachO, scroll: make([]int, len(entered.MachO)),
	}
}

// tabbed reports whether the file has architectures to switch between.
func (r *report) tabbed() bool { return len(r.arches) > 1 }

// show switches to the architecture i places along, going round at the ends.
func (r *report) show(i int) {
	n := len(r.arches)
	r.arch, r.lines = ((i%n)+n)%n, nil
}

// layout returns the shown architecture as lines inner cells wide.
func (r *report) layout(s exploreStyles, inner int) []string {
	if r.lines == nil || r.width != inner {
		r.width, r.lines = inner, s.machoLines(r.arches[r.arch], inner)
	}
	return r.lines
}

// scrollBy moves the shown architecture by delta lines, no further than line
// last, the top line of the last screenful.
func (r *report) scrollBy(delta, last int) {
	at := &r.scroll[r.arch]
	*at = max(0, min(*at+delta, last))
}

// machoPage lays a report out for one width.
type machoPage struct {
	s     exploreStyles
	inner int
	lines []string
}

func (p *machoPage) add(line string) { p.lines = append(p.lines, fit(" "+line, p.inner)) }

// title starts a part of the report: a name and a rule to the right edge.
func (p *machoPage) title(name string) {
	p.add("")
	rule := strings.Repeat("─", max(0, p.inner-len(name)-3))
	p.add(fg(p.s.accent).Bold(true).Render(name) + " " + fg(p.s.border).Render(rule))
}

// field draws a label and a value that wraps under itself, not under the
// label. A pane too narrow for both side by side puts the value below.
func (p *machoPage) field(label string, labelWidth int, value string) {
	indent := labelWidth + 2
	room := p.inner - 2 - indent // a cell of margin on each side
	if room < 24 {
		p.add(label)
		indent, label = 2, ""
		room = max(1, p.inner-1-indent)
	}
	for i, line := range strings.Split(lipgloss.Wrap(value, room, ""), "\n") {
		if i == 0 && label != "" {
			p.add(label + strings.Repeat(" ", max(1, indent-lipgloss.Width(label))) + line)
			continue
		}
		p.add(strings.Repeat(" ", indent) + line)
	}
}

// machoLines draws one architecture's header, segments and load commands.
func (s exploreStyles) machoLines(m explore.MachO, inner int) []string {
	p := machoPage{s: s, inner: inner}
	p.header(m)
	p.segments(m)
	p.commands(m)
	return p.lines
}

func (p *machoPage) header(m explore.MachO) {
	fields := [][2]string{
		{"Magic", m.Magic}, {"Type", m.Type}, {"CPU", m.CPU},
		{"Commands", fmt.Sprintf("%d (%d bytes)", len(m.Commands), m.LoadSize)}, {"Flags", m.Flags},
	}
	for _, f := range fields {
		p.field(fg(p.s.muted).Render(f[0]), len("Commands"), fg(p.s.text).Render(printable(f[1])))
	}
}

// machoRow is a segment or one of its sections as table cells: the command's
// number, name, protection, address, size, file offset and flags.
type machoRow struct {
	cells   [7]string
	section bool
}

func hex(v uint64) string { return fmt.Sprintf("%#x", v) }

// segmentRows is the segment commands, each followed by its sections.
func segmentRows(m explore.MachO) []machoRow {
	var rows []machoRow
	for i, command := range m.Commands {
		seg := command.Segment
		if seg == nil {
			continue
		}
		rows = append(rows, machoRow{cells: [7]string{
			fmt.Sprintf("%03d", i), printable(seg.Name), seg.Prot, hex(seg.Addr), hex(seg.MemSize), hex(seg.Offset),
			printable(seg.Flags),
		}})
		for _, sec := range seg.Sections {
			rows = append(rows, machoRow{section: true, cells: [7]string{
				"", "  " + printable(sec.Name), "", hex(sec.Addr), hex(sec.Size), hex(uint64(sec.Offset)),
				printable(sec.Flags),
			}})
		}
	}
	return rows
}

// segments draws the segment commands and their sections as one table. The
// columns are as wide as their widest cell, and the least needed are on the
// right, where a narrow pane cuts them off first.
func (p *machoPage) segments(m explore.MachO) {
	rows := segmentRows(m)
	if len(rows) == 0 {
		return
	}
	s := p.s
	heading := machoRow{cells: [7]string{"#", "segment", "prot", "address", "size", "offset", "flags"}}
	widths := [7]int{}
	for _, row := range append(rows, heading) {
		for i, cell := range row.cells {
			widths[i] = max(widths[i], lipgloss.Width(cell))
		}
	}
	muted := fg(s.muted)
	segment := [7]lipgloss.Style{muted, fg(s.folder).Bold(true), fg(s.accent2), fg(s.archive), fg(s.text), muted, muted}
	section := segment
	section[1] = fg(s.text)
	draw := func(row machoRow, tones [7]lipgloss.Style) {
		var line strings.Builder
		for i, cell := range row.cells {
			line.WriteString(tones[i].Render(cell))
			if i < len(row.cells)-1 {
				line.WriteString(strings.Repeat(" ", widths[i]-lipgloss.Width(cell)+2))
			}
		}
		p.add(line.String())
	}
	p.title("Segments")
	draw(heading, [7]lipgloss.Style{muted, muted, muted, muted, muted, muted, muted})
	for _, row := range rows {
		if row.section {
			draw(row, section)
		} else {
			draw(row, segment)
		}
	}
}

// commands draws every load command that is not a segment: its number, its
// name and what `ipsw macho info` prints for it.
func (p *machoPage) commands(m explore.MachO) {
	nameWidth := 0
	for _, command := range m.Commands {
		if command.Segment == nil {
			nameWidth = max(nameWidth, len(command.Name))
		}
	}
	if nameWidth == 0 {
		return
	}
	p.title("Load commands")
	for i, command := range m.Commands {
		if command.Segment != nil {
			continue
		}
		label := fg(p.s.muted).Render(fmt.Sprintf("%03d", i)) + "  " + fg(p.s.accent).Render(printable(command.Name))
		// A detail of several lines is a list of fields, each indented to
		// line up in a terminal as wide as the longest of them.
		var detail []string
		for _, line := range strings.Split(command.Detail, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				detail = append(detail, p.s.spanLine(machoSpans(line)))
			}
		}
		p.field(label, 5+nameWidth, strings.Join(detail, "\n"))
	}
}

// machoSpans classes the words of a load command's detail: paths, numbers,
// and the labels in front of them.
func machoSpans(detail string) []span {
	var spans []span
	for i, word := range strings.Split(detail, " ") {
		if i > 0 {
			spans = append(spans, span{" ", synText})
		}
		key, value, labelled := strings.Cut(word, "=")
		switch {
		case word == "":
		case strings.HasPrefix(word, "/"), strings.HasPrefix(word, "@"):
			spans = append(spans, span{word, synString})
		case labelled:
			spans = append(spans, span{key + "=", synPunct}, span{value, synNumber})
		case strings.HasSuffix(word, ":"):
			spans = append(spans, span{word, synPunct})
		case numeric(word):
			spans = append(spans, span{word, synNumber})
		default:
			spans = append(spans, span{word, synText})
		}
	}
	return spans
}

// numeric reports whether word is a number, a version or a UUID, with or
// without the brackets and commas around it.
func numeric(word string) bool {
	word = strings.Trim(word, "(),")
	digit := false
	for _, r := range word {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case strings.ContainsRune("abcdefABCDEFxX.-", r):
		default:
			return false
		}
	}
	return digit
}
