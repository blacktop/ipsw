package tui

import (
	"fmt"
	"image/color"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/charmbracelet/x/ansi"
	"github.com/dustin/go-humanize"
)

// Zones are the parts of the screen the mouse acts on. Each is a compositor
// layer whose ID starts with the zone's name.
const (
	zoneCrumb   = "crumb"
	zoneParent  = "parent"
	zoneList    = "list"
	zonePreview = "preview"
	zoneReport  = "report"
	zoneTab     = "tab"
	zoneHelp    = "help"
)

// zone is where the pointer is: a zone name and the crumb or row under it.
// index is -1 when the pointer is on no row.
type zone struct {
	name  string
	index int
}

type exploreStyles struct {
	accent, accent2, folder, archive, text, muted, faint, border, bad, good color.Color
	selected, hovered                                                       color.Color
}

func newExploreStyles(dark bool) exploreStyles {
	pick := lipgloss.LightDark(dark)
	c := func(light, dark string) color.Color { return pick(lipgloss.Color(light), lipgloss.Color(dark)) }
	return exploreStyles{
		accent: c("#6B4FD8", "#B79CFF"), accent2: c("#0F9E8E", "#5EEAD4"),
		folder: c("#1D6FD1", "#7CC4FF"), archive: c("#C2337A", "#FF9CCB"),
		text: c("#1F1F24", "#E6E6EA"), muted: c("#8A8A96", "#7C7C8A"), faint: c("#C6C6D0", "#4A4A58"),
		border: c("#D0D0DA", "#3A3A46"),
		bad:    c("#C81E3A", "#FF6B81"), good: c("#0E8A4A", "#6EE7A0"),
		selected: c("#E3DBFF", "#3A2F6B"), hovered: c("#F0F0F4", "#26262E"),
	}
}

func fg(c color.Color) lipgloss.Style { return lipgloss.NewStyle().Foreground(c) }

// fit makes s exactly w cells wide.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(0, w-ansi.StringWidth(s)))
}

// printable replaces control characters, which a terminal would act on. Names
// and messages built from an archive's content go through it before drawing.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return '·'
		}
		return r
	}, s)
}

func plural(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func entryIcon(e explore.Entry) string {
	switch e.Kind {
	case explore.Folder:
		return "▸"
	case explore.Link:
		return "↗"
	case explore.File:
	}
	if explore.FormatHint(e.Name) != "" {
		return "◆"
	}
	return "·"
}

func (s exploreStyles) entryColor(e explore.Entry) color.Color {
	switch e.Kind {
	case explore.Folder:
		return s.folder
	case explore.Link:
		return s.muted
	case explore.File:
	}
	if explore.FormatHint(e.Name) != "" {
		return s.archive
	}
	return s.text
}

// entrySize is a file's size for display, or "" when it is not known.
func entrySize(e explore.Entry) string {
	if e.Kind != explore.File || e.Size < 0 {
		return ""
	}
	return humanize.Bytes(uint64(e.Size))
}

func (m *Explorer) widths() (parent, list, preview int) {
	switch {
	case m.width >= 110:
		parent, list = m.width*20/100, m.width*36/100
	case m.width >= 70:
		list = m.width * 45 / 100
	default:
		return 0, m.width, 0
	}
	return parent, list, m.width - parent - list
}

func (m *Explorer) bodyHeight() int { return max(3, m.height-2) }
func (m *Explorer) listHeight() int { return m.bodyHeight() - 2 }
func (m *Explorer) listWidth() int  { _, w, _ := m.widths(); return w }

func (m *Explorer) zoneAt(x, y int) zone {
	if m.comp == nil {
		return zone{index: -1}
	}
	hit := m.comp.Hit(x, y)
	if hit.Empty() {
		return zone{index: -1}
	}
	name, arg, _ := strings.Cut(hit.ID(), ":")
	z := zone{name: name, index: -1}
	row := y - hit.Bounds().Min.Y - 1
	onRow := row >= 0 && row < m.listHeight()
	switch {
	case name == zoneCrumb, name == zoneTab:
		z.index, _ = strconv.Atoi(arg)
	case name == zoneList && onRow:
		z.index = m.current().top + row
	case name == zoneParent && onRow && len(m.stack) > 1:
		z.index = m.stack[len(m.stack)-2].top + row
	}
	return z
}

func (m *Explorer) View() tea.View {
	if m.width == 0 || m.height == 0 {
		return tea.NewView("")
	}
	layers := m.header()
	if m.report != nil {
		layers = append(layers, lipgloss.NewLayer(m.reportPane()).ID(zoneReport).Y(1))
		layers = append(layers, m.reportTabs()...)
	} else {
		layers = append(layers, m.panes()...)
	}
	layers = append(layers, lipgloss.NewLayer(m.footer()).Y(m.height-1))
	if m.help {
		box := m.helpBox()
		x, y := (m.width-lipgloss.Width(box))/2, (m.height-lipgloss.Height(box))/2
		layers = append(layers, lipgloss.NewLayer(box).ID(zoneHelp).X(max(0, x)).Y(max(0, y)).Z(10))
	}
	m.comp = lipgloss.NewCompositor(layers...)

	v := tea.NewView(m.comp.Render())
	v.AltScreen = true
	v.MouseMode = tea.MouseModeAllMotion
	v.WindowTitle = "ipsw explore · " + printable(m.treePath(explore.Entry{}))
	switch {
	case m.extracting && m.extractSum > 0:
		v.ProgressBar = tea.NewProgressBar(tea.ProgressBarDefault, int(min(100, m.extracted.Load()*100/m.extractSum)))
	case m.busy != "":
		v.ProgressBar = tea.NewProgressBar(tea.ProgressBarIndeterminate, 0)
	}
	return v
}

// panes is the parent folder, the current folder and the preview, as many of
// them as the width has room for.
func (m *Explorer) panes() []*lipgloss.Layer {
	parentW, listW, previewW := m.widths()
	layers := make([]*lipgloss.Layer, 0, 3)
	if parentW > 0 {
		layers = append(layers, lipgloss.NewLayer(m.parentPane(parentW)).ID(zoneParent).Y(1))
	}
	layers = append(layers, lipgloss.NewLayer(m.listPane(listW)).ID(zoneList).X(parentW).Y(1))
	if previewW > 0 {
		layers = append(layers, lipgloss.NewLayer(m.previewPane(previewW)).ID(zonePreview).X(parentW+listW).Y(1))
	}
	return layers
}

// header is the title, the path as crumbs the mouse can click, and, for a
// remote target, how little of it has been fetched.
func (m *Explorer) header() []*lipgloss.Layer {
	s := m.styles
	title := " ipsw explore "
	blend := lipgloss.Blend1D(len(title), s.accent, s.accent2)
	var chip strings.Builder
	for i, r := range title {
		chip.WriteString(lipgloss.NewStyle().Bold(true).Foreground(blend[i]).Render(string(r)))
	}
	stats := ""
	if m.remote.total > 0 {
		stats = fg(s.accent2).Render("↓ "+humanize.Bytes(uint64(m.remote.fetched))) +
			fg(s.muted).Render(fmt.Sprintf(" of %s · %s ", humanize.Bytes(uint64(m.remote.total)), plural(m.remote.requests, "request")))
	}
	layers := []*lipgloss.Layer{
		lipgloss.NewLayer(strings.Repeat(" ", m.width)),
		lipgloss.NewLayer(chip.String()),
		lipgloss.NewLayer(stats).X(max(0, m.width-lipgloss.Width(stats))),
	}
	fixed := len(layers)
	// Show the crumbs nearest the current folder; drop the far ones if the
	// line is too narrow for all of them.
	room := m.width - len(title) - lipgloss.Width(stats) - 2
	for i := range slices.Backward(m.stack) {
		label := m.crumb(i)
		w := lipgloss.Width(label)
		if w > room {
			layers = append(layers, lipgloss.NewLayer(fg(s.muted).Render(" …")))
			break
		}
		room -= w
		layers = append(layers, lipgloss.NewLayer(label).ID(zoneCrumb+":"+strconv.Itoa(i)).Z(1))
	}
	// The crumbs were measured right to left; lay them out left to right.
	x := len(title)
	for i := len(layers) - 1; i >= fixed; i-- {
		layers[i].X(x)
		x += layers[i].Width()
	}
	return layers
}

// crumb is the header label of the folder at depth i of the path.
func (m *Explorer) crumb(i int) string {
	s, l := m.styles, m.stack[i]
	name := fg(s.text)
	if i == len(m.stack)-1 {
		name = fg(s.accent).Bold(true)
	}
	if m.hover.name == zoneCrumb && m.hover.index == i {
		name = name.Underline(true)
	}
	label := fg(s.muted).Render(" › ") + name.Render(ansi.Truncate(printable(l.name), 36, "…"))
	if l.format != "" {
		label += fg(s.archive).Render(" ⟨" + l.format + "⟩")
	}
	return label
}

// pane draws a titled box w cells wide around lines, which must already be
// w-2 cells wide.
func (m *Explorer) pane(title string, lines []string, w int, active bool) string {
	s := m.styles
	edge := fg(s.border)
	if active {
		edge = fg(s.accent)
	}
	inner := w - 2
	title = ansi.Truncate(printable(title), max(0, inner-4), "…")
	top := edge.Render("╭─ ") + fg(s.muted).Render(title) + edge.Render(" "+strings.Repeat("─", max(0, inner-ansi.StringWidth(title)-3))+"╮")
	var b strings.Builder
	b.WriteString(top + "\n")
	side, blank := edge.Render("│"), strings.Repeat(" ", inner)
	for i := range m.listHeight() {
		line := blank
		if i < len(lines) {
			line = lines[i]
		}
		b.WriteString(side + line + side + "\n")
	}
	b.WriteString(edge.Render("╰" + strings.Repeat("─", inner) + "╯"))
	return b.String()
}

func (m *Explorer) row(e explore.Entry, w int, selected, hovered, dim bool) string {
	s := m.styles
	base := lipgloss.NewStyle()
	switch {
	case selected && !dim:
		base = base.Background(s.selected).Bold(true)
	case selected || hovered:
		base = base.Background(s.hovered)
	}
	name := s.entryColor(e)
	if dim && !selected {
		name = s.muted
	}
	right := entrySize(e)
	nameW := max(1, w-4-len(right))
	label := fit(printable(e.Name), nameW)
	return base.Foreground(name).Render(" "+entryIcon(e)+" "+label) + base.Foreground(s.muted).Render(" "+right)
}

// skeleton is a placeholder row for a folder that is still loading, with a
// highlight that moves across it.
func (m *Explorer) skeleton(i, w int) string {
	s := m.styles
	length := max(4, (w-4)*(40+(i*37)%45)/100)
	at := (m.frame*2 + i*5) % (length + 12)
	var b strings.Builder
	for x := range length {
		if x >= at-3 && x <= at {
			b.WriteString(fg(s.muted).Render("▒"))
			continue
		}
		b.WriteString(fg(s.border).Render("░"))
	}
	return fit("   "+b.String(), w)
}

// rows draws the visible rows of l for the list or the parent zone.
func (m *Explorer) rows(l *level, w int, zoneName string) []string {
	height, dim := m.listHeight(), zoneName == zoneParent
	lines := make([]string, 0, height)
	if !l.loaded {
		for i := range min(height, 9) {
			lines = append(lines, m.skeleton(i, w))
		}
		return lines
	}
	if len(l.rows) == 0 {
		return []string{fit(fg(m.styles.muted).Render("   nothing here"), w)}
	}
	for i := l.top; i < min(len(l.rows), l.top+height); i++ {
		hovered := m.hover.name == zoneName && m.hover.index == i
		lines = append(lines, m.row(l.entries[l.rows[i]], w, i == l.cursor, hovered, dim))
	}
	return lines
}

func (m *Explorer) parentPane(w int) string {
	if len(m.stack) < 2 {
		return m.pane("", nil, w, false)
	}
	parent := m.stack[len(m.stack)-2]
	return m.pane(parent.name, m.rows(parent, w-2, zoneParent), w, false)
}

func (m *Explorer) listPane(w int) string {
	l := m.current()
	inner := w - 2
	lines := m.rows(l, inner, zoneList)
	// Entering a folder slides its rows in from the right; leaving slides
	// them in from the left.
	if shift := int(m.slide); shift != 0 {
		for i, line := range lines {
			if shift > 0 {
				lines[i] = fit(strings.Repeat(" ", shift)+line, inner)
				continue
			}
			lines[i] = fit(ansi.TruncateLeft(line, -shift, ""), inner)
		}
	}
	title := l.name
	if l.loaded {
		title = fmt.Sprintf("%s · %d", l.name, len(l.rows))
	}
	return m.pane(title, lines, w, true)
}

func (m *Explorer) previewPane(w int) string {
	p, inner := m.preview, w-2
	if p.entry.Name == "" {
		return m.pane("", nil, w, false)
	}
	lines := m.previewMeta(inner)
	room, total := m.listHeight()-len(lines), p.rows(inner)
	lines = append(lines, m.previewBody(inner, room)...)
	title := "preview"
	if total > room && room > 0 {
		title = fmt.Sprintf("preview · %d%%", min(100, (p.scroll+room)*100/total))
	}
	return m.pane(title, lines, w, m.hover.name == zonePreview)
}

// reportPane draws the report across the whole width, from its scroll
// position.
func (m *Explorer) reportPane() string {
	r, room, inner := m.report, m.reportRoom(), m.width-2
	lines := r.layout(m.styles, inner)
	r.scrollBy(0, len(lines)-room)
	top := r.scroll[r.arch]
	title := r.name + " · " + r.format
	if len(lines) > room {
		title += fmt.Sprintf(" · %d%%", (top+room)*100/len(lines))
	}
	lines = lines[top:min(len(lines), top+room)]
	if r.tabbed() {
		// The tabs are layers of their own, drawn over the first line.
		rule := fit(" "+fg(m.styles.border).Render(strings.Repeat("─", max(0, inner-2))), inner)
		lines = append([]string{strings.Repeat(" ", inner), rule}, lines...)
	}
	return m.pane(title, lines, m.width, true)
}

// reportRoom is how many lines of a report fit under its tabs.
func (m *Explorer) reportRoom() int {
	if m.report.tabbed() {
		return max(1, m.listHeight()-2)
	}
	return m.listHeight()
}

// reportTabs is one tab for each architecture of a universal file, each a
// layer the mouse can click.
func (m *Explorer) reportTabs() []*lipgloss.Layer {
	s, r := m.styles, m.report
	if !r.tabbed() {
		return nil
	}
	layers := make([]*lipgloss.Layer, 0, len(r.arches))
	x := 2
	for i, arch := range r.arches {
		tab := fg(s.muted)
		if i == r.arch {
			tab = fg(s.accent).Bold(true).Background(s.selected)
		}
		if m.hover.name == zoneTab && m.hover.index == i {
			tab = tab.Underline(true)
		}
		layer := lipgloss.NewLayer(tab.Render(" " + printable(arch.Arch) + " ")).ID(zoneTab + ":" + strconv.Itoa(i))
		layers = append(layers, layer.X(x).Y(2).Z(1))
		x += layer.Width() + 1
	}
	return layers
}

// facts is the line under the name: what the entry is, its size, mode and date.
func (p preview) facts() string {
	entry := p.entry
	facts := []string{p.kind}
	if size := entrySize(entry); size != "" {
		facts = append(facts, size)
	}
	if entry.Mode != 0 {
		mode := entry.Mode.Perm()
		switch entry.Kind {
		case explore.Folder:
			mode |= fs.ModeDir
		case explore.Link:
			mode |= fs.ModeSymlink
		case explore.File:
		}
		facts = append(facts, mode.String())
	}
	if entry.ModTime.Unix() > 0 {
		facts = append(facts, entry.ModTime.Format("2006-01-02 15:04"))
	}
	return strings.Join(facts, " · ")
}

// previewMeta is the lines above the content: the name, what the entry is,
// and why there is no content when there is none.
func (m *Explorer) previewMeta(inner int) []string {
	s, p, entry := m.styles, m.preview, m.preview.entry
	var lines []string
	add := func(line string) { lines = append(lines, fit(" "+line, inner)) }
	add(fg(s.accent).Bold(true).Render(printable(entry.Name)))
	add(fg(s.muted).Render(p.facts()))
	if entry.Link != "" {
		add(fg(s.muted).Render("→ ") + fg(s.text).Render(printable(entry.Link)))
	}
	if format := explore.FormatHint(entry.Name); format != "" && entry.Kind == explore.File {
		add(fg(s.archive).Render("◆ press enter to open this " + format + " as a folder"))
	}
	if p.macho {
		add(fg(s.archive).Render("◆ press enter for its load commands"))
	}
	add(fg(s.border).Render(strings.Repeat("─", max(0, inner-2))))
	switch {
	case p.pending:
		add(m.spin.View() + fg(s.muted).Render(" reading"))
	case p.note != "":
		for line := range strings.SplitSeq(ansi.Wordwrap(printable(p.note), max(8, inner-2), ""), "\n") {
			add(fg(s.muted).Render(line))
		}
	}
	return lines
}

// previewBody draws the room content lines that start at the scroll position.
func (m *Explorer) previewBody(inner, room int) []string {
	s, p := m.styles, m.preview
	last := min(p.rows(inner), p.scroll+room)
	lines := make([]string, 0, max(0, last-p.scroll))
	if p.data != nil {
		shape := hexShapeFor(len(p.data), inner)
		perRow := shape.perRow
		for off := p.scroll * perRow; off < min(len(p.data), last*perRow); off += perRow {
			row := p.data[off:min(off+perRow, len(p.data))]
			lines = append(lines, fit(" "+s.hexLine(off, row, shape), inner))
		}
		return lines
	}
	for i := p.scroll; i < last; i++ {
		var line string
		if i < len(p.spans) {
			line = s.spanLine(p.spans[i])
		} else {
			line = fg(s.text).Render(printable(p.lines[i]))
		}
		lines = append(lines, fit(" "+line, inner))
	}
	return lines
}

func (m *Explorer) footer() string {
	s := m.styles
	hints := fg(s.muted).Render("↑↓ move  ↵ open  ← back  / filter  x extract  y copy path  ? help  q quit ")
	if m.report != nil {
		hints = fg(s.muted).Render("↑↓ scroll  g G top, bottom  ← back  ? help  q quit ")
		if m.report.tabbed() {
			hints = fg(s.muted).Render("↑↓ scroll  ⇥ architecture  ← back  ? help  q quit ")
		}
	}
	var left string
	switch {
	case m.filter.Focused():
		left = " " + m.filter.View()
	case m.busy != "":
		left = " " + fg(s.accent).Render(m.spin.View()) + " " + fg(s.text).Render(printable(m.busy))
		if m.extracting {
			left += fg(s.muted).Render("  " + humanize.Bytes(uint64(m.extracted.Load())))
		}
	case m.toast != "":
		tone := s.good
		if m.toastBad {
			tone = s.bad
		}
		left = " " + fg(tone).Render(printable(m.toast))
	default:
		l := m.current()
		entry, _ := l.selected()
		count := fmt.Sprintf("%d/%d  ", min(l.cursor+1, len(l.rows)), len(l.rows))
		filter := ""
		if m.filter.Value() != "" {
			filter = "  filter: " + m.filter.Value()
		}
		// Keep the end of a long path: it is the part that names the selection.
		where := printable(m.treePath(entry))
		room := max(8, m.width-lipgloss.Width(hints)-len(count)-ansi.StringWidth(filter)-3)
		if over := ansi.StringWidth(where) - room; over > 0 {
			where = ansi.TruncateLeft(where, over+1, "…")
		}
		left = " " + fg(s.muted).Render(count) + fg(s.text).Render(where) + fg(s.accent2).Render(filter)
	}
	if m.width-lipgloss.Width(left) < lipgloss.Width(hints)+2 {
		return fit(left, m.width)
	}
	return fit(left, m.width-lipgloss.Width(hints)) + hints
}

func (m *Explorer) helpBox() string {
	s := m.styles
	rows := [][2]string{
		{"↑ ↓  j k", "move"}, {"↵  →  l", "open a folder, archive or disk image"}, {"←  h  esc", "back"},
		{"↵ on a Mach-O", "show its header and load commands"}, {"tab", "next architecture of a universal Mach-O"},
		{"space", "read a file that is slow to open"}, {"J K", "scroll the preview"}, {"/", "filter this folder"},
		{"x", "extract the selection to " + ansi.Truncate(m.output, 28, "…")}, {"y", "copy the path"}, {"g G", "top, bottom"},
		{"click", "select; double-click to open"}, {"wheel", "scroll the list or the preview"},
		{"click a crumb", "jump back to that folder"}, {"q", "quit"},
	}
	var b strings.Builder
	for _, row := range rows {
		b.WriteString(fg(s.accent).Render(fmt.Sprintf("%-15s", row[0])) + fg(s.text).Render(row[1]) + "\n")
	}
	return lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(s.accent).Padding(1, 2).
		Render(strings.TrimRight(b.String(), "\n"))
}
