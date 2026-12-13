package tui

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/magic"
)

// level is one folder on the path from the target's root to where the user is.
type level struct {
	dir     explore.Dir
	name    string
	format  string // set when this folder is the root of an opened archive
	entries []explore.Entry
	rows    []int // indexes into entries that pass the filter
	cursor  int
	top     int
	loaded  bool
	kids    map[string]*level // listed folders below this one, by entry name
}

func (l *level) selected() (explore.Entry, bool) {
	if l.cursor < 0 || l.cursor >= len(l.rows) {
		return explore.Entry{}, false
	}
	return l.entries[l.rows[l.cursor]], true
}

// filter keeps the rows whose name contains query. The selected entry stays
// selected while it still matches; otherwise the first match is.
func (l *level) filter(query string) {
	selected := -1
	if l.cursor < len(l.rows) {
		selected = l.rows[l.cursor]
	}
	query = strings.ToLower(query)
	l.rows = l.rows[:0]
	l.cursor = 0
	for i, e := range l.entries {
		if query == "" || strings.Contains(strings.ToLower(e.Name), query) {
			if i == selected {
				l.cursor = len(l.rows)
			}
			l.rows = append(l.rows, i)
		}
	}
}

// scroll keeps the cursor inside a window of height rows.
func (l *level) scroll(height int) {
	if l.cursor < l.top {
		l.top = l.cursor
	}
	if height > 0 && l.cursor >= l.top+height {
		l.top = l.cursor - height + 1
	}
}

// preview is what the right pane shows for the selected entry.
type preview struct {
	entry   explore.Entry
	kind    string   // what the content is, in a few words
	lines   []string // text content, or the names inside a folder
	spans   [][]span // lines split for syntax colouring; nil when plain
	data    []byte   // content shown as a hex dump
	macho   bool     // the file is a Mach-O, which enter reports on
	note    string   // shown in place of content
	scroll  int
	pending bool
}

type (
	listedMsg struct {
		level   *level
		entries []explore.Entry
		err     error
	}
	enteredMsg struct {
		from    *level
		entry   explore.Entry
		entered explore.Entered
		err     error
	}
	previewDueMsg struct{ gen int }
	previewMsg    struct {
		gen     int
		preview preview
	}
	extractedMsg struct {
		name  string
		files int
		err   error
	}
	remoteMsg struct {
		requests, fetched, total int64
	}
	frameMsg struct{}
	toastMsg struct{ id int }
)

const (
	previewDelay = 90 * time.Millisecond
	previewBytes = 16 << 10
	frameRate    = time.Second / 60
	doubleClick  = 400 * time.Millisecond
)

// Explorer is the file browser behind `ipsw explore`.
type Explorer struct {
	session *explore.Session
	output  string

	stack  []*level
	width  int
	height int
	styles exploreStyles

	spin     spinner.Model
	spinning bool   // a spinner tick is on its way
	busy     string // what is loading; empty when idle
	frame    int
	slide    float64 // cells the list is still shifted by after entering or leaving a folder
	preview  preview
	report   *report // shown over the panes when not nil
	gen      int

	filter textinput.Model
	help   bool

	toast     string
	toastBad  bool
	toastID   int
	hover     zone
	lastClick time.Time
	comp      *lipgloss.Compositor

	remote     remoteMsg
	extracting bool
	extracted  atomic.Int64
	extractSum int64
}

// NewExplorer browses session. Extracted files go below output.
func NewExplorer(session *explore.Session, output string) *Explorer {
	filter := textinput.New()
	filter.Prompt = "/ "
	filter.Placeholder = "filter"
	m := &Explorer{
		session:  session,
		output:   output,
		styles:   newExploreStyles(true),
		spin:     spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		spinning: true,
		filter:   filter,
		busy:     "Opening",
	}
	m.stack = []*level{{dir: session.Root, name: session.Name, format: session.Format}}
	return m
}

func (m *Explorer) current() *level { return m.stack[len(m.stack)-1] }

// treePath is where the user is, as a path inside the target.
func (m *Explorer) treePath(e explore.Entry) string {
	parts := make([]string, 0, len(m.stack)+1)
	for _, l := range m.stack {
		parts = append(parts, l.name)
	}
	return path.Join(append(parts, e.Name)...)
}

func (m *Explorer) Init() tea.Cmd {
	return tea.Batch(m.list(m.current()), m.spin.Tick, tea.RequestBackgroundColor, m.pollRemote())
}

func (m *Explorer) list(l *level) tea.Cmd {
	session := m.session
	return func() tea.Msg {
		entries, err := session.List(l.dir)
		return listedMsg{level: l, entries: entries, err: err}
	}
}

// enter opens e below the current folder. A folder already listed in this
// run is shown again as it was left, without reopening it.
func (m *Explorer) enter(e explore.Entry) tea.Cmd {
	session, from := m.session, m.current()
	if kid, ok := from.kids[e.Name]; ok {
		return m.push(kid)
	}
	m.busy = "Opening " + e.Name
	return func() tea.Msg {
		entered, err := session.Enter(from.dir, e)
		return enteredMsg{from: from, entry: e, entered: entered, err: err}
	}
}

func (m *Explorer) pollRemote() tea.Cmd {
	session := m.session
	return tea.Tick(400*time.Millisecond, func(time.Time) tea.Msg {
		requests, fetched, total, ok := session.Remote()
		if !ok {
			return nil
		}
		return remoteMsg{requests: requests, fetched: fetched, total: total}
	})
}

// selectionChanged schedules a preview of the selected entry once the cursor
// has rested on it.
func (m *Explorer) selectionChanged() tea.Cmd {
	m.gen++
	gen := m.gen
	entry, _ := m.current().selected()
	m.preview = preview{entry: entry, pending: true}
	return tea.Tick(previewDelay, func(time.Time) tea.Msg { return previewDueMsg{gen: gen} })
}

// loadPreview reads the selected entry. force reads a file even where reading
// is slow.
func (m *Explorer) loadPreview(force bool) tea.Cmd {
	l := m.current()
	entry, ok := l.selected()
	if !ok {
		m.preview = preview{}
		return nil
	}
	session, gen := m.session, m.gen
	return func() tea.Msg {
		return previewMsg{gen: gen, preview: buildPreview(session, l.dir, entry, force)}
	}
}

func buildPreview(session *explore.Session, dir explore.Dir, entry explore.Entry, force bool) preview {
	p := preview{entry: entry}
	if stat, err := session.Stat(dir, entry); err == nil {
		p.entry = stat
	}
	switch entry.Kind {
	case explore.Link:
		p.kind = "link"
	case explore.Folder:
		p.kind = "folder"
		entered, err := session.Enter(dir, entry)
		if err != nil {
			p.note = err.Error()
			return p
		}
		entries, err := session.List(entered.Dir)
		if err != nil {
			p.note = err.Error()
			return p
		}
		p.kind = "folder · " + plural(int64(len(entries)), "item")
		for _, e := range entries {
			p.lines = append(p.lines, entryIcon(e)+" "+e.Name)
		}
	case explore.File:
		if session.SlowOpen(dir) && !force {
			p.kind = "file"
			p.note = "Press space to read this file. It is unpacked from the payload first."
			return p
		}
		head, size, err := session.Head(dir, entry, previewBytes)
		if err != nil {
			p.kind = "file"
			p.note = err.Error()
			return p
		}
		p.entry.Size = size
		p.kind, p.lines, p.data = describe(head, int64(len(head)) == size)
		p.macho, _ = magic.IsMachOData(head)
		if p.lines != nil {
			p.spans = highlight(entry.Name, p.lines)
		}
	}
	return p
}

// describe names a file's content from its first bytes, and returns them as
// text lines or, for binary content, as data for a hex dump. complete says
// head is the whole file.
func describe(head []byte, complete bool) (kind string, lines []string, data []byte) {
	magics := []struct{ magic, kind string }{
		{"\xcf\xfa\xed\xfe", "Mach-O 64-bit"}, {"\xca\xfe\xba\xbe", "Mach-O universal"}, {"\xca\xfe\xba\xbf", "Mach-O universal"},
		{"bplist00", "binary property list"}, {"<?xml", "XML"}, {"PK\x03\x04", "ZIP archive"},
		{"AEA1", "AEA encrypted archive"}, {"xar!", "installer package"}, {"pbz", "compressed payload"},
		{"YAA1", "Apple Archive"}, {"AA01", "Apple Archive"}, {"IMG4", "Image4"}, {"dyld_v1", "dyld shared cache"},
		{"\x89PNG", "PNG image"}, {"BOMStore", "bill of materials"}, {"#!", "script"},
	}
	kind = "data"
	for _, m := range magics {
		if strings.HasPrefix(string(head), m.magic) {
			kind = m.kind
			break
		}
	}
	if len(head) > 12 && strings.Contains(string(head[:12]), "IM4P") {
		kind = "Image4 payload"
	}
	if len(head) == 0 {
		return "empty file", nil, nil
	}
	if kind == "binary property list" && complete {
		var value any
		if _, err := plist.Unmarshal(head, &value); err == nil {
			if xml, err := plist.MarshalIndent(value, plist.XMLFormat, "  "); err == nil {
				head = xml
			}
		}
	}
	text := trimPartialRune(head)
	if !utf8.Valid(text) || strings.ContainsRune(string(text), 0) {
		return kind, nil, head
	}
	if kind == "data" {
		kind = "text"
	}
	return kind, strings.Split(strings.NewReplacer("\r", "", "\t", "    ").Replace(string(text)), "\n"), nil
}

// trimPartialRune drops a rune cut in half by the end of the preview window.
func trimPartialRune(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
		if r, size := utf8.DecodeLastRune(b); r != utf8.RuneError || size != 1 {
			break
		}
		b = b[:len(b)-1]
	}
	return b
}

// rows is how many lines the content takes in a pane inner cells wide.
func (p preview) rows(inner int) int {
	if p.data == nil {
		return len(p.lines)
	}
	perRow := hexShapeFor(len(p.data), inner).perRow
	return (len(p.data) + perRow - 1) / perRow
}

func (m *Explorer) extract() tea.Cmd {
	l := m.current()
	entry, ok := l.selected()
	if !ok || m.extracting {
		return nil
	}
	m.extracting, m.extractSum = true, max(entry.Size, 0)
	m.extracted.Store(0)
	m.busy = "Extracting " + entry.Name
	session, output := m.session, m.output
	return func() tea.Msg {
		files, err := session.Extract(l.dir, entry, output, func(n int64) { m.extracted.Add(n) })
		return extractedMsg{name: entry.Name, files: files, err: err}
	}
}

func (m *Explorer) say(text string, bad bool) tea.Cmd {
	m.toast, m.toastBad = text, bad
	m.toastID++
	id := m.toastID
	return tea.Tick(4*time.Second, func(time.Time) tea.Msg { return toastMsg{id: id} })
}

func (m *Explorer) animate(from float64) tea.Cmd {
	m.slide = from
	return tea.Tick(frameRate, func(time.Time) tea.Msg { return frameMsg{} })
}

// animating reports whether the screen shows something that moves.
func (m *Explorer) animating() bool {
	return m.busy != "" || m.preview.pending || !m.current().loaded
}

// Update handles msg, then settles what every message can disturb: which
// rows the lists show, and whether the spinner runs. The spinner ticks only
// while something moves, so an idle explorer does not redraw.
func (m *Explorer) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	cmd := m.update(msg)
	height := m.listHeight()
	m.current().scroll(height)
	if len(m.stack) > 1 {
		m.stack[len(m.stack)-2].scroll(height)
	}
	if m.animating() && !m.spinning {
		m.spinning = true
		cmd = tea.Batch(cmd, m.spin.Tick)
	}
	return m, cmd
}

func (m *Explorer) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.BackgroundColorMsg:
		m.styles = newExploreStyles(msg.IsDark())
		if m.report != nil {
			m.report.lines = nil
		}
	case spinner.TickMsg:
		if !m.animating() {
			m.spinning = false
			return nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		m.frame++
		return cmd
	case frameMsg:
		m.slide *= 0.72
		if m.slide > -0.5 && m.slide < 0.5 {
			m.slide = 0
			return nil
		}
		return tea.Tick(frameRate, func(time.Time) tea.Msg { return frameMsg{} })
	case toastMsg:
		if msg.id == m.toastID {
			m.toast = ""
		}
	case remoteMsg:
		m.remote = msg
		return m.pollRemote()
	case listedMsg:
		return m.listed(msg)
	case enteredMsg:
		return m.entered(msg)
	case previewDueMsg:
		if msg.gen == m.gen {
			return m.loadPreview(false)
		}
	case previewMsg:
		if msg.gen == m.gen {
			m.preview = msg.preview
		}
	case extractedMsg:
		m.extracting, m.busy = false, ""
		if msg.err != nil {
			return m.say(fmt.Sprintf("Failed to extract %s: %v", msg.name, msg.err), true)
		}
		return m.say(fmt.Sprintf("Extracted %s (%s) to %s", msg.name, plural(int64(msg.files), "file"), m.output), false)
	case tea.KeyPressMsg:
		return m.key(msg)
	case tea.MouseMotionMsg:
		m.hover = m.zoneAt(msg.X, msg.Y)
	case tea.MouseWheelMsg:
		return m.wheel(msg)
	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft {
			return m.click(msg.X, msg.Y)
		}
	}
	return nil
}

func (m *Explorer) listed(msg listedMsg) tea.Cmd {
	if msg.level != m.current() {
		return nil
	}
	m.busy = ""
	if msg.err != nil {
		msg.level.loaded = true
		return m.say(fmt.Sprintf("Failed to list %s: %v", msg.level.name, msg.err), true)
	}
	msg.level.entries, msg.level.loaded = msg.entries, true
	msg.level.filter("")
	if len(m.stack) > 1 {
		parent := m.stack[len(m.stack)-2]
		if parent.kids == nil {
			parent.kids = map[string]*level{}
		}
		parent.kids[msg.level.name] = msg.level
	}
	return m.selectionChanged()
}

func (m *Explorer) entered(msg enteredMsg) tea.Cmd {
	if msg.from != m.current() {
		return nil
	}
	m.busy = ""
	switch {
	case errors.Is(msg.err, explore.ErrNotArchive):
		return m.say(msg.entry.Name+" is not an archive or disk image, so there is nothing to open", false)
	case msg.err != nil:
		return m.say(fmt.Sprintf("Failed to open %s: %v", msg.entry.Name, msg.err), true)
	case msg.entered.MachO != nil:
		m.report = newReport(msg.entry.Name, msg.entered)
		return nil
	}
	return m.push(&level{dir: msg.entered.Dir, name: msg.entry.Name, format: msg.entered.Format})
}

// push makes next the current folder, listing it if that has not been done.
func (m *Explorer) push(next *level) tea.Cmd {
	m.stack = append(m.stack, next)
	m.clearFilter()
	m.preview = preview{}
	slide := m.animate(float64(m.listWidth()) / 3)
	if next.loaded {
		return tea.Batch(m.selectionChanged(), slide)
	}
	m.busy = "Reading " + next.name
	return tea.Batch(m.list(next), slide)
}

// clearFilter shows every row of the current folder again.
func (m *Explorer) clearFilter() {
	m.filter.SetValue("")
	m.current().filter("")
}

// open enters the selected folder, or opens the selected file as an archive.
func (m *Explorer) open() tea.Cmd {
	entry, ok := m.current().selected()
	if !ok || m.busy != "" {
		return nil
	}
	if entry.Kind == explore.Link {
		return m.say("Links are not followed", false)
	}
	return m.enter(entry)
}

// back returns to the folder n levels up.
func (m *Explorer) back(n int) tea.Cmd {
	if n <= 0 || len(m.stack) <= n {
		return nil
	}
	m.stack = m.stack[:len(m.stack)-n]
	m.clearFilter()
	m.busy = ""
	return tea.Batch(m.selectionChanged(), m.animate(-float64(m.listWidth())/3))
}

func (m *Explorer) key(msg tea.KeyPressMsg) tea.Cmd {
	if m.filter.Focused() {
		return m.filterKey(msg)
	}
	if m.report != nil {
		return m.reportKey(msg)
	}
	l, page := m.current(), m.listHeight()
	switch msg.String() {
	case "q", "ctrl+c":
		return tea.Quit
	case "?":
		m.help = !m.help
	case "esc":
		if m.help {
			m.help = false
			return nil
		}
		if m.filter.Value() != "" {
			m.clearFilter()
			return m.selectionChanged()
		}
		return m.back(1)
	case "up", "k":
		return m.moveBy(-1)
	case "down", "j":
		return m.moveBy(1)
	case "pgup", "ctrl+u":
		return m.moveBy(-page)
	case "pgdown", "ctrl+d":
		return m.moveBy(page)
	case "home", "g":
		return m.moveBy(-len(l.rows))
	case "end", "G":
		return m.moveBy(len(l.rows))
	case "enter", "right", "l":
		return m.open()
	case "left", "h", "backspace":
		return m.back(1)
	case "space":
		m.preview.pending = true
		return m.loadPreview(true)
	case "J", "shift+down":
		m.scrollPreview(3)
	case "K", "shift+up":
		m.scrollPreview(-3)
	case "/":
		return m.filter.Focus()
	case "x":
		return m.extract()
	case "y":
		if entry, ok := l.selected(); ok {
			return tea.Batch(tea.SetClipboard(m.treePath(entry)), m.say("Copied the path", false))
		}
	}
	return nil
}

// reportKey handles a key while a report covers the panes.
func (m *Explorer) reportKey(msg tea.KeyPressMsg) tea.Cmd {
	page := m.reportRoom()
	switch msg.String() {
	case "q", "ctrl+c":
		return tea.Quit
	case "?":
		m.help = !m.help
	case "esc", "left", "h", "backspace", "enter":
		if m.help {
			m.help = false
			return nil
		}
		m.report = nil
	case "tab":
		m.report.show(m.report.arch + 1)
	case "shift+tab":
		m.report.show(m.report.arch - 1)
	case "up", "k":
		m.scrollReport(-1)
	case "down", "j":
		m.scrollReport(1)
	case "pgup", "ctrl+u":
		m.scrollReport(-page)
	case "pgdown", "ctrl+d", "space":
		m.scrollReport(page)
	case "home", "g":
		m.scrollReport(-1 << 30)
	case "end", "G":
		m.scrollReport(1 << 30)
	}
	return nil
}

func (m *Explorer) scrollReport(delta int) {
	lines := m.report.layout(m.styles, m.width-2)
	m.report.scrollBy(delta, len(lines)-m.reportRoom())
}

func (m *Explorer) filterKey(msg tea.KeyPressMsg) tea.Cmd {
	switch msg.String() {
	case "esc":
		m.filter.SetValue("")
		fallthrough
	case "enter":
		m.filter.Blur()
		m.current().filter(m.filter.Value())
		return m.selectionChanged()
	case "ctrl+c":
		return tea.Quit
	}
	var cmd tea.Cmd
	m.filter, cmd = m.filter.Update(msg)
	m.current().filter(m.filter.Value())
	m.current().cursor = 0
	return tea.Batch(cmd, m.selectionChanged())
}

func (m *Explorer) moveBy(delta int) tea.Cmd {
	l := m.current()
	before := l.cursor
	l.cursor = max(0, min(l.cursor+delta, len(l.rows)-1))
	if l.cursor == before {
		return nil
	}
	return m.selectionChanged()
}

func (m *Explorer) scrollPreview(delta int) {
	_, _, w := m.widths()
	m.preview.scroll = max(0, min(m.preview.scroll+delta, max(0, m.preview.rows(w-2)-1)))
}

func (m *Explorer) wheel(msg tea.MouseWheelMsg) tea.Cmd {
	delta := 3
	if msg.Button == tea.MouseWheelUp {
		delta = -3
	}
	switch m.zoneAt(msg.X, msg.Y).name {
	case zoneReport:
		m.scrollReport(delta)
	case zonePreview:
		m.scrollPreview(delta)
	case zoneList:
		return m.moveBy(delta)
	}
	return nil
}

func (m *Explorer) click(x, y int) tea.Cmd {
	z := m.zoneAt(x, y)
	switch z.name {
	case zoneCrumb:
		m.report = nil
		return m.back(len(m.stack) - 1 - z.index)
	case zoneTab:
		m.report.show(z.index)
	case zoneParent:
		if len(m.stack) < 2 || z.index < 0 {
			return nil
		}
		parent := m.stack[len(m.stack)-2]
		if z.index >= len(parent.rows) {
			return nil
		}
		parent.cursor = z.index
		return m.back(1)
	case zoneList:
		l := m.current()
		if z.index < 0 || z.index >= len(l.rows) {
			return nil
		}
		again := z.index == l.cursor && time.Since(m.lastClick) < doubleClick
		m.lastClick = time.Now()
		if again {
			return m.open()
		}
		if z.index == l.cursor {
			return nil
		}
		l.cursor = z.index
		return m.selectionChanged()
	}
	return nil
}
