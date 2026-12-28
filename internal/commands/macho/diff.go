package macho

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"maps"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/signature"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

// hashStreamBufSize is the streaming read size, and also the point at which
// bufio.Scanner refills in the normalized CString hashers.
const hashStreamBufSize = 32 * 1024

// hashStreamPool reuses sha256 hashers and copy buffers across the many
// per-section hashes a single GenerateDiffInfo computes, so section content is
// hashed incrementally instead of slurped whole into a []byte (Section.Data was
// the dominant cold-path allocation: ~71% of alloc-space and most of the
// alloc-count).
var hashStreamPool = sync.Pool{New: func() any {
	return &hashStream{h: sha256.New(), buf: make([]byte, hashStreamBufSize)}
}}

type hashStream struct {
	h   hash.Hash
	buf []byte
}

// streamSHA256 hashes r incrementally and returns the hex digest. ok is false
// when r yields no bytes or errors before any data, matching the previous
// "empty data -> no hash" behavior of the slurp-based hashers.
func streamSHA256(r io.Reader) (string, bool) {
	hs := hashStreamPool.Get().(*hashStream)
	defer hashStreamPool.Put(hs)
	hs.h.Reset()
	n, err := io.CopyBuffer(hs.h, r, hs.buf)
	if err != nil || n == 0 {
		return "", false
	}
	var sum [sha256.Size]byte
	return hex.EncodeToString(hs.h.Sum(sum[:0])), true
}

// xbsBuildUUIDRE matches the per-build XBS job UUID directory. It is
// intentionally NOT anchored: these paths appear both as a whole symbol/string
// value AND embedded mid-string (e.g. inside a libmalloc assertion message:
// `... failed (/Library/Caches/com.apple.xbs/<UUID>/TemporaryDirectory.<TMP>/
// Sources/.../file.c:114)`), and both forms churn every build.
var xbsBuildUUIDRE = regexp.MustCompile(`/Library/Caches/com\.apple\.xbs/[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(/|$)`)

const xbsBuildUUIDPlaceholder = "/Library/Caches/com.apple.xbs/<UUID>"
const xbsBuildUUIDReplacement = xbsBuildUUIDPlaceholder + "${1}"

// xbsTemporaryDirectoryRE matches the mkdtemp-rotated `TemporaryDirectory.<TOK>`
// path component on its own rather than as a suffix of xbsBuildUUIDRE, because
// the two rotate independently and appear in more than one combination:
//
//	/Library/Caches/com.apple.xbs/<UUID>/TemporaryDirectory.<TOK>/Sources/...
//	/AppleInternal/Library/BuildRoots/<ROOT>/Library/Caches/com.apple.xbs/TemporaryDirectory.<TOK>/Sources/...
//
// It is deliberately narrow, because collapsing a token that is NOT a build
// temp dir would make two genuinely different paths compare equal:
//
//   - the XBS prefix is required, so `/tmp/TemporaryDirectory.alpha/x` and a
//     source file named `.../TemporaryDirectory.h` are left alone;
//   - the token is exactly the six characters mkdtemp substitutes for XXXXXX,
//     so a real extension cannot be swallowed;
//   - a trailing `/` or end-of-string is required, so the match covers a whole
//     path component.
//
// It runs after xbsBuildUUIDRE, hence the literal `<UUID>` in the optional
// group.
var xbsTemporaryDirectoryRE = regexp.MustCompile(`(/Library/Caches/com\.apple\.xbs(?:/<UUID>)?)/TemporaryDirectory\.[A-Za-z0-9]{6}(/|$)`)

const xbsTemporaryDirectoryReplacement = "${1}/TemporaryDirectory.<TMP>${2}"

// appleInternalBuildRootRE matches the per-build rotating token in an
// /AppleInternal/Library/BuildRoots/<token>/... path (the meaningful SDK/path
// suffix is kept). Also unanchored, for the same embedded-in-a-longer-string
// reason as xbsBuildUUIDRE.
var appleInternalBuildRootRE = regexp.MustCompile(`/AppleInternal/Library/BuildRoots/[^/\s]+`)

const appleInternalBuildRootPlaceholder = "/AppleInternal/Library/BuildRoots/<BUILDROOT>"

// normalizeBuildPathForDiff collapses every occurrence of the two per-build
// rotating build-root paths Apple embeds in Mach-O strings and object-file
// (debug-map) symbols so a rebuild of identical source does not show as a diff.
func normalizeBuildPathForDiff(value string) string {
	// Every pattern below is rooted at a '/', so a value without one cannot
	// match any of them. The gate matters because this runs over every symbol
	// and every cstring of both sides in DiffInfo.Equivalent: regexp allocates
	// even when it does not match, so three unconditional passes cost ~9
	// allocations per string, and ~99% of strings hold no path at all.
	if !strings.ContainsRune(value, '/') {
		return value
	}
	value = xbsBuildUUIDRE.ReplaceAllString(value, xbsBuildUUIDReplacement)
	value = xbsTemporaryDirectoryRE.ReplaceAllString(value, xbsTemporaryDirectoryReplacement)
	return appleInternalBuildRootRE.ReplaceAllString(value, appleInternalBuildRootPlaceholder)
}

func normalizeCStringForDiff(value string) string {
	return normalizeBuildPathForDiff(value)
}

// compilerBuildTimestampRE matches whole CString forms produced from
// __DATE__, __TIME__, __TIMESTAMP__, and Apple's timezone-bearing equivalent.
// Anchoring is intentional: a timestamp inside a diagnostic or other
// meaningful string must remain reportable.
const (
	compilerMonthPattern   = `(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)`
	compilerWeekdayPattern = `(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)`
	compilerDayPattern     = `(?: [1-9]|[12][0-9]|3[01])`
	compilerTimePattern    = `(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]`
)

var compilerBuildTimestampRE = regexp.MustCompile(
	`^(?:` +
		compilerTimePattern + `|` +
		compilerMonthPattern + ` ` + compilerDayPattern + ` [0-9]{4}(?:(?: |, )?` + compilerTimePattern + `)?|` +
		compilerWeekdayPattern + ` ` + compilerMonthPattern + ` ` + compilerDayPattern + ` ` + compilerTimePattern + `(?: [A-Z]{2,5})? [0-9]{4}` +
		`)$`,
)

const compilerBuildTimestampPlaceholder = "<BUILD_TIMESTAMP>"

func normalizeCStringForDiffIgnoringBuildTimestamp(value string) string {
	if compilerBuildTimestampRE.MatchString(value) {
		return compilerBuildTimestampPlaceholder
	}
	return normalizeCStringForDiff(value)
}

func cstringNormalizer(ignoreBuildTimestamps bool) func(string) string {
	if ignoreBuildTimestamps {
		return normalizeCStringForDiffIgnoringBuildTimestamp
	}
	return normalizeCStringForDiff
}

// normalizeSymbolForDiff collapses build-root path churn and strips the
// trailing generated disambiguator counter so recompiled-but-unchanged local
// symbols cancel in the diff instead of flooding it with renumber noise.
func normalizeSymbolForDiff(value string) string {
	value = normalizeBuildPathForDiff(value)
	if !mayEndInGeneratedCounter(value) {
		return value
	}
	for {
		if strings.HasSuffix(value, ".cold") {
			value = value[:len(value)-len(".cold")]
			continue
		}
		i := len(value)
		for i > 0 && value[i-1] >= '0' && value[i-1] <= '9' {
			i--
		}
		if i == len(value) || i == 0 || value[i-1] != '.' {
			return value
		}
		value = value[:i-1]
	}
}

// mayEndInGeneratedCounter reports whether value can match
// generatedSymbolCounterRE: every match ends in ".cold" or an ASCII digit.
// Most symbols end in neither, and the regexp allocates even when it does not
// match.
func mayEndInGeneratedCounter(value string) bool {
	if value == "" {
		return false
	}
	last := value[len(value)-1]
	return ('0' <= last && last <= '9') || strings.HasSuffix(value, ".cold")
}

type cachedDiffInfo struct {
	Info *DiffInfo
}

func cacheFileForKey(cacheDir, key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(cacheDir, hex.EncodeToString(sum[:])+".gob")
}

// WriteCachedDiffInfo serializes a single DiffInfo to disk under cacheDir,
// keyed by the binary's mount-relative path. Used by the LowMemory paths.
func WriteCachedDiffInfo(cacheDir, key string, info *DiffInfo) error {
	path := cacheFileForKey(cacheDir, key)
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return gob.NewEncoder(f).Encode(&cachedDiffInfo{Info: info})
}

// ReadCachedDiffInfo deserializes a previously cached DiffInfo. Used by
// the LowMemory paths.
func ReadCachedDiffInfo(cacheDir, key string) (*DiffInfo, error) {
	path := cacheFileForKey(cacheDir, key)
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var c cachedDiffInfo
	if err := gob.NewDecoder(f).Decode(&c); err != nil {
		return nil, err
	}
	if c.Info == nil {
		return nil, fmt.Errorf("cached diff info missing for %s", key)
	}
	return c.Info, nil
}

// diffNormalizers rewrite symbols and C strings before they are counted and
// compared.
type diffNormalizers struct {
	symbol  func(string) string
	cstring func(string) string
}

func reportNormalizers(ignoreBuildTimestamps bool) diffNormalizers {
	return diffNormalizers{
		symbol:  normalizeSymbolForDiff,
		cstring: cstringNormalizer(ignoreBuildTimestamps),
	}
}

// reportSets are one side's normalized, sorted and deduplicated names. They are
// computed once per report and never stored on the gob-encoded DiffInfo.
type reportSets struct {
	symbols  []string
	cstrings []string
}

func (i *DiffInfo) reportSets(n diffNormalizers) reportSets {
	return reportSets{
		symbols:  normalizedStringSet(i.Symbols, n.symbol),
		cstrings: normalizedStringSet(i.CStrings, n.cstring),
	}
}

// sortedDifference returns what only after and only before hold. Both must be
// sorted and free of duplicates, as normalizedStringSet returns them.
func sortedDifference(before, after []string) (added, removed []string) {
	i, j := 0, 0
	for i < len(before) && j < len(after) {
		switch order := strings.Compare(before[i], after[j]); {
		case order < 0:
			removed = append(removed, before[i])
			i++
		case order > 0:
			added = append(added, after[j])
			j++
		default:
			i, j = i+1, j+1
		}
	}
	return append(added, after[j:]...), append(removed, before[i:]...)
}

// FormatUpdatedDiff formats a single-file diff in the same style as MachoDiff.Generate.
// Returns an empty string if no printable diff content is produced.
func FormatUpdatedDiff(oldInfo, newInfo *DiffInfo, conf *DiffConfig) (string, error) {
	if oldInfo == nil || newInfo == nil {
		return "", fmt.Errorf("nil diff info")
	}
	return formatUpdatedDiff(oldInfo, newInfo, conf, reportNormalizers(conf.IgnoreBuildTimestamps))
}

func formatUpdatedDiff(
	oldInfo, newInfo *DiffInfo, conf *DiffConfig, n diffNormalizers,
) (string, error) {
	oldSets, newSets := oldInfo.reportSets(n), newInfo.reportSets(n)
	out, err := utils.GitDiff(oldInfo.summary(oldSets)+"\n", newInfo.summary(newSets)+"\n",
		&utils.GitDiffConfig{Color: conf.Color, Tool: conf.DiffTool})
	if err != nil {
		return "", err
	}

	var b strings.Builder
	hasDiffRows := containsAddedOrRemovedRows(out)
	b.WriteString(out)

	sectionChanges := sectionContentChanges(oldInfo, newInfo)
	if !conf.Markdown {
		writeSectionChanges(&b, sectionChanges)
	}

	if writeDetailChanges(&b, oldInfo, newInfo, conf, [2]reportSets{oldSets, newSets}) {
		hasDiffRows = true
	}

	if b.Len() == 0 && len(sectionChanges) == 0 {
		return "", nil
	}
	if !conf.Markdown {
		return b.String(), nil
	}
	return markdownUpdatedDiff(b.String(), sectionChanges, hasDiffRows), nil
}

// writeDetailChanges writes the symbol, function and C string changes and
// reports whether any of them added or removed a row. sets holds the old side,
// then the new one.
func writeDetailChanges(
	b *strings.Builder, oldInfo, newInfo *DiffInfo, conf *DiffConfig, sets [2]reportSets,
) bool {
	changed := writeNameChanges(b, "Symbols:", "%s", sets[0].symbols, sets[1].symbols)
	if conf.FuncStarts {
		rows := functionRows(oldInfo, newInfo)
		changed = containsAddedOrRemovedRows(rows.String()) || changed
		appendFunctionSummary(b, rows)
	}
	if conf.CStrings &&
		writeNameChanges(b, "CStrings:", "%#v", sets[0].cstrings, sets[1].cstrings) {
		changed = true
	}
	return changed
}

func writeSectionChanges(b *strings.Builder, names []string) {
	if len(names) == 0 {
		return
	}
	b.WriteString("Sections with same size but changed content:\n")
	for _, name := range names {
		fmt.Fprintf(b, "- %s\n", name)
	}
}

// writeNameChanges writes the names added to and removed from a normalized set,
// each rendered with verb, and reports whether there were any.
func writeNameChanges(b *strings.Builder, heading, verb string, before, after []string) bool {
	added, removed := sortedDifference(before, after)
	if len(added) == 0 && len(removed) == 0 {
		return false
	}
	b.WriteString(heading + "\n")
	for _, name := range added {
		fmt.Fprintf(b, "+ "+verb+"\n", name)
	}
	for _, name := range removed {
		fmt.Fprintf(b, "- "+verb+"\n", name)
	}
	return true
}

// functionList is one side's functions, named only when a row needs it.
type functionList struct {
	funcs []types.Function
	names map[uint64]string
}

func (l functionList) name(i int) string {
	if name, ok := l.names[l.funcs[i].StartAddr]; ok {
		return name
	}
	return fmt.Sprintf("sub_%x", l.funcs[i].StartAddr)
}

func (l functionList) size(i int) uint64 { return functionSize(l.funcs[i]) }

func (l functionList) from(i int) functionList {
	return functionList{funcs: l.funcs[i:], names: l.names}
}

func functionSize(f types.Function) uint64 { return f.EndAddr - f.StartAddr }

// functionRows lists the functions that changed size. It is empty when the two
// function lists cannot be lined up.
func functionRows(oldInfo, newInfo *DiffInfo) *strings.Builder {
	before := functionList{funcs: oldInfo.Starts, names: oldInfo.SymbolMap}
	after := functionList{funcs: newInfo.Starts, names: newInfo.SymbolMap}
	write := writeShiftedFunctionRows
	if len(before.funcs) == len(after.funcs) {
		write = writePairedFunctionRows
	}
	rows := &strings.Builder{}
	if !write(rows, before, after) {
		rows.Reset()
	}
	return rows
}

func writeResizedRow(rows *strings.Builder, name string, before, after uint64) {
	if before != after {
		fmt.Fprintf(rows, "~ %s : %d -> %d\n", name, before, after)
	}
}

// writePairedFunctionRows compares equally long function lists index by index.
func writePairedFunctionRows(rows *strings.Builder, before, after functionList) bool {
	const maxMismatch = 5
	mismatches := 0
	for i := range before.funcs {
		name, other := before.name(i), after.name(i)
		sz1, sz2 := before.size(i), after.size(i)
		if name != "" && name == other {
			writeResizedRow(rows, name, sz1, sz2)
			mismatches = 0
			continue
		}
		if sz1 == sz2 {
			mismatches = 0
			continue
		}
		fmt.Fprintf(rows, "~ %s -> %s : %d -> %d\n", name, other, sz1, sz2)
		mismatches++
		if mismatches >= maxMismatch && !functionSizesRecover(before.from(i), after.from(i)) {
			return false
		}
	}
	return true
}

// functionSizesRecover reports whether three consecutive sizes agree again
// shortly after the first entry.
func functionSizesRecover(before, after functionList) bool {
	const seekAhead, needed = 6, 3
	if len(before.funcs) <= seekAhead {
		return false
	}
	matches := 0
	for k := 1; k <= seekAhead; k++ {
		if before.size(k) != after.size(k) {
			matches = 0
			continue
		}
		matches++
		if matches >= needed {
			return true
		}
	}
	return false
}

// writeShiftedFunctionRows compares function lists of different lengths.
func writeShiftedFunctionRows(rows *strings.Builder, before, after functionList) bool {
	const noiseLimit = 6
	noise := 0
	for i, j := 0, 0; i < len(before.funcs) && j < len(after.funcs); {
		di, dj, matched := writeShiftedStep(rows, before.from(i), after.from(j))
		i, j = i+di, j+dj
		if matched {
			noise = 0
			continue
		}
		noise++
		if noise >= noiseLimit {
			return false
		}
	}
	return true
}

// writeShiftedStep handles the heads of two non-empty lists and reports how far
// to advance each and whether they matched.
func writeShiftedStep(rows *strings.Builder, before, after functionList) (int, int, bool) {
	name, sz1, sz2 := before.name(0), before.size(0), after.size(0)
	switch {
	case name != "" && name == after.name(0):
		writeResizedRow(rows, name, sz1, sz2)
		return 1, 1, true
	case sz1 == sz2:
		return 1, 1, true
	case len(after.funcs) > 1 && sz1 == after.size(1):
		fmt.Fprintf(rows, "+ %s\n", after.name(0))
		return 0, 1, false
	case len(before.funcs) > 1 && before.size(1) == sz2:
		fmt.Fprintf(rows, "- %s\n", name)
		return 1, 0, false
	default:
		return 0, 0, false
	}
}

func markdownUpdatedDiff(body string, sectionChanges []string, hasDiffRows bool) string {
	var md strings.Builder
	if len(sectionChanges) > 0 {
		md.WriteString("### Sections with Same Size but Changed Content\n\n")
		for _, name := range sectionChanges {
			fmt.Fprintf(&md, "- `%s`\n", name)
		}
	}
	if body == "" {
		return md.String()
	}
	if md.Len() > 0 {
		md.WriteByte('\n')
	}
	fence := "text"
	if hasDiffRows {
		fence = "diff"
	}
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	md.WriteString("```" + fence + "\n" + body + "```\n")
	return md.String()
}

type DiffConfig struct {
	Device                string
	Markdown              bool
	Color                 bool
	DiffTool              string
	AllowList             []string
	BlockList             []string
	CStrings              bool
	FuncStarts            bool
	IgnoreBuildTimestamps bool
	IgnoreLoadCommands    bool
	PemDB                 string
	SymMap                map[string]signature.SymbolMap
	Verbose               bool
}

type MachoDiff struct {
	New     []string          `json:"new,omitempty"`
	Removed []string          `json:"removed,omitempty"`
	Updated map[string]string `json:"updated,omitempty"`
}

type section struct {
	Name     string            `json:"name,omitempty"`
	Size     uint64            `json:"size,omitempty"`
	Hash     string            `json:"hash,omitempty"`
	Type     types.SectionFlag `json:"-"`
	HashMode sectionHashMode   `json:"-"`
}

type DiffInfo struct {
	Version     string
	UUID        string
	LoadCmdHash string // internal structural digest; not rendered in reports
	Imports     []string
	Sections    []section
	Functions   int
	Starts      []types.Function
	Symbols     []string
	CStrings    []string
	SymbolMap   map[uint64]string
	Verbose     bool
}

// GenerateDiffInfo generates diff information for a standalone Mach-O, whose
// non-code section bytes are meaningful without container relocation context.
func GenerateDiffInfo(m *macho.File, conf *DiffConfig, smaps ...signature.SymbolMap) *DiffInfo {
	return generateDiffInfo(m, conf, false, smaps...)
}

// GenerateContainerDiffInfo generates diff information for an image whose
// relocations are owned by a shared cache or fileset container.
func GenerateContainerDiffInfo(m *macho.File, conf *DiffConfig, smaps ...signature.SymbolMap) *DiffInfo {
	return generateDiffInfo(m, conf, true, smaps...)
}

func generateDiffInfo(m *macho.File, conf *DiffConfig, containerImage bool, smaps ...signature.SymbolMap) *DiffInfo {
	starts := m.GetFunctions()
	info := &DiffInfo{
		Imports:   m.ImportedLibraries(),
		Sections:  diffSections(m, conf, containerImage),
		Functions: len(starts),
		Starts:    starts,
		Symbols:   symbolNames(m),
		Verbose:   conf.Verbose,
	}
	if version := m.SourceVersion(); version != nil {
		info.Version = version.Version.String()
	}
	if uuid := m.UUID(); uuid != nil {
		info.UUID = uuid.String()
	}
	if conf.FuncStarts {
		info.SymbolMap = functionNames(m, smaps...)
	}
	if conf.CStrings {
		info.CStrings = stringLiterals(m)
	}
	if !conf.IgnoreLoadCommands {
		info.LoadCmdHash = loadCommandsHash(m, conf)
	}
	return info
}

// diffSections describes the sections that conf includes.
func diffSections(m *macho.File, conf *DiffConfig, containerImage bool) []section {
	compareAllContent := !containerImage || len(conf.AllowList) > 0
	var secs []section
	for _, s := range m.Sections {
		name := s.Seg + "." + s.Name
		if !sectionIncluded(name, conf) {
			continue
		}
		sec := section{
			Name:     name,
			Size:     s.Size,
			Type:     s.Flags & types.SectionType,
			HashMode: sectionContentHashMode(s, compareAllContent),
		}
		sec.Hash, _ = sectionContentHashWithMode(s, sec.HashMode, conf.IgnoreBuildTimestamps)
		secs = append(secs, sec)
	}
	return secs
}

func symbolNames(m *macho.File) []string {
	if m.Symtab == nil {
		return nil
	}
	var names []string
	for _, sym := range m.Symtab.Syms {
		names = append(names, sym.Name)
	}
	slices.Sort(names)
	return names
}

// functionNames maps addresses to the names that function starts are reported
// with. The image's own symbols override those of the first of smaps.
func functionNames(m *macho.File, smaps ...signature.SymbolMap) map[uint64]string {
	names := make(map[uint64]string)
	if len(smaps) > 0 {
		maps.Copy(names, smaps[0])
	}
	if m.Symtab != nil {
		for _, sym := range m.Symtab.Syms {
			if sym.Name != "" && sym.Name != "<redacted>" {
				names[sym.Value] = sym.Name
			}
		}
	}
	return names
}

// stringLiterals returns the image's sorted C and CoreFoundation strings.
func stringLiterals(m *macho.File) []string {
	var literals []string
	if sections, err := m.GetCStrings(); err == nil {
		for _, addresses := range sections {
			literals = slices.AppendSeq(literals, maps.Keys(addresses))
		}
	}
	if cfstrings, err := m.GetCFStrings(); err == nil {
		for _, cfstring := range cfstrings {
			literals = append(literals, cfstring.Name)
		}
	}
	slices.Sort(literals)
	return literals
}

// loadCommandsHash returns a digest of the Mach header and load commands with
// volatile build metadata and linkedit positions removed. When section filters
// are active, segment commands are represented canonically so excluded sections
// and address/offset shifts cannot bypass the filter.
//
// Returns "" when the load commands can't be rebuilt; callers should treat an
// empty hash as "not available" and skip the LoadCmdHash leg of the comparison.
func loadCommandsHash(m *macho.File, conf *DiffConfig) string {
	if m == nil || m.SizeCommands == 0 {
		return ""
	}
	buf, hdrSize := loadCommandsRegion(m)
	if buf == nil {
		return ""
	}
	return loadCommandsDigest(buf, hdrSize, m.Loads, m.Sections, conf)
}

// loadCommandsRegion rebuilds the Mach header and load commands as they appear
// on disk from the parsed header and each command's raw bytes. Reading them
// back with m.ReadAt(buf, 0) would go through the reader of an enclosing
// fileset or dyld_shared_cache, whose offset 0 is not this image's header. Each
// command is sized by its own cmdsize field rather than Load.LoadSize, which
// go-macho reports as 8 for LC_THREAD/LC_UNIXTHREAD. It returns nil when the
// parsed commands don't cover SizeCommands.
func loadCommandsRegion(m *macho.File) ([]byte, int) {
	hdrSize := 28
	if m.Magic == types.Magic64 {
		hdrSize = 32
	}
	buf := make([]byte, hdrSize, hdrSize+int(m.SizeCommands))
	bo := m.ByteOrder
	bo.PutUint32(buf[0:], uint32(m.Magic))
	bo.PutUint32(buf[4:], uint32(m.CPU))
	bo.PutUint32(buf[8:], uint32(m.SubCPU))
	bo.PutUint32(buf[12:], uint32(m.Type))
	bo.PutUint32(buf[16:], m.NCommands)
	bo.PutUint32(buf[20:], m.SizeCommands)
	bo.PutUint32(buf[24:], uint32(m.Flags))
	if hdrSize == 32 {
		bo.PutUint32(buf[28:], m.Reserved)
	}
	for _, l := range m.Loads {
		raw := l.Raw()
		if len(raw) < 8 || int(bo.Uint32(raw[4:8])) != len(raw) {
			return nil, 0
		}
		buf = append(buf, raw...)
	}
	if len(buf) != hdrSize+int(m.SizeCommands) {
		return nil, 0
	}
	return buf, hdrSize
}

// loadCommandsDigest hashes the header + load-command region with volatile
// fields zeroed. With an allow- or block-list, raw segment commands are replaced
// by a policy-aware representation produced by writeFilteredSegmentDigest.
// Commands are walked by the length of their raw bytes, the boundaries
// loadCommandsRegion checks against cmdsize, not by Load.LoadSize.
func loadCommandsDigest(buf []byte, hdrSize int, loads []macho.Load, sections []*types.Section, conf *DiffConfig) string {
	off := hdrSize
	for _, l := range loads {
		sz := len(l.Raw())
		if sz <= 0 || off+sz > len(buf) {
			break
		}
		for _, r := range volatileLoadCmdRanges(l.Command(), sz) {
			start, end := off+r[0], off+r[1]
			if start < off+8 { // never touch the cmd/cmdsize header
				start = off + 8
			}
			if end > off+sz {
				end = off + sz
			}
			clear(buf[start:end])
		}
		off += sz
	}

	filtered := conf != nil && (len(conf.AllowList) > 0 || len(conf.BlockList) > 0)
	if !filtered {
		sum := sha256.Sum256(buf)
		return hex.EncodeToString(sum[:])
	}

	// sizeofcmds includes every raw section record, including blocked ones.
	// The canonical command stream below already carries its own boundaries.
	if hdrSize >= 24 {
		clear(buf[20:24])
	}
	h := sha256.New()
	_, _ = h.Write(buf[:hdrSize])
	off = hdrSize
	for _, l := range loads {
		sz := len(l.Raw())
		if sz <= 0 || off+sz > len(buf) {
			break
		}
		if l.Command() == types.LC_SEGMENT || l.Command() == types.LC_SEGMENT_64 {
			if seg, ok := l.(*macho.Segment); ok {
				writeFilteredSegmentDigest(h, seg, sections, conf)
				off += sz
				continue
			}
		}
		_, _ = h.Write(buf[off : off+sz])
		off += sz
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writeFilteredSegmentDigest retains structural segment data while omitting
// excluded sections and positions derived from section layout. Included section
// sizes and selected content hashes are compared separately in DiffInfo.Sections,
// but flags, alignment, relocation counts, and section-type-specific reserved
// fields still need representation here.
func writeFilteredSegmentDigest(h hash.Hash, seg *macho.Segment, sections []*types.Section, conf *DiffConfig) {
	var lane [8]byte
	writeUint32 := func(value uint32) {
		binary.LittleEndian.PutUint32(lane[:4], value)
		_, _ = h.Write(lane[:4])
	}
	writeUint64 := func(value uint64) {
		binary.LittleEndian.PutUint64(lane[:], value)
		_, _ = h.Write(lane[:])
	}
	writeName := func(value string) {
		var name [16]byte
		copy(name[:], value)
		_, _ = h.Write(name[:])
	}

	writeUint32(uint32(seg.Command()))
	writeName(seg.Name)
	writeUint32(uint32(seg.Maxprot))
	writeUint32(uint32(seg.Prot))
	writeUint32(uint32(seg.Flag))
	// __PAGEZERO has no sections, so its guard size has no other semantic
	// representation. Other segment positions are derived from section layout.
	if seg.Name == "__PAGEZERO" {
		writeUint64(seg.Addr)
		writeUint64(seg.Memsz)
		writeUint64(seg.Offset)
		writeUint64(seg.Filesz)
	}

	start := uint64(seg.Firstsect)
	end := min(start+uint64(seg.Nsect), uint64(len(sections)))
	var included uint32
	for idx := start; idx < end; idx++ {
		s := sections[idx]
		if s != nil && sectionIncluded(s.Seg+"."+s.Name, conf) {
			included++
		}
	}
	writeUint32(included)
	for idx := start; idx < end; idx++ {
		s := sections[idx]
		if s == nil || !sectionIncluded(s.Seg+"."+s.Name, conf) {
			continue
		}
		writeName(s.Seg)
		writeName(s.Name)
		writeUint64(s.Size)
		writeUint32(s.Align)
		writeUint32(s.Nreloc)
		writeUint32(uint32(s.Flags))
		writeUint32(s.Reserved1)
		writeUint32(s.Reserved2)
		writeUint32(s.Reserved3)
	}
}

// volatileLoadCmdRanges returns the byte ranges (relative to the start of a
// load command of the given type and size) whose contents are build metadata
// or linkedit position rather than structural identity, and so are zeroed
// before hashing. Offsets follow the Mach-O load_command layouts; the 8-byte
// cmd/cmdsize header is never included. Anything not listed here (segments,
// LC_RPATH, LC_MAIN, encryption info, ...) is hashed verbatim.
func volatileLoadCmdRanges(cmd types.LoadCmd, sz int) [][2]int {
	switch cmd {
	case types.LC_UUID:
		return [][2]int{{8, 24}} // the 16-byte UUID
	case types.LC_SOURCE_VERSION:
		return [][2]int{{8, 16}} // version uint64
	case types.LC_BUILD_VERSION:
		return [][2]int{{12, sz}} // keep platform; drop minos/sdk/ntools/tools
	case types.LC_VERSION_MIN_MACOSX, types.LC_VERSION_MIN_IPHONEOS,
		types.LC_VERSION_MIN_TVOS, types.LC_VERSION_MIN_WATCHOS:
		return [][2]int{{8, 16}} // version + sdk
	case types.LC_LOAD_DYLIB, types.LC_ID_DYLIB, types.LC_LOAD_WEAK_DYLIB,
		types.LC_REEXPORT_DYLIB, types.LC_LAZY_LOAD_DYLIB, types.LC_LOAD_UPWARD_DYLIB:
		// Keep name_offset[8:12] and the name string[24:]; drop timestamp +
		// current_version + compatibility_version so a dependency's version
		// bump is ignored but adding/removing/renaming one still flips.
		return [][2]int{{12, 24}}
	case types.LC_CODE_SIGNATURE, types.LC_FUNCTION_STARTS, types.LC_DATA_IN_CODE,
		types.LC_DYLD_EXPORTS_TRIE, types.LC_DYLD_CHAINED_FIXUPS, types.LC_SEGMENT_SPLIT_INFO,
		types.LC_DYLIB_CODE_SIGN_DRS, types.LC_LINKER_OPTIMIZATION_HINT:
		return [][2]int{{8, 16}} // linkedit_data_command dataoff + datasize
	case types.LC_DYLD_INFO, types.LC_DYLD_INFO_ONLY:
		return [][2]int{{8, 48}} // 5 (offset,size) pairs into linkedit
	case types.LC_SYMTAB:
		return [][2]int{{8, 24}} // symoff, nsyms, stroff, strsize
	case types.LC_DYSYMTAB:
		return [][2]int{{8, sz}} // all index/offset fields are linkedit position
	}
	return nil
}

func sectionIncluded(name string, conf *DiffConfig) bool {
	if len(conf.AllowList) > 0 && !slices.Contains(conf.AllowList, name) {
		return false
	}
	if len(conf.BlockList) > 0 && slices.Contains(conf.BlockList, name) {
		return false
	}
	return true
}

// sectionHashMode says how — or whether — a section's content is digested.
type sectionHashMode int

const (
	// hashSkip means section content is intentionally ignored. It is the zero
	// value so missing classification metadata defaults to no content hash.
	hashSkip sectionHashMode = iota
	// hashVerbatim digests the raw bytes.
	hashVerbatim
	// hashCStringsOrdered digests normalized NUL-terminated strings in section
	// order. Standalone and explicitly allowed section bytes are address-sensitive.
	hashCStringsOrdered
	// hashCStringsMultiset ignores literal-pool order in a default container
	// comparison, where linker reshuffling is otherwise dominant noise.
	hashCStringsMultiset
)

// stableSectionHashModes names the sections whose bytes still mean the same
// thing after everything around them moves. Literal section TYPES are recognized
// by flag in sectionContentHashMode, so only sections typed S_REGULAR belong here.
//
// Most non-code sections are deliberately absent. In a shared-cache or fileset
// image, pointer slots are stored as cache-/collection-relative offsets, and the
// __TEXT metadata sections (__unwind_info, __eh_frame, __objc_methlist, the
// __swift5_* tables) store image-relative offsets. Every one of those bytes
// changes when an unrelated image earlier in the container grows by a byte, so
// hashing them reports "this container was rebuilt", not "this binary changed":
// across two adjacent iOS betas it flagged 4515 of 4646 dylibs, which buried the
// real diffs. Literal data has no such dependence, so that is all we hash.
//
// Expect this list to grow: Apple adds literal sections (particularly __swift*)
// most releases. For container images without an explicit allow-list, a missing
// entry fails quiet — the section simply stops being compared — so new literal
// sections belong here as they appear.
var stableSectionHashModes = map[string]sectionHashMode{
	// Runs of NUL-terminated strings a producer may emit as S_REGULAR rather
	// than S_CSTRING_LITERALS. __os_log is listed because go-macho's GetCStrings
	// counts it, and the rendered CStrings list and the section hash have to
	// agree about what a literal pool is.
	"__TEXT.__objc_methname":  hashCStringsMultiset,
	"__TEXT.__objc_classname": hashCStringsMultiset,
	"__TEXT.__objc_methtype":  hashCStringsMultiset,
	"__TEXT.__swift5_reflstr": hashCStringsMultiset,
	"__TEXT.__os_log":         hashCStringsMultiset,

	// __ustring is UTF-16, so splitting it on single NUL bytes would be wrong.
	"__TEXT.__ustring":              hashVerbatim,
	"__TEXT.__info_plist":           hashVerbatim,
	"__TEXT.__entitlements":         hashVerbatim,
	"__DATA_CONST.__objc_imageinfo": hashVerbatim,
}

// sectionContentHashMode reports how a section's content should be digested.
// compareAllContent is true for standalone Mach-Os and for container images
// whose caller supplied an explicit allow-list.
func sectionContentHashMode(s *types.Section, compareAllContent bool) sectionHashMode {
	if s == nil {
		return hashSkip
	}
	flags := s.Flags
	if sectionContainsCode(s) ||
		flags.IsZerofill() || flags.IsGbZerofill() || flags.IsThreadLocalZerofill() {
		return hashSkip
	}
	if flags.IsCstringLiterals() {
		if compareAllContent {
			return hashCStringsOrdered
		}
		return hashCStringsMultiset
	}
	if flags.Is4ByteLiterals() || flags.Is8ByteLiterals() || flags.Is16ByteLiterals() {
		return hashVerbatim
	}
	if mode, ok := stableSectionHashModes[s.Seg+"."+s.Name]; ok {
		if compareAllContent && mode == hashCStringsMultiset {
			return hashCStringsOrdered
		}
		return mode
	}
	if compareAllContent {
		// Standalone content is meaningful verbatim; an explicit container
		// allow-list requests the same comparison for otherwise unclassified
		// sections despite relocation noise.
		return hashVerbatim
	}
	return hashSkip
}

func sectionContentHashWithMode(s *types.Section, mode sectionHashMode, ignoreBuildTimestamps bool) (string, bool) {
	if s == nil || s.Size == 0 {
		return "", false
	}
	switch mode {
	case hashCStringsOrdered:
		return normalizedCStringOrderedHash(s, ignoreBuildTimestamps)
	case hashCStringsMultiset:
		return normalizedCStringMultisetHash(s, ignoreBuildTimestamps)
	case hashVerbatim:
		// Stream the section through the hasher rather than slurping s.Data():
		// DSC dylib sections can be multi-MB, and this runs for every included
		// section of every binary on both sides.
		return streamSHA256(s.Open())
	default:
		return "", false
	}
}

// normalizedCStringBytes collapses rotating build-path tokens in one literal.
// The '/' gate keeps the ~99% of strings that hold no path off the regex path
// and avoids their []byte->string copy.
func normalizedCStringBytes(value []byte, ignoreBuildTimestamps bool) []byte {
	if ignoreBuildTimestamps && compilerBuildTimestampRE.Match(value) {
		return []byte(compilerBuildTimestampPlaceholder)
	}
	if bytes.IndexByte(value, '/') < 0 {
		return value
	}
	return []byte(normalizeBuildPathForDiff(string(value)))
}

// maxCStringToken bounds how far bufio.Scanner may grow its buffer for a single
// string in a literal pool.
const maxCStringToken = 1 << 20

// splitCString is a bufio.SplitFunc yielding each NUL-terminated string in a
// literal pool, plus any unterminated tail. Empty strings between adjacent NULs
// are emitted too, so alignment padding counts toward the digest.
func splitCString(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, 0); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func newCStringScanner(s *types.Section, buf []byte) *bufio.Scanner {
	sc := bufio.NewScanner(s.Open())
	// Keep the token cap independent of the input-controlled section size. A
	// malformed unterminated token then fails without driving an equally large
	// allocation, and callers fall back to the bounded raw section hash.
	limit := maxCStringToken
	if s.Size < uint64(limit) {
		limit = int(s.Size) + 1
	}
	sc.Buffer(buf, limit)
	sc.Split(splitCString)
	return sc
}

// normalizedCStringOrderedHash preserves the address order of normalized
// literals. Length prefixes keep token boundaries unambiguous after build-path
// normalization.
func normalizedCStringOrderedHash(s *types.Section, ignoreBuildTimestamps bool) (string, bool) {
	hs := hashStreamPool.Get().(*hashStream)
	defer hashStreamPool.Put(hs)
	hs.h.Reset()

	sc := newCStringScanner(s, hs.buf)
	var count uint64
	var lane [8]byte
	for sc.Scan() {
		value := normalizedCStringBytes(sc.Bytes(), ignoreBuildTimestamps)
		binary.LittleEndian.PutUint64(lane[:], uint64(len(value)))
		_, _ = hs.h.Write(lane[:])
		_, _ = hs.h.Write(value)
		count++
	}
	if sc.Err() != nil {
		return streamSHA256(s.Open())
	}
	if count == 0 {
		return "", false
	}

	var sum [sha256.Size]byte
	return hex.EncodeToString(hs.h.Sum(sum[:0])), true
}

// addCStringDigest adds a SHA-256 digest to a 256-bit wrapping accumulator.
func addCStringDigest(acc *[4]uint64, digest [sha256.Size]byte) {
	var carry uint64
	for idx := range acc {
		acc[idx], carry = bits.Add64(acc[idx], binary.LittleEndian.Uint64(digest[idx*8:(idx+1)*8]), carry)
	}
}

// normalizedCStringMultisetHash digests a section's literal pool as a
// MULTISET: every string is normalized, reduced to a SHA-256 digest, and added
// to a 256-bit wrapping accumulator. Addition is commutative and still counts
// duplicates (n copies contribute n*d). The string count is folded in as well
// so multisets of different sizes cannot agree on the accumulator alone.
//
// Discarding order is deliberate only for a default container comparison, where
// the linker may reshuffle a pool and rewrite its references as part of the same
// rebuild. That reshuffling alone accounted for 106 of the 233 dylibs still
// flagged after build-path normalization across two adjacent iOS betas.
// Standalone and explicitly allowed sections use normalizedCStringOrderedHash.
//
// Addition rather than sorting the digests keeps memory bounded and avoids the
// sorting cost while retaining a 256-bit accumulator of cryptographic digests.
//
// The section is streamed rather than slurped: __cstring runs to several MB in
// the larger dylibs, and this runs for both sides of every binary.
func normalizedCStringMultisetHash(s *types.Section, ignoreBuildTimestamps bool) (string, bool) {
	hs := hashStreamPool.Get().(*hashStream)
	defer hashStreamPool.Put(hs)

	sc := newCStringScanner(s, hs.buf)
	var acc [4]uint64
	var count uint64
	for sc.Scan() {
		addCStringDigest(&acc, sha256.Sum256(normalizedCStringBytes(sc.Bytes(), ignoreBuildTimestamps)))
		count++
	}
	if sc.Err() != nil {
		return streamSHA256(s.Open())
	}
	if count == 0 {
		return "", false
	}

	hs.h.Reset()
	var lane [8]byte
	for _, value := range acc {
		binary.LittleEndian.PutUint64(lane[:], value)
		_, _ = hs.h.Write(lane[:])
	}
	binary.LittleEndian.PutUint64(lane[:], count)
	_, _ = hs.h.Write(lane[:])
	var sum [sha256.Size]byte
	return hex.EncodeToString(hs.h.Sum(sum[:0])), true
}

func sectionContainsCode(s *types.Section) bool {
	if s == nil {
		return false
	}
	flags := s.Flags
	return flags.IsPureInstructions() ||
		flags.IsSomeInstructions() ||
		flags.IsSymbolStubs() ||
		flags.IsSelfModifyingCode()
}

func appendFunctionSummary(out, functions *strings.Builder) {
	if functions.Len() == 0 {
		return
	}
	out.WriteString("Functions:\n")
	out.WriteString(functions.String())
}

// sectionContentChanges reports the sections whose hash mode or content hash
// changed while their size stayed the same. A size change already shows in the
// diff'd section list, so those are skipped; this surfaces the same-size content
// edits that dropping the per-section sha256 from DiffInfo.String would otherwise
// hide, without re-introducing the sha256 wall.
func sectionContentChanges(oldInfo, newInfo *DiffInfo) []string {
	if len(oldInfo.Sections) == 0 || len(newInfo.Sections) == 0 {
		return nil
	}
	newSections := make(map[string]section, len(newInfo.Sections))
	for _, sec := range newInfo.Sections {
		newSections[sec.Name] = sec
	}
	var changes []string
	for _, oldSec := range oldInfo.Sections {
		if newSec, ok := newSections[oldSec.Name]; ok && sameSizeContentChanged(oldSec, newSec) {
			changes = append(changes, oldSec.Name)
		}
	}
	return changes
}

// sameSizeContentChanged reports whether two same-named sections have different
// section types, hash modes, or content hashes but the same size (a size change
// already shows in the diff'd section list, so it is excluded here).
func sameSizeContentChanged(oldSec, newSec section) bool {
	return oldSec.Size == newSec.Size &&
		(oldSec.Type != newSec.Type || !equivalentSectionContent(oldSec, newSec))
}

// equivalentSectionContent compares both the selected hash policy and its
// result. A missing required hash is a change; a skipped hash stays a wildcard.
func equivalentSectionContent(a, b section) bool {
	if a.HashMode != b.HashMode {
		return false
	}
	if a.HashMode != hashSkip && (a.Hash == "") != (b.Hash == "") {
		return false
	}
	return a.Hash == "" || b.Hash == "" || a.Hash == b.Hash
}

// containsAddedOrRemovedRows reports whether body has a real added or removed
// row. Summary-only rows (including "~" modified rows) belong in a text fence.
func containsAddedOrRemovedRows(body string) bool {
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") {
			return true
		}
	}
	return false
}

// Equivalent reports whether two DiffInfos have the same report-visible
// semantics for conf. It deliberately ignores absolute function addresses,
// which shift when unrelated layout changes move a function without changing
// its size sequence.
func (i DiffInfo) Equivalent(x DiffInfo, conf *DiffConfig) bool {
	if conf == nil {
		conf = &DiffConfig{}
	}
	// Every check is ANDed, so the costly name normalization runs last.
	return equivalentFacts(i, x, conf) &&
		equivalentNormalizedStrings(i.Symbols, x.Symbols, normalizeSymbolForDiff) &&
		(!conf.CStrings || equivalentNormalizedStrings(
			i.CStrings, x.CStrings, cstringNormalizer(conf.IgnoreBuildTimestamps)))
}

// equivalentFacts compares everything but the symbol and C string names.
func equivalentFacts(i, x DiffInfo, conf *DiffConfig) bool {
	return equivalentIdentity(i, x, conf) &&
		equivalentSections(i.Sections, x.Sections) &&
		(!conf.FuncStarts || equivalentFunctions(i, x)) &&
		equivalentStringSet(i.Imports, x.Imports)
}

// equivalentIdentity compares the fixed-size facts.
func equivalentIdentity(i, x DiffInfo, conf *DiffConfig) bool {
	if i.Functions != x.Functions {
		return false
	}
	if conf.Verbose && (i.Version != x.Version || i.UUID != x.UUID) {
		return false
	}
	return conf.IgnoreLoadCommands || i.LoadCmdHash == "" || x.LoadCmdHash == "" ||
		i.LoadCmdHash == x.LoadCmdHash
}

func equivalentStringSet(a, b []string) bool {
	if slices.Equal(a, b) {
		return true
	}
	left := slices.Clone(a)
	right := slices.Clone(b)
	slices.Sort(left)
	slices.Sort(right)
	left = slices.Compact(left)
	right = slices.Compact(right)
	return slices.Equal(left, right)
}

func equivalentNormalizedStrings(a, b []string, normalize func(string) string) bool {
	if slices.Equal(a, b) {
		return true
	}
	left := normalizedStringSet(a, normalize)
	right := normalizedStringSet(b, normalize)
	return slices.Equal(left, right)
}

func normalizedStringSet(values []string, normalize func(string) string) []string {
	normalized := make([]string, len(values))
	for idx := range values {
		normalized[idx] = normalize(values[idx])
	}
	slices.Sort(normalized)
	return slices.Compact(normalized)
}

func equivalentSections(a, b []section) bool {
	if len(a) != len(b) {
		return false
	}
	for idx := range a {
		if a[idx].Name != b[idx].Name || a[idx].Size != b[idx].Size || a[idx].Type != b[idx].Type ||
			!equivalentSectionContent(a[idx], b[idx]) {
			return false
		}
	}
	return true
}

func equivalentFunctions(i, x DiffInfo) bool {
	if len(i.Starts) != len(x.Starts) {
		return false
	}
	for idx := range i.Starts {
		if functionSize(i.Starts[idx]) != functionSize(x.Starts[idx]) {
			return false
		}
	}
	return true
}

func (i *DiffInfo) String() string {
	return i.summary(i.reportSets(reportNormalizers(false)))
}

// summary renders the short form of i, counting the names in sets.
func (i *DiffInfo) summary(sets reportSets) string {
	var out strings.Builder
	if i.Version != "" {
		out.WriteString(i.Version + "\n")
	}
	for _, sec := range i.Sections {
		out.WriteString(fmt.Sprintf("  %s: %#x\n", sec.Name, sec.Size))
	}
	slices.Sort(i.Imports)
	for _, i := range i.Imports {
		out.WriteString(fmt.Sprintf("  - %s\n", i))
	}
	if i.Verbose && i.UUID != "" {
		out.WriteString(fmt.Sprintf("  UUID: %s\n", i.UUID))
	}
	out.WriteString(fmt.Sprintf("  Functions: %d\n", i.Functions))
	out.WriteString(fmt.Sprintf("  Symbols:   %d\n", len(sets.symbols)))
	out.WriteString(fmt.Sprintf("  CStrings:  %d\n", len(sets.cstrings)))
	return out.String()
}

func (diff *MachoDiff) Generate(prev, next map[string]*DiffInfo, conf *DiffConfig) error {

	/* DIFF IPSW */
	diff.New = utils.Difference(slices.Collect(maps.Keys(next)), slices.Collect(maps.Keys(prev)))
	diff.Removed = utils.Difference(slices.Collect(maps.Keys(prev)), slices.Collect(maps.Keys(next)))
	// Keys come from map iteration (random order); sort so the rendered diff is
	// deterministic and matches the low-memory path (which already sorts).
	slices.Sort(diff.New)
	slices.Sort(diff.Removed)

	var err error
	for _, currentFileKey := range slices.Sorted(maps.Keys(next)) {
		dat2 := next[currentFileKey]
		if dat1, ok := prev[currentFileKey]; ok {
			if dat2.Equivalent(*dat1, conf) {
				continue
			}
			var formatted string
			formatted, err = FormatUpdatedDiff(dat1, dat2, conf)
			if err != nil {
				return err
			}
			if formatted == "" {
				continue
			}
			diff.Updated[currentFileKey] = formatted
		}
	}

	return nil
}

// DiffIPSW diffs two IPSW's MachOs
// DiffIPSW diffs Mach-Os across two IPSW archives. Old-side DiffInfo is
// written to a temp cache on disk so peak heap stays bounded regardless of
// IPSW size; new-side DiffInfo is compared incrementally and the per-file
// diff string is emitted as we go.
func DiffIPSW(oldIPSW, newIPSW string, conf *DiffConfig) (*MachoDiff, error) {
	diff := &MachoDiff{
		Updated: make(map[string]string),
	}
	cacheDir, err := os.MkdirTemp("", "ipsw_macho_diff_cache")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(cacheDir)

	prevKeys := make(map[string]bool) // value==true => already matched

	if err := search.ForEachMachoInIPSWForDevice(oldIPSW, conf.PemDB, conf.Device, func(path string, m *macho.File) error {
		prevKeys[path] = false
		return WriteCachedDiffInfo(cacheDir, path, GenerateDiffInfo(m, conf))
	}); err != nil {
		return nil, fmt.Errorf("failed to parse machos in 'Old' IPSW: %w", err)
	}

	if err := search.ForEachMachoInIPSWForDevice(newIPSW, conf.PemDB, conf.Device, func(path string, m *macho.File) error {
		matched, ok := prevKeys[path]
		if !ok {
			diff.New = append(diff.New, path)
			return nil
		}

		// If we've already matched this old entry earlier in the walk,
		// skip duplicate occurrences (avoid false-New classification).
		if matched {
			return nil
		}

		oldInfo, err := ReadCachedDiffInfo(cacheDir, path)
		if err != nil {
			return err
		}
		newInfo := GenerateDiffInfo(m, conf)
		if newInfo.Equivalent(*oldInfo, conf) {
			prevKeys[path] = true
			return nil
		}
		formatted, err := FormatUpdatedDiff(oldInfo, newInfo, conf)
		if err != nil {
			return err
		}
		if formatted != "" {
			diff.Updated[path] = formatted
		}
		prevKeys[path] = true
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to parse machos in 'New' IPSW: %w", err)
	}

	for path, matched := range prevKeys {
		if !matched {
			diff.Removed = append(diff.Removed, path)
		}
	}
	sort.Strings(diff.New)
	sort.Strings(diff.Removed)

	return diff, nil
}

// MountRoot is an already-mounted volume to diff. Label is the consumer-facing
// volume name (unused for machos, which key on bare mount-relative paths, but
// shared with the file/entitlement walkers).
type MountRoot struct {
	Label      string
	MountPoint string
}

// DiffMounts is the in-mount twin of DiffIPSW: it diffs Mach-Os across volumes
// that are already mounted (via a mount.Session), walking oldRoots/newRoots in
// the caller's order so cross-volume last-writer-wins matches DiffIPSW. Old-side
// DiffInfo is cached on disk to keep peak heap bounded.
func DiffMounts(oldRoots, newRoots []MountRoot, conf *DiffConfig) (*MachoDiff, error) {
	diff := &MachoDiff{
		Updated: make(map[string]string),
	}
	cacheDir, err := os.MkdirTemp("", "ipsw_macho_diff_cache")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(cacheDir)

	prevKeys := make(map[string]bool) // value==true => already matched

	for _, root := range oldRoots {
		if err := search.ForEachMachoInMount(root.MountPoint, func(path string, m *macho.File) error {
			prevKeys[path] = false
			return WriteCachedDiffInfo(cacheDir, path, GenerateDiffInfo(m, conf))
		}); err != nil {
			return nil, fmt.Errorf("failed to parse machos in 'Old' mount %s: %v", root.MountPoint, err)
		}
	}

	for _, root := range newRoots {
		if err := search.ForEachMachoInMount(root.MountPoint, func(path string, m *macho.File) error {
			matched, ok := prevKeys[path]
			if !ok {
				diff.New = append(diff.New, path)
				return nil
			}
			// Skip duplicate occurrences of an already-matched old entry.
			if matched {
				return nil
			}
			oldInfo, err := ReadCachedDiffInfo(cacheDir, path)
			if err != nil {
				return err
			}
			newInfo := GenerateDiffInfo(m, conf)
			if newInfo.Equivalent(*oldInfo, conf) {
				prevKeys[path] = true
				return nil
			}
			formatted, err := FormatUpdatedDiff(oldInfo, newInfo, conf)
			if err != nil {
				return err
			}
			if formatted != "" {
				diff.Updated[path] = formatted
			}
			prevKeys[path] = true
			return nil
		}); err != nil {
			return nil, fmt.Errorf("failed to parse machos in 'New' mount %s: %v", root.MountPoint, err)
		}
	}

	for path, matched := range prevKeys {
		if !matched {
			diff.Removed = append(diff.Removed, path)
		}
	}
	sort.Strings(diff.New)
	sort.Strings(diff.Removed)

	return diff, nil
}

const (
	// im4pMemory is how many bytes may be used at once to decode im4p members.
	// A larger member is decoded alone. The largest in a macOS 27.3 or iOS 27.3.1
	// IPSW is 34 MiB, so three of them fit. With twice as much, a diff of macOS
	// 27.2 and 27.3 is not clearly faster (3 to 4 s).
	im4pMemory = 1 << 29
	// im4pMemoryFactor is the memory to decode a member, relative to its size:
	// the member, its payload as parsed, and that decompressed. All payloads of
	// macOS 27.3 together decompress to 1.5 times the size of their members.
	im4pMemoryFactor = 4
)

// DiffFirmwares diffs two IPSW's im4p firmware Mach-Os. Members that are the
// same in both are not decoded, and the others are decoded concurrently.
func DiffFirmwares(oldIPSW, newIPSW string, conf *DiffConfig) (*MachoDiff, error) {
	oldZip, err := zip.OpenReader(oldIPSW)
	if err != nil {
		return nil, fmt.Errorf("failed to open 'Old' IPSW: %w", err)
	}
	defer oldZip.Close()
	newZip, err := zip.OpenReader(newIPSW)
	if err != nil {
		return nil, fmt.Errorf("failed to open 'New' IPSW: %w", err)
	}
	defer newZip.Close()

	pairs := search.PairIm4ps(oldZip.File, newZip.File)
	diff := &MachoDiff{
		Updated: make(map[string]string),
	}
	unchanged := 0
	for _, result := range diffIm4ps(pairs, conf) {
		if result.err != nil {
			return nil, result.err
		}
		if result.unchanged {
			unchanged++
		}
		diff.New = append(diff.New, result.New...)
		diff.Removed = append(diff.Removed, result.Removed...)
		maps.Copy(diff.Updated, result.Updated)
	}
	log.Debugf("Skipped %d unchanged of %d im4p files", unchanged, len(pairs))
	sort.Strings(diff.New)
	sort.Strings(diff.Removed)

	return diff, nil
}

// im4pResult is the outcome of an im4p member.
type im4pResult struct {
	MachoDiff
	unchanged bool
	err       error
}

// diffIm4ps returns the results in the order of pairs. A failure stops new
// members, except one that may already be waiting for a free worker. As members
// start in order, the first error in the results is always the same one.
func diffIm4ps(pairs []search.Im4pPair, conf *DiffConfig) []im4pResult {
	results := make([]im4pResult, len(pairs))
	memory := semaphore.NewWeighted(im4pMemory)
	var failed atomic.Bool
	var group errgroup.Group
	group.SetLimit(runtime.GOMAXPROCS(0))
	for idx, pair := range pairs {
		if failed.Load() {
			break
		}
		group.Go(func() error {
			results[idx] = diffIm4p(pair, conf, memory)
			if results[idx].err != nil {
				failed.Store(true)
			}
			return nil
		})
	}
	_ = group.Wait() // the errors are in results
	return results
}

// diffIm4p turns a panic, which a malformed Mach-O can cause in the parser, into
// an error: the caller of the diff could not recover from it in a goroutine. The
// value of the panic can hold internals of a reader and is not shown.
func diffIm4p(
	pair search.Im4pPair, conf *DiffConfig, memory *semaphore.Weighted,
) (result im4pResult) {
	defer func() {
		if recover() != nil {
			err := fmt.Errorf("failed to diff %s: reading it caused a panic", pair.Name)
			result = im4pResult{err: err}
		}
	}()
	unchanged, err := pair.Unchanged()
	if err != nil || unchanged {
		return im4pResult{unchanged: unchanged, err: err}
	}
	need := im4pMemoryNeed(pair)
	if err := memory.Acquire(context.Background(), need); err != nil {
		return im4pResult{err: err}
	}
	defer memory.Release(need)
	differ := im4pDiffer{
		conf:       conf,
		old:        make(map[string]*DiffInfo),
		matched:    make(map[string]bool),
		oldSkipped: make(map[string]struct{}),
		newSkipped: make(map[string]struct{}),
		diff:       MachoDiff{Updated: make(map[string]string)},
	}
	err = differ.run(pair)
	return im4pResult{MachoDiff: differ.diff, err: err}
}

// im4pMemoryNeed counts the larger side, as they are decoded one after the other.
func im4pMemoryNeed(pair search.Im4pPair) int64 {
	var size uint64
	for _, side := range []*zip.File{pair.Old, pair.New} {
		if side != nil {
			size = max(size, side.UncompressedSize64)
		}
	}
	return int64(min(size, im4pMemory/im4pMemoryFactor) * im4pMemoryFactor)
}

// im4pDiffer diffs the Mach-Os in the two sides of an im4p member.
type im4pDiffer struct {
	conf    *DiffConfig
	old     map[string]*DiffInfo
	matched map[string]bool
	// exclave bundles whose Mach-Os are not known
	oldSkipped map[string]struct{}
	newSkipped map[string]struct{}
	diff       MachoDiff
}

func (d *im4pDiffer) run(pair search.Im4pPair) error {
	if pair.Old != nil {
		err := search.ForEachMachoInIm4p(pair.Name, pair.Old, d.remember,
			func(member string) { d.oldSkipped[member] = struct{}{} })
		if err != nil {
			return fmt.Errorf("failed to parse firmwares in 'Old' IPSW: %w", err)
		}
	}
	if pair.New != nil {
		err := search.ForEachMachoInIm4p(pair.Name, pair.New, d.compare,
			func(member string) { d.newSkipped[member] = struct{}{} })
		if err != nil {
			return fmt.Errorf("failed to parse firmwares in 'New' IPSW: %w", err)
		}
	}
	for key := range d.old {
		if !d.matched[key] && !generatedExclaveKeyFromSkippedBundle(key, d.newSkipped) {
			d.diff.Removed = append(d.diff.Removed, key)
		}
	}
	return nil
}

// remember keeps an old Mach-O for compare. The last one of a key counts.
func (d *im4pDiffer) remember(key string, m *macho.File) error {
	d.old[key] = GenerateDiffInfo(m, d.conf)
	return nil
}

// compare diffs a new Mach-O with the old one of that key.
func (d *im4pDiffer) compare(key string, m *macho.File) error {
	oldInfo, ok := d.old[key]
	if !ok {
		if !generatedExclaveKeyFromSkippedBundle(key, d.oldSkipped) {
			d.diff.New = append(d.diff.New, key)
		}
		return nil
	}
	if d.matched[key] {
		return nil // only the first one of a key counts
	}
	d.matched[key] = true
	newInfo := GenerateDiffInfo(m, d.conf)
	if newInfo.Equivalent(*oldInfo, d.conf) {
		return nil
	}
	formatted, err := FormatUpdatedDiff(oldInfo, newInfo, d.conf)
	if err != nil {
		return err
	}
	if formatted != "" {
		d.diff.Updated[key] = formatted
	}
	return nil
}

func generatedExclaveKeyFromSkippedBundle(path string, skippedMembers map[string]struct{}) bool {
	for member := range skippedMembers {
		if strings.HasPrefix(path, search.FirmwareMemberKey(member, "exclave_")) {
			return true
		}
	}
	return false
}
