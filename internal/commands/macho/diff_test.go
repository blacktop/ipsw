package macho

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/bundle"
	"github.com/blacktop/ipsw/pkg/img4"
	"golang.org/x/sync/semaphore"
)

// syntheticMachO returns a 64-bit arm64 Mach-O of type typ whose load commands
// are an empty __TEXT segment, an LC_UUID of id, and an LC_UNIXTHREAD, whose
// go-macho LoadSize (8) is shorter than the command (288 bytes).
func syntheticMachO(t *testing.T, typ types.HeaderFileType, id byte) []byte {
	t.Helper()
	text := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 72, Addr: 0x100000000, Memsz: 0x1000, Filesz: 0x1000}
	copy(text.Name[:], "__TEXT")
	uuid := types.UUIDCmd{LoadCmd: types.LC_UUID, Len: 24, UUID: types.UUID{id}}
	const armThreadState64, stateWords = 6, 68
	thread := []uint32{uint32(types.LC_UNIXTHREAD), 16 + 4*stateWords, armThreadState64, stateWords}
	thread = append(thread, make([]uint32, stateWords)...)
	var buf bytes.Buffer
	for _, v := range []any{
		types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Type: typ, NCommands: 3, SizeCommands: 72 + 24 + 4*uint32(len(thread))},
		text,
		uuid,
		thread,
	} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// syntheticFileset returns an MH_FILESET container holding member at
// memberOff under entryID.
func syntheticFileset(t *testing.T, entryID string, member []byte, memberOff int) []byte {
	t.Helper()
	name := append([]byte(entryID), 0)
	for len(name)%8 != 0 {
		name = append(name, 0)
	}
	entry := types.FilesetEntryCmd{
		LoadCmd:       types.LC_FILESET_ENTRY,
		Len:           uint32(32 + len(name)),
		Addr:          0xfffffe0007004000,
		FileOffset:    uint64(memberOff),
		EntryIdOffset: 32,
	}
	var buf bytes.Buffer
	for _, v := range []any{
		types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_FILESET, NCommands: 1, SizeCommands: entry.Len},
		entry,
		name,
	} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	data := make([]byte, memberOff, memberOff+len(member))
	copy(data, buf.Bytes())
	return append(data, member...)
}

// TestLoadCommandsRegionMatchesStandaloneBytes pins that rebuilding the region
// leaves standalone hashes unchanged: it must equal the on-disk bytes.
func TestLoadCommandsRegionMatchesStandaloneBytes(t *testing.T) {
	m := openSelfT(t)
	region, hdrSize := loadCommandsRegion(m)
	if region == nil {
		t.Fatal("could not rebuild the test binary's load commands")
	}
	disk := make([]byte, hdrSize+int(m.SizeCommands))
	if _, err := m.ReadAt(disk, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(region, disk) {
		t.Fatal("rebuilt header and load commands differ from the file's bytes")
	}
}

func TestLoadCommandsHashUsesTheImagesOwnHeader(t *testing.T) {
	const entryID = "com.example.member"
	member := syntheticMachO(t, types.MH_KEXT_BUNDLE, 1)
	standalone, err := macho.NewFile(bytes.NewReader(member))
	if err != nil {
		t.Fatal(err)
	}
	want := loadCommandsHash(standalone, &DiffConfig{})
	if want == "" {
		t.Fatal("standalone Mach-O produced no load-command hash")
	}

	t.Run("fileset member at a nonzero offset", func(t *testing.T) {
		container, err := macho.NewFile(bytes.NewReader(syntheticFileset(t, entryID, member, 0x1000)))
		if err != nil {
			t.Fatal(err)
		}
		m, err := container.GetFileSetFileByName(entryID)
		if err != nil {
			t.Fatal(err)
		}
		if got := loadCommandsHash(m, &DiffConfig{}); got != want {
			t.Fatalf("member hash = %q, want the standalone hash %q", got, want)
		}
	})

	t.Run("cache reader in other coordinates", func(t *testing.T) {
		// A dyld_shared_cache image's CacheReader addresses the subcache
		// holding its __LINKEDIT; offset 0 there is not the image's header.
		other := bytes.NewReader(syntheticMachO(t, types.MH_DYLIB, 2))
		m, err := macho.NewFile(bytes.NewReader(member), macho.FileConfig{
			CacheReader: types.NewCustomSectionReader(other, &types.VMAddrConverter{}, 0, int64(other.Len())),
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := loadCommandsHash(m, &DiffConfig{}); got != want {
			t.Fatalf("hash = %q, want the standalone hash %q", got, want)
		}
	})
}

// TestLoadCommandsDigestThreadCommandBoundaries walks past an LC_UNIXTHREAD,
// whose go-macho LoadSize (8) is shorter than the command: fields after it must
// still be normalized, and its thread state must still be hashed.
func TestLoadCommandsDigestThreadCommandBoundaries(t *testing.T) {
	const headerSize, segmentSize, uuidSize, threadSize = 32, 72, 24, 288
	hash := func(data []byte, conf *DiffConfig) string {
		t.Helper()
		m, err := macho.NewFile(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		got := loadCommandsHash(m, conf)
		if got == "" {
			t.Fatal("empty load-command hash")
		}
		return got
	}
	original := syntheticMachO(t, types.MH_EXECUTE, 1)
	// Move the thread command ahead of the LC_UUID.
	uuidCmd := original[headerSize+segmentSize : headerSize+segmentSize+uuidSize]
	threadFirst := slices.Concat(original[:headerSize+segmentSize], original[headerSize+segmentSize+uuidSize:], uuidCmd)

	t.Run("UUID after the thread command stays volatile", func(t *testing.T) {
		changed := bytes.Clone(threadFirst)
		changed[headerSize+segmentSize+threadSize+8] ^= 1
		if hash(changed, &DiffConfig{}) != hash(threadFirst, &DiffConfig{}) {
			t.Fatal("a UUID-only change altered the digest")
		}
	})
	t.Run("thread state before the UUID stays structural", func(t *testing.T) {
		changed := bytes.Clone(threadFirst)
		changed[headerSize+segmentSize+16] ^= 1
		if hash(changed, &DiffConfig{}) == hash(threadFirst, &DiffConfig{}) {
			t.Fatal("a thread-state change disappeared from the digest")
		}
	})
	t.Run("filtered digest keeps the thread state", func(t *testing.T) {
		changed := bytes.Clone(original)
		changed[headerSize+segmentSize+uuidSize+16] ^= 1
		conf := &DiffConfig{BlockList: []string{"__LLVM"}}
		if hash(changed, conf) == hash(original, conf) {
			t.Fatal("a thread-state change disappeared from the filtered digest")
		}
	})
}

// symbolNormalizationCases pairs names with what the diff normalizer must
// produce. The expected values are those of the unguarded pipeline.
var symbolNormalizationCases = []struct{ in, want string }{
	{"", ""},
	{".", "."},
	{".5", ""},
	{"a..1", "a."},
	{"x.cold.cold", "x"},
	{"a.12cold", "a.12cold"},
	{"f.cold1", "f.cold1"},
	{"g.1.cold.2", "g"},
	{"_objc_msgSend", "_objc_msgSend"},
	{"-[NSObject description]", "-[NSObject description]"},
	{"___foo_block_invoke.323", "___foo_block_invoke"},
	{"___foo_block_invoke.870.cold.1", "___foo_block_invoke"},
	{"_bar.cold", "_bar"},
	{"_bar.cold.cold.2", "_bar"},
	{"_bar.cold2", "_bar.cold2"},
	{"_bar.COLD", "_bar.COLD"},
	{"_name2", "_name2"},
	{"_v1.2.3", "_v1"},
	{"OSLog.12.x", "OSLog.12.x"},
	{".1", ""},
	{"..1", "."},
	{"a.", "a."},
	{"ünïcødé.12", "ünïcødé"},
	{"日本.cold", "日本"},
	{"foo.١٢", "foo.١٢"}, // non-ASCII digits
	{"foo.cold\n", "foo.cold\n"},
	{"foo.12\n", "foo.12\n"},
	{"foo.1\x00", "foo.1\x00"},
	{"foo.\xff1", "foo.\xff1"},
	{"/AppleInternal/Library/BuildRoots/0123abc/Sources/x.o.7", "/AppleInternal/Library/BuildRoots/<BUILDROOT>/Sources/x.o"},
}

// Retain the original regexp only as a differential test oracle.
var generatedSymbolCounterRE = regexp.MustCompile(`(\.cold|\.[0-9]+)+$`)

// unguardedNormalizeSymbolForDiff is the original regexp-based pipeline.
func unguardedNormalizeSymbolForDiff(value string) string {
	return generatedSymbolCounterRE.ReplaceAllString(normalizeBuildPathForDiff(value), "")
}

func TestNormalizeSymbolForDiffMatchesUnguardedPipeline(t *testing.T) {
	for _, tc := range symbolNormalizationCases {
		if ref := unguardedNormalizeSymbolForDiff(tc.in); ref != tc.want {
			t.Fatalf("case %q expects %q, but the unguarded pipeline gives %q", tc.in, tc.want, ref)
		}
		if got := normalizeSymbolForDiff(tc.in); got != tc.want {
			t.Errorf("normalizeSymbolForDiff(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func FuzzNormalizeSymbolForDiffMatchesUnguardedPipeline(f *testing.F) {
	for _, tc := range symbolNormalizationCases {
		f.Add(tc.in)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if got, want := normalizeSymbolForDiff(value), unguardedNormalizeSymbolForDiff(value); got != want {
			t.Fatalf("normalizeSymbolForDiff(%q) = %q, want %q", value, got, want)
		}
	})
}

func TestNormalizeSymbolForDiffGeneratedInputs(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._$"
	tails := []string{"", ".cold", ".0", ".123", ".", "cold", ".cold1", ".12cold"}
	for range 100000 {
		value := make([]byte, rng.IntN(128))
		for i := range value {
			value[i] = alphabet[rng.IntN(len(alphabet))]
		}
		for n := rng.IntN(8); n > 0; n-- {
			value = append(value, tails[rng.IntN(len(tails))]...)
		}
		input := string(value)
		if got, want := normalizeSymbolForDiff(input), generatedSymbolCounterRE.ReplaceAllString(input, ""); got != want {
			t.Fatalf("normalizeSymbolForDiff(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNormalizedSetDifferences(t *testing.T) {
	cases := []struct {
		name     string
		old, new []string
	}{
		{"empty", nil, nil},
		{"added", nil, []string{"z", "a", "a", ""}},
		{"removed", []string{"z", "a", "a", ""}, nil},
		{"overlap", []string{"z", "shared", "shared", "", "a"}, []string{"shared", "b", "b", "", "y"}},
		{"duplicates", []string{"a", "a", "b"}, []string{"b", "a", "b"}},
		{"counters", []string{"block.1", "block.2", "gone.1", "gone.2"}, []string{"block.3", "block.4", "new.1", "new.2"}},
		{"paths", []string{"/AppleInternal/Library/BuildRoots/old/src", "/AppleInternal/Library/BuildRoots/old/src"}, []string{"/AppleInternal/Library/BuildRoots/new/src"}},
		{"timestamps", []string{"12:34:56", "12:34:56", "Jan  1 2025"}, []string{"23:45:01", "Feb  2 2026", "23:45:01"}},
	}
	for _, mode := range []struct {
		name      string
		normalize func(string) string
	}{
		{"symbols", normalizeSymbolForDiff},
		{"cstrings", cstringNormalizer(false)},
		{"cstrings-ignore-timestamps", cstringNormalizer(true)},
	} {
		normalizeAll := func(values []string) []string {
			var normalized []string
			for _, value := range values {
				normalized = append(normalized, mode.normalize(value))
			}
			return normalized
		}
		for _, tc := range cases {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				oldCopy, newCopy := slices.Clone(tc.old), slices.Clone(tc.new)
				oldNorm, newNorm := normalizeAll(tc.old), normalizeAll(tc.new)
				wantAdded := utils.Difference(newNorm, oldNorm)
				wantRemoved := utils.Difference(oldNorm, newNorm)
				slices.Sort(wantAdded)
				slices.Sort(wantRemoved)
				added, removed := sortedDifference(
					normalizedStringSet(tc.old, mode.normalize),
					normalizedStringSet(tc.new, mode.normalize))
				if !slices.Equal(added, wantAdded) || !slices.Equal(removed, wantRemoved) {
					t.Fatalf("got added=%q removed=%q; want added=%q removed=%q", added, removed, wantAdded, wantRemoved)
				}
				if (added == nil) != (wantAdded == nil) || (removed == nil) != (wantRemoved == nil) {
					t.Fatal("empty result nilness changed")
				}
				if !slices.Equal(tc.old, oldCopy) || !slices.Equal(tc.new, newCopy) {
					t.Fatal("input slices changed")
				}
			})
		}
	}
}

func TestEquivalentGatesFieldsOnOptions(t *testing.T) {
	base := DiffInfo{
		Imports: []string{"a"}, CStrings: []string{"c"}, LoadCmdHash: "h", Functions: 1,
		Sections: []section{{Name: "__TEXT.__text", Size: 4}},
		Starts:   []types.Function{{EndAddr: 4}},
	}
	none := DiffConfig{IgnoreLoadCommands: true}
	for _, tc := range []struct {
		name    string
		change  func(*DiffInfo)
		visible DiffConfig
	}{
		{"imports", func(i *DiffInfo) { i.Imports = []string{"b"} }, none},
		{"section size", func(i *DiffInfo) {
			i.Sections = []section{{Name: "__TEXT.__text", Size: 8}}
		}, none},
		{"cstrings", func(i *DiffInfo) { i.CStrings = []string{"d"} },
			DiffConfig{IgnoreLoadCommands: true, CStrings: true}},
		{"starts", func(i *DiffInfo) { i.Starts = []types.Function{{EndAddr: 8}} },
			DiffConfig{IgnoreLoadCommands: true, FuncStarts: true}},
		{"load commands", func(i *DiffInfo) { i.LoadCmdHash = "other" }, DiffConfig{}},
	} {
		changed := base
		tc.change(&changed)
		if base.Equivalent(changed, &tc.visible) {
			t.Errorf("%s: the change is not reported", tc.name)
		}
		always := tc.name == "imports" || tc.name == "section size"
		if !always && !base.Equivalent(changed, &none) {
			t.Errorf("%s: the change is reported without its option", tc.name)
		}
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

type fakeMember struct {
	name string
	data []byte
}

func fakeIPSW(t *testing.T, members ...fakeMember) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, member := range members {
		f, err := w.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fake.ipsw")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fakeIm4p(t *testing.T, payload []byte) []byte {
	t.Helper()
	conf := &img4.CreatePayloadConfig{Type: "fake", Version: "1", Data: payload}
	p, err := img4.CreatePayload(conf)
	if err != nil {
		t.Fatal(err)
	}
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fakeFirmware(t *testing.T, id byte) []byte {
	t.Helper()
	return fakeIm4p(t, syntheticMachO(t, types.MH_EXECUTE, id))
}

func unsupportedBundle(t *testing.T, id uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	header := bundle.Header{Unknown1: id, Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 4}
	for _, value := range []any{header, bundle.Type4{}} {
		if err := binary.Write(&buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	return fakeIm4p(t, buf.Bytes())
}

var firmwareConfig = &DiffConfig{Markdown: true, DiffTool: "go", Verbose: true}

func TestDiffFirmwares(t *testing.T) {
	const exclave = "exclavecore_bundle.fake.im4p"
	oldMembers := []fakeMember{
		{"twice.im4p", fakeFirmware(t, 0x70)}, // the last one of the name counts
		{"twice.im4p", fakeFirmware(t, 0x71)},
		{"shadowed.im4p", fakeFirmware(t, 0x72)},
		{"shadowed.im4p", fakeFirmware(t, 0x73)},
		{"gone.im4p", fakeFirmware(t, 1)},
		{"also gone.im4p", fakeFirmware(t, 1)},
		{exclave, unsupportedBundle(t, 1)},
		{"same.im4p", []byte("garbage")}, // fails if it is decoded
	}
	newMembers := []fakeMember{
		{exclave, unsupportedBundle(t, 2)},
		{"shadowed.im4p", fakeFirmware(t, 0x73)},
		{"twice.im4p", fakeFirmware(t, 0x71)},
		{"twice.im4p", fakeFirmware(t, 0x74)},
		{"new.im4p", fakeFirmware(t, 1)},
		{"also new.im4p", fakeFirmware(t, 1)},
		{"same.im4p", []byte("garbage")},
		{"data.im4p", fakeIm4p(t, []byte("not a Mach-O"))},
	}
	updated := []string{"twice.im4p"}
	for i := range 40 {
		name := fmt.Sprintf("changed%02d.im4p", i)
		updated = append(updated, name)
		oldMembers = append(oldMembers, fakeMember{name, fakeFirmware(t, byte(i))})
		newMembers = append(newMembers, fakeMember{name, fakeFirmware(t, byte(i+1))})
	}
	slices.Sort(updated)

	oldIPSW, newIPSW := fakeIPSW(t, oldMembers...), fakeIPSW(t, newMembers...)
	diff, err := DiffFirmwares(oldIPSW, newIPSW, firmwareConfig)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"also new.im4p", "new.im4p"}; !slices.Equal(diff.New, want) {
		t.Errorf("New = %q, want %q", diff.New, want)
	}
	if want := []string{"also gone.im4p", "gone.im4p"}; !slices.Equal(diff.Removed, want) {
		t.Errorf("Removed = %q, want %q", diff.Removed, want)
	}
	if got := slices.Sorted(maps.Keys(diff.Updated)); !slices.Equal(got, updated) {
		t.Errorf("Updated = %q, want %q", got, updated)
	}
}

func TestDiffFirmwaresReportsFirstError(t *testing.T) {
	var broken []fakeMember
	for i := range 40 {
		broken = append(broken, fakeMember{fmt.Sprintf("m%02d.im4p", i), []byte("garbage")})
	}
	broken[0].data, broken[1].data = fakeFirmware(t, 1), fakeFirmware(t, 2)
	for range 20 {
		_, err := DiffFirmwares(fakeIPSW(t), fakeIPSW(t, broken...), firmwareConfig)
		if err == nil || !strings.Contains(err.Error(), "m02.im4p") {
			t.Fatalf("DiffFirmwares() = %v, want the error of m02.im4p", err)
		}
	}
}

func TestDiffIm4pRecoversPanic(t *testing.T) {
	memory := semaphore.NewWeighted(im4pMemory)
	// It has no archive to read, and its size is more than all of the memory.
	member := &zip.File{FileHeader: zip.FileHeader{UncompressedSize64: 1 << 40}}
	pair := search.Im4pPair{Name: "fake.im4p", New: member}
	if _, err := diffIm4p(pair, firmwareConfig, memory); err == nil ||
		!strings.Contains(err.Error(), "fake.im4p") {
		t.Errorf("diffIm4p() = %v, want an error that names the member", err)
	}
	if !memory.TryAcquire(im4pMemory) {
		t.Error("the memory was not released")
	}
}

func TestIm4pMemoryNeed(t *testing.T) {
	member := func(size uint64) *zip.File {
		return &zip.File{FileHeader: zip.FileHeader{UncompressedSize64: size}}
	}
	for _, tt := range []struct {
		pair search.Im4pPair
		want int64
	}{
		{search.Im4pPair{Old: member(10)}, 40},
		{search.Im4pPair{Old: member(10), New: member(20)}, 80},
		{search.Im4pPair{Old: member(20), New: member(10)}, 80},
		{search.Im4pPair{New: member(im4pMemory/4 - 1)}, im4pMemory - 4},
		{search.Im4pPair{New: member(im4pMemory/4 + 1)}, im4pMemory},
		{search.Im4pPair{New: member(1 << 62)}, im4pMemory}, // 4 times this overflows to 0
		{search.Im4pPair{New: member(math.MaxUint64)}, im4pMemory},
	} {
		if got := im4pMemoryNeed(tt.pair); got != tt.want {
			t.Errorf("im4pMemoryNeed(%+v) = %d, want %d", tt.pair, got, tt.want)
		}
	}
}

func TestGeneratedExclaveKeyFromSkippedBundle(t *testing.T) {
	skipped := map[string]struct{}{
		"Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p": {},
	}

	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "generated exclave app key",
			path: "Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p/exclave_sharedcache",
			want: true,
		},
		{
			name: "base bundle member",
			path: "Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p",
			want: false,
		},
		{
			name: "different bundle variant",
			path: "Firmware/image4/exclavecore_bundle.t8150.RELEASE.restore.im4p/exclave_sharedcache",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatedExclaveKeyFromSkippedBundle(tt.path, skipped); got != tt.want {
				t.Fatalf("generatedExclaveKeyFromSkippedBundle(%q) = %t, want %t", tt.path, got, tt.want)
			}
		})
	}
}

// The Mach-Os of an unsupported bundle are unknown, so those that only the other
// side has are neither new nor removed.
func TestIm4pDifferUnsupportedBundle(t *testing.T) {
	const member = "exclavecore_bundle.fake.im4p"
	files, err := zip.OpenReader(fakeIPSW(t, fakeMember{member, unsupportedBundle(t, 1)}))
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()

	d := newIm4pDiffer(firmwareConfig)
	d.old[member+"/exclave_fake"] = new(DiffInfo)
	d.old[member+"/other"] = new(DiffInfo)
	if _, err := d.run(search.Im4pPair{Name: member, New: files.File[0]}); err != nil {
		t.Fatal(err)
	}
	if want := []string{member + "/other"}; !slices.Equal(d.diff.Removed, want) {
		t.Errorf("Removed = %q, want %q", d.diff.Removed, want)
	}

	d = newIm4pDiffer(firmwareConfig)
	if _, err := d.run(search.Im4pPair{Name: member, Old: files.File[0]}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{member + "/exclave_fake", member + "/other"} {
		if err := d.compare(key, nil); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{member + "/other"}; !slices.Equal(d.diff.New, want) {
		t.Errorf("New = %q, want %q", d.diff.New, want)
	}
}
