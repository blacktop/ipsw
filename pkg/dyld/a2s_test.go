package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-macho/types"
)

func TestA2SChangeCounter(t *testing.T) {
	table := NewA2STable(0)
	table.Set(1, "first")
	version := table.changes
	table.Set(1, "first")
	if table.changes != version {
		t.Fatal("same-name Set advanced the counter")
	}
	table.Set(1, "replacement")
	if table.Len() != 1 || table.changes != version+1 {
		t.Fatal("replacement must advance the counter without changing Len")
	}
	version = table.changes
	table.Set(2, "")
	if table.changes != version+1 {
		t.Fatal("adding an empty name must advance the counter")
	}
	version = table.changes
	var out bytes.Buffer
	if err := table.Save(&out); err != nil {
		t.Fatal(err)
	}
	if table.changes != version {
		t.Fatal("Save mutated the counter")
	}
	path := filepath.Join(t.TempDir(), "cache.a2s")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := table.Load(in, int64(out.Len())); err != nil {
		t.Fatal(err)
	}
	if table.changes != version+1 {
		t.Fatal("Load did not advance the counter")
	}
	version = table.changes
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	if table.changes != version+1 {
		t.Fatal("Close did not advance the counter")
	}
}

// saveAndLoad writes table to a file and loads it back in mmap mode.
func saveAndLoad(t *testing.T, table *A2STable) (*A2STable, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "table.a2s")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Save(out); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	loaded := NewA2STable(0)
	if err := loaded.Load(in, int64(len(raw))); err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { loaded.Close() })
	return loaded, raw
}

func TestA2STableSaveRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names map[uint64]string
	}{
		{"empty", map[uint64]string{}},
		{"mixed lengths and multibyte", map[uint64]string{
			0x1000: "_a",
			0x0800: "",
			0x2000: "日本語シンボル",
			0x3000: "ü",
			0x4000: strings.Repeat("_long", 64),
			0x5000: "-[NSObject description]",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewA2STable(0)
			wantSize := 0
			for addr, name := range tc.names {
				table.Set(addr, name)
				wantSize += len(name) + 1
			}
			loaded, raw := saveAndLoad(t, table)
			if got := int(binary.LittleEndian.Uint32(raw[8:12])); got != wantSize {
				t.Errorf("string table size = %d, want %d", got, wantSize)
			}
			got := map[uint64]string{}
			loaded.Range(func(addr uint64, name string) bool {
				got[addr] = name
				return true
			})
			if !maps.Equal(got, tc.names) {
				t.Errorf("round trip = %v, want %v", got, tc.names)
			}
		})
	}
}

func TestA2SStringTableSizeLimit(t *testing.T) {
	names := map[uint64]string{1: "ab", 2: "c"} // 3 + 2 bytes with terminators
	if size, err := a2sStringTableSize(names, 5); err != nil || size != 5 {
		t.Errorf("at the limit: size %d, err %v; want 5, nil", size, err)
	}
	if _, err := a2sStringTableSize(names, 4); err == nil {
		t.Error("a table one byte over the limit was accepted")
	}
	if size, err := a2sStringTableSize(map[uint64]string{}, 0); err != nil || size != 0 {
		t.Errorf("empty table: size %d, err %v; want 0, nil", size, err)
	}
}

// TestA2STableSaveOrdersFullRangeAddresses covers addresses that a signed or
// subtracting comparison would misorder; lookups in the loaded table binary
// search the saved order. The two-entry tables force the sort to compare a
// pair more than 1<<63 apart.
func TestA2STableSaveOrdersFullRangeAddresses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names map[uint64]string
	}{
		{"across the range", map[uint64]string{
			0:                  "_zero",
			1:                  "_one",
			0x180000000:        "_cache",
			math.MaxInt64 - 1:  "_below_sign",
			math.MaxInt64:      "_max_signed",
			1 << 63:            "_sign_bit",
			1<<63 + 0x1000:     "_above_sign",
			math.MaxUint64 - 1: "_below_max",
			math.MaxUint64:     "_max",
		}},
		{"one and max", map[uint64]string{1: "_one", math.MaxUint64: "_max"}},
		{"low and above the sign bit", map[uint64]string{0x10: "_low", 1<<63 + 0x20: "_high"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := NewA2STable(0)
			for addr, name := range tc.names {
				table.Set(addr, name)
			}
			loaded, _ := saveAndLoad(t, table)
			var addrs []uint64
			loaded.Range(func(addr uint64, _ string) bool {
				addrs = append(addrs, addr)
				return true
			})
			if len(addrs) != len(tc.names) || !slices.IsSorted(addrs) {
				t.Fatalf("saved addresses = %#x, want %d addresses in ascending order", addrs, len(tc.names))
			}
			for addr, want := range tc.names {
				if got, ok := loaded.Get(addr); !ok || got != want {
					t.Errorf("Get(%#x) = %q, %v; want %q", addr, got, ok, want)
				}
			}
		})
	}
}

func TestA2SLoadedUnion(t *testing.T) {
	original := NewA2STable(0)
	original.Set(20, "untouched")
	original.Set(40, "old")
	original.Set(60, "tail")
	table, _ := saveAndLoad(t, original)
	version := table.changes
	table.Set(20, "untouched")
	if table.changes != version {
		t.Error("unchanged mmap value advanced revision")
	}
	table.Set(10, "new")
	table.Set(40, "replacement")
	if table.changes != version+2 {
		t.Error("union mutations must advance revision exactly twice")
	}
	want := map[uint64]string{10: "new", 20: "untouched", 40: "replacement", 60: "tail"}
	for addr, name := range want {
		if got, ok := table.Get(addr); !ok || got != name {
			t.Errorf("Get(%d) = %q, %v; want %q", addr, got, ok, name)
		}
		if !table.Has(addr) || table.GetValue(addr) != name {
			t.Errorf("Has/GetValue(%d) missing %q", addr, name)
		}
	}
	if table.Has(30) || table.GetValue(30) != "" {
		t.Error("missing address found")
	}
	if table.Len() != len(want) {
		t.Errorf("Len = %d, want %d", table.Len(), len(want))
	}
	var addresses []uint64
	got := map[uint64]string{}
	table.Range(func(addr uint64, name string) bool {
		addresses = append(addresses, addr)
		got[addr] = name
		return true
	})
	if !slices.Equal(addresses, []uint64{10, 20, 40, 60}) || !maps.Equal(got, want) {
		t.Errorf("Range = %v, %v", addresses, got)
	}
	calls := 0
	table.Range(func(uint64, string) bool { calls++; return false })
	if calls != 1 {
		t.Errorf("early stop called %d times", calls)
	}
	loaded, raw := saveAndLoad(t, table)
	for addr, name := range want {
		if value, ok := loaded.Get(addr); !ok || value != name {
			t.Errorf("round-trip Get(%d) = %q, %v", addr, value, ok)
		}
	}
	_, again := saveAndLoad(t, loaded)
	if !bytes.Equal(raw, again) {
		t.Error("loaded union save is not byte-identical")
	}
	fresh := NewA2STable(0)
	for addr, name := range want {
		fresh.Set(addr, name)
	}
	for range 10 {
		var out bytes.Buffer
		if err := fresh.Save(&out); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, out.Bytes()) {
			t.Error("fresh and loaded union serialization differs")
		}
	}
	strBase := a2sHeaderSize + len(want)*a2sEntrySize
	if string(raw[strBase:]) != "new\x00untouched\x00replacement\x00tail\x00" {
		t.Errorf("names not in address order: %q", raw[strBase:])
	}
}

func TestA2SSaveAddressOrderNames(t *testing.T) {
	table := NewA2STable(0)
	table.Set(1, "z")
	table.Set(2, "a")
	table.Set(3, "a")
	table.Set(4, "")
	var out bytes.Buffer
	if err := table.Save(&out); err != nil {
		t.Fatal(err)
	}
	raw := out.Bytes()
	if got := string(raw[a2sHeaderSize+4*a2sEntrySize:]); got != "z\x00a\x00a\x00\x00" {
		t.Errorf("string table = %q, want address order", got)
	}
	for i, want := range []uint32{0, 2, 4, 6} {
		if got := binary.LittleEndian.Uint32(raw[a2sHeaderSize+i*a2sEntrySize+8:]); got != want {
			t.Errorf("entry %d offset = %d, want %d", i, got, want)
		}
	}
	var again bytes.Buffer
	if err := table.Save(&again); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, again.Bytes()) {
		t.Error("saving the same table twice is not byte-identical")
	}
}

func TestReadStringPoolMappedMatchesBuffered(t *testing.T) {
	long := strings.Repeat("x", 1500)
	data := []byte("head\x00name\x00" + long + "\x00tail")
	path := filepath.Join(t.TempDir(), "pool")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	mapped, closer, _, err := openCacheFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	buffered := strings.NewReader(string(data))

	size := int64(len(data))
	for _, tt := range []struct{ base, size, idx int64 }{
		{5, size - 5, 0},          // pool base offset
		{0, size, 4},              // empty string
		{0, size, 10},             // longer than the initial buffer
		{0, 7, 5},                 // ends at the pool's end without a NUL
		{0, size + 100, size - 2}, // ends at the file's end
		{0, size + 100, size + 5}, // past the file
		{0, size, size},           // past the pool
	} {
		want, _, wantErr := readStringPool(buffered, tt.base, tt.size, tt.idx, nil)
		got, _, gotErr := readStringPool(mapped, tt.base, tt.size, tt.idx, nil)
		if got != want || errText(gotErr) != errText(wantErr) {
			t.Errorf("%+v: mapped = %q, %v; buffered = %q, %v", tt, got, gotErr, want, wantErr)
		}
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

const (
	a2sBase       = uint64(0x180000000)
	a2sTargetAddr = a2sBase + 0x1020
	a2sMethodAddr = a2sBase + 0x500
	a2sSelAddr    = a2sBase + 0x640
	a2sStubAddr   = a2sBase + 0x700
	a2sLocalAddr  = a2sBase + 0x800
)

// putCacheDylib writes a Mach-O header at off with a __TEXT and a __LINKEDIT segment,
// a load command for libTarget and, if exports is not empty, LC_DYLD_INFO_ONLY.
func putCacheDylib(t *testing.T, data []byte, off int, exports []byte, secs ...types.Section64) {
	t.Helper()
	var cmds bytes.Buffer
	write := func(values ...any) {
		t.Helper()
		for _, value := range values {
			if err := binary.Write(&cmds, binary.LittleEndian, value); err != nil {
				t.Fatal(err)
			}
		}
	}
	text := types.Segment64{
		LoadCmd: types.LC_SEGMENT_64, Addr: a2sBase + uint64(off), Memsz: 0x1000,
		Offset: uint64(off), Filesz: 0x1000, Nsect: uint32(len(secs)),
	}
	text.Len = uint32(binary.Size(text) + len(secs)*binary.Size(types.Section64{}))
	copy(text.Name[:], "__TEXT")
	write(text)
	for _, sec := range secs {
		copy(sec.Seg[:], "__TEXT")
		write(sec)
	}
	linkedit := types.Segment64{
		LoadCmd: types.LC_SEGMENT_64, Addr: a2sBase + 0x2000, Memsz: 0x1000,
		Offset: 0x2000, Filesz: 0x1000,
	}
	linkedit.Len = uint32(binary.Size(linkedit))
	copy(linkedit.Name[:], "__LINKEDIT")
	path := make([]byte, 32)
	copy(path, "/usr/lib/libTarget.dylib")
	dylib := types.DylibCmd{LoadCmd: types.LC_LOAD_DYLIB}
	dylib.NameOffset = uint32(binary.Size(dylib))
	dylib.Len = dylib.NameOffset + uint32(len(path))
	write(linkedit, dylib, path)
	count := uint32(3)
	if len(exports) > 0 {
		info := types.DyldInfoOnlyCmd{LoadCmd: types.LC_DYLD_INFO_ONLY,
			ExportOff: 0x2000, ExportSize: uint32(len(exports))}
		info.Len = uint32(binary.Size(info))
		write(info)
		count++
	}
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_DYLIB,
		NCommands: count, SizeCommands: uint32(cmds.Len()), Flags: types.DylibInCache,
	}
	n := header.Put(data[off:], binary.LittleEndian)
	copy(data[off+n:], cmds.Bytes())
}

func a2sSection(name string, off, size uint64) types.Section64 {
	sec := types.Section64{Addr: a2sBase + off, Offset: uint32(off), Size: size}
	copy(sec.Name[:], name)
	return sec
}

// a2sFixture is a two-image cache in which each .a2s pass names something. The
// importer comes first, so its re-export reads an image the loop has not reached.
// With dyldInfo the importer's exports are in LC_DYLD_INFO_ONLY as well, as in old
// caches. It contains no real device data.
func a2sFixture(t *testing.T, dyldInfo bool) *File {
	t.Helper()
	data := make([]byte, 0x4000)
	// Export tries: _alias re-exports _real from the first import, _real is at +0x20.
	importer := []byte("\x00\x01_alias\x00\x0a\x08\x08\x01_real\x00\x00")
	target := []byte("\x00\x01_real\x00\x09\x02\x00\x20\x00")
	copy(data[0x2000:], importer)
	copy(data[0x2100:], target)
	var infoExports []byte
	if dyldInfo {
		infoExports = importer
	}
	putCacheDylib(t, data, 0, infoExports,
		a2sSection("__objc_methlist", 0x600, 32), a2sSection("__objc_stubs", 0x700, 12),
		a2sSection("__text", 0x900, 0))
	putCacheDylib(t, data, 0x1000, nil)

	binary.LittleEndian.PutUint32(data[0x600:], 24) // absolute method entry size
	binary.LittleEndian.PutUint32(data[0x604:], 1)
	binary.LittleEndian.PutUint64(data[0x608:], a2sSelAddr)
	binary.LittleEndian.PutUint64(data[0x610:], a2sBase+0x660)
	binary.LittleEndian.PutUint64(data[0x618:], a2sMethodAddr)
	copy(data[0x640:], "testMethod\x00")
	copy(data[0x660:], "v16@0:8\x00")
	// adrp x16, 0x180000000; add x16, x16, #0x640; br x16
	for n, instruction := range []uint32{0x90000010, 0x91190210, 0xd61f0200} {
		binary.LittleEndian.PutUint32(data[0x700+n*4:], instruction)
	}

	// Locals of the importer: the selector string and a private function, then a
	// short name for the method, which the longer method name must override.
	pool := []byte("\x00_sel\x00_local\x00_m\x00")
	for n, local := range []struct {
		name  uint32
		value uint64
	}{{1, a2sSelAddr}, {6, a2sLocalAddr}, {13, a2sMethodAddr}} {
		binary.LittleEndian.PutUint32(data[0x2200+n*16:], local.name)
		data[0x2204+n*16] = 0x0e
		binary.LittleEndian.PutUint64(data[0x2208+n*16:], local.value)
	}
	copy(data[0x2300:], pool)

	header := CacheHeader{LocalSymbolsOffset: 1, SharedRegionStart: a2sBase}
	copy(header.Magic[:], "dyld_v1  arm64e")
	f := fileReading(data)
	f.Headers = map[types.UUID]CacheHeader{f.UUID: header}
	f.Mappings = map[types.UUID]cacheMappings{
		f.UUID: {{Address: a2sBase, Size: uint64(len(data))}}}
	f.MappingsWithSlideInfo = map[types.UUID]cacheMappingsWithSlideInfo{
		f.UUID: {{Address: a2sBase, Size: uint64(len(data))}}}
	f.SlideInfo = &CacheSlideInfo2{}
	f.LocalSymInfo.NListFileOffset = 0x2200
	f.LocalSymInfo.StringsFileOffset = 0x2300
	f.LocalSymInfo.StringsSize = uint32(len(pool))
	// Every ObjC table is in the zeroed tail of the cache, so all are empty.
	f.objcOptOnce.Do(func() {
		f.objcOpt = &ObjCOptimizationHeader{
			Version: 1, HeaderInfoRoCacheOffset: 0x3000, SelectorHashTableCacheOffset: 0x3000,
			ClassHashTableCacheOffset: 0x3000, ProtocolHashTableCacheOffset: 0x3000,
		}
	})
	for n, name := range []string{"/usr/lib/libImporter.dylib", "/usr/lib/libTarget.dylib"} {
		image := &CacheImage{Name: name, Index: uint32(n), cache: f, cuuid: f.UUID}
		image.LoadAddress = a2sBase + uint64(n)*0x1000
		image.TextSegmentSize = 0x1000
		image.ExportsTrieAddr = a2sBase + 0x2000 + uint64(n)*0x100
		image.ExportsTrieSize = uint32([]int{len(importer), len(target)}[n])
		f.Images = append(f.Images, image)
	}
	f.Images[0].NlistCount = 3
	return f
}

// requireReleased fails if an image still holds anything the build parsed.
func requireReleased(t *testing.T, f *File) {
	t.Helper()
	for _, i := range f.Images {
		state := &i.Analysis.State
		for what, held := range map[string]bool{
			"Mach-O": i.m != nil, "partial Mach-O": i.pm != nil,
			"public symbols": i.PublicSymbols != nil, "local symbols": i.LocalSymbols != nil,
			"ObjC methods": i.ObjC.Methods != nil, "ObjC stubs": i.ObjC.Stubs != nil,
			"exports flag": state.IsExportsDone(), "privates flag": state.IsPrivatesDone(),
			"ObjC flag": state.IsObjcDone(),
		} {
			if held {
				t.Errorf("%s still has its %s", i.Name, what)
			}
		}
	}
}

func buildA2S(t *testing.T, f *File) []byte {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir()) // no saved cache to fall back to
	path := filepath.Join(t.TempDir(), "cache.a2s")
	if err := f.OpenOrCreateA2SCache(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestA2SBuildReleasesImagesAndKeepsNames(t *testing.T) {
	for _, tt := range []struct {
		name     string
		dyldInfo bool
		realName string // LC_DYLD_INFO names a re-export at the address it resolves to
	}{{"export trie", false, "_real"}, {"dyld info", true, "_alias"}} {
		t.Run(tt.name, func(t *testing.T) {
			f := a2sFixture(t, tt.dyldInfo)
			f.Images[0].PatchableExports = []Patch{PatchableExport{Name: "_patched"}}
			built := buildA2S(t, f)
			requireReleased(t, f)
			if len(f.Images[0].PatchableExports) != 1 {
				t.Error("the build dropped patch info loaded before it")
			}
			for addr, name := range map[uint64]string{
				a2sTargetAddr: tt.realName, a2sLocalAddr: "_local", a2sSelAddr: "_sel",
				a2sMethodAddr: "testMethod", a2sStubAddr: `j__objc_msgSend(x0, "_sel")`,
			} {
				if got := f.AddressToSymbol.GetValue(addr); got != name {
					t.Errorf("name at %#x = %q, want %q", addr, got, name)
				}
			}

			kept := a2sFixture(t, tt.dyldInfo)
			if err := errors.Join(kept.ParsePublicSymbols(false), kept.ParseLocalSyms(false),
				kept.ParseAllObjc()); err != nil {
				t.Fatal(err)
			}
			var saved bytes.Buffer
			if err := kept.AddressToSymbol.Save(&saved); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(built, saved.Bytes()) {
				t.Error("the build's .a2s differs from the one the exported passes give")
			}

			f.AddressToSymbol.Set(a2sTargetAddr, "stale")
			if !bytes.Equal(buildA2S(t, f), built) {
				t.Error("building again kept a name of the first build")
			}
		})
	}
}

func TestA2SBuildReleasesImagesWhenAPassFails(t *testing.T) {
	for _, tt := range []struct {
		name    string
		corrupt func(*File)
		lost    uint64 // an address the failed pass would have named
	}{
		{"exports", func(f *File) { f.Images[1].LoadAddress = 0 }, a2sTargetAddr},
		{"no locals", func(f *File) { f.Headers[f.UUID] = CacheHeader{} }, a2sLocalAddr},
		{"objc", func(f *File) { f.objcOptErr = errors.New("no header") }, a2sStubAddr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := a2sFixture(t, false)
			tt.corrupt(f)
			buildA2S(t, f)
			requireReleased(t, f)
			if name, ok := f.AddressToSymbol.Get(tt.lost); ok {
				t.Fatalf("the pass did not fail: %#x is named %q", tt.lost, name)
			}
		})
	}
}

type a2sLookup struct {
	want uint64
	get  func() (uint64, error)
}

// a2sLookups gives each kind of symbol lookup, all of which parse images again.
func a2sLookups(f *File) map[string]a2sLookup {
	importer, target := f.Images[0], f.Images[1]
	address := func(sym *Symbol, err error) (uint64, error) {
		if err != nil {
			return 0, err
		}
		return sym.Address, nil
	}
	return map[string]a2sLookup{
		"re-export": {a2sTargetAddr, func() (uint64, error) {
			return address(importer.GetPublicSymbol("_alias"))
		}},
		"public": {a2sTargetAddr, func() (uint64, error) {
			return address(target.GetPublicSymbol("_real"))
		}},
		"local": {a2sLocalAddr, func() (uint64, error) {
			sym, err := importer.GetLocalSymbol("_local")
			if err != nil {
				return 0, err
			}
			return sym.Value, nil
		}},
		"image local": {a2sLocalAddr, func() (uint64, error) {
			return address(importer.GetSymbol("_local"))
		}},
		"image public": {a2sTargetAddr, func() (uint64, error) {
			return address(target.GetSymbol("_real"))
		}},
		"file": {a2sLocalAddr, func() (uint64, error) { return address(f.GetSymbol("_local")) }},
		"address": {a2sTargetAddr, func() (uint64, error) {
			addr, _, err := f.GetSymbolAddress("_real")
			return addr, err
		}},
		"parse": {0, func() (uint64, error) {
			return 0, errors.Join(target.ParsePublicSymbols(false), importer.Analyze())
		}},
	}
}

func TestLookupsAfterA2SBuildKeepItsNames(t *testing.T) {
	for _, dyldInfo := range []bool{false, true} {
		for name := range a2sLookups(a2sFixture(t, dyldInfo)) {
			f := a2sFixture(t, dyldInfo)
			buildA2S(t, f)
			// Parsing either image again would replace this name.
			f.AddressToSymbol.Set(a2sTargetAddr, "built")
			want := maps.Clone(f.AddressToSymbol.m)
			lookup := a2sLookups(f)[name]
			if addr, err := lookup.get(); err != nil || addr != lookup.want {
				t.Errorf("%s, dyld info %t: %#x, %v; want %#x",
					name, dyldInfo, addr, err, lookup.want)
			}
			if !maps.Equal(f.AddressToSymbol.m, want) {
				t.Errorf("%s, dyld info %t: names = %v, want %v",
					name, dyldInfo, f.AddressToSymbol.m, want)
			}
		}
	}
}

func TestLookupNamesAddressesTheA2SBuildMissed(t *testing.T) {
	f := a2sFixture(t, false)
	requireNames := func(method string) {
		t.Helper()
		if _, err := f.Images[0].GetLocalSymbol("_local"); err != nil {
			t.Fatal(err)
		}
		names := f.AddressToSymbol
		if names.GetValue(a2sLocalAddr) != "_local" || names.GetValue(a2sMethodAddr) != method {
			t.Fatalf("names = %v, want _local and %s", names.m, method)
		}
	}
	// Until a build finishes, the last parse gives the name.
	f.AddressToSymbol.Set(a2sMethodAddr, "early")
	requireNames("_m")
	buildA2S(t, f)
	delete(f.AddressToSymbol.m, a2sLocalAddr)
	requireNames("testMethod")
}

func TestConcurrentLookupsAfterA2SBuild(t *testing.T) {
	for round := range 50 {
		f := a2sFixture(t, false)
		buildA2S(t, f)
		if round%2 == 0 { // without the built names, every lookup writes to the table
			f.AddressToSymbol = NewA2STable(0)
		}
		lookups := a2sLookups(f)
		delete(lookups, "parse") // only lookups may run at the same time
		start := make(chan struct{})
		var wg sync.WaitGroup
		for name, lookup := range lookups {
			for range 8 {
				wg.Go(func() {
					<-start
					if addr, err := lookup.get(); err != nil || addr != lookup.want {
						t.Errorf("%s: %#x, %v; want %#x", name, addr, err, lookup.want)
					}
				})
			}
		}
		close(start)
		wg.Wait()
		importer, target := f.Images[0], f.Images[1]
		got := []int{len(importer.PublicSymbols), len(importer.LocalSymbols), len(target.PublicSymbols)}
		if !slices.Equal(got, []int{1, 3, 1}) {
			t.Fatalf("symbols parsed = %v, want each once", got)
		}
	}
}

func TestLookupsOfReExportCycle(t *testing.T) {
	f := a2sFixture(t, false)
	importer, target := f.Images[0], f.Images[1]
	// With the importer's export trie, the target re-exports from itself.
	target.ExportsTrieAddr = importer.ExportsTrieAddr
	target.ExportsTrieSize = importer.ExportsTrieSize
	buildA2S(t, f)
	var wg sync.WaitGroup
	for _, image := range []*CacheImage{importer, target, importer, target} {
		wg.Go(func() {
			if sym, err := image.GetPublicSymbol("_alias"); err != nil || sym.Address != 0 {
				t.Errorf("%s: _alias = %v, %v; want address 0", image.Name, sym, err)
			}
		})
	}
	wg.Wait()
}
