package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/types"
)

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

// a2sFromExportedPasses gives the .a2s contents to expect from the exported passes,
// which keep everything they parse.
func a2sFromExportedPasses(t *testing.T, dyldInfo bool, realName string) []byte {
	t.Helper()
	f := a2sFixture(t, dyldInfo)
	if err := errors.Join(f.ParsePublicSymbols(false), f.ParseLocalSyms(false),
		f.ParseAllObjc()); err != nil {
		t.Fatal(err)
	}
	importer := f.Images[0]
	objc := importer.ObjC
	parsed := []int{len(objc.Methods), len(objc.Stubs), len(importer.LocalSymbols)}
	if !slices.Equal(parsed, []int{1, 1, 3}) || importer.m == nil {
		t.Fatalf("exported passes kept %v methods, stubs and locals, Mach-O %p", parsed, importer.m)
	}
	for addr, name := range map[uint64]string{
		a2sTargetAddr: realName, a2sLocalAddr: "_local", a2sSelAddr: "_sel",
		a2sMethodAddr: "testMethod", a2sStubAddr: `j__objc_msgSend(x0, "_sel")`,
	} {
		if got := f.AddressToSymbol.GetValue(addr); got != name {
			t.Fatalf("name at %#x = %q, want %q", addr, got, name)
		}
	}
	var saved bytes.Buffer
	if err := f.AddressToSymbol.Save(&saved); err != nil {
		t.Fatal(err)
	}
	return saved.Bytes()
}

func TestA2SBuildReleasesImagesAndKeepsNames(t *testing.T) {
	for _, tt := range []struct {
		name     string
		dyldInfo bool
		realName string // LC_DYLD_INFO names a re-export at the address it resolves to
	}{{"export trie", false, "_real"}, {"dyld info", true, "_alias"}} {
		t.Run(tt.name, func(t *testing.T) {
			want := a2sFromExportedPasses(t, tt.dyldInfo, tt.realName)
			f := a2sFixture(t, tt.dyldInfo)
			if raw := buildA2S(t, f); !bytes.Equal(raw, want) {
				t.Fatal("the build's .a2s differs from the one the exported passes give")
			}
			requireReleased(t, f)

			requireLookupsParseAgain(t, f)
		})
	}
}

func requireLookupsParseAgain(t *testing.T, f *File) {
	t.Helper()
	importer, target := f.Images[0], f.Images[1]
	// The re-export resolves through the other image, so that is parsed again too.
	alias, err := importer.GetPublicSymbol("_alias")
	if err != nil || alias.Address != a2sTargetAddr {
		t.Fatalf("_alias = %v, %v; want %#x", alias, err, a2sTargetAddr)
	}
	local, err := importer.GetLocalSymbol("_local")
	if err != nil || local.Value != a2sLocalAddr {
		t.Fatalf("_local = %v, %v; want %#x", local, err, a2sLocalAddr)
	}
	if len(target.PublicSymbols) != 1 || len(importer.LocalSymbols) != 3 {
		t.Fatal("parsing again did not give each symbol once")
	}
}

func TestAddPublicNamesBuildsNoSymbolList(t *testing.T) {
	f := a2sFixture(t, false)
	if f.hasDyldInfo() || !a2sFixture(t, true).hasDyldInfo() {
		t.Fatal("hasDyldInfo does not match the fixture")
	}
	if err := f.Images[0].addPublicNames(); err != nil {
		t.Fatal(err)
	}
	for _, image := range f.Images { // the re-export's target is named at the same time
		if !image.Analysis.State.IsExportsDone() || image.PublicSymbols != nil {
			t.Fatalf("%s: symbols %v", image.Name, image.PublicSymbols)
		}
	}
	if got := f.AddressToSymbol.GetValue(a2sTargetAddr); got != "_real" {
		t.Fatalf("name at %#x = %q, want _real", a2sTargetAddr, got)
	}
}

func TestA2SBuildReleasesImagesWhenAPassFails(t *testing.T) {
	for _, tt := range []struct {
		name    string
		corrupt func(*File)
		lost    uint64 // an address the failed pass would have named
	}{
		{"exports", func(f *File) { f.Images[1].LoadAddress = 0 }, a2sTargetAddr},
		{"no locals", func(f *File) {
			header := f.Headers[f.UUID]
			header.LocalSymbolsOffset = 0
			f.Headers[f.UUID] = header
		}, a2sLocalAddr},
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

func TestA2SBuildKeepsPatchInfo(t *testing.T) {
	f := a2sFixture(t, false)
	f.Images[0].PatchableExports = []Patch{PatchableExport{Name: "_patched"}}
	buildA2S(t, f)
	if len(f.Images[0].PatchableExports) != 1 {
		t.Fatal("the build dropped patch info loaded before it")
	}
}

// lookupTogether runs every lookup from several goroutines released at the same moment.
func lookupTogether(t *testing.T, lookups ...func() error) {
	t.Helper()
	const callers = 8
	start := make(chan struct{})
	errs := make(chan error, callers*len(lookups))
	for range callers {
		for _, lookup := range lookups {
			go func() {
				<-start
				errs <- lookup()
			}()
		}
	}
	close(start)
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func publicLookup(image *CacheImage, name string, want uint64) func() error {
	return func() error {
		sym, err := image.GetPublicSymbol(name)
		if err != nil {
			return err
		}
		if sym.Name != name || sym.Address != want {
			return fmt.Errorf("%s = %v, want %#x", name, sym, want)
		}
		return nil
	}
}

func localLookup(image *CacheImage, name string, want uint64) func() error {
	return func() error {
		sym, err := image.GetLocalSymbol(name)
		if err != nil {
			return err
		}
		if sym.Name != name || sym.Value != want {
			return fmt.Errorf("%s = %v, want %#x", name, sym, want)
		}
		return nil
	}
}

func requireSymbolCounts(t *testing.T, image *CacheImage, public, local int) {
	t.Helper()
	if len(image.PublicSymbols) != public || len(image.LocalSymbols) != local {
		t.Fatalf("%s has %d public and %d local symbols, want %d and %d", image.Name,
			len(image.PublicSymbols), len(image.LocalSymbols), public, local)
	}
}

const a2sLookupRounds = 25

func TestConcurrentPublicLookupsAfterA2SBuild(t *testing.T) {
	for range a2sLookupRounds {
		f := a2sFixture(t, false)
		buildA2S(t, f)
		target := f.Images[1]
		lookup := publicLookup(target, "_real", a2sTargetAddr)
		lookupTogether(t, lookup) // cold
		lookupTogether(t, lookup) // warm
		requireSymbolCounts(t, target, 1, 0)
	}
}

func TestConcurrentLocalLookupsAfterA2SBuild(t *testing.T) {
	for range a2sLookupRounds {
		f := a2sFixture(t, false)
		buildA2S(t, f)
		importer := f.Images[0]
		lookup := localLookup(importer, "_local", a2sLocalAddr)
		lookupTogether(t, lookup) // cold
		lookupTogether(t, lookup) // warm
		requireSymbolCounts(t, importer, 0, 3)
	}
}

// Lookups of different kinds and images share the address table, which
// GetSymbolAddress also searches.
func TestConcurrentMixedLookupsAfterA2SBuild(t *testing.T) {
	for range a2sLookupRounds {
		f := a2sFixture(t, false)
		buildA2S(t, f)
		importer, target := f.Images[0], f.Images[1]
		// Without the built names, every lookup has to write to the table.
		f.AddressToSymbol = NewA2STable(0)
		lookupTogether(t,
			publicLookup(importer, "_alias", a2sTargetAddr),
			publicLookup(target, "_real", a2sTargetAddr),
			localLookup(importer, "_local", a2sLocalAddr),
			func() error {
				addr, _, err := f.GetSymbolAddress("_real")
				if err == nil && addr != a2sTargetAddr {
					err = fmt.Errorf("_real is at %#x, want %#x", addr, a2sTargetAddr)
				}
				return err
			})
		requireSymbolCounts(t, importer, 1, 3)
		requireSymbolCounts(t, target, 1, 0)
	}
}

func TestConcurrentLookupsOfReExportCycle(t *testing.T) {
	f := a2sFixture(t, false)
	importer, target := f.Images[0], f.Images[1]
	// With the importer's export trie, the target re-exports from itself.
	target.ExportsTrieAddr = importer.ExportsTrieAddr
	target.ExportsTrieSize = importer.ExportsTrieSize
	buildA2S(t, f)
	lookupTogether(t, publicLookup(importer, "_alias", 0), publicLookup(target, "_alias", 0))
	requireSymbolCounts(t, importer, 1, 0)
	requireSymbolCounts(t, target, 1, 0)
}

func symbolLookup(get func(string) (*Symbol, error), name, image string, want uint64) func() error {
	return func() error {
		sym, err := get(name)
		if err != nil {
			return err
		}
		if sym.Name != name || sym.Image != image || sym.Address != want {
			return fmt.Errorf("%s = %v, want %#x in %s", name, sym, want, image)
		}
		return nil
	}
}

func TestConcurrentGetSymbolAfterA2SBuild(t *testing.T) {
	for range a2sLookupRounds {
		f := a2sFixture(t, false)
		buildA2S(t, f)
		importer, target := f.Images[0], f.Images[1]
		lookupTogether(t,
			symbolLookup(importer.GetSymbol, "_local", importer.Name, a2sLocalAddr),
			symbolLookup(target.GetSymbol, "_real", target.Name, a2sTargetAddr),
			symbolLookup(f.GetSymbol, "_local", importer.Name, a2sLocalAddr))
		requireSymbolCounts(t, importer, 0, 3)
		requireSymbolCounts(t, target, 1, 0)
	}
}

func addressLookup(f *File, name string, want uint64) func() error {
	return func() error {
		addr, _, err := f.GetSymbolAddress(name)
		if err == nil && addr != want {
			err = fmt.Errorf("%s is at %#x, want %#x", name, addr, want)
		}
		return err
	}
}

// requireMethodName fails if the method lost the name the build gave it. Only the ObjC
// pass gives that name; the image's local symbols have a shorter one for the address.
func requireMethodName(t *testing.T, f *File) {
	t.Helper()
	if name := f.AddressToSymbol.GetValue(a2sMethodAddr); name != "testMethod" {
		t.Errorf("name at %#x = %q, want testMethod", a2sMethodAddr, name)
	}
	if err := addressLookup(f, "testMethod", a2sMethodAddr)(); err != nil {
		t.Error(err)
	}
}

func TestParsingAgainKeepsBuiltNames(t *testing.T) {
	for _, tt := range []struct {
		name     string
		dyldInfo bool
		lookup   func(*File) error
	}{
		{"local", false, func(f *File) error {
			return localLookup(f.Images[0], "_local", a2sLocalAddr)()
		}},
		{"public", false, func(f *File) error {
			return publicLookup(f.Images[1], "_real", a2sTargetAddr)()
		}},
		{"public of a re-export target", true, func(f *File) error {
			return publicLookup(f.Images[1], "_real", a2sTargetAddr)()
		}},
		{"public re-export", true, func(f *File) error {
			return publicLookup(f.Images[0], "_alias", a2sTargetAddr)()
		}},
		{"image symbol", false, func(f *File) error {
			image := f.Images[0]
			return symbolLookup(image.GetSymbol, "_local", image.Name, a2sLocalAddr)()
		}},
		{"file symbol", false, func(f *File) error {
			return symbolLookup(f.GetSymbol, "_local", f.Images[0].Name, a2sLocalAddr)()
		}},
		{"address of a missing name", true, func(f *File) error {
			if addr, _, err := f.GetSymbolAddress("_missing"); err == nil {
				return fmt.Errorf("_missing is at %#x", addr)
			}
			return nil
		}},
		{"direct local parse", false, func(f *File) error {
			return f.Images[0].ParseLocalSymbols(false)
		}},
		{"direct public parse", false, func(f *File) error {
			return f.Images[1].ParsePublicSymbols(false)
		}},
		{"direct public parse of a re-export", true, func(f *File) error {
			return f.Images[0].ParsePublicSymbols(false)
		}},
		{"analyze", false, func(f *File) error { return f.Images[0].Analyze() }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := a2sFixture(t, tt.dyldInfo)
			buildA2S(t, f)
			requireReleased(t, f)
			requireMethodName(t, f)
			// Parsing either image again would replace this name.
			f.AddressToSymbol.Set(a2sTargetAddr, "built")
			want := maps.Clone(f.AddressToSymbol.m)
			if err := tt.lookup(f); err != nil {
				t.Fatal(err)
			}
			requireMethodName(t, f)
			if !maps.Equal(f.AddressToSymbol.m, want) {
				t.Errorf("names after parsing again = %v, want %v", f.AddressToSymbol.m, want)
			}
		})
	}
}

func TestLookupNamesOnlyAddressesTheBuildMissed(t *testing.T) {
	f := a2sFixture(t, false)
	buildA2S(t, f)
	delete(f.AddressToSymbol.m, a2sLocalAddr)
	if err := localLookup(f.Images[0], "_local", a2sLocalAddr)(); err != nil {
		t.Fatal(err)
	}
	if name := f.AddressToSymbol.GetValue(a2sLocalAddr); name != "_local" {
		t.Errorf("name at %#x = %q, want _local", a2sLocalAddr, name)
	}
	requireMethodName(t, f)
}

// Until a build finishes, no name is final and the last parse gives the name.
func TestLookupOverridesNamesBeforeA2SBuild(t *testing.T) {
	f := a2sFixture(t, false)
	f.AddressToSymbol.Set(a2sMethodAddr, "early")
	if err := localLookup(f.Images[0], "_local", a2sLocalAddr)(); err != nil {
		t.Fatal(err)
	}
	if name := f.AddressToSymbol.GetValue(a2sMethodAddr); name != "_m" {
		t.Fatalf("name at %#x = %q, want _m", a2sMethodAddr, name)
	}
}

func TestConcurrentLookupsKeepBuiltNames(t *testing.T) {
	for range 32 {
		f := a2sFixture(t, false)
		buildA2S(t, f)
		requireReleased(t, f)
		requireMethodName(t, f)
		lookupTogether(t,
			localLookup(f.Images[0], "_local", a2sLocalAddr),
			addressLookup(f, "testMethod", a2sMethodAddr))
		requireMethodName(t, f)
		requireSymbolCounts(t, f.Images[0], 0, 3)
	}
}

// Building again must give the same names, although the first build's are final.
func TestSecondA2SBuildGivesTheSameNames(t *testing.T) {
	f := a2sFixture(t, true)
	first := buildA2S(t, f)
	f.AddressToSymbol.Set(a2sTargetAddr, "stale")
	if second := buildA2S(t, f); !bytes.Equal(second, first) {
		t.Fatal("the second build's .a2s differs from the first")
	}
}
