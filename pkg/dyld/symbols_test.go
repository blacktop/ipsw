package dyld

import (
	"bytes"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
)

func TestPublicSymbolAddressPublication(t *testing.T) {
	t.Run("trie", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sym  trie.TrieExport
			want bool
		}{
			{"regular export", trie.TrieExport{Name: "__platform_bzero", Address: 0x180001000}, true},
			{"resolved re-export", trie.TrieExport{Name: "_bzero", Address: 0x180001000, Flags: types.EXPORT_SYMBOL_FLAGS_REEXPORT}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := shouldPublishTrieAddress(tc.sym); got != tc.want {
					t.Fatalf("shouldPublishTrieAddress(%+v) = %v, want %v", tc.sym, got, tc.want)
				}
			})
		}
	})
	t.Run("symtab", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sym  macho.Symbol
			want bool
		}{
			{"defined symbol", macho.Symbol{Name: "_defined", Type: types.N_SECT | types.N_EXT, Sect: 1, Value: 0x180001000}, true},
			{"undefined symbol", macho.Symbol{Name: "_undefined", Type: types.N_UNDF | types.N_EXT}, false},
			{"absolute zero symbol", macho.Symbol{Name: "__swift_retainRelease_slowpath_mask_v1", Type: types.N_ABS | types.N_EXT}, false},
			{"absolute nonzero symbol", macho.Symbol{Name: "_constant", Type: types.N_ABS | types.N_EXT, Value: 42}, false},
			{"indirect symbol", macho.Symbol{Name: "_alias", Type: types.N_INDR | types.N_EXT, Value: 42}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := shouldPublishSymtabAddress(tc.sym); got != tc.want {
					t.Fatalf("shouldPublishSymtabAddress(%+v) = %v, want %v", tc.sym, got, tc.want)
				}
			})
		}
	})
}

func TestStubIslandsSkipZeroTargets(t *testing.T) {
	table := NewA2STable(0)
	table.Set(0, "_not_a_destination")
	table.Set(1, "_named_target")
	f := &File{AddressToSymbol: table, islandStubs: map[uint64]uint64{10: 0, 20: 1}}
	for range 2 { // Exercise both cache construction and reuse.
		got, err := f.GetStubIslands()
		if err != nil {
			t.Fatal(err)
		}
		if want := map[uint64]string{20: "_named_target"}; !maps.Equal(got, want) {
			t.Fatalf("names = %v, want %v", got, want)
		}
	}
}

// Keep an uncached naming loop as an independent reference for the real-cache
// replay as well as the synthetic invalidation tests.
func uncachedStubNames(f *File) map[uint64]string {
	names := make(map[uint64]string)
	for stub, target := range f.islandStubs {
		if target == 0 {
			continue
		}
		if name, ok := f.AddressToSymbol.Get(target); ok {
			names[stub] = name
		}
	}
	return names
}

func TestStubNamesInvalidation(t *testing.T) {
	table := NewA2STable(0)
	table.Set(1, "first")
	f := &File{AddressToSymbol: table, islandStubs: map[uint64]uint64{10: 1, 20: 2}}
	check := func() map[uint64]string {
		t.Helper()
		got, err := f.GetStubIslands()
		if err != nil {
			t.Fatal(err)
		}
		if want := uncachedStubNames(f); !maps.Equal(got, want) {
			t.Fatalf("names = %v, want %v", got, want)
		}
		return got
	}
	got := check()
	cached := table.stubNames
	got[10] = "caller replacement"
	got[99] = "caller addition"
	delete(got, 10)
	check()
	if table.stubNames != cached {
		t.Fatal("unchanged table rebuilt cache")
	}
	table.Set(1, "first")
	check()
	if table.stubNames != cached {
		t.Fatal("same-name Set invalidated cache")
	}
	table.Set(1, "replacement")
	if table.Len() != 1 {
		t.Fatal("replacement changed Len")
	}
	check()
	if table.stubNames == cached {
		t.Fatal("different-name Set reused stale cache")
	}
	table.Set(2, "added")
	check()
	f.islandStubs[30] = 2
	if got := check(); got[30] != "added" {
		t.Fatal("island count change reused stale cache")
	}
	// A table can be attached to another File with the same island count.
	other := &File{AddressToSymbol: table, islandStubs: map[uint64]uint64{40: 1, 50: 2, 60: 2}}
	if names, err := other.GetStubIslands(); err != nil || !maps.Equal(names, uncachedStubNames(other)) {
		t.Fatalf("shared table leaked another File's names: %v, %v", names, err)
	}
	check()

	// Loading a different table with identical cardinality must invalidate.
	replacement := NewA2STable(0)
	replacement.Set(1, "loaded")
	replacement.Set(2, "loaded too")
	path := filepath.Join(t.TempDir(), "cache.a2s")
	in, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := replacement.Save(in); err != nil {
		t.Fatal(err)
	}
	info, err := in.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Load(in, info.Size()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { table.Close() })
	if got := check(); got[10] != "loaded" {
		t.Fatal("Load reused stale cache")
	}
	if err := table.Close(); err != nil {
		t.Fatal(err)
	}
	if got := check(); len(got) != 0 {
		t.Fatal("Close reused stale cache")
	}
}

func TestStubNamesConcurrentReaders(t *testing.T) {
	table := NewA2STable(0)
	table.Set(1, "name")
	f := &File{AddressToSymbol: table, islandStubs: map[uint64]uint64{10: 1}}
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			names, err := f.GetStubIslands()
			if err != nil || names[10] != "name" {
				t.Errorf("names = %v, err = %v", names, err)
			}
			names[10] = "private to caller"
		})
	}
	readers.Wait()
}

func TestParseTrieExportsRejectsCycles(t *testing.T) {
	_, err := parseTrieExports([]byte{
		0x00,      // no terminal
		0x01,      // one child
		'A', 0x00, // edge
		0x00, // child offset points back to root
	}, 0)
	if err == nil {
		t.Fatal("expected cycle error")
	}
	if !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}
}

func TestParseTrieExportsUsesUlebTerminalSizeWidth(t *testing.T) {
	data := []byte{0x82, 0x01} // terminal size 130, encoded in two bytes
	terminal := make([]byte, 130)
	terminal[0] = 0x00 // regular export flags
	terminal[1] = 0x05 // exported address delta
	terminal[129] = 0x01
	data = append(data, terminal...)
	data = append(data, 0x00) // no children

	exports, err := parseTrieExports(data, 0x1000)
	if err != nil {
		t.Fatalf("parseTrieExports returned error: %v", err)
	}
	if len(exports) != 1 {
		t.Fatalf("expected 1 export, got %d", len(exports))
	}
	if exports[0].Address != 0x1005 {
		t.Fatalf("expected address 0x1005, got %#x", exports[0].Address)
	}
}

func TestParseTrieExportsRejectsOversizedTerminal(t *testing.T) {
	_, err := parseTrieExports([]byte{
		0x03,       // terminal size claims three bytes
		0x00, 0x01, // terminal data has no room for child count
	}, 0)
	if err == nil {
		t.Fatal("expected oversized terminal error")
	}
	if !strings.Contains(err.Error(), "exceeds trie size") {
		t.Fatalf("expected bounds error, got %v", err)
	}
}

func TestGetPublicSymbolDuringReentrantParse(t *testing.T) {
	img := &CacheImage{
		Name: "/usr/lib/libA.dylib",
		PublicSymbols: []*Symbol{
			{Name: "_foo", Address: 0x1000},
		},
	}
	if !img.Analysis.State.BeginExports() {
		t.Fatal("failed to mark image as parsing")
	}
	defer img.Analysis.State.FinishExports(false)

	sym, err := img.GetPublicSymbol("_foo")
	if err != nil {
		t.Fatalf("GetPublicSymbol returned error: %v", err)
	}
	if sym.Address != 0x1000 {
		t.Fatalf("expected address 0x1000, got %#x", sym.Address)
	}

	if _, err := img.GetPublicSymbol("_missing"); err == nil {
		t.Fatal("expected missing symbol error")
	}
}

func TestCStringReaders(t *testing.T) {
	long := strings.Repeat("x", 10000)
	data := []byte("\x00name\x00" + long + "\x00unterminated")
	path := filepath.Join(t.TempDir(), "cache")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	mapped, closer, _, err := openCacheFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closer.Close() })

	readers := map[string]io.ReaderAt{"mapped": mapped, "unmapped": bytes.NewReader(data)}
	for kind, r := range readers {
		t.Run(kind, func(t *testing.T) {
			f := fileReading(data)
			f.r[f.UUID] = r
			f.Mappings = map[types.UUID]cacheMappings{f.UUID: {{
				Address: 0x1000, Size: uint64(len(data))}}}
			for _, tt := range []struct {
				off     uint64
				want    string
				wantErr bool
			}{
				{off: 0, want: ""},
				{off: 1, want: "name"},
				{off: 6, want: long},
				{off: uint64(len(data) - 12), wantErr: true},
				{off: uint64(len(data)), wantErr: true},
			} {
				byAddr, addrErr := f.GetCString(0x1000 + tt.off)
				byOff, offErr := f.GetCStringAtOffsetForUUID(f.UUID, tt.off)
				if byAddr != tt.want || byOff != tt.want ||
					(addrErr != nil) != tt.wantErr || (offErr != nil) != tt.wantErr {
					t.Errorf("offset %d: got %d bytes, %v by address; %d bytes, %v by offset",
						tt.off, len(byAddr), addrErr, len(byOff), offErr)
				}
			}
		})
	}
}

func TestFileSymbolLookupsSearchEveryImage(t *testing.T) {
	parsed := func(name string, symbols ...*Symbol) *CacheImage {
		image := &CacheImage{Name: name, PublicSymbols: symbols}
		image.Analysis.State.SetPrivates(true)
		image.Analysis.State.SetExports(true)
		return image
	}
	shared := &Symbol{Name: "_foo", Address: 0x1000}
	indirect := func(name string) *Symbol { // its address is a string table offset
		kind := types.N_INDR | types.N_EXT
		return &Symbol{Name: name, Address: 42, Kind: SYMTAB, Type: kind.String("")}
	}
	f := &File{
		AddressToSymbol: NewA2STable(0),
		Images: cacheImages{
			parsed("/usr/lib/libA.dylib"),
			parsed("/usr/lib/libImporter.dylib", &Symbol{Name: "_bar"}, &Symbol{Name: "_foo"}),
			parsed("/usr/lib/libAlias.dylib", indirect("_alias"),
				&Symbol{Name: "_alias", Address: 0x2000, Kind: EXPORT}, indirect("_foo")),
			parsed("/usr/lib/libB.dylib", shared),
		},
	}

	for lookup, get := range map[string]func(string) (*Symbol, error){
		"GetSymbol":        f.GetSymbol,
		"FindPublicSymbol": f.FindPublicSymbol,
		"GetSymbolAddress": func(name string) (*Symbol, error) {
			addr, img, err := f.GetSymbolAddress(name)
			if err != nil {
				return nil, err
			}
			return &Symbol{Name: name, Address: addr, Image: img.Name}, nil
		},
	} {
		sym, err := get("_foo")
		if err != nil {
			t.Fatal(err)
		}
		if sym == nil || sym.Address != 0x1000 || sym.Image != "/usr/lib/libB.dylib" {
			t.Fatalf("%s(_foo) = %+v, want the export of libB", lookup, sym)
		}
		if shared.Image != "" {
			t.Errorf("%s changed the image's own symbol: %+v", lookup, shared)
		}
		if sym, err := get("_alias"); err != nil || sym.Address != 0x2000 {
			t.Errorf("%s(_alias) = %+v, %v; want the export", lookup, sym, err)
		}
		for _, name := range []string{"_missing", "_bar"} { // _bar is only imported
			if sym, err := get(name); err == nil {
				t.Errorf("%s(%s) = %+v, want an error", lookup, name, sym)
			}
		}
	}
}

func TestFindPublicSymForAddressPrefersContainingImage(t *testing.T) {
	f := a2sFixture(t, false)
	// Earlier image has a re-export pointing at the target address in Images[1].
	f.Images[0].PublicSymbols = []*Symbol{{Name: "_reexport", Address: a2sTargetAddr, Kind: EXPORT}}
	f.Images[0].Analysis.State.SetExports(true)

	sym, err := f.FindPublicSymForAddress(a2sTargetAddr)
	if err != nil || sym.Name != "_real" || sym.Image != f.Images[1].Name {
		t.Fatalf("symbol = %+v, %v; want _real of %s", sym, err, f.Images[1].Name)
	}
}

func TestFindPublicSymForAddressParsesReleasedImage(t *testing.T) {
	f := a2sFixture(t, false)
	buildA2S(t, f)
	requireReleased(t, f)

	sym, err := f.FindPublicSymForAddress(a2sTargetAddr)
	if err != nil || sym.Name != "_real" || sym.Image != f.Images[1].Name {
		t.Fatalf("symbol = %+v, %v; want _real of %s", sym, err, f.Images[1].Name)
	}
	if f.Images[0].PublicSymbols != nil {
		t.Error("parsed an image that does not contain the address")
	}
	for _, addr := range []uint64{a2sTargetAddr + 1, 1} { // unnamed, in no image
		if sym, err := f.FindPublicSymForAddress(addr); err == nil {
			t.Errorf("symbol at %#x = %+v, want an error", addr, sym)
		}
	}
}

func TestFindPublicSymForAddressUsesParsedSymbols(t *testing.T) {
	f := &File{Images: cacheImages{{
		Name: "/usr/lib/libA.dylib", PublicSymbols: []*Symbol{{Name: "_foo", Address: 0x1000}},
	}}}
	if sym, err := f.FindPublicSymForAddress(0x1000); err != nil || sym.Name != "_foo" {
		t.Fatalf("symbol = %+v, %v; want _foo", sym, err)
	}
}

func TestGetExportTrieSymbolsRejectsOversizedTrie(t *testing.T) {
	f := fileReading(make([]byte, 0x40))
	f.Mappings = map[types.UUID]cacheMappings{f.UUID: {{Address: 0x1000, Size: 0x40}}}
	img := &CacheImage{Name: "/usr/lib/libSynthetic.dylib", cache: f, cuuid: f.UUID}
	img.CacheImageInfoExtra = CacheImageInfoExtra{
		ExportsTrieAddr: 0x1010, ExportsTrieSize: math.MaxUint32}
	checkRejectedCheaply(t, "export trie size 4294967295", func() error {
		_, err := f.GetExportTrieSymbols(img)
		return err
	})
}
