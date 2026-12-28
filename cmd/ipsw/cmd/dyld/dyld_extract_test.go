package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	dyldpkg "github.com/blacktop/ipsw/pkg/dyld"
)

func TestAppendNewSymbols(t *testing.T) {
	m := &macho.File{
		Sections: []*types.Section{
			{Name: "__text", Seg: "__TEXT", Addr: 0x1000, Size: 0x100},
			{Name: "__objc_data", Seg: "__DATA", Addr: 0x4000, Size: 0x50},
		},
		Symtab: &macho.Symtab{Syms: []macho.Symbol{
			{Name: "-[Fake exported]", Type: types.N_SECT | types.N_EXT, Sect: 1, Value: 0x1020},
		}},
	}
	locals := []macho.Symbol{
		{Name: "-[Fake local]", Type: types.N_SECT, Sect: 1, Value: 0x1010},
	}

	got := appendNewSymbols(slices.Clone(locals), m, []macho.Symbol{
		{Name: "-[Fake local]", Value: 0x1010},
		{Name: "-[Fake exported]", Value: 0x1020},
		{Name: "-[Fake added]", Value: 0x10ff},
		{Name: "-[Fake added]", Value: 0x10ff},
		{Name: "Fake", Value: 0x4000},
		{Name: "-[Fake past]", Value: 0x1100},
		{Name: "-[Fake elsewhere]", Value: 0x9000},
	})

	want := append(slices.Clone(locals),
		macho.Symbol{Name: "-[Fake added]", Type: types.N_SECT, Sect: 1, Value: 0x10ff},
		macho.Symbol{Name: "Fake", Type: types.N_SECT, Sect: 2, Value: 0x4000},
		macho.Symbol{Name: "-[Fake past]", Type: types.N_ABS, Value: 0x1100},
		macho.Symbol{Name: "-[Fake elsewhere]", Type: types.N_ABS, Value: 0x9000},
	)
	if !slices.Equal(got, want) {
		t.Fatalf("appendNewSymbols() =\n%+v\nwant\n%+v", got, want)
	}
}

func TestSymbolSections(t *testing.T) {
	const top = ^uint64(0)
	many := make([]*types.Section, 300)
	for i := range many {
		many[i] = &types.Section{Addr: uint64(i) * 0x10, Size: 0x10}
	}
	for _, tt := range []struct {
		name     string
		sections []*types.Section
		want     map[uint64]uint8
	}{
		{"none", nil, map[uint64]uint8{0: 0, 1: 0, top: 0}},
		{"empty section", []*types.Section{{Addr: 0x10}}, map[uint64]uint8{0: 0, 0x10: 0}},
		{"gap and overlap", []*types.Section{
			{Addr: 0x40, Size: 0x10}, {Addr: 0x5},
			{Addr: 0x10, Size: 0x10}, {Addr: 0x18, Size: 0x10},
		}, map[uint64]uint8{0xf: 0, 0x10: 3, 0x1f: 3, 0x20: 4, 0x28: 0, 0x40: 1, 0x4f: 1, 0x50: 0}},
		{"end of memory", []*types.Section{{Addr: top - 1, Size: 0x10}},
			map[uint64]uint8{0: 0, top - 2: 0, top - 1: 1, top: 1}},
		{"past the last number", many,
			map[uint64]uint8{0: 1, 254*0x10 + 0xf: 255, 255 * 0x10: 0, 299 * 0x10: 0}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sections := newSymbolSections(tt.sections)
			for addr, want := range tt.want {
				if got := sections.find(addr); got != want {
					t.Errorf("find(%#x) = %d, want %d", addr, got, want)
				}
			}
		})
	}
}

func TestStubsAreLoadedOnce(t *testing.T) {
	loads := 0
	c := cacheExtraction{
		o: extractOptions{stubs: true, noLocals: true},
		stubs: stubSymbols(func() (map[uint64]string, error) {
			loads++
			return map[uint64]string{0x9000: "_fake_c", 0x1010: "_fake_a", 0x2010: "_fake_b"}, nil
		}),
	}
	for _, text := range []uint64{0x1000, 0x2000, 0x1000} {
		m := &macho.File{Sections: []*types.Section{{Addr: text, Size: 0x100}}}
		got, err := c.symbols(nil, m)
		if err != nil {
			t.Fatal(err)
		}
		want := []macho.Symbol{
			{Name: "_fake_a", Value: 0x1010, Type: types.N_ABS},
			{Name: "_fake_b", Value: 0x2010, Type: types.N_ABS},
			{Name: "_fake_c", Value: 0x9000, Type: types.N_ABS},
		}
		for i := range want {
			if want[i].Value == text+0x10 {
				want[i].Type, want[i].Sect = types.N_SECT, 1
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("symbols of the image at %#x = %+v, want %+v", text, got, want)
		}
	}
	if loads != 1 {
		t.Errorf("loaded the stub islands %d times", loads)
	}
}

func TestStubsError(t *testing.T) {
	c := cacheExtraction{
		o:     extractOptions{stubs: true, noLocals: true},
		stubs: stubSymbols(func() (map[uint64]string, error) { return nil, os.ErrInvalid }),
	}
	if _, err := c.symbols(nil, &macho.File{}); !errors.Is(err, os.ErrInvalid) {
		t.Errorf("symbols() = %v, want %v", err, os.ErrInvalid)
	}
}

func TestSelectImages(t *testing.T) {
	fake := &dyldpkg.CacheImage{Name: "/usr/lib/libfake.dylib"}
	first := &dyldpkg.CacheImage{Name: "/first/libsame.dylib"}
	second := &dyldpkg.CacheImage{Name: "/second/libsame.dylib"}
	missing := errors.New("image not found")
	find := func(name string) (*dyldpkg.CacheImage, error) {
		switch name {
		case "libfake.dylib", fake.Name:
			return fake, nil
		case first.Name:
			return first, nil
		case second.Name:
			return second, nil
		}
		return nil, missing
	}

	got, err := selectImages([]string{"libfake.dylib", first.Name, fake.Name, "libfake.dylib"}, find)
	if want := []*dyldpkg.CacheImage{fake, first}; err != nil || !slices.Equal(got, want) {
		t.Errorf("an image named three times: got %v, %v", got, err)
	}

	_, err = selectImages([]string{first.Name, fake.Name, second.Name}, find)
	if err == nil || !strings.Contains(err.Error(), first.Name) || !strings.Contains(err.Error(), second.Name) {
		t.Errorf("two images with one file name: got %v, want both install paths", err)
	}

	if _, err := selectImages([]string{fake.Name, "libreal.dylib"}, find); !errors.Is(err, missing) {
		t.Errorf("an unknown image: got %v, want the lookup error", err)
	}
}

func TestRebaseSegment(t *testing.T) {
	const base = 0x180004000
	uuid := types.UUID{1}
	for _, tt := range []struct {
		name    string
		magic   string
		pointer int
	}{
		{"64-bit", "dyld_v1  arm64e", 8},
		{"32-bit", "dyld_v1arm64_32", 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			header := dyldpkg.CacheHeader{}
			copy(header.Magic[:], tt.magic)
			dsc := &dyldpkg.File{UUID: uuid, ByteOrder: binary.LittleEndian,
				Headers: map[types.UUID]dyldpkg.CacheHeader{uuid: header}}
			original := bytes.Repeat([]byte{0xaa}, 0x80)
			f, err := os.Create(filepath.Join(t.TempDir(), "exported"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := f.Write(original); err != nil {
				t.Fatal(err)
			}

			// the export pads the segment and moves it to another file offset
			cached := &macho.Segment{Name: "__DATA", Addr: base, Offset: 0x4000, Filesz: 0x20}
			out := &macho.Segment{Name: "__DATA", Addr: base, Offset: 0x40, Filesz: 0x40}
			last := cached.Filesz - uint64(tt.pointer)
			rebases := []dyldpkg.Rebase{
				{CacheVMAddress: base + last, Target: 0x1_8765_4321},
				{CacheVMAddress: base, Target: 0x1_8000_1234},
			}
			if err := rebaseSegment(f, dsc, out, cached, rebases); err != nil {
				t.Fatal(err)
			}

			want := slices.Clone(original)
			var target [8]byte
			binary.LittleEndian.PutUint64(target[:], 0x1_8000_1234)
			copy(want[0x40:], target[:tt.pointer])
			binary.LittleEndian.PutUint64(target[:], 0x1_8765_4321)
			copy(want[0x40+last:], target[:tt.pointer])
			got, err := os.ReadFile(f.Name())
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("rebased file =\n%x, %v; want\n%x", got, err, want)
			}
		})
	}
}

func TestRebaseSegmentRefusesOtherLayouts(t *testing.T) {
	cached := &macho.Segment{Name: "__DATA", Addr: 0x4000, Filesz: 0x20}
	rebases := []dyldpkg.Rebase{{CacheVMAddress: 0x4000, Target: 1}}
	for name, out := range map[string]*macho.Segment{
		"missing": nil,
		"moved":   {Name: "__DATA", Addr: 0x8000, Filesz: 0x20},
		"shorter": {Name: "__DATA", Addr: 0x4000, Filesz: 0x10},
	} {
		err := rebaseSegment(nil, nil, out, cached, rebases)
		if err == nil || !strings.Contains(err.Error(), "does not match the cache layout") {
			t.Errorf("%s: rebaseSegment() = %v, want a layout error", name, err)
		}
	}
	if err := rebaseSegment(nil, nil, nil, cached, nil); err != nil {
		t.Errorf("rebaseSegment() without rebases = %v", err)
	}
}

func TestFindOutput(t *testing.T) {
	const lib = "/usr/lib/libfake.dylib"
	for _, tt := range []struct {
		name, installPath string
		all               bool
		want              string // empty if the path is refused
	}{
		{"file name", lib, false, "libfake.dylib"},
		{"install path", lib, true, "usr/lib/libfake.dylib"},
		{"relative install path", "lib/libfake.dylib", true, "lib/libfake.dylib"},
		{"inner parents", "/usr/bin/../lib/libfake.dylib", true, "usr/lib/libfake.dylib"},
		{"file name after parents", "/../../libfake.dylib", false, "libfake.dylib"},
		{"parents of the folder", "/../../libfake.dylib", true, ""},
		{"late parents", "/usr/../../libfake.dylib", true, ""},
		{"many slashes", "//../libfake.dylib", true, ""},
		{"parent as file name", "/usr/lib/..", false, ""},
		{"empty", "", true, ""},
		{"empty file name", "", false, ""},
		{"root", "/", true, ""},
		{"folder itself", "/usr/..", true, ""},
		{"NUL", "/usr/lib/lib\x00fake.dylib", true, ""},
		{"NUL in file name", "/usr/lib/lib\x00fake.dylib", false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, exists, err := findOutput(openTestRoot(t, t.TempDir()), tt.installPath, tt.all)
			if (err == nil) != (tt.want != "") || got != filepath.FromSlash(tt.want) || exists {
				t.Errorf("findOutput() = %q, %t, %v; want %q", got, exists, err, tt.want)
			}
		})
	}
}

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// linkedFolder returns a folder that has links in it and out of it.
func linkedFolder(t *testing.T) string {
	t.Helper()
	outside, dir := t.TempDir(), t.TempDir()
	if err := os.CopyFS(dir, fstest.MapFS{"real/old": {}}); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"inside": "real", "chain": "out", "out": outside, "up": "..",
		"file": filepath.Join(outside, "file"), "dangling": "../missing",
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestFindOutputLinks(t *testing.T) {
	root := openTestRoot(t, linkedFolder(t))
	for name, exists := range map[string]bool{"/inside/old": true, "/inside/new": false} {
		if _, got, err := findOutput(root, name, true); err != nil || got != exists {
			t.Errorf("%s: got exists %t, %v; want %t", name, got, err, exists)
		}
	}
	for _, name := range []string{"/out/new", "/chain/new", "/up/new", "/file", "/dangling"} {
		if _, _, err := findOutput(root, name, true); err == nil {
			t.Errorf("%s: a link out of the folder was accepted", name)
		}
	}
}

// The image has no cache to read, so extract must refuse its name first.
func TestExtractRefusesPathOutsideFolder(t *testing.T) {
	parent := t.TempDir()
	for name, all := range map[string]bool{"/../escaped": true, "/usr/lib/..": false} {
		c := cacheExtraction{
			folder: filepath.Join(parent, "out"), o: extractOptions{all: all, force: true},
		}
		err := c.extract([]*dyldpkg.CacheImage{{Name: name}}, func(string, bool) {
			t.Errorf("%s: extracted", name)
		})
		if err == nil || !strings.Contains(err.Error(), "not a path inside the output folder") {
			t.Errorf("%s: extract() = %v, want a refused path", name, err)
		}
	}
	if entries, err := os.ReadDir(parent); err != nil || len(entries) != 1 {
		t.Errorf("found %v, %v beside the output folder", entries, err)
	}
}
