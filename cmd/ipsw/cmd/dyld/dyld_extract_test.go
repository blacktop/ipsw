package dyld

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	dyldpkg "github.com/blacktop/ipsw/pkg/dyld"
)

func TestAppendNewSymbols(t *testing.T) {
	m := &macho.File{
		FileTOC: macho.FileTOC{Sections: []*types.Section{
			{SectionHeader: types.SectionHeader{Name: "__text", Seg: "__TEXT", Addr: 0x1000, Size: 0x100}},
			{SectionHeader: types.SectionHeader{Name: "__objc_data", Seg: "__DATA", Addr: 0x4000, Size: 0x50}},
		}},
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
