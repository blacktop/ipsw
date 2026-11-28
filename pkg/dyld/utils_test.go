package dyld

import (
	"math"
	"testing"

	"github.com/blacktop/go-macho/types"
)

func TestCacheOffsets(t *testing.T) {
	const base = uint64(0x180000000)
	primary, subcache, symbols := types.UUID{1}, types.UUID{2}, types.UUID{3}
	f := &File{
		UUID:    primary,
		symUUID: symbols,
		Mappings: map[types.UUID]cacheMappings{
			primary: {
				{Address: base, Size: 0x1000},
				{Address: base + 0x3000, Size: 0x1000, FileOffset: 0x1000},
			},
			symbols: {{Address: base + 0xa000, Size: 0x1000}},
		},
	}

	check := func(t *testing.T, offset uint64, wantUUID types.UUID, wantFileOffset uint64, wantErr bool) {
		t.Helper()
		uuid, address, err := f.GetCacheVMAddress(offset)
		if wantErr {
			if err == nil {
				t.Fatalf("GetCacheVMAddress(%#x) = %s, %#x; expected error", offset, uuid, address)
			}
		} else if err != nil || uuid != wantUUID || address != base+offset {
			t.Fatalf("GetCacheVMAddress(%#x) = %s, %#x, %v; want %s, %#x", offset, uuid, address, err, wantUUID, base+offset)
		}
		uuid, fileOffset, err := f.GetCacheOffset(offset)
		if wantErr {
			if err == nil {
				t.Fatalf("GetCacheOffset(%#x) = %s, %#x; expected error", offset, uuid, fileOffset)
			}
		} else if err != nil || uuid != wantUUID || fileOffset != wantFileOffset {
			t.Fatalf("GetCacheOffset(%#x) = %s, %#x, %v; want %s, %#x", offset, uuid, fileOffset, err, wantUUID, wantFileOffset)
		}
	}

	t.Run("no subcaches", func(t *testing.T) {
		check(t, 0, primary, 0, false)
		check(t, 0xfff, primary, 0xfff, false)
		check(t, 0x3123, primary, 0x1123, false)
		check(t, 0x1000, types.UUID{}, 0, true)
		check(t, 0x4000, types.UUID{}, 0, true)
		check(t, 0xa000, types.UUID{}, 0, true)
		check(t, math.MaxUint64, types.UUID{}, 0, true)
		// An overflowing addition must not wrap into an otherwise valid mapping
		f.Mappings[types.UUID{4}] = cacheMappings{{Address: 0, Size: 0x1000}}
		check(t, math.MaxUint64-base+1, types.UUID{}, 0, true)
	})

	f.SubCacheInfo = []SubcacheEntry{{UUID: subcache, CacheVMOffset: 0x6000}}
	f.Mappings[subcache] = cacheMappings{
		{Address: base + 0x6000, Size: 0x1000},
		{Address: base + 0x8000, Size: 0x1000, FileOffset: 0x1000},
	}
	t.Run("split cache", func(t *testing.T) {
		check(t, 0x3123, primary, 0x1123, false)
		check(t, 0x6000, subcache, 0, false)
		check(t, 0x8123, subcache, 0x1123, false)
		check(t, 0x7000, types.UUID{}, 0, true)
		check(t, 0x9000, types.UUID{}, 0, true)
	})
	t.Run("mapping outside subcache offset interval", func(t *testing.T) {
		f.Mappings[primary] = append(f.Mappings[primary], &CacheMapping{
			Address: base + 0xb000, Size: 0x1000, FileOffset: 0x2000,
		})
		check(t, 0xb123, primary, 0x2123, false)
	})

	delete(f.Mappings, primary)
	t.Run("missing primary mappings", func(t *testing.T) {
		check(t, 0, types.UUID{}, 0, true)
	})
}

func TestGetMappingForVMAddressMissError(t *testing.T) {
	f := &File{}
	_, mapping, err := f.GetMappingForVMAddress(0x1234)
	if mapping != nil || err == nil || err.Error() != "address 0x1234 not within any mapping's address range" {
		t.Fatalf("mapping=%v err=%v", mapping, err)
	}
}

func addMapping(f *File, uuid types.UUID, address, size, fileOffset uint64) {
	f.Mappings[uuid] = append(f.Mappings[uuid], &CacheMapping{CacheMappingInfo: CacheMappingInfo{Address: address, Size: size, FileOffset: fileOffset}})
	f.MappingsWithSlideInfo[uuid] = append(f.MappingsWithSlideInfo[uuid], &CacheMappingWithSlideInfo{CacheMappingAndSlideInfo: CacheMappingAndSlideInfo{Address: address, Size: size, FileOffset: fileOffset}})
}

func TestIndexMappings(t *testing.T) {
	first, second := types.UUID{1}, types.UUID{2}
	f := &File{Mappings: map[types.UUID]cacheMappings{}, MappingsWithSlideInfo: map[types.UUID]cacheMappingsWithSlideInfo{}}
	// Two members whose ranges interleave and touch.
	addMapping(f, first, 0x1000, 0x1000, 0x100)
	addMapping(f, second, 0x2000, 0x2000, 0x200)
	addMapping(f, first, 0x4000, 0x1000, 0x1100)
	f.indexMappings()
	if f.offsetIndex == nil || f.slideIndex == nil {
		t.Fatal("disjoint mappings were not indexed")
	}
	for _, tt := range []struct {
		address uint64
		uuid    types.UUID
		offset  uint64
		found   bool
	}{
		{address: 0xfff},
		{0x1000, first, 0x100, true},
		{0x2000, second, 0x200, true},
		{0x4fff, first, 0x20ff, true},
		{address: 0x5000},
	} {
		uuid, offset, err := f.GetOffset(tt.address)
		if uuid != tt.uuid || offset != tt.offset || (err == nil) != tt.found {
			t.Errorf("GetOffset(%#x) = %v, %#x, %v; want %v, %#x, found=%v", tt.address, uuid, offset, err, tt.uuid, tt.offset, tt.found)
		}
		uuid, mapping := f.mappingForVMAddress(tt.address)
		if uuid != tt.uuid || (mapping != nil) != tt.found || (tt.found && tt.address-mapping.Address+mapping.FileOffset != tt.offset) {
			t.Errorf("mappingForVMAddress(%#x) = %v, %+v; want %v, found=%v", tt.address, uuid, mapping, tt.uuid, tt.found)
		}
	}

	// Overlapping ranges have no single owner, so neither registry is indexed.
	addMapping(f, second, 0x4800, 0x1000, 0)
	f.indexMappings()
	if f.offsetIndex != nil || f.slideIndex != nil {
		t.Fatal("overlapping mappings were indexed")
	}
}
