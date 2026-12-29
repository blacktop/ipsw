package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

// TestObjCOptimizationHeaderGetVersionReportsHashTableV16 verifies that the NEW
// LargeSharedCache header always reports v16 for hash-table parsing, regardless
// of its own (independently versioned) header layout. StringHash.Read switches
// to the v16 layout on GetVersion() >= 16, so a newer header version (e.g. the
// v4 introduced in iOS 27) must NOT fall through to the legacy stringHash.
func TestObjCOptimizationHeaderGetVersionReportsHashTableV16(t *testing.T) {
	for _, headerVersion := range []uint32{1, 2, 3, 4, 16} {
		o := &ObjCOptimizationHeader{Version: headerVersion}
		if got := o.GetVersion(); got != 16 {
			t.Errorf("header v%d: GetVersion() = %d, want 16", headerVersion, got)
		}
	}
}

func TestGetOptimizationsHeaderBoundary(t *testing.T) {
	for _, tt := range []struct {
		name          string
		mappingOffset uint32
		wantPresent   bool
	}{
		{"one byte short", 0x1df, false},
		{"complete size field", 0x1e0, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := syntheticPrimaryBytes(t, layoutSelfContained, func(h *CacheHeader) {
				h.MappingOffset = tt.mappingOffset
				h.MappingCount = 1
				h.SharedRegionStart = 0x100000000
				h.ObjcOptsOffset = 0x1000
				h.ObjcOptsSize = objcOptHeaderV1Size
			})
			data = append(data, make([]byte, 0x2000-len(data))...)
			// The mapping overwrites any header fields absent from this layout.
			if _, err := binary.Encode(data[tt.mappingOffset:], binary.LittleEndian, CacheMappingInfo{
				Address: 0x100000000,
				Size:    uint64(len(data)),
			}); err != nil {
				t.Fatal(err)
			}
			binary.LittleEndian.PutUint32(data[0x1000:], 1)

			f, err := NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got, err := f.GetOptimizations()
			if !tt.wantPresent {
				if err == nil {
					t.Fatalf("accepted incomplete ObjC header: %T", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if hdr, ok := got.(*ObjCOptimizationHeader); !ok || hdr.Version != 1 {
				t.Fatalf("GetOptimizations() = %#v, want ObjC header v1", got)
			}
		})
	}
}

func TestGetAllObjcMethods(t *testing.T) {
	data := make([]byte, 0x60)
	binary.LittleEndian.PutUint32(data, 24) // absolute method entry size
	binary.LittleEndian.PutUint32(data[4:], 1)
	binary.LittleEndian.PutUint64(data[8:], 0x100000140)
	binary.LittleEndian.PutUint64(data[16:], 0x100000150)
	binary.LittleEndian.PutUint64(data[24:], 0x100000180)
	copy(data[0x40:], "testMethod\x00")
	copy(data[0x50:], "v16@0:8\x00")
	f := &File{
		AddressToSymbol: NewA2STable(0),
		Images: []*CacheImage{
			objcSectionImage(t, "/usr/lib/libNoMethods.dylib", "", nil, 0),
			objcSectionImage(t, "/usr/lib/libMethods.dylib", "__objc_methlist", data, 32),
		},
	}
	if err := f.GetAllObjcMethods(); err != nil {
		t.Fatal(err)
	}
	if got := f.AddressToSymbol.GetValue(0x100000180); got != "testMethod" {
		t.Fatalf("method symbol = %q, want testMethod", got)
	}
}

func TestGetAllObjCStubs(t *testing.T) {
	// adrp x16, 0x100000000; add x16, x16, #0x180; br x16
	data := make([]byte, 12)
	for i, instruction := range []uint32{0x90000010, 0x91060210, 0xd61f0200} {
		binary.LittleEndian.PutUint32(data[i*4:], instruction)
	}
	f := &File{
		AddressToSymbol: NewA2STable(0),
		Images: []*CacheImage{
			objcSectionImage(t, "/usr/lib/libNoStubs.dylib", "", nil, 0),
			objcSectionImage(t, "/usr/lib/libStubs.dylib", "__objc_stubs", data, uint64(len(data))),
		},
	}
	f.AddressToSymbol.Set(0x100000180, "testSelector")
	if err := f.GetAllObjCStubs(); err != nil {
		t.Fatal(err)
	}
	if got := f.AddressToSymbol.GetValue(0x100000100); got != "j__objc_msgSend(x0, \"testSelector\")" {
		t.Fatalf("stub symbol = %q", got)
	}
}

func TestObjCSectionsRejectTruncatedData(t *testing.T) {
	for _, section := range []string{"__objc_methlist", "__objc_stubs"} {
		t.Run(section, func(t *testing.T) {
			f := &File{
				AddressToSymbol: NewA2STable(0),
				Images: []*CacheImage{
					objcSectionImage(t, "/usr/lib/libMissing.dylib", "", nil, 0),
					objcSectionImage(t, "/usr/lib/libTruncated.dylib", section, []byte{0}, 8),
				},
			}
			var err error
			if section == "__objc_methlist" {
				err = f.GetAllObjcMethods()
			} else {
				err = f.GetAllObjCStubs()
			}
			if err == nil || !strings.Contains(err.Error(), "/usr/lib/libTruncated.dylib") {
				t.Fatalf("expected error identifying truncated image, got %v", err)
			}
		})
	}
}

func objcSectionImage(t *testing.T, name, section string, payload []byte, size uint64) *CacheImage {
	t.Helper()
	data := make([]byte, 0x100+len(payload))
	header := types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Flags: types.DylibInCache}
	header.Put(data, binary.LittleEndian)
	copy(data[0x100:], payload)
	m, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	m.Loads = append(m.Loads, &macho.Segment{
		Name: "__TEXT", Addr: 0x100000000, Memsz: uint64(len(data)), Filesz: uint64(len(data))})
	if section != "" {
		m.Sections = append(m.Sections, &types.Section{
			Seg: "__TEXT", Name: section, Addr: 0x100000100, Offset: 0x100, Size: size})
	}
	return &CacheImage{Name: name, m: m}
}

func TestLibObjCImageFindsRelocatedLibObjC(t *testing.T) {
	for _, name := range []string{"/usr/lib/libobjc.A.dylib", "/System/ExclaveKit/usr/lib/libobjc.A.dylib"} {
		t.Run(name, func(t *testing.T) {
			f := libObjCFixture(t, name)
			image, err := f.libObjCImage()
			if err != nil || image.Name != name {
				t.Fatalf("libObjCImage() = %v, %v; want %s", image, err, name)
			}
			if base, err := f.relativeSelectorBase(); err != nil || base != 0x180000320 {
				t.Fatalf("relativeSelectorBase() = %#x, %v; want 0x180000320, nil", base, err)
			}
		})
	}
}

// libObjCFixture builds a one-image cache whose libobjc carries a legacy
// __TEXT.__objc_opt_ro optimization header. It contains no real device data.
func libObjCFixture(t *testing.T, name string) *File {
	t.Helper()
	const base = uint64(0x180000000)
	data := make([]byte, 0x1000)
	write := func(off int, value any) {
		t.Helper()
		var b bytes.Buffer
		if err := binary.Write(&b, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
		copy(data[off:off+b.Len()], b.Bytes())
	}
	seg := types.Segment64{
		LoadCmd: types.LC_SEGMENT_64, Len: uint32(binary.Size(types.Segment64{}) + binary.Size(types.Section64{})),
		Addr: base, Memsz: 0x1000, Filesz: 0x1000, Nsect: 1,
	}
	copy(seg.Name[:], "__TEXT")
	sec := types.Section64{Addr: base + 0x200, Offset: 0x200, Size: uint64(binary.Size(ObjcOptT{}))}
	copy(sec.Seg[:], "__TEXT")
	copy(sec.Name[:], "__objc_opt_ro")
	mh := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_DYLIB,
		NCommands: 1, SizeCommands: seg.Len, Flags: types.DylibInCache,
	}
	off := mh.Put(data, binary.LittleEndian)
	write(off, seg)
	write(off+binary.Size(seg), sec)
	write(0x200, ObjcOptT{Version: 16, RelativeMethodSelectorBaseAddressCacheOffset: 0x120})
	f := fileWithSharedRegionStart(base)
	f.ByteOrder = binary.LittleEndian
	f.Mappings = map[types.UUID]cacheMappings{
		f.UUID: {{Address: base, Size: uint64(len(data))}},
	}
	f.r = map[types.UUID]io.ReaderAt{f.UUID: bytes.NewReader(data)}
	f.Images = cacheImages{{Name: name, cache: f, cuuid: f.UUID,
		LoadAddress: base, TextSegmentSize: uint32(len(data)),
	}}
	return f
}

func TestLibObjCImagePrefersCanonicalPath(t *testing.T) {
	f := &File{Images: cacheImages{
		{Name: "/System/ExclaveKit/usr/lib/libobjc.A.dylib"},
		{Name: "/usr/lib/libobjc.A.dylib"},
	}}
	image, err := f.libObjCImage()
	if err != nil || image.Name != "/usr/lib/libobjc.A.dylib" {
		t.Fatalf("libObjCImage() = %v, %v; want /usr/lib/libobjc.A.dylib", image, err)
	}
}

// TestOffsetsToMapReadsEachNameAtItsOffset reads names out of order, so a
// reader that kept bytes buffered from the previous name would return them.
func TestOffsetsToMapReadsEachNameAtItsOffset(t *testing.T) {
	data, want, shash := offsetsToMapFixture()
	for name, r := range searchReaders(t, data) {
		f := offsetsToMapFile(r, uint64(len(data)))
		got := f.offsetsToMap(shash, f.UUID)
		if len(got) != len(want) {
			t.Fatalf("%s: got %d names, want %d: %v", name, len(got), len(want), got)
		}
		for addr, symbol := range want {
			if got[addr].Name != symbol {
				t.Errorf("%s: name at %#x = %q, want %q", name, addr, got[addr].Name, symbol)
			}
			if sym, _ := f.AddressToSymbol.Get(addr); sym != symbol {
				t.Errorf("%s: AddressToSymbol at %#x = %q, want %q", name, addr, sym, symbol)
			}
		}
	}
}

// TestWalkObjcNamesPopulatesWithoutListing covers the .a2s path, which keeps no map.
func TestWalkObjcNamesPopulatesWithoutListing(t *testing.T) {
	data, want, shash := offsetsToMapFixture()
	for name, r := range searchReaders(t, data) {
		f := offsetsToMapFile(r, uint64(len(data)))
		f.walkObjcNames(shash, f.UUID, nil)
		for addr, symbol := range want {
			if sym, _ := f.AddressToSymbol.Get(addr); sym != symbol {
				t.Errorf("%s: AddressToSymbol at %#x = %q, want %q", name, addr, sym, symbol)
			}
		}
	}
}

const offsetsToMapBase = 0x180000000

func offsetsToMapFixture() ([]byte, map[uint64]string, *StringHash) {
	const hashOff, namesOff = 0xf0, 0x100
	data := make([]byte, 0x200)
	copy(data[namesOff:], "alpha\x00beta\x00gamma\x00")
	rel := func(off int) int32 { return int32(namesOff + off - hashOff) }
	shash := &StringHash{FileOffset: hashOff, Offsets: []int32{rel(11), 0, rel(0), rel(6)}}
	const names = offsetsToMapBase + namesOff
	return data, map[uint64]string{names: "alpha", names + 6: "beta", names + 11: "gamma"}, shash
}

func offsetsToMapFile(r io.ReaderAt, size uint64) *File {
	uuid := types.UUID{1}
	return &File{
		UUID: uuid,
		MappingsWithSlideInfo: map[types.UUID]cacheMappingsWithSlideInfo{uuid: {
			&CacheMappingWithSlideInfo{Address: offsetsToMapBase, Size: size},
		}},
		AddressToSymbol: NewA2STable(0),
		r:               map[types.UUID]io.ReaderAt{uuid: r},
	}
}

func TestObjcDylibMap(t *testing.T) {
	const offset = 0x40
	// entries 0 and 1 resolve to the same address; entry 2 to its own
	hdr := &objc_headeropt_ro_t{offset: offset, Headers: []header_info_ro{
		{MhdrOffset: 0x1000},
		{MhdrOffset: 0x1000 - int64(headerInfoROSize)},
		{MhdrOffset: 0x2000},
	}}
	addr := func(mhdr uint64) uint64 { return objcImageBase + offset + 8 + mhdr }
	image := func(name string, load uint64) *CacheImage {
		return &CacheImage{Name: name, LoadAddress: load}
	}
	f := &File{Images: cacheImages{
		image("first", addr(0x1000)),
		image("second", addr(0x2000+2*uint64(headerInfoROSize))),
		image("unknown", 0x1234),
	}}

	shash := &StringHash{hdrRO: hdr}
	f.getObjcDylibMap(shash)
	want := map[uint16]string{0: "first", 2: "second"}
	if !maps.Equal(shash.dylibMap, want) {
		t.Fatalf("dylib map = %v, want %v", shash.dylibMap, want)
	}

	f.Images = nil
	again := &StringHash{hdrRO: hdr}
	f.getObjcDylibMap(again)
	if !maps.Equal(again.dylibMap, want) {
		t.Errorf("cached dylib map = %v, want %v", again.dylibMap, want)
	}
}

func TestStringHashReadSlices(t *testing.T) {
	encode := func(capacity uint32, tail ...any) []byte {
		var buf bytes.Buffer
		for _, v := range append([]any{stringHash{Capacity: capacity, Mask: 1}}, tail...) {
			if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
				t.Fatal(err)
			}
		}
		return buf.Bytes()
	}
	tab, check, offsets := []byte{1, 2}, []byte{3, 4}, []int32{-5, 6}
	full := encode(2, tab, check, offsets)

	for _, tt := range []struct {
		name string
		kind strHashType
		data []byte
		err  error
	}{
		{name: "valid", kind: selopt, data: full},
		{name: "empty slices", kind: selopt, data: encode(0, tab)},
		{name: "no tab", kind: selopt, data: encode(2), err: io.EOF},
		{name: "short tab", kind: selopt, data: encode(2, tab[:1]), err: io.ErrUnexpectedEOF},
		{name: "short offsets", kind: selopt, data: full[:len(full)-1], err: io.ErrUnexpectedEOF},
		{name: "no object offsets", kind: clsopt, data: full, err: io.EOF},
		{name: "partial object offsets are absent", kind: clsopt, data: append(full, 0)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &StringHash{Type: tt.kind, opt: &ObjcOptT{Version: 15}}
			if err := s.Read(bytes.NewReader(tt.data)); !errors.Is(err, tt.err) {
				t.Fatalf("Read() = %v, want %v", err, tt.err)
			}
			if tt.err != nil || s.Capacity() == 0 {
				return
			}
			got := fmt.Sprint(s.Tab, s.CheckBytes, s.Offsets)
			if want := fmt.Sprint(tab, check, offsets); got != want {
				t.Errorf("tables = %s, want %s", got, want)
			}
		})
	}
}

func TestHeaderInfoIndexOutOfRange(t *testing.T) {
	h := &objc_headeropt_ro_t{Headers: []header_info_ro{{}}}
	getters := map[string]func(int) (uint64, error){
		"GetMachoHdrOffset": h.GetMachoHdrOffset,
		"GetObjcInfoOffset": h.GetObjcInfoOffset,
		"GetDyldInfoOffset": h.GetDyldInfoOffset,
	}
	for name, get := range getters {
		for _, index := range []int{-1, len(h.Headers)} {
			if _, err := get(index); err == nil {
				t.Errorf("%s(%d) = no error, want out of range", name, index)
			}
		}
	}
}

func TestReadHeaderInfoROOversizedCount(t *testing.T) {
	data := binary.LittleEndian.AppendUint32(nil, 1<<20) // count
	data = binary.LittleEndian.AppendUint32(data, 16)    // entry size
	sr := io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))
	f := &File{ByteOrder: binary.LittleEndian}
	var hdr objc_headeropt_ro_t
	if err := f.readHeaderInfoRO(sr, &hdr); err == nil || hdr.Headers != nil {
		t.Fatalf("readHeaderInfoRO() = %v, allocated %d entries", err, len(hdr.Headers))
	}
}
