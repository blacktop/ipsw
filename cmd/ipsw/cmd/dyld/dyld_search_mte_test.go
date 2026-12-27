package dyld

import (
	"bytes"
	"encoding/binary"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/blacktop/go-macho/types"
	dyldpkg "github.com/blacktop/ipsw/pkg/dyld"
)

const mteCacheBase = 0x180000000

// mteCache writes a cache whose images hold one instruction each: IRG, NOP, and
// none at all, as the last image's Mach-O header is broken.
func mteCache(t *testing.T) *dyldpkg.File {
	t.Helper()
	data := make([]byte, 0x5000)
	put := func(off int, value any) {
		t.Helper()
		if _, err := binary.Encode(data[off:], binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	header := dyldpkg.CacheHeader{
		UUID:          types.UUID{1},
		MappingOffset: 0x400, MappingCount: 1,
		MappingWithSlideOffset: 0x480, MappingWithSlideCount: 1,
		CodeSignatureOffset: 0x800, CodeSignatureSize: 12,
		ImagesOffsetOld: 0x500, ImagesCountOld: 3,
		ImagesTextOffset: 0x600, ImagesTextCount: 3,
	}
	copy(header.Magic[:], "dyld_v1  arm64e")
	put(0, header)
	put(0x400, dyldpkg.CacheMappingInfo{
		Address: mteCacheBase, Size: uint64(len(data)), InitProt: 5, MaxProt: 5})
	put(0x480, dyldpkg.CacheMappingAndSlideInfo{
		Address: mteCacheBase, Size: uint64(len(data)), InitProt: 5, MaxProt: 5})
	binary.BigEndian.PutUint32(data[0x800:], 0xfade0cc0)
	binary.BigEndian.PutUint32(data[0x804:], 12)
	for i, name := range []string{"libTagged.dylib", "libPlain.dylib", "libBroken.dylib"} {
		off, path := 0x1000*(i+1), 0x700+0x40*i
		copy(data[path:], "/usr/lib/"+name+"\x00")
		put(0x500+32*i, dyldpkg.CacheImageInfo{
			Address: mteCacheBase + uint64(off), PathFileOffset: uint32(path)})
		put(0x600+32*i, dyldpkg.CacheImageTextInfo{
			LoadAddress: mteCacheBase + uint64(off), TextSegmentSize: 0x1000})
	}
	put(0x1000, mteImage(t, 0x1000, 0x9ac01000))
	put(0x2000, mteImage(t, 0x2000, 0xd503201f))
	put(0x3000, uint32(0x12345678))
	path := filepath.Join(t.TempDir(), "dyld_shared_cache_arm64e")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := dyldpkg.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// mteImage returns a dylib at off in the cache whose __text is one instruction.
func mteImage(t *testing.T, off uint64, instruction uint32) []byte {
	t.Helper()
	segment := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 152,
		Addr: mteCacheBase + off, Memsz: 0x1000, Offset: off, Filesz: 0x1000, Nsect: 1}
	copy(segment.Name[:], "__TEXT")
	section := types.Section64{Addr: mteCacheBase + off + 0x800, Size: 4,
		Offset: uint32(off + 0x800), Flags: types.PURE_INSTRUCTIONS}
	copy(section.Name[:], "__text")
	copy(section.Seg[:], "__TEXT")
	var buf bytes.Buffer
	for _, value := range []any{
		types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_DYLIB,
			NCommands: 1, SizeCommands: 152},
		segment, section,
	} {
		if err := binary.Write(&buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	image := append(buf.Bytes(), make([]byte, 0x800-buf.Len())...)
	return binary.LittleEndian.AppendUint32(image, instruction)
}

func TestScanImagesMTE(t *testing.T) {
	images := mteCache(t).Images
	for _, image := range images {
		image.PublicSymbols = []*dyldpkg.Symbol{{Name: "_parsed"}}
	}
	var mu sync.Mutex
	type scanned struct {
		result mteResult
		failed bool
	}
	got := make(map[int]scanned)
	scanImagesMTE(images, 2, func(r scanWorkerResult, err error) {
		mu.Lock()
		defer mu.Unlock()
		image := scanned{failed: err != nil}
		if r.result != nil {
			image.result = *r.result
		}
		got[r.index] = image
	})

	want := map[int]scanned{
		0: {result: mteResult{Image: "libTagged.dylib", Addr: mteCacheBase + 0x1800}},
		1: {},
		2: {failed: true},
	}
	if !maps.Equal(got, want) {
		t.Errorf("scanned %+v, want %+v", got, want)
	}
	for _, image := range images {
		if image.PublicSymbols != nil {
			t.Errorf("image %s was not freed", image.Name)
		}
	}
}
