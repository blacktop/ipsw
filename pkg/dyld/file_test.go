package dyld

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-macho/pkg/codesign"
	cstypes "github.com/blacktop/go-macho/pkg/codesign/types"
	mtypes "github.com/blacktop/go-macho/types"
)

func TestReadCacheCodeSignatureBounds(t *testing.T) {
	data := make([]byte, 32)
	if _, err := binary.Encode(data[16:], binary.BigEndian, fakeCodeSignature); err != nil {
		t.Fatal(err)
	}
	for _, length := range []uint64{0, 12, 16} {
		location := codeSignatureRange{16, length, int64(len(data))}
		if _, err := location.parse(bytes.NewReader(data)); err != nil {
			t.Errorf("valid extent %d: %v", length, err)
		}
	}
	for _, tc := range []struct {
		name           string
		offset, length uint64
		size           int64
		blobLength     uint32
		count          uint32
	}{
		{"unknown EOF", 16, 0, -1, 12, 0},
		{"offset past EOF", 33, 0, 32, 12, 0},
		{"extent past EOF", 16, 17, 32, 12, 0},
		{"overflow", math.MaxInt64, 12, -1, 12, 0},
		{"truncated header", 16, 11, 32, 12, 0},
		{"short superblob", 16, 16, 32, 8, 0},
		{"long superblob", 16, 16, 32, 17, 0},
		{"oversized index", 16, 16, 32, 12, math.MaxUint32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			blob := bytes.Clone(data)
			binary.BigEndian.PutUint32(blob[20:], tc.blobLength)
			binary.BigEndian.PutUint32(blob[24:], tc.count)
			location := codeSignatureRange{tc.offset, tc.length, tc.size}
			if _, err := location.superBlobLength(bytes.NewReader(blob)); err == nil {
				t.Fatal("accepted invalid code-signature extent")
			}
		})
	}
}

func TestZeroSizeCodeSignature(t *testing.T) {
	cache := syntheticPrimaryBytes(t, layoutSelfContained, func(h *CacheHeader) {
		h.CodeSignatureSize = 0
	})
	f, err := NewFile(bytes.NewReader(cache))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sig, err := f.CodeSignature(f.UUID)
	if err != nil || sig == nil || f.Headers[f.UUID].CodeSignatureSize != 0 {
		t.Fatalf("zero-size signature = %v, %v; want it parsed with the header unchanged", sig, err)
	}
	if _, err := NewFile(struct{ io.ReaderAt }{bytes.NewReader(cache)}); err == nil || !strings.Contains(err.Error(), "known size") {
		t.Fatalf("unsized reader error = %v", err)
	}
}

// signedCacheHashes are the code slot hashes signedCacheBytes stores.
var signedCacheHashes = [][]byte{bytes.Repeat([]byte{0xa1}, 32), bytes.Repeat([]byte{0xb2}, 32)}

// signedCacheBytes builds a main cache with one subcache entry, or that subcache
// when id is 2, signed by a synthetic code directory with signedCacheHashes.
func signedCacheBytes(t *testing.T, id byte) []byte {
	t.Helper()
	const identifier = "synthetic\x00"
	directory := cstypes.CdEarliest{
		Version:     cstypes.EARLIEST_VERSION,
		IdentOffset: 44, HashOffset: 44 + uint32(len(identifier)),
		NCodeSlots: uint32(len(signedCacheHashes)), HashSize: cstypes.HASH_SIZE_SHA256,
		HashType: cstypes.HASHTYPE_SHA256, PageSize: 14,
	}
	body := []byte(identifier)
	for _, hash := range signedCacheHashes {
		body = append(body, hash...)
	}
	const indexEnd = 12 + 8 // superblob header and one index entry
	length := directory.IdentOffset + uint32(len(body))
	var blob bytes.Buffer
	for _, part := range []any{
		cstypes.SbHeader{
			Magic: cstypes.MAGIC_EMBEDDED_SIGNATURE, Length: indexEnd + length, Count: 1,
		},
		cstypes.BlobIndex{Type: cstypes.CSSLOT_CODEDIRECTORY, Offset: indexEnd},
		cstypes.BlobHeader{Magic: cstypes.MAGIC_CODEDIRECTORY, Length: length},
		directory, body,
	} {
		if err := binary.Write(&blob, binary.BigEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	layout := layoutOneSubcache
	if id == 2 {
		layout = layoutSelfContained
	}
	var offset uint64
	cache := syntheticPrimaryBytes(t, layout, func(h *CacheHeader) {
		h.UUID[0] = id
		offset = uint64(binary.Size(h)) + 0x100 // past the subcache entry
		h.CodeSignatureOffset, h.CodeSignatureSize = offset, uint64(blob.Len())
	})
	return append(append(cache, make([]byte, offset-uint64(len(cache)))...), blob.Bytes()...)
}

// writeSignedCache writes a signed main cache and subcache, after letting mutate
// change the subcache's bytes, and returns the main cache's path.
func writeSignedCache(t *testing.T, mutate func([]byte)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dyld_shared_cache_arm64e")
	sub := signedCacheBytes(t, 2)
	if mutate != nil {
		mutate(sub)
	}
	for name, data := range map[string][]byte{path: signedCacheBytes(t, 1), path + ".01": sub} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func openSignedCache(t *testing.T) *File {
	t.Helper()
	f, err := Open(writeSignedCache(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func checkSignedCacheHashes(t *testing.T, sig *codesign.CodeSignature) {
	t.Helper()
	if len(sig.CodeDirectories) != 1 || sig.CodeDirectories[0].ID != "synthetic" {
		t.Fatalf("code directories = %+v", sig.CodeDirectories)
	}
	slots := sig.CodeDirectories[0].CodeSlots
	if len(slots) != len(signedCacheHashes) {
		t.Fatalf("got %d code slots; want %d", len(slots), len(signedCacheHashes))
	}
	for i, slot := range slots {
		if !bytes.Equal(slot.Hash, signedCacheHashes[i]) {
			t.Errorf("slot %d hash = %x; want %x", i, slot.Hash, signedCacheHashes[i])
		}
	}
}

func TestCodeSignaturesParseOnDemand(t *testing.T) {
	f := openSignedCache(t)
	if len(f.CodeSignatures) != 0 {
		t.Fatalf("Open parsed %d code signatures", len(f.CodeSignatures))
	}
	sub, err := f.CodeSignature(mtypes.UUID{2})
	if err != nil {
		t.Fatal(err)
	}
	checkSignedCacheHashes(t, sub)
	if len(f.CodeSignatures) != 1 {
		t.Fatalf("one lookup parsed %d code signatures", len(f.CodeSignatures))
	}
	all, err := f.AllCodeSignatures()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[mtypes.UUID{2}] != sub {
		t.Fatalf("AllCodeSignatures = %v; want both files and the cached subcache", all)
	}
	clear(all)
	if len(f.CodeSignatures) != 2 {
		t.Fatal("changing the returned map changed the cache")
	}
	_, err = f.CodeSignature(mtypes.UUID{9})
	if err == nil || !strings.Contains(err.Error(), "no code signature for cache") {
		t.Fatalf("unknown UUID error = %v", err)
	}
}

func TestCodeSignatureConcurrent(t *testing.T) {
	f := openSignedCache(t)
	var sigs [16]*codesign.CodeSignature
	var wg sync.WaitGroup
	for i := range sigs {
		wg.Go(func() {
			sig, err := f.CodeSignature(f.UUID)
			if i%2 == 1 {
				var all map[mtypes.UUID]*codesign.CodeSignature
				all, err = f.AllCodeSignatures()
				sig = all[f.UUID]
			}
			if err != nil {
				t.Error(err)
			}
			sigs[i] = sig
		})
	}
	wg.Wait()
	for i, sig := range sigs {
		if sig == nil || sig != sigs[0] {
			t.Errorf("caller %d got %p, want the signature %p", i, sig, sigs[0])
		}
	}
}

func TestCodeSignatureAfterClose(t *testing.T) {
	f := openSignedCache(t)
	all, err := f.AllCodeSignatures()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// The files are unmapped now, so a hash that aliased one would fault here.
	for _, sig := range all {
		checkSignedCacheHashes(t, sig)
	}
	if _, err := f.CodeSignature(f.UUID); !errors.Is(err, os.ErrClosed) {
		t.Errorf("CodeSignature after Close = %v", err)
	}
	if _, err := f.AllCodeSignatures(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("AllCodeSignatures after Close = %v", err)
	}
}

// TestCodeSignatureRacingClose checks that a lookup running alongside Close
// either finishes before the file is unmapped or reports the close.
func TestCodeSignatureRacingClose(t *testing.T) {
	f := openSignedCache(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := f.CodeSignature(f.UUID); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Error(err)
			}
		})
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
	wg.Wait()
}

func TestOpenChecksCodeSignatureHeader(t *testing.T) {
	blobOffset := binary.Size(CacheHeader{}) + 0x100
	for _, tc := range []struct {
		name    string
		mutate  func(blob []byte)
		openErr string
	}{
		{"magic", func(b []byte) { b[0] = 0 }, "invalid superblob magic"},
		{"length", func(b []byte) { b[4] = 0xff }, "exceeds signature extent"},
		{"count", func(b []byte) { b[8] = 0xff }, "superblob index exceeds"},
		{"body", func(b []byte) { b[20] = 0 }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeSignedCache(t, func(sub []byte) { tc.mutate(sub[blobOffset:]) })
			if tc.openErr != "" {
				mustFailOpen(t, path, tc.openErr)
				return
			}
			// Open reads only the header; the first lookup reports a bad body.
			f, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.CodeSignature(mtypes.UUID{2}); err == nil {
				t.Error("CodeSignature accepted a malformed body")
			}
			if _, err := f.AllCodeSignatures(); err == nil {
				t.Error("AllCodeSignatures accepted a malformed body")
			}
			if _, err := f.CodeSignature(f.UUID); err != nil {
				t.Errorf("intact signature: %v", err)
			}
		})
	}
}

func writeLegacyMachO(t *testing.T, dst []byte, offset, address, textSize uint64, is64 bool) {
	t.Helper()
	header := mtypes.FileHeader{Magic: mtypes.Magic32, CPU: mtypes.CPUArm, Type: mtypes.MH_DYLIB, NCommands: 2}
	var name [16]byte
	copy(name[:], "__TEXT")
	var segment any = mtypes.Segment32{LoadCmd: mtypes.LC_SEGMENT, Len: uint32(binary.Size(mtypes.Segment32{})), Name: name,
		Addr: uint32(address), Memsz: uint32(textSize), Offset: uint32(offset), Filesz: uint32(textSize), Maxprot: 5, Prot: 5}
	if is64 {
		header.Magic, header.CPU = mtypes.Magic64, mtypes.CPUArm64
		segment = mtypes.Segment64{LoadCmd: mtypes.LC_SEGMENT_64, Len: uint32(binary.Size(mtypes.Segment64{})), Name: name,
			Addr: address, Memsz: textSize, Offset: offset, Filesz: textSize, Maxprot: 5, Prot: 5}
	}
	uuid := mtypes.UUIDCmd{LoadCmd: mtypes.LC_UUID, Len: uint32(binary.Size(mtypes.UUIDCmd{})), UUID: mtypes.UUID{0x91}}
	header.SizeCommands = uint32(binary.Size(segment) + binary.Size(uuid))
	pos := header.Put(dst, binary.LittleEndian)
	for _, cmd := range []any{segment, uuid} {
		n, err := binary.Encode(dst[pos:], binary.LittleEndian, cmd)
		if err != nil {
			t.Fatal(err)
		}
		pos += n
	}
}

func TestReadLegacyImageTextInfoBounds(t *testing.T) {
	data := make([]byte, 0x200)
	writeLegacyMachO(t, data, 0, 0x1000, 0x200, true)
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"load commands past mapping", func(b []byte) { binary.LittleEndian.PutUint32(b[20:], 0x201) }},
		{"too many commands", func(b []byte) { binary.LittleEndian.PutUint32(b[16:], math.MaxUint32) }},
		{"short command", func(b []byte) { binary.LittleEndian.PutUint32(b[36:], 7) }},
		{"long command", func(b []byte) { binary.LittleEndian.PutUint32(b[36:], 0x200) }},
		{"wrong text address", func(b []byte) { binary.LittleEndian.PutUint64(b[56:], 0x1001) }},
		{"text past mapping", func(b []byte) { binary.LittleEndian.PutUint64(b[64:], 0x201) }},
		{"text too short", func(b []byte) { binary.LittleEndian.PutUint64(b[64:], 32) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Clone(data)
			tc.mutate(bad)
			f := &File{ByteOrder: binary.LittleEndian,
				Mappings: map[mtypes.UUID]cacheMappings{{}: {{Address: 0x1000, Size: 0x200}}},
				r:        map[mtypes.UUID]io.ReaderAt{{}: bytes.NewReader(bad)}}
			if _, err := f.readLegacyImageTextInfo(mtypes.UUID{}, CacheImageInfo{Address: 0x1000}, int64(len(bad))); err == nil {
				t.Fatal("accepted malformed legacy text metadata")
			}
		})
	}
}

func TestReadCacheHeaderBounds(t *testing.T) {
	want := CacheHeader{MappingOffset: 0x58, MappingCount: 3, ImagesOffsetOld: 0xb8,
		ImagesCountOld: 1, DyldBaseAddress: 0x20000000, CodeSignatureOffset: 0x400,
		CodeSignatureSize: 12, LocalSymbolsOffset: 0x300, LocalSymbolsSize: 0x80}
	copy(want.Magic[:], "dyld_v1   armv7")
	encoded := make([]byte, binary.Size(want))
	if _, err := binary.Encode(encoded, binary.LittleEndian, want); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0xff}, len(encoded))
	copy(data[:want.MappingOffset], encoded[:want.MappingOffset])
	got, err := readCacheHeader(bytes.NewReader(data))
	if err != nil || got != want {
		t.Fatalf("bounded header = %+v, %v; want %+v", got, err, want)
	}
	if uuid, err := getUUID(bytes.NewReader(data)); err != nil || !uuid.IsNull() {
		t.Fatalf("absent UUID = %s, %v", uuid, err)
	}

	want.MappingOffset = uint32(len(encoded) + 64)
	want.UUID[0] = 1
	if _, err := binary.Encode(encoded, binary.LittleEndian, want); err != nil {
		t.Fatal(err)
	}
	if got, err := readCacheHeader(bytes.NewReader(encoded)); err != nil || got != want {
		t.Fatalf("future header prefix = %+v, %v", got, err)
	}
	if _, err := readCacheHeader(bytes.NewReader(encoded[:0x60])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header error = %v", err)
	}
	binary.LittleEndian.PutUint32(encoded[0x10:], 0x24)
	if _, err := readCacheHeader(bytes.NewReader(encoded)); err == nil {
		t.Fatal("accepted a header shorter than the fixed prefix")
	}
	emptyUUID := syntheticPrimaryBytes(t, layoutSelfContained, func(h *CacheHeader) { h.UUID = mtypes.UUID{} })
	if _, err := getUUID(bytes.NewReader(emptyUUID)); err == nil {
		t.Fatal("accepted a present empty UUID")
	}
}

func TestParseCacheWithPreUUIDHeader(t *testing.T) {
	const imageAddr = 0x10000200
	const signatureOffset = 0xc00
	header := CacheHeader{MappingOffset: 0x58, MappingCount: 3, ImagesOffsetOld: 0xb8,
		ImagesCountOld: 1, CodeSignatureOffset: signatureOffset, CodeSignatureSize: 12}
	copy(header.Magic[:], "dyld_v1   armv7")
	encoded := make([]byte, binary.Size(header))
	if _, err := binary.Encode(encoded, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, signatureOffset+12)
	copy(data, encoded[:header.MappingOffset])
	for idx, mapping := range []CacheMappingInfo{
		{Address: 0x10000000, Size: 0x400, MaxProt: 5, InitProt: 5},
		{Address: 0x10000400, Size: 0x400, FileOffset: 0x400, MaxProt: 3, InitProt: 3},
		{Address: 0x10000800, Size: 0x400, FileOffset: 0x800, MaxProt: 1, InitProt: 1},
	} {
		if _, err := binary.Encode(data[0x58+idx*32:], binary.LittleEndian, mapping); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := binary.Encode(data[0xb8:], binary.LittleEndian, CacheImageInfo{Address: imageAddr, PathFileOffset: 0x100}); err != nil {
		t.Fatal(err)
	}
	copy(data[0x100:], "/usr/lib/libsynthetic.dylib\x00")
	writeLegacyMachO(t, data[0x200:], 0x200, imageAddr, 0x180, false)
	if _, err := binary.Encode(data[signatureOffset:], binary.BigEndian, fakeCodeSignature); err != nil {
		t.Fatal(err)
	}
	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !f.UUID.IsNull() || f.Headers[f.UUID] != header || len(f.BranchPools) != 0 || len(f.SubCacheInfo) != 0 {
		t.Fatalf("mapping bytes escaped into header fields: %+v", f.Headers[f.UUID])
	}
	if len(f.Images) != 1 || f.Images[0].LoadAddress != imageAddr || f.Images[0].TextSegmentSize != 0x180 || f.Images[0].UUID != (mtypes.UUID{0x91}) {
		t.Fatalf("images = %+v, want load address %#x", f.Images, imageAddr)
	}
	path := filepath.Join(t.TempDir(), "dyld_shared_cache_armv7")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadHeader(path); err != nil || *got != header {
		t.Fatalf("ReadHeader = %+v, %v", got, err)
	}
	opened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	img := opened.Images[0]
	if m, err := img.GetMacho(); err != nil || m.Segment("__TEXT").Memsz != 0x180 {
		t.Fatalf("GetMacho = %v, %v", m, err)
	}
	for _, lookup := range []func(uint64) (*CacheImage, error){opened.GetImageContainingTextAddr, opened.GetImageContainingVMAddr} {
		for _, address := range []uint64{imageAddr, imageAddr + 0x17f} {
			if got, err := lookup(address); err != nil || got != img {
				t.Errorf("lookup(%#x) = %v, %v", address, got, err)
			}
		}
		if _, err := lookup(imageAddr + 0x180); err == nil {
			t.Error("lookup includes the end of __TEXT")
		}
	}
}

func TestImageAmbiguityWithoutTerminal(t *testing.T) {
	input, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = input, output
	defer func() { os.Stdin, os.Stdout = stdin, stdout }()
	f := &File{Images: cacheImages{
		{Name: "/System/Library/Frameworks/Synthetic.framework/Synthetic"},
		{Name: "/System/Library/AccessibilityBundles/Synthetic.axbundle/Synthetic"},
	}}
	_, err = f.Image("Synthetic")
	if err == nil || !strings.Contains(err.Error(), "multiple images") || !strings.Contains(err.Error(), "full") {
		t.Fatalf("expected actionable ambiguity error, got %v", err)
	}
	for _, image := range f.Images {
		if !strings.Contains(err.Error(), image.Name) {
			t.Fatalf("missing candidate %s: %v", image.Name, err)
		}
		got, err := f.Image(image.Name)
		if err != nil || got != image {
			t.Fatalf("exact lookup = %v, %v", got, err)
		}
	}
	data, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("nonterminal lookup printed a prompt: %q", data)
	}
}

func TestSlidePagesForRangeHelper(t *testing.T) {
	for _, tt := range []struct {
		name               string
		offset, size       uint64
		wantStart, wantEnd uint64
	}{
		{name: "first byte", offset: 0, size: 1, wantStart: 0, wantEnd: 1},
		{name: "exactly one page", offset: 0, size: 0x1000, wantStart: 0, wantEnd: 1},
		{name: "one byte into the next page", offset: 0, size: 0x1001, wantStart: 0, wantEnd: 2},
		{name: "unaligned start and end", offset: 0x1800, size: 0x1000, wantStart: 1, wantEnd: 3},
		{name: "aligned end excludes the next page", offset: 0x3000, size: 0x2000, wantStart: 3, wantEnd: 5},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start, end := slidePagesForRange(tt.offset, tt.size, 0x1000)
			if start != tt.wantStart || end != tt.wantEnd {
				t.Fatalf("slidePagesForRange(%#x, %#x) = [%d, %d), want [%d, %d)",
					tt.offset, tt.size, start, end, tt.wantStart, tt.wantEnd)
			}
		})
	}
}

func TestClampSlidePages(t *testing.T) {
	for _, tt := range []struct {
		name               string
		start, end         uint64
		count              int
		wantStart, wantEnd uint64
		wantErr            bool
	}{
		{name: "zero end selects every page", start: 0, end: 0, count: 4, wantStart: 0, wantEnd: 4},
		{name: "last page is kept", start: 3, end: 4, count: 4, wantStart: 3, wantEnd: 4},
		{name: "end past the table is clamped", start: 1, end: 9, count: 4, wantStart: 1, wantEnd: 4},
		{name: "start past the table", start: 5, end: 6, count: 4, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start, end, err := clampSlidePages(tt.start, tt.end, tt.count)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("clampSlidePages(%d, %d, %d) = [%d, %d), want error", tt.start, tt.end, tt.count, start, end)
				}
				return
			}
			if err != nil || start != tt.wantStart || end != tt.wantEnd {
				t.Fatalf("clampSlidePages(%d, %d, %d) = [%d, %d), %v; want [%d, %d)",
					tt.start, tt.end, tt.count, start, end, err, tt.wantStart, tt.wantEnd)
			}
		})
	}
}

func TestSlideV4RebaseAddresses(t *testing.T) {
	for _, tt := range []struct {
		name   string
		page   uint64
		extras bool
	}{
		{name: "first page"},
		{name: "later page", page: 1},
		{name: "multiple chains", page: 1, extras: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mapping := &CacheMappingWithSlideInfo{
				Address: 0x10000000, Size: 0x2000, FileOffset: 0x1000, SlideInfoOffset: 0x100}
			hdr := CacheSlideInfo4{
				Version: 4, PageSize: 0x1000, PageStartsOffset: 40, PageStartsCount: 2,
				PageExtrasOffset: 44, DeltaMask: 0xc0000000, ValueAdd: mapping.Address,
			}
			starts := []uint16{DYLD_CACHE_SLIDE4_PAGE_NO_REBASE, DYLD_CACHE_SLIDE4_PAGE_NO_REBASE}
			starts[tt.page] = 0x18 / 4
			var extras []uint16
			if tt.extras {
				starts[tt.page] = DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA
				extras = []uint16{0x18 / 4, DYLD_CACHE_SLIDE4_PAGE_EXTRA_END | 0x38/4}
				hdr.PageExtrasCount = uint32(len(extras))
			}
			var info bytes.Buffer
			for _, value := range []any{hdr, starts, extras} {
				if err := binary.Write(&info, binary.LittleEndian, value); err != nil {
					t.Fatal(err)
				}
			}
			mapping.SlideInfoSize = uint64(info.Len())
			data := make([]byte, 0x3000)
			copy(data[mapping.SlideInfoOffset:], info.Bytes())
			// Nonzero chain offsets distinguish pointer locations within the VM page
			pointers := []struct {
				offset uint64
				raw    uint32
				target uint64
			}{
				{offset: 0x18, raw: 0x80018000, target: 0x10018000},
				{offset: 0x20, raw: 0x00018010, target: 0x10018010},
				{offset: 0x38, raw: 0x00018020, target: 0x10018020},
			}
			if !tt.extras {
				pointers = pointers[:2]
			}
			pageOffset := tt.page * uint64(hdr.PageSize)
			for _, p := range pointers {
				binary.LittleEndian.PutUint32(data[mapping.FileOffset+pageOffset+p.offset:], p.raw)
			}
			f := fileReading(data)
			rebases, err := f.GetRebaseInfoForPages(f.UUID, mapping, tt.page, tt.page+1)
			if err != nil {
				t.Fatal(err)
			}
			if len(rebases) != len(pointers) {
				t.Fatalf("got %d rebases, want %d", len(rebases), len(pointers))
			}
			for i, p := range pointers {
				got := rebases[i]
				wantAddr := mapping.Address + pageOffset + p.offset
				wantOffset := mapping.FileOffset + pageOffset + p.offset
				if got.CacheVMAddress != wantAddr || got.CacheFileOffset != wantOffset || got.Target != p.target {
					t.Errorf("rebase %d = VM %#x, file offset %#x, target %#x; want VM %#x, file offset %#x, target %#x",
						i, got.CacheVMAddress, got.CacheFileOffset, got.Target, wantAddr, wantOffset, p.target)
				}
			}
		})
	}
}

func TestSlideV5PointerTargets(t *testing.T) {
	for _, tt := range []struct {
		name      string
		raw, want uint64
	}{
		{name: "regular", raw: 0x1234, want: 0x180001234},
		{name: "high byte", raw: 0x80<<34 | 0x1234, want: 0x8000000180001234},
		{name: "all high bits", raw: 0xff<<34 | 0x1234, want: 0xff00000180001234},
		{name: "maximum offset", raw: 0x3ffffffff, want: 0x57fffffff},
		{name: "high byte and maximum offset", raw: 0xff<<34 | 0x3ffffffff, want: 0xff0000057fffffff},
		{name: "unused bits", raw: 0x3ff<<42 | 0x1234, want: 0x180001234},
		{name: "authenticated", raw: 1<<63 | 0xffff<<34 | 3<<50 | 0x1234, want: 0x180001234},
		{name: "authenticated maximum offset", raw: 1<<63 | 0xffff<<34 | 3<<50 | 0x3ffffffff, want: 0x57fffffff},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hdr := CacheSlideInfo5{Version: 5, PageSize: 0x1000, PageStartsCount: 2, ValueAdd: 0x180000000}
			var info bytes.Buffer
			if err := binary.Write(&info, binary.LittleEndian, hdr); err != nil {
				t.Fatal(err)
			}
			if err := binary.Write(&info, binary.LittleEndian, []uint16{0x18, DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE}); err != nil {
				t.Fatal(err)
			}
			mapping := &CacheMappingWithSlideInfo{
				Address: hdr.ValueAdd, Size: 0x2000, FileOffset: 0x1000,
				SlideInfoOffset: 0x100, SlideInfoSize: uint64(info.Len())}
			data := make([]byte, 0x3000)
			copy(data[mapping.SlideInfoOffset:], info.Bytes())
			// Both pointers have the same target; only the first has a next link
			binary.LittleEndian.PutUint64(data[0x1018:], tt.raw|1<<52)
			binary.LittleEndian.PutUint64(data[0x1020:], tt.raw)
			f := fileReading(data)
			rebases, err := f.GetRebaseInfoForPages(f.UUID, mapping, 0, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(rebases) != 2 {
				t.Fatalf("got %d rebases, want 2", len(rebases))
			}
			for i, got := range rebases {
				offset := uint64(0x18 + i*8)
				wantAddr := mapping.Address + offset
				wantOffset := mapping.FileOffset + offset
				if got.Target != tt.want || got.CacheVMAddress != wantAddr || got.CacheFileOffset != wantOffset {
					t.Errorf("rebase %d = target %#x, VM %#x, file offset %#x; want target %#x, VM %#x, file offset %#x",
						i, got.Target, got.CacheVMAddress, got.CacheFileOffset, tt.want, wantAddr, wantOffset)
				}
			}
			if got := hdr.SlidePointer(tt.raw | 0x7ff<<52); got != tt.want {
				t.Errorf("SlidePointer() = %#x, want %#x", got, tt.want)
			}
		})
	}
}

// strtabPool is a synthetic LC_SYMTAB string table: NUL at offset 0,
// NUL-terminated names, and a final name that runs to the end of the table
// with no terminator.
const strtabPool = "\x00_main\x00_foo\x00tail"

const strtabOff = 16

// strtabFile lays strtabPool at strtabOff inside a larger cache file, with
// bytes after the table so that a name running to the table's end must stop
// there rather than at the next NUL in the file.
func strtabFile() []byte {
	file := make([]byte, strtabOff)
	file = append(file, strtabPool...)
	return append(file, "ZZZZ\x00"...)
}

// countingReaderAt is a cache file that is not mmap'd. It counts the reads
// that touch [watchOff, watchEnd).
type countingReaderAt struct {
	data               []byte
	watchOff, watchEnd int64
	reads              int
	bytesRead          int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < c.watchEnd && off+int64(len(p)) > c.watchOff {
		c.reads++
		c.bytesRead += min(off+int64(len(p)), c.watchEnd) - max(off, c.watchOff)
	}
	return bytes.NewReader(c.data).ReadAt(p, off)
}

func strtabReader() *countingReaderAt {
	return &countingReaderAt{data: strtabFile(), watchOff: strtabOff, watchEnd: strtabOff + int64(len(strtabPool))}
}

// strtabTestFile builds a File whose single cache file is r.
func strtabTestFile(r io.ReaderAt) (*File, mtypes.UUID) {
	uuid := mtypes.UUID{7}
	return &File{r: map[mtypes.UUID]io.ReaderAt{uuid: r}}, uuid
}

func checkStrtabNames(t *testing.T, nameAt func(uint64) string) {
	t.Helper()
	for _, tc := range []struct {
		off  uint64
		want string
	}{
		{0, ""},
		{1, "_main"},
		{3, "ain"},
		{7, "_foo"},
		{12, "tail"}, // stops at the table's end, not at the file's next NUL
		{uint64(len(strtabPool)), ""},
		{1 << 40, ""},
	} {
		if got := nameAt(tc.off); got != tc.want {
			t.Errorf("name at %#x = %q, want %q", tc.off, got, tc.want)
		}
	}
}

func TestStringTableLookupCopyPath(t *testing.T) {
	r := strtabReader()
	f, uuid := strtabTestFile(r)

	nameAt, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool)))
	if err != nil {
		t.Fatal(err)
	}
	checkStrtabNames(t, nameAt)
	if r.reads == 0 {
		t.Fatal("first lookup did not read the pool")
	}

	// A second dylib pointing at the same pool, and one whose table is a
	// sub-range of it, are both served from the cached copy.
	reads := r.reads
	if _, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool))); err != nil {
		t.Fatal(err)
	}
	sub, err := f.stringTableLookup(uuid, strtabOff+7, 3)
	if err != nil {
		t.Fatal(err)
	}
	if got := sub(0); got != "_fo" {
		t.Errorf("sub-range name at 0 = %q, want %q (bounded by the sub-range)", got, "_fo")
	}
	if r.reads != reads {
		t.Fatalf("cached lookups read the pool %d more times, want 0", r.reads-reads)
	}

	// A table that starts before the cached range is read as the union, and
	// still leaves exactly one buffer pinned for this cache file.
	wider, err := f.stringTableLookup(uuid, strtabOff-8, uint64(len(strtabPool))+8)
	if err != nil {
		t.Fatal(err)
	}
	if got := wider(8 + 1); got != "_main" {
		t.Errorf("wider-range name at 9 = %q, want %q", got, "_main")
	}
	if r.reads == reads {
		t.Fatal("widening did not read the pool")
	}
	if len(f.strtabs) != 1 {
		t.Fatalf("%d buffers pinned, want 1", len(f.strtabs))
	}
	if c := f.strtabs[uuid]; c.off != strtabOff-8 || len(c.buf) != len(strtabPool)+8 {
		t.Fatalf("pinned range is %#x+%d, want %#x+%d", c.off, len(c.buf), strtabOff-8, len(strtabPool)+8)
	}
	reads = r.reads
	if _, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool))); err != nil {
		t.Fatal(err)
	}
	if r.reads != reads {
		t.Fatalf("lookup inside the widened range read the pool %d more times, want 0", r.reads-reads)
	}
}

// strtabEOFReader also reports EOF for a complete read ending at the file boundary.
type strtabEOFReader struct{ *countingReaderAt }

func (r strtabEOFReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.countingReaderAt.ReadAt(p, off)
	if off+int64(n) == int64(len(r.data)) {
		err = io.EOF
	}
	return n, err
}

func TestStringTableLookupCopyPathEOF(t *testing.T) {
	r := strtabReader()
	r.data = r.data[:strtabOff+len(strtabPool)]
	f, uuid := strtabTestFile(strtabEOFReader{r})

	nameAt, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool)))
	if err != nil {
		t.Fatal(err)
	}
	checkStrtabNames(t, nameAt)
	// Both the one-byte probe and the full pool read end exactly at EOF.
	if r.reads != 2 || r.bytesRead != int64(1+len(strtabPool)) {
		t.Fatalf("pool reads = %d (%d bytes), want 2 (%d bytes)", r.reads, r.bytesRead, 1+len(strtabPool))
	}
	if c := f.strtabs[uuid]; len(f.strtabs) != 1 || c.off != strtabOff || string(c.buf) != strtabPool {
		t.Fatalf("complete EOF read did not cache the pool: %+v", f.strtabs)
	}
	cached, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool)))
	if err != nil {
		t.Fatal(err)
	}
	checkStrtabNames(t, cached)
	if r.reads != 2 {
		t.Fatalf("cached lookup made %d additional reads, want 0", r.reads-2)
	}

	// The same reader returns a short read with EOF for a pool one byte longer.
	if _, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool)+1)); err == nil || !strings.Contains(err.Error(), "extends past the end") {
		t.Fatalf("oversized pool error = %v, want extends past the end", err)
	}
}

func TestStringTableLookupPartiallyOverlappingRanges(t *testing.T) {
	r := strtabReader()
	r.watchEnd = int64(len(r.data))
	f, uuid := strtabTestFile(r)
	first, err := f.stringTableLookup(uuid, strtabOff, uint64(len(strtabPool)))
	if err != nil {
		t.Fatal(err)
	}
	checkStrtabNames(t, first)
	reads := r.reads

	// [A+7, B+4) overlaps the first pool and extends its unterminated tail.
	overlap, err := f.stringTableLookup(uuid, strtabOff+7, uint64(len(strtabPool)-7+4))
	if err != nil {
		t.Fatal(err)
	}
	if got := overlap(0); got != "_foo" {
		t.Errorf("overlapping name = %q, want _foo", got)
	}
	if got := overlap(5); got != "tailZZZZ" {
		t.Errorf("extended name = %q, want tailZZZZ", got)
	}
	if r.reads != reads+2 {
		t.Fatalf("union made %d reads, want probe and full read", r.reads-reads)
	}
	if c := f.strtabs[uuid]; len(f.strtabs) != 1 || c.off != strtabOff || string(c.buf) != strtabPool+"ZZZZ" {
		t.Fatalf("cached union = %+v, want one pool at %d containing %q", f.strtabs, strtabOff, strtabPool+"ZZZZ")
	}
	reads = r.reads
	// This range includes bytes before the second range, so it needs the union.
	inside, err := f.stringTableLookup(uuid, strtabOff+1, uint64(len(strtabPool)+2))
	if err != nil {
		t.Fatal(err)
	}
	if got := inside(0); got != "_main" {
		t.Errorf("contained name = %q, want _main", got)
	}
	if got := inside(11); got != "tailZZZ" {
		t.Errorf("contained tail = %q, want tailZZZ", got)
	}
	if r.reads != reads {
		t.Fatalf("contained lookup made %d additional reads, want 0", r.reads-reads)
	}
	// The original closure still owns its original extent after replacement.
	checkStrtabNames(t, first)
}

// virtualStrtabReader serves an 8 GiB file without storing it. Oversized reads
// fail before touching the destination, exposing accidental gap-spanning reads.
type virtualStrtabReader struct{}

func (virtualStrtabReader) ReadAt(p []byte, off int64) (int, error) {
	const span = int64(8 << 30)
	if len(p) > 1<<20 {
		return 0, errors.New("string table read exceeds 1 MiB")
	}
	if off < 0 || off > span || int64(len(p)) > span-off {
		return 0, io.EOF
	}
	clear(p)
	for _, table := range []struct {
		off  int64
		name string
	}{
		{strtabOff, "_first\x00"},
		{strtabOff + 4<<30, "_second\x00"},
	} {
		start := max(off, table.off)
		end := min(off+int64(len(p)), table.off+int64(len(table.name)))
		if start < end {
			copy(p[start-off:end-off], table.name[start-table.off:end-table.off])
		}
	}
	return len(p), nil
}

func TestStringTableLookupDistantRanges(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reverse=%t", reverse), func(t *testing.T) {
			offsets := []int64{strtabOff, strtabOff + 4<<30}
			wants := []string{"_first", "_second"}
			if reverse {
				offsets[0], offsets[1] = offsets[1], offsets[0]
				wants[0], wants[1] = wants[1], wants[0]
			}
			f, uuid := strtabTestFile(virtualStrtabReader{})
			first, err := f.stringTableLookup(uuid, offsets[0], 4<<10)
			if err != nil {
				t.Fatal(err)
			}
			saved := first(0)
			if saved != wants[0] {
				t.Fatalf("first name = %q, want %q", saved, wants[0])
			}
			second, err := f.stringTableLookup(uuid, offsets[1], 4<<10)
			if err != nil {
				t.Fatal(err)
			}
			if got := second(0); got != wants[1] {
				t.Errorf("second name = %q, want %q", got, wants[1])
			}
			if c := f.strtabs[uuid]; c.off != offsets[1] || len(c.buf) > 1<<20 {
				t.Errorf("cached range = %#x+%d, want requested offset and at most 1 MiB", c.off, len(c.buf))
			}
			if saved != wants[0] || first(0) != wants[0] {
				t.Error("replacement invalidated the first name or lookup")
			}
		})
	}
}

func TestSharedStringTableBounds(t *testing.T) {
	f, uuid := strtabTestFile(strtabReader())

	if _, err := f.sharedStringTable(uuid, strtabOff, uint64(len(strtabFile()))); err == nil {
		t.Error("table past the end of the cache file was accepted")
	} else if !strings.Contains(err.Error(), "extends past the end") {
		t.Errorf("unexpected error for oversized table: %v", err)
	}
	if len(f.strtabs) != 0 {
		t.Errorf("rejected table pinned %d buffers", len(f.strtabs))
	}

	empty, err := f.stringTableLookup(uuid, strtabOff, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := empty(0); got != "" {
		t.Errorf("empty table yielded %q", got)
	}

	if _, err := f.sharedStringTable(mtypes.UUID{9}, strtabOff, 1); err == nil {
		t.Error("unknown cache UUID was accepted")
	}
}

// TestSharedStringTableRejectsOversizedWithoutAllocating advertises a table far
// larger than the cache file; rejecting it must not allocate the advertised
// size first.
func TestSharedStringTableRejectsOversizedWithoutAllocating(t *testing.T) {
	f, uuid := strtabTestFile(strtabReader())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := f.sharedStringTable(uuid, strtabOff, 16<<20)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "extends past the end") {
		t.Fatalf("err = %v; want error naming extends past the end", err)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 1<<20 {
		t.Fatalf("allocated %d bytes rejecting oversized string table", delta)
	}
}

// failingReaderAt serves its first ok reads from data and fails every later
// read with err.
type failingReaderAt struct {
	data []byte
	ok   int
	err  error
}

func (r *failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if r.ok == 0 {
		return 0, r.err
	}
	r.ok--
	return bytes.NewReader(r.data).ReadAt(p, off)
}

func TestSharedStringTableReportsReadErrors(t *testing.T) {
	errDisk := errors.New("synthetic I/O error")
	for _, tc := range []struct {
		name string
		ok   int
	}{
		{"bounds probe fails", 0},
		{"table read fails", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, uuid := strtabTestFile(&failingReaderAt{data: strtabFile(), ok: tc.ok, err: errDisk})
			if _, err := f.sharedStringTable(uuid, strtabOff, uint64(len(strtabPool))); !errors.Is(err, errDisk) {
				t.Fatalf("error = %v, want it to wrap the reader's error", err)
			}
			if len(f.strtabs) != 0 {
				t.Fatalf("failed read pinned %d buffers", len(f.strtabs))
			}
		})
	}
}

func TestCloseDropsStringTableCopies(t *testing.T) {
	data := syntheticPrimaryBytes(t, layoutSelfContained)
	poolOff := int64(len(data))
	data = append(data, strtabPool...)
	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	nameAt, err := f.stringTableLookup(f.UUID, poolOff, uint64(len(strtabPool)))
	if err != nil {
		t.Fatal(err)
	}
	if got := nameAt(1); got != "_main" {
		t.Fatalf("name at 1 = %q, want %q", got, "_main")
	}
	if c := f.strtabs[f.UUID]; len(c.buf) == 0 {
		t.Fatal("lookup did not keep a copy of the string table")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if len(f.strtabs) != 0 {
		t.Fatalf("Close kept %d string table copies", len(f.strtabs))
	}
}

// TestHasImagePathFallsBackToImageNames covers headers that predate the dylibs
// trie fields: HasImagePath matches image names and never reads a trie.
func TestHasImagePathFallsBackToImageNames(t *testing.T) {
	f, r := trieTestFile(t, testDylibPaths)
	h := f.Headers[f.UUID]
	h.MappingOffset = dylibsTrieFieldEnd() - 1
	f.Headers[f.UUID] = h
	f.Images = cacheImages{
		{Name: "/usr/lib/libA.dylib", Index: 0},
		{Name: "/usr/lib/libB.dylib", Index: 1},
	}

	if idx, err := f.HasImagePath("/usr/lib/libB.dylib"); err != nil || idx != 1 {
		t.Fatalf("HasImagePath(libB) = %d, %v; want 1", idx, err)
	}
	if _, err := f.HasImagePath("/usr/lib/libAlias.dylib"); err == nil {
		t.Error("an alias resolved without a dylibs trie")
	}
	if r.reads != 0 {
		t.Fatalf("legacy header read the trie %d times, want 0", r.reads)
	}
}

func TestCloseDropsDylibsTrie(t *testing.T) {
	f, _ := trieTestFile(t, testDylibPaths)
	if _, err := f.GetDylibIndex("/usr/lib/libA.dylib"); err != nil {
		t.Fatal(err)
	}
	if len(f.dylibsTrieData) == 0 {
		t.Fatal("lookup did not keep the dylibs trie")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if f.dylibsTrieData != nil {
		t.Fatal("Close kept the dylibs trie")
	}
}

func TestNewFileStartsWithAnEmptyBuildTable(t *testing.T) {
	f, err := NewFile(bytes.NewReader(syntheticPrimaryBytes(t, layoutSelfContained)))
	if err != nil {
		t.Fatal(err)
	}
	if n := f.AddressToSymbol.Len(); n != 0 {
		t.Fatalf("new address-to-symbol table holds %d entries, want 0", n)
	}

	path := filepath.Join(t.TempDir(), "empty.a2s")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddressToSymbol.Save(out); err != nil {
		t.Fatalf("saving the empty table: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		t.Fatal(err)
	}
	loaded := NewA2STable(0)
	if err := loaded.Load(in, fi.Size()); err != nil {
		t.Fatalf("loading the saved empty table: %v", err)
	}
	defer loaded.Close()
	if n := loaded.Len(); n != 0 {
		t.Fatalf("reloaded empty table holds %d entries", n)
	}

	f.AddressToSymbol.Set(0x180001000, "_first")
	if name, ok := f.AddressToSymbol.Get(0x180001000); !ok || name != "_first" {
		t.Fatalf("first entry = %q, %v; want _first", name, ok)
	}
}

func TestImageRejectsMalformedTrieIndex(t *testing.T) {
	for _, index := range []uint64{1, 1 << 63, ^uint64(0)} {
		f, _ := trieTestFile(t, map[string]uint64{"/lib/alias": index})
		f.Images = cacheImages{{Name: "/lib/real"}}
		if _, err := f.Image("/lib/alias"); err == nil {
			t.Fatalf("index %d accepted", index)
		}
	}
	f, _ := trieTestFile(t, map[string]uint64{"/lib/alias": 0})
	f.Images = cacheImages{{Name: "/lib/real"}}
	if got, err := f.Image("/lib/alias"); err != nil || got != f.Images[0] {
		t.Fatalf("valid alias: %v", err)
	}
}

func TestHasImagePathRejectsIndexOverflow(t *testing.T) {
	for _, index := range []uint64{uint64(^uint(0)>>1) + 1, ^uint64(0)} {
		f, _ := trieTestFile(t, map[string]uint64{"/lib/test": index})
		if got, err := f.HasImagePath("/lib/test"); err == nil || got != -1 {
			t.Fatalf("index %d: got %d err=%v", index, got, err)
		}
	}
}

func TestParseCacheBackfillsLoadAddressWithoutTextInfo(t *testing.T) {
	const imageAddr = 0x100001200
	data := syntheticPrimaryBytes(t, layoutSelfContained, func(h *CacheHeader) {
		h.MappingOffset = 0x70
		h.MappingCount = 1
		h.ImagesOffsetOld = 0x1000
		h.ImagesCountOld = 1
		h.SharedRegionStart = 0x100000000
		// A 0x70 header ends before text_info; these bytes are not a table.
		h.ImagesTextOffset = 0x300000003
		h.ImagesTextCount = 0x1c000
	})
	data = append(data, make([]byte, 0x2000-len(data))...)
	if _, err := binary.Encode(data[0x70:], binary.LittleEndian, CacheMappingInfo{
		Address: 0x100000000,
		Size:    uint64(len(data)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := binary.Encode(data[0x1000:], binary.LittleEndian, CacheImageInfo{
		Address:        imageAddr,
		PathFileOffset: 0x1100,
	}); err != nil {
		t.Fatal(err)
	}
	copy(data[0x1100:], "/usr/lib/libsynthetic.dylib\x00")
	writeLegacyMachO(t, data[0x1200:], 0x1200, imageAddr, 0x400, true)

	f, err := NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if len(f.Images) != 1 || f.Images[0].LoadAddress != imageAddr || f.Images[0].TextSegmentSize != 0x400 {
		t.Fatalf("images = %+v, want one image with LoadAddress %#x", f.Images, uint64(imageAddr))
	}
}

// patchCache lays out tables one after another in a one-file cache mapped at
// 0x1000 and returns the cache with the address of the next table.
type patchCache struct {
	t    *testing.T
	data []byte
}

func (c *patchCache) put(v any) uint64 {
	c.t.Helper()
	addr := 0x1000 + uint64(len(c.data))
	data, err := binary.Append(c.data, binary.LittleEndian, v)
	if err != nil {
		c.t.Fatal(err)
	}
	c.data = data
	return addr
}

func (c *patchCache) file(infoAddr uint64, dyld4 bool) *File {
	f := fileReading(c.data)
	f.IsDyld4 = dyld4
	f.Headers = map[mtypes.UUID]CacheHeader{f.UUID: {PatchInfoAddr: infoAddr}}
	f.Mappings = map[mtypes.UUID]cacheMappings{f.UUID: {{
		Address: 0x1000, Size: uint64(len(c.data))}}}
	f.Images = cacheImages{{Name: "a"}, {Name: "b"}}
	return f
}

func TestParsePatchInfoV1(t *testing.T) {
	for _, tt := range []struct {
		name      string
		exports   uint32 // number the first image claims
		locations uint64
		names     string
		wantErr   bool
	}{
		{"valid", 2, 1, "_one\x00", false},
		{"export count past the table", 3, 1, "_one\x00", true},
		{"export count overflows uint32", math.MaxUint32, 1, "_one\x00", true},
		{"location table past the file", 2, 1 << 20, "_one\x00", true},
		{"name without an end", 2, 1, "_one", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &patchCache{t: t}
			f := c.file(c.put(CachePatchInfoV1{
				PatchTableArrayAddr: c.put(
					[]CacheImagePatchesV1{{PatchExportsCount: tt.exports}, {}}),
				PatchTableArrayCount: 2,
				PatchExportArrayAddr: c.put([]CachePatchableExportV1{
					{CacheOffsetOfImpl: 7, PatchLocationsCount: 1},
					{ExportNameOffset: 99, PatchLocationsStartIndex: 500},
				}),
				PatchExportArrayCount:   2,
				PatchLocationArrayAddr:  c.put([]CachePatchableLocationV1{{CacheOffset: 8}}),
				PatchLocationArrayCount: tt.locations,
				PatchExportNamesAddr:    c.put([]byte(tt.names)),
				PatchExportNamesSize:    uint64(len(tt.names)),
			}), false)
			if err := f.ParsePatchInfo(); (err != nil) != tt.wantErr {
				t.Fatalf("ParsePatchInfo() = %v, want error %t", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			got := f.Images[0].PatchableExports
			if len(got) != 2 || got[0].GetName() != "_one" || got[1].GetName() != "" {
				t.Fatalf("exports = %+v", got)
			}
			locs := got[0].GetPatchLocations().([]CachePatchableLocationV1)
			if len(locs) != 1 || cap(locs) != 1 || f.Images[1].PatchableExports != nil {
				t.Errorf("locations = %v, exports of the other image = %v",
					locs, f.Images[1].PatchableExports)
			}
		})
	}
}

func TestParsePatchInfoClientExports(t *testing.T) {
	for _, tt := range []struct {
		name      string
		version   uint32
		locations uint32
		export    uint32
		wantErr   bool
	}{
		{name: "v2", version: 2, locations: 1},
		{name: "v3", version: 3, locations: 1},
		{name: "v4", version: 4, locations: 1},
		{name: "location count past the table", version: 2, locations: 2, wantErr: true},
		{name: "export index past the table", version: 4, locations: 1, export: 1, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &patchCache{t: t}
			info := CachePatchInfoV3{
				TableVersion: tt.version, TableArrayCount: 1, ImageExportsArrayCount: 1,
				ClientsArrayCount: 1, ClientExportsArrayCount: 2, LocationArrayCount: 1,
				ExportNamesSize: 5, GotClientsArrayCount: 1, GotClientExportsArrayCount: 1, GotLocationArrayCount: 1}
			info.TableArrayAddr = c.put([]CacheImagePatchesV2{{ClientsCount: 1}})
			info.ImageExportsArrayAddr = c.put([]CacheImageExportV2{{DylibOffsetOfImpl: 7}})
			info.ClientsArrayAddr = c.put(
				[]CacheImageClientsV2{{ClientDylibIndex: 1, PatchExportsCount: 2}})
			export := CachePatchableExportV2{
				ImageExportIndex: tt.export, PatchLocationsCount: tt.locations}
			info.ClientExportsArrayAddr = c.put([]CachePatchableExportV2{export, export})
			info.LocationArrayAddr = c.put(make([]byte, 8))
			info.ExportNamesAddr = c.put([]byte("_one\x00"))
			info.GotClientsArrayAddr = c.put([]CacheImageGotClientsV3{{PatchExportsCount: 1}})
			info.GotClientExportsArrayAddr = c.put(
				[]CachePatchableExportV3{{PatchLocationsCount: 1}})
			info.GotLocationArrayAddr = c.put(make([]byte, 24))
			f := c.file(c.put(info), true)

			if err := f.ParsePatchInfo(); (err != nil) != tt.wantErr {
				t.Fatalf("ParsePatchInfo() = %v, want error %t", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			got := f.Images[0].PatchableExports
			if len(got) != 2 || got[1].GetName() != "_one" || got[1].GetClientIndex() != 1 {
				t.Fatalf("exports = %+v", got)
			}
			if gots := len(f.Images[0].PatchableGOTs); (gots == 1) != (tt.version > 2) {
				t.Errorf("v%d has %d GOT exports", tt.version, gots)
			}
		})
	}
}

func TestSlideTablesOutOfRange(t *testing.T) {
	w := &slideWalk{f: &File{ByteOrder: binary.LittleEndian}, mapping: &CacheMappingWithSlideInfo{}}
	toc := &cachedSlideInfo{entries: make([]CacheSlideInfoEntry, 1), starts: []uint16{1}}
	if err := w.walkV1(CacheSlideInfo{EntriesSize: 128}, toc); err == nil {
		t.Error("walkV1 accepted a toc past the entry table")
	}
	starts := []uint16{DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA}
	if err := w.walkV2(CacheSlideInfo2{PageSize: 0x1000}, starts, nil); err == nil {
		t.Error("walkV2 accepted a page start past the extras table")
	}
	starts = []uint16{DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA}
	if err := w.walkV4(CacheSlideInfo4{PageSize: 0x1000}, starts, nil); err == nil {
		t.Error("walkV4 accepted a page start past the extras table")
	}
}

// Each toc row prints the whole bitmap of its own entry, however many rows there are.
func TestSlideV1DumpsEachEntryBitmap(t *testing.T) {
	entries := make([]CacheSlideInfoEntry, 2)
	entries[0].bits[0], entries[0].bits[1] = 0x12, 0x34
	entries[1].bits[0], entries[1].bits[1] = 0xab, 0xcd
	w := &slideWalk{
		dump:    true,
		mapping: &CacheMappingWithSlideInfo{},
	}
	cached := &cachedSlideInfo{entries: entries, starts: []uint16{1, 0, 1}}

	r, pipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = pipe
	defer func() { os.Stdout = stdout; _ = r.Close() }()
	// The dump is far smaller than a pipe's buffer, so it is read after the walk.
	walkErr := w.walkV1(CacheSlideInfo{EntriesSize: 2}, cached)
	os.Stdout = stdout
	if err := errors.Join(walkErr, pipe.Close()); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	var rows []string
	for line := range strings.SplitSeq(string(out), "\n") {
		if _, bitmap, ok := strings.Cut(line, "] "); ok {
			rows = append(rows, bitmap)
		}
	}
	if got := strings.Join(rows, " "); got != "abcd 1234 abcd" {
		t.Fatalf("bitmaps = %q, want %q\n%s", got, "abcd 1234 abcd", out)
	}
}

// searchReaders returns data behind a reader that is not mapped and behind the
// reader Open uses, which is mapped on unix.
func searchReaders(t *testing.T, data []byte) map[string]io.ReaderAt {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cache")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	opened, closer, _, err := openCacheFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closer.Close(); err != nil {
			t.Error(err)
		}
	})
	return map[string]io.ReaderAt{"reader": bytes.NewReader(data), "opened": opened}
}

func TestSearchWindows(t *testing.T) {
	const window = searchWindowSize
	for _, tt := range []struct {
		name, needle string
		size         int
		parts        map[int]string // the rest is dots
		want         []uint64
	}{
		{"every string", "needle", 2*window + 100, map[int]string{
			0:             "needle first\x00needle two needle\x00a needle\x00",
			window - 20:   "\x00boundary needle\x00", // string crosses the window
			window + 50:   "\x00needle same string\x00",
			2*window - 6:  "\x00xxneedle\x00", // match crosses the window
			2*window + 86: "\x00at eof needle",
		}, []uint64{0, 13, 31, window - 19, window + 51, 2*window - 5, 2*window + 87}},
		{"string longer than a window", "needle", window + 64,
			map[int]string{9: "\x00", window - 3: "needle"}, []uint64{10}},
		// One byte needs no overlap between windows.
		{"single byte", "z", window + 100,
			map[int]string{window + 9: "\x00z", window + 99: "z"}, []uint64{window + 10}},
		{"file ends with a window", "z", 2 * window,
			map[int]string{window + 9: "\x00z", 2*window - 1: "z"}, []uint64{window + 10}},
	} {
		data := bytes.Repeat([]byte{'.'}, tt.size)
		for off, part := range tt.parts {
			copy(data[off:], part)
		}
		uuid := mtypes.UUID{1}
		for kind, r := range searchReaders(t, data) {
			f := &File{r: map[mtypes.UUID]io.ReaderAt{uuid: r}}
			got, err := f.Search([]byte(tt.needle))
			if err != nil || !slices.Equal(got[uuid], tt.want) {
				t.Errorf("%s, %s: Search() = %v, %v; want %v", tt.name, kind, got[uuid], err, tt.want)
			}
		}
	}
}

func TestSearchManyAcrossCacheFiles(t *testing.T) {
	first, second, none := mtypes.UUID{1}, mtypes.UUID{2}, mtypes.UUID{3}
	f := &File{r: map[mtypes.UUID]io.ReaderAt{
		first:  bytes.NewReader([]byte("beta\x00alpha beta\x00alpha")),
		second: bytes.NewReader([]byte("\x00\x00beta")),
		none:   bytes.NewReader(nil),
	}}
	got, err := f.SearchMany([][]byte{[]byte("alpha"), []byte("beta"), []byte("a b")})
	if err != nil {
		t.Fatal(err)
	}
	want := map[mtypes.UUID][][]uint64{
		first:  {{5, 16}, {0, 5}, {5}},
		second: {nil, {2}, nil},
		none:   {nil, nil, nil},
	}
	for uuid, lists := range want {
		if !slices.EqualFunc(got[uuid], lists, slices.Equal[[]uint64]) {
			t.Errorf("SearchMany()[%s] = %v, want %v", uuid, got[uuid], lists)
		}
	}
	single, err := f.Search([]byte("alpha"))
	if err != nil || len(single) != 1 || !slices.Equal(single[first], []uint64{5, 16}) {
		t.Errorf("Search() = %v, %v; want only the first cache file", single, err)
	}
}

func TestSearchRejectsEmptyString(t *testing.T) {
	f := &File{}
	if _, err := f.Search(nil); err == nil {
		t.Error("Search(nil) succeeded")
	}
	if _, err := f.SearchMany([][]byte{[]byte("a"), {}}); err == nil {
		t.Error("SearchMany with an empty string succeeded")
	}
}

// hugeCount is a table length whose element array takes gigabytes for every
// table it is used with, but which no test file holds.
const hugeCount = 1 << 28

// checkRejectedCheaply runs parse, whose error must contain want, and checks
// that nothing near the declared size was allocated first. TotalAlloc is
// process-wide, so the threshold is a tolerance.
func checkRejectedCheaply(t *testing.T, want string, parse func() error) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := parse()
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want one containing %q", err, want)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Errorf("rejection allocated %d bytes", got)
	}
}

// acceleratorTables is accelerator info followed by one entry of each table.
type acceleratorTables struct {
	Info        CacheAcceleratorInfo
	Extra       CacheImageInfoExtra
	Initializer CacheAcceleratorInitializer
	DOF         CacheAcceleratorDof
	Range       CacheRangeEntry
}

// acceleratorCacheBytes builds a one-image cache with accelerator info.
func acceleratorCacheBytes(t *testing.T, change func(*acceleratorTables)) []byte {
	t.Helper()
	const base, mappings, images, tables, signature = 0x100000000, 0x300, 0x400, 0x600, 0x800
	data := syntheticPrimaryBytes(t, layoutSelfContained, func(h *CacheHeader) {
		h.MappingOffset, h.MappingCount = mappings, 1
		h.ImagesOffsetOld, h.ImagesCountOld = images, 1
		h.CodeSignatureOffset = signature
		h.AccelerateInfoAddrUnusedOrDyldAddr = base + tables
	})
	data = append(data, make([]byte, 0x1000-len(data))...)
	info := uint32(binary.Size(CacheAcceleratorInfo{}))
	accel := acceleratorTables{
		Info: CacheAcceleratorInfo{
			Version: 1, ImageExtrasCount: 1, InitializersCount: 1, DofSectionsCount: 1,
			RangeTableCount: 1, ImagesExtrasOffset: info, InitializersOffset: info + 32,
			DofSectionsOffset: info + 40, RangeTableOffset: info + 56,
			// Nothing reads these tables, so their sizes must not matter.
			DepListCount: math.MaxUint32, ReExportCount: math.MaxUint32, DylibTrieSize: math.MaxUint32,
		},
		Extra:       CacheImageInfoExtra{ExportsTrieAddr: base + 0x900},
		Initializer: CacheAcceleratorInitializer{FunctionOffset: 0x10},
		DOF:         CacheAcceleratorDof{SectionAddress: base + 0x20, SectionSize: 8},
		Range:       CacheRangeEntry{StartAddress: base + 0x30, Size: 4},
	}
	if change != nil {
		change(&accel)
	}
	for offset, value := range map[int]any{
		mappings: CacheMappingInfo{Address: base, Size: uint64(len(data))},
		images:   CacheImageInfo{Address: base, PathFileOffset: 0x500},
		tables:   accel,
	} {
		if _, err := binary.Encode(data[offset:], binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := binary.Encode(data[signature:], binary.BigEndian, fakeCodeSignature); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseCacheAcceleratorInfo(t *testing.T) {
	f, err := NewFile(bytes.NewReader(acceleratorCacheBytes(t, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	img := f.Images[0]
	if img.ExportsTrieAddr != 0x100000900 || img.Initializer != 0x100000010 ||
		img.DOFSectionAddr != 0x100000020 || img.DOFSectionSize != 8 {
		t.Errorf("image = %+v", img)
	}
	want := []rangeEntry{{StartAddr: 0x100000030, FileOffset: 0x30, Size: 4}}
	if !slices.Equal(img.RangeEntries, want) {
		t.Errorf("RangeEntries = %+v, want %+v", img.RangeEntries, want)
	}
}

func TestParseCacheRejectsAcceleratorIndices(t *testing.T) {
	for _, tt := range []struct {
		want   string
		change func(*acceleratorTables)
	}{
		{"ImageExtrasCount 2", func(a *acceleratorTables) { a.Info.ImageExtrasCount = 2 }},
		{"initializer ImageIndex 1", func(a *acceleratorTables) { a.Initializer.ImageIndex = 1 }},
		{"DOF ImageIndex 4294967295",
			func(a *acceleratorTables) { a.DOF.ImageIndex = math.MaxUint32 }},
		{"range entry ImageIndex 1", func(a *acceleratorTables) { a.Range.ImageIndex = 1 }},
	} {
		t.Run(tt.want, func(t *testing.T) {
			_, err := NewFile(bytes.NewReader(acceleratorCacheBytes(t, tt.change)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want one containing %q", err, tt.want)
			}
		})
	}
	t.Run("no mappings", func(t *testing.T) {
		f := &File{Images: cacheImages{{}}}
		err := f.setInitializer(mtypes.UUID{1}, CacheAcceleratorInitializer{FunctionOffset: 0x10})
		if err == nil || !strings.Contains(err.Error(), "FunctionOffset 0x10") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestParseCacheRejectsOversizedPrimaryTables(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		layout     syntheticLayout
		change     func(*CacheHeader)
	}{
		{"subcaches", "SubCacheArrayCount 268435456", layoutOneSubcache,
			func(h *CacheHeader) { h.SubCacheArrayCount = hugeCount }},
		{"old subcaches", "SubCacheArrayCount 268435456", layoutOneOldSubcache,
			func(h *CacheHeader) { h.SubCacheArrayCount = hugeCount }},
		{"TPRO mappings", "TPROMappingsCount 268435456", layoutSelfContained,
			func(h *CacheHeader) { h.TPROMappingsCount = hugeCount }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := syntheticPrimaryBytes(t, tt.layout, tt.change)
			checkRejectedCheaply(t, tt.want, func() error {
				_, err := NewFile(bytes.NewReader(data))
				return err
			})
		})
	}
}

// stubIslandFile returns a cache with one stub island file of size bytes.
func stubIslandFile(size int, codeSignatureOffset uint64) *File {
	f := fileReading(make([]byte, size))
	f.SubCacheInfo = []SubcacheEntry{{UUID: f.UUID}}
	f.Headers = map[mtypes.UUID]CacheHeader{f.UUID: {CodeSignatureOffset: codeSignatureOffset}}
	f.MappingsWithSlideInfo = map[mtypes.UUID]cacheMappingsWithSlideInfo{f.UUID: {{
		CacheMappingAndSlideInfo: CacheMappingAndSlideInfo{Flags: DYLD_CACHE_MAPPING_TEXT_STUBS}}}}
	return f
}

func TestStubIslandBounds(t *testing.T) {
	for _, tt := range []struct {
		name                string
		codeSignatureOffset uint64
		want                string // empty accepts the island
	}{
		{"no stubs", 0x4000, ""},
		{"ends at end of file", 0x4010, ""},
		{"no signature", 0, "CodeSignatureOffset 0x0 is before the first stub"},
		{"before stubs", 0x3fff, "CodeSignatureOffset 0x3fff is before the first stub"},
		{"past end of file", 0x4011, "CodeSignatureOffset 0x4011"},
		{"far past end of file", 4 << 30, "CodeSignatureOffset 0x100000000"},
		{"overflow", math.MaxUint64, "CodeSignatureOffset 0xffffffffffffffff"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := stubIslandFile(0x4010, tt.codeSignatureOffset)
			for _, parse := range []func() error{
				f.ParseStubIslands,
				func() error { _, err := f.GetStubIslandPointerSlots(); return err },
			} {
				if tt.want != "" {
					checkRejectedCheaply(t, tt.want, parse)
				} else if err := parse(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestVersionedTablesRejectOversizedCounts(t *testing.T) {
	const base, offset = 0x1000, 0x10
	for _, tt := range []struct {
		name, want string
		size       uint64 // the header's size for the whole table
		parse      func(*File) error
	}{
		{"prewarming", "prewarming header Count 268435456", 0x20, (*File).ParsePrewarmData},
		{"prewarming, huge size", "prewarming header Count 268435456",
			math.MaxInt64, (*File).ParsePrewarmData},
		{"function variants", "function variant info Count 268435456",
			0x40, (*File).ParseFunctionVariantInfo},
		{"function variants, huge size", "function variant info Count 268435456",
			math.MaxInt64, (*File).ParseFunctionVariantInfo},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := make([]byte, 0x100)
			binary.LittleEndian.PutUint32(data[offset:], 1)
			countField := data[offset+4:]
			f := fileReading(data)
			f.Headers = map[mtypes.UUID]CacheHeader{f.UUID: {
				MappingOffset: math.MaxUint32, SharedRegionStart: base,
				PrewarmingDataOffset: offset, PrewarmingDataSize: tt.size,
				FunctionVariantInfoAddr: base + offset, FunctionVariantInfoSize: tt.size,
			}}
			f.Mappings = map[mtypes.UUID]cacheMappings{f.UUID: {{
				Address: base, Size: uint64(len(data))}}}
			binary.LittleEndian.PutUint32(countField, 1)
			if err := tt.parse(f); err != nil {
				t.Fatalf("one entry: %v", err)
			}
			binary.LittleEndian.PutUint32(countField, hugeCount)
			checkRejectedCheaply(t, tt.want, func() error { return tt.parse(f) })
		})
	}
}

func TestSlideInfoRejectsOversizedTables(t *testing.T) {
	const starts = 1 << 31
	for _, tt := range []struct {
		name, want string
		size       uint64 // SlideInfoSize; zero means the header does not give one
		header     any
	}{
		{"entries", "EntriesCount 268435456", 0, CacheSlideInfo{Version: 1, EntriesCount: hugeCount}},
		{"toc", "TocCount 2147483648", 0, CacheSlideInfo{Version: 1, TocCount: starts}},
		{"v2 starts", "PageStartsCount 2147483648", 0,
			CacheSlideInfo2{Version: 2, PageStartsCount: starts}},
		{"v2 extras", "PageExtrasCount 2147483648", 0,
			CacheSlideInfo2{Version: 2, PageExtrasCount: starts}},
		{"v5 starts", "PageStartsCount 2147483648", 0,
			CacheSlideInfo5{Version: 5, PageStartsCount: starts}},
		{"entries, huge size", "EntriesCount 268435456", math.MaxInt64,
			CacheSlideInfo{Version: 1, EntriesCount: hugeCount}},
		{"starts, huge size", "PageStartsCount 2147483648", math.MaxInt64,
			CacheSlideInfo3{Version: 3, PageStartsCount: starts}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := make([]byte, 0x100)
			if _, err := binary.Encode(data[0x40:], binary.LittleEndian, tt.header); err != nil {
				t.Fatal(err)
			}
			f := fileReading(data)
			mapping := &CacheMappingWithSlideInfo{CacheMappingAndSlideInfo: CacheMappingAndSlideInfo{
				SlideInfoOffset: 0x40, SlideInfoSize: tt.size}}
			checkRejectedCheaply(t, tt.want, func() error {
				_, err := f.GetRebaseInfoForPages(f.UUID, mapping, 0, 0)
				return err
			})
		})
	}
}
