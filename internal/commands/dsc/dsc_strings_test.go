package dsc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
)

const (
	testCacheBase = 0x180000000
	testPageSize  = 0x1000
	testDataStart = 0x800 // offset of the first section in an image page
	testUnmapped  = 0x1000
	testRemaining = testPageSize - testDataStart // from the first section to the end of its page
)

type testSection struct {
	seg, name string
	flags     types.SectionFlag
	data      []byte
	unmapped  bool
	size      uint64 // header size when it differs from len(data)
}

type testImage struct {
	name     string
	sections []testSection
}

func cstringSection(data string) testSection {
	return testSection{
		seg: "__TEXT", name: "__cstring", flags: types.CstringLiterals, data: []byte(data),
	}
}

func imageBase(idx int) uint64 { return testCacheBase + uint64(idx+1)*testPageSize }

func encode(t *testing.T, dst []byte, value any) int {
	t.Helper()
	n, err := binary.Encode(dst, binary.LittleEndian, value)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// writeTestImage writes a dylib at offset with its sections packed from testDataStart, those of
// __TEXT first.
func writeTestImage(t *testing.T, cache []byte, offset int, image testImage) {
	t.Helper()
	page := cache[offset : offset+testPageSize]
	header := types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_DYLIB, NCommands: 3,
		SizeCommands: uint32(2*binary.Size(types.Segment64{}) +
			len(image.sections)*binary.Size(types.Section64{}) + binary.Size(types.UUIDCmd{})),
	}
	pos := header.Put(page, binary.LittleEndian)
	data := testDataStart
	for _, seg := range []string{"__TEXT", "__DATA"} {
		segment := types.Segment64{
			LoadCmd: types.LC_SEGMENT_64, Addr: testCacheBase + uint64(offset), Memsz: testPageSize,
			Offset: uint64(offset), Filesz: testPageSize, Maxprot: 5, Prot: 5,
		}
		copy(segment.Name[:], seg)
		start := pos
		pos += binary.Size(segment)
		for _, sec := range image.sections {
			if sec.seg != seg {
				continue
			}
			section := types.Section64{
				Addr: testCacheBase + uint64(offset+data), Size: uint64(len(sec.data)),
				Offset: uint32(offset + data), Flags: sec.flags,
			}
			if sec.unmapped {
				section.Addr = testUnmapped
			}
			if sec.size != 0 {
				section.Size = sec.size
			}
			copy(section.Seg[:], seg)
			copy(section.Name[:], sec.name)
			pos += encode(t, page[pos:], section)
			data += copy(page[data:], sec.data)
			segment.Nsect++
		}
		segment.Len = uint32(pos - start)
		encode(t, page[start:], segment)
	}
	encode(t, page[pos:], types.UUIDCmd{
		LoadCmd: types.LC_UUID, Len: uint32(binary.Size(types.UUIDCmd{})), UUID: types.UUID{1},
	})
}

// newTestCache builds a cache with one mapping and one page per image.
func newTestCache(t *testing.T, images ...testImage) *dyld.File {
	t.Helper()
	const mappingOffset, imagesOffset, namesOffset, nameSize = 0x58, 0x78, 0x800, 0x40
	const signatureOffset = testPageSize - 12
	header := dyld.CacheHeader{
		MappingOffset: mappingOffset, MappingCount: 1,
		ImagesOffsetOld: imagesOffset, ImagesCountOld: uint32(len(images)),
		CodeSignatureOffset: signatureOffset, CodeSignatureSize: 12,
		SlideInfoOffsetUnused: 1, // register the mapping for address lookups
	}
	copy(header.Magic[:], "dyld_v1   arm64")
	encoded := make([]byte, binary.Size(header))
	encode(t, encoded, header)

	cache := make([]byte, (len(images)+1)*testPageSize)
	copy(cache, encoded[:mappingOffset])
	encode(t, cache[mappingOffset:], dyld.CacheMappingInfo{
		Address: testCacheBase, Size: uint64(len(cache)), MaxProt: 5, InitProt: 5,
	})
	// An embedded signature superblob with no blobs: magic, length and count.
	copy(cache[signatureOffset:], "\xfa\xde\x0c\xc0\x00\x00\x00\x0c\x00\x00\x00\x00")
	infoSize := binary.Size(dyld.CacheImageInfo{})
	for idx, image := range images {
		name := namesOffset + idx*nameSize
		copy(cache[name:name+nameSize-1], image.name)
		encode(t, cache[imagesOffset+idx*infoSize:], dyld.CacheImageInfo{
			Address: imageBase(idx), PathFileOffset: uint32(name),
		})
		writeTestImage(t, cache, (idx+1)*testPageSize, image)
	}

	f, err := dyld.NewFile(bytes.NewReader(cache))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestMatchCStrings(t *testing.T) {
	const base = 0x1000
	hit := func(offset uint64, s string) String { return String{Address: base + offset, String: s} }
	for _, tt := range []struct {
		name      string
		data      string
		asciiOnly bool
		pattern   string
		want      []String
	}{
		{name: "empty section", pattern: "."},
		{name: "only NULs", data: "\x00\x00\x00", pattern: ".*"},
		{name: "leading and repeated NULs", data: "\x00\x00ab\x00\x00\x00cd\x00", pattern: ".",
			want: []String{hit(2, "ab"), hit(7, "cd")}},
		{name: "unterminated tail", data: "ab\x00cd", pattern: ".", want: []String{hit(0, "ab")}},
		{name: "no terminator", data: "abcd", pattern: "."},
		{name: "only matches", data: "foo\x00bar\x00food\x00", pattern: "^foo",
			want: []String{hit(0, "foo"), hit(8, "food")}},
		{name: "no matches", data: "foo\x00bar\x00", pattern: "^baz$"},
		{name: "non-ASCII kept", data: "a\x00h\xc3\xa9\x00\xff\x00b\x00", pattern: ".",
			want: []String{hit(0, "a"), hit(2, "h\xc3\xa9"), hit(6, "\xff"), hit(8, "b")}},
		{name: "non-ASCII skipped", data: "a\x00h\xc3\xa9\x00\xff\x00\x01\x00b\n\x00",
			asciiOnly: true, pattern: ".", want: []String{hit(0, "a"), hit(10, "b\n")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			re := regexp.MustCompile(tt.pattern)
			got := matchCStrings([]byte(tt.data), base, tt.asciiOnly, re)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMatchCStringsAllocatesOnlyForMatches(t *testing.T) {
	const count = 1000
	data := bytes.Repeat([]byte("synthetic string\x00"), count)
	re := regexp.MustCompile("^absent$")
	allocs := testing.AllocsPerRun(10, func() { matchCStrings(data, 0, true, re) })
	// The race detector makes regexp's pool drop some of its matchers.
	if allocs > count/2 {
		t.Errorf("got %v allocations for %d strings without a match", allocs, count)
	}
}

func TestIsASCIIAgreesWithUtils(t *testing.T) {
	for c := range 256 {
		for _, b := range [][]byte{{byte(c)}, {'a', byte(c), 'b'}, {0xc3, byte(c)}} {
			if got, want := isASCII(b), utils.IsASCII(string(b)); got != want {
				t.Errorf("isASCII(%q) = %v, want %v", b, got, want)
			}
		}
	}
	if !isASCII(nil) {
		t.Error("isASCII(nil) = false, want true")
	}
}

func TestMatchSwiftStringsOrder(t *testing.T) {
	found := make(map[uint64]string)
	var want []String
	for addr := range uint64(200) {
		s := fmt.Sprintf("s%d", addr%7)
		found[addr] = s
		if s != "s3" {
			want = append(want, String{Address: addr, String: s})
		}
	}
	if got := matchSwiftStrings(found, regexp.MustCompile("[^3]$")); !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestGetStringsRegexRejectsPattern(t *testing.T) {
	for pattern, want := range map[string]string{
		"":  "'pattern' cannot be empty",
		"(": "invalid regex: ",
	} {
		_, err := GetStringsRegex(&dyld.File{}, pattern)
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("pattern %q: got error %v, want prefix %q", pattern, err, want)
		}
	}
}

func TestGetStringsRegexNoImages(t *testing.T) {
	got, err := GetStringsRegex(&dyld.File{}, ".")
	if err != nil || got != nil {
		t.Errorf("got %v, %v, want nil, nil", got, err)
	}
}

func TestGetStringsRegexSections(t *testing.T) {
	// The CFString record follows the two string sections and points at "cf one".
	text := cstringSection("\x00cf one\x00h\xc3\xa9 one\x00tail one")
	konst := testSection{seg: "__TEXT", name: "__const", data: []byte("h\xc3\xa9 one\x00k one\x00")}
	other := testSection{seg: "__DATA", name: "__const", data: []byte("skipped one\x00")}
	base := imageBase(0) + testDataStart
	record := make([]byte, binary.Size(objc.CFString64Type{}))
	encode(t, record, objc.CFString64Type{Info: 0x7c8, Data: base + 1, Length: 6})
	cfAddr := base + uint64(len(text.data)+len(konst.data)+len(other.data))

	f := newTestCache(t, testImage{name: "/usr/lib/libone.dylib", sections: []testSection{
		text, konst, other, {seg: "__DATA", name: "__cfstring", data: record},
	}})
	got, err := GetStringsRegex(f, "one$")
	if err != nil {
		t.Fatal(err)
	}
	constAddr := base + uint64(len(text.data))
	want := []String{
		{Address: base + 1, Image: "libone.dylib", String: "cf one"},
		{Address: base + 8, Image: "libone.dylib", String: "h\xc3\xa9 one"},
		{Address: constAddr + 8, Image: "libone.dylib", String: "k one"},
		{Address: cfAddr, Image: "libone.dylib", String: "cf one"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// setProcs makes scanImages use n workers.
func setProcs(t *testing.T, n int) {
	t.Helper()
	old := runtime.GOMAXPROCS(n)
	t.Cleanup(func() { runtime.GOMAXPROCS(old) })
}

// stringCache returns a cache of n images, holding libobjc last. The first image to be parsed
// makes a cache of this age parse libobjc too, so -race covers that shared state.
func stringCache(t *testing.T, n int) (*dyld.File, []String) {
	t.Helper()
	images := make([]testImage, n)
	want := make([]String, n)
	for idx := range images {
		name, s := fmt.Sprintf("lib%d.dylib", idx), fmt.Sprintf("string %d", idx)
		images[idx] = testImage{name: "/usr/lib/" + name, sections: []testSection{
			cstringSection(s + "\x00"),
		}}
		want[idx] = String{Address: imageBase(idx) + testDataStart, Image: name, String: s}
	}
	images[n-1].name = "/usr/lib/libobjc.A.dylib"
	images[n-1].sections = append(images[n-1].sections, testSection{
		seg: "__TEXT", name: "__objc_opt_ro", data: make([]byte, binary.Size(dyld.ObjcOptT{})),
	})
	want[n-1].Image = "libobjc.A.dylib"
	return newTestCache(t, images...), want
}

func TestGetStringsRegexKeepsImageOrder(t *testing.T) {
	for _, procs := range []int{1, 4} {
		t.Run(fmt.Sprintf("procs=%d", procs), func(t *testing.T) {
			setProcs(t, procs)
			for _, n := range []int{2, 24} {
				f, want := stringCache(t, n)
				for range 2 { // the second pass parses the freed images again
					got, err := GetStringsRegex(f, "^string")
					if err != nil {
						t.Fatal(err)
					}
					if !slices.Equal(got, want) {
						t.Fatalf("got %+v, want %+v", got, want)
					}
				}
			}
		})
	}
}

func TestGetStringsRegexReportsSectionError(t *testing.T) {
	bad := cstringSection("lost\x00")
	bad.unmapped = true
	f := newTestCache(t,
		testImage{name: "/lib/good", sections: []testSection{cstringSection("ok\x00")}},
		testImage{name: "/lib/bad", sections: []testSection{bad}},
	)
	got, err := GetStringsRegex(f, ".")
	want := "failed to get offset for __TEXT.__cstring: "
	if err == nil || !strings.HasPrefix(err.Error(), want) || got != nil {
		t.Errorf("got %v, %v, want error prefix %q", got, err, want)
	}
}

// sizedCache returns a cache of one image whose C string section claims size bytes.
func sizedCache(t *testing.T, size uint64) *dyld.File {
	t.Helper()
	section := cstringSection("ok\x00")
	section.size = size
	return newTestCache(t, testImage{name: "/lib", sections: []testSection{section}})
}

func TestGetStringsRegexReadsSectionUpToTheEnd(t *testing.T) {
	got, err := GetStringsRegex(sizedCache(t, testRemaining), ".")
	want := []String{{Address: imageBase(0) + testDataStart, Image: "lib", String: "ok"}}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
}

func TestGetStringsRegexRejectsSectionExtent(t *testing.T) {
	const pastFile, pastRange = "exceeds the file: ", "exceeds the file offset range"
	for _, tt := range []struct {
		name    string
		size    uint64
		wantErr string
	}{
		{name: "one byte past the end", size: testRemaining + 1, wantErr: pastFile},
		{name: "too large to allocate", size: 1 << 62, wantErr: pastFile},
		{name: "past the offset range", size: math.MaxInt64, wantErr: pastRange},
		{name: "wrapping", size: ^uint64(0), wantErr: pastRange},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GetStringsRegex(sizedCache(t, tt.size), ".")
			want := "failed to read cstrings in __TEXT.__cstring: " + fmt.Sprintf(
				"size %#x at offset %#x %s", tt.size, testPageSize+testDataStart, tt.wantErr)
			if err == nil || !strings.HasPrefix(err.Error(), want) || got != nil {
				t.Errorf("got %v, %v, want error prefix %q", got, err, want)
			}
		})
	}
}

func TestGetStringsRegexFirstErrorBeforeMalformedImage(t *testing.T) {
	unmapped, malformed := cstringSection("lost\x00"), cstringSection("bad\x00")
	unmapped.unmapped = true
	malformed.size = ^uint64(0)
	for _, procs := range []int{1, 2} {
		t.Run(fmt.Sprintf("procs=%d", procs), func(t *testing.T) {
			setProcs(t, procs)
			f := newTestCache(t,
				testImage{name: "/lib/first", sections: []testSection{unmapped}},
				testImage{name: "/lib/second", sections: []testSection{malformed}},
			)
			got, err := GetStringsRegex(f, ".")
			want := "failed to get offset for __TEXT.__cstring: address 0x1000 "
			if err == nil || !strings.HasPrefix(err.Error(), want) || got != nil {
				t.Errorf("got %v, %v, want error prefix %q", got, err, want)
			}
		})
	}
}

func TestStringsInImageFreesImage(t *testing.T) {
	bad := cstringSection("lost\x00")
	bad.unmapped = true
	for name, tt := range map[string]struct {
		section testSection
		wantErr bool
	}{
		"success": {section: cstringSection("ok\x00")},
		"failure": {section: bad, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTestCache(t, testImage{name: "/lib", sections: []testSection{tt.section}})
			img := f.Images[0]
			before, err := img.GetMacho()
			if err != nil {
				t.Fatal(err)
			}
			_, err = stringsInImage(f, img, regexp.MustCompile("."))
			if (err != nil) != tt.wantErr {
				t.Fatalf("got error %v, want error %v", err, tt.wantErr)
			}
			after, err := img.GetMacho()
			if err != nil {
				t.Fatal(err)
			}
			if after == before {
				t.Error("the parsed image was not freed")
			}
		})
	}
}

func namedImages(n int) []*dyld.CacheImage {
	images := make([]*dyld.CacheImage, n)
	for idx := range images {
		images[idx] = &dyld.CacheImage{Index: uint32(idx)}
	}
	return images
}

func TestScanImagesOrdersLateResults(t *testing.T) {
	setProcs(t, 2)
	second := make(chan struct{})
	got, err := scanImages(namedImages(2), func(img *dyld.CacheImage) ([]String, error) {
		if img.Index == 0 {
			<-second // finish last
		} else {
			defer close(second)
		}
		return []String{{Address: uint64(img.Index)}}, nil
	})
	if want := []String{{Address: 0}, {Address: 1}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
}

func TestScanImagesReturnsFirstErrorByIndex(t *testing.T) {
	setProcs(t, 2)
	errFirst, errSecond := errors.New("first"), errors.New("second")
	second := make(chan struct{})
	got, err := scanImages(namedImages(2), func(img *dyld.CacheImage) ([]String, error) {
		if img.Index == 0 {
			<-second // fail last
			return nil, errFirst
		}
		defer close(second)
		return nil, errSecond
	})
	if err != errFirst || got != nil {
		t.Errorf("got %v, %v, want nil, %v", got, err, errFirst)
	}
}

func TestScanImagesStopsAfterError(t *testing.T) {
	for _, workers := range []int32{1, 4} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			setProcs(t, int(workers))
			var started atomic.Int32
			_, err := scanImages(namedImages(100), func(img *dyld.CacheImage) ([]String, error) {
				started.Add(1)
				return nil, fmt.Errorf("image %d", img.Index)
			})
			if err == nil || err.Error() != "image 0" {
				t.Errorf("got error %v, want image 0", err)
			}
			// Every scan fails, so no slot is reused: one worker starts exactly one scan.
			if n := started.Load(); n < 1 || n > workers {
				t.Errorf("started %d scans, want 1 to %d", n, workers)
			}
		})
	}
}

func TestScanImagesBoundsWorkers(t *testing.T) {
	setProcs(t, maxStringWorkers+4)
	var active, peak atomic.Int32
	_, err := scanImages(namedImages(200), func(*dyld.CacheImage) ([]String, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		runtime.Gosched()
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := peak.Load(); n > maxStringWorkers {
		t.Errorf("ran %d scans at once, want at most %d", n, maxStringWorkers)
	}
}
