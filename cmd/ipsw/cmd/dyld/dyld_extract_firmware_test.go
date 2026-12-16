package dyld

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	goplist "github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/explore"
	dyldpkg "github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/plist"
)

func TestMainCache(t *testing.T) {
	one := []string{"dyld_shared_cache_fake64", "dyld_shared_cache_fake64.01", "dyld_shared_cache_fake64.symbols", "notes.txt"}
	two := append([]string{"dyld_shared_cache_fake64_x", "dyld_shared_cache_fake64_x.01"}, one...)
	for _, tc := range []struct {
		name  string
		names []string
		arch  string
		want  string
		fail  string
	}{
		{"only cache", one, "", "dyld_shared_cache_fake64", ""},
		{"named arch", two, "fake64_x", "dyld_shared_cache_fake64_x", ""},
		{"arch that is a prefix of another", two, "fake64", "dyld_shared_cache_fake64", ""},
		{"several and no arch", two, "", "", "select one with --arch: fake64, fake64_x"},
		{"arch not there", one, "other", "", "no dyld_shared_cache for --arch other (found: fake64)"},
		{"no main file", []string{"dyld_shared_cache_fake64.01", "notes.txt"}, "", "", "no dyld_shared_cache found"},
		{"empty folder", nil, "fake64", "", "no dyld_shared_cache found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mainCache(tc.names, tc.arch)
			if tc.fail != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fail) {
					t.Fatalf("mainCache = %q, %v; want an error with %q", got, err, tc.fail)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("mainCache = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestCacheFiles(t *testing.T) {
	const main = "dyld_shared_cache_fake64"
	file := func(name string, size int64) explore.Entry {
		return explore.Entry{Name: name, Kind: explore.File, Size: size}
	}
	listing := []explore.Entry{
		file(main, 100),
		file(main+".01", 20),
		file(main+".symbols", 3),
		file(main+"_x", 1000),
		file("notes.txt", 5),
		{Name: main + ".dir", Kind: explore.Folder, Size: 7},
	}
	for _, tc := range []struct {
		name    string
		entries []explore.Entry
		want    []string
	}{
		{"cache files only", listing, []string{main, main + ".01", main + ".symbols"}},
		{"no cache", []explore.Entry{file("notes.txt", 5)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var names []string
			for _, e := range cacheFiles(tc.entries, main) {
				names = append(names, e.Name)
			}
			if !slices.Equal(names, tc.want) {
				t.Fatalf("cacheFiles = %v; want %v", names, tc.want)
			}
		})
	}
}

func TestResolveDylib(t *testing.T) {
	paths := []string{
		"/usr/lib/libfake.dylib",
		"/usr/lib/system/libfake_c.dylib",
		"/System/Library/Frameworks/Fake.framework/Fake",
		"/System/Library/PrivateFrameworks/Fake.framework/Fake",
		"/usr/lib/libFAKE.dylib",
	}
	for _, tc := range []struct {
		name string
		arg  string
		want string
		fail string
	}{
		{"install path", "/usr/lib/libfake.dylib", "/usr/lib/libfake.dylib", ""},
		{"file name", "libfake_c.dylib", "/usr/lib/system/libfake_c.dylib", ""},
		{"file name in another case", "LIBFAKE_C.dylib", "/usr/lib/system/libfake_c.dylib", ""},
		{"path in another case", "/USR/LIB/system/libfake_c.dylib", "/usr/lib/system/libfake_c.dylib", ""},
		{"file name of two paths", "Fake", "", "multiple images found for \"Fake\""},
		{"file name that differs by case alone", "libfake.dylib", "", "/usr/lib/libFAKE.dylib\n\t- /usr/lib/libfake.dylib"},
		{"part of a name", "libfake_", "", "did you mean:\n\t- /usr/lib/system/libfake_c.dylib"},
		{"nothing like it", "libreal.dylib", "", "image libreal.dylib not found in cache"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveDylib(paths, tc.arg)
			if tc.fail != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fail) {
					t.Fatalf("resolveDylib = %q, %v; want an error with %q", got, err, tc.fail)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("resolveDylib = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	if _, err := resolveDylib(paths, "libreal.dylib"); !errors.Is(err, dyldpkg.ErrImageNotFound) {
		t.Fatalf("a missing dylib gave %v, want ErrImageNotFound", err)
	}
	if _, err := resolveDylib(paths, "libfake_"); !errors.Is(err, dyldpkg.ErrImageNotFound) {
		t.Fatalf("a near miss gave %v, want ErrImageNotFound", err)
	}

	var many []string
	for i := range shownSuggestions + 3 {
		many = append(many, fmt.Sprintf("/usr/lib/libmany%02d.dylib", i))
	}
	_, err := resolveDylib(many, "libmany")
	if err == nil || !strings.Contains(err.Error(), "libmany09.dylib\n\t  and 3 more") || strings.Contains(err.Error(), "libmany10") {
		t.Fatalf("suggestions were not cut at %d: %v", shownSuggestions, err)
	}
}

// fakeCacheImage is a disk image with one dyld shared cache in the iOS cache
// folder. It records how each dylib was asked for.
type fakeCacheImage struct {
	fail      error // returned by an extraction after it has written
	how       explore.CacheExtract
	extracted []string
}

const (
	fakeCacheMain = "dyld_shared_cache_fake64"
	fakeDylib     = "/usr/lib/libfake.dylib"
	firstDylib    = "/first/libsame.dylib"
	secondDylib   = "/second/libsame.dylib"
)

var fakeFolders = map[uint64][]explore.ImageEntry{
	1: {{ID: 2, Name: "System", Kind: explore.Folder}},
	2: {{ID: 3, Name: "Library", Kind: explore.Folder}},
	3: {{ID: 4, Name: "Caches", Kind: explore.Folder}},
	4: {{ID: 5, Name: "com.apple.dyld", Kind: explore.Folder}},
	5: {
		{ID: 6, Name: fakeCacheMain}, {ID: 7, Name: fakeCacheMain + ".01"},
		{ID: 8, Name: fakeCacheMain + "_x.01"}, {ID: 9, Name: "notes.txt"},
	},
}

func (f *fakeCacheImage) OpenImage(io.ReaderAt, int64, []byte) (explore.Image, uint64, error) {
	return f, 1, nil
}

func (f *fakeCacheImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	entries, ok := fakeFolders[id]
	if !ok {
		return nil, fmt.Errorf("%d is not a folder", id)
	}
	return entries, nil
}

func (f *fakeCacheImage) Stat(uint64) (explore.ImageInfo, error) {
	return explore.ImageInfo{Size: -1}, nil
}
func (f *fakeCacheImage) Readlink(uint64) (string, error) { return "", errors.New("not a link") }
func (f *fakeCacheImage) Open(uint64) (io.ReaderAt, int64, error) {
	return nil, 0, errors.New("not read")
}
func (f *fakeCacheImage) Close() error { return nil }

func (f *fakeCacheImage) CacheImages(dir uint64, name string) ([]string, error) {
	if dir != 5 || name != fakeCacheMain {
		return nil, fmt.Errorf("no cache %s in folder %d", name, dir)
	}
	return []string{"/usr/lib/libother.dylib", fakeDylib, firstDylib, secondDylib}, nil
}

func (f *fakeCacheImage) ExtractCacheImage(dir uint64, name, path string, how explore.CacheExtract, w io.Writer) error {
	if dir != 5 || name != fakeCacheMain {
		return fmt.Errorf("no cache %s in folder %d", name, dir)
	}
	f.how = how
	f.extracted = append(f.extracted, path)
	if _, err := io.WriteString(w, "dylib "+path); err != nil {
		return err
	}
	return f.fail
}

// fakeIPSW writes a ZIP with the given members and returns its path. A
// member called fake.dmg starts as an APFS container does.
func fakeIPSW(t *testing.T, members map[string][]byte) string {
	t.Helper()
	target := filepath.Join(t.TempDir(), "fake.ipsw")
	file, err := os.Create(target)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(file)
	for name, data := range members {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(zw.Close(), file.Close()); err != nil {
		t.Fatal(err)
	}
	return target
}

func fakeManifest(t *testing.T, identities ...plist.BuildIdentity) []byte {
	t.Helper()
	data, err := goplist.Marshal(plist.BuildManifest{
		BuildIdentities:       identities,
		ProductVersion:        "1.0",
		SupportedProductTypes: []string{"Fake1,1", "Fake1,2"},
	}, goplist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fakeIdentity(board, dmg string) plist.BuildIdentity {
	return plist.BuildIdentity{
		Info:     plist.IdentityInfo{DeviceClass: board},
		Manifest: map[string]plist.IdentityManifest{"Cryptex1,SystemOS": {Info: map[string]any{"Path": dmg}}},
	}
}

func TestExtractFromFirmware(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := fakeIPSW(t, map[string][]byte{
		buildManifestName: fakeManifest(t, fakeIdentity("fake1ap", "fake.dmg"), fakeIdentity("fake2ap", "other.dmg")),
		"fake.dmg":        container,
	})
	image := &fakeCacheImage{}
	explore.RegisterImageReader(image)
	t.Cleanup(func() { explore.RegisterImageReader(nil) })

	out := t.TempDir()
	written := filepath.Join(out, "libfake.dylib")
	options := extractOptions{output: out, device: "fake1ap", slide: true, objc: true}

	if err := extractFromFirmware(target, []string{"LIBFAKE.dylib"}, options); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(written); err != nil || string(got) != "dylib "+fakeDylib {
		t.Fatalf("extracted %q, %v", got, err)
	}
	if want := (explore.CacheExtract{Slide: true, ObjC: true}); image.how != want {
		t.Fatalf("extracted with %+v, want %+v", image.how, want)
	}

	for _, force := range []bool{false, true} {
		t.Run(fmt.Sprintf("colliding basenames force=%t", force), func(t *testing.T) {
			opts := extractOptions{device: "fake1ap", output: t.TempDir(), force: force}
			err := extractFromFirmware(target, []string{fakeDylib, firstDylib, secondDylib}, opts)
			if err == nil || !strings.Contains(err.Error(), firstDylib) ||
				!strings.Contains(err.Error(), secondDylib) {
				t.Errorf("got %v, want both conflicting install paths", err)
			}
			if files, err := os.ReadDir(opts.output); err != nil || len(files) != 0 {
				t.Fatalf("expected no output, got %v, %v", files, err)
			}
		})
	}

	t.Run("a dylib named twice is extracted once", func(t *testing.T) {
		image.extracted = nil
		opts := extractOptions{device: "fake1ap", output: t.TempDir(), force: true}
		if err := extractFromFirmware(target, []string{"libfake.dylib", fakeDylib}, opts); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(image.extracted, []string{fakeDylib}) {
			t.Fatalf("extracted %v, want %s once", image.extracted, fakeDylib)
		}
	})

	t.Run("an existing dylib is kept without force", func(t *testing.T) {
		if err := os.WriteFile(written, []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
		options.noLocals = true
		if err := extractFromFirmware(target, []string{fakeDylib}, options); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(written); string(got) != "mine" {
			t.Fatalf("the existing dylib was replaced by %q", got)
		}
		options.force = true
		if err := extractFromFirmware(target, []string{fakeDylib}, options); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(written); string(got) != "dylib "+fakeDylib || !image.how.NoLocalSymbols {
			t.Fatalf("force left %q, extracted with %+v", got, image.how)
		}
	})

	t.Run("a failed extraction leaves the folder as it was", func(t *testing.T) {
		image.fail = errors.New("cache is damaged")
		t.Cleanup(func() { image.fail = nil })
		if err := os.WriteFile(written, []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
		options.force = true
		err := extractFromFirmware(target, []string{fakeDylib}, options)
		if !errors.Is(err, image.fail) {
			t.Fatalf("got %v, want the reader's error", err)
		}
		entries, _ := os.ReadDir(out)
		if got, _ := os.ReadFile(written); len(entries) != 1 || string(got) != "mine" {
			t.Fatalf("after a failure the folder holds %d files and the dylib is %q", len(entries), got)
		}
	})

	for _, tc := range []struct {
		name    string
		dylib   string
		options extractOptions
		fail    string
	}{
		{"unknown dylib", "libreal.dylib", extractOptions{device: "fake1ap"}, "image libreal.dylib not found in cache"},
		{"no device for two images", fakeDylib, extractOptions{}, "multiple SystemOS DMGs found"},
		{"unknown device", fakeDylib, extractOptions{device: "fake9ap"}, "no BuildManifest identity matches device"},
		{"image that is not in the IPSW", fakeDylib, extractOptions{device: "fake2ap"}, "failed to open other.dmg"},
		{"arch the image lacks", fakeDylib, extractOptions{device: "fake1ap", arch: "other"}, "no dyld_shared_cache for --arch other"},
		{"no DriverKit cache", fakeDylib, extractOptions{device: "fake1ap", driverKit: true}, "no dyld_shared_cache found"},
		{"all dylibs", fakeDylib, extractOptions{all: true}, "--all needs a dyld_shared_cache"},
		{"stub islands", fakeDylib, extractOptions{stubs: true}, "--stubs needs a dyld_shared_cache"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.options.output = t.TempDir()
			err := extractFromFirmware(target, []string{tc.dylib}, tc.options)
			if err == nil || !strings.Contains(err.Error(), tc.fail) {
				t.Fatalf("got %v, want an error with %q", err, tc.fail)
			}
			if entries, _ := os.ReadDir(tc.options.output); len(entries) != 0 {
				t.Fatalf("a refused extraction wrote %d files", len(entries))
			}
		})
	}

	t.Run("a ZIP that is not an IPSW", func(t *testing.T) {
		other := fakeIPSW(t, map[string][]byte{"notes.txt": []byte("notes")})
		err := extractFromFirmware(other, []string{fakeDylib}, extractOptions{})
		if err == nil || !strings.Contains(err.Error(), "is not an IPSW") {
			t.Fatalf("got %v, want a refusal", err)
		}
	})
}

// plainImage is the fake disk image without its cache reader. Its files can
// be read, and it records which were.
type plainImage struct {
	explore.Image
	main     []byte
	sub      io.ReaderAt
	firstSub *explore.Content
	opened   []uint64
}

func (p *plainImage) OpenImage(io.ReaderAt, int64, []byte) (explore.Image, uint64, error) {
	return p, 1, nil
}

func (p *plainImage) Open(id uint64) (io.ReaderAt, int64, error) {
	p.opened = append(p.opened, id)
	if id == 6 {
		return bytes.NewReader(p.main), int64(len(p.main)), nil
	}
	if first := p.firstSub; first != nil {
		p.firstSub = nil
		return first, first.Size, nil
	}
	if sub, ok := p.sub.(*bytes.Reader); ok {
		return sub, sub.Size(), nil
	}
	if p.sub != nil {
		return p.sub, 8 << 20, nil
	}
	return strings.NewReader("not a cache"), int64(len("not a cache")), nil
}

// fakeCacheIndex holds install names and an empty signature, with no Mach-O data.
func fakeCacheIndex(t *testing.T) []byte {
	t.Helper()
	var header dyldpkg.CacheHeader
	copy(header.Magic[:], "dyld_v1arm64ex1")
	header.UUID[0] = 1
	header.MappingOffset = uint32(binary.Size(header))
	header.ImagesOffset = header.MappingOffset
	names := []string{fakeDylib, firstDylib, secondDylib}
	header.ImagesCount = uint32(len(names))
	images := make([]dyldpkg.CacheImageInfo, len(names))
	offset := header.ImagesOffset + uint32(binary.Size(images))
	for i, name := range names {
		images[i].PathFileOffset = offset
		offset += uint32(len(name) + 1)
	}
	header.CodeSignatureOffset = uint64(offset)
	header.CodeSignatureSize = 12
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&buf, binary.LittleEndian, images); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		buf.WriteString(name + "\x00")
	}
	if err := binary.Write(&buf, binary.BigEndian, []uint32{0xfade0cc0, 12, 0}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const (
	fakeAlias      = "/usr/lib/libalias.dylib"
	fakeTrieOffset = 0x900
)

// The second image has an alias in .01 and enough Mach-O data to export it.
func splitCache(t *testing.T) *plainImage {
	t.Helper()
	const base, subBase = 0x180000000, 0x180010000
	main, sub := make([]byte, 0x3000), make([]byte, 0x1000)
	put := func(dst []byte, v any) {
		t.Helper()
		if _, err := binary.Encode(dst, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	header := dyldpkg.CacheHeader{
		UUID: types.UUID{1}, MappingCount: 1, SharedRegionStart: base,
		MappingOffset:       uint32(binary.Size(dyldpkg.CacheHeader{})),
		CodeSignatureOffset: 0x800, CodeSignatureSize: 12,
	}
	copy(header.Magic[:], "dyld_v1arm64ex1")
	for _, data := range [][]byte{main, sub} {
		copy(data[0x800:], []byte{0xfa, 0xde, 0x0c, 0xc0, 0, 0, 0, 12})
	}
	member := header
	member.UUID[0] = 2
	put(sub, member)
	put(sub[member.MappingOffset:], dyldpkg.CacheMappingInfo{
		Address: subBase, Size: 0xf00, FileOffset: 0x100,
	})
	// One edge to a terminal containing image index 1.
	nodes := append([]byte{0, 1}, fakeAlias...)
	nodes = append(nodes, 0, byte(len(nodes)+2), 1, 1, 0)
	copy(sub[fakeTrieOffset:], nodes)
	header.DylibsTrieAddr, header.DylibsTrieSize = subBase+0x800, uint64(len(nodes))
	header.SubCacheArrayOffset, header.SubCacheArrayCount = 0x400, 1
	header.ImagesOffset, header.ImagesCount = 0x500, 2
	header.ImagesTextOffset, header.ImagesTextCount = 0x600, 2
	put(main, header)
	put(main[header.MappingOffset:], dyldpkg.CacheMappingInfo{Address: base, Size: uint64(len(main))})
	copy(main[0x400:], member.UUID[:])
	put(main[0x410:], uint64(subBase-base))
	copy(main[0x418:], ".01")
	put(main[0x500:], []dyldpkg.CacheImageInfo{
		{PathFileOffset: 0x700}, {Address: base + 0x1000, PathFileOffset: 0x740},
	})
	copy(main[0x700:], secondDylib)
	copy(main[0x740:], firstDylib)
	put(main[0x600:], []dyldpkg.CacheImageTextInfo{
		{}, {LoadAddress: base + 0x1000, TextSegmentSize: 0x1000, PathOffset: 0x740},
	})
	segment := func(name string, off uint64) types.Segment64 {
		seg := types.Segment64{
			LoadCmd: types.LC_SEGMENT_64, Len: 72, Addr: base + off,
			Offset: off, Filesz: 0x1000, Memsz: 0x1000,
		}
		copy(seg.Name[:], name)
		return seg
	}
	put(main[0x1000:], types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_DYLIB,
		NCommands: 4, SizeCommands: 72*2 + 24 + 80, Flags: types.DylibInCache,
	})
	put(main[0x1020:], []types.Segment64{segment("__TEXT", 0x1000), segment("__LINKEDIT", 0x2000)})
	put(main[0x10b0:], types.SymtabCmd{
		LoadCmd: types.LC_SYMTAB, Len: 24, Symoff: 0x2000, Stroff: 0x2080, Strsize: 1,
	})
	put(main[0x10c8:], types.DysymtabCmd{LoadCmd: types.LC_DYSYMTAB, Len: 80})
	return &plainImage{Image: &fakeCacheImage{}, main: main, sub: bytes.NewReader(sub)}
}

func TestSplitCachePreflight(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := fakeIPSW(t, map[string][]byte{
		buildManifestName: fakeManifest(t, fakeIdentity("fake1ap", "fake.dmg")),
		"fake.dmg":        container,
	})
	image := splitCache(t)
	explore.RegisterImageReader(image)
	t.Cleanup(func() { explore.RegisterImageReader(nil) })
	opts := extractOptions{output: t.TempDir(), noLocals: true}
	written := filepath.Join(opts.output, filepath.Base(firstDylib))
	if err := os.WriteFile(written, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		fail string
	}{
		{"existing", []string{fakeAlias}, ""},
		{"missing", []string{"/missing"}, "not found in cache"},
		{"collision", []string{fakeAlias, secondDylib}, "both write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image.opened = nil
			err := extractFromFirmware(target, tc.args, opts)
			if tc.fail == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.fail) {
				t.Fatalf("got %v, want %q", err, tc.fail)
			}
			if !slices.Equal(image.opened, []uint64{6, 7}) {
				t.Errorf("opened %v, want only one open of each member", image.opened)
			}
		})
	}
	// Only the first open is limited. The copy can read the complete member.
	// The alias must still collide with a name whose output already exists.
	sub := image.sub.(*bytes.Reader)
	for name, first := range map[string]*explore.Content{
		"past member end": {ReaderAt: sub, Size: fakeTrieOffset},
		"short trie read": {ReaderAt: io.NewSectionReader(sub, 0, fakeTrieOffset), Size: sub.Size()},
	} {
		t.Run(name, func(t *testing.T) {
			image.opened = nil
			image.firstSub = first
			err := extractFromFirmware(target, []string{fakeAlias, secondDylib}, opts)
			if err == nil || !strings.Contains(err.Error(), "both write") {
				t.Fatalf("got %v, want a collision after copying", err)
			}
			if len(image.opened) <= 2 {
				t.Fatalf("opened %v, want selection after copying", image.opened)
			}
		})
	}
	if data, err := os.ReadFile(written); err != nil || string(data) != "mine" {
		t.Fatalf("existing output = %q, %v", data, err)
	}
	t.Run("force", func(t *testing.T) {
		opts.force = true
		if err := extractFromFirmware(target, []string{fakeAlias}, opts); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(written)
		if err != nil || len(data) < 4 || binary.LittleEndian.Uint32(data) != uint32(types.Magic64) {
			t.Fatalf("--force did not replace %s with a Mach-O: %v", written, err)
		}
	})
}

func TestWholeCachePreflight(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := fakeIPSW(t, map[string][]byte{
		buildManifestName: fakeManifest(t, fakeIdentity("fake1ap", "fake.dmg")),
		"fake.dmg":        container,
	})
	image := &plainImage{Image: &fakeCacheImage{}, main: fakeCacheIndex(t)}
	explore.RegisterImageReader(image)
	t.Cleanup(func() { explore.RegisterImageReader(nil) })
	opts := extractOptions{output: t.TempDir()}
	written := filepath.Join(opts.output, "libfake.dylib")
	if err := os.WriteFile(written, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		fail string
	}{
		{"unknown", []string{fakeDylib, "missing"}, "not found in cache"},
		{"ambiguous", []string{"libsame.dylib"}, "multiple images"},
		{"collision", []string{firstDylib, secondDylib}, "both write"},
		{"existing", []string{"LIBFAKE.dylib", fakeDylib}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image.opened = nil
			err := extractFromFirmware(target, tc.args, opts)
			if tc.fail == "" && err != nil || tc.fail != "" &&
				(err == nil || !strings.Contains(err.Error(), tc.fail)) {
				t.Errorf("got %v, want %q", err, tc.fail)
			}
			if !slices.Equal(image.opened, []uint64{6}) {
				t.Errorf("opened %v, want only the main cache once", image.opened)
			}
		})
	}
	opts.force = true
	image.opened = nil
	if err := extractFromFirmware(target, []string{fakeDylib}, opts); err == nil ||
		!slices.Contains(image.opened, 7) {
		t.Fatalf("--force opened %v, got %v, want a copy then a Mach-O error", image.opened, err)
	}
	if data, err := os.ReadFile(written); err != nil || string(data) != "mine" {
		t.Fatalf("existing output = %q, %v", data, err)
	}
}

// Without a cache reader the cache's own files, and no others, are copied to
// a temporary folder that is gone afterwards.
func TestExtractFromFirmwareWithoutCacheReader(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := fakeIPSW(t, map[string][]byte{
		buildManifestName: fakeManifest(t, fakeIdentity("fake1ap", "fake.dmg")),
		"fake.dmg":        container,
	})
	image := &plainImage{Image: &fakeCacheImage{}, main: fakeCacheIndex(t)}
	explore.RegisterImageReader(image)
	t.Cleanup(func() { explore.RegisterImageReader(nil) })
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	out := t.TempDir()
	err := extractFromFirmware(target, []string{fakeDylib}, extractOptions{output: out})
	if err == nil || errors.Is(err, explore.ErrNoCacheReader) {
		t.Fatalf("got %v, want the failure to read the copied image", err)
	}
	slices.Sort(image.opened)
	if !slices.Equal(slices.Compact(image.opened), []uint64{6, 7}) {
		t.Fatalf("copied files %v, want the cache's two", image.opened)
	}
	for _, dir := range []string{tmp, out} {
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("%d files left in %s", len(entries), dir)
		}
	}
}

// An architecture kept in the RosettaOS image is read from that image.
func TestExtractFromFirmwareRosetta(t *testing.T) {
	identity := fakeIdentity("fakemac1ap", "fake.dmg")
	identity.Manifest["Cryptex1,RosettaOS"] = plist.IdentityManifest{Info: map[string]any{"Path": "rosetta.dmg"}}
	manifest, err := goplist.Marshal(plist.BuildManifest{
		BuildIdentities:       []plist.BuildIdentity{identity},
		ProductVersion:        "27.0",
		SupportedProductTypes: []string{"FakeMac1,1"},
	}, goplist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	target := fakeIPSW(t, map[string][]byte{buildManifestName: manifest})
	explore.RegisterImageReader(&fakeCacheImage{})
	t.Cleanup(func() { explore.RegisterImageReader(nil) })
	for arch, dmg := range map[string]string{"x86_64": "rosetta.dmg", "fake64": "fake.dmg", "": "fake.dmg"} {
		err := extractFromFirmware(target, []string{fakeDylib}, extractOptions{arch: arch, output: t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "failed to open "+dmg) {
			t.Errorf("--arch %q gave %v, want a failure to open %s", arch, err, dmg)
		}
	}
}

func TestIsFirmware(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, fakeCacheMain)
	if err := os.WriteFile(cache, []byte("dyld_v1  fake64\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]bool{
		fakeIPSW(t, map[string][]byte{"notes.txt": nil}): true,
		"https://example.invalid/fake.ipsw":              true,
		"http://example.invalid/fake.ipsw":               true,
		cache:                                            false,
		filepath.Join(dir, "missing"):                    false,
	} {
		if got := isFirmware(target); got != want {
			t.Errorf("isFirmware(%s) = %v, want %v", target, got, want)
		}
	}
}

func TestEnterMissingFolder(t *testing.T) {
	explore.RegisterImageReader(&fakeCacheImage{})
	t.Cleanup(func() { explore.RegisterImageReader(nil) })
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	s, err := explore.Open(fakeIPSW(t, map[string][]byte{"fake.dmg": container}), explore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := enter(s, s.Root, "fake.dmg/System/Library/dyld"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing folder gave %v, want fs.ErrNotExist", err)
	}
	if _, err := enter(s, s.Root, "fake.dmg/System/Library/Caches/com.apple.dyld"); err != nil {
		t.Fatal(err)
	}
}

type interruptedSubcache struct {
	cancel context.CancelFunc
	reads  int
}

func (r *interruptedSubcache) ReadAt(p []byte, _ int64) (int, error) {
	if len(p) > 0 {
		r.reads++
		r.cancel()
	}
	return len(p), nil
}

func TestInterruptWholeCacheCopy(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := fakeIPSW(t, map[string][]byte{
		buildManifestName: fakeManifest(t, fakeIdentity("fake1ap", "fake.dmg")),
		"fake.dmg":        container,
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := DyldCmd.Root()
	defer root.SetContext(root.Context())
	root.SetContext(ctx)
	sub := &interruptedSubcache{cancel: cancel}
	image := &plainImage{Image: &fakeCacheImage{}, main: fakeCacheIndex(t), sub: sub}
	explore.RegisterImageReader(image)
	t.Cleanup(func() { explore.RegisterImageReader(nil) })
	out := t.TempDir()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	err := extractFromFirmware(target, []string{fakeDylib}, extractOptions{output: out})
	if !errors.Is(err, context.Canceled) || sub.reads != 1 {
		t.Errorf("copy returned %v after %d reads, want cancellation after one", err, sub.reads)
	}
	for _, dir := range []string{tmp, out} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("after cancellation %s holds %v, %v", dir, entries, err)
		}
	}
}
