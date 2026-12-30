package dyld

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/ota/ridiff"
	"github.com/blacktop/ipsw/pkg/plist"
)

func TestGetDscPathsInMountStrict(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if got, err := GetDscPathsInMount(missing, false, true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing mount: paths=%v err=%v, want %v", got, err, os.ErrNotExist)
	}
	if _, err := GetDscPathsInMountStrict(missing, false, true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("strict discovery suppressed a walk error: %v", err)
	}
	root := filepath.Join(t.TempDir(), "root[1]")
	main := filepath.Join(root, "unrecognized/location/system.cache")
	writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
	writeSyntheticMember(t, main+".01", 2, func(h *CacheHeader) {
		// x86 members may have an image table and a zero-count array offset.
		copy(h.Magic[:], "dyld_v1  x86_64\x00\x00")
		h.ImagesOffset = h.MappingOffset
		h.SubCacheArrayOffset = 1
	})
	driver := filepath.Join(root, "System/DriverKit/System/Library/dyld/dyld_shared_cache_arm64e")
	writeStrictDscPrimary(t, driver, layoutSelfContained, types.Platform_Driverkit, 3)
	got, err := GetDscPathsInMountStrict(root, false, true)
	if err != nil || !slices.Equal(got, []string{driver, main}) {
		t.Fatalf("strict discovery paths=%v err=%v", got, err)
	}
	if got, err := GetDscPathsInMountStrict(root, false, false); err != nil || !slices.Equal(got, []string{main}) {
		t.Fatalf("strict system selection paths=%v err=%v", got, err)
	}
	got, err = GetDscPathsInMount(root, false, true)
	if err != nil || !slices.Equal(got, []string{driver}) {
		t.Fatalf("path selection paths=%v err=%v, want only the DriverKit cache", got, err)
	}
	t.Run("symbols resource", func(t *testing.T) {
		root := t.TempDir()
		main := filepath.Join(root, "system")
		writeStrictDscPrimary(t, main, layoutWithSymbols, types.Platform_macOS, 1)
		writeSyntheticMember(t, main+".symbols", 3, nil)
		if got, err := GetDscPathsInMountStrict(root, false, true); err != nil || !slices.Equal(got, []string{main}) {
			t.Fatalf("strict symbols discovery paths=%v err=%v", got, err)
		}
	})
}

func TestGetDscPathsInMountStrictUniversalFamily(t *testing.T) {
	root := t.TempDir()
	want := writeSyntheticUniversalFamily(t, root)
	if got, err := GetDscPathsInMountStrict(root, false, true); err != nil || !slices.Equal(got, want) {
		t.Fatalf("strict universal discovery paths=%v err=%v, want %v", got, err, want)
	}
}

func writeStrictDscPrimary(t *testing.T, name string, layout syntheticLayout, platform types.Platform, id byte) {
	t.Helper()
	data := syntheticPrimaryBytes(t, layout)
	var header CacheHeader
	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &header); err != nil {
		t.Fatal(err)
	}
	header.UUID[0], header.Platform = id, platform
	header.ImagesOffset = uint32(binary.Size(header))
	header.DylibsTrieAddr = 0x1000
	var encoded bytes.Buffer
	if err := binary.Write(&encoded, binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	copy(data, encoded.Bytes())
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGetDscPathsInMountStrictFailures(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		setup      func(*testing.T, string)
	}{
		{"DriverKit only", "no system main", func(t *testing.T, root string) {
			writeStrictDscPrimary(t, filepath.Join(root, "driver"), layoutSelfContained, types.Platform_Driverkit, 1)
		}},
		{"unsupported magic", "unsupported dyld cache magic", func(t *testing.T, root string) {
			writeDscFixture(t, root, "unexpected", "dyld_v2 arm64e")
		}},
		{"truncated header", "read dyld cache header", func(t *testing.T, root string) {
			writeDscFixture(t, root, "unexpected", "dyld_v1arm64ex1\x00\x00")
		}},
		{"orphan", "orphaned or unsupported", func(t *testing.T, root string) {
			writeSyntheticMember(t, filepath.Join(root, "unreferenced"), 2, nil)
		}},
		{"ambiguous image table", "orphaned or unsupported", func(t *testing.T, root string) {
			writeSyntheticMember(t, filepath.Join(root, "unreferenced"), 2, func(h *CacheHeader) { h.ImagesOffset = h.MappingOffset })
		}},
		{"duplicate UUID", "duplicates UUID", func(t *testing.T, root string) {
			writeStrictDscPrimary(t, filepath.Join(root, "first"), layoutSelfContained, types.Platform_macOS, 1)
			writeStrictDscPrimary(t, filepath.Join(root, "second"), layoutSelfContained, types.Platform_macOS, 1)
		}},
		{"missing subcache", "requires missing", func(t *testing.T, root string) {
			writeStrictDscPrimary(t, filepath.Join(root, "main"), layoutOneSubcache, types.Platform_macOS, 1)
		}},
		{"malformed subcache", "failed to parse cache", func(t *testing.T, root string) {
			main := filepath.Join(root, "main")
			writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
			writeSyntheticMember(t, main+".01", 2, declareMissingMapping)
		}},
		{"damaged signature", "failed to read code signature", func(t *testing.T, root string) {
			main := filepath.Join(root, "main")
			writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
			member := signedCacheBytes(t, 2)
			// Keep the superblob header and index; zero the blob they locate.
			clear(member[binary.Size(CacheHeader{})+0x100+20:])
			if err := os.WriteFile(main+".01", member, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"mismatched subcache", "mismatched or duplicate member UUID", func(t *testing.T, root string) {
			main := filepath.Join(root, "main")
			writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
			writeSyntheticMember(t, main+".01", 9, nil)
		}},
		{"member family array", "primary-only cache family metadata", func(t *testing.T, root string) {
			main := filepath.Join(root, "main")
			writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
			writeSyntheticMember(t, main+".01", 2, func(h *CacheHeader) {
				h.SubCacheArrayCount, h.SubCacheArrayOffset = 7, 1
			})
		}},
		{"member symbols UUID", "primary-only cache family metadata", func(t *testing.T, root string) {
			main := filepath.Join(root, "main")
			writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
			writeSyntheticMember(t, main+".01", 2, func(h *CacheHeader) { h.SymbolFileUUID[0] = 3 })
		}},
		{"unreadable subcache", "permission denied", func(t *testing.T, root string) {
			main := filepath.Join(root, "main")
			writeStrictDscPrimary(t, main, layoutOneSubcache, types.Platform_macOS, 1)
			writeSyntheticMember(t, main+".01", 2, nil)
			if err := os.Chmod(main+".01", 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(main+".01", 0o600) })
			if f, err := os.Open(main + ".01"); err == nil {
				_ = f.Close()
				t.Skip("test process can read mode-000 files")
			}
		}},
		{"missing symbols", ".symbols", func(t *testing.T, root string) {
			writeStrictDscPrimary(t, filepath.Join(root, "main"), layoutWithSymbols, types.Platform_macOS, 1)
		}},
		{"unsupported platform", "unsupported platform", func(t *testing.T, root string) {
			writeStrictDscPrimary(t, filepath.Join(root, "main"), layoutSelfContained, types.Platform_Firmware, 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.setup(t, root)
			if _, err := GetDscPathsInMountStrict(root, false, true); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("strict discovery error=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestGetDscPathsInMountMatchesRosettaAOTCaches(t *testing.T) {
	root := t.TempDir()
	paths := []string{
		"System/Library/dyld/aot_shared_cache.0",
		"System/Library/dyld/aot_shared_cache.6",
		"System/Library/dyld/dyld_shared_cache_x86_64",
		"System/Library/dyld/dyld_shared_cache_x86_64.01",
		"System/DriverKit/System/Library/dyld/dyld_shared_cache_x86_64",
		"System/x86Support/System/Library/dyld/dyld_shared_cache_x86_64",
		"System/Library/dyld/aot_shared_cache",
		"System/Library/dyld/aot_shared_cache.foo",
		"System/Library/dyld/aot_shared_cache.0.map",
		"System/Library/Caches/com.apple.dyld/aot_shared_cache.0",
		"usr/lib/aot_shared_cache.0",
	}
	for _, path := range paths {
		writeDscFixture(t, root, path, "")
	}

	tests := []struct {
		name string
		all  bool
		want []string
	}{
		{
			name: "default cache paths",
			want: []string{
				"System/Library/dyld/aot_shared_cache.0",
				"System/Library/dyld/aot_shared_cache.6",
				"System/Library/dyld/dyld_shared_cache_x86_64",
				"System/Library/dyld/dyld_shared_cache_x86_64.01",
			},
		},
		{
			name: "all cache paths",
			all:  true,
			want: []string{
				"System/DriverKit/System/Library/dyld/dyld_shared_cache_x86_64",
				"System/Library/dyld/aot_shared_cache.0",
				"System/Library/dyld/aot_shared_cache.6",
				"System/Library/dyld/dyld_shared_cache_x86_64",
				"System/Library/dyld/dyld_shared_cache_x86_64.01",
				"System/x86Support/System/Library/dyld/dyld_shared_cache_x86_64",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matches, err := GetDscPathsInMount(root, false, test.all)
			if err != nil {
				t.Fatalf("GetDscPathsInMount() failed: %v", err)
			}
			got := make([]string, 0, len(matches))
			for _, match := range matches {
				rel, err := filepath.Rel(root, match)
				if err != nil {
					t.Fatalf("failed to make %q relative: %v", match, err)
				}
				got = append(got, filepath.ToSlash(rel))
			}
			slices.Sort(got)
			slices.Sort(test.want)
			if !slices.Equal(got, test.want) {
				t.Fatalf("GetDscPathsInMount(all=%t) = %v, want %v", test.all, got, test.want)
			}
		})
	}
}

func TestGetDscPathsInMountQuotesRoot(t *testing.T) {
	for _, name := range []string{"plain", "a+b", "(a)", "a(b", "[a]", "a[", "a.b"} {
		root := filepath.Join(t.TempDir(), name)
		want := writeDscFixture(t, root, "System/Library/dyld/dyld_shared_cache_arm64e", "")
		got, err := GetDscPathsInMount(root, false, false)
		if err != nil || !slices.Equal(got, []string{want}) {
			t.Errorf("root %q: paths=%v err=%v, want %s", name, got, err, want)
		}
	}
}

// unreadableFolder makes a folder in root that nobody can read.
func unreadableFolder(t *testing.T, root, name string) {
	t.Helper()
	folder := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(folder), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0); err != nil {
		t.Fatal(err)
	}
}

func TestGetDscPathsInMountUnreadableFolder(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("needs a user that folder permissions apply to")
	}
	for _, tc := range []struct {
		folder string
		want   error // or the cache
	}{
		{"System/DriverKit", os.ErrPermission},
		{"System/Library/Caches", os.ErrPermission},
		{"System/Library/Caches/com.apple.dyld", os.ErrPermission},
		{"System/x86Support/System/Library/dyld", os.ErrPermission},
		{"System/Library/dyld/folder", os.ErrPermission},
		{"System/Library/dyld.other", nil},
		{"System/Library/Templates", nil},
		{"private", nil},
	} {
		root := t.TempDir()
		cache := writeDscFixture(t, root, "System/Library/dyld/dyld_shared_cache_arm64e", "")
		unreadableFolder(t, root, tc.folder)
		var want []string
		if tc.want == nil {
			want = []string{cache}
		}
		got, err := GetDscPathsInMount(root, false, true)
		if !errors.Is(err, tc.want) || !slices.Equal(got, want) {
			t.Errorf("%s: paths=%v err=%v, want %v and %v", tc.folder, got, err, want, tc.want)
		}
	}
}

// cryptexMember returns the only member, which holds contents, of a new archive.
// When corrupt is set, the contents no longer match the member's checksum.
func cryptexMember(t *testing.T, contents string, corrupt bool) *zip.File {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "cryptex-system-arm64e", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(contents)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := archive.Bytes()
	if corrupt {
		data[bytes.Index(data, []byte(contents))] ^= 0xff
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return zr.File[0]
}

// usePatcher makes patching write image, and returns an empty folder that the
// temporary files go to and the number of patches made.
func usePatcher(t *testing.T, image string) (tmp string, patches *int) {
	t.Helper()
	tmp, patches = t.TempDir(), new(int)
	testutil.SetTempDir(t, tmp)
	t.Cleanup(func() { ridiff.RegisterPatcher(nil) })
	ridiff.RegisterPatcher(func(_, _, output string, _ uint32) error {
		*patches++
		return os.WriteFile(output, []byte(image), 0o600)
	})
	return tmp, patches
}

func openFiles(t *testing.T) int {
	t.Helper()
	files, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Skip(err)
	}
	return len(files)
}

func TestDownloadCryptexRejectsCorruptMember(t *testing.T) {
	tmp, patches := usePatcher(t, "image")
	open := openFiles(t)
	dmg, err := downloadAndPatchCryptex(cryptexMember(t, "fake patch", true), "")
	if !errors.Is(err, zip.ErrChecksum) || dmg != "" || *patches != 0 {
		t.Errorf("got %q after %d patches, %v; want %v", dmg, *patches, err, zip.ErrChecksum)
	}
	if left := treeOf(t, tmp); len(left) != 0 {
		t.Errorf("left temporary files %v", left)
	}
	if got := openFiles(t); got > open {
		t.Errorf("%d files are open, want %d", got, open)
	}
}

func TestRemoteCryptexKeepsDMGOnFailure(t *testing.T) {
	const image = "not a disk image"
	tmp, patches := usePatcher(t, image)
	e := remoteCryptexExtraction{info: testMacOSDscInfo(), destPath: t.TempDir()}
	_, err := e.extractMember(cryptexMember(t, "fake patch", false), nil)
	kept := treeOf(t, tmp)
	if err == nil || *patches != 1 || len(kept) != 1 {
		t.Fatalf("got %v after %d patches with files %v; want an error and the DMG",
			err, *patches, kept)
	}
	for name, got := range kept {
		dmg := filepath.Join(tmp, name)
		if got != image || !strings.Contains(err.Error(), dmg) {
			t.Errorf("kept %s with %q and error %q; want %q and its path", dmg, got, err, image)
		}
	}
}

func TestDscArchRegexMatchesAOTCacheFamily(t *testing.T) {
	re := dscArchRegex([]string{"aot"}, false, false)
	tests := []struct {
		path string
		want bool
	}{
		{path: "System/Library/dyld/aot_shared_cache.0", want: true},
		{path: "System/Library/dyld/aot_shared_cache.6", want: true},
		{path: "System/Library/dyld/dyld_shared_cache_x86_64", want: true},
		{path: "System/Library/dyld/dyld_shared_cache_x86_64.01", want: true},
		{path: "System/Library/dyld/dyld_shared_cache_x86_64.atlas", want: true},
		{path: "System/Library/dyld/dyld_shared_cache_x86_64.map", want: true},
		{path: "System/Library/dyld/dyld_shared_cache_arm64e", want: false},
		{path: "System/Library/dyld/aot_shared_cache", want: false},
		{path: "System/Library/dyld/aot_shared_cache.foo", want: false},
		{path: "System/Library/dyld/aot_shared_cache.0.map", want: false},
		{path: "System/Library/Caches/com.apple.dyld/aot_shared_cache.0", want: false},
		{path: "usr/lib/aot_shared_cache.0", want: false},
	}

	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			if got := re.MatchString(test.path); got != test.want {
				t.Fatalf("dscArchRegex(aot).MatchString(%q) = %t, want %t", test.path, got, test.want)
			}
		})
	}
}

func TestExtractFromMountedDscDMGsCombinesSystemAndRosettaPicker(t *testing.T) {
	systemRoot := t.TempDir()
	rosettaRoot := t.TempDir()
	arm64e := writeDscFixture(t, systemRoot, "System/Library/dyld/dyld_shared_cache_arm64e", "arm64e")
	aot := writeDscFixture(t, rosettaRoot, "System/Library/dyld/aot_shared_cache.0", "aot")
	x86 := writeDscFixture(t, rosettaRoot, "System/Library/dyld/dyld_shared_cache_x86_64", "x86")

	dmgs := []mountedDscDMG{
		testMountedDscDMG(SystemOSDscDMG, systemRoot, nil),
		testMountedDscDMG(RosettaOSDscDMG, rosettaRoot, nil),
	}
	var pickerCalls int
	var pickerOptions []string
	selectAOT := func(candidates []dscCandidate) ([]dscCandidate, error) {
		pickerCalls++
		for _, candidate := range candidates {
			pickerOptions = append(pickerOptions, candidate.path)
		}
		return slices.DeleteFunc(candidates, func(candidate dscCandidate) bool {
			return candidate.path != aot
		}), nil
	}

	dest := t.TempDir()
	artifacts, err := extractFromMountedDscDMGs(testMacOSDscInfo(), dmgs, dest, nil, false, false, selectAOT)
	if err != nil {
		t.Fatalf("extractFromMountedDscDMGs() failed: %v", err)
	}
	if pickerCalls != 1 {
		t.Fatalf("combined picker called %d times, want 1", pickerCalls)
	}
	wantOptions := []string{arm64e, aot, x86}
	slices.Sort(pickerOptions)
	slices.Sort(wantOptions)
	if !slices.Equal(pickerOptions, wantOptions) {
		t.Fatalf("combined picker options = %v, want %v", pickerOptions, wantOptions)
	}
	if len(artifacts) != 1 || filepath.Base(artifacts[0]) != "aot_shared_cache.0" {
		t.Fatalf("artifacts = %v, want selected AOT cache", artifacts)
	}
	data, err := os.ReadFile(artifacts[0])
	if err != nil {
		t.Fatalf("failed to read extracted AOT cache: %v", err)
	}
	if string(data) != "aot" {
		t.Fatalf("extracted AOT cache contents = %q, want %q", data, "aot")
	}
}

func TestExtractFromMountedDscDMGsExplicitArchesSkipPicker(t *testing.T) {
	systemRoot := t.TempDir()
	rosettaRoot := t.TempDir()
	writeDscFixture(t, systemRoot, "System/Library/dyld/dyld_shared_cache_arm64e", "arm64e")
	writeDscFixture(t, systemRoot, "System/Library/dyld/dyld_shared_cache_x86_64", "wrong-volume")
	writeDscFixture(t, rosettaRoot, "System/Library/dyld/aot_shared_cache.0", "aot")
	writeDscFixture(t, rosettaRoot, "System/Library/dyld/dyld_shared_cache_x86_64", "x86")
	writeDscFixture(t, rosettaRoot, "System/Library/dyld/dyld_shared_cache_arm64e", "wrong-volume")

	dmgs := []mountedDscDMG{
		testMountedDscDMG(SystemOSDscDMG, systemRoot, []string{"arm64e"}),
		testMountedDscDMG(RosettaOSDscDMG, rosettaRoot, []string{"aot"}),
	}
	unexpectedPicker := func([]dscCandidate) ([]dscCandidate, error) {
		t.Fatal("explicit architecture extraction must not prompt")
		return nil, nil
	}

	artifacts, err := extractFromMountedDscDMGs(
		testMacOSDscInfo(),
		dmgs,
		t.TempDir(),
		[]string{"arm64e", "aot"},
		false,
		false,
		unexpectedPicker,
	)
	if err != nil {
		t.Fatalf("extractFromMountedDscDMGs() failed: %v", err)
	}
	got := make([]string, 0, len(artifacts))
	for _, artifact := range artifacts {
		got = append(got, filepath.Base(artifact))
	}
	slices.Sort(got)
	want := []string{"aot_shared_cache.0", "dyld_shared_cache_arm64e", "dyld_shared_cache_x86_64"}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("explicit architecture artifacts = %v, want %v", got, want)
	}
}

func TestDscCandidatesWithoutTerminal(t *testing.T) {
	oneCache := []dscCandidate{
		{path: "/mnt/sys/dyld_shared_cache_arm64e"},
		{path: "/mnt/sys/dyld_shared_cache_arm64e.01"},
		{path: "/mnt/sys/dyld_shared_cache_arm64e.map"},
	}
	got, err := dscCandidatesWithoutTerminal(oneCache)
	if err != nil {
		t.Fatalf("the files of one cache must need no choice: %v", err)
	}
	if !slices.Equal(got, oneCache) {
		t.Fatalf("one cache = %v, want %v", got, oneCache)
	}

	twoCaches := append(slices.Clone(oneCache),
		dscCandidate{path: "/mnt/rosetta/aot_shared_cache.0"},
		dscCandidate{path: "/mnt/rosetta/aot_shared_cache.1"},
	)
	got, err = dscCandidatesWithoutTerminal(twoCaches)
	if !errors.Is(err, ErrDscSelectionNeeded) {
		t.Fatalf("two caches error = %v, want ErrDscSelectionNeeded", err)
	}
	if got != nil {
		t.Fatalf("two caches = %v, want none", got)
	}
	want := "found dyld_shared_cache_arm64e, aot_shared_cache and"
	if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--dyld-arch") {
		t.Fatalf("error %q does not name each cache once and the flag", err)
	}
}

func writeDscFixture(t *testing.T, root, path, contents string) string {
	t.Helper()
	path = filepath.Join(root, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("failed to create DSC fixture directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("failed to create DSC fixture: %v", err)
	}
	return path
}

func testMountedDscDMG(kind DscDMGKind, root string, arches []string) mountedDscDMG {
	return mountedDscDMG{
		Kind: kind, Arches: arches,
		mount:       utils.DMGMount{MountPoint: root, AlreadyMounted: true},
		mountedRoot: root,
	}
}

func testMacOSDscInfo() *info.Info {
	return &info.Info{
		Plists: &plist.Plists{
			BuildManifest: &plist.BuildManifest{
				SupportedProductTypes: []string{"Mac17,1"},
			},
		},
	}
}

func TestRemoteCryptexFilesArchFiltering(t *testing.T) {
	files := []*zip.File{
		{Name: "cryptex-system-arm64e.xfoo"},
		{Name: "cryptex-system-arm64e.x2.dmg"},
		{Name: "cryptex-system-arm64e_x1"},
		{Name: "cryptex-system-arm64e.x2"},
		{Name: "cryptex-system-arm64e.x12"},
		{Name: "cryptex-system-arm64e.x1"},
		{Name: "cryptex-system-arm64"},
		{Name: "cryptex-system-arm64e"},
		{Name: "cryptex-system-x86_64"},
		{Name: "cryptex-system-x86_64h"},
		{Name: "cryptex-system-arm64_32"},
	}

	tests := []struct {
		name   string
		arches []string
		want   []string
	}{
		{
			// arm64_32 is a supported cryptex family (it is in DscArches), so an
			// unfiltered request must select it. Excluding it meant a watchOS OTA
			// whose only system cryptex is cryptex-system-arm64_32 was skipped
			// unless the caller named the arch explicitly.
			name:   "empty matches supported cryptex families",
			arches: nil,
			want: []string{
				"cryptex-system-arm64",
				"cryptex-system-arm64_32",
				"cryptex-system-arm64e",
				"cryptex-system-arm64e.x1",
				"cryptex-system-arm64e.x12",
				"cryptex-system-arm64e.x2",
				"cryptex-system-x86_64",
				"cryptex-system-x86_64h",
			},
		},
		{
			name:   "arm64 stays exact",
			arches: []string{"arm64"},
			want:   []string{"cryptex-system-arm64"},
		},
		{name: "arm64e stays exact", arches: []string{"arm64e"}, want: []string{"cryptex-system-arm64e"}},
		{name: "x1 stays exact", arches: []string{"arm64e_x1"}, want: []string{"cryptex-system-arm64e.x1"}},
		{name: "x2 stays exact", arches: []string{"arm64e_x2"}, want: []string{"cryptex-system-arm64e.x2"}},
		{name: "x12 stays exact", arches: []string{"arm64e_x12"}, want: []string{"cryptex-system-arm64e.x12"}},
		{
			name:   "x86_64 stays exact",
			arches: []string{"x86_64"},
			want:   []string{"cryptex-system-x86_64"},
		},
		{
			name:   "aot uses x86 cryptex family",
			arches: []string{"aot"},
			want:   []string{"cryptex-system-x86_64", "cryptex-system-x86_64h"},
		},
		{
			name:   "arm64_32 stays exact",
			arches: []string{"arm64_32"},
			want:   []string{"cryptex-system-arm64_32"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matches := RemoteCryptexFiles(files, test.arches)
			if got := zipFileNames(matches); !slices.Equal(got, test.want) {
				t.Fatalf("RemoteCryptexFiles(..., %v) = %v, want %v", test.arches, got, test.want)
			}
		})
	}
}

func TestDscExtractionPlanRoutesRosettaArches(t *testing.T) {
	tests := []struct {
		name            string
		arches          []string
		hasRosettaOS    bool
		requiresRosetta bool
		driverKit       bool
		want            []DscExtractionStep
		wantErr         bool
	}{
		{
			name:            "legacy x86 stays in system os when rosetta os is absent",
			arches:          []string{"x86_64"},
			hasRosettaOS:    false,
			requiresRosetta: false,
			want:            []DscExtractionStep{{Kind: SystemOSDscDMG, Arches: []string{"x86_64"}}},
		},
		{
			name:            "empty arches cover both system and rosetta os",
			arches:          nil,
			hasRosettaOS:    true,
			requiresRosetta: true,
			want: []DscExtractionStep{
				{Kind: SystemOSDscDMG},
				{Kind: RosettaOSDscDMG},
			},
		},
		{
			name:            "driverkit empty arches allow either dmg to be empty",
			arches:          nil,
			hasRosettaOS:    true,
			requiresRosetta: true,
			driverKit:       true,
			want: []DscExtractionStep{
				{Kind: SystemOSDscDMG, AllowEmpty: true},
				{Kind: RosettaOSDscDMG, AllowEmpty: true},
			},
		},
		{
			name:            "empty arches fall back to system os when rosetta os is absent",
			arches:          nil,
			hasRosettaOS:    false,
			requiresRosetta: true,
			want:            []DscExtractionStep{{Kind: SystemOSDscDMG}},
		},
		{
			name:            "rosetta os before it is required keeps legacy system os extraction",
			arches:          []string{"x86_64"},
			hasRosettaOS:    true,
			requiresRosetta: false,
			want:            []DscExtractionStep{{Kind: SystemOSDscDMG, Arches: []string{"x86_64"}}},
		},
		{
			name:            "x86_64 uses rosetta os when available",
			arches:          []string{"x86_64"},
			hasRosettaOS:    true,
			requiresRosetta: true,
			want:            []DscExtractionStep{{Kind: RosettaOSDscDMG, Arches: []string{"x86_64"}}},
		},
		{
			name:            "mixed arches split system and rosetta os",
			arches:          []string{"arm64e", "x86_64"},
			hasRosettaOS:    true,
			requiresRosetta: true,
			want: []DscExtractionStep{
				{Kind: SystemOSDscDMG, Arches: []string{"arm64e"}},
				{Kind: RosettaOSDscDMG, Arches: []string{"x86_64"}},
			},
		},
		{
			name:            "aot follows the rosetta os x86 cache family",
			arches:          []string{"aot"},
			hasRosettaOS:    true,
			requiresRosetta: true,
			want:            []DscExtractionStep{{Kind: RosettaOSDscDMG, Arches: []string{"aot"}}},
		},
		{
			name:            "required rosetta os fails instead of falling back to system os",
			arches:          []string{"x86_64"},
			hasRosettaOS:    false,
			requiresRosetta: true,
			wantErr:         true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := dscExtractionPlan(test.arches, test.hasRosettaOS, test.requiresRosetta, test.driverKit)
			if test.wantErr {
				if err == nil {
					t.Fatalf("dscExtractionPlan(%v, %v, %v, %v) error = nil, want error", test.arches, test.hasRosettaOS, test.requiresRosetta, test.driverKit)
				}
				return
			}
			if err != nil {
				t.Fatalf("dscExtractionPlan(%v, %v, %v, %v) error = %v", test.arches, test.hasRosettaOS, test.requiresRosetta, test.driverKit, err)
			}
			if !equalDscExtractionSteps(got, test.want) {
				t.Fatalf("dscExtractionPlan(%v, %v, %v, %v) = %#v, want %#v", test.arches, test.hasRosettaOS, test.requiresRosetta, test.driverKit, got, test.want)
			}
		})
	}
}

func TestIsDscNotFoundRecognizesWrappedMisses(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "missing dsc",
			err:  fmt.Errorf("%w in DMG: rosetta.dmg", ErrNoDscFound),
			want: true,
		},
		{
			name: "missing arch",
			err:  fmt.Errorf("%w: [x86_64]", ErrNoDscForArch),
			want: true,
		},
		{
			name: "unrelated error",
			err:  errors.New("mount failed"),
			want: false,
		},
		{
			name: "missing cache with cleanup failure",
			err:  errors.Join(ErrNoDscFound, utils.ErrMountCleanup),
			want: true,
		},
		{
			name: "missing architecture with cleanup failure",
			err:  errors.Join(ErrNoDscForArch, utils.ErrMountCleanup),
			want: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsDscNotFound(test.err); got != test.want {
				t.Fatalf("IsDscNotFound(%v) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func zipFileNames(files []*zip.File) []string {
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.Name)
	}
	return names
}

func equalDscExtractionSteps(a, b []DscExtractionStep) bool {
	if len(a) != len(b) {
		return false
	}
	for idx := range a {
		if a[idx].Kind != b[idx].Kind || a[idx].AllowEmpty != b[idx].AllowEmpty || !slices.Equal(a[idx].Arches, b[idx].Arches) {
			return false
		}
	}
	return true
}

// TestRemoteCryptexPatternDefaultCoversArm64_32 pins that the UNFILTERED
// selector accepts every cryptex arch in DscArches that can name a cryptex.
// `arm64e?` cannot match arm64_32, so a watchOS OTA whose only system cryptex
// is cryptex-system-arm64_32 was skipped unless -a arm64_32 was passed.
func TestRemoteCryptexPatternDefaultCoversArm64_32(t *testing.T) {
	re := RemoteCryptexPattern(nil)
	for _, name := range []string{
		"cryptex-system-arm64",
		"cryptex-system-arm64e",
		"cryptex-system-arm64_32",
		"cryptex-system-x86_64",
		"cryptex-system-x86_64h",
	} {
		if !re.MatchString(name) {
			t.Errorf("RemoteCryptexPattern(nil) does not match %q", name)
		}
	}
	for _, name := range []string{"cryptex-app", "cryptex-system-arm64_64", "cryptex-system-"} {
		if re.MatchString(name) {
			t.Errorf("RemoteCryptexPattern(nil) unexpectedly matches %q", name)
		}
	}
	// The explicit form already worked; keep it working.
	if !RemoteCryptexPattern([]string{"arm64_32"}).MatchString("cryptex-system-arm64_32") {
		t.Error("RemoteCryptexPattern([arm64_32]) does not match its own arch")
	}
}

// TestRemoteCryptexCandidatesSweepCoversAllSystemCryptexes pins the remote
// arch search order: cryptexes whose basename suggests a requested cache
// family first (rosetta carries the x86 and AOT families), then -- only when
// sweeping -- the remaining system cryptexes, because the requested caches
// can live in a cryptex named after another architecture.
func TestRemoteCryptexCandidatesSweepCoversAllSystemCryptexes(t *testing.T) {
	files := []*zip.File{
		{Name: "cryptex-system-arm64e"},
		{Name: "cryptex-system-x86_64"},
		{Name: "cryptex-system-rosetta"},
		{Name: "cryptex-app"},
	}

	candidateNames := func(arches []string, sweep bool) []string {
		var names []string
		for _, f := range remoteCryptexCandidates(files, arches, sweep) {
			names = append(names, f.Name)
		}
		return names
	}

	got := candidateNames([]string{"x86_64"}, true)
	want := []string{"cryptex-system-x86_64", "cryptex-system-rosetta", "cryptex-system-arm64e"}
	if !slices.Equal(got, want) {
		t.Fatalf("remoteCryptexCandidates(sweep) = %v, want %v", got, want)
	}

	// Without the sweep only the suggested cryptexes are candidates: cryptex
	// names describe their contents outside the macOS rosetta split.
	got = candidateNames([]string{"x86_64"}, false)
	if want := []string{"cryptex-system-x86_64", "cryptex-system-rosetta"}; !slices.Equal(got, want) {
		t.Fatalf("remoteCryptexCandidates(no sweep) = %v, want %v", got, want)
	}

	// An AOT request ranks rosetta as likely even though no arch pattern
	// names it.
	got = candidateNames([]string{"aot"}, true)
	want = []string{"cryptex-system-x86_64", "cryptex-system-rosetta", "cryptex-system-arm64e"}
	if !slices.Equal(got, want) {
		t.Fatalf("remoteCryptexCandidates(aot sweep) = %v, want %v", got, want)
	}
}
