package ota

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/ota/pbzx"
	"github.com/blacktop/ipsw/pkg/ota/ridiff"
	"github.com/blacktop/ipsw/pkg/ota/types"
)

type archiveMember struct {
	name string
	data []byte
}

func zipMembers(t *testing.T, method uint16, members ...archiveMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m.name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func plistMember(t *testing.T, name string, values map[string]any) archiveMember {
	t.Helper()
	data, err := plist.Marshal(values, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	return archiveMember{name, data}
}

func appleArchive(members []archiveMember) []byte {
	var data []byte
	for _, m := range members {
		fields := binary.LittleEndian.AppendUint16([]byte("TYP1FPATP"), uint16(len(m.name)))
		fields = append(fields, m.name...)
		fields = binary.LittleEndian.AppendUint16(append(fields, "DATA"...), uint16(len(m.data)))
		data = append(data, "AA01"...)
		data = binary.LittleEndian.AppendUint16(data, uint16(6+len(fields)))
		data = append(data, fields...)
		data = append(data, m.data...)
	}
	return data
}

func metadataArchive(t *testing.T, format string, members []archiveMember) *AA {
	t.Helper()
	var data []byte
	switch format {
	case "store":
		data = zipMembers(t, zip.Store, members...)
	case "deflate":
		data = zipMembers(t, zip.Deflate, members...)
	case "pbzx":
		var wrapped []archiveMember
		for _, m := range members {
			header := []byte("pbzx")
			for range 3 {
				header = binary.BigEndian.AppendUint64(header, uint64(len(m.data)))
			}
			wrapped = append(wrapped, archiveMember{m.name, append(header, m.data...)})
		}
		data = zipMembers(t, zip.Store, wrapped...)
	case "aa":
		data = appleArchive(members)
	}
	a, err := NewOTA(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func checkUpdate(t *testing.T, p types.Asset, prerequisite string, splat bool) {
	t.Helper()
	if p.Build != "25G241" || p.OSVersion != "26.7.1" ||
		p.PrerequisiteBuild != prerequisite || p.SplatOnly != splat {
		t.Errorf("outer build=%q OS=%q prerequisite=%q splat=%t",
			p.Build, p.OSVersion, p.PrerequisiteBuild, p.SplatOnly)
	}
}

func checkOTAInfo(t *testing.T, a *AA, prerequisite string, splat, inner bool) {
	t.Helper()
	i, err := a.Info()
	if err != nil {
		t.Fatal(err)
	}
	if i.Plists.Type != "OTA" || i.Plists.OTAInfo == nil {
		t.Fatal("missing outer OTA record")
	}
	checkUpdate(t, i.Plists.MobileAssetProperties, prerequisite, splat)
	asset := i.Plists.AssetDataInfo
	if (asset != nil) != inner {
		t.Errorf("AssetData present = %t, want %t", asset != nil, inner)
	} else if inner && asset.ProductType != "MacPro7,1" {
		t.Errorf("AssetData product = %q, want MacPro7,1", asset.ProductType)
	}
}

func TestOTAInfoMemberNames(t *testing.T) {
	inner := plistMember(t, "AssetData/Info.plist", map[string]any{"ProductType": "MacPro7,1"})
	for _, update := range []struct {
		name, prerequisite string
		splat              bool
	}{
		{"full", "", false},
		{"delta", "25G229", false},
		{"splat", "", true},
	} {
		outer := plistMember(t, "Info.plist", map[string]any{
			"MobileAssetProperties": map[string]any{
				"Build": "25G241", "OSVersion": "26.7.1",
				"PrerequisiteBuild": update.prerequisite, "SplatOnly": update.splat,
			},
		})
		for order, members := range map[string][]archiveMember{
			"outer-only":  {outer},
			"inner-first": {inner, outer},
			"inner-last":  {outer, inner},
		} {
			for _, format := range []string{"store", "deflate", "pbzx", "aa"} {
				t.Run(format+"/"+update.name+"/"+order, func(t *testing.T) {
					a := metadataArchive(t, format, members)
					checkOTAInfo(t, a, update.prerequisite, update.splat, order != "outer-only")
				})
			}
		}
	}
}

func TestOTAInfoBuildManifest(t *testing.T) {
	root := plistMember(t, "Info.plist", map[string]any{"CFBundleName": "OTA"})
	manifest := func(prefix, build string) archiveMember {
		return plistMember(t, prefix+"BuildManifest.plist", map[string]any{
			"ProductBuildVersion": build,
		})
	}
	restore := manifest("AssetData/Restore/", "RESTORE")
	primary := manifest("", "PRIMARY")
	boot := manifest("AssetData/boot/", "PRIMARY")
	for _, tc := range []struct {
		name, want string
		members    []archiveMember
	}{
		{"fallback", "RESTORE", []archiveMember{root, restore}},
		{"root-first", "PRIMARY", []archiveMember{root, primary, restore}},
		{"root-last", "PRIMARY", []archiveMember{root, restore, primary}},
		{"boot-first", "PRIMARY", []archiveMember{root, boot, restore}},
		{"boot-last", "PRIMARY", []archiveMember{root, restore, boot}},
	} {
		for _, format := range []string{"store", "deflate", "pbzx", "aa"} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				a := metadataArchive(t, format, tc.members)
				i, err := a.Info()
				if err != nil {
					t.Fatal(err)
				}
				if i.Plists.BuildManifest == nil {
					t.Fatal("missing BuildManifest")
				}
				if got := i.Plists.BuildManifest.ProductBuildVersion; got != tc.want {
					t.Errorf("manifest build = %q, want %q", got, tc.want)
				}
			})
		}
	}
}

func TestZIPMemberStatName(t *testing.T) {
	for _, data := range []string{"", "a", "regular member"} {
		member := archiveMember{"AssetData/Info.plist", []byte(data)}
		a := metadataArchive(t, "store", []archiveMember{member})
		for _, decompress := range []bool{false, true} {
			f, err := a.Open(member.name, decompress)
			if err != nil {
				t.Fatal(err)
			}
			fi, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if fi.Name() != member.name {
				t.Errorf("data=%q decompress=%t name=%q, want %q",
					data, decompress, fi.Name(), member.name)
			}
		}
	}
}

func TestZIPDeviceTreeStatName(t *testing.T) {
	const want = "DeviceTree.j180dap.im4p"
	const name = "AssetData/boot/Firmware/all_flash/" + want
	for _, format := range []string{"store", "deflate"} {
		for _, data := range []string{"", "regular member"} {
			a := metadataArchive(t, format, []archiveMember{{name, []byte(data)}})
			for _, decompress := range []bool{false, true} {
				f, err := a.Open(name, decompress)
				if err != nil {
					t.Fatal(err)
				}
				fi, err := f.Stat()
				if err := errors.Join(err, f.Close()); err != nil {
					t.Fatal(err)
				}
				if fi.Name() != want {
					t.Errorf("%s data=%q decompress=%t name=%q, want %q",
						format, data, decompress, fi.Name(), want)
				}
			}
		}
	}
}

// TestCopyMatchesFromMountKeepsCopyPhase pins that a copy failure inside a
// mounted cryptex is reported as `copy`, not as the walk's `dsc-discovery`
// default. Callers key retry decisions off the phase and must never have to
// pattern-match the free-form message.
func TestCopyMatchesFromMountKeepsCopyPhase(t *testing.T) {
	mount := t.TempDir()
	dsc := filepath.Join(mount, "System", "Library", "dyld")
	if err := os.MkdirAll(dsc, 0o750); err != nil {
		t.Fatalf("failed to seed mount point: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dsc, "dyld_shared_cache_arm64e"), []byte("dsc"), 0o644); err != nil {
		t.Fatalf("failed to seed mount point: %v", err)
	}
	// A regular file where the output tree needs a directory makes the copy,
	// and only the copy, fail.
	output := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(output, nil, 0o644); err != nil {
		t.Fatalf("failed to seed output: %v", err)
	}

	file := &File{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"}
	_, err := copyMatchesFromMount(file, regexp.MustCompile(`dyld_shared_cache_arm64e$`), mount, output)
	if err == nil {
		t.Fatal("copyMatchesFromMount() error = nil, want a copy failure")
	}

	var pe *PhaseError
	if !errors.As(err, &pe) {
		t.Fatalf("copyMatchesFromMount() error = %v, want a *PhaseError", err)
	}
	if pe.Phase != PhaseCopy {
		t.Errorf("PhaseError.Phase = %q, want %q", pe.Phase, PhaseCopy)
	}
	if pe.Source != "cryptex-system-arm64e" {
		t.Errorf("PhaseError.Source = %q, want %q", pe.Source, "cryptex-system-arm64e")
	}
}

func TestCopyMatchesFromMountCopiesMatches(t *testing.T) {
	mount := t.TempDir()
	dsc := filepath.Join(mount, "System", "Library", "dyld")
	if err := os.MkdirAll(dsc, 0o750); err != nil {
		t.Fatalf("failed to seed mount point: %v", err)
	}
	for _, name := range []string{"dyld_shared_cache_arm64e", "dyld_shared_cache_arm64e.01", "kernelcache"} {
		if err := os.WriteFile(filepath.Join(dsc, name), []byte(name), 0o644); err != nil {
			t.Fatalf("failed to seed mount point: %v", err)
		}
	}
	output := t.TempDir()

	file := &File{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"}
	out, err := copyMatchesFromMount(file, regexp.MustCompile(`dyld_shared_cache_arm64e`), mount, output)
	if err != nil {
		t.Fatalf("copyMatchesFromMount() unexpected error: %v", err)
	}
	want := []string{
		filepath.Join(output, "System/Library/dyld/dyld_shared_cache_arm64e"),
		filepath.Join(output, "System/Library/dyld/dyld_shared_cache_arm64e.01"),
	}
	if !slices.Equal(out, want) {
		t.Fatalf("copied files = %v, want %v", out, want)
	}
	for _, path := range want {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("copied file %q is missing: %v", path, err)
		}
	}
}

// copyCache copies a cache with the given mode from a mounted image to base/out.
func copyCache(t *testing.T, base string, mode os.FileMode) ([]string, error) {
	t.Helper()
	mount := realTempDir(t)
	mustDo(t, os.MkdirAll(filepath.Join(mount, "System/dyld"), 0o750))
	mustDo(t, os.WriteFile(filepath.Join(mount, "System/dyld/cache"), []byte("cache"), mode))
	return copyMatchesFromMount(&File{name: "cryptex-system-arm64e"},
		regexp.MustCompile(`cache$`), mount, filepath.Join(base, "out"))
}

func TestCopyMatchesFromMountParentLinks(t *testing.T) {
	for _, tc := range []struct{ name, link, target, dir string }{
		{"inside", "System", "real", "out/real/dyld"},
		{"inside below", "System/dyld", "../real", "out/real"},
		{"outside", "System", "../outside", ""},
		{"outside below", "System/dyld", "../../outside", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := linkFixture(t)
			link := filepath.Join(base, "out", tc.link)
			mustDo(t, os.MkdirAll(filepath.Join(base, "out/real"), 0o750))
			mustDo(t, os.MkdirAll(filepath.Dir(link), 0o750))
			mustDo(t, os.Symlink(tc.target, link))

			copied, err := copyCache(t, base, 0o644)
			checkTree(t, filepath.Join(base, "outside"), "kept")
			if tc.dir != "" {
				mustDo(t, err)
				checkBytes(t, filepath.Join(base, tc.dir, "cache"), []byte("cache"))
				return
			}
			var pe *PhaseError
			if len(copied) != 0 || !errors.As(err, &pe) || pe.Phase != PhaseCopy {
				t.Fatalf("copyMatchesFromMount() = %v, %v, want a copy failure", copied, err)
			}
		})
	}
}

func TestCopyMatchesFromMountReplacesLink(t *testing.T) {
	for name, target := range map[string]string{
		"outside": "../../../outside/kept",
		"missing": "../../../outside/new",
		"inside":  "../../carrier",
	} {
		t.Run(name, func(t *testing.T) {
			base := linkFixture(t)
			dst := filepath.Join(base, "out/System/dyld/cache")
			mustDo(t, os.MkdirAll(filepath.Dir(dst), 0o750))
			mustDo(t, os.Symlink(target, dst))

			copied, err := copyCache(t, base, 0o644)
			mustDo(t, err)
			if !slices.Equal(copied, []string{dst}) {
				t.Errorf("copied %v, want %s", copied, dst)
			}
			info, err := os.Lstat(dst)
			mustDo(t, err)
			if !info.Mode().IsRegular() {
				t.Errorf("%s has mode %v, want a regular file", dst, info.Mode())
			}
			checkBytes(t, dst, []byte("cache"))
			checkTree(t, filepath.Join(base, "outside"), "kept")
			checkBytes(t, filepath.Join(base, "outside/kept"), []byte("outside/kept"))
			checkBytes(t, filepath.Join(base, "out/carrier"), []byte("out/carrier"))
		})
	}
}

func TestCopyMatchesFromMountKeepsLinkOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read the cache")
	}
	base := linkFixture(t)
	dst := filepath.Join(base, "out/System/dyld/cache")
	mustDo(t, os.MkdirAll(filepath.Dir(dst), 0o750))
	mustDo(t, os.Symlink("../../carrier", dst))

	copied, err := copyCache(t, base, 0)
	var pe *PhaseError
	if len(copied) != 0 || !errors.As(err, &pe) || pe.Phase != PhaseCopy {
		t.Fatalf("copyMatchesFromMount() = %v, %v, want a copy failure", copied, err)
	}
	checkBytes(t, dst, []byte("out/carrier"))
	checkTree(t, filepath.Dir(dst), "cache")
}

func TestExtractFromDscCryptexFilesIncludesRosettaAndContinuesAfterFailure(t *testing.T) {
	files := []*File{
		{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-x86_64h"},
		{name: "AssetData/payloadv2/image_patches/cryptex-app"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta.dmg"},
		{name: "AssetData/payloadv2/image_patches/prefix-cryptex-system-rosetta"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta-extra"},
	}

	var called []string
	out, err := extractFromDscCryptexFiles(files, func(file *File) ([]string, error) {
		called = append(called, file.Base())
		switch file.Base() {
		case "cryptex-system-arm64e":
			return nil, errors.New("hdiutil attach: Device not configured")
		case "cryptex-system-rosetta":
			return []string{
				"System/Library/dyld/aot_shared_cache.0",
				"System/Library/dyld/dyld_shared_cache_x86_64",
			}, nil
		case "cryptex-system-x86_64h":
			return []string{"System/Library/dyld/dyld_shared_cache_x86_64h"}, nil
		default:
			t.Fatalf("unexpected cryptex extraction attempt for %q", file.Name())
			return nil, nil
		}
	})

	wantCalled := []string{
		"cryptex-system-arm64e",
		"cryptex-system-rosetta",
		"cryptex-system-x86_64h",
	}
	if !slices.Equal(called, wantCalled) {
		t.Fatalf("extract calls = %v, want %v", called, wantCalled)
	}
	wantOut := []ExtractedFile{
		{Path: "System/Library/dyld/aot_shared_cache.0", Source: "cryptex-system-rosetta"},
		{Path: "System/Library/dyld/dyld_shared_cache_x86_64", Source: "cryptex-system-rosetta"},
		{Path: "System/Library/dyld/dyld_shared_cache_x86_64h", Source: "cryptex-system-x86_64h"},
	}
	if !slices.Equal(out, wantOut) {
		t.Fatalf("extracted files = %v, want %v", out, wantOut)
	}
	if err == nil {
		t.Fatal("extractFromDscCryptexFiles() error = nil, want arm64e extraction error")
	}
	for _, want := range []string{"cryptex-system-arm64e", "Device not configured"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("extractFromDscCryptexFiles() error = %q, want substring %q", err, want)
		}
	}
}

func TestExtractFromDscCryptexFilesReturnsNilErrorWhenAllCryptexesSucceed(t *testing.T) {
	files := []*File{
		{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta"},
	}

	out, err := extractFromDscCryptexFiles(files, func(file *File) ([]string, error) {
		return []string{file.Base()}, nil
	})
	if err != nil {
		t.Fatalf("extractFromDscCryptexFiles() unexpected error: %v", err)
	}
	want := []ExtractedFile{
		{Path: "cryptex-system-arm64", Source: "cryptex-system-arm64"},
		{Path: "cryptex-system-rosetta", Source: "cryptex-system-rosetta"},
	}
	if !slices.Equal(out, want) {
		t.Fatalf("extracted files = %v, want %v", out, want)
	}
}

// cryptexFiles builds OTA member fixtures for the given cryptex basenames.
func cryptexFiles(bases ...string) []*File {
	files := make([]*File, 0, len(bases))
	for _, base := range bases {
		files = append(files, &File{name: "AssetData/payloadv2/image_patches/" + base})
	}
	return files
}

// TestExtractFromDscCryptexFilesForArchesFindsArchInDifferentlyNamedCryptex
// pins the content-based search: the requested cache family can live in a
// cryptex named after another architecture, so a basename miss in the likely
// candidate sweeps the rest instead of giving up.
func TestExtractFromDscCryptexFilesForArchesFindsArchInDifferentlyNamedCryptex(t *testing.T) {
	files := cryptexFiles("cryptex-system-arm64e", "cryptex-system-x86_64")
	var called []string
	out, err := extractFromDscCryptexFilesForArches(files, []string{"x86_64"},
		func(file *File) ([]string, error) {
			called = append(called, file.Base())
			if file.Base() == "cryptex-system-arm64e" {
				return []string{"out/System/Library/dyld/dyld_shared_cache_x86_64"}, nil
			}
			return nil, nil
		})
	if err != nil {
		t.Fatalf("extractFromDscCryptexFilesForArches() unexpected error: %v", err)
	}
	// The basename-matching cryptex is staged first; the sweep finds the
	// caches in the differently named one.
	wantCalled := []string{"cryptex-system-x86_64", "cryptex-system-arm64e"}
	if !slices.Equal(called, wantCalled) {
		t.Fatalf("extracted cryptexes = %v, want %v", called, wantCalled)
	}
	want := []ExtractedFile{{
		Path:   "out/System/Library/dyld/dyld_shared_cache_x86_64",
		Source: "cryptex-system-arm64e",
	}}
	if !slices.Equal(out, want) {
		t.Fatalf("output = %+v, want %+v", out, want)
	}
}

// TestExtractFromDscCryptexFilesForArchesStopsAfterLikelyCryptexSatisfies pins
// the fast path: when the basename-matching cryptex delivers the requested
// primary cache, no other cryptex is staged or mounted.
func TestExtractFromDscCryptexFilesForArchesStopsAfterLikelyCryptexSatisfies(t *testing.T) {
	files := cryptexFiles("cryptex-system-arm64", "cryptex-system-arm64e", "cryptex-system-rosetta")
	var called []string
	_, err := extractFromDscCryptexFilesForArches(files, []string{"arm64e"},
		func(file *File) ([]string, error) {
			called = append(called, file.Base())
			return []string{"out/System/Library/dyld/dyld_shared_cache_arm64e"}, nil
		})
	if err != nil {
		t.Fatalf("extractFromDscCryptexFilesForArches() unexpected error: %v", err)
	}
	if want := []string{"cryptex-system-arm64e"}; !slices.Equal(called, want) {
		t.Fatalf("extracted cryptexes = %v, want only the basename match", called)
	}
}

// TestExtractFromDscCryptexFilesForArchesCreditsFilesExtractedBeforeFailure
// pins that a copied primary cache satisfies its architecture even when the
// same cryptex also reports an error (an unmount flake, a walk warning): the
// file is on disk, so staging further cryptexes would only overwrite it.
func TestExtractFromDscCryptexFilesForArchesCreditsFilesExtractedBeforeFailure(t *testing.T) {
	files := cryptexFiles("cryptex-system-arm64e", "cryptex-system-x86_64")
	var called []string
	out, err := extractFromDscCryptexFilesForArches(files, []string{"x86_64"},
		func(file *File) ([]string, error) {
			called = append(called, file.Base())
			return []string{"out/System/Library/dyld/dyld_shared_cache_x86_64"},
				&PhaseError{Phase: PhaseCleanup, Source: file.Base(),
					Err: errors.New("hdiutil: detach failed - Resource busy")}
		})
	if err == nil {
		t.Fatal("extractFromDscCryptexFilesForArches() error = nil, want the cleanup failure preserved")
	}
	if want := []string{"cryptex-system-x86_64"}; !slices.Equal(called, want) {
		t.Fatalf("extracted cryptexes = %v, want the search stopped after the primary landed", called)
	}
	if len(out) != 1 {
		t.Fatalf("output = %+v, want the one extracted cache", out)
	}
}

// TestExtractFromDscCryptexFilesForArchesContinuesPastFailureWhileArchMissing
// pins that a cryptex failing with nothing extracted does not end the search:
// the requested cache family may still live in a later candidate.
func TestExtractFromDscCryptexFilesForArchesContinuesPastFailureWhileArchMissing(t *testing.T) {
	files := cryptexFiles("cryptex-system-arm64e", "cryptex-system-x86_64")
	var called []string
	out, err := extractFromDscCryptexFilesForArches(files, []string{"x86_64"},
		func(file *File) ([]string, error) {
			called = append(called, file.Base())
			if file.Base() == "cryptex-system-x86_64" {
				return nil, errors.New("hdiutil attach: Device not configured")
			}
			return []string{"out/System/Library/dyld/dyld_shared_cache_x86_64"}, nil
		})
	if err == nil {
		t.Fatal("extractFromDscCryptexFilesForArches() error = nil, want the mount failure preserved")
	}
	wantCalled := []string{"cryptex-system-x86_64", "cryptex-system-arm64e"}
	if !slices.Equal(called, wantCalled) {
		t.Fatalf("extracted cryptexes = %v, want %v", called, wantCalled)
	}
	if len(out) != 1 {
		t.Fatalf("output = %+v, want the cache from the later cryptex", out)
	}
}

func TestExtractFromDscCryptexFilesForArchesSearchesEveryCandidateWhenAbsent(t *testing.T) {
	files := []*File{
		{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64_32"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-x86_64"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-x86_64h"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta"},
		{name: "AssetData/payloadv2/image_patches/cryptex-app"},
	}
	var called []string
	out, err := extractFromDscCryptexFilesForArches(files, []string{"x86_64"},
		func(file *File) ([]string, error) {
			called = append(called, file.Base())
			return nil, nil
		})
	if err != nil {
		t.Fatalf("extractFromDscCryptexFilesForArches() unexpected error: %v", err)
	}
	// Basename matches (x86_64 itself and rosetta, which carries x86 caches)
	// are staged first; the sweep then covers every other system cryptex.
	want := []string{
		"cryptex-system-x86_64",
		"cryptex-system-rosetta",
		"cryptex-system-arm64",
		"cryptex-system-arm64e",
		"cryptex-system-arm64_32",
		"cryptex-system-x86_64h",
	}
	if !slices.Equal(called, want) {
		t.Fatalf("extracted cryptexes = %v, want exhaustive search of %v", called, want)
	}
	if out != nil {
		t.Fatalf("output = %+v, want nil", out)
	}
}

func TestDSCFileArch(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		wantArch    string
		wantPrimary bool
	}{
		{name: "primary arm64", path: "out/System/Library/dyld/dyld_shared_cache_arm64",
			wantArch: "arm64", wantPrimary: true},
		{name: "primary arm64e", path: "out/System/Library/dyld/dyld_shared_cache_arm64e",
			wantArch: "arm64e", wantPrimary: true},
		{name: "primary arm64_32", path: "out/System/Library/dyld/dyld_shared_cache_arm64_32",
			wantArch: "arm64_32", wantPrimary: true},
		{name: "subcache", path: "out/System/Library/dyld/dyld_shared_cache_x86_64.06",
			wantArch: "x86_64"},
		{name: "symbols sidecar", path: "out/System/Library/dyld/dyld_shared_cache_arm64e.symbols",
			wantArch: "arm64e"},
		{name: "dylddata sidecar", path: "out/System/Library/dyld/dyld_shared_cache_arm64e.dylddata",
			wantArch: "arm64e"},
		{name: "aot primary", path: "out/System/Library/dyld/aot_shared_cache.0",
			wantArch: "aot", wantPrimary: true},
		{name: "aot sidecar", path: "out/System/Library/dyld/aot_shared_cache.0.map",
			wantArch: "aot"},
		{name: "not a cache", path: "out/System/Library/Caches/kernelcache"},
		{name: "bare prefix", path: "out/System/Library/dyld/dyld_shared_cache_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arch, primary := DSCFileArch(tt.path)
			if arch != tt.wantArch || primary != tt.wantPrimary {
				t.Fatalf("DSCFileArch(%q) = (%q, %t), want (%q, %t)",
					tt.path, arch, primary, tt.wantArch, tt.wantPrimary)
			}
		})
	}
}

func TestExtractFromDscCryptexFilesTagsSource(t *testing.T) {
	files := []*File{{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta"}}

	out, err := extractFromDscCryptexFiles(files, func(file *File) ([]string, error) {
		return []string{
			"out/System/Library/dyld/aot_shared_cache.0",
			"out/System/Library/dyld/dyld_shared_cache_x86_64",
		}, nil
	})
	if err != nil {
		t.Fatalf("extractFromDscCryptexFiles() unexpected error: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("extracted files = %v, want 2 entries", out)
	}
	for _, got := range out {
		if got.Source != "cryptex-system-rosetta" {
			t.Errorf("ExtractedFile(%q).Source = %q, want %q", got.Path, got.Source, "cryptex-system-rosetta")
		}
	}
}

func TestExtractFromDscCryptexFilesKeepsFilesFromPartiallyFailingCryptex(t *testing.T) {
	files := []*File{{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"}}

	out, err := extractFromDscCryptexFiles(files, func(file *File) ([]string, error) {
		return []string{"out/System/Library/dyld/dyld_shared_cache_arm64e"},
			errors.New("failed to unmount")
	})
	if err == nil {
		t.Fatal("extractFromDscCryptexFiles() error = nil, want unmount error")
	}
	want := []ExtractedFile{{
		Path:   "out/System/Library/dyld/dyld_shared_cache_arm64e",
		Source: "cryptex-system-arm64e",
	}}
	if !slices.Equal(out, want) {
		t.Fatalf("extracted files = %v, want %v", out, want)
	}
}

func TestExtractFromDscCryptexFilesAttributesPhase(t *testing.T) {
	files := []*File{{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"}}

	_, err := extractFromDscCryptexFiles(files, func(file *File) ([]string, error) {
		return nil, &PhaseError{
			Phase:  PhaseMount,
			Source: file.Base(),
			Err:    errors.New("hdiutil: attach failed - Resource busy"),
		}
	})
	if err == nil {
		t.Fatal("extractFromDscCryptexFiles() error = nil, want mount error")
	}
	var pe *PhaseError
	if !errors.As(err, &pe) {
		t.Fatalf("extractFromDscCryptexFiles() error = %v, want *PhaseError", err)
	}
	if pe.Phase != PhaseMount {
		t.Errorf("PhaseError.Phase = %q, want %q", pe.Phase, PhaseMount)
	}
	if pe.Source != "cryptex-system-arm64e" {
		t.Errorf("PhaseError.Source = %q, want %q", pe.Source, "cryptex-system-arm64e")
	}
}

func TestPhaseErrorUnwrapPreservesCryptexNotFound(t *testing.T) {
	err := &PhaseError{
		Phase:  PhaseCryptexDiscovery,
		Source: "cryptex-app",
		Err:    fmt.Errorf("%w: 'app'", ErrCryptexNotFound),
	}
	if !errors.Is(err, ErrCryptexNotFound) {
		t.Fatalf("errors.Is(%v, ErrCryptexNotFound) = false, want true", err)
	}
	if want := "cryptex-app: cryptex-discovery: cryptex not found: 'app'"; err.Error() != want {
		t.Fatalf("PhaseError.Error() = %q, want %q", err.Error(), want)
	}
}

func TestWrapPhaseLeavesClassifiedErrorsAlone(t *testing.T) {
	if got := wrapPhase(PhaseCopy, "x", nil); got != nil {
		t.Fatalf("wrapPhase(_, _, nil) = %v, want nil", got)
	}

	inner := &PhaseError{Phase: PhaseMount, Source: "cryptex-system-arm64e", Err: errors.New("boom")}
	if got := wrapPhase(PhaseCryptexDiscovery, "other", inner); got != error(inner) {
		t.Fatalf("wrapPhase() = %v, want the original classified error", got)
	}

	plain := errors.New("boom")
	got := wrapPhase(PhaseCryptexDiscovery, "cryptex-system-arm64e", plain)
	var pe *PhaseError
	if !errors.As(got, &pe) {
		t.Fatalf("wrapPhase() = %v, want *PhaseError", got)
	}
	if pe.Phase != PhaseCryptexDiscovery || pe.Source != "cryptex-system-arm64e" {
		t.Fatalf("wrapPhase() = %+v, want phase=%q source=%q", pe, PhaseCryptexDiscovery, "cryptex-system-arm64e")
	}
	if !errors.Is(got, plain) {
		t.Fatal("wrapPhase() lost the wrapped error")
	}
}

// TestPhaseErrorErrorOmitsPhaseWithoutSource pins that an unattributable
// failure renders exactly as its cause, so human output gains no noise from
// the machine-readable phase tag.
func TestPhaseErrorErrorOmitsPhaseWithoutSource(t *testing.T) {
	err := &PhaseError{Phase: PhaseAEADecrypt, Err: errors.New("failed to decrypt AEA: no key found")}
	if want := "failed to decrypt AEA: no key found"; err.Error() != want {
		t.Fatalf("PhaseError.Error() = %q, want %q", err.Error(), want)
	}
}

// TestGetPayloadFilesRejectsMalformedRangeWithoutPanicking pins that a bad
// payloadRange is returned as a phase-attributed error. It reaches
// regexp.MustCompile otherwise, which panics on user-supplied --range input.
func TestGetPayloadFilesRejectsMalformedRangeWithoutPanicking(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("GetPayloadFiles panicked on a malformed range: %v", p)
		}
	}()

	r := &Reader{}
	err := r.GetPayloadFiles(".*", "[", t.TempDir())
	if err == nil {
		t.Fatal("GetPayloadFiles(malformed range) = nil, want an error")
	}

	var pe *PhaseError
	if !errors.As(err, &pe) {
		t.Fatalf("error %v is not a *PhaseError, so callers cannot classify it", err)
	}
	if pe.Phase != PhasePayloadExtract {
		t.Errorf("phase = %q, want %q", pe.Phase, PhasePayloadExtract)
	}
}

// TestExtractFromCryptexesKeepsPartialPathsOnError pins the load-bearing half
// of the restored []string API. ExtractFromCryptexes is
// extractedPaths(ExtractFromCryptexesWithSources(...)), so a cryptex that fails
// after another already wrote caches to disk must still hand those paths back
// to the caller; an `if err != nil { return nil, err }` wrapper would silently
// discard files that exist and are valid.
func TestExtractFromCryptexesKeepsPartialPathsOnError(t *testing.T) {
	files := []*File{
		{name: "AssetData/payloadv2/image_patches/cryptex-system-rosetta"},
		{name: "AssetData/payloadv2/image_patches/cryptex-system-arm64e"},
	}
	// One cryptex materializes caches and the next one fails: exactly the pair
	// ExtractFromCryptexesWithSources hands the wrapper.
	out, err := extractFromDscCryptexFiles(files, func(file *File) ([]string, error) {
		if file.Base() == "cryptex-system-arm64e" {
			return nil, errors.New("hdiutil: attach failed - Resource busy")
		}
		return []string{
			"out/24G720__MacOS/System/Library/dyld/dyld_shared_cache_x86_64",
			"out/24G720__MacOS/System/Library/dyld/aot_shared_cache.0",
		}, nil
	})
	if err == nil {
		t.Fatal("extractFromDscCryptexFiles() error = nil, want the arm64e mount failure")
	}

	paths, gotErr := extractedPaths(out, err)
	if gotErr == nil {
		t.Fatal("extractedPaths() error = nil, want the mount failure preserved")
	}
	want := []string{
		"out/24G720__MacOS/System/Library/dyld/dyld_shared_cache_x86_64",
		"out/24G720__MacOS/System/Library/dyld/aot_shared_cache.0",
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("paths = %v, want %v returned alongside the error", paths, want)
	}
}

// TestExtractedPathsReturnsNilForEmptyResults pins that an empty result stays a
// nil slice, as it was before the wrapper existed, so a downstream `== nil`
// check keeps working.
func TestExtractedPathsReturnsNilForEmptyResults(t *testing.T) {
	boom := errors.New("boom")
	if paths, err := extractedPaths(nil, boom); paths != nil || !errors.Is(err, boom) {
		t.Errorf("extractedPaths(nil, boom) = (%v, %v), want (nil, boom)", paths, err)
	}
	if paths, err := extractedPaths(nil, nil); paths != nil || err != nil {
		t.Errorf("extractedPaths(nil, nil) = (%v, %v), want (nil, nil)", paths, err)
	}
}

// TestExtractFromCryptexesPreservesErrNoDscInCryptexes pins that neither
// exported variant flattens the sentinel. The --dyld report keys "this source
// does not apply" off errors.Is, so a delta OTA would otherwise be recorded as
// a hard failure and mark every report incomplete.
func TestExtractFromCryptexesPreservesErrNoDscInCryptexes(t *testing.T) {
	output := t.TempDir()

	// An OTA carrying no cryptex members at all.
	paths, err := (&Reader{}).ExtractFromCryptexes(`dyld_shared_cache_`, output)
	if !errors.Is(err, ErrNoDscInCryptexes) {
		t.Fatalf("ExtractFromCryptexes() error = %v, want ErrNoDscInCryptexes", err)
	}
	if paths != nil {
		t.Errorf("ExtractFromCryptexes() paths = %v, want nil", paths)
	}

	files, err := (&Reader{}).ExtractFromCryptexesWithSources(`dyld_shared_cache_`, output)
	if !errors.Is(err, ErrNoDscInCryptexes) {
		t.Fatalf("ExtractFromCryptexesWithSources() error = %v, want ErrNoDscInCryptexes", err)
	}
	if files != nil {
		t.Errorf("ExtractFromCryptexesWithSources() files = %v, want nil", files)
	}
}

// newUnreadablePayloadReader returns a Reader holding one payloadv2 member that
// Reader.Open rejects. The leading slash fails fs.ValidPath before Open reaches
// the archive entry, which is what makes a per-member failure reachable without
// a real OTA.
func newUnreadablePayloadReader(t *testing.T) *Reader {
	t.Helper()
	r := &Reader{}
	r.initFileList() // consume the sync.Once so the seeded list survives
	r.fileList = []*File{{name: "/AssetData/payloadv2/payload.001"}}
	return r
}

// TestGetPayloadFilesMatchesNilCallbackVariant pins that the restored 3-arg
// method is a pure delegation rather than a second implementation that can
// drift from the callback variant.
func TestGetPayloadFilesMatchesNilCallbackVariant(t *testing.T) {
	t.Run("per-member failure", func(t *testing.T) {
		plain := newUnreadablePayloadReader(t).GetPayloadFiles(".*", "", t.TempDir())
		withCallback := newUnreadablePayloadReader(t).
			GetPayloadFilesWithCallback(".*", "", t.TempDir(), nil)
		if plain == nil || withCallback == nil {
			t.Fatalf("errors = (%v, %v), want both non-nil", plain, withCallback)
		}
		if plain.Error() != withCallback.Error() {
			t.Fatalf("GetPayloadFiles() = %q, GetPayloadFilesWithCallback(nil) = %q, want identical",
				plain, withCallback)
		}
		var pe *PhaseError
		if !errors.As(plain, &pe) {
			t.Fatalf("error %v is not a *PhaseError, so callers cannot classify it", plain)
		}
		if pe.Phase != PhasePayloadExtract || pe.Source != "payload.001" {
			t.Errorf("error attributed to %q/%q, want %q/%q", pe.Source, pe.Phase, "payload.001", PhasePayloadExtract)
		}
	})

	t.Run("no matching members", func(t *testing.T) {
		if err := (&Reader{}).GetPayloadFiles(".*", "", t.TempDir()); err != nil {
			t.Errorf("GetPayloadFiles() = %v, want nil", err)
		}
		if err := (&Reader{}).GetPayloadFilesWithCallback(".*", "", t.TempDir(), nil); err != nil {
			t.Errorf("GetPayloadFilesWithCallback(nil) = %v, want nil", err)
		}
	})

	t.Run("malformed range", func(t *testing.T) {
		plain := (&Reader{}).GetPayloadFiles(".*", "[", t.TempDir())
		withCallback := (&Reader{}).GetPayloadFilesWithCallback(".*", "[", t.TempDir(), nil)
		if plain == nil || withCallback == nil {
			t.Fatalf("errors = (%v, %v), want both non-nil", plain, withCallback)
		}
		if plain.Error() != withCallback.Error() {
			t.Fatalf("GetPayloadFiles() = %q, GetPayloadFilesWithCallback(nil) = %q, want identical",
				plain, withCallback)
		}
	})
}

// TestAAExtractPatternPropagatesNonZeroExit pins that a failing `aa` is an
// error. It exits 0 when the regex simply matches nothing, so suppressing
// non-zero status would let a failed payload member vanish from the report
// while `complete` still claimed success.
func TestAAExtractPatternPropagatesNonZeroExit(t *testing.T) {
	if _, err := exec.LookPath("aa"); err != nil {
		t.Skip("aa not available")
	}
	out := t.TempDir()

	// A non-archive stream makes aa exit non-zero.
	if err := aaExtractPattern(strings.NewReader("definitely not an apple archive"), ".*", out); err == nil {
		t.Fatal("aaExtractPattern(non-archive) = nil, want an error")
	}

	// An invalid regex also exits non-zero.
	if err := aaExtractPattern(strings.NewReader("x"), "[", out); err == nil {
		t.Fatal("aaExtractPattern(invalid regex) = nil, want an error")
	}
}

// TestCopyMatchesFromMountReportsWalkErrors pins that an unreadable subtree is
// reported rather than silently skipped: an untraversed directory is not proof
// that it held no caches, so it must not leave the report claiming complete.
func TestCopyMatchesFromMountReportsWalkErrors(t *testing.T) {
	root := t.TempDir()
	readable := filepath.Join(root, "System", "Library", "dyld")
	if err := os.MkdirAll(readable, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(readable, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(cache, []byte("cache"), 0o644); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(root, "blocked")
	if err := os.MkdirAll(filepath.Join(blocked, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o755) })
	if os.Geteuid() == 0 {
		t.Skip("running as root defeats the unreadable-directory setup")
	}

	out, err := copyMatchesFromMount(
		&File{name: "cryptex-system-arm64e"},
		regexp.MustCompile(`dyld_shared_cache_`),
		root,
		t.TempDir(),
	)

	if len(out) != 1 {
		t.Errorf("copied %v, want the one readable cache retained alongside the error", out)
	}
	if err == nil {
		t.Fatal("err = nil, want the unreadable subtree reported")
	}
	var pe *PhaseError
	if !errors.As(err, &pe) {
		t.Fatalf("error %v is not a *PhaseError, so it cannot be classified in the report", err)
	}
	if pe.Source != "cryptex-system-arm64e" {
		t.Errorf("source = %q, want the cryptex member", pe.Source)
	}
}

// TestJoinRemoveTempDirReportsFailure pins that a temp dir which cannot be
// removed becomes a PhaseCleanup error even when extraction itself succeeded.
// Without this, a run can materialize every file, leak its temp dir, and still
// report complete.
func TestJoinRemoveTempDirReportsFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can unlink from a read-only directory")
	}
	parent := t.TempDir()
	victim := filepath.Join(parent, "leaked")
	if err := os.MkdirAll(filepath.Join(victim, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Removal needs write permission on the PARENT to unlink the entry.
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

	t.Run("surfaces on an otherwise successful run", func(t *testing.T) {
		err := joinRemoveTempDir(nil, "payload.004", victim)
		if err == nil {
			t.Fatal("joinRemoveTempDir(nil, ...) = nil, want the leak reported")
		}
		var pe *PhaseError
		if !errors.As(err, &pe) {
			t.Fatalf("error %v is not a *PhaseError", err)
		}
		if pe.Phase != PhaseCleanup {
			t.Errorf("phase = %q, want %q", pe.Phase, PhaseCleanup)
		}
		if pe.Source != "payload.004" {
			t.Errorf("source = %q, want the OTA member", pe.Source)
		}
	})

	t.Run("does not discard the original error", func(t *testing.T) {
		orig := errors.New("extraction already failed")
		err := joinRemoveTempDir(orig, "", victim)
		if !errors.Is(err, orig) {
			t.Errorf("cleanup failure swallowed the original error %v", orig)
		}
	})

	t.Run("passes err through untouched on success", func(t *testing.T) {
		if err := joinRemoveTempDir(nil, "", t.TempDir()); err != nil {
			t.Errorf("joinRemoveTempDir(removable dir) = %v, want nil", err)
		}
	})

	// ExtractFromCryptexesWithSources returns ErrNoDscInCryptexes through the
	// same deferred joinRemoveTempDir, so the sentinel and a real cleanup
	// failure reach the caller inside ONE joined error. A caller that treats
	// errors.Is(err, ErrNoDscInCryptexes) as "nothing to report" would discard
	// the leak, so the join must stay inspectable leaf by leaf.
	t.Run("keeps the no-dsc sentinel and the leak distinguishable", func(t *testing.T) {
		err := joinRemoveTempDir(ErrNoDscInCryptexes, "", victim)
		if !errors.Is(err, ErrNoDscInCryptexes) {
			t.Errorf("error %v lost the ErrNoDscInCryptexes sentinel", err)
		}
		var pe *PhaseError
		if !errors.As(err, &pe) || pe.Phase != PhaseCleanup {
			t.Fatalf("error %v does not carry a %q PhaseError", err, PhaseCleanup)
		}
		joined, ok := err.(interface{ Unwrap() []error })
		if !ok {
			t.Fatalf("error %v is not a join; callers cannot filter the sentinel leaf out of it", err)
		}
		if n := len(joined.Unwrap()); n != 2 {
			t.Errorf("join holds %d leaves, want the sentinel and the cleanup failure", n)
		}
	})
}

// TestWrapPhaseClassifiesEachLeafOfAJoin pins that a join is attributed leaf by
// leaf. Classifying the join as a whole let one already-classified branch
// (typically a cleanup failure) shield its siblings, so the PRIMARY failure
// reached the report with no phase or source of its own.
func TestWrapPhaseClassifiesEachLeafOfAJoin(t *testing.T) {
	primary := errors.New("aa extract failed: exit status 1")
	cleanup := &PhaseError{Phase: PhaseCleanup, Source: "payload.001", Err: errors.New("device busy")}

	got := wrapPhase(PhasePayloadExtract, "payload.001", errors.Join(primary, cleanup))

	joined, ok := got.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("wrapPhase() = %T, want a joined error", got)
	}
	leaves := joined.Unwrap()
	if len(leaves) != 2 {
		t.Fatalf("got %d leaves, want 2", len(leaves))
	}

	var primaryPE *PhaseError
	if !errors.As(leaves[0], &primaryPE) {
		t.Fatalf("primary leaf %v was not classified", leaves[0])
	}
	if primaryPE.Phase != PhasePayloadExtract || primaryPE.Source != "payload.001" {
		t.Errorf("primary leaf = {%q %q}, want {payload-extract payload.001}", primaryPE.Phase, primaryPE.Source)
	}

	// The pre-classified cleanup leaf keeps its own attribution.
	var cleanupPE *PhaseError
	if !errors.As(leaves[1], &cleanupPE) || cleanupPE.Phase != PhaseCleanup {
		t.Errorf("cleanup leaf lost its phase: %v", leaves[1])
	}
	if !errors.Is(got, primary) {
		t.Error("wrapPhase dropped the primary error from the chain")
	}
}

// TestExtractPayloadToTempJoinsStagingCleanupFailure pins that when extraction
// fails AND the abandoned staging dir cannot be removed, both failures survive.
func TestExtractPayloadToTempJoinsStagingCleanupFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can unlink from a read-only directory")
	}
	parent := t.TempDir()
	victim := filepath.Join(parent, "staging")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })

	primary := errors.New("aa extract failed: exit status 1")
	got := joinRemoveTempDir(primary, "payload.001", victim)

	if !errors.Is(got, primary) {
		t.Error("the cleanup failure swallowed the primary extraction error")
	}
	var pe *PhaseError
	if !errors.As(got, &pe) || pe.Phase != PhaseCleanup {
		t.Errorf("cleanup failure not attributed to %q: %v", PhaseCleanup, got)
	}
}

// TestExtractCryptexStagingCleanupIntegration is an integration check over two
// properties of ExtractCryptex's happy path:
//
//   - ordinary staging-directory cleanup: the temp dir it creates is gone when
//     the call returns; and
//   - ErrCryptexNotFound stays discoverable through errors.Is now that the
//     result passes through a cleanup join, which internal/diff branches on.
//
// It deliberately does NOT verify cleanup-FAILURE propagation. Making
// os.RemoveAll fail here would require an injectable remover on Reader, i.e.
// production state added solely for a test. That propagation is covered
// directly at the helper by TestJoinRemoveTempDirReportsFailure; this call site
// is a one-line, compile-checked delegation to it.
func TestExtractCryptexStagingCleanupIntegration(t *testing.T) {
	before, err := filepath.Glob(filepath.Join(os.TempDir(), "ota_extract_cryptexes*"))
	if err != nil {
		t.Fatal(err)
	}

	r := &Reader{}
	if _, err := r.ExtractCryptex("app", t.TempDir()); !errors.Is(err, ErrCryptexNotFound) {
		t.Fatalf("ExtractCryptex() error = %v, want ErrCryptexNotFound to survive the cleanup join", err)
	}

	after, err := filepath.Glob(filepath.Join(os.TempDir(), "ota_extract_cryptexes*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Errorf("staging dirs before=%d after=%d; ExtractCryptex leaked its temp dir", len(before), len(after))
	}

	if _, err := r.ExtractCryptex("bogus-type", t.TempDir()); err == nil {
		t.Error("ExtractCryptex(unknown type) = nil, want an error")
	}
}

// TestAnySystemCryptexSelectorCoversArm64_32 pins the unfiltered `--cryptex
// system` selector. `arm64e?` cannot match arm64_32, so a watchOS OTA carrying
// only cryptex-system-arm64_32 reported "cryptex not found" unless the caller
// named the arch explicitly.
func TestAnySystemCryptexSelectorCoversArm64_32(t *testing.T) {
	for _, name := range []string{
		"cryptex-system-arm64",
		"cryptex-system-arm64e",
		"cryptex-system-arm64_32",
		"cryptex-system-x86_64",
		"cryptex-system-x86_64h",
	} {
		if !reAnySystemCryptex.MatchString(name) {
			t.Errorf("reAnySystemCryptex does not match %q", name)
		}
	}
	for _, name := range []string{"cryptex-app", "cryptex-system-arm64_64", "cryptex-system-"} {
		if reAnySystemCryptex.MatchString(name) {
			t.Errorf("reAnySystemCryptex unexpectedly matches %q", name)
		}
	}
	// Every arch this selector accepts must also survive the DSC-cryptex filter.
	for _, name := range []string{"cryptex-system-arm64_32", "cryptex-system-arm64e"} {
		if !reOTADscCryptex.MatchString(name) {
			t.Errorf("reOTADscCryptex does not match %q; the two selectors have drifted", name)
		}
	}
}

func TestExtractCryptexReplacesLink(t *testing.T) {
	ridiff.RegisterPatcher(func(_, _, output string, _ uint32) error {
		return os.WriteFile(output, []byte("image"), 0o600)
	})
	t.Cleanup(func() { ridiff.RegisterPatcher(nil) })
	ota := memberOTA(t, archiveMember{"AssetData/payloadv2/image_patches/cryptex-app", []byte("patch")})
	for name, target := range map[string]string{
		"outside": "../outside/kept",
		"missing": "../outside/new",
		"inside":  "carrier",
	} {
		t.Run(name, func(t *testing.T) {
			base := linkFixture(t)
			mustDo(t, os.Symlink(target, filepath.Join(base, "out/cryptex-app.dmg")))

			dmg, err := ota.ExtractCryptex("app", filepath.Join(base, "out"))
			mustDo(t, err)
			info, err := os.Lstat(dmg)
			mustDo(t, err)
			if !info.Mode().IsRegular() {
				t.Errorf("%s has mode %v, want a regular file", dmg, info.Mode())
			}
			checkBytes(t, dmg, []byte("image"))
			checkTree(t, filepath.Join(base, "outside"), "kept")
			checkBytes(t, filepath.Join(base, "outside/kept"), []byte("outside/kept"))
			checkBytes(t, filepath.Join(base, "out/carrier"), []byte("out/carrier"))
		})
	}
}

func TestExtractCryptexNumberedSelectorValidation(t *testing.T) {
	r := &Reader{}
	for _, kind := range []string{"system-arm64e.x1", "system-arm64e.x2", "system-arm64e.x12"} {
		if _, err := r.ExtractCryptex(kind, t.TempDir()); !errors.Is(err, ErrCryptexNotFound) {
			t.Errorf("%s: expected missing member, got %v", kind, err)
		}
	}
	for _, kind := range []string{
		"system-arm64e.x", "system-arm64e.xfoo", "system-arm64e.x2.dmg", "system-arm64e.x[12]",
		"system-arm64e_x1",
	} {
		if _, err := r.ExtractCryptex(kind, t.TempDir()); err == nil || !strings.Contains(err.Error(), "unknown cryptex type") {
			t.Errorf("%s: expected invalid selector, got %v", kind, err)
		}
	}
}

func TestSystemCryptexNumberedArm64eDiscovery(t *testing.T) {
	for _, variant := range []string{"arm64e_x1", "arm64e_x2", "arm64e_x12"} {
		t.Run(variant, func(t *testing.T) {
			source := SystemCryptexBasename(variant)
			if !reAnySystemCryptex.MatchString(source) {
				t.Error("unfiltered system selector excludes numbered arm64e variant")
			}
			if !IsDscCryptexBasename(source) {
				t.Error("DSC discovery excludes numbered arm64e variant")
			}
			for _, name := range []string{
				"cryptex-system-arm64e.x", "cryptex-system-arm64e.xfoo", "cryptex-system-" + variant,
				source + ".dmg", source + "-extra",
			} {
				if reAnySystemCryptex.MatchString(name) || IsDscCryptexBasename(name) {
					t.Errorf("accepted invalid cryptex %q", name)
				}
			}
			for _, arches := range [][]string{nil, {variant}} {
				var called []string
				out, err := extractFromDscCryptexFilesForArches(cryptexFiles("cryptex-system-arm64e", source), arches,
					func(file *File) ([]string, error) {
						called = append(called, file.Base())
						arch := SystemCryptexArch(file.Base())
						return []string{"out/System/Library/dyld/dyld_shared_cache_" + arch}, nil
					})
				if err != nil {
					t.Fatal(err)
				}
				wantCalled := []string{"cryptex-system-arm64e", source}
				if len(arches) > 0 {
					wantCalled = []string{source}
				}
				if !slices.Equal(called, wantCalled) {
					t.Errorf("arches %v staged %v, want %v", arches, called, wantCalled)
				}
				want := ExtractedFile{Path: "out/System/Library/dyld/dyld_shared_cache_" + variant, Source: source}
				if !slices.Contains(out, want) {
					t.Errorf("arches %v missing numbered variant extraction: %+v", arches, out)
				}
			}
		})
	}
}

func TestSystemCryptexArchNames(t *testing.T) {
	for _, tc := range []struct{ base, arch string }{
		{"cryptex-system-arm64e", "arm64e"},
		{"cryptex-system-arm64e.x1", "arm64e_x1"},
		{"cryptex-system-arm64e.x12", "arm64e_x12"},
		{"cryptex-system-arm64_32", "arm64_32"},
		{"cryptex-system-x86_64h", "x86_64h"},
		{"cryptex-system-rosetta", "rosetta"},
	} {
		if got := SystemCryptexArch(tc.base); got != tc.arch {
			t.Errorf("SystemCryptexArch(%q) = %q, want %q", tc.base, got, tc.arch)
		}
		if got := SystemCryptexBasename(tc.arch); got != tc.base {
			t.Errorf("SystemCryptexBasename(%q) = %q, want %q", tc.arch, got, tc.base)
		}
	}
}

func TestCryptexDeltaBase(t *testing.T) {
	for _, tc := range []struct {
		base, parent string
		delta        bool
	}{
		{"cryptex-system-arm64e.x1", "cryptex-system-arm64e", true},
		{"cryptex-system-arm64e", "", false},
		{"cryptex-system-arm64_32", "", false},
		{"cryptex-app", "", false},
	} {
		parent, delta := CryptexDeltaBase(tc.base)
		if delta != tc.delta || (delta && parent != tc.parent) {
			t.Errorf("CryptexDeltaBase(%q) = %q, %v; want %q, %v", tc.base, parent, delta, tc.parent, tc.delta)
		}
	}
}

// TestCryptexBasenameSuggestsDeltaArch pins that --dyld-arch arm64e_x1 finds
// the cryptex-system-arm64e.x1 member first rather than sweeping for it.
func TestCryptexBasenameSuggestsDeltaArch(t *testing.T) {
	if !CryptexBasenameSuggestsArches("cryptex-system-arm64e.x1", []string{"arm64e_x1"}) {
		t.Error("arm64e_x1 request does not prefer cryptex-system-arm64e.x1")
	}
	if CryptexBasenameSuggestsArches("cryptex-system-arm64e.x1", []string{"arm64e"}) {
		t.Error("arm64e request prefers the arm64e.x1 delta over its base")
	}
}

func TestStageCryptexBaseMissing(t *testing.T) {
	r := &Reader{}
	r.fileList = cryptexFiles("cryptex-system-arm64e.x1")
	r.fileListOnce.Do(func() {})
	_, err := r.stageCryptexBase(r.fileList[0], t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "which the OTA does not contain") {
		t.Fatalf("stageCryptexBase() = %v, want missing-base error", err)
	}
	var pe *PhaseError
	if !errors.As(err, &pe) || pe.Phase != PhaseCryptexPatch {
		t.Fatalf("stageCryptexBase() phase = %v, want %s", err, PhaseCryptexPatch)
	}
}

// TestLinkPayloadNames pins the links.txt contract: "+" names become hardlinks
// of the preceding "=" carrier, names the pattern excludes or whose carrier is
// not on disk are skipped, extracted names win over links, and a malformed
// manifest is an error rather than a partial tree.
func TestLinkPayloadNames(t *testing.T) {
	out := t.TempDir()
	for _, name := range []string{"sbin/md5", "bin/[", "bin/test"} {
		if err := os.MkdirAll(filepath.Join(out, filepath.Dir(name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, name), []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	manifest := "=sbin/md5\n+sbin/sha1\n+sbin/sha1sum\n=bin/[\n+bin/test\n=usr/bin/at\n+usr/bin/batch\n"
	var seen []string
	linked, skipped, err := linkPayloadNames(strings.NewReader(manifest), regexp.MustCompile(`^(sbin|bin)/`), out,
		func(dst string) { seen = append(seen, dst) })
	if err != nil || linked != 2 || skipped != 0 {
		t.Fatalf("linkPayloadNames() = (%d, %d, %v), want (2, 0, nil)", linked, skipped, err)
	}
	if len(seen) != 2 {
		t.Fatalf("onFile saw %v, want the two links", seen)
	}
	md5, err := os.Stat(filepath.Join(out, "sbin/md5"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sbin/sha1", "sbin/sha1sum"} {
		fi, err := os.Stat(filepath.Join(out, name))
		if err != nil || !os.SameFile(fi, md5) {
			t.Fatalf("%s is not a hardlink of sbin/md5: %v", name, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(out, "bin/test")); err != nil || string(data) != "bin/test" {
		t.Fatalf("bin/test was replaced by a link: %q %v", data, err)
	}

	// The pattern now admits usr/bin/batch, whose carrier was never extracted.
	linked, skipped, err = linkPayloadNames(strings.NewReader(manifest), regexp.MustCompile(`.*`), out, nil)
	if err != nil || linked != 0 || skipped != 1 {
		t.Fatalf("linkPayloadNames(all) = (%d, %d, %v), want (0, 1, nil)", linked, skipped, err)
	}

	for _, bad := range []string{"+sbin/sha1\n", "=sbin/md5\n?sbin/sha1\n", "=sbin/md5\n+../escape\n"} {
		if _, _, err := linkPayloadNames(strings.NewReader(bad), regexp.MustCompile(`.*`), out, nil); err == nil {
			t.Errorf("linkPayloadNames(%q) = nil, want an error", bad)
		}
	}
}

// TestGetPayloadFilesLinksNames runs the payload extraction end to end on a
// synthetic OTA whose payload member carries one file and whose links.txt
// gives it a second name.
func TestGetPayloadFilesLinksNames(t *testing.T) {
	aaPath, err := exec.LookPath("aa")
	if err != nil {
		t.Skip("aa not available")
	}
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "sbin"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sbin/md5"), []byte("digest tool"), 0o755); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "payload.000")
	if out, err := exec.Command(aaPath, "archive", "-d", src, "-o", archive).CombinedOutput(); err != nil {
		t.Fatalf("aa archive: %v: %s", err, out)
	}
	payload, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	for name, content := range map[string][]byte{
		"AssetData/payloadv2/payload.000": payload,
		"AssetData/payloadv2/links.txt":   []byte("=sbin/md5\n+sbin/sha1\n"),
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	ota, err := NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	var extracted []string
	if err := ota.GetPayloadFilesWithCallback(".*", "", out, func(dst string) { extracted = append(extracted, dst) }); err != nil {
		t.Fatalf("GetPayloadFilesWithCallback: %v", err)
	}
	md5, err := os.Stat(filepath.Join(out, "sbin/md5"))
	if err != nil {
		t.Fatal(err)
	}
	sha1, err := os.Stat(filepath.Join(out, "sbin/sha1"))
	if err != nil || !os.SameFile(md5, sha1) {
		t.Fatalf("sbin/sha1 is not a hardlink of sbin/md5: %v", err)
	}
	if len(extracted) != 2 {
		t.Fatalf("callback saw %v, want the file and its link", extracted)
	}
}

// appPatchMember builds a payloadv2/app_patches member: the header, a
// directory archive and a file archive.
func appPatchMember(magic string, dirs, files []byte) []byte {
	var member bytes.Buffer
	member.WriteString(magic)
	_ = binary.Write(&member, binary.LittleEndian, uint32(0))
	_ = binary.Write(&member, binary.LittleEndian, uint64(len(dirs)))
	_ = binary.Write(&member, binary.LittleEndian, uint64(len(files)))
	member.Write(dirs)
	member.Write(files)
	return member.Bytes()
}

func TestExtractStagedApps(t *testing.T) {
	aaPath, err := exec.LookPath("aa")
	if err != nil {
		t.Skip("aa not available")
	}
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "PlugIns"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"Sample": "app binary", "PlugIns/Widget": "plugin binary"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	archive := filepath.Join(t.TempDir(), "files.aar")
	if out, err := exec.Command(aaPath, "archive", "-d", src, "-o", archive).CombinedOutput(); err != nil {
		t.Fatalf("aa archive: %v: %s", err, out)
	}
	files, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	newOTA := func(t *testing.T, members map[string][]byte) *AA {
		t.Helper()
		var data bytes.Buffer
		zw := zip.NewWriter(&data)
		for name, content := range members {
			w, err := zw.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		ota, err := NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
		if err != nil {
			t.Fatal(err)
		}
		return ota
	}

	t.Run("apps land where an installed system keeps them", func(t *testing.T) {
		ota := newOTA(t, map[string][]byte{
			"AssetData/payloadv2/app_patches/Sample App.app": appPatchMember(appPatchMagic, []byte("directory archive"), files),
			"AssetData/payloadv2/payload.000":                []byte("not an app"),
		})
		root := filepath.Join(t.TempDir(), "not yet made")
		if err := ota.ExtractStagedApps(root); err != nil {
			t.Fatalf("ExtractStagedApps: %v", err)
		}
		app := filepath.Join(root, "private/var/staged_system_apps/Sample App.app")
		for name, want := range map[string]string{"Sample": "app binary", "PlugIns/Widget": "plugin binary"} {
			if got, err := os.ReadFile(filepath.Join(app, name)); err != nil || string(got) != want {
				t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
			}
		}
	})

	t.Run("no app members extracts nothing", func(t *testing.T) {
		root := t.TempDir()
		if err := newOTA(t, map[string][]byte{"AssetData/payloadv2/payload.000": []byte("x")}).ExtractStagedApps(root); err != nil {
			t.Fatalf("ExtractStagedApps: %v", err)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatalf("root entries = %v, %v; want none", entries, err)
		}
	})

	for name, member := range map[string][]byte{
		"unknown container": appPatchMember("BXDIFF50", nil, files),
		"truncated header":  []byte(appPatchMagic),
		"truncated section": appPatchMember(appPatchMagic, []byte("directory archive"), files)[:40],
	} {
		t.Run(name+" is reported", func(t *testing.T) {
			ota := newOTA(t, map[string][]byte{"AssetData/payloadv2/app_patches/Broken.app": member})
			err := ota.ExtractStagedApps(t.TempDir())
			if err == nil || !strings.Contains(err.Error(), "Broken.app") {
				t.Fatalf("error = %v, want one naming Broken.app", err)
			}
		})
	}
}

// linkFixture makes base/out, holding a carrier, and base/outside, holding a file.
func linkFixture(t *testing.T) string {
	t.Helper()
	base := realTempDir(t)
	for _, file := range []string{"out/carrier", "outside/kept"} {
		mustDo(t, os.MkdirAll(filepath.Join(base, filepath.Dir(file)), 0o750))
		mustDo(t, os.WriteFile(filepath.Join(base, file), []byte(file), 0o600))
	}
	return base
}

func TestLinkPayloadNamesRefusesOutside(t *testing.T) {
	for _, tc := range []struct{ name, link, target, manifest string }{
		{"name", "alias", "outside", "=carrier\n+alias/new\n"},
		{"name in subfolder", "alias", "outside", "=carrier\n+alias/a/b/new\n"},
		{"existing name", "alias", "outside", "=carrier\n+alias/kept\n"},
		{"carrier parent", "alias", "outside", "=alias/kept\n+new\n"},
		{"carrier", "alias", "outside/kept", "=alias\n+new\n"},
	} {
		for _, absolute := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/absolute=%t", tc.name, absolute), func(t *testing.T) {
				base := linkFixture(t)
				out, target := filepath.Join(base, "out"), "../"+tc.target
				if absolute {
					target = filepath.Join(base, tc.target)
				}
				mustDo(t, os.Symlink(target, filepath.Join(out, tc.link)))
				linked, _, err := linkPayloadNames(
					strings.NewReader(tc.manifest), regexp.MustCompile("."), out, nil)
				if linked != 0 {
					t.Errorf("linked %d names, want none", linked)
				}
				checkErrorNames(t, err, filepath.Join(base, tc.target), out)
				if err == nil || !strings.Contains(err.Error(), "refusing to use") {
					t.Errorf("error = %v, want a refusal", err)
				}
				// Every entry is listed, so no file gained a name anywhere.
				checkTree(t, base,
					"out/", "out/alias", "out/carrier", "outside/", "outside/kept")
				checkBytes(t, filepath.Join(base, "outside/kept"), []byte("outside/kept"))
			})
		}
	}
}

func TestLinkPayloadNamesRefusesDanglingCarrier(t *testing.T) {
	base := linkFixture(t)
	out := filepath.Join(base, "out")
	mustDo(t, os.Symlink("nowhere", filepath.Join(out, "alias")))
	linked, _, err := linkPayloadNames(
		strings.NewReader("=alias\n+new\n"), regexp.MustCompile("."), out, nil)
	if linked != 0 || err == nil || !strings.Contains(err.Error(), "failed to resolve link") {
		t.Errorf("linked %d names, error = %v, want alias unresolved", linked, err)
	}
	checkTree(t, base, "out/", "out/alias", "out/carrier", "outside/", "outside/kept")
}

// swapCarrier moves base/out/carrier aside and puts replacement at its name.
func swapCarrier(t *testing.T, base, replacement string) {
	t.Helper()
	carrier := filepath.Join(base, "out/carrier")
	mustDo(t, os.Rename(carrier, filepath.Join(base, "out/moved")))
	if replacement == "link" {
		mustDo(t, os.Symlink("../outside/kept", carrier))
	} else {
		mustDo(t, os.WriteFile(carrier, []byte(replacement), 0o600))
	}
}

func TestLinkPayloadNamesRefusesSwappedCarrier(t *testing.T) {
	for _, replacement := range []string{"link", "another file"} {
		t.Run(replacement, func(t *testing.T) {
			base := linkFixture(t)
			var calls []string
			linked, _, err := linkPayloadNames(strings.NewReader("=carrier\n+first\n+second\n"),
				regexp.MustCompile("."), filepath.Join(base, "out"), func(dst string) {
					calls = append(calls, filepath.Base(dst))
					swapCarrier(t, base, replacement)
				})
			if linked != 1 || !slices.Equal(calls, []string{"first"}) {
				t.Errorf("linked %d names, calls %q, want only first", linked, calls)
			}
			if err == nil || !strings.Contains(err.Error(), "failed to link second to carrier") ||
				!strings.Contains(err.Error(), "refusing to use carrier") {
				t.Errorf("error = %v, want a refusal of second", err)
			}
			checkTree(t, base, "out/", "out/carrier", "out/first", "out/moved",
				"outside/", "outside/kept")
			checkBytes(t, filepath.Join(base, "out/first"), []byte("out/carrier"))
		})
	}
}

// A name that another process takes after the check for it must keep its file.
func TestPublishKeepsTakenName(t *testing.T) {
	base := linkFixture(t)
	out, err := openOutput(filepath.Join(base, "out"))
	mustDo(t, err)
	defer func() { mustDo(t, out.Close()) }()
	c := payloadCarrier{out: out, output: out.path, name: "carrier"}
	src, info, err := c.find()
	mustDo(t, err)
	mustDo(t, c.check(src, info))
	taken := filepath.Join(base, "out/taken")
	mustDo(t, os.WriteFile(taken, []byte("taken"), 0o600))
	if err := c.publish("taken"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("error = %v, want fs.ErrExist", err)
	}
	checkTree(t, filepath.Join(base, "out"), "carrier", "taken")
	checkBytes(t, taken, []byte("taken"))
}

// outputSpellings are the ways a test names the folder base/out.
var outputSpellings = []struct{ name, cwd, output string }{
	{"plain", ".", "out"},
	{"dot-slash", ".", "./out"},
	{"dot", "out", "."},
	{"empty", "out", ""},
	{"absolute", ".", "BASE/out"},
	{"link", ".", "alias-of-out"},
}

func TestLinkPayloadNamesKeepsInside(t *testing.T) {
	// Each name is beside its carrier's link, because Linux links the link itself.
	const manifest = "=carrier\n+plain/name\n+inside/name\n+inside/a/b/name\n+taken\n" +
		"=inside/held\n+from-held\n=relative\n+from-relative\n=absolute\n+from-absolute\n" +
		"=gone\n+never\n=dangling/gone\n+never\n=away/gone\n+never\n" +
		// A taken name wins over any carrier, so later carriers still get theirs.
		"=dangling\n+taken\n=root\n+taken\n=away\n+taken\n=carrier\n+last\n"
	for _, tc := range outputSpellings {
		t.Run(tc.name, func(t *testing.T) {
			base := linkFixture(t)
			out := filepath.Join(base, "out")
			mustDo(t, os.Mkdir(filepath.Join(out, "real"), 0o750))
			mustDo(t, os.WriteFile(filepath.Join(out, "real/held"), []byte("held"), 0o600))
			mustDo(t, os.WriteFile(filepath.Join(out, "taken"), []byte("taken"), 0o600))
			for link, target := range map[string]string{
				"inside": "real", "relative": "carrier", "dangling": "nowhere", "root": ".",
				"absolute": filepath.Join(out, "carrier"), "away": "../outside",
				"../alias-of-out": "out",
			} {
				mustDo(t, os.Symlink(target, filepath.Join(out, link)))
			}
			t.Chdir(filepath.Join(base, tc.cwd))
			output := strings.Replace(tc.output, "BASE", base, 1)

			var calls []string
			linked, skipped, err := linkPayloadNames(strings.NewReader(manifest),
				regexp.MustCompile("."), output, func(dst string) { calls = append(calls, dst) })
			mustDo(t, err)
			names := []string{"plain/name", "inside/name", "inside/a/b/name",
				"from-held", "from-relative", "from-absolute", "last"}
			if linked != len(names) || skipped != 3 || len(calls) != len(names) {
				t.Fatalf("linked %d, skipped %d, calls %q", linked, skipped, calls)
			}
			for i, name := range names {
				if want := filepath.Join(output, name); calls[i] != want {
					t.Errorf("call %d = %q, want %q", i, calls[i], want)
				}
				data := cmp.Or(map[string]string{"from-held": "held"}[name], "out/carrier")
				checkBytes(t, filepath.Join(out, name), []byte(data))
			}
			checkBytes(t, filepath.Join(out, "taken"), []byte("taken"))
		})
	}
}

// An absolute name joined to "" stays absolute, and is inside if its path is.
func TestLinkPayloadNamesKeepsAbsoluteName(t *testing.T) {
	out := filepath.Join(linkFixture(t), "out")
	t.Chdir(out)
	carrier, first := filepath.Join(out, "carrier"), filepath.Join(out, "first")
	manifest := "=carrier\n+" + first + "\n=" + carrier + "\n+second\n"
	var calls []string
	_, skipped, err := linkPayloadNames(strings.NewReader(manifest),
		regexp.MustCompile("."), "", func(dst string) { calls = append(calls, dst) })
	mustDo(t, err)
	if want := []string{first, "second"}; !slices.Equal(calls, want) || skipped != 0 {
		t.Errorf("calls %q, skipped %d, want %q, 0", calls, skipped, want)
	}
	checkTree(t, out, "carrier", "first", "second")
}

// payloadExtractors runs test with each way of unpacking a payload or app
// member. They have no Go decoder.
func payloadExtractors(t *testing.T, test func(*testing.T, bool)) {
	for _, extractor := range []string{"aa", "reader"} {
		t.Run(extractor, func(t *testing.T) {
			if extractor == "aa" && findAA() == "" {
				t.Skip("aa is not installed")
			}
			prev := RegisteredPayloadReader()
			t.Cleanup(func() { RegisterPayloadReader(prev) })
			RegisterPayloadReader(nil)
			if extractor == "reader" {
				RegisterPayloadReader(linkPayloadReader{})
			}
			test(t, extractor == "aa")
		})
	}
}

func memberOTA(t *testing.T, members ...archiveMember) *AA {
	t.Helper()
	data := zipMembers(t, zip.Store, members...)
	ota, err := NewOTA(bytes.NewReader(data), int64(len(data)))
	mustDo(t, err)
	return ota
}

func TestGetPayloadFilesRefusesNameOutside(t *testing.T) {
	payloadExtractors(t, func(t *testing.T, archived bool) {
		base := realTempDir(t)
		out, outside := filepath.Join(base, "out"), filepath.Join(base, "outside")
		mustDo(t, os.Mkdir(outside, 0o750))
		link, file := []byte("alias -> ../outside"), []byte("carrier")
		if archived {
			link = linkEntry("alias", "../outside")
			file = appleArchive([]archiveMember{{"carrier", []byte("carrier")}})
		}
		ota := memberOTA(t,
			archiveMember{"AssetData/payloadv2/payload.000", link},
			archiveMember{"AssetData/payloadv2/payload.001", file},
			archiveMember{"AssetData/payloadv2/links.txt", []byte("=carrier\n+alias/new\n")})

		err := ota.GetPayloadFiles(".", "", out)
		checkErrorNames(t, err, filepath.Join(out, "alias/new"), outside, out)
		checkTree(t, base, "out/", "out/alias", "out/carrier", "outside/")
	})
}

// stagedOTA ships the apps One.app and Two.app, each holding the file "binary".
func stagedOTA(t *testing.T, archived bool) *AA {
	t.Helper()
	files := []byte("binary")
	if archived {
		files = appleArchive([]archiveMember{{"binary", []byte("binary")}})
	}
	var members []archiveMember
	for _, app := range []string{"One.app", "Two.app"} {
		members = append(members, archiveMember{
			"AssetData/payloadv2/app_patches/" + app, appPatchMember(appPatchMagic, nil, files),
		})
	}
	return memberOTA(t, members...)
}

var stagedLevels = []string{
	"private", "private/var", stagedAppsDir, stagedAppsDir + "/One.app",
}

func TestExtractStagedAppsRefusesLinkOutside(t *testing.T) {
	for _, level := range stagedLevels {
		t.Run(path.Base(level), func(t *testing.T) {
			payloadExtractors(t, func(t *testing.T, archived bool) {
				base := realTempDir(t)
				root, outside := filepath.Join(base, "root"), filepath.Join(base, "outside")
				mustDo(t, os.Mkdir(outside, 0o750))
				link := filepath.Join(root, level)
				mustDo(t, os.MkdirAll(filepath.Dir(link), 0o750))
				mustDo(t, os.Symlink(outside, link))

				err := stagedOTA(t, archived).ExtractStagedApps(root)
				checkErrorNames(t, err, outside, root, filepath.Join(root, stagedAppsDir, "One.app"))
				checkTree(t, outside)
				// Only the link at One.app leaves the other app a way in.
				if strings.HasSuffix(level, "One.app") {
					checkBytes(t, filepath.Join(root, stagedAppsDir, "Two.app/binary"),
						[]byte("binary"))
				}
			})
		})
	}
}

func TestExtractStagedAppsKeepsLinkInside(t *testing.T) {
	for _, tc := range outputSpellings {
		for _, level := range append([]string{""}, stagedLevels...) {
			t.Run(tc.name+"/"+path.Base(level), func(t *testing.T) {
				payloadExtractors(t, func(t *testing.T, archived bool) {
					base := linkFixture(t)
					out := filepath.Join(base, "out")
					mustDo(t, os.Symlink("out", filepath.Join(base, "alias-of-out")))
					if level != "" {
						link := filepath.Join(out, level)
						held := filepath.Join(out, "held")
						mustDo(t, os.MkdirAll(filepath.Dir(link), 0o750))
						mustDo(t, os.Mkdir(held, 0o750))
						mustDo(t, os.Symlink(held, link))
					}
					t.Chdir(filepath.Join(base, tc.cwd))

					root := strings.Replace(tc.output, "BASE", base, 1)
					mustDo(t, stagedOTA(t, archived).ExtractStagedApps(root))
					for _, app := range []string{"One.app", "Two.app"} {
						checkBytes(t, filepath.Join(out, stagedAppsDir, app, "binary"),
							[]byte("binary"))
					}
				})
			})
		}
	}
}

func openMember(t *testing.T, archive []byte, decomp bool) fs.File {
	t.Helper()
	a, err := NewOTA(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := a.Open("member", decomp)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// A member's bytes must come from the OTA as they are read: a copy made by
// Open would hold a whole disk image in memory.
func TestOpenReadsMemberInPlace(t *testing.T) {
	archive := appleArchive([]archiveMember{{"member", []byte("before")}})
	f := openMember(t, archive, false)
	copy(archive[bytes.Index(archive, []byte("before")):], "after!")
	got, err := io.ReadAll(f)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	if string(got) != "after!" {
		t.Errorf("member = %q, want the bytes now in the OTA", got)
	}
}

func memberArchives(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	member := archiveMember{"member", data}
	return map[string][]byte{
		"zip": zipMembers(t, zip.Store, member),
		"aa":  appleArchive([]archiveMember{member}),
	}
}

func TestOpenMemberContents(t *testing.T) {
	plain := bytes.Repeat([]byte("synthetic "), 500)
	packed := pbzxStream(t, plain, true)
	for _, tc := range []struct {
		name       string
		data, want []byte
		decomp     bool
	}{
		{"empty", nil, nil, true},
		{"short", []byte("pb"), []byte("pb"), true},
		{"plain", plain, plain, true},
		{"stored", packed, packed, false},
		{"decoded", packed, plain, true},
	} {
		for format, archive := range memberArchives(t, tc.data) {
			f := openMember(t, archive, tc.decomp)
			got, err := io.ReadAll(f)
			if err := errors.Join(err, f.Close()); err != nil {
				t.Fatalf("%s/%s: %v", format, tc.name, err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("%s/%s: read %d bytes, want %d", format, tc.name, len(got), len(tc.want))
			}
		}
	}
}

func TestOpenReportsTruncatedPBZX(t *testing.T) {
	packed := pbzxStream(t, bytes.Repeat([]byte("synthetic "), 500), true)
	for format, archive := range memberArchives(t, packed[:len(packed)-8]) {
		f := openMember(t, archive, true)
		if _, err := io.ReadAll(f); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s: error = %v, want io.ErrUnexpectedEOF", format, err)
		}
		mustDo(t, f.Close())
	}
}

// An archive can end inside a member and still end a PBZX stream between blocks.
func TestOpenRefusesMemberPastArchiveEnd(t *testing.T) {
	for name, data := range map[string][]byte{
		"raw":  []byte("sixteen bytes ok"),
		"pbzx": pbzxStream(t, []byte("synthetic"), false),
	} {
		archive := appleArchive([]archiveMember{{"member", data}})
		for _, missing := range []int{1, 4, len(data)} {
			cut := archive[:len(archive)-missing]
			a, err := NewOTA(bytes.NewReader(cut), int64(len(cut)))
			if err != nil {
				t.Fatal(err)
			}
			for _, decomp := range []bool{false, true} {
				f, err := a.Open("member", decomp)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("%s short by %d: Open(%t) = %v, want io.ErrUnexpectedEOF",
						name, missing, decomp, err)
				}
				if err == nil {
					mustDo(t, f.Close())
				}
			}
		}
	}
}

// openers open archive with NewOTA and, from a file, with Open.
func openers(t *testing.T, archive []byte) map[string]func() (*AA, error) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "ota")
	mustDo(t, os.WriteFile(name, archive, 0o600))
	return map[string]func() (*AA, error){
		"NewOTA": func() (*AA, error) {
			return NewOTA(bytes.NewReader(archive), int64(len(archive)))
		},
		"Open": func() (*AA, error) {
			a, err := Open(name, nil)
			if err == nil {
				t.Cleanup(func() { _ = a.Close() })
			}
			return a, err
		},
	}
}

func TestCutMemberHasNoSection(t *testing.T) {
	archive := appleArchive([]archiveMember{{"first", []byte("whole")}, {"member", []byte("data")}})
	for name, open := range openers(t, archive[:len(archive)-1]) {
		t.Run(name, func(t *testing.T) {
			a, err := open()
			mustDo(t, err)
			files := a.Files()
			if len(files) != 2 || files[1].Name() != "member" || files[1].Size() != 4 {
				t.Fatalf("files = %v, want first and member", files)
			}
			if section, ok := files[1].Section(); ok {
				t.Errorf("the cut member has a section of %d bytes", section.Size())
			}
			if _, err := files[1].Open(false); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("open = %v, want io.ErrUnexpectedEOF", err)
			}
			if _, ok := files[0].Section(); !ok {
				t.Error("the whole member has no section")
			}
		})
	}
}

// A cut in post.bom must not keep the other members from being found.
func TestCutBOMKeepsOtherMembers(t *testing.T) {
	archive := appleArchive([]archiveMember{
		{"second", []byte("2")}, {"first", []byte("1")}, {"post.bom", []byte("data")}})
	for name, open := range openers(t, archive[:len(archive)-1]) {
		t.Run(name, func(t *testing.T) {
			a, err := open()
			mustDo(t, err)
			for member, want := range map[string]string{"first": "1", "second": "2"} {
				f, err := a.Open(member, false)
				mustDo(t, err)
				got, err := io.ReadAll(f)
				if err != nil || string(got) != want {
					t.Errorf("%s = %q, %v, want %q", member, got, err, want)
				}
			}
			if _, err := a.Open("post.bom", false); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("open post.bom = %v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}

// Only a cut in the contents of a file leaves an OTA that can be listed.
func TestOpenRefusesCutECCAndAttributes(t *testing.T) {
	for _, field := range []string{"YECA", "XATA"} {
		fields := "TYP1FPATP\x06\x00memberDATA\x04\x00" + field + "\x01\x00"
		archive := binary.LittleEndian.AppendUint16([]byte("AA01"), uint16(6+len(fields)))
		archive = append(archive, fields+"data"...)
		for name, open := range openers(t, archive) {
			if _, err := open(); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("%s: %s = %v, want io.ErrUnexpectedEOF", field, name, err)
			}
		}
		for name, open := range openers(t, append(archive, 'x')) {
			if _, err := open(); err != nil {
				t.Errorf("%s: %s of the whole archive = %v", field, name, err)
			}
		}
	}
}

// Closing early must stop the decoder before the caller closes the OTA.
func TestClosePBZXBeforeEnd(t *testing.T) {
	packed := pbzxStream(t, bytes.Repeat([]byte("synthetic "), 500), true)
	for _, archive := range memberArchives(t, packed) {
		f := openMember(t, archive, true)
		if _, err := io.ReadFull(f, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		mustDo(t, f.Close())
		if _, err := f.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("read after close = %v, want io.ErrClosedPipe", err)
		}
	}
}

// A registered decoder takes only a source that it can seek and that has a size.
func TestOpenPBZXUsesRegisteredDecoder(t *testing.T) {
	previous := pbzx.RegisteredDecoder()
	t.Cleanup(func() { pbzx.RegisterDecoder(previous) })
	pbzx.RegisterDecoder(func(_ context.Context, src io.Reader, dst io.Writer, _ int) error {
		if _, ok := src.(interface {
			io.ReadSeeker
			Size() int64
		}); !ok {
			return pbzx.ErrUnsupported
		}
		_, err := io.WriteString(dst, "registered")
		return err
	})
	archive := appleArchive([]archiveMember{{"member", pbzxStream(t, []byte("built in"), false)}})
	f := openMember(t, archive, true)
	got, err := io.ReadAll(f)
	if err := errors.Join(err, f.Close()); err != nil {
		t.Fatal(err)
	}
	if string(got) != "registered" {
		t.Errorf("member = %q, want the output of the registered decoder", got)
	}
}

// The files of a payload must not reach a folder that a link in the output leads to.
func TestGetPayloadFilesRefusesLinkedFolder(t *testing.T) {
	payloadExtractors(t, func(t *testing.T, archived bool) {
		base := linkFixture(t)
		out := filepath.Join(base, "out")
		mustDo(t, os.Symlink("../outside", filepath.Join(out, "alias")))
		payload := []byte("alias/kept")
		if archived {
			payload = appleArchive([]archiveMember{{"alias/kept", payload}})
		}
		ota := memberOTA(t, archiveMember{"AssetData/payloadv2/payload.000", payload})
		if err := ota.GetPayloadFiles(".", "", out); err == nil {
			t.Error("extracted through a link that leads outside")
		}
		checkTree(t, base, "out/", "out/alias", "out/carrier", "outside/", "outside/kept")
		checkBytes(t, filepath.Join(base, "outside/kept"), []byte("outside/kept"))
	})
}

// The reported paths are clean, so the files must be where the clean name leads.
func TestGetPayloadFilesCleansOutput(t *testing.T) {
	payloadExtractors(t, func(t *testing.T, archived bool) {
		base := linkFixture(t)
		out := filepath.Join(base, "out")
		mustDo(t, os.Symlink("../outside", filepath.Join(out, "alias")))
		payload := []byte("new")
		if archived {
			payload = appleArchive([]archiveMember{{"new", payload}})
		}
		ota := memberOTA(t,
			archiveMember{"AssetData/payloadv2/payload.000", payload},
			archiveMember{payloadLinksName, []byte("=new\n+second\n")})
		var calls []string
		mustDo(t, ota.GetPayloadFilesWithCallback(".", "",
			filepath.Join(out, "alias")+string(filepath.Separator)+"..",
			func(dst string) { calls = append(calls, dst) }))
		want := []string{filepath.Join(out, "new"), filepath.Join(out, "second")}
		if !slices.Equal(calls, want) {
			t.Errorf("calls = %q, want %q", calls, want)
		}
		checkTree(t, base, "out/", "out/alias", "out/carrier", "out/new", "out/second",
			"outside/", "outside/kept")
	})
}

func TestGetPayloadFilesMergesFolders(t *testing.T) {
	payloadExtractors(t, func(t *testing.T, archived bool) {
		var members []archiveMember
		for n, name := range []string{"a/b/one", "a/b/two", "a/three"} {
			payload := []byte(name)
			if archived {
				payload = appleArchive([]archiveMember{{name, payload}})
			}
			members = append(members,
				archiveMember{fmt.Sprintf("AssetData/payloadv2/payload.%03d", n), payload})
		}
		t.Chdir(t.TempDir())
		var calls []string
		mustDo(t, memberOTA(t, members...).GetPayloadFilesWithCallback(".", "", "out",
			func(dst string) { calls = append(calls, filepath.ToSlash(dst)) }))
		want := []string{"out/a/b/one", "out/a/b/two", "out/a/three"}
		if !slices.Equal(calls, want) {
			t.Errorf("calls = %q, want %q", calls, want)
		}
		checkTree(t, "out", "a/", "a/b/", "a/b/one", "a/b/two", "a/three")
		info, err := os.Stat("out/a/b")
		mustDo(t, err)
		if info.Mode().Perm()&^0o750 != 0 {
			t.Errorf("folder has mode %v, want at most 0750", info.Mode())
		}
	})
}

// The first file of a payload is usually longer than the block that it starts in.
func TestOpenInPayloadFirstFileContinues(t *testing.T) {
	archive := appleArchive([]archiveMember{{"System/first", bytes.Repeat([]byte("x"), 100)}})
	ota := memberOTA(t, archiveMember{
		"AssetData/payloadv2/payload.000", pbzxStream(t, archive[:len(archive)-50], false),
	})
	mustDo(t, ota.initPayloadMap())
	if got := ota.payloadMap["AssetData/payloadv2/payload.000"]; got != "System/first" {
		t.Errorf("payload starts with %q, want System/first", got)
	}
}

// The size of a block is checked against the payload before it is allocated.
func TestOpenInPayloadRefusesBlockSize(t *testing.T) {
	for _, size := range []uint64{1 << 50, math.MaxUint64} {
		stream := pbzxStream(t, []byte("synthetic"), false)
		binary.BigEndian.PutUint64(stream[20:], size)
		ota := memberOTA(t, archiveMember{"AssetData/payloadv2/payload.000", stream})
		if err := ota.initPayloadMap(); err == nil || !strings.Contains(err.Error(), "pbzx block") {
			t.Errorf("block of %d bytes: error = %v", size, err)
		}
	}
}

// Only a file at the top level of an OTA that was cut short may be incomplete.
func TestNewOTARefusesCutNestedArchive(t *testing.T) {
	nested := appleArchive([]archiveMember{{"member", []byte("contents")}})
	nested = nested[:len(nested)-1]
	fields := binary.LittleEndian.AppendUint16([]byte("TYP1MYOP1EDATA"), uint16(len(nested)))
	archive := binary.LittleEndian.AppendUint16([]byte("AA01"), uint16(6+len(fields)))
	archive = append(append(archive, fields...), nested...)
	_, err := NewOTA(bytes.NewReader(archive), int64(len(archive)))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("error = %v, want io.ErrUnexpectedEOF", err)
	}
}

// encryptOTA writes archive as an AEA file whose name holds label, and returns
// its path and base64 key.
func encryptOTA(t *testing.T, archive []byte, label string) (path, key string) {
	t.Helper()
	raw := bytes.Repeat([]byte{0xfb}, 32) // its base64 has characters a file name changes
	dir := t.TempDir()
	plain := filepath.Join(dir, "ota")
	mustDo(t, os.WriteFile(plain, archive, 0o600))
	mustDo(t, aea.Encrypt(plain, &aea.EncryptConfig{Output: dir, SymmetricKey: raw}))
	key = base64.StdEncoding.EncodeToString(raw)
	if label == "key" {
		label = "[" + base64.URLEncoding.EncodeToString(raw) + "]"
	}
	path = filepath.Join(dir, "ota_"+label+".aea")
	mustDo(t, os.Rename(plain+".aea", path))
	return path, key
}

// noTempDir makes every use of the folder for temporary files fail.
func noTempDir(t *testing.T) {
	t.Helper()
	testutil.SetTempDir(t, filepath.Join(t.TempDir(), "missing"))
}

// memberContents reads every member of a, raw and decoded.
func memberContents(t *testing.T, a *AA) []string {
	t.Helper()
	var out []string
	for _, file := range a.Files() {
		if file.IsDir() {
			out = append(out, file.Name())
			continue
		}
		for _, decomp := range []bool{false, true} {
			f, err := a.Open(file.Name(), decomp)
			mustDo(t, err)
			data, err := io.ReadAll(f)
			mustDo(t, errors.Join(err, f.Close()))
			out = append(out, fmt.Sprintf("%s %d %t %x", file.Name(), file.Size(), decomp, data))
		}
	}
	return out
}

func TestOpenEncryptedInPlace(t *testing.T) {
	members := []archiveMember{
		{"AssetData/first", []byte("one")},
		{"AssetData/packed", pbzxStream(t, []byte("payload"), false)},
	}
	for i := range 40 { // the archive takes more than one 1 MiB segment
		data := bytes.Repeat([]byte{byte(i)}, 60_000)
		members = append(members, archiveMember{fmt.Sprintf("AssetData/long%d", i), data})
	}
	for format, archive := range map[string][]byte{
		"aa": appleArchive(members), "zip": zipMembers(t, zip.Deflate, members...),
	} {
		want, err := NewOTA(bytes.NewReader(archive), int64(len(archive)))
		mustDo(t, err)
		contents := memberContents(t, want)
		for _, label := range []string{"explicit", "key"} {
			t.Run(format+"/"+label, func(t *testing.T) {
				name, key := encryptOTA(t, archive, label)
				noTempDir(t)
				conf := &Config{SymmetricKey: key}
				if label == "key" {
					conf = nil
				}
				a, err := Open(name, conf)
				mustDo(t, err)
				if got := memberContents(t, a); !slices.Equal(got, contents) {
					t.Error("members differ from those of the plain OTA")
				}
				mustDo(t, a.Close())
				if err := a.Close(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("second close = %v, want os.ErrClosed", err)
				}
			})
		}
	}
}

func openFileCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Skipf("cannot count open files: %v", err)
	}
	return len(entries)
}

func TestOpenEncryptedFailures(t *testing.T) {
	wrong := base64.StdEncoding.EncodeToString(make([]byte, 32))
	archive := appleArchive([]archiveMember{{"member", []byte("data")}})
	for name, test := range map[string]struct {
		archive    []byte
		label, key string
		phase      Phase
	}{
		"wrong key":            {archive, "", wrong, PhaseAEADecrypt},
		"explicit before name": {archive, "key", wrong, PhaseAEADecrypt},
		"key not base64":       {archive, "", "?", PhaseAEADecrypt},
		"name not base64":      {archive, "[?]", "", PhaseAEADecrypt},
		"no key":               {archive, "", "", PhaseAEADecrypt},
		"not an OTA":           {[]byte("something else"), "key", "", PhaseOTAOpen},
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := encryptOTA(t, test.archive, test.label)
			noTempDir(t)
			before := openFileCount(t)
			a, err := Open(path, &Config{SymmetricKey: test.key})
			phase, ok := errors.AsType[*PhaseError](err)
			if a != nil || !ok || phase.Phase != test.phase {
				t.Fatalf("got %v, error %v, want phase %s", a, err, test.phase)
			}
			hint := strings.Contains(err.Error(), "try providing --key-val")
			if hint != (test.phase == PhaseAEADecrypt) {
				t.Errorf("unexpected message: %v", err)
			}
			if after := openFileCount(t); after != before {
				t.Errorf("%d open files, want %d", after, before)
			}
		})
	}
}
