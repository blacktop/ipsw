package kernelcache

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/plist"
)

func TestExtractWithInfoTargetsOnlyNamedKernelcache(t *testing.T) {
	ipswPath := filepath.Join(t.TempDir(), "test.ipsw")
	f, err := os.Create(ipswPath)
	if err != nil {
		t.Fatalf("Create(%s): %v", ipswPath, err)
	}
	zw := zip.NewWriter(f)
	member, err := zw.Create("Firmware/kernelcache.release.other")
	if err != nil {
		t.Fatalf("Create kernelcache member: %v", err)
	}
	if _, err := member.Write([]byte("deliberately invalid IMG4")); err != nil {
		t.Fatalf("Write kernelcache member: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close zip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close IPSW: %v", err)
	}

	out, err := ExtractWithInfo(&info.Info{}, ipswPath, t.TempDir(), "Firmware/kernelcache.release.target")
	if err != nil {
		t.Fatalf("ExtractWithInfo(nonmatching target): %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("ExtractWithInfo(nonmatching target) extracted %d members, want 0", len(out))
	}
	// A sibling board can use the same basename in another directory. A
	// manifest path must not fall back to matching that sibling by basename.
	out, err = ExtractWithInfo(&info.Info{}, ipswPath, t.TempDir(), "OtherBoard/kernelcache.release.other")
	if err != nil || len(out) != 0 {
		t.Fatalf("ExtractWithInfo(sibling path) = %v, %v; want no matches", out, err)
	}

	_, err = ExtractWithInfo(&info.Info{}, ipswPath, t.TempDir(), "Firmware/kernelcache.release.other")
	if err == nil || !strings.Contains(err.Error(), "failed to parse im4p kernelcache data") {
		t.Fatalf("ExtractWithInfo(matching target) error = %v, want IMG4 parse error", err)
	}
}

func TestExtractKernelcachesReportsOwnedCleanupFailure(t *testing.T) {
	ip := filepath.Join(t.TempDir(), "empty.ipsw")
	f, err := os.Create(ip)
	if err != nil {
		t.Fatal(err)
	}
	if err := zip.NewWriter(f).Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("injected removal failure")
	removed := false
	_, err = extractKernelcachesWithCleanup(&info.Info{}, ip, t.TempDir(), nil, func(path string) error {
		removed = true
		return errors.Join(os.RemoveAll(path), wantErr)
	})
	if !removed || !errors.Is(err, wantErr) {
		t.Fatalf("cleanup failure lost: removed=%t err=%v", removed, err)
	}
}

func TestParseImg4DataRejectsEncryptedKernelcache(t *testing.T) {
	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type:        img4.IM4P_KERNELCACHE,
		Version:     "KernelCacheBuilder-test",
		Data:        []byte("encrypted kernel payload"),
		Compression: "none",
		Keybags: []img4.Keybag{
			{
				IV:  []byte("1234567890abcdef"),
				Key: []byte("1234567890abcdef1234567890abcdef"),
			},
		},
	})
	if err != nil {
		t.Fatalf("CreatePayload() error = %v", err)
	}

	data, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	_, err = ParseImg4Data(data)
	if !errors.Is(err, ErrEncryptedKernelCache) {
		t.Fatalf("ParseImg4Data() error = %v, want %v", err, ErrEncryptedKernelCache)
	}
}

func TestThinSingleSliceDropsTrailingPadding(t *testing.T) {
	thin := make([]byte, types.FileHeaderSize64) // an MH_FILESET with no load commands
	(&types.FileHeader{
		Magic: types.Magic64, CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Type: types.MH_FILESET,
	}).Put(thin, binary.LittleEndian)
	const offset = 0x1000
	fat := make([]byte, offset)
	for idx, word := range []uint32{
		types.MagicFat.Int(), 1, // fat_header
		uint32(types.CPUArm64), uint32(types.CPUSubtypeArm64E), offset, uint32(len(thin)), 12, // fat_arch
	} {
		binary.BigEndian.PutUint32(fat[idx*4:], word)
	}
	fat = append(fat, thin...)
	fat = append(fat, bytes.Repeat([]byte{0xaa}, 0x4000)...)

	got, err := thinSingleSlice(fat)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, thin) {
		t.Fatalf("got %#x bytes, want the %#x-byte slice without the padding after it", len(got), len(thin))
	}
	if got, err := thinSingleSlice(thin); err != nil || !bytes.Equal(got, thin) {
		t.Fatalf("thin kernelcache: got %#x bytes, %v; want it unchanged", len(got), err)
	}
}

// kernelcacheIm4p wraps an uncompressed image that ends in tag.
func kernelcacheIm4p(t *testing.T, tag string) (member, image []byte) {
	t.Helper()
	image = binary.LittleEndian.AppendUint64(nil, uint64(types.Magic64))
	image = append(image, tag...)
	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type: img4.IM4P_KERNELCACHE, Version: "test", Data: image, Compression: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	if member, err = payload.Marshal(); err != nil {
		t.Fatal(err)
	}
	return member, image
}

type zipMember struct {
	name string
	data []byte
}

func writeStoredZip(t *testing.T, members []zipMember) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m.name, Method: zip.Store})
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
	ipsw := filepath.Join(t.TempDir(), "test.ipsw")
	if err := os.WriteFile(ipsw, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return ipsw
}

func kernelcacheInfo(boards map[string]string) *info.Info {
	manifest := &plist.BuildManifest{}
	for product, path := range boards {
		manifest.BuildIdentities = append(manifest.BuildIdentities, plist.BuildIdentity{
			ApProductType: product,
			Info:          plist.IdentityInfo{DeviceClass: product},
			Manifest: map[string]plist.IdentityManifest{
				"KernelCache": {Info: map[string]any{"Path": path}},
			},
		})
	}
	return &info.Info{Plists: &plist.Plists{BuildManifest: manifest}}
}

func dirContents(t *testing.T, dir string) map[string]string {
	t.Helper()
	contents := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		if d.IsDir() {
			contents[filepath.Base(path)+"/"] = ""
			return nil
		}
		data, err := os.ReadFile(path)
		contents[filepath.Base(path)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

func byBaseName(artifacts map[string][]string) map[string][]string {
	relative := make(map[string][]string, len(artifacts))
	for path, devices := range artifacts {
		relative[filepath.Base(path)] = devices
	}
	return relative
}

func TestExtractKernelcachesParallelMatchesSerial(t *testing.T) {
	boards := make(map[string]string)
	var members []zipMember
	want := make(map[string]string)
	for n := range 12 {
		name := fmt.Sprintf("kernelcache.release.b%02d", n)
		boards[fmt.Sprintf("iPhone%d,1", n+1)] = name
		data, image := kernelcacheIm4p(t, name)
		members = append(members, zipMember{name, data})
		want[fmt.Sprintf("kernelcache.release.iPhone%d,1", n+1)] = string(image)
	}
	// A later member with the same output name wins.
	data, image := kernelcacheIm4p(t, "replacement")
	members = append(members, zipMember{"Other/kernelcache.release.b03", data})
	want["kernelcache.release.iPhone4,1"] = string(image)
	ipsw := writeStoredZip(t, members)

	previous := runtime.GOMAXPROCS(0)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	var serial map[string][]string
	for _, procs := range []int{1, 8} {
		runtime.GOMAXPROCS(procs)
		dest := filepath.Join(t.TempDir(), "out")
		artifacts, err := ExtractWithInfo(kernelcacheInfo(boards), ipsw, dest)
		if err != nil {
			t.Fatalf("GOMAXPROCS=%d: %v", procs, err)
		}
		if got := dirContents(t, dest); !maps.Equal(got, want) {
			t.Fatalf("GOMAXPROCS=%d wrote %q, want %q", procs, got, want)
		}
		relative := byBaseName(artifacts)
		if serial == nil {
			serial = relative
			continue
		}
		if !maps.EqualFunc(relative, serial, slices.Equal[[]string]) {
			t.Fatalf("parallel artifacts = %v, serial = %v", relative, serial)
		}
	}
	if got := serial["kernelcache.release.iPhone4,1"]; !slices.Equal(got, []string{"iPhone4,1"}) {
		t.Fatalf("replaced member devices = %v, want iPhone4,1", got)
	}
}

func TestExtractKernelcachesFailurePublishesNothing(t *testing.T) {
	var members []zipMember
	for n := range 8 {
		data, _ := kernelcacheIm4p(t, "good")
		members = append(members, zipMember{fmt.Sprintf("kernelcache.release.g%d", n), data})
	}
	members = slices.Insert(members, 4, zipMember{"kernelcache.release.bad", []byte("not IMG4")})
	ipsw := writeStoredZip(t, members)
	dest := t.TempDir()
	existing := filepath.Join(dest, "kernelcache.release.g0")
	if err := os.WriteFile(existing, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	artifacts, err := ExtractWithInfo(&info.Info{}, ipsw, dest)
	if err == nil || !strings.Contains(err.Error(), "failed to parse im4p kernelcache data") {
		t.Fatalf("error = %v, want IMG4 parse error", err)
	}
	if artifacts != nil {
		t.Fatalf("artifacts = %v, want none", artifacts)
	}
	want := map[string]string{"kernelcache.release.g0": "keep me"}
	if got := dirContents(t, dest); !maps.Equal(got, want) {
		t.Fatalf("destination = %q, want %q", got, want)
	}
}

func TestExtractKernelcachesRejectsChecksumMismatch(t *testing.T) {
	data, _ := kernelcacheIm4p(t, "checksum-target")
	ipsw := writeStoredZip(t, []zipMember{{"kernelcache.release.a", data}})
	raw, err := os.ReadFile(ipsw)
	if err != nil {
		t.Fatal(err)
	}
	raw[bytes.Index(raw, []byte("checksum-target"))] = 'C'
	if err := os.WriteFile(ipsw, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractWithInfo(&info.Info{}, ipsw, t.TempDir()); !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("error = %v, want %v", err, zip.ErrChecksum)
	}
}

func TestAdmissionWeightNeverExceedsBudget(t *testing.T) {
	for _, size := range []uint64{0, 1, 34 << 20, kernelcacheBudget, 1<<64 - 1} {
		if got := admissionWeight(size); got < 0 || got > kernelcacheBudget {
			t.Errorf("admissionWeight(%d) = %d, outside [0, %d]", size, got, kernelcacheBudget)
		}
	}
}
