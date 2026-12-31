package kernelcache

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/plist"
	"github.com/blacktop/lzss"
)

func TestExtractWithInfoTargetsOnlyNamedKernelcache(t *testing.T) {
	ipswPath := writeStoredZip(t, []zipMember{
		{"Firmware/kernelcache.release.other", []byte("deliberately invalid IMG4")},
	})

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
	data, _ := kernelcacheIm4p(t, "image")
	ip := writeStoredZip(t, []zipMember{{"kernelcache.release.a", data}})
	wantErr := errors.New("injected removal failure")
	removed := false
	_, err := extractKernelcachesWithCleanup(&info.Info{}, ip, t.TempDir(), nil, func(path string) error {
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

// lzssCache returns a kernelcache that holds comp after a header with the given sizes.
func lzssCache(t *testing.T, comp []byte, compressed, uncompressed uint32) *CompressedCache {
	t.Helper()
	data, err := binary.Append(nil, binary.BigEndian, lzss.Header{
		CompressionType: lzss.CompressionType, Signature: lzss.Signature,
		CompressedSize: compressed, UncompressedSize: uncompressed,
	})
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, comp...)
	return &CompressedCache{Magic: data[:4], Size: len(data), Data: data}
}

func TestDecompressDataLZSS(t *testing.T) {
	plain := bytes.Repeat([]byte("fake kernel "), 100) // 1200 bytes
	comp := lzss.Compress(plain)
	size := uint32(len(comp))
	maxSize := size*144/17 + 18
	for _, tt := range []struct {
		name                     string
		compressed, uncompressed uint32
		wantErr                  string
	}{
		{"exact sizes", size, 1200, ""},
		{"compressed size over the data after the header", size + 1, 1200,
			fmt.Sprintf("compressed_size: %d is greater than remaining_size: %d", size+1, size)},
		{"impossible uncompressed size", size, maxSize + 1,
			fmt.Sprintf("uncompressed size %d exceeds max", maxSize+1)},
		{"output too short", size, 1201, "got 1200 bytes, want 1201"},
		{"output too long", size, 1199, "exceeds expected size 1199"},
		{"truncated stream", size - 1, 1200, "unexpected EOF"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecompressData(lzssCache(t, comp, tt.compressed, tt.uncompressed))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("DecompressData() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("DecompressData() = %d bytes, %v; want the %d-byte sample",
					len(got), err, len(plain))
			}
		})
	}
}

func TestDecompressDataRejectsShortInput(t *testing.T) {
	magic := binary.LittleEndian.AppendUint64(nil, uint64(types.Magic64))
	for size := 4; size < 8; size++ {
		cc := &CompressedCache{Magic: magic[:4], Size: size, Data: magic[:size]}
		if _, err := DecompressData(cc); err == nil {
			t.Errorf("DecompressData() of %d bytes succeeded", size)
		}
	}
	cc := &CompressedCache{Magic: magic[:4], Size: 8, Data: magic}
	if got, err := DecompressData(cc); err != nil || !bytes.Equal(got, magic) {
		t.Errorf("DecompressData() of 8 bytes = %x, %v; want it unchanged", got, err)
	}
}

// kernelcacheIm4p wraps an uncompressed image that ends in tag.
func kernelcacheIm4p(t *testing.T, tag string) (member []byte, image string) {
	t.Helper()
	data := append(binary.LittleEndian.AppendUint64(nil, uint64(types.Magic64)), tag...)
	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type: img4.IM4P_KERNELCACHE, Version: "test", Data: data, Compression: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	if member, err = payload.Marshal(); err != nil {
		t.Fatal(err)
	}
	return member, string(data)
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

// checkDir fails unless dir holds exactly the files in want, by name.
func checkDir(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(want) {
		t.Errorf("%s holds %v, %v; want %d files", dir, entries, err, len(want))
	}
	for name, content := range want {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != content {
			t.Errorf("%s = %q, %v; want %q", name, data, err, content)
		}
	}
}

func TestExtractKernelcachesInParallel(t *testing.T) {
	manifest := &plist.BuildManifest{}
	var members []zipMember
	dest := t.TempDir()
	want := make(map[string]string)
	wantDevices := make(map[string][]string)
	for n := range 12 {
		name, device := fmt.Sprintf("kernelcache.release.b%02d", n), fmt.Sprintf("iPhone%d,1", n+1)
		manifest.BuildIdentities = append(manifest.BuildIdentities, plist.BuildIdentity{
			ApProductType: device,
			Info:          plist.IdentityInfo{DeviceClass: device},
			Manifest: map[string]plist.IdentityManifest{
				"KernelCache": {Info: map[string]any{"Path": name}},
			},
		})
		data, image := kernelcacheIm4p(t, name)
		members = append(members, zipMember{name, data})
		want["kernelcache.release."+device] = image
		wantDevices[filepath.Join(dest, "kernelcache.release."+device)] = []string{device}
	}
	// A later member with the same output name wins.
	data, image := kernelcacheIm4p(t, "replacement")
	members = append(members, zipMember{"Other/kernelcache.release.b03", data})
	want["kernelcache.release.iPhone4,1"] = image
	existing := filepath.Join(dest, "kernelcache.release.iPhone1,1")
	if err := os.WriteFile(existing, []byte("earlier output"), 0o600); err != nil {
		t.Fatal(err)
	}

	i := &info.Info{Plists: &plist.Plists{BuildManifest: manifest}}
	artifacts, err := ExtractWithInfo(i, writeStoredZip(t, members), dest)
	if err != nil || !maps.EqualFunc(artifacts, wantDevices, slices.Equal[[]string]) {
		t.Fatalf("artifacts = %v, %v; want %v", artifacts, err, wantDevices)
	}
	checkDir(t, dest, want)
	if fi, err := os.Stat(existing); err != nil || fi.Mode() != 0o600 {
		t.Errorf("replaced output: %v, %v; want mode 0600", fi, err)
	}
}

func TestExtractKernelcachesFailurePublishesNothing(t *testing.T) {
	good, _ := kernelcacheIm4p(t, "good")
	damaged, _ := kernelcacheIm4p(t, "checksum-target")
	for name, tt := range map[string]struct {
		bad  []byte
		want string
	}{
		"not IMG4": {[]byte("not IMG4"), "failed to parse im4p kernelcache data"},
		"checksum": {damaged, zip.ErrChecksum.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			ipsw := writeStoredZip(t, []zipMember{
				{"kernelcache.release.g0", good}, {"kernelcache.release.g1", good},
				{"kernelcache.release.bad", tt.bad}, {"kernelcache.release.g2", good},
			})
			raw, err := os.ReadFile(ipsw)
			if err != nil {
				t.Fatal(err)
			}
			raw = bytes.Replace(raw, []byte("checksum-target"), []byte("Checksum-target"), 1)
			if err := os.WriteFile(ipsw, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			existing := filepath.Join(dest, "kernelcache.release.g0")
			if err := os.WriteFile(existing, []byte("keep me"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = ExtractWithInfo(&info.Info{}, ipsw, dest)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			checkDir(t, dest, map[string]string{"kernelcache.release.g0": "keep me"})
		})
	}
}

// Every member is larger than the budget, so each has to wait for the one before
// it to give the whole budget back.
func TestStageKernelcachesOverBudget(t *testing.T) {
	data, image := kernelcacheIm4p(t, "image")
	var members []zipMember
	want := make(map[string]string)
	for n := range 8 {
		members = append(members, zipMember{fmt.Sprintf("kernelcache.release.%d", n), data})
		want[strconv.Itoa(n)] = image
	}
	zr, err := zip.OpenReader(writeStoredZip(t, members))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	stage := t.TempDir()
	jobs := planKernelcacheJobs(&info.Info{}, zr.File, "", nil)
	if err := stageKernelcaches(jobs, stage, kernelcacheWeight); err != nil {
		t.Fatal(err)
	}
	checkDir(t, stage, want)
}
