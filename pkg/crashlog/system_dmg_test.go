package crashlog

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/blacktop/go-macho/types"
	gplist "github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/plist"
)

// This archive contains only hand-authored metadata and a minimal synthetic
// kernel. Its absent DMGs expose which SystemOS each symbolication path selects
// without invoking a disk-image mount.
func symbolicationMultiSystemIPSW(t *testing.T) string {
	t.Helper()
	manifest := plist.BuildManifest{
		ProductBuildVersion:   "99A1",
		SupportedProductTypes: []string{"Mac99,1", "Mac99,2"},
	}
	for idx, product := range manifest.SupportedProductTypes {
		manifest.BuildIdentities = append(manifest.BuildIdentities, plist.BuildIdentity{
			ApProductType: product,
			Info:          plist.IdentityInfo{DeviceClass: []string{"j991ap", "j992ap"}[idx]},
			Manifest: map[string]plist.IdentityManifest{
				"Cryptex1,SystemOS": {Info: map[string]any{"Path": "missing-" + product + ".dmg"}},
				"KernelCache":       {Info: map[string]any{"Path": "kernelcache.synthetic"}},
			},
		})
	}
	metadata, err := gplist.Marshal(manifest, gplist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	// Mach-O 64 header, one LC_SEGMENT_64 with an empty __TEXT.__const
	// section, and a null byte. No functions, UUIDs, or real kernel data.
	kernel := make([]byte, 185)
	for offset, value := range map[int]uint32{
		0: 0xfeedfacf, 4: 0x0100000c, 12: 2, 16: 1, 20: 152,
		32: 0x19, 36: 152, 96: 1, 152: 184,
	} {
		binary.LittleEndian.PutUint32(kernel[offset:], value)
	}
	copy(kernel[40:], "__TEXT")
	binary.LittleEndian.PutUint64(kernel[64:], uint64(len(kernel)))
	binary.LittleEndian.PutUint64(kernel[80:], uint64(len(kernel)))
	copy(kernel[104:], "__const")
	copy(kernel[120:], "__TEXT")
	binary.LittleEndian.PutUint64(kernel[144:], 1)
	payload, err := asn1.Marshal(struct {
		Tag, Type, Version string
		Data               []byte
	}{"IM4P", "krnl", "synthetic", kernel})
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, data := range map[string][]byte{"BuildManifest.plist": metadata, "kernelcache.synthetic": payload} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "synthetic.ipsw")
	if err := os.WriteFile(path, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSymbolicate210SelectsCrashDeviceForFilesystem(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	i := &Ips{Config: &Config{}, Payload: IPSPayload{Product: "Mac99,2"}}
	err := i.Symbolicate210(symbolicationMultiSystemIPSW(t), nil, "")
	if err == nil || !strings.Contains(err.Error(), "failed to scan files in SystemOS missing-Mac99,2.dmg") {
		t.Fatalf("expected selected SystemOS scan to reach the absent image, got %v", err)
	}
}

func TestOpenDSCsSelectsDevice(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	archive := symbolicationMultiSystemIPSW(t)
	i := &Ips{Config: &Config{}, Payload: IPSPayload{Product: "Mac99,2"}}
	for _, device := range []string{i.Payload.Product, "Mac99,1"} {
		fs, cleanup, err := i.openDSCs(archive, nil, device)
		if cleanup != nil {
			cleanup()
		}
		if err == nil || !strings.Contains(err.Error(), "missing-"+device+".dmg") || strings.Contains(err.Error(), "multiple SystemOS") {
			t.Fatalf("device %q: expected selected absent image, got %v", device, err)
		}
		if len(fs) != 0 {
			t.Fatalf("opened caches from absent image: %v", fs)
		}
	}
}

// TestOpenSharedCachesOfReport opens the caches of a synthetic IPSW that the
// report names. No Apple data is used.
func TestOpenSharedCachesOfReport(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	first, second, other := types.UUID{4}, types.UUID{5}, types.UUID{6}
	const folder = "System/Library/dyld/dyld_shared_cache_"
	image := testutil.APFSImage(t, map[string]string{
		folder + "arm64e":    string(fakeCacheData(t, first, "first")),
		folder + "arm64e_x1": string(fakeCacheData(t, second, "second")),
	})
	ipsw := testutil.WriteIPSW(t, map[string]testutil.IPSWMember{"system.dmg": {Data: image}},
		map[string]string{"Cryptex1,SystemOS": "system.dmg"})
	empty := testutil.WriteIPSW(t,
		map[string]testutil.IPSWMember{"system.dmg": {Data: testutil.APFSImage(t, nil)}},
		map[string]string{"Cryptex1,SystemOS": "system.dmg"})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		peek   bool
		ipsw   string   // instead of the one with two caches
		dscs   []string // DeviceSupport caches
		images []BinaryImage
		want   []types.UUID
		warn   []string // parts of a warning
		err    error
	}{
		{name: "named cache", images: []BinaryImage{
			{Source: "Process", UUID: first.String()},
			{Source: "SharedCache", UUID: strings.ToLower(second.String())},
		}, want: []types.UUID{second}},
		{name: "dylib to peek at", peek: true, images: []BinaryImage{
			{Source: "SharedCacheLibrary", UUID: fakeDylibUUID(first).String()},
		}, want: []types.UUID{first, second}},
		{name: "dylib alone", ctx: canceled, images: []BinaryImage{{Source: "SharedCacheLibrary"}}},
		{name: "another build", images: []BinaryImage{{Source: "SharedCache", UUID: other.String()}},
			warn: []string{other.String(), first.String(), second.String()}},
		{name: "empty image", ipsw: empty,
			images: []BinaryImage{{Source: "SharedCache", UUID: other.String()}},
			warn:   []string{other.String(), "the IPSW has []"}},
		{name: "no cache image", ctx: canceled, images: []BinaryImage{{Source: "Process"}},
			dscs: []string{filepath.Join(t.TempDir(), "missing")}},
		{name: "canceled", ctx: canceled, images: []BinaryImage{{Source: "SharedCache"}},
			err: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := captureWarnings(t)
			i := &Ips{Config: &Config{Context: tc.ctx, Peek: tc.peek},
				Payload: IPSPayload{BinaryImages: tc.images}}
			s := newPanicSymbolicator(i, cmp.Or(tc.ipsw, ipsw))
			if err := s.openSharedCaches(tc.dscs, ""); !errors.Is(err, tc.err) {
				t.Fatalf("error = %v, want %v", err, tc.err)
			}
			var got []types.UUID
			for _, f := range s.dscs {
				got = append(got, f.UUID)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("opened %v, want %v", got, tc.want)
			}
			for _, part := range tc.warn {
				if text := warnings(); !strings.Contains(text, part) {
					t.Errorf("warnings %q do not contain %q", text, part)
				}
			}
			s.close()
			if slices.ContainsFunc(s.dscs, isOpen) {
				t.Error("left a cache open")
			}
			testutil.WantNoTempFiles(t)
		})
	}
}

func isOpen(f *dyld.File) bool {
	_, err := f.CodeSignature(f.UUID)
	return !errors.Is(err, os.ErrClosed)
}

// captureWarnings returns a func that lists the warnings logged since.
func captureWarnings(t *testing.T) func() string {
	t.Helper()
	logger, ok := log.Log.(*log.Logger)
	if !ok {
		t.Fatalf("unexpected logger %T", log.Log)
	}
	previous, entries := logger.Handler, memory.New()
	logger.Handler = entries
	t.Cleanup(func() { logger.Handler = previous })
	return func() string {
		var text strings.Builder
		for _, entry := range entries.Entries {
			if entry.Level == log.WarnLevel {
				fmt.Fprintln(&text, entry.Message, entry.Fields)
			}
		}
		return text.String()
	}
}
