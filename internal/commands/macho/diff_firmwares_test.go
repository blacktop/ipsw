package macho

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/pkg/bundle"
	"github.com/blacktop/ipsw/pkg/img4"
	"golang.org/x/sync/semaphore"
)

type fakeMember struct {
	name string
	data []byte
}

func fakeIPSW(t *testing.T, members ...fakeMember) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, member := range members {
		f, err := w.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fake.ipsw")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fakeIm4p(t *testing.T, payload []byte) []byte {
	t.Helper()
	conf := &img4.CreatePayloadConfig{Type: "fake", Version: "1", Data: payload}
	p, err := img4.CreatePayload(conf)
	if err != nil {
		t.Fatal(err)
	}
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fakeFirmware(t *testing.T, id byte) []byte {
	t.Helper()
	return fakeIm4p(t, syntheticMachO(t, types.MH_EXECUTE, id))
}

func unsupportedBundle(t *testing.T, id uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	header := bundle.Header{Unknown1: id, Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 4}
	for _, value := range []any{header, bundle.Type4{}} {
		if err := binary.Write(&buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	return fakeIm4p(t, buf.Bytes())
}

var firmwareConfig = &DiffConfig{Markdown: true, DiffTool: "go", Verbose: true}

func TestDiffFirmwares(t *testing.T) {
	const exclave = "exclavecore_bundle.fake.im4p"
	oldMembers := []fakeMember{
		{"twice.im4p", fakeFirmware(t, 0x70)}, // the last one of the name counts
		{"twice.im4p", fakeFirmware(t, 0x71)},
		{"shadowed.im4p", fakeFirmware(t, 0x72)},
		{"shadowed.im4p", fakeFirmware(t, 0x73)},
		{"gone.im4p", fakeFirmware(t, 1)},
		{"also gone.im4p", fakeFirmware(t, 1)},
		{exclave, unsupportedBundle(t, 1)},
	}
	newMembers := []fakeMember{
		{exclave, unsupportedBundle(t, 2)},
		{"shadowed.im4p", fakeFirmware(t, 0x73)},
		{"twice.im4p", fakeFirmware(t, 0x71)},
		{"twice.im4p", fakeFirmware(t, 0x74)},
		{"new.im4p", fakeFirmware(t, 1)},
		{"also new.im4p", fakeFirmware(t, 1)},
		{"data.im4p", fakeIm4p(t, []byte("not a Mach-O"))},
	}
	updated := []string{"twice.im4p"}
	for i := range 40 {
		name := fmt.Sprintf("changed%02d.im4p", i)
		updated = append(updated, name)
		oldMembers = append(oldMembers, fakeMember{name, fakeFirmware(t, byte(i))})
		newMembers = append(newMembers, fakeMember{name, fakeFirmware(t, byte(i+1))})
	}
	slices.Sort(updated)

	oldIPSW, newIPSW := fakeIPSW(t, oldMembers...), fakeIPSW(t, newMembers...)
	diff, err := DiffFirmwares(oldIPSW, newIPSW, firmwareConfig)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"also new.im4p", "new.im4p"}; !slices.Equal(diff.New, want) {
		t.Errorf("New = %q, want %q", diff.New, want)
	}
	if want := []string{"also gone.im4p", "gone.im4p"}; !slices.Equal(diff.Removed, want) {
		t.Errorf("Removed = %q, want %q", diff.Removed, want)
	}
	if got := slices.Sorted(maps.Keys(diff.Updated)); !slices.Equal(got, updated) {
		t.Errorf("Updated = %q, want %q", got, updated)
	}
}

// Garbage cannot be decoded, so the diff succeeds only if it is not tried.
func TestDiffFirmwaresSkipsUnchanged(t *testing.T) {
	same := fakeMember{"same.im4p", []byte("garbage")}
	diff, err := DiffFirmwares(fakeIPSW(t, same), fakeIPSW(t, same), firmwareConfig)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.New)+len(diff.Removed)+len(diff.Updated) != 0 {
		t.Errorf("DiffFirmwares() = %+v, want no difference", diff)
	}
}

func TestDiffFirmwaresReportsFirstError(t *testing.T) {
	var broken []fakeMember
	for i := range 40 {
		broken = append(broken, fakeMember{fmt.Sprintf("m%02d.im4p", i), []byte("garbage")})
	}
	broken[0].data, broken[1].data = fakeFirmware(t, 1), fakeFirmware(t, 2)
	for range 20 {
		_, err := DiffFirmwares(fakeIPSW(t), fakeIPSW(t, broken...), firmwareConfig)
		if err == nil || !strings.Contains(err.Error(), "m02.im4p") {
			t.Fatalf("DiffFirmwares() = %v, want the error of m02.im4p", err)
		}
	}
}

func TestDiffIm4pRecoversPanic(t *testing.T) {
	memory := semaphore.NewWeighted(im4pMemory)
	pair := search.Im4pPair{Name: "fake.im4p", New: new(zip.File)} // has no archive to read
	if err := diffIm4p(pair, firmwareConfig, memory).err; err == nil ||
		!strings.Contains(err.Error(), "fake.im4p") {
		t.Errorf("diffIm4p() = %v, want an error that names the member", err)
	}
	if !memory.TryAcquire(im4pMemory) {
		t.Error("the memory was not released")
	}
}

func TestIm4pMemoryNeed(t *testing.T) {
	member := func(size uint64) *zip.File {
		return &zip.File{FileHeader: zip.FileHeader{UncompressedSize64: size}}
	}
	for _, tt := range []struct {
		pair search.Im4pPair
		want int64
	}{
		{search.Im4pPair{Old: member(10)}, 40},
		{search.Im4pPair{Old: member(10), New: member(20)}, 80},
		{search.Im4pPair{New: member(1 << 40)}, im4pMemory},
		{search.Im4pPair{New: member(1<<64 - 1)}, im4pMemory},
	} {
		if got := im4pMemoryNeed(tt.pair); got != tt.want {
			t.Errorf("im4pMemoryNeed() = %d, want %d", got, tt.want)
		}
	}
}

func TestGeneratedExclaveKeyFromSkippedBundle(t *testing.T) {
	skipped := map[string]struct{}{
		"Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p": {},
	}

	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "generated exclave app key",
			path: "Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p/exclave_sharedcache",
			want: true,
		},
		{
			name: "base bundle member",
			path: "Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p",
			want: false,
		},
		{
			name: "different bundle variant",
			path: "Firmware/image4/exclavecore_bundle.t8150.RELEASE.restore.im4p/exclave_sharedcache",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatedExclaveKeyFromSkippedBundle(tt.path, skipped); got != tt.want {
				t.Fatalf("generatedExclaveKeyFromSkippedBundle(%q) = %t, want %t", tt.path, got, tt.want)
			}
		})
	}
}

// The Mach-Os of an unsupported bundle are unknown, so those that only the other
// side has are neither new nor removed.
func TestIm4pDifferUnsupportedBundle(t *testing.T) {
	const member = "exclavecore_bundle.fake.im4p"
	files, err := zip.OpenReader(fakeIPSW(t, fakeMember{member, unsupportedBundle(t, 1)}))
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	newDiffer := func() *im4pDiffer {
		return &im4pDiffer{
			conf:       firmwareConfig,
			old:        make(map[string]*DiffInfo),
			oldSkipped: make(map[string]struct{}),
			newSkipped: make(map[string]struct{}),
		}
	}

	d := newDiffer()
	d.old[member+"/exclave_fake"] = new(DiffInfo)
	d.old[member+"/other"] = new(DiffInfo)
	if err := d.run(search.Im4pPair{Name: member, New: files.File[0]}); err != nil {
		t.Fatal(err)
	}
	if want := []string{member + "/other"}; !slices.Equal(d.diff.Removed, want) {
		t.Errorf("Removed = %q, want %q", d.diff.Removed, want)
	}

	d = newDiffer()
	if err := d.run(search.Im4pPair{Name: member, Old: files.File[0]}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{member + "/exclave_fake", member + "/other"} {
		if err := d.compare(key, nil); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{member + "/other"}; !slices.Equal(d.diff.New, want) {
		t.Errorf("New = %q, want %q", d.diff.New, want)
	}
}
