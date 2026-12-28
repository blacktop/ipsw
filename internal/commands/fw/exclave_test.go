package fw

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/bundle"
)

func TestExtractExclaveCoresUnsupportedBundleType(t *testing.T) {
	var data bytes.Buffer
	header := bundle.Header{
		Unknown1: 0x200,
		Unknown2: 0x1400,
		Magic:    [4]byte{'D', 'N', 'U', 'B'},
		Type:     4,
	}
	if err := binary.Write(&data, binary.LittleEndian, header); err != nil {
		t.Fatalf("failed to write test bundle header: %v", err)
	}
	if err := binary.Write(&data, binary.LittleEndian, bundle.Type4{}); err != nil {
		t.Fatalf("failed to write test bundle type 4 header: %v", err)
	}

	_, err := ExtractExclaveCores(data.Bytes(), t.TempDir())
	if !errors.Is(err, ErrUnsupportedExclaveAppBundleType) {
		t.Fatalf("expected unsupported bundle type error, got %v", err)
	}
}

type testConfig struct {
	Unk1, Unk2   int
	Assets       []testAsset
	TOC          []testTOC
	Compartments []testCompartment
}

type testAsset struct {
	Name               asn1.RawValue
	Type, Offset, Size int
}

type testTOC struct {
	Index int
	Entry asn1.RawValue `asn1:"optional"`
}

type testCompartment struct {
	AppUID   int
	Metadata []testMetadata
}

type testMetadata struct{ Key, Value asn1.RawValue }

type testCore struct{ typ, name string }

const (
	testURST    = 0x1000
	testPayload = 0x4000
	testSecOff  = testPayload + 0x100
	testAssetAt = testPayload + 0x200
)

func rawBytes(b []byte) asn1.RawValue {
	return asn1.RawValue{Tag: asn1.TagOctetString, Bytes: b}
}

// testMachO is a Mach-O header with one empty __TEXT segment.
func testMachO(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	seg := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 72}
	copy(seg.Name[:], "__TEXT")
	for _, v := range []any{
		[]uint32{uint32(types.Magic64), uint32(types.CPUArm64), 0, 2, 1, 72, 0, 0}, seg,
	} {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func testComponent(core testCore, macho int) testCompartment {
	var c testCompartment
	add := func(key string, value []byte) {
		c.Metadata = append(c.Metadata, testMetadata{rawBytes([]byte(key)), rawBytes(value)})
	}
	num := func(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
	add("__COMPONENTNAME", []byte(core.name))
	add("__COMPONENTTYPE", []byte(core.typ))
	add("__MACHOTEXTOFF", num(testPayload))
	add("__MACHOTEXTSZ", num(macho))
	add("__MACHO__TEXTOFF", num(testSecOff))
	add("__MACHO__TEXTSZ", num(4))
	return c
}

// testBundle builds a type 4 bundle. Every core but the first has one asset.
func testBundle(t *testing.T, asset string, cores ...testCore) []byte {
	t.Helper()
	macho := testMachO(t)
	entry, err := asn1.Marshal(struct {
		Name asn1.RawValue
		Type int
	}{rawBytes([]byte(asset)), 2})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig{Assets: []testAsset{
		{Name: rawBytes([]byte("header")), Type: 1, Offset: testPayload, Size: len(macho)},
		{Name: rawBytes([]byte("asset")), Type: 2, Offset: testAssetAt, Size: 4},
	}}
	for idx, core := range cores {
		cfg.TOC = append(cfg.TOC, testTOC{Index: idx, Entry: asn1.RawValue{
			Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: entry,
		}})
		cfg.Compartments = append(cfg.Compartments, testComponent(core, len(macho)))
	}
	return encodeBundle(t, cfg, macho)
}

func encodeBundle(t *testing.T, cfg testConfig, macho []byte) []byte {
	t.Helper()
	config, err := asn1.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t4 := bundle.Type4{ConfigSz: uint64(len(config))}
	t4.Ranges[0].Name = [4]byte{'t', 's', 'r', 'u'}
	t4.Ranges[0].Offset = testURST
	t4.Ranges[0].Size = testPayload - testURST
	var head bytes.Buffer
	for _, v := range []any{bundle.Header{Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 4}, t4} {
		if err := binary.Write(&head, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	data := make([]byte, testAssetAt+4)
	copy(data, head.Bytes())
	copy(data[testURST:], config)
	copy(data[testPayload:], macho)
	copy(data[testSecOff:], "code")
	copy(data[testAssetAt:], "attr")
	return data
}

var testKernel = testCore{"SYSTEM", "kernel"}

func TestExtractExclaveCores(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	data := testBundle(t, "brkr", testKernel, testCore{"APP", "hello.app"})

	got, err := ExtractExclaveCores(data, out)
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(out, "APP", "hello.app")
	want := []string{filepath.Join(out, "SYSTEM", "kernel"), app, app + ".brkr"}
	if !slices.Equal(got, want) {
		t.Fatalf("outputs = %q, want %q", got, want)
	}
	for i, content := range []string{"code", "code", "attr"} {
		file, err := os.ReadFile(want[i])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(file, []byte(content)) {
			t.Errorf("%s = %q, want prefix %q", want[i], file, content)
		}
	}
}

func TestExtractExclaveCoresRejectsUnsafeNames(t *testing.T) {
	unsafe := []string{"", ".", "..", "../escape", "a/b", `a\b`, "a\x00b"}
	for _, part := range unsafe {
		for _, core := range []testCore{{part, "name"}, {"APP", part}} {
			base := t.TempDir()
			out := filepath.Join(base, "out")
			data := testBundle(t, "a", testKernel, core)
			if _, err := ExtractExclaveCores(data, out); err == nil {
				t.Errorf("core %q: no error", core)
			}
			if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("core %q: output folder was written: %v", core, err)
			}
		}
	}
}

func TestExtractExclaveCoresRejectsUnsafeAssetName(t *testing.T) {
	for _, asset := range []string{"", ".", "..", "/../../../escape", "a/b", `a\b`, "a\x00b"} {
		base := t.TempDir()
		data := testBundle(t, asset, testKernel, testCore{"APP", "name"})
		if _, err := ExtractExclaveCores(data, filepath.Join(base, "out")); err == nil {
			t.Errorf("asset %q: no error", asset)
		}
		entries, err := os.ReadDir(base)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("asset %q: wrote before refusing: %v", asset, entries)
		}
	}
}

func TestExtractExclaveCoresRejectsSymlinkEscape(t *testing.T) {
	for _, tt := range []struct{ name, link, target string }{
		{"type folder", "APP", "."},
		{"core", "APP/name", "victim"},
		{"dangling core", "APP/name", "new"},
		{"asset", "APP/name.brkr", "victim"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, outside := t.TempDir(), t.TempDir()
			victim := filepath.Join(outside, "victim")
			if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(out, tt.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, tt.target), link); err != nil {
				t.Fatal(err)
			}

			data := testBundle(t, "brkr", testKernel, testCore{"APP", "name"})
			if _, err := ExtractExclaveCores(data, out); err == nil {
				t.Fatal("no error")
			}
			checkOnlyVictim(t, outside)
		})
	}
}

// checkOnlyVictim fails unless outside still holds only its untouched victim.
func checkOnlyVictim(t *testing.T, outside string) {
	t.Helper()
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(outside, "victim"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || string(got) != "keep" {
		t.Fatalf("outside folder changed: %v, victim = %q", entries, got)
	}
}

func TestExtractExclaveCoresRejectsOversizedSection(t *testing.T) {
	data := testBundle(t, "brkr", testKernel)
	_, err := ExtractExclaveCores(data[:testSecOff+2], t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "exceed the") {
		t.Fatalf("error = %v, want a bounds error", err)
	}
}
