package fw

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math"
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

type testCore struct{ typ, name string }

const (
	testURST    = 0x1000
	testPayload = 0x4000
	testSecOff  = testPayload + 0x100
	testAssetAt = testPayload + 0x200

	testSegOffset = 32 + 40 // the segment's file offset, after the Mach-O header
)

func rawBytes(b []byte) asn1.RawValue {
	return asn1.RawValue{Tag: asn1.TagOctetString, Bytes: b}
}

func encodeAll(t *testing.T, values ...any) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, v := range values {
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

// testBundle builds a type 4 bundle. Every core has the Mach-O header and section
// at testPayload, and every core but the first has one asset.
func testBundle(t *testing.T, asset string, cores ...testCore) []byte {
	t.Helper()
	seg := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 72}
	copy(seg.Name[:], "__TEXT")
	macho := encodeAll(t,
		[]uint32{uint32(types.Magic64), uint32(types.CPUArm64), 0, 2, 1, 72, 0, 0}, seg)
	entry, err := asn1.Marshal(bundle.TocEntryType{Name: rawBytes([]byte(asset)), Type: 2})
	if err != nil {
		t.Fatal(err)
	}
	num := func(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
	cfg := bundle.Config{Assets: []bundle.Asset{
		{Name: rawBytes([]byte("header")), Type: 1, Offset: testPayload, Size: len(macho)},
		{Name: rawBytes([]byte("asset")), Type: 2, Offset: testAssetAt, Size: 4},
	}}
	for idx, core := range cores {
		cfg.TOC = append(cfg.TOC, bundle.TocEntry{Index: idx, Entry: asn1.RawValue{
			Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: entry,
		}})
		var c bundle.Compartment
		for _, md := range []struct {
			key   string
			value []byte
		}{
			{"__COMPONENTNAME", []byte(core.name)}, {"__COMPONENTTYPE", []byte(core.typ)},
			{"__MACHOTEXTOFF", num(testPayload)}, {"__MACHOTEXTSZ", num(len(macho))},
			{"__MACHO__TEXTOFF", num(testSecOff)}, {"__MACHO__TEXTSZ", num(4)},
		} {
			c.Metadata = append(c.Metadata, struct {
				Raw        asn1.RawContent
				Key, Value asn1.RawValue
			}{Key: rawBytes([]byte(md.key)), Value: rawBytes(md.value)})
		}
		cfg.Compartments = append(cfg.Compartments, c)
	}
	config, err := asn1.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t4 := bundle.Type4{ConfigSz: uint64(len(config))}
	t4.Ranges[0].Name = [4]byte{'t', 's', 'r', 'u'}
	t4.Ranges[0].Offset = testURST
	t4.Ranges[0].Size = testPayload - testURST
	data := make([]byte, testAssetAt+4)
	copy(data, encodeAll(t, bundle.Header{Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 4}, t4))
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
	// The section covers the start of the header that is written for the kernel.
	kernel := "code" + string(data[testPayload+4:testPayload+32+72])
	for i, content := range []string{kernel, "code", "attr"} {
		if file, err := os.ReadFile(want[i]); err != nil || string(file) != content {
			t.Errorf("%s = %q, %v; want %q", want[i], file, err, content)
		}
	}
}

func TestExtractExclaveCoresRejectsUnsafeNames(t *testing.T) {
	for _, part := range []string{"", ".", "..", "/../../../escape", "a/b", `a\b`, "a\x00b"} {
		for _, names := range [][3]string{{part, "name", "a"}, {"APP", part, "a"}, {"APP", "name", part}} {
			base := t.TempDir()
			data := testBundle(t, names[2], testKernel, testCore{names[0], names[1]})
			if _, err := ExtractExclaveCores(data, filepath.Join(base, "out")); err == nil {
				t.Errorf("type, name, asset %q: no error", names)
			}
			if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
				t.Errorf("type, name, asset %q: wrote before refusing: %v, %v", names, entries, err)
			}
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
			entries, err := os.ReadDir(outside)
			got, readErr := os.ReadFile(victim)
			if errors.Join(err, readErr) != nil || len(entries) != 1 || string(got) != "keep" {
				t.Fatalf("outside folder changed: %v, victim = %q", entries, got)
			}
		})
	}
}

func TestExtractExclaveCoresRejectsOversizedSection(t *testing.T) {
	data := testBundle(t, "brkr", testKernel)
	_, err := ExtractExclaveCores(data[:testSecOff+2], t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "exceed the") {
		t.Fatalf("error = %v, want a bounds error", err)
	}
}

func TestExtractExclaveCoresKeepsFilesOnFailedRetry(t *testing.T) {
	for _, tt := range []struct {
		name, file, wantErr string
		damage              func(data []byte) []byte
	}{
		{"truncated core", "SYSTEM/kernel", "exceed the",
			func(data []byte) []byte { return data[:testSecOff+2] }},
		{"malformed core header", "SYSTEM/kernel", "failed to parse MachO",
			func(data []byte) []byte { clear(data[testPayload : testPayload+4]); return data }},
		{"unwritable segment offset", "SYSTEM/kernel", "failed to write data",
			func(data []byte) []byte {
				binary.LittleEndian.PutUint64(data[testPayload+testSegOffset:], math.MaxInt64)
				return data
			}},
		{"truncated asset", "APP/hello.app.brkr", "exceed the",
			func(data []byte) []byte { return data[:testAssetAt+2] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out := t.TempDir()
			data := testBundle(t, "brkr", testKernel, testCore{"APP", "hello.app"})
			if _, err := ExtractExclaveCores(data, out); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(out, tt.file)
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ExtractExclaveCores(tt.damage(data), out)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("%s after failed retry = %q, %v; want %q", tt.file, got, err, want)
			}
			if left, err := filepath.Glob(filepath.Join(out, "*", ".*")); err != nil || left != nil {
				t.Errorf("temporary files after failed retry: %v, %v", left, err)
			}
		})
	}
}
