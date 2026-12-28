package search

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/bundle"
	"github.com/blacktop/ipsw/pkg/ftab"
	"github.com/blacktop/ipsw/pkg/img4"
)

type zipMember struct {
	name string
	data []byte
}

func writeZip(t *testing.T, members ...zipMember) string {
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

func openZip(t *testing.T, members ...zipMember) []*zip.File {
	t.Helper()
	r, err := zip.OpenReader(writeZip(t, members...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r.File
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

func encode(t *testing.T, values ...any) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, value := range values {
		if err := binary.Write(&buf, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func fakeMacho(t *testing.T, id byte) []byte {
	t.Helper()
	return encode(t,
		types.FileHeader{
			Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
			NCommands: 1, SizeCommands: 24,
		},
		types.UUIDCmd{LoadCmd: types.LC_UUID, Len: 24, UUID: types.UUID{id}})
}

func fakeFtab(t *testing.T, tag string, entry []byte) []byte {
	t.Helper()
	header := ftab.EntryHeader{Offset: 0x40, Size: uint32(len(entry))}
	copy(header.Tag[:], tag)
	return encode(t, ftab.Header{Magic: ftab.FtabMagic, NumEntries: 1}, header, entry)
}

func unsupportedBundle(t *testing.T) []byte {
	t.Helper()
	return encode(t,
		bundle.Header{Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 4}, bundle.Type4{})
}

func readMember(t *testing.T, f *zip.File) string {
	t.Helper()
	if f == nil {
		return "none"
	}
	r, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPairIm4ps(t *testing.T) {
	oldFiles := openZip(t,
		zipMember{"b.im4p", []byte("first")}, zipMember{"gone.im4p", []byte("gone")},
		zipMember{"./b.im4p", []byte("last")}, zipMember{"other.txt", nil},
		zipMember{"dir.im4p/", nil})
	newFiles := openZip(t,
		zipMember{"b.im4p", []byte("new")}, zipMember{"a/added.im4p", []byte("added")})

	var got [][3]string
	for _, pair := range PairIm4ps(oldFiles, newFiles) {
		got = append(got, [3]string{pair.Name, readMember(t, pair.Old), readMember(t, pair.New)})
	}
	want := [][3]string{
		{"a/added.im4p", "none", "added"}, {"b.im4p", "last", "new"}, {"gone.im4p", "gone", "none"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("PairIm4ps() = %q, want %q", got, want)
	}
}

// sameChecksum returns data of the same size and CRC-32 but other bytes. It
// adds a multiple of the generator polynomial.
func sameChecksum(data []byte) []byte {
	other := bytes.Clone(data)
	const polynomial = 1<<32 | 0x04c11db7
	for bit := range 33 {
		if polynomial>>(32-bit)&1 != 0 {
			other[bit/8] ^= 1 << (bit % 8) // a byte's first bit is its lowest
		}
	}
	return other
}

func TestIm4pPairUnchanged(t *testing.T) {
	data := bytes.Repeat([]byte("fake firmware "), 10000) // more than one read
	collision := sameChecksum(data)
	if crc32.ChecksumIEEE(collision) != crc32.ChecksumIEEE(data) || bytes.Equal(collision, data) {
		t.Fatal("the test data does not collide")
	}
	late := append(bytes.Clone(data[:len(data)-14]), sameChecksum(data[:14])...)
	for _, tt := range []struct {
		name     string
		old, new []byte
		want     bool
	}{
		{"same", data, data, true},
		{"empty", nil, nil, true},
		{"other bytes", data, bytes.ToUpper(data), false},
		{"other size", data, data[1:], false},
		{"same checksum", data, collision, false},
		{"same checksum, late difference", data, late, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pair := Im4pPair{
				Name: "x.im4p",
				Old:  openZip(t, zipMember{"x.im4p", tt.old})[0],
				New:  openZip(t, zipMember{"x.im4p", tt.new})[0],
			}
			if got, err := pair.Unchanged(); err != nil || got != tt.want {
				t.Fatalf("Unchanged() = %t, %v; want %t", got, err, tt.want)
			}
			pair.Old = nil
			if got, err := pair.Unchanged(); err != nil || got {
				t.Fatalf("Unchanged() without an old member = %t, %v", got, err)
			}
		})
	}
}

func TestIm4pPairUnchangedReadError(t *testing.T) {
	files := openZip(t, zipMember{"a.im4p", []byte("a")}, zipMember{"b.im4p", []byte("b")})
	files[1].CRC32 = files[0].CRC32 // the checksum of b is now wrong
	pair := Im4pPair{Name: "b.im4p", Old: files[1], New: files[1]}
	if got, err := pair.Unchanged(); err == nil {
		t.Fatalf("Unchanged() = %t for a damaged member, want an error", got)
	}
}

func TestForEachIm4pInIPSW(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	const exclave = "Firmware/image4/exclavecore_bundle.fake.im4p"
	path := writeZip(t,
		zipMember{"z.im4p", fakeIm4p(t, fakeMacho(t, 1))},
		zipMember{"Firmware/armfw_fake.im4p", fakeIm4p(t, fakeFtab(t, "rkos", fakeMacho(t, 2)))},
		zipMember{exclave, fakeIm4p(t, unsupportedBundle(t))},
		zipMember{"data.im4p", fakeIm4p(t, []byte("not a Mach-O"))},
		zipMember{"z.im4p", fakeIm4p(t, fakeMacho(t, 3))},
	)
	var got, skipped []string
	err := ForEachIm4pInIPSW(path, func(key string, m *macho.File) error {
		got = append(got, key+" "+m.UUID().UUID.String()[:2])
		return nil
	}, func(member string) { skipped = append(skipped, member) })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"z.im4p 03", "Firmware/armfw_fake.im4p/agx_rkos 02"}
	if !slices.Equal(got, want) {
		t.Errorf("got Mach-Os %q, want %q", got, want)
	}
	if !slices.Equal(skipped, []string{exclave}) {
		t.Errorf("skipped %q, want %q", skipped, exclave)
	}
	if left, err := os.ReadDir(os.Getenv("TMPDIR")); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v in the temporary folder", left, err)
	}
}

func TestForEachIm4pInIPSWErrors(t *testing.T) {
	for name, member := range map[string]zipMember{
		"not an im4p": {"a.im4p", []byte("garbage")},
		"not an ftab": {"armfw_a.im4p", fakeIm4p(t, []byte("garbage"))},
		"not a bundle": {
			"exclavecore_bundle.a.im4p", fakeIm4p(t, []byte("garbage")),
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ForEachIm4pInIPSW(writeZip(t, member), nil, nil); err == nil {
				t.Fatal("got no error")
			}
		})
	}
}
