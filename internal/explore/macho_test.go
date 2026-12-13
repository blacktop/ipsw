package explore

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeMachO builds a 64-bit arm64 executable of three load commands: a
// segment with one section, a UUID and a library to load.
func fakeMachO() []byte {
	le := binary.LittleEndian
	name16 := func(s string) []byte { return append([]byte(s), make([]byte, 16-len(s))...) }
	u32 := func(v ...uint32) []byte {
		b := make([]byte, 0, 4*len(v))
		for _, x := range v {
			b = le.AppendUint32(b, x)
		}
		return b
	}
	u64 := func(v ...uint64) []byte {
		b := make([]byte, 0, 8*len(v))
		for _, x := range v {
			b = le.AppendUint64(b, x)
		}
		return b
	}

	var segment bytes.Buffer
	segment.Write(u32(0x19, 72+80)) // LC_SEGMENT_64
	segment.Write(name16("__FAKE"))
	segment.Write(u64(0x100000000, 0x4000, 0, 0x4000))
	segment.Write(u32(5, 5, 1, 0)) // r-x, r-x, one section, no flags
	segment.Write(name16("__stuff"))
	segment.Write(name16("__FAKE"))
	segment.Write(u64(0x100000200, 0x40))
	segment.Write(u32(0x200, 0, 0, 0, 0x80000400, 0, 0, 0)) // pure instructions

	var uuid bytes.Buffer
	uuid.Write(u32(0x1b, 24)) // LC_UUID
	uuid.Write([]byte("\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff"))

	path := "/fake/lib/libFake.dylib\x00"
	var dylib bytes.Buffer
	dylib.Write(u32(0xc, uint32(24+len(path)), 24, 0, 0x10203, 0x10000)) // LC_LOAD_DYLIB
	dylib.WriteString(path)

	commands := append(append(segment.Bytes(), uuid.Bytes()...), dylib.Bytes()...)
	file := u32(0xfeedfacf, 0x0100000c, 0, 2, 3, uint32(len(commands)), 0x200085, 0)
	file = append(file, commands...)
	return append(file, make([]byte, 0x4000-len(file))...)
}

// fakeUniversal wraps image and an arm64e copy of it in a universal file.
func fakeUniversal(image []byte) []byte {
	be := binary.BigEndian
	file := be.AppendUint32(nil, 0xcafebabe)
	file = be.AppendUint32(file, 2)
	for i := range uint32(2) {
		for _, v := range []uint32{0x0100000c, i, 0x4000 * (i + 1), uint32(len(image)), 14} {
			file = be.AppendUint32(file, v)
		}
	}
	file = append(file, make([]byte, 0x4000-len(file))...)
	second := bytes.Clone(image)
	second[8] = 2 // the CPU subtype
	return append(append(file, image...), second...)
}

func TestMachOHeaderAndLoadCommands(t *testing.T) {
	image := fakeMachO()
	cut := bytes.Clone(image[:64])
	target := filepath.Join(t.TempDir(), "fake.zip")
	out, err := os.Create(target)
	if err != nil {
		t.Fatal(err)
	}
	archive := zip.NewWriter(out)
	for name, data := range map[string][]byte{
		"thin": image, "universal": fakeUniversal(image), "text": []byte("not a Mach-O"), "cut": cut,
		"stored": im4p(t, image, "none"), "compressed": im4p(t, image, "lzfse"),
	} {
		w, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
	session, err := Open(target, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	entries, err := session.List(session.Root)
	if err != nil {
		t.Fatal(err)
	}
	enter := func(name string) (Entered, error) {
		for _, e := range entries {
			if e.Name == name {
				entered, err := session.Enter(session.Root, e)
				if entered.Dir != nil {
					t.Fatalf("%s opened as a folder", name)
				}
				return entered, err
			}
		}
		t.Fatalf("no entry %s", name)
		return Entered{}, nil
	}
	read := func(name string) ([]MachO, error) {
		entered, err := enter(name)
		return entered.MachO, err
	}

	thin, err := read("thin")
	if err != nil || len(thin) != 1 {
		t.Fatalf("thin = %d architectures, %v; want 1", len(thin), err)
	}
	m := thin[0]
	if m.Arch != "arm64" {
		t.Errorf("architecture = %q, want arm64", m.Arch)
	}
	if m.Type != "EXECUTE" || !strings.Contains(m.CPU, "AARCH64") || m.LoadSize != 152+24+48 {
		t.Errorf("header = %q, %q, %d bytes of commands", m.Type, m.CPU, m.LoadSize)
	}
	if len(m.Commands) != 3 {
		t.Fatalf("%d commands, want 3", len(m.Commands))
	}
	seg := m.Commands[0].Segment
	if seg == nil || seg.Name != "__FAKE" || seg.Prot != "r-x" || seg.Addr != 0x100000000 || seg.MemSize != 0x4000 {
		t.Fatalf("segment = %+v", seg)
	}
	if len(seg.Sections) != 1 || seg.Sections[0].Name != "__stuff" || seg.Sections[0].Addr != 0x100000200 ||
		seg.Sections[0].Size != 0x40 || seg.Sections[0].Offset != 0x200 {
		t.Errorf("sections = %+v", seg.Sections)
	}
	if c := m.Commands[1]; c.Name != "LC_UUID" || c.Detail != "00112233-4455-6677-8899-AABBCCDDEEFF" {
		t.Errorf("command 1 = %+v", c)
	}
	if c := m.Commands[2]; c.Name != "LC_LOAD_DYLIB" || c.Detail != "/fake/lib/libFake.dylib (1.2.3)" {
		t.Errorf("command 2 = %+v", c)
	}

	universal, err := read("universal")
	if err != nil || len(universal) != 2 {
		t.Fatalf("universal = %d architectures, %v; want 2", len(universal), err)
	}
	if universal[0].Arch != "arm64" || universal[1].Arch != "arm64e" {
		t.Errorf("architectures = %q and %q, want arm64 and arm64e", universal[0].Arch, universal[1].Arch)
	}
	if len(universal[1].Commands) != 3 {
		t.Errorf("second architecture has %d commands, want 3", len(universal[1].Commands))
	}

	// A Mach-O inside an Image4 payload file, stored or compressed, is read
	// as the Mach-O it is.
	for _, name := range []string{"thin", "stored", "compressed"} {
		want := formatMachO
		if name != "thin" {
			want = formatIM4P + " › " + formatMachO
		}
		entered, err := enter(name)
		if err != nil || entered.Format != want || len(entered.MachO) != 1 || len(entered.MachO[0].Commands) != 3 {
			t.Errorf("%s = %q with %d architectures, %v; want %q with 1", name, entered.Format, len(entered.MachO), err, want)
		}
	}

	if _, err := read("text"); !errors.Is(err, ErrNotArchive) {
		t.Errorf("text file: %v, want ErrNotArchive", err)
	}
	if _, err := read("cut"); err == nil || errors.Is(err, ErrNotArchive) {
		t.Errorf("file cut inside its load commands: %v, want a read error", err)
	}
}

// A Mach-O is a file to read, not a tree to browse.
func TestOpenRefusesAMachOAsTheTarget(t *testing.T) {
	target := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(target, fakeMachO(), 0o644); err != nil {
		t.Fatal(err)
	}
	session, err := Open(target, Options{})
	if !errors.Is(err, ErrNotArchive) {
		if session != nil {
			_ = session.Close()
		}
		t.Fatalf("Open = %v, want ErrNotArchive", err)
	}
}
