package explore

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/ota"
)

type fixturePayload []ota.PayloadEntry

func (p fixturePayload) List(_ io.Reader, _ int64, visit func(ota.PayloadEntry) error) error {
	for _, entry := range p {
		if err := visit(entry); err != nil {
			return err
		}
	}
	return nil
}

func (p fixturePayload) Extract(
	_ io.Reader, _ int64, dir string, take func(ota.PayloadEntry) bool,
) error {
	return p.List(nil, 0, func(entry ota.PayloadEntry) error {
		if !take(entry) {
			return nil
		}
		name := filepath.Join(dir, entry.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		if entry.Type == 'L' {
			return os.Symlink(entry.Link, name)
		}
		return os.WriteFile(name, []byte("fixture"), 0o644)
	})
}

func payloadTools(t *testing.T) (*Session, Dir, Entry) {
	t.Helper()
	ota.RegisterPayloadReader(fixturePayload{
		{Type: 'F', Path: "System/Tools/bin/tool", Size: 7},
		{Type: 'L', Path: "System/Tools/bin/alias", Link: "tool"},
	})
	t.Cleanup(func() { ota.RegisterPayloadReader(nil) })
	session := new(Session)
	root, err := newPayloadDir(session, &Content{ReaderAt: bytes.NewReader(nil)})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := root.Enter(Entry{Name: "System", Kind: Folder})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := session.List(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("List = %v, %v", entries, err)
	}
	return session, dir, entries[0]
}

func TestExtractPayloadFolder(t *testing.T) {
	session, dir, folder := payloadTools(t)
	dst := t.TempDir()
	bin := filepath.Join(dst, "Tools", "bin")
	extract := func() {
		t.Helper()
		if n, err := session.Extract(dir, folder, dst, nil); err != nil || n != 1 {
			t.Fatalf("Extract = %d, %v, want one file", n, err)
		}
		if _, err := os.Lstat(filepath.Join(bin, "alias")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected link to be omitted, Lstat returned %v", err)
		}
	}
	extract()
	for _, name := range []string{"tool", "keep"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	extract()
	for name, want := range map[string]string{"tool": "fixture", "keep": "old"} {
		if data, err := os.ReadFile(filepath.Join(bin, name)); err != nil || string(data) != want {
			t.Errorf("%s = %q, %v, want %q", name, data, err, want)
		}
	}
}

func TestExtractPayloadFolderConflict(t *testing.T) {
	session, dir, folder := payloadTools(t)
	dst := t.TempDir()
	target := filepath.Join(dst, "Tools")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(target, "bin")); err != nil {
		t.Fatal(err)
	}
	if n, err := session.Extract(dir, folder, dst, nil); err == nil || n != 0 {
		t.Fatalf("Extract = %d, %v, want an error before writing files", n, err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("outside directory = %v, %v, want empty", entries, err)
	}
}

// im4p returns data as an Image4 payload file of type rdsk.
func im4p(t *testing.T, data []byte, compression string) []byte {
	t.Helper()
	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type: "rdsk", Version: "0", Data: data, Compression: compression,
	})
	if err != nil {
		t.Fatal(err)
	}
	file, err := payload.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestImage4PayloadOpensAsWhatItHolds(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	other := bytes.Repeat([]byte("not a disk image"), 256)

	stored := im4p(t, container, "none")
	// Its octet string declares one byte more than the file holds.
	long := bytes.Clone(stored)
	long[len(long)-len(container)-1]++
	// Its LZSS header declares more compressed bytes than the payload has.
	damaged := im4p(t, container, "lzss")
	copy(damaged[bytes.Index(damaged, []byte("complzss"))+16:], "\xff\xff\xff\xff")

	for _, tc := range []struct {
		name string
		file []byte
		want error // nil when it opens as a disk image
	}{
		{"stored disk image", stored, nil},
		{"LZFSE disk image", im4p(t, container, "lzfse"), nil},
		{"LZSS disk image", im4p(t, container, "lzss"), nil},
		{"stored other payload", im4p(t, other, "none"), ErrNotArchive},
		{"LZFSE other payload", im4p(t, other, "lzfse"), ErrNotArchive},
		{"payload longer than the file", long, ErrNotArchive},
		{"not Image4", container[32:], ErrNotArchive},
		{"damaged compressed payload", damaged, errAny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeImage{}
			RegisterImageReader(fake)
			t.Cleanup(func() { RegisterImageReader(nil) })
			target := filepath.Join(t.TempDir(), "ramdisk.dmg")
			if err := os.WriteFile(target, tc.file, 0o644); err != nil {
				t.Fatal(err)
			}
			session, err := Open(target, Options{})
			switch {
			case tc.want == errAny:
				if err == nil || errors.Is(err, ErrNotArchive) {
					t.Fatalf("Open = %v, want a read error", err)
				}
				return
			case tc.want != nil:
				if !errors.Is(err, tc.want) {
					t.Fatalf("Open = %v, want %v", err, tc.want)
				}
				return
			case err != nil:
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = session.Close() })
			if want := formatIM4P + " › " + formatAPFS; session.Format != want {
				t.Fatalf("format %q, want %q", session.Format, want)
			}
			if !bytes.Equal(fake.image, container) {
				t.Fatalf("the reader was given %d bytes that are not the payload", len(fake.image))
			}
		})
	}
}

// errAny stands for an error other than ErrNotArchive.
var errAny = errors.New("any error")
