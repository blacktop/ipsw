package explore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/pkg/img4"
)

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
