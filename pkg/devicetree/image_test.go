package devicetree

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/blacktop/ipsw/pkg/img3"
)

// fakeImg3 builds an IMG3 whose DATA tag holds data, with a KBAG tag when
// encrypted is set. IMG3 magics are stored byte-reversed.
func fakeImg3(t *testing.T, data []byte, encrypted bool) []byte {
	t.Helper()
	parts := []any{
		img3.Header{Magic: [4]byte{'3', 'g', 'm', 'I'}},
		img3.TagHeader{
			Magic:       [4]byte{'A', 'T', 'A', 'D'},
			TotalLength: uint32(12 + len(data)),
			DataLength:  uint32(len(data)),
		},
		data,
	}
	if encrypted {
		kbag := img3.TagHeader{Magic: [4]byte{'G', 'A', 'B', 'K'}, TotalLength: 52, DataLength: 40}
		parts = append(parts, kbag, make([]byte, 40))
	}
	var buf bytes.Buffer
	for _, part := range parts {
		if err := binary.Write(&buf, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestParseImg3Data(t *testing.T) {
	tree := cat(le32s(1, 0), encodeProperty(t, "name", []byte("device-tree\x00"), false, 0))

	dt, err := ParseImg3Data(fakeImg3(t, tree, false))
	if err != nil {
		t.Fatalf("plain IMG3: %v", err)
	}
	if dt == nil || len(*dt) == 0 {
		t.Fatal("plain IMG3 gave an empty device tree")
	}

	// A KBAG means DATA is ciphertext; it must be reported as encrypted, not
	// parsed (ciphertext could even parse into a wrong tree).
	if _, err := ParseImg3Data(fakeImg3(t, tree, true)); !errors.Is(err, ErrEncryptedDeviceTree) {
		t.Fatalf("encrypted IMG3: err = %v, want ErrEncryptedDeviceTree", err)
	}
}
