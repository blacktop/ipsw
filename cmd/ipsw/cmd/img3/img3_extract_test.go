package img3

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/blacktop/ipsw/pkg/img3"
)

// TestExtractWarnsOnEncryptedPayload checks that extracting an IMG3 that
// carries a KBAG without a key still writes its DATA but warns that it is
// encrypted.
func TestExtractWarnsOnEncryptedPayload(t *testing.T) {
	payload := []byte("fake ciphertext")
	var image bytes.Buffer
	for _, part := range []any{
		img3.Header{Magic: [4]byte{'3', 'g', 'm', 'I'}},
		img3.TagHeader{
			Magic:       [4]byte{'A', 'T', 'A', 'D'},
			TotalLength: uint32(12 + len(payload)),
			DataLength:  uint32(len(payload)),
		},
		payload,
		img3.TagHeader{Magic: [4]byte{'G', 'A', 'B', 'K'}, TotalLength: 52, DataLength: 40},
		make([]byte, 40),
	} {
		if err := binary.Write(&image, binary.LittleEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	// Without --output the payload is written beside the input.
	input, output := filepath.Join(dir, "Fake.img3"), filepath.Join(dir, "Fake.payload")
	if err := os.WriteFile(input, image.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	h := memory.New()
	logger, ok := log.Log.(*log.Logger)
	if !ok {
		t.Fatal("apex logger has an unexpected implementation")
	}
	previousHandler := logger.Handler
	log.SetHandler(h)
	t.Cleanup(func() { log.SetHandler(previousHandler) })

	if err := img3ExtractCmd.RunE(img3ExtractCmd, []string{input}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload = %q, %v; want %q", got, err, payload)
	}
	for _, entry := range h.Entries {
		if entry.Level == log.WarnLevel && strings.Contains(entry.Message, "encrypted") {
			return
		}
	}
	t.Fatal("no warning that the payload is encrypted")
}
