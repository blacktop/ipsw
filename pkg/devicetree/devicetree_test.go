package devicetree

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/pkg/img4"
)

// deviceTreeIm4p wraps a root node that has one property and no children.
func deviceTreeIm4p(t *testing.T) []byte {
	t.Helper()
	tree := binary.LittleEndian.AppendUint32(nil, 1)
	tree = binary.LittleEndian.AppendUint32(tree, 0)
	name := make([]byte, 32)
	copy(name, "name")
	tree = append(tree, name...)
	tree = binary.LittleEndian.AppendUint32(tree, 12)
	tree = append(tree, "device-tree\x00"...)
	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type: "dtre", Version: "test", Data: tree, Compression: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := payload.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func zipFiles(t *testing.T, members map[string][]byte) []*zip.File {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range members {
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
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return zr.File
}

func TestParseZipFilesSelectsDeviceTreeMembers(t *testing.T) {
	t.Parallel()
	trees, err := ParseZipFiles(zipFiles(t, map[string][]byte{
		"Firmware/all_flash/DeviceTree.a1ap.im4p": deviceTreeIm4p(t),
		"Firmware/all_flash/DeviceTree.a2ap.im4p": deviceTreeIm4p(t),
		"Firmware/all_flash/LLB.a1ap.im4p":        []byte("ignored"),
		"DeviceTree.a1ap.im4p.plist":              []byte("ignored"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name := range trees {
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{"DeviceTree.a1ap.im4p", "DeviceTree.a2ap.im4p"}
	if !slices.Equal(names, want) {
		t.Fatalf("parsed %v, want %v", names, want)
	}
}

func TestParseZipFilesReportsBadMembers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, member, want string
		keys               []string
	}{
		{"im4p", "DeviceTree.bad.im4p", "failed to parse Img4 DeviceTree", nil},
		{"img3", "DeviceTree.bad.img3", "failed to parse Img3 DeviceTree", nil},
		{"key", "DeviceTree.bad.im4p", "failed to decode --iv-key", []string{"zz"}},
		{"empty key", "DeviceTree.bad.im4p", "--iv-key holds 0 bytes", []string{""}},
		{"short key", "DeviceTree.bad.img3", "--iv-key holds 2 bytes", []string{"0011"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := zipFiles(t, map[string][]byte{tt.member: []byte("garbage")})
			_, err := ParseZipFiles(files, tt.keys...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseZipFiles() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseZipFilesRejectsOversizedDeclaration(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "DeviceTree.big.im4p",
		Method:             zip.Store,
		CompressedSize64:   1,
		UncompressedSize64: 1 << 62,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseZipFiles(zr.File)
	if err == nil || !strings.Contains(err.Error(), "DeviceTree.big.im4p") {
		t.Fatalf("ParseZipFiles() error = %v, want the oversized member named", err)
	}
}
