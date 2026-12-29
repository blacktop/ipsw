package devicetree

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"maps"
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
	names := slices.Sorted(maps.Keys(trees))
	want := []string{"DeviceTree.a1ap.im4p", "DeviceTree.a2ap.im4p"}
	if err != nil || !slices.Equal(names, want) {
		t.Fatalf("parsed %v, %v; want %v", names, err, want)
	}
}

func TestParseZipFilesReportsBadMembers(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		member, want string
		keys         []string
		declared     uint64
	}{
		"im4p":      {"DeviceTree.bad.im4p", "failed to parse Img4 DeviceTree", nil, 7},
		"img3":      {"DeviceTree.bad.img3", "failed to parse Img3 DeviceTree", nil, 7},
		"key":       {"DeviceTree.bad.im4p", "failed to decode --iv-key", []string{"zz"}, 7},
		"empty key": {"DeviceTree.bad.im4p", "--iv-key holds 0 bytes", []string{""}, 7},
		"short key": {"DeviceTree.bad.img3", "--iv-key holds 2 bytes", []string{"0011"}, 7},
		"oversized": {"DeviceTree.bad.im4p", "failed to read DeviceTree.bad.im4p", nil, 1 << 62},
	} {
		t.Run(name, func(t *testing.T) {
			files := zipFiles(t, map[string][]byte{tt.member: []byte("garbage")})
			files[0].UncompressedSize64 = tt.declared
			_, err := ParseZipFiles(files, tt.keys...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseZipFiles() error = %v, want %q", err, tt.want)
			}
		})
	}
}
