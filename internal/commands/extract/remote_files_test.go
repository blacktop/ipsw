package extract

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
)

// rangedFixture is an otherwise unread 8 MiB volume with one small file.
func rangedFixture(t *testing.T) []byte {
	return testutil.APFSImage(t, map[string]string{"fixture.loctable": "fixture"})
}

func TestRangedRemoteFilesystem(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint("aea=", encrypted), func(t *testing.T) {
			payload := rangedFixture(t)
			if encrypted {
				payload = encryptImage(t, payload)
			}
			data := imageArchive(t, "system.dmg", payload)
			config, downloaded := strictRangeSource(t, data)
			defer config.Close()
			config.Ranged, config.DMGs, config.Pattern = true, true, ".*"
			config.Output = t.TempDir()
			if encrypted {
				config.AEAKey = base64.StdEncoding.EncodeToString(testAEAKey)
			}
			paths, err := Search(config)
			if err != nil || len(paths) != 1 {
				t.Fatalf("outputs %v, error %v", paths, err)
			}
			checkRangedFixture(t, paths[0])
			if !encrypted && downloaded.Load() > int64(len(data))/4 {
				t.Fatalf("downloaded %d of %d bytes", downloaded.Load(), len(data))
			}
			checkRangedRerun(t, config, data, paths[0])
		})
	}
}

// strictRangeSource serves data and fails the test on any request for its body
// without a bounded range. It counts the bytes served.
func strictRangeSource(t *testing.T, data []byte) (*Config, *atomic.Int64) {
	t.Helper()
	downloaded := new(atomic.Int64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"fixture"`)
		w.Header().Set("Accept-Ranges", "bytes")
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			return
		}
		var start, end int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		downloaded.Add(int64(end - start + 1))
		w.Write(data[start : end+1])
	}))
	t.Cleanup(server.Close)
	return &Config{URL: server.URL}, downloaded
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// checkRangedFixture checks that name is a regular file with the image's bytes
// and permission bits.
func checkRangedFixture(t *testing.T, name string) {
	t.Helper()
	checkCopyBytes(t, map[string]string{name: "fixture"})
	if info, err := os.Lstat(name); err != nil || info.Mode() != 0755 {
		t.Fatal(info, err)
	}
}

func checkRangedRerun(t *testing.T, config *Config, data []byte, name string) {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	mustDo(t, err)
	search := dmgSearch{
		config: config, archive: zr, dest: filepath.Dir(name),
		pattern: regexp.MustCompile(`fixture`),
	}
	// A pre-existing output symlink must never redirect writes outside the root.
	outside := filepath.Join(t.TempDir(), "victim")
	mustDo(t, os.WriteFile(outside, []byte("unchanged"), 0600))
	mustDo(t, os.Remove(name))
	mustDo(t, os.Symlink(outside, name))
	_, err = search.extract("system.dmg")
	mustDo(t, err)
	checkCopyBytes(t, map[string]string{outside: "unchanged"})
	// A rerun restores the image's permission bits on an existing output.
	mustDo(t, os.Chmod(name, 0600))
	_, err = search.extract("system.dmg")
	mustDo(t, err)
	checkRangedFixture(t, name)
}

func TestRangedRejectsDeflatedDMG(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.Create("system.dmg")
	if err != nil {
		t.Fatal(err)
	}
	w.Write(rangedFixture(t))
	zw.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "image", time.Time{}, bytes.NewReader(archive.Bytes()))
	}))
	defer server.Close()
	zr, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	if err != nil {
		t.Fatal(err)
	}
	search := dmgSearch{
		config: &Config{URL: server.URL, Ranged: true}, archive: zr,
		dest: t.TempDir(), pattern: regexp.MustCompile(".*"),
	}
	out, err := search.extract("system.dmg")
	if len(out) != 0 || err == nil || !strings.Contains(err.Error(), "run without --ranged or --ranged-dmg") {
		t.Fatalf("unexpected fallback or error: %v %v", out, err)
	}
}

func TestRangedRejectsStoredSizeMismatch(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "system.dmg",
		Method:             zip.Store,
		CompressedSize64:   4,
		UncompressedSize64: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("fake"))
	zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(".*")
	search := dmgSearch{
		config: &Config{Ranged: true}, archive: zr, dest: t.TempDir(), pattern: pattern,
	}
	_, err = search.extract("system.dmg")
	if err == nil || !strings.Contains(err.Error(), "4 stored and 5 uncompressed bytes") {
		t.Fatalf("size mismatch not reported: %v", err)
	}
}

func TestAPFSPartition(t *testing.T) {
	le := binary.LittleEndian
	image := make([]byte, 64*512)
	source, size, err := explore.APFSPartition(bytes.NewReader(image), int64(len(image)))
	if err != nil || size != int64(len(image)) || source == nil {
		t.Fatalf("naked container: %d %v", size, err)
	}
	copy(image[512:], "EFI PART")
	le.PutUint64(image[512+72:], 2)   // entries start LBA
	le.PutUint32(image[512+80:], 4)   // entry count
	le.PutUint32(image[512+84:], 128) // entry size
	_, _, err = explore.APFSPartition(bytes.NewReader(image), int64(len(image)))
	if err == nil || !strings.Contains(err.Error(), "no APFS partition") {
		t.Fatalf("empty table: %v", err)
	}
	entry := image[2*512+128:] // second entry; the first stays unused
	copy(entry, []byte{0xef, 0x57, 0x34, 0x7c, 0, 0, 0xaa, 0x11, 0xaa, 0x11, 0, 0x30, 0x65, 0x43, 0xec, 0xac})
	le.PutUint64(entry[32:], 8)
	le.PutUint64(entry[40:], 15)
	copy(image[8*512:], "partition")
	source, size, err = explore.APFSPartition(bytes.NewReader(image), int64(len(image)))
	if err != nil || size != 8*512 {
		t.Fatalf("partition: %d %v", size, err)
	}
	got := make([]byte, 9)
	if _, err := source.ReadAt(got, 0); err != nil || string(got) != "partition" {
		t.Fatalf("partition data: %q %v", got, err)
	}
	le.PutUint64(entry[40:], 64) // ends past the image
	if _, _, err := explore.APFSPartition(bytes.NewReader(image), int64(len(image))); err == nil {
		t.Fatal("accepted out-of-bounds partition")
	}
}
