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

	gplist "github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/plist"
)

// rangedFixture is an otherwise unread 8 MiB volume with one small file.
func rangedFixture(t *testing.T) []byte {
	return testutil.APFSImage(t, map[string]string{"fixture.loctable": "fixture"})
}

func TestRangedRemoteFilesystem(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint("aea=", encrypted), func(t *testing.T) {
			payload := rangedFixture(t)
			key := bytes.Repeat([]byte{5}, 32)
			if encrypted {
				dir := t.TempDir()
				name := filepath.Join(dir, "system")
				os.WriteFile(name, payload, 0600)
				if err := aea.Encrypt(name, &aea.EncryptConfig{Output: dir, SymmetricKey: key}); err != nil {
					t.Fatal(err)
				}
				var err error
				payload, err = os.ReadFile(name + ".aea")
				if err != nil {
					t.Fatal(err)
				}
			}
			var archive bytes.Buffer
			zw := zip.NewWriter(&archive)
			w, err := zw.CreateHeader(&zip.FileHeader{Name: "system.dmg", Method: zip.Store})
			if err != nil {
				t.Fatal(err)
			}
			w.Write(payload)
			metadata := testKernelInfo("kernelcache.release.n66")
			metadata.Plists.BuildManifest.ProductBuildVersion = "99A1"
			metadata.Plists.BuildManifest.BuildIdentities[0].Manifest["OS"] = plist.IdentityManifest{Info: map[string]any{"Path": "system.dmg"}}
			manifest, err := gplist.Marshal(metadata.Plists.BuildManifest, gplist.XMLFormat)
			if err != nil {
				t.Fatal(err)
			}
			mw, err := zw.Create("BuildManifest.plist")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mw.Write(manifest); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			data := archive.Bytes()
			var downloaded atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"fixture"`)
				w.Header().Set("Accept-Ranges", "bytes")
				if r.Method == "HEAD" {
					w.Header().Set("Content-Length", fmt.Sprint(len(data)))
					return
				}
				var start, end int
				if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
				w.WriteHeader(206)
				downloaded.Add(int64(end - start + 1))
				w.Write(data[start : end+1])
			}))
			defer server.Close()
			destination := t.TempDir()
			config := &Config{URL: server.URL, Ranged: true, DMGs: true, Pattern: ".*", Output: destination}
			defer config.Close()
			if encrypted {
				config.AEAKey = base64.StdEncoding.EncodeToString(key)
			}
			paths, err := Search(config)
			if err != nil {
				t.Fatal(err)
			}
			if len(paths) != 1 {
				t.Fatalf("outputs: %v", paths)
			}
			got, err := os.ReadFile(paths[0])
			if err != nil || string(got) != "fixture" {
				t.Fatal(string(got), err)
			}
			if info, err := os.Stat(paths[0]); err != nil || info.Mode().Perm() != 0755 {
				t.Fatal(info, err)
			}
			if !encrypted && downloaded.Load() > int64(len(data))/4 {
				t.Fatalf("downloaded %d of %d bytes", downloaded.Load(), len(data))
			}
			// A pre-existing output symlink must never redirect writes outside the root.
			outside := filepath.Join(t.TempDir(), "victim")
			os.WriteFile(outside, []byte("unchanged"), 0600)
			os.Remove(paths[0])
			os.Symlink(outside, paths[0])
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			search := dmgSearch{
				config: config, archive: zr, dest: filepath.Dir(paths[0]),
				pattern: regexp.MustCompile(`fixture`),
			}
			if _, err := search.extract("system.dmg"); err != nil {
				t.Fatal(err)
			}
			got, _ = os.ReadFile(outside)
			if string(got) != "unchanged" {
				t.Fatal("followed output symlink")
			}
			// A rerun restores the image's permission bits on an existing output.
			os.Chmod(paths[0], 0600)
			if _, err := search.extract("system.dmg"); err != nil {
				t.Fatal(err)
			}
			if info, err := os.Lstat(paths[0]); err != nil || info.Mode() != 0755 {
				t.Fatal(info, err)
			}
		})
	}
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
