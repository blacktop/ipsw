package extract

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	gplist "github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/pkg/plist"
)

type testImage struct {
	payload       []byte
	key           []byte
	refuse        bool
	opens, closes int
}

func (f *testImage) OpenImage(
	src io.ReaderAt, size int64, key []byte,
) (explore.Image, uint64, error) {
	f.opens++
	if f.refuse {
		return nil, 0, errors.ErrUnsupported
	}
	got := make([]byte, len(f.payload)+1)
	n, err := src.ReadAt(got, 0)
	if size != int64(len(f.payload)) || err != io.EOF || !bytes.Equal(got[:n], f.payload) {
		return nil, 0, errors.New("wrong image section")
	}
	if !bytes.Equal(key, f.key) {
		return nil, 0, errors.New("wrong image key")
	}
	return f, 42, nil
}

func (f *testImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	switch id {
	case 42:
		return []explore.ImageEntry{
			{ID: 1, Name: "bin", Kind: explore.Folder},
			{ID: 2, Name: "unrelated", Kind: explore.Folder},
		}, nil
	case 1:
		return []explore.ImageEntry{
			{ID: 3, Name: "alias", Kind: explore.Link},
			{ID: 4, Name: "tool"},
			{ID: 5, Name: "broken"},
		}, nil
	}
	return nil, fmt.Errorf("unexpected directory %d", id)
}

func (f *testImage) Stat(id uint64) (explore.ImageInfo, error) {
	return explore.ImageInfo{Mode: 0755, Size: 4}, nil
}

func (f *testImage) Readlink(uint64) (string, error) { return "tool", nil }

func (f *testImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if id == 4 {
		return strings.NewReader("data"), 4, nil
	}
	return strings.NewReader("bad"), 4, nil
}

func (f *testImage) Close() error {
	f.closes++
	return nil
}

func imageArchive(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	return imageArchiveMembers(t, map[string]zipEntry{"OS": {name, payload}})
}

func imageArchiveMembers(t *testing.T, images map[string]zipEntry) []byte {
	t.Helper()
	i := testKernelInfo("kernelcache.release.n66")
	manifest := i.Plists.BuildManifest
	manifest.ProductBuildVersion = "99A1"
	var members []zipEntry
	for key, image := range images {
		manifest.BuildIdentities[0].Manifest[key] = plist.IdentityManifest{
			Info: map[string]any{"Path": image.name},
		}
		members = append(members, image)
	}
	data, err := gplist.Marshal(manifest, gplist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	return zipArchive(t, append(members, zipEntry{"BuildManifest.plist", data}))
}

func registerTestImage(t *testing.T, f *testImage) {
	t.Helper()
	prev := explore.RegisteredImageReader()
	t.Cleanup(func() { explore.RegisterImageReader(prev) })
	if f == nil {
		explore.RegisterImageReader(nil)
		return
	}
	explore.RegisterImageReader(f)
}

func TestSearchImageReader(t *testing.T) {
	for _, mode := range []string{"local", "remote", "ranged"} {
		t.Run(mode, func(t *testing.T) {
			f := &testImage{payload: []byte("AEA1archive"), key: bytes.Repeat([]byte{7}, 32)}
			registerTestImage(t, f)
			data := imageArchive(t, "image.dmg.aea", f.payload)
			c, _ := exclaveTestSource(t, data, mode != "local")
			defer c.Close()
			c.DMGs, c.Ranged = true, mode == "ranged"
			c.AEAKey = "base64:" + base64.StdEncoding.EncodeToString(f.key)
			c.Pattern = "^/bin/(tool|alias)$"
			dir := t.TempDir()
			paths, err := Search(c, dir)
			want := filepath.Join(dir, "bin", "tool")
			expected := []string{want}
			if !c.Ranged {
				// The mounted walk also visits the file through its alias.
				expected = append(expected, want)
			}
			if err != nil || !slices.Equal(paths, expected) {
				t.Fatalf("outputs %v, error %v", paths, err)
			}
			if got, err := os.ReadFile(want); err != nil || string(got) != "data" {
				t.Fatalf("content %q, error %v", got, err)
			}
			mode := os.FileMode(0755)
			if !c.Ranged {
				mode = creationMode(t, mode)
			}
			if stat, err := os.Lstat(want); err != nil || stat.Mode() != mode {
				t.Fatalf("stat %v, error %v", stat, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "bin", "alias")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unexpected alias: %v", err)
			}
			if f.opens != 1 || f.closes != 1 {
				t.Fatalf("opened %d, closed %d", f.opens, f.closes)
			}
		})
	}
}

func TestSearchImageNoMatchesAndPartialOutput(t *testing.T) {
	f := &testImage{payload: []byte("image")}
	registerTestImage(t, f)
	c, _ := exclaveTestSource(t, imageArchive(t, "image.dmg", f.payload), false)
	defer c.Close()
	c.DMGs, c.Pattern = true, "^bin/absent$"
	dir := filepath.Join(t.TempDir(), "output")
	if out, err := Search(c, dir); err != nil || len(out) != 0 {
		t.Fatalf("no match: %v, %v", out, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected destination: %v", err)
	}
	c.Pattern = "^bin/(tool|broken)$"
	logs := captureCopyLogs(t)
	out, err := Search(c, dir)
	checkCopyDiagnostics(t, logs, []string{filepath.Join(dir, "bin", "broken")})
	tool := filepath.Join(dir, "bin", "tool")
	if err != nil || !slices.Equal(out, []string{tool, tool}) {
		t.Fatalf("ordinary output %v, error %v", out, err)
	}
	if f.opens != 2 || f.closes != 2 {
		t.Fatalf("opened %d, closed %d", f.opens, f.closes)
	}
}

func TestRangedImagePartialOutput(t *testing.T) {
	f := &testImage{payload: []byte("image")}
	registerTestImage(t, f)
	c, _ := exclaveTestSource(t, imageArchive(t, "image.dmg", f.payload), true)
	defer c.Close()
	c.DMGs, c.Ranged, c.Pattern = true, true, "^bin/(tool|broken)$"
	dir := t.TempDir()
	out, err := Search(c, dir)
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(out) != 1 ||
		out[0] != filepath.Join(dir, "bin", "tool") {
		t.Fatalf("partial output %v, error %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "broken")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected partial file: %v", err)
	}
}

func TestSearchImageFallback(t *testing.T) {
	for _, registered := range []bool{false, true} {
		for _, mode := range []string{"local", "remote", "ranged"} {
			t.Run(fmt.Sprintf("%s/registered=%t", mode, registered), func(t *testing.T) {
				var f *testImage
				if registered {
					f = &testImage{refuse: true}
				}
				registerTestImage(t, f)
				// An invalid archive reaches the mount path's decrypt step without mounting.
				payload := []byte("invalid")
				if mode == "ranged" {
					payload = rangedFixture(t)
				}
				data := imageArchive(t, "image.dmg.aea", payload)
				c, _ := exclaveTestSource(t, data, mode != "local")
				defer c.Close()
				c.DMGs, c.Ranged = true, mode == "ranged"
				c.Pattern = "^/fixture.loctable$"
				out, err := Search(c, t.TempDir())
				if registered && f.opens != 1 {
					t.Fatalf("reader attempts %d", f.opens)
				}
				if c.Ranged {
					if err != nil || len(out) != 1 || filepath.Base(out[0]) != "fixture.loctable" {
						t.Fatalf("ranged fallback %v, %v", out, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "failed to parse AEA encrypted DMG") {
					t.Fatalf("mount fallback %v, %v", out, err)
				}
			})
		}
	}
}
