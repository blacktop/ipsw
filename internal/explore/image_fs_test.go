package explore

import (
	"archive/zip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/blacktop/ipsw/internal/testutil"
)

// mountedFS serves a folder as the file system of a mounted image.
func mountedFS(t *testing.T, files map[string]string) *ImageFS {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "volume")
	writeTree(t, folder, files)
	mounted := &ImageMount{Root: folder, dir: t.TempDir(), unmount: func() error { return nil }}
	image, err := mounted.Image()
	if err != nil {
		t.Fatal(err)
	}
	archive := &LocalIPSW{session: &Session{}}
	volume := newImageFS(volumeImage{mountOwner{image, mounted}, archive}, 0)
	t.Cleanup(func() {
		if err := volume.Close(); err != nil {
			t.Error(err)
		}
	})
	return volume
}

// inPlaceFS serves files from an APFS image that is not mounted.
func inPlaceFS(t *testing.T, files map[string]string) *ImageFS {
	t.Helper()
	ipsw := localIPSW(t, localMember{"a.dmg", zip.Deflate, testutil.APFSImage(t, files)})
	volume, err := OpenVolume(t.Context(), ipsw, "a.dmg", Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := volume.Close(); err != nil {
			t.Error(err)
		}
	})
	return volume
}

var imageFSKinds = map[string]func(*testing.T, map[string]string) *ImageFS{
	"mounted": mountedFS, "in place": inPlaceFS,
}

func TestImageFS(t *testing.T) {
	for kind, open := range imageFSKinds {
		t.Run(kind, func(t *testing.T) {
			files := open(t, map[string]string{"a/b/c": "deep", "a/empty": "", "top": "text"})
			if err := fstest.TestFS(files, "a/b/c", "a/empty", "top"); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestImageFSOpenFiles checks that an open file outlives every other use of
// the image, and ends with its own Close.
func TestImageFSOpenFiles(t *testing.T) {
	uses := map[string]func(*testing.T, *ImageFS){
		"Open": func(t *testing.T, files *ImageFS) {
			wantContent(t, openTestFile(t, files, "b"), "second")
		},
		"ReadFile": func(t *testing.T, files *ImageFS) {
			if data, err := files.ReadFile("b"); err != nil || string(data) != "second" {
				t.Errorf("read %q, %v", data, err)
			}
		},
		"Info": func(t *testing.T, files *ImageFS) {
			wantSizes(t, files, 5, 6)
		},
	}
	for kind, open := range imageFSKinds {
		for name, use := range uses {
			t.Run(kind+"/"+name, func(t *testing.T) {
				files := open(t, map[string]string{"a": "first", "b": "second"})
				first := openTestFile(t, files, "a")
				use(t, files)
				wantContent(t, first, "first")
			})
		}
	}
}

func openTestFile(t *testing.T, files fs.FS, name string) fs.File {
	t.Helper()
	file, err := files.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	return file
}

func wantContent(t *testing.T, file fs.File, want string) {
	t.Helper()
	if data, err := io.ReadAll(file); err != nil || string(data) != want {
		t.Errorf("read %q, %v, want %q", data, err, want)
	}
}

func wantSizes(t *testing.T, files *ImageFS, want ...int64) {
	t.Helper()
	entries, err := files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var sizes []int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, info.Size())
	}
	if !slices.Equal(sizes, want) {
		t.Errorf("sizes %v, want %v", sizes, want)
	}
}

func TestImageFSCloseEndsMountedFile(t *testing.T) {
	file, err := mountedFS(t, map[string]string{"a": "text"}).Open("a")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Read(make([]byte, 1)); !errors.Is(err, fs.ErrClosed) {
		t.Errorf("read after Close: %v", err)
	}
}

func TestOpenVolume(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData, "folder/other": ""})
	ipsw := localIPSW(t, localMember{"a.dmg", zip.Deflate, volume})
	files, err := OpenVolume(t.Context(), ipsw, "a.dmg", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if data, err := files.ReadFile(localFile); err != nil || string(data) != localData {
		t.Errorf("read %q, %v", data, err)
	}
	found, err := fs.Glob(files, "*/o*")
	if err != nil || !slices.Equal(found, []string{"folder/other"}) {
		t.Errorf("found %v, %v", found, err)
	}
	if err := files.Close(); err != nil {
		t.Error(err)
	}
	if _, err := OpenVolume(t.Context(), ipsw, "b.dmg", Options{}); err == nil {
		t.Error("opened an image that is not there")
	}
	wantNoTempFiles(t)
}

// TestImageFSLinks checks that a link leads where it does on the volume, and
// never to a file of this computer.
func TestImageFSLinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := mountedFS(t, map[string]string{
		"dir/file": "text", "dir/near": "-> file", "absolute": "-> /dir//file",
		"alias": "-> dir/", "through": "-> alias/../dir/./near", "chain": "-> through",
		"host": "-> " + outside, "above": "-> ../../" + filepath.Base(outside),
		"gone": "-> missing", "loop": "-> loop", "below file": "-> dir/file/x",
	})
	for _, tc := range []struct {
		names []string
		want  error
	}{
		{[]string{"dir/near", "absolute", "alias/file", "through", "chain"}, nil},
		{[]string{"host", "above", "gone", "below file"}, fs.ErrNotExist},
		{[]string{"loop", "dir", "alias", "../x"}, fs.ErrInvalid},
	} {
		for _, name := range tc.names {
			data, err := fs.ReadFile(files, name)
			if !errors.Is(err, tc.want) || (string(data) == "text") != (tc.want == nil) {
				t.Errorf("%s holds %q, %v, want %v", name, data, err, tc.want)
			}
		}
	}
}

// damagedImage has one entry in each folder.
type damagedImage struct {
	Image
	entry ImageEntry
	mode  fs.FileMode
	size  int64
}

func (m damagedImage) ReadDir(uint64) ([]ImageEntry, error) { return []ImageEntry{m.entry}, nil }

func (m damagedImage) Stat(uint64) (ImageInfo, error) { return ImageInfo{Mode: m.mode}, nil }

func (m damagedImage) Readlink(uint64) (string, error) { return "", nil }

func (m damagedImage) Open(uint64) (io.ReaderAt, int64, error) {
	return strings.NewReader("text"), m.size, nil
}

func TestImageFSDamage(t *testing.T) {
	for name, tc := range map[string]struct {
		image damagedImage
		want  string
	}{
		"folder in itself": {damagedImage{entry: ImageEntry{ID: 1, Name: "x", Kind: Folder}}, "itself"},
		"parent":           {damagedImage{entry: ImageEntry{ID: 2, Name: ".."}}, "invalid entry"},
		"slash":            {damagedImage{entry: ImageEntry{ID: 2, Name: "a/b"}}, "invalid entry"},
		"empty link":       {damagedImage{entry: ImageEntry{ID: 2, Name: "x", Kind: Link}}, "empty link"},
		"pipe": {damagedImage{entry: ImageEntry{ID: 2, Name: "x"}, mode: fs.ModeNamedPipe},
			"not a regular file"},
		"cut short": {damagedImage{entry: ImageEntry{ID: 2, Name: "x"}, size: 1 << 50}, "unexpected EOF"},
	} {
		_, err := newImageFS(tc.image, 1).ReadFile("x")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
