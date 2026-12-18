package explore

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileMode(t *testing.T) {
	for unix, want := range map[uint32]fs.FileMode{
		0o100644: 0o644,
		0o104755: 0o755 | fs.ModeSetuid,
		0o042775: 0o775 | fs.ModeDir | fs.ModeSetgid,
		0o041777: 0o777 | fs.ModeDir | fs.ModeSticky,
		0o120755: 0o755 | fs.ModeSymlink,
		0o010600: 0o600 | fs.ModeNamedPipe,
		0o140600: 0o600 | fs.ModeSocket,
		0o020620: 0o620 | fs.ModeDevice | fs.ModeCharDevice,
		0o060660: 0o660 | fs.ModeDevice,
		0o000644: 0o644 | fs.ModeIrregular,
	} {
		if got := FileMode(unix); got != want {
			t.Errorf("FileMode(%#o) = %v, want %v", unix, got, want)
		}
	}
}

// fakeImage is a file system with one file and one link in its root folder.
type fakeImage struct {
	key    []byte
	image  []byte // what it was given to open
	closed bool
}

const (
	fakeRoot = 7
	fakeFile = 8
	fakeLink = 9
)

var fakeBytes = []byte("fake file contents")

func (f *fakeImage) OpenImage(source io.ReaderAt, size int64, key []byte) (Image, uint64, error) {
	f.key = key
	f.image = make([]byte, size)
	if _, err := source.ReadAt(f.image, 0); err != nil && err != io.EOF {
		return nil, 0, err
	}
	return f, fakeRoot, nil
}

func (f *fakeImage) ReadDir(id uint64) ([]ImageEntry, error) {
	if id != fakeRoot {
		return nil, errors.New("not a folder")
	}
	return []ImageEntry{{ID: fakeLink, Name: "link", Kind: Link}, {ID: fakeFile, Name: "file"}}, nil
}

func (f *fakeImage) Stat(id uint64) (ImageInfo, error) {
	if id == fakeLink {
		return ImageInfo{Size: 4, Mode: 0o755 | fs.ModeSymlink}, nil
	}
	return ImageInfo{Size: int64(len(fakeBytes)), Mode: 0o640, ModTime: time.Unix(1000, 0)}, nil
}

func (f *fakeImage) Readlink(uint64) (string, error) { return "file", nil }

func (f *fakeImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if id != fakeFile {
		return nil, 0, errors.New("not a file")
	}
	return bytes.NewReader(fakeBytes), int64(len(fakeBytes)), nil
}

func (f *fakeImage) Close() error {
	f.closed = true
	return nil
}

// TestRegisteredImageReader opens a file that starts as an APFS container
// does and checks that the registered reader serves its tree.
func TestRegisteredImageReader(t *testing.T) {
	fake := &fakeImage{}
	RegisterImageReader(fake)
	t.Cleanup(func() { RegisterImageReader(nil) })

	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := filepath.Join(t.TempDir(), "container.bin")
	if err := os.WriteFile(target, container, 0o644); err != nil {
		t.Fatal(err)
	}
	session, err := Open(target, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if session.Format != formatAPFS || fake.key != nil {
		t.Fatalf("format %q, key %v", session.Format, fake.key)
	}
	entries, err := session.List(session.Root)
	if err != nil || len(entries) != 2 || entries[0].Name != "file" || entries[1].Kind != Link {
		t.Fatalf("List = %+v, %v", entries, err)
	}
	file, err := session.Stat(session.Root, entries[0])
	sized := file.Size == int64(len(fakeBytes)) && file.ModTime.Equal(time.Unix(1000, 0))
	if err != nil || file.Mode != 0o640 || !sized {
		t.Fatalf("Stat(file) = %+v, %v", file, err)
	}
	link, err := session.Stat(session.Root, entries[1])
	if err != nil || link.Link != "file" || link.Size != -1 {
		t.Fatalf("Stat(link) = %+v, %v", link, err)
	}
	head, size, err := session.Head(session.Root, entries[0], 4)
	if err != nil || string(head) != "fake" || size != int64(len(fakeBytes)) {
		t.Fatalf("Head = %q, %d, %v", head, size, err)
	}
	if _, _, err := session.Head(session.Root, entries[1], 4); err == nil {
		t.Fatal("Head of a link succeeded")
	}
	if err := session.Close(); err != nil || !fake.closed {
		t.Fatalf("Close = %v, image closed %v", err, fake.closed)
	}
}

// fakeCache is a fakeImage that also reads a dyld shared cache.
type fakeCache struct {
	*fakeImage
	how CacheExtract
}

func (f *fakeCache) OpenImage(source io.ReaderAt, size int64, key []byte) (Image, uint64, error) {
	_, root, err := f.fakeImage.OpenImage(source, size, key)
	return f, root, err
}

func (f *fakeCache) CacheImages(dir uint64, name string) ([]string, error) {
	if dir != fakeRoot || name != "file" {
		return nil, errors.New("not a cache")
	}
	return []string{"/usr/lib/libfake.dylib"}, nil
}

func (f *fakeCache) ExtractCacheImage(dir uint64, name, path string, how CacheExtract, w io.Writer) error {
	if dir != fakeRoot || name != "file" {
		return errors.New("not a cache")
	}
	f.how = how
	_, err := io.WriteString(w, path)
	return err
}

// TestSessionCacheReader checks that a session reaches the cache reader of
// the image a folder is in, and says so when there is none.
func TestSessionCacheReader(t *testing.T) {
	container := make([]byte, 4096)
	copy(container[32:], "NXSB")
	target := filepath.Join(t.TempDir(), "container.bin")
	if err := os.WriteFile(target, container, 0o644); err != nil {
		t.Fatal(err)
	}
	open := func(reader ImageReader) *Session {
		RegisterImageReader(reader)
		t.Cleanup(func() { RegisterImageReader(nil) })
		session, err := Open(target, Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		return session
	}

	plain := open(&fakeImage{})
	if _, err := plain.CacheImages(plain.Root, "file"); !errors.Is(err, ErrNoCacheReader) {
		t.Fatalf("CacheImages on an image without a cache reader = %v", err)
	}
	var out bytes.Buffer
	err := plain.ExtractCacheImage(plain.Root, "file", "/usr/lib/libfake.dylib", CacheExtract{}, &out)
	if !errors.Is(err, ErrNoCacheReader) || out.Len() != 0 {
		t.Fatalf("ExtractCacheImage on an image without a cache reader = %v, wrote %d bytes", err, out.Len())
	}

	cache := &fakeCache{fakeImage: &fakeImage{}}
	session := open(cache)
	paths, err := session.CacheImages(session.Root, "file")
	if err != nil || len(paths) != 1 || paths[0] != "/usr/lib/libfake.dylib" {
		t.Fatalf("CacheImages = %v, %v", paths, err)
	}
	how := CacheExtract{NoLocalSymbols: true, ObjC: true}
	if err := session.ExtractCacheImage(session.Root, "file", paths[0], how, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != paths[0] || cache.how != how {
		t.Fatalf("extracted %q with %+v", out.String(), cache.how)
	}
	if _, err := session.CacheImages(session.Root, "other"); err == nil {
		t.Fatal("CacheImages of a file that is not a cache succeeded")
	}
}

func TestImageFormats(t *testing.T) {
	previous := RegisteredImageReader()
	t.Cleanup(func() { RegisterImageReader(previous) })

	for _, tc := range []struct {
		name                     string
		offset                   int
		magic, plain, registered string
	}{
		{"raw APFS", 32, "NXSB", "APFS", "APFS"},
		{"raw HFS+", 1024, "H+", "", "HFS+"},
		{"raw HFSX", 1024, "HX", "", "HFSX"},
		{"partition table", 512, "EFI PART", "APFS", "GPT"},
		{"disk image", 4096 - 512, "koly", "DMG", "DMG"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 4096)
			copy(data[tc.offset:], tc.magic)
			content := &Content{ReaderAt: bytes.NewReader(data), Size: int64(len(data))}
			RegisterImageReader(nil)
			if got, err := sniff(content, "disk"); err != nil || got != tc.plain {
				t.Fatalf("default format = %q, %v, want %q", got, err, tc.plain)
			}

			fake := &fakeImage{}
			RegisterImageReader(fake)
			s := new(Session)
			defer s.Close()
			opened, err := s.open("disk", content)
			if err != nil || opened.Format != tc.registered || !bytes.Equal(fake.image, data) {
				t.Fatalf("open = %q, %v, want %q and original image", opened.Format, err, tc.registered)
			}
		})
	}
}
