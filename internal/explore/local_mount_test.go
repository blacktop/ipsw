package explore

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/internal/utils"
)

// folderMount stands for the mount of an image.
type folderMount struct {
	folder         string
	fail, stay     error // from mounting and from unmounting
	image          []byte
	mounted, ended int
}

func (m *folderMount) mount(image string) (string, func() error, error) {
	m.mounted++
	m.image, _ = os.ReadFile(image)
	return m.folder, func() error { m.ended++; return m.stay }, m.fail
}

func hfsImage() []byte {
	image := make([]byte, 8192)
	copy(image[1024:], "H+")
	return image
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		name = filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, ok := strings.CutPrefix(content, "-> "); ok {
			err = os.Symlink(target, name)
		} else {
			err = os.WriteFile(name, []byte(content), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func skipWithoutMounts(t *testing.T) {
	t.Helper()
	if err := CheckCanMount(runtime.GOOS, ErrUnsupportedImage); err != nil {
		t.Skip(err)
	}
}

// refusingReader is a registered reader that opens nothing.
type refusingReader struct{ err error }

func (r refusingReader) OpenImage(io.ReaderAt, int64, []byte) (Image, uint64, error) {
	return nil, 0, r.err
}

// openCase is an image that is read in place, mounted, or neither.
type openCase struct {
	image  []byte
	reader ImageReader
	want   string
}

const inPlace, mounts, fails = "in place", "mounts", "fails"

func TestOpenOrMount(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{localFile: localData})
	damaged := bytes.Clone(volume)
	damaged[100] ^= 1
	key, other := bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32)
	unsupported := fmt.Errorf("%w: other", ErrUnsupportedImage)
	for name, tc := range map[string]openCase{
		"built-in reader":     {volume, nil, inPlace},
		"registered reader":   {volume, &fakeImage{}, inPlace},
		"HFS+":                {hfsImage(), nil, mounts},
		"encrypted HFS+":      {sealAEA(t, hfsImage(), key, key), nil, mounts},
		"registered, format":  {hfsImage(), refusingReader{unsupported}, mounts},
		"registered, cleanup": {hfsImage(), refusingReader{errors.Join(unsupported, io.EOF)}, fails},
		"registered, damaged": {hfsImage(), refusingReader{io.ErrUnexpectedEOF}, fails},
		"damaged":             {damaged, nil, fails},
		"wrong key":           {sealAEA(t, volume, key, other), nil, fails},
		"wrong key, HFS+":     {sealAEA(t, hfsImage(), key, other), nil, fails},
	} {
		t.Run(name, tc.test)
	}
}

func (tc openCase) test(t *testing.T) {
	if tc.want == mounts {
		skipWithoutMounts(t)
	}
	archive := openLocal(t, localIPSW(t, localMember{"a.dmg", zip.Deflate, tc.image}))
	RegisterImageReader(tc.reader)
	t.Cleanup(func() { RegisterImageReader(nil) })
	source, err := archive.Image("a.dmg")
	if err != nil {
		t.Fatal(err)
	}
	m := &folderMount{folder: t.TempDir()}
	writeTree(t, m.folder, map[string]string{localFile: localData})
	image, root, err := source.OpenOrMount(m.mount)
	if (err != nil) != (tc.want == fails) || (m.mounted == 1) != (tc.want == mounts) {
		t.Fatalf("opened with %v, mounted %d times, want %q", err, m.mounted, tc.want)
	}
	if err == nil {
		readAndClose(t, image, root, tc.reader == nil || tc.want == mounts)
	}
	m.wantUnmounted(t)
	if err := archive.Close(); err != nil {
		t.Error(err)
	}
	wantNoTempFiles(t)
}

// wantUnmounted also checks that what was mounted was the whole, plain image.
func (m *folderMount) wantUnmounted(t *testing.T) {
	t.Helper()
	if m.mounted != m.ended || m.mounted > 0 && !bytes.Equal(m.image, hfsImage()) {
		t.Errorf("mounted %d bytes, unmounted %d times", len(m.image), m.ended)
	}
}

func readAndClose(t *testing.T, image Image, root uint64, read bool) {
	t.Helper()
	if read {
		if got, err := readLocalFile(image, root); err != nil || got != localData {
			t.Errorf("read %q, %v", got, err)
		}
	}
	if err := image.Close(); err != nil {
		t.Error(err)
	}
}

func TestOpenOrMountCanceled(t *testing.T) {
	name := localIPSW(t, localMember{"a.dmg", zip.Store, hfsImage()})
	ctx, cancel := context.WithCancel(t.Context())
	archive, err := OpenLocalIPSW(ctx, name, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = archive.Close() }()
	source, err := archive.Image("a.dmg")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	m := &folderMount{}
	_, _, err = source.OpenOrMount(m.mount)
	if !errors.Is(err, context.Canceled) || m.mounted != 0 {
		t.Errorf("opened with %v, mounted %d times", err, m.mounted)
	}
	wantNoTempFiles(t)
}

func TestCheckCanMount(t *testing.T) {
	reason := fmt.Errorf("%w: HFS+", ErrUnsupportedImage)
	err := CheckCanMount("windows", reason)
	if !errors.Is(err, ErrUnsupportedImage) || !strings.Contains(err.Error(), "Windows") {
		t.Errorf("on Windows: %v", err)
	}
	for _, goos := range []string{"darwin", "linux"} {
		if err := CheckCanMount(goos, reason); err != nil {
			t.Errorf("on %s: %v", goos, err)
		}
	}
}

// TestMountCleanup checks that a failure removes the unpacked image, unless the
// image is still mounted.
func TestMountCleanup(t *testing.T) {
	skipWithoutMounts(t)
	busy := fmt.Errorf("%w: busy", utils.ErrMountCleanup)
	failed := errors.New("no such file system")
	folder := t.TempDir()
	gone := filepath.Join(folder, "gone")
	for name, tc := range map[string]struct {
		mount folderMount
		want  error
		kept  int
	}{
		"closed":                       {folderMount{folder: folder}, nil, 0},
		"mount fails":                  {folderMount{fail: failed}, failed, 0},
		"mount fails, stays":           {folderMount{fail: busy}, busy, 1},
		"unmount fails":                {folderMount{folder: folder, stay: busy}, busy, 1},
		"no root":                      {folderMount{folder: gone}, os.ErrNotExist, 0},
		"no root, unmount fails":       {folderMount{folder: gone, stay: busy}, os.ErrNotExist, 1},
		"no root, unmount fails, busy": {folderMount{folder: gone, stay: busy}, busy, 1},
	} {
		t.Run(name, func(t *testing.T) {
			archive := openLocal(t, localIPSW(t, localMember{"a.dmg", zip.Store, hfsImage()}))
			source, err := archive.Image("a.dmg")
			if err != nil {
				t.Fatal(err)
			}
			image, _, err := source.OpenOrMount(tc.mount.mount)
			if err == nil {
				err = image.Close()
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("ended with %v, want %v", err, tc.want)
			}
			kept, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw_*", "a.dmg"))
			if err != nil || len(kept) != tc.kept {
				t.Errorf("kept %v, %v, want %d", kept, err, tc.kept)
			}
		})
	}
}
