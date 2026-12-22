package explore

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

const internals = "node 0x1f of tree 7 has a bad key at 0x40"

// brokenReader fails every step with err, or only the opening.
type brokenReader struct {
	open, later error
}

func (r brokenReader) OpenImage(io.ReaderAt, int64, []byte) (Image, uint64, error) {
	if r.open != nil {
		return nil, 0, r.open
	}
	return brokenImage(r), 1, nil
}

type brokenImage brokenReader

func (m brokenImage) ReadDir(uint64) ([]ImageEntry, error) { return nil, m.later }
func (m brokenImage) Stat(uint64) (ImageInfo, error)       { return ImageInfo{}, m.later }
func (m brokenImage) Readlink(uint64) (string, error)      { return "", m.later }
func (m brokenImage) Close() error                         { return m.later }
func (m brokenImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if id == 0 {
		return nil, 0, m.later
	}
	return brokenFile(m), 1, nil
}

type brokenFile brokenImage

func (f brokenFile) ReadAt([]byte, int64) (int, error) { return 0, f.later }

func registeredLocal(t *testing.T, reader ImageReader) *LocalImage {
	t.Helper()
	archive := openLocal(t, localIPSW(t, localMember{"a.dmg", zip.Store, make([]byte, 4096)}))
	RegisterImageReader(reader)
	t.Cleanup(func() { RegisterImageReader(nil) })
	source, err := archive.Image("a.dmg")
	if err != nil {
		t.Fatal(err)
	}
	return source
}

// TestRegisteredReaderDiagnostics checks each step for an error that keeps its
// cause and names the image, but does not repeat what the reader said.
func TestRegisteredReaderDiagnostics(t *testing.T) {
	source := errors.New("source failed")
	for name, tc := range map[string]struct {
		cause error
		shown string
	}{
		"unknown":     {source, "may be damaged"},
		"missing":     {fs.ErrNotExist, fs.ErrNotExist.Error()},
		"canceled":    {context.Canceled, context.Canceled.Error()},
		"timeout":     {context.DeadlineExceeded, context.DeadlineExceeded.Error()},
		"unsupported": {ErrUnsupportedImage, ErrUnsupportedImage.Error()},
		"disk":        {syscall.EIO, syscall.EIO.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			raw := fmt.Errorf("%w: "+internals, tc.cause)
			_, _, err := registeredLocal(t, brokenReader{open: raw}).Open(ImageOpenOptions{})
			steps := map[string]error{"open image": err}
			image, _, err := registeredLocal(t, brokenReader{later: raw}).Open(ImageOpenOptions{})
			if err != nil {
				t.Fatal(err)
			}
			_, steps["list"] = image.ReadDir(0)
			_, steps["stat"] = image.Stat(0)
			_, steps["link"] = image.Readlink(0)
			_, _, steps["open file"] = image.Open(0)
			file, _, err := image.Open(1)
			if err != nil {
				t.Fatal(err)
			}
			_, steps["read"] = file.ReadAt(make([]byte, 1), 0)
			steps["close"] = image.Close()
			for step, err := range steps {
				wantDiagnostic(t, step, err, tc.cause, tc.shown)
			}
		})
	}
}

func wantDiagnostic(t *testing.T, step string, err, cause error, shown string) {
	t.Helper()
	if !errors.Is(err, cause) {
		t.Errorf("%s: %v lost its cause %v", step, err, cause)
		return
	}
	for err := err; err != nil; err = errors.Unwrap(err) {
		text := fmt.Sprintf("%v %+v %q", err, err, err)
		if strings.Contains(text, internals) {
			t.Errorf("%s shows the reader's text: %s", step, text)
		}
	}
	if text := err.Error(); !strings.Contains(text, "a.dmg") || !strings.Contains(text, shown) {
		t.Errorf("%s: %q does not have the image's name and %q", step, text, shown)
	}
}

func TestRegisteredReaderEndOfFile(t *testing.T) {
	image, _, err := registeredLocal(t, brokenReader{later: io.EOF}).Open(ImageOpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	file, _, err := image.Open(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.ReadAt(make([]byte, 1), 0); err != io.EOF {
		t.Fatalf("end of file: %v", err)
	}
}

// TestRegisteredReaderKeyHint checks that only the opening of an image, which
// proves its key, gives a wrong key as a possible reason.
func TestRegisteredReaderKeyHint(t *testing.T) {
	broken := errors.New(internals)
	source := registeredLocal(t, brokenReader{open: broken})
	source.key = []byte{1}
	if _, _, err := source.Open(ImageOpenOptions{}); !strings.Contains(err.Error(), "key") {
		t.Errorf("opening: %v", err)
	}
	RegisterImageReader(brokenReader{later: broken})
	image, _, err := source.Open(ImageOpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := image.Close(); err == nil || strings.Contains(err.Error(), "key") {
		t.Errorf("closing: %v", err)
	}
}

// foreignFormat says by its own Is method that it is ErrUnsupportedImage.
type foreignFormat struct{}

func (foreignFormat) Error() string        { return internals }
func (foreignFormat) Is(target error) bool { return target == ErrUnsupportedImage }

// TestRegisteredReaderUnsupported tells an unsupported format from one whose
// cleanup failed as well.
func TestRegisteredReaderUnsupported(t *testing.T) {
	format := fmt.Errorf("%w: %w", ErrUnsupportedImage, errors.New(internals))
	failed := errors.New("close failed")
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"format":                {format, true},
		"format with a reason":  {fmt.Errorf("%w: %w", format, errors.New(internals)), true},
		"own type":              {fmt.Errorf("open: %w", foreignFormat{}), true},
		"clean":                 {errors.Join(format, nil), true},
		"failed cleanup":        {errors.Join(format, failed), false},
		"bare, failed cleanup":  {errors.Join(ErrUnsupportedImage, failed), false},
		"typed, failed cleanup": {errors.Join(foreignFormat{}, failed), false},
	} {
		_, _, err := registeredLocal(t, brokenReader{open: tc.err}).Open(ImageOpenOptions{})
		if err == nil || errors.Is(err, ErrUnsupportedImage) != tc.want {
			t.Errorf("%s: %v, want unsupported %t", name, err, tc.want)
		}
	}
}
