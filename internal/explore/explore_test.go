package explore

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// TestReadFile reads a stored and a compressed member of a ZIP whole.
func TestReadFile(t *testing.T) {
	want := bytes.Repeat([]byte("fake manifest "), 4096)
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, method := range map[string]uint16{"stored.plist": zip.Store, "deflated.plist": zip.Deflate} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(want); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "fake.zip")
	if err := os.WriteFile(target, archive.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	session, err := Open(target, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	entries, err := session.List(session.Root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("List = %+v, %v", entries, err)
	}
	for _, e := range entries {
		got, err := session.ReadFile(session.Root, e)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("ReadFile(%s) = %d bytes, %v; want %d", e.Name, len(got), err, len(want))
		}
	}
}

type readAtFunc func(p []byte, off int64) (int, error)

func (f readAtFunc) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

// oneFileDir opens every entry as the same content.
type oneFileDir struct{ content *Content }

func (d oneFileDir) List() ([]Entry, error)       { return nil, nil }
func (d oneFileDir) Enter(Entry) (Dir, error)     { return nil, ErrNotArchive }
func (d oneFileDir) Open(Entry) (*Content, error) { return d.content, nil }

// TestHead checks that a file shorter than its listed size gives the bytes it
// has, and that a failed read is not taken for one: a dropped connection
// reports an error that wraps io.EOF.
func TestHead(t *testing.T) {
	short := oneFileDir{&Content{ReaderAt: bytes.NewReader([]byte("fake")), Size: 64}}
	head, size, err := new(Session).Head(short, Entry{Name: "fake"}, 16)
	if err != nil || string(head) != "fake" || size != 64 {
		t.Errorf("short file: Head = %q, %d, %v", head, size, err)
	}

	dropped := &url.Error{Op: "Get", URL: "http://fake.test/fake.ipsw", Err: io.EOF}
	failing := oneFileDir{&Content{Size: 64, ReaderAt: readAtFunc(func([]byte, int64) (int, error) {
		return 0, dropped
	})}}
	if head, _, err := new(Session).Head(failing, Entry{Name: "fake"}, 16); !errors.Is(err, dropped) {
		t.Errorf("failed read: Head = %q, %v, want the read error", head, err)
	}
}
