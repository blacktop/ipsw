package ota

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/pkg/ota/lzraven"
)

// Each line of a fixture payload names a file and supplies its contents.
// Only the external decoder is replaced. Publication uses the real filesystem.
type fixturePayloadReader struct{}

func (fixturePayloadReader) List(io.Reader, int64, func(PayloadEntry) error) error {
	return errors.New("unexpected fixture listing")
}

func (fixturePayloadReader) Extract(
	in io.Reader, _ int64, dir string, take func(PayloadEntry) bool,
) error {
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	for name := range strings.SplitSeq(string(data), "\n") {
		if !take(PayloadEntry{Type: 'F', Path: name}) {
			continue
		}
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func payloadZip(t *testing.T, payloads ...string) *zip.Reader {
	t.Helper()
	prev := RegisteredPayloadReader()
	t.Cleanup(func() { RegisterPayloadReader(prev) })
	RegisterPayloadReader(fixturePayloadReader{})
	var members []archiveMember
	for n, payload := range payloads {
		name := fmt.Sprintf("AssetData/payloadv2/payload.%03d", n)
		members = append(members, archiveMember{name, []byte(payload)})
	}
	data := zipMembers(t, zip.Store, members...)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func checkPublished(t *testing.T, dest string, paths, calls, want []string) {
	t.Helper()
	if !slices.Equal(paths, calls) || len(paths) != len(want) {
		t.Fatalf("paths = %q, callbacks = %q, want %q", paths, calls, want)
	}
	for n, path := range paths {
		checkPublishedFile(t, path, dest, want[n])
	}
}

func checkPublishedFile(t *testing.T, path, dest, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s contains %q, want %q", path, got, want)
	}
	actual, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.Stat(filepath.Join(dest, want))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(actual, expected) {
		t.Errorf("%s does not identify %s under %s", path, want, dest)
	}
}

func TestRemoteExtractDestination(t *testing.T) {
	for _, dest := range []string{"out", "out/", "./out", ".", t.TempDir()} {
		t.Run(dest, func(t *testing.T) {
			t.Chdir(t.TempDir())
			zr := payloadZip(t, "System/unicode.tcl")
			var calls []string
			paths, err := RemoteExtract(zr, "^System/unicode[.]tcl$", dest, func(p string) bool {
				calls = append(calls, p)
				return false
			})
			if err != nil {
				t.Fatal(err)
			}
			checkPublished(t, dest, paths, calls, []string{"System/unicode.tcl"})
		})
	}
}

// TestRemoteExtractReportsUnsupportedLZRaven pins that a host which cannot
// decode LZRaven gets the compatibility error from the first payload, not a
// generic "not found" after probing every payload.
func TestRemoteExtractReportsUnsupportedLZRaven(t *testing.T) {
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	script := "#!/bin/sh\necho x >> " + calls + "\ncat >/dev/null\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "aa"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)

	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	for _, name := range []string{"AssetData/payloadv2/payload.000", "AssetData/payloadv2/payload.001"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(lzraven.Magic + "synthetic")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}

	_, err = RemoteExtract(zr, "dyld_shared_cache", t.TempDir(), func(string) bool { return false })
	if !errors.Is(err, lzraven.ErrUnsupported) {
		t.Fatalf("RemoteExtract() error = %v, want ErrUnsupported", err)
	}
	probes, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(probes, []byte("x")); n != 1 {
		t.Fatalf("aa ran %d times, want 1 (stop at the first payload)", n)
	}
}
