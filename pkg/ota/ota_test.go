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

func TestRemoteExtractPublicationError(t *testing.T) {
	const u, d = "System/unicode.tcl", "System/dictation.dspg"
	for _, tc := range []struct {
		name    string
		members []string
		blockU  bool
		want    []string
	}{
		{"free-first", []string{d, u}, false, []string{d, u}},
		{"free-last", []string{u, d}, false, []string{u, d}},
		{"blocked-first", []string{u, d}, true, []string{d}},
		{"blocked-last", []string{d, u}, true, []string{d}},
		{"blocked-only", []string{u}, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			target := filepath.Join(dest, u)
			if tc.blockU {
				if err := os.MkdirAll(target, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			zr := payloadZip(t, tc.members...)
			var calls []string
			pattern := "^System/(unicode[.]tcl|dictation[.]dspg)$"
			paths, err := RemoteExtract(zr, pattern, dest, func(p string) bool {
				calls = append(calls, p)
				return false
			})
			checkPublished(t, dest, paths, calls, tc.want)
			if tc.blockU {
				checkRenameError(t, err, target)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func checkRenameError(t *testing.T, err error, target string) {
	t.Helper()
	var rename *os.LinkError
	if !errors.As(err, &rename) || rename.Op != "rename" || rename.New != target {
		t.Fatalf("error = %v, want rename failure at %q", err, target)
	}
	// The errno for renaming a file over a directory depends on the host.
	src := filepath.Join(t.TempDir(), "file")
	if writeErr := os.WriteFile(src, nil, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	var probe *os.LinkError
	if !errors.As(os.Rename(src, target), &probe) || !errors.Is(err, probe.Err) {
		t.Errorf("error = %v, want original cause from %v", err, probe)
	}
}

func TestRemoteExtractEachFile(t *testing.T) {
	const s, u = "System/stringprep.tcl", "System/unicode.tcl"
	for _, tc := range []struct {
		name, pattern string
		stop          bool
		want          []string
	}{
		{"both", "^System/(stringprep|unicode)[.]tcl$", false, []string{s, u}},
		{"single", "^System/unicode[.]tcl$", false, []string{u}},
		{"stop", "^System/", true, []string{s}},
		{"miss", "^absent$", false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			zr := payloadZip(t, s+"\n"+u, "System/later")
			var calls []string
			paths, err := RemoteExtract(zr, tc.pattern, dest, func(p string) bool {
				calls = append(calls, p)
				return tc.stop
			})
			if tc.want == nil {
				if fmt.Sprint(err) != tc.pattern+" not found" {
					t.Fatalf("expected not found, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			checkPublished(t, dest, paths, calls, tc.want)
			if tc.stop {
				for _, name := range []string{u, "System/later"} {
					if _, err := os.Stat(filepath.Join(dest, name)); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("unexpected publication after stop for %s: %v", name, err)
					}
				}
			}
		})
	}
}

func TestRemoteExtractPartialMember(t *testing.T) {
	const s, u = "System/stringprep.tcl", "System/unicode.tcl"
	dest := t.TempDir()
	target := filepath.Join(dest, u)
	if err := os.MkdirAll(target, 0o750); err != nil {
		t.Fatal(err)
	}
	// The second member needs a directory where the first published a file.
	zr := payloadZip(t, s+"\n"+u, s+"/child", "System/later")
	var calls []string
	paths, err := RemoteExtract(zr, "^System/", dest, func(p string) bool {
		calls = append(calls, p)
		return filepath.Base(p) == "later"
	})
	checkPublished(t, dest, paths, calls, []string{s, "System/later"})
	checkRenameError(t, err, target)
	var mkdir *os.PathError
	if !errors.As(err, &mkdir) || mkdir.Path != filepath.Join(dest, s) {
		t.Errorf("missing directory creation failure for %s in %v", s, err)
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
