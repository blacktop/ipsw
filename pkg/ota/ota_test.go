package ota

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/pkg/ota/lzraven"
	"github.com/ulikunitz/xz"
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

// pbzxStream wraps data in a single PBZX chunk, xz compressed or stored.
func pbzxStream(t *testing.T, data []byte, compressed bool) []byte {
	t.Helper()
	chunk := data
	if compressed {
		var buf bytes.Buffer
		w, err := xz.NewWriter(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if chunk = buf.Bytes(); len(chunk) >= len(data) {
			t.Fatalf("fixture did not shrink: %d >= %d", len(chunk), len(data))
		}
	}
	out := binary.BigEndian.AppendUint64([]byte("pbzx"), uint64(len(data)))
	out = binary.BigEndian.AppendUint64(out, uint64(len(data)))
	out = binary.BigEndian.AppendUint64(out, uint64(len(chunk)))
	return append(out, chunk...)
}

// softwarePayload is one payload member on a host with no archive tools.
func softwarePayload(t *testing.T, payload []byte) *zip.Reader {
	t.Helper()
	prev := RegisteredPayloadReader()
	t.Cleanup(func() { RegisterPayloadReader(prev) })
	RegisterPayloadReader(nil)
	t.Setenv("PATH", t.TempDir())
	data := zipMembers(t, zip.Store, archiveMember{"AssetData/payloadv2/payload.000", payload})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func softwareMembers() []archiveMember {
	return []archiveMember{
		{"System/first.tcl", []byte(strings.Repeat("first file\n", 100))},
		{"System/other", []byte(strings.Repeat("unwanted\n", 100))},
		{"System/second.tcl", []byte(strings.Repeat("second file\n", 100))},
	}
}

func TestSoftwareExtractReturnsBytes(t *testing.T) {
	members := softwareMembers()
	for _, compressed := range []bool{true, false} {
		t.Run(fmt.Sprintf("compressed=%t", compressed), func(t *testing.T) {
			zr := softwarePayload(t, pbzxStream(t, appleArchive(members), compressed))
			dest := t.TempDir()
			paths, err := RemoteExtract(zr, "[.]tcl$", dest, func(string) bool { return false })
			if err != nil {
				t.Fatal(err)
			}
			want := []string{
				filepath.Join(dest, members[0].name), filepath.Join(dest, members[2].name),
			}
			if !slices.Equal(paths, want) {
				t.Fatalf("paths = %q, want %q", paths, want)
			}
			checkBytes(t, want[0], members[0].data)
			checkBytes(t, want[1], members[2].data)

			found, path, err := Parse(zr.File[0], t.TempDir(), "^System/first[.]tcl$")
			if err != nil || !found {
				t.Fatalf("Parse() = %t, %q, %v", found, path, err)
			}
			checkBytes(t, path, members[0].data)

			// A substring in another case is not a regular expression match.
			for _, pattern := range []string{"^absent$", "SYSTEM/FIRST"} {
				_, err := RemoteExtract(zr, pattern, t.TempDir(), func(string) bool { return false })
				if fmt.Sprint(err) != pattern+" not found" {
					t.Errorf("error = %v, want %q not found", err, pattern)
				}
			}
		})
	}
}

func checkBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s holds %d bytes, want %d", path, len(got), len(want))
	}
}

func TestSoftwareExtractReportsBadPayload(t *testing.T) {
	archive := appleArchive(softwareMembers())
	good := pbzxStream(t, archive, true)
	corrupt := slices.Clone(good)
	corrupt[len(corrupt)/2] ^= 0xff
	legacy := pbzxStream(t, []byte("\x10\x01\x00\x00 pre iOS 14 entry"), false)
	for _, tc := range []struct {
		name    string
		payload []byte
		want    string
	}{
		{"empty", nil, "payload header"},
		{"unknown", []byte("junk payload"), "unsupported archive format"},
		{"lzraven", []byte(lzraven.Magic + "synthetic"), "LZRaven"},
		{"legacy", legacy, "unsupported archive format"},
		{"truncated-stream", good[:len(good)-8], "failed to decode"},
		{"corrupt-chunk", corrupt, "failed to decode"},
		{"short-entry", pbzxStream(t, archive[:len(archive)-8], false), "unexpected EOF"},
		{"short-header", pbzxStream(t, archive[:8], false), "failed to parse payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zr := softwarePayload(t, tc.payload)
			dest := t.TempDir()
			paths, err := RemoteExtract(zr, "[.]tcl$", dest, func(string) bool { return false })
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(paths) != 0 {
				t.Fatalf("paths = %q, error = %v, want %q", paths, err, tc.want)
			}
			left, err := os.ReadDir(dest)
			if err != nil || len(left) != 0 {
				t.Errorf("destination holds %v (%v), want nothing", left, err)
			}
		})
	}
}

// linkEntry is one symbolic link record of an Apple archive.
func linkEntry(path, target string) []byte {
	fields := binary.LittleEndian.AppendUint16([]byte("TYP1LPATP"), uint16(len(path)))
	fields = append(fields, path...)
	fields = binary.LittleEndian.AppendUint16(append(fields, "LNKP"...), uint16(len(target)))
	fields = append(fields, target...)
	out := binary.LittleEndian.AppendUint16([]byte("AA01"), uint16(6+len(fields)))
	return append(out, fields...)
}

func TestSoftwareExtractLinks(t *testing.T) {
	// An uncompressed member, holding a link next to its target.
	target := archiveMember{"System/real", []byte("target")}
	payload := append(appleArchive([]archiveMember{target}), linkEntry("System/alias", "real")...)
	zr := softwarePayload(t, payload)
	dest := t.TempDir()
	if _, err := RemoteExtract(zr, "^System/", dest, func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	link, err := os.Readlink(filepath.Join(dest, "System/alias"))
	if err != nil || link != "real" {
		t.Fatalf("link = %q, %v, want real", link, err)
	}
}

func TestSoftwareExtractStaysInDestination(t *testing.T) {
	outside := t.TempDir()
	file := func(name string) []byte {
		return appleArchive([]archiveMember{{name, []byte("escaped")}})
	}
	for name, payload := range map[string][]byte{
		"dotdot": file("../../escaped"),
		"link":   append(linkEntry("out", outside), file("out/escaped")...),
	} {
		t.Run(name, func(t *testing.T) {
			zr := softwarePayload(t, payload)
			dest := filepath.Join(t.TempDir(), "a", "b")
			paths, err := RemoteExtract(zr, ".", dest, func(string) bool { return false })
			if err == nil || !strings.Contains(err.Error(), "failed to write") || len(paths) != 0 {
				t.Fatalf("paths = %q, error = %v, want refused write", paths, err)
			}
		})
	}
	if left, err := os.ReadDir(outside); err != nil || len(left) != 0 {
		t.Errorf("outside holds %v (%v), want nothing", left, err)
	}
}
