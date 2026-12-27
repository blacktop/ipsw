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
	"regexp"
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

// linkPayloadReader is the fixture reader for payloads holding links as well.
type linkPayloadReader struct{ fixturePayloadReader }

func (linkPayloadReader) Extract(
	in io.Reader, _ int64, dir string, take func(PayloadEntry) bool,
) error {
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	name, target, isLink := strings.Cut(string(data), " -> ")
	if !take(PayloadEntry{Type: 'F', Path: name}) {
		return nil
	}
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if isLink {
		return os.Symlink(target, path)
	}
	return os.WriteFile(path, []byte(name), 0o600)
}

// eachExtractor runs test with every way of unpacking a member. The function it
// passes makes a payload per entry, "name" for a file or "name -> target" for a link.
func eachExtractor(t *testing.T, test func(*testing.T, func(...string) *zip.Reader)) {
	for _, extractor := range []string{"go", "aa", "reader"} {
		t.Run(extractor, func(t *testing.T) {
			if extractor == "aa" && findAA() == "" {
				t.Skip("aa is not installed")
			}
			prev := RegisteredPayloadReader()
			t.Cleanup(func() { RegisterPayloadReader(prev) })
			RegisterPayloadReader(nil)
			if extractor == "go" {
				t.Setenv("PATH", t.TempDir())
			}
			if extractor == "reader" {
				RegisterPayloadReader(linkPayloadReader{})
			}
			test(t, func(entries ...string) *zip.Reader {
				return entryZip(t, extractor != "reader", entries)
			})
		})
	}
}

func entryZip(t *testing.T, archived bool, entries []string) *zip.Reader {
	t.Helper()
	var members []archiveMember
	for n, entry := range entries {
		payload := []byte(entry)
		if name, target, isLink := strings.Cut(entry, " -> "); archived && isLink {
			payload = linkEntry(name, target)
		} else if archived {
			payload = appleArchive([]archiveMember{{name, []byte(name)}})
		}
		name := fmt.Sprintf("AssetData/payloadv2/payload.%03d", n)
		members = append(members, archiveMember{name, payload})
	}
	data := zipMembers(t, zip.Store, members...)
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

// realTempDir returns a temporary directory whose path holds no links.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// checkTree compares the files below dir, directories ending in a slash.
func checkTree(t *testing.T, dir string, want ...string) {
	t.Helper()
	var got []string
	mustDo(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if d.IsDir() {
			rel += "/"
		}
		got = append(got, filepath.ToSlash(rel))
		return err
	}))
	if !slices.Equal(got, want) {
		t.Errorf("%s holds %q, want %q", dir, got, want)
	}
}

// checkErrorNames requires each path in full, not as the start of a longer one.
func checkErrorNames(t *testing.T, err error, paths ...string) {
	t.Helper()
	for _, path := range paths {
		named := regexp.MustCompile(regexp.QuoteMeta(path) + `([ :,]|$)`)
		if err == nil || !named.MatchString(err.Error()) {
			t.Errorf("error = %v, want it to name %s", err, path)
		}
	}
}

func TestPublishRefusesParentOutside(t *testing.T) {
	// ipsw selects caches with "^" + dyld.CacheRegex. That package imports this one.
	const cachePattern = `^(System/Library/(dyld|Caches/com\.apple\.dyld)/dyld_shared_cache_|` +
		`System/Library/dyld/aot_shared_cache\.[0-9]+$)`
	const cache = "System/Library/dyld/dyld_shared_cache_"
	for _, tc := range []struct{ name, pattern, link, file, last string }{
		{"existing", ".", "alias", "alias/kept", "last"},
		{"subfolder", ".", "alias", "alias/a/b/new", "last"},
		{"nested", ".", "System/alias", "System/alias/a/new", "last"},
		{"cache", cachePattern, cache + "a", cache + "a/new", cache + "b"},
	} {
		for _, absolute := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/absolute=%t", tc.name, absolute), func(t *testing.T) {
				eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
					base := realTempDir(t)
					// The name begins with the output folder's, which is not enough.
					dest, outside := filepath.Join(base, "out"), filepath.Join(base, "outside")
					mustDo(t, os.Mkdir(outside, 0o750))
					mustDo(t, os.WriteFile(filepath.Join(outside, "kept"), []byte("old"), 0o600))
					target := outside
					if !absolute {
						up := strings.Repeat("../", strings.Count(tc.link, "/")+1)
						target = up + "outside"
					}
					zr := payloads(tc.link+" -> "+target, tc.file, tc.last)
					var calls []string
					paths, err := RemoteExtract(zr, tc.pattern, dest, func(p string) bool {
						calls = append(calls, p)
						return false
					})
					want := []string{filepath.Join(dest, tc.link), filepath.Join(dest, tc.last)}
					if !slices.Equal(paths, want) || !slices.Equal(calls, want) {
						t.Errorf("paths = %q, callbacks = %q, want %q", paths, calls, want)
					}
					checkErrorNames(t, err, filepath.Join(dest, tc.file), outside, dest)
					checkTree(t, outside, "kept")
					checkBytes(t, filepath.Join(outside, "kept"), []byte("old"))
				})
			})
		}
	}
}

func TestPublishRefusesParentOutsideRelativeFolder(t *testing.T) {
	for _, tc := range []struct{ name, cwd, dest string }{
		{"plain", ".", "out"},
		{"dot", "out", "."},
		{"above", "out/wd", ".."},
		{"parent", "wd", "../out"},
		{"parent-of-linked-cwd", "elsewhere/wd", "../out"},
	} {
		for _, target := range []string{"..", "../outside", "BASE/outside"} {
			t.Run(tc.name+"/"+strings.ReplaceAll(target, "/", "_"), func(t *testing.T) {
				eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
					base := realTempDir(t)
					for _, dir := range []string{"out/wd", "outside", "wd", "elsewhere"} {
						mustDo(t, os.MkdirAll(filepath.Join(base, dir), 0o750))
					}
					mustDo(t, os.Symlink("../wd", filepath.Join(base, "elsewhere/wd")))
					t.Chdir(filepath.Join(base, tc.cwd))
					zr := payloads("alias -> "+strings.Replace(target, "BASE", base, 1), "alias/new")
					_, err := RemoteExtract(zr, ".", tc.dest, func(string) bool { return false })
					real, evalErr := filepath.EvalSymlinks(filepath.Join(tc.dest, "alias"))
					mustDo(t, evalErr)
					checkErrorNames(t, err, filepath.Join(tc.dest, "alias/new"), real, tc.dest)
					checkTree(t, base, "elsewhere/", "elsewhere/wd", "out/", "out/alias",
						"out/wd/", "outside/", "wd/")
				})
			})
		}
	}
}

// Every name here is the same output folder, seen from the working directory.
func TestPublishKeepsParentInside(t *testing.T) {
	for _, tc := range []struct{ name, cwd, dest string }{
		{"plain", ".", "out"},
		{"dot-slash", ".", "./out"},
		{"dot", "out", "."},
		{"absolute", ".", "BASE/out"},
		{"relative-link", ".", "rel"},
		{"absolute-link", ".", "abs"},
		{"parent", "wd", "../out"},
		{"parent-of-linked-cwd", "elsewhere/wd", "../out"},
	} {
		for _, link := range []string{"", "real", "BASE/out/real", "BASE/abs/real", "../back"} {
			t.Run(tc.name+"/link="+strings.ReplaceAll(link, "/", "_"), func(t *testing.T) {
				eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
					base := realTempDir(t)
					out := filepath.Join(base, "out")
					for _, dir := range []string{"out/real", "wd", "elsewhere"} {
						mustDo(t, os.MkdirAll(filepath.Join(base, dir), 0o750))
					}
					mustDo(t, os.Symlink("out", filepath.Join(base, "rel")))
					mustDo(t, os.Symlink(out, filepath.Join(base, "abs")))
					mustDo(t, os.Symlink("out/real", filepath.Join(base, "back")))
					mustDo(t, os.Symlink("../wd", filepath.Join(base, "elsewhere/wd")))
					t.Chdir(filepath.Join(base, tc.cwd))
					dest := strings.Replace(tc.dest, "BASE", base, 1)

					parent, entries := "real", []string{"real/top", "real/a/b/deep"}
					if link != "" {
						parent = "alias"
						target := strings.Replace(link, "BASE", base, 1)
						entries = []string{"alias -> " + target, "alias/top", "alias/a/b/deep"}
					}
					paths, err := RemoteExtract(payloads(entries...), ".", dest,
						func(string) bool { return false })
					mustDo(t, err)
					want := []string{
						filepath.Join(dest, parent, "top"), filepath.Join(dest, parent, "a/b/deep"),
					}
					if got := paths[len(entries)-2:]; !slices.Equal(got, want) {
						t.Errorf("paths = %q, want %q", got, want)
					}
					checkBytes(t, filepath.Join(out, "real/top"), []byte(parent+"/top"))
					checkBytes(t, filepath.Join(out, "real/a/b/deep"), []byte(parent+"/a/b/deep"))
				})
			})
		}
	}
}

// A relative output folder works where the working directory has no usable full path.
func TestPublishBelowClosedDirectory(t *testing.T) {
	for _, dest := range []string{"out", "."} {
		t.Run(dest, func(t *testing.T) {
			eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
				if strings.HasSuffix(t.Name(), "/aa") {
					t.Skip("aa needs the full path itself")
				}
				closed := filepath.Join(realTempDir(t), "closed")
				mustDo(t, os.MkdirAll(filepath.Join(closed, "wd"), 0o750))
				t.Chdir(filepath.Join(closed, "wd"))
				zr := payloads("real/first", "real/second", "alias -> real", "alias/third")
				t.Cleanup(func() { mustDo(t, os.Chmod(closed, 0o750)) })
				mustDo(t, os.Chmod(closed, 0))
				_, err := RemoteExtract(zr, ".", dest, func(string) bool { return false })
				mustDo(t, err)
				checkBytes(t, filepath.Join(dest, "real/second"), []byte("real/second"))
				checkBytes(t, filepath.Join(dest, "real/third"), []byte("alias/third"))
			})
		})
	}
}

// A file system that ignores letter case lets a link spell the folder differently.
func TestPublishKeepsParentInsideOtherCase(t *testing.T) {
	eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
		base := realTempDir(t)
		dest := filepath.Join(base, "out")
		mustDo(t, os.MkdirAll(filepath.Join(dest, "real"), 0o750))
		other := filepath.Join(base, "OUT", "real")
		if _, err := os.Stat(other); err != nil {
			t.Skip("the file system distinguishes letter case")
		}
		zr := payloads("alias -> "+other, "alias/file")
		_, err := RemoteExtract(zr, ".", dest, func(string) bool { return false })
		mustDo(t, err)
		checkBytes(t, filepath.Join(dest, "real/file"), []byte("alias/file"))
	})
}

// A short path through a link works even if the path it stands for is too long to
// open. macOS allows 1,024 bytes.
func TestPublishKeepsLongParentInside(t *testing.T) {
	for _, size := range []int{80, 200} {
		deep := strings.Repeat(strings.Repeat("d", 210)+"/", 4)
		child := strings.Repeat("c", size)
		t.Run(fmt.Sprint(len(deep+child)), func(t *testing.T) {
			eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
				base := realTempDir(t)
				t.Chdir(base)
				mustDo(t, os.MkdirAll(deep, 0o750))
				mustDo(t, os.Symlink(deep, "out"))
				t.Chdir("out") // From here every name is short enough.
				mustDo(t, os.Mkdir(child, 0o750))
				mustDo(t, os.Symlink(child, "alias"))
				t.Chdir(base)
				paths, err := RemoteExtract(payloads("alias/a/file"), ".", "out",
					func(string) bool { return false })
				mustDo(t, err)
				want := []string{filepath.Join("out", "alias/a/file")}
				if !slices.Equal(paths, want) {
					t.Errorf("paths = %q, want %q", paths, want)
				}
				t.Chdir("out")
				checkBytes(t, filepath.Join(child, "a/file"), []byte("alias/a/file"))
			})
		})
	}
}

// A link can lead above the output folder, and the names after it back inside.
func TestPublishKeepsParentBackInside(t *testing.T) {
	for _, dest := range []string{"out", "rel"} {
		t.Run(dest, func(t *testing.T) {
			eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
				base := realTempDir(t)
				t.Chdir(base)
				mustDo(t, os.MkdirAll("out/real", 0o750))
				mustDo(t, os.Mkdir("outside", 0o750))
				mustDo(t, os.Symlink("out", "rel"))
				zr := payloads("alias -> ..", "alias/out/top", "alias/rel/real/a/deep",
					"alias/out/alias/outside/new")
				paths, err := RemoteExtract(zr, ".", dest, func(string) bool { return false })
				if len(paths) != 3 {
					t.Errorf("paths = %q, want all but the last", paths)
				}
				checkErrorNames(t, err, filepath.Join(dest, "alias/out/alias/outside/new"), dest)
				checkBytes(t, "out/top", []byte("alias/out/top"))
				checkBytes(t, "out/real/a/deep", []byte("alias/rel/real/a/deep"))
				checkTree(t, "outside")
			})
		})
	}
}

// Cleaning the name of such a folder makes it another directory. No extractor gets
// this far with one, because the staging folder's own name changes as well.
func TestPublishRefusesFolderRenamedByCleaning(t *testing.T) {
	for _, tc := range []struct{ name, folder, cleaned string }{
		{"beside", "route/../out", "out"},
		{"below", "wd/route/..", "wd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := realTempDir(t)
			t.Chdir(base)
			for _, dir := range []string{"actual/deep", "actual/out", "out", "stage", "wd"} {
				mustDo(t, os.MkdirAll(dir, 0o750))
			}
			mustDo(t, os.Symlink("actual/deep", "route"))
			mustDo(t, os.Symlink("../actual", "wd/route"))
			mustDo(t, os.WriteFile("stage/file", []byte("new"), 0o600))
			err := publishStagedFiles("stage", tc.folder, func(string) bool { return false })
			checkErrorNames(t, err, filepath.Join(tc.cleaned, "file"), tc.cleaned, tc.folder)
			checkTree(t, base, "actual/", "actual/deep/", "actual/out/", "out/", "route",
				"stage/", "stage/file", "wd/", "wd/route")
		})
	}
}

func TestPublishReplacesLink(t *testing.T) {
	eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
		base := realTempDir(t)
		dest, outside := filepath.Join(base, "out"), filepath.Join(base, "outside")
		mustDo(t, os.Mkdir(dest, 0o750))
		mustDo(t, os.WriteFile(outside, []byte("old"), 0o600))
		mustDo(t, os.WriteFile(filepath.Join(dest, "was-file"), []byte("old"), 0o600))
		for _, name := range []string{"was-link", "now-file"} {
			mustDo(t, os.Symlink(outside, filepath.Join(dest, name)))
		}
		zr := payloads("created -> ../outside", "was-file -> ../outside",
			"was-link -> absent", "now-file")
		_, err := RemoteExtract(zr, ".", dest, func(string) bool { return false })
		mustDo(t, err)
		for name, want := range map[string]string{
			"created": "../outside", "was-file": "../outside", "was-link": "absent",
		} {
			got, err := os.Readlink(filepath.Join(dest, name))
			if err != nil || filepath.ToSlash(got) != want {
				t.Errorf("link %s = %q, %v, want %q", name, got, err, want)
			}
		}
		if info, err := os.Lstat(filepath.Join(dest, "now-file")); err != nil {
			t.Error(err)
		} else if !info.Mode().IsRegular() {
			t.Errorf("now-file has mode %s, want a regular file", info.Mode())
		}
		checkBytes(t, filepath.Join(dest, "now-file"), []byte("now-file"))
		checkBytes(t, outside, []byte("old"))
	})
}

func TestPublishDanglingParent(t *testing.T) {
	for _, target := range []string{"../absent", "absent"} {
		for _, file := range []string{"alias/file", "alias/a/file"} {
			t.Run(target+"/"+file, func(t *testing.T) {
				eachExtractor(t, func(t *testing.T, payloads func(...string) *zip.Reader) {
					base := realTempDir(t)
					zr := payloads("alias -> "+target, file)
					paths, err := RemoteExtract(zr, ".", filepath.Join(base, "out"),
						func(string) bool { return false })
					if err == nil || len(paths) != 1 {
						t.Errorf("paths = %q, error = %v, want only the link", paths, err)
					}
					checkTree(t, base, "out/", "out/alias")
				})
			})
		}
	}
}

// racedFolder locates a name in out/dir, then swaps that folder for a link to
// base/outside, as another process could between the check and the move.
func racedFolder(t *testing.T) (base, name string, out *outputFolder) {
	t.Helper()
	base = realTempDir(t)
	for _, dir := range []string{"out/dir", "out/stage", "outside"} {
		mustDo(t, os.MkdirAll(filepath.Join(base, dir), 0o750))
	}
	mustDo(t, os.WriteFile(filepath.Join(base, "out/stage/file"), []byte("new"), 0o600))
	mustDo(t, os.WriteFile(filepath.Join(base, "outside/kept"), []byte("old"), 0o600))
	out, err := openOutput(filepath.Join(base, "out"))
	mustDo(t, err)
	t.Cleanup(func() { _ = out.Close() })
	name, err = out.locate("dir/kept")
	mustDo(t, err)
	mustDo(t, os.Remove(filepath.Join(base, "out/dir")))
	mustDo(t, os.Symlink("../outside", filepath.Join(base, "out/dir")))
	return base, name, out
}

func TestOutputFolderRefusesRacedLink(t *testing.T) {
	base, name, out := racedFolder(t)
	dest := filepath.Join(base, "out", name)
	staged := filepath.Join(base, "out/stage/file")
	for op, err := range map[string]error{
		"rename": out.rename(staged, name, dest),
		"mkdir":  out.mkdirParent("dir/a/new", filepath.Join(base, "out/dir/a/new")),
		"link":   out.root.Link("stage/file", "dir/new"),
		"tree":   movePayloadTree(out.root, "stage", "dir", func(string) {}),
	} {
		if err == nil {
			t.Errorf("%s went through a link that leads outside", op)
		}
	}
	checkTree(t, filepath.Join(base, "outside"), "kept")
	checkBytes(t, filepath.Join(base, "outside/kept"), []byte("old"))
	checkBytes(t, staged, []byte("new"))
}
