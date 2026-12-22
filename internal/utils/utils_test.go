package utils

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/blacktop/ipsw/internal/spawn"
)

func TestSanitizeArchivePath(t *testing.T) {
	tests := []struct {
		name    string
		dest    string
		entry   string
		want    string
		wantErr bool
	}{
		{"simple", "/tmp/out", "foo", filepath.Join("/tmp/out", "foo"), false},
		{"nested", "/tmp/out", "a/b/c", filepath.Join("/tmp/out", "a/b/c"), false},
		{"dotdot escape", "/tmp/out", "../../../etc/passwd", "", true},
		{"deep dotdot to cron", "/tmp/ipsw-extract/iPhone99,1_99.0_99A1", "../../../../../../../../etc/cron.d/ipsw-pwn", "", true},
		{"nested dotdot escape", "/tmp/out", "a/../../etc/passwd", "", true},
		{"dotdot to parent", "/tmp/out", "..", "", true},
		{"contained dotdot", "/tmp/out", "a/../b", filepath.Join("/tmp/out", "b"), false},
		{"sibling prefix attack", "/tmp/out", "../outx/foo", "", true},
		{"relative dest escape", "out", "../../etc", "", true},
		{"relative dest ok", "out", "foo", filepath.Join("out", "foo"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SanitizeArchivePath(tt.dest, tt.entry)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("SanitizeArchivePath(%q, %q) = %q, want error", tt.dest, tt.entry, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("SanitizeArchivePath(%q, %q) unexpected error: %v", tt.dest, tt.entry, err)
			}
			if got != tt.want {
				t.Fatalf("SanitizeArchivePath(%q, %q) = %q, want %q", tt.dest, tt.entry, got, tt.want)
			}
		})
	}
}

func TestMountedFilesystemRoot(t *testing.T) {
	t.Run("apfs fuse root", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "root", "System"), 0755); err != nil {
			t.Fatal(err)
		}

		if got, want := MountedFilesystemRoot(root), filepath.Join(root, "root"); got != want {
			t.Fatalf("MountedFilesystemRoot() = %q, want %q", got, want)
		}
	})

	t.Run("direct system wins", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "root", "System"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "System"), 0755); err != nil {
			t.Fatal(err)
		}

		if got, want := MountedFilesystemRoot(root), filepath.Clean(root); got != want {
			t.Fatalf("MountedFilesystemRoot() = %q, want %q", got, want)
		}
	})
}

func TestRunCommandWithFileOutputDoesNotWaitForDescendantDescriptors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires /bin/sh")
	}

	cmd := spawn.Command("/bin/sh", "-c", `printf attached; sleep 1 &`)
	out, err := runCommandWithFileOutput(cmd)
	if err != nil {
		t.Fatalf("runCommandWithFileOutput() failed: %v", err)
	}
	if got, want := string(out), "attached"; got != want {
		t.Fatalf("runCommandWithFileOutput() output = %q, want %q", got, want)
	}
}

func TestRunCommandWithFileOutputPreservesFailureOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires /bin/sh")
	}

	out, err := runCommandWithFileOutput(spawn.Command("/bin/sh", "-c", `printf 'hdiutil: mount failed - Resource busy' >&2; exit 9`))
	if err == nil {
		t.Fatal("runCommandWithFileOutput() error = nil, want command failure")
	}
	if got, want := string(out), "hdiutil: mount failed - Resource busy"; got != want {
		t.Fatalf("runCommandWithFileOutput() output = %q, want %q", got, want)
	}
}

func TestDifference(t *testing.T) {
	type args struct {
		a []string
		b []string
	}
	tests := []struct {
		name string
		args args
		want []string
	}{
		{
			name: "Test Difference",
			args: args{
				a: []string{"a", "b", "c"},
				b: []string{"b", "c", "d"},
			},
			want: []string{"a"},
		},
		{
			name: "Test Difference",
			args: args{
				a: []string{"b", "c", "d"},
				b: []string{"a", "b", "c"},
			},
			want: []string{"d"},
		},
		{
			name: "Test Difference",
			args: args{
				a: []string{"a", "b", "c"},
				b: []string{"a", "b", "c"},
			},
			want: []string{},
		},
		{
			name: "Test Difference",
			args: args{
				a: []string{"a", "b", "c"},
				b: []string{"d", "e", "f"},
			},
			want: []string{"a", "b", "c"},
		},
		{
			name: "Test Difference",
			args: args{
				a: []string{"a", "b", "c"},
				b: []string{"c", "b", "a"},
			},
			want: []string{},
		},
		{
			name: "Test Difference",
			args: args{
				a: []string{"a", "b", "c"},
				b: []string{"c", "b", "a", "d"},
			},
			want: []string{},
		},
		{
			name: "Test Difference",
			args: args{
				a: []string{"c", "b", "a", "d"},
				b: []string{"a", "b", "c"},
			},
			want: []string{"d"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Difference(tt.args.a, tt.args.b); !reflect.DeepEqual(got, tt.want) {
				if len(got) != len(tt.want) {
					t.Errorf("Difference() = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestValidatePathComponent(t *testing.T) {
	for _, name := range []string{"22A3354__iPhone17,1", "A..B", "iPhone8,2_N66AP_A"} {
		if err := ValidatePathComponent(name); err != nil {
			t.Errorf("ValidatePathComponent(%q) = %v, want nil", name, err)
		}
	}
	for _, name := range []string{"", ".", "..", "/abs", "a/b", `a\b`, "a\x00b", "x/../../escaped", "../up"} {
		if err := ValidatePathComponent(name); err == nil {
			t.Errorf("ValidatePathComponent(%q) = nil, want error", name)
		}
	}
}

type zipReadFault struct {
	io.ReaderAt
	at  int64
	err error
}

func (r *zipReadFault) ReadAt(p []byte, off int64) (int, error) {
	if r.at < off || r.at-off >= int64(len(p)) {
		return r.ReaderAt.ReadAt(p, off)
	}
	n, err := r.ReaderAt.ReadAt(p[:r.at-off], off)
	if err != nil {
		return n, err
	}
	r.at = -1
	return n, r.err
}

type zipTestMember struct {
	name, body string
}

func storedZip(t *testing.T, members ...zipTestMember) (*zip.Reader, *zipReadFault) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, m.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	r := &zipReadFault{
		ReaderAt: bytes.NewReader(buf.Bytes()),
		at:       -1,
		err:      errors.New("interrupted ZIP read"),
	}
	zr, err := zip.NewReader(r, int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return zr, r
}

func checkZipFile(t *testing.T, name, want string) {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != want {
		t.Fatalf("%s content mismatch, got %d bytes, want %d", name, len(data), len(want))
	}
}

func checkZipFailure(t *testing.T, dir string, out []string, err, want error) {
	t.Helper()
	if len(out) != 0 || !errors.Is(err, want) {
		t.Errorf("got (%v, %v), want no artifacts and %v", out, err, want)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("expected empty output directory, got %v, %v", entries, err)
	}
}

func checkZipSuccess(t *testing.T, path, want string, out []string, err error) {
	t.Helper()
	if err != nil || !slices.Equal(out, []string{path}) {
		t.Fatalf("got (%v, %v), want [%s]", out, err, path)
	}
	checkZipFile(t, path, want)
}

func TestSearchZipTransfer(t *testing.T) {
	const name = "example.txt"
	body := strings.Repeat("example contents\n", 5000)
	pattern := regexp.MustCompile(`^example[.]txt$`)
	for _, tc := range []struct {
		label     string
		prefix    int64
		failAfter int64
		progress  bool
	}{
		{"whole", 0, -1, false},
		{"prefix", 4096, -1, false},
		{"interrupted", 0, 4096, false},
		{"interrupted prefix", 4096, 1024, false},
		{"short prefix", int64(len(body)) + 1, -1, false},
		{"progress interrupted", 0, 4096, true},
		{"progress interrupted prefix", 4096, 1024, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			zr, fault := storedZip(t, zipTestMember{name, body})
			start, err := zr.File[0].DataOffset()
			if err != nil {
				t.Fatal(err)
			}
			if tc.failAfter >= 0 {
				fault.at = start + tc.failAfter
			}
			dir := t.TempDir()
			var out []string
			if tc.prefix == 0 {
				out, err = SearchZip(zr.File, pattern, dir, false, tc.progress)
			} else {
				out, err = SearchPartialZip(zr.File, pattern, dir, tc.prefix, false, tc.progress)
			}
			switch {
			case tc.failAfter >= 0:
				checkZipFailure(t, dir, out, err, fault.err)
			case tc.prefix > int64(len(body)):
				checkZipFailure(t, dir, out, err, io.ErrUnexpectedEOF)
			case tc.prefix > 0:
				checkZipSuccess(t, filepath.Join(dir, name), body[:tc.prefix], out, err)
			default:
				checkZipSuccess(t, filepath.Join(dir, name), body, out, err)
			}
		})
	}
}

func TestSearchZipKeepsEarlierTransfer(t *testing.T) {
	zr, fault := storedZip(t, zipTestMember{"first", "done"}, zipTestMember{"second", "fail"})
	start, err := zr.File[1].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	fault.at = start + 2
	dir := t.TempDir()
	out, err := SearchZip(zr.File, regexp.MustCompile("."), dir, false, false)
	first := filepath.Join(dir, "first")
	if !errors.Is(err, fault.err) || !slices.Equal(out, []string{first}) {
		t.Errorf("got (%v, %v), want [%s] and %v", out, err, first, fault.err)
	}
	checkZipFile(t, first, "done")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("expected only first file, got %v, %v", entries, err)
	}
}

type failingZipCloser struct {
	io.Reader
	err error
}

func (r failingZipCloser) Close() error { return r.err }

func TestSearchZipCloseFailure(t *testing.T) {
	zr, _ := storedZip(t, zipTestMember{"file", "contents"})
	closeErr := errors.New("ZIP reader close failed")
	zr.RegisterDecompressor(zip.Store, func(r io.Reader) io.ReadCloser {
		return failingZipCloser{r, closeErr}
	})
	dir := t.TempDir()
	out, err := SearchZip(zr.File, regexp.MustCompile("."), dir, false, false)
	checkZipFailure(t, dir, out, err, closeErr)
}

func TestSearchZipProgressChecksum(t *testing.T) {
	zr, _ := storedZip(t, zipTestMember{"file", "contents"})
	zr.File[0].CRC32 ^= 1
	dir := t.TempDir()
	out, err := SearchZip(zr.File, regexp.MustCompile("."), dir, false, true)
	checkZipFailure(t, dir, out, err, zip.ErrChecksum)
}

func createZipDestination(t *testing.T, dst, content string) os.FileInfo {
	t.Helper()
	if content == "" {
		if err := os.Mkdir(dst, 0o700); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func checkZipCollision(t *testing.T, out []string, err error) {
	t.Helper()
	if len(out) != 0 || err == nil || !strings.Contains(err.Error(), "collision") {
		t.Errorf("expected collision, got %v, %v", out, err)
	}
}

func TestSearchZipDestination(t *testing.T) {
	zr, _ := storedZip(t, zipTestMember{"file", "original"})
	pattern := regexp.MustCompile(".")
	for _, tc := range []struct {
		name, content string
		prefix        int64
		reuse         bool
	}{
		{"directory", "", 0, false},
		{"same size different data", "modified", 0, false},
		{"short", "orig", 0, false},
		{"identical", "original", 0, true},
		{"identical prefix", "orig", 4, true},
		{"longer than prefix", "original", 4, false},
		{"different prefix", "fake", 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "file")
			before := createZipDestination(t, dst, tc.content)
			var err error
			var out []string
			if tc.prefix == 0 {
				out, err = SearchZip(zr.File, pattern, dir, false, false)
			} else {
				out, err = SearchPartialZip(zr.File, pattern, dir, tc.prefix, false, false)
			}
			if tc.reuse {
				checkZipSuccess(t, dst, tc.content, out, err)
			} else {
				checkZipCollision(t, out, err)
			}
			after, err := os.Stat(dst)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("destination replaced: %v", err)
			}
			if before.Mode().IsRegular() {
				checkZipFile(t, dst, tc.content)
			}
		})
	}
}

func TestSearchZipFlatCollision(t *testing.T) {
	for _, second := range []string{"other", "first"} {
		t.Run(second, func(t *testing.T) {
			zr, _ := storedZip(t,
				zipTestMember{"nested/Restore.plist", "first"},
				zipTestMember{"Restore.plist", second},
			)
			dir := t.TempDir()
			path := filepath.Join(dir, "Restore.plist")
			out, err := SearchZip(zr.File, regexp.MustCompile("."), dir, true, false)
			if err == nil || !strings.Contains(err.Error(), "collision") ||
				!slices.Equal(out, []string{path}) {
				t.Errorf("want collision after [%s], got %v, %v", path, out, err)
			}
			checkZipFile(t, path, "first")
		})
	}
}

func TestSearchZipReuseReadsOnlyPrefixes(t *testing.T) {
	zr, fault := storedZip(t, zipTestMember{"file", "original"})
	start, err := zr.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	pattern := regexp.MustCompile(".")
	fault.at = start
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := SearchZip(zr.File, pattern, dir, false, false)
	checkZipSuccess(t, path, "original", out, err)

	if err := os.WriteFile(path, []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = SearchPartialZip(zr.File, pattern, dir, 4, false, false)
	if len(out) != 0 || !errors.Is(err, fault.err) {
		t.Errorf("verified unreadable prefix: %v, %v", out, err)
	}
	checkZipFile(t, path, "orig")
}

func TestSearchZipLateCollision(t *testing.T) {
	zr, _ := storedZip(t, zipTestMember{"file", "original"})
	dir := t.TempDir()
	dst := filepath.Join(dir, "file")
	// The destination appears after the initial existence check.
	zr.RegisterDecompressor(zip.Store, func(r io.Reader) io.ReadCloser {
		if err := os.WriteFile(dst, []byte("new owner"), 0o600); err != nil {
			t.Fatal(err)
		}
		return io.NopCloser(r)
	})
	out, err := SearchZip(zr.File, regexp.MustCompile("."), dir, false, false)
	checkZipCollision(t, out, err)
	checkZipFile(t, dst, "new owner")
}

func TestSearchZipSymlinkDestination(t *testing.T) {
	zr, _ := storedZip(t, zipTestMember{"file", "original"})
	dir := t.TempDir()
	target := filepath.Join(dir, "other")
	createZipDestination(t, target, "original")
	dst := filepath.Join(dir, "file")
	if err := os.Symlink(target, dst); err != nil {
		t.Fatal(err)
	}
	out, err := SearchZip(zr.File, regexp.MustCompile("."), dir, false, false)
	checkZipCollision(t, out, err)
	if got, err := os.Readlink(dst); err != nil || got != target {
		t.Fatalf("symlink changed: %s, %v", got, err)
	}
	checkZipFile(t, target, "original")
}

func TestWriteZipMemberUnsupportedLink(t *testing.T) {
	const body = "example contents"
	for _, tc := range []struct {
		name string
		want string
		err  error
	}{
		{"whole", body, errors.ErrUnsupported},
		{"prefix", body[:4], syscall.EPERM},
		{"empty", "", syscall.ENOTSUP},
		{"cross-device", body, syscall.EXDEV},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zr, _ := storedZip(t, zipTestMember{"file", body})
			dir := t.TempDir()
			dst := filepath.Join(dir, "file")
			link := func(tmp, path string) error {
				checkZipFile(t, tmp, tc.want)
				return &os.LinkError{Op: "link", Old: tmp, New: path, Err: tc.err}
			}
			if err := writeZipMember(zr.File[0], dst, int64(len(tc.want)), nil, link); err != nil {
				t.Fatal(err)
			}
			checkZipFile(t, dst, tc.want)
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Errorf("expected only the output file, got %v, %v", entries, err)
			}
		})
	}
}

func TestWriteZipMemberFallbackCollision(t *testing.T) {
	const body = "original"
	zr, _ := storedZip(t, zipTestMember{"file", body})
	dir := t.TempDir()
	dst := filepath.Join(dir, "file")
	link := func(_, path string) error {
		createZipDestination(t, path, "new owner")
		return errors.ErrUnsupported
	}
	err := writeZipMember(zr.File[0], dst, int64(len(body)), nil, link)
	if !errors.Is(err, os.ErrExist) || !strings.Contains(err.Error(), "collision") {
		t.Errorf("expected a destination collision, got %v", err)
	}
	checkZipFile(t, dst, "new owner")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("expected only the competing file, got %v, %v", entries, err)
	}
}

func TestWriteZipMemberLinkFailure(t *testing.T) {
	const body = "original"
	zr, _ := storedZip(t, zipTestMember{"file", body})
	for _, cause := range []error{os.ErrExist, syscall.EIO} {
		t.Run(cause.Error(), func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "file")
			link := func(_, _ string) error { return cause }
			err := writeZipMember(zr.File[0], dst, int64(len(body)), nil, link)
			checkZipFailure(t, dir, nil, err, cause)
		})
	}
}

func TestWriteZipMemberShortStage(t *testing.T) {
	const body = "original"
	zr, _ := storedZip(t, zipTestMember{"file", body})
	dir := t.TempDir()
	dst := filepath.Join(dir, "file")
	link := func(tmp, _ string) error {
		if err := os.Truncate(tmp, 2); err != nil {
			t.Fatal(err)
		}
		return errors.ErrUnsupported
	}
	err := writeZipMember(zr.File[0], dst, int64(len(body)), nil, link)
	checkZipFailure(t, dir, nil, err, io.ErrUnexpectedEOF)
}

func TestFinishZipCopyFailures(t *testing.T) {
	const body = "original"
	closeErr := errors.New("stage close failed")
	var writeErr error = syscall.EBADF
	if runtime.GOOS == "windows" {
		writeErr = os.ErrPermission
	}
	for _, tc := range []struct {
		name string
		mode int
		want error
	}{
		{"write", os.O_RDONLY, writeErr},
		{"stage close", os.O_WRONLY, closeErr},
		{"output close", os.O_WRONLY, os.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "file")
			out, err := os.OpenFile(dst, tc.mode|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			src := io.NopCloser(strings.NewReader(body))
			switch tc.name {
			case "stage close":
				src = failingZipCloser{src, closeErr}
			case "output close":
				// Close the output after copying so its own Close reports the failure.
				src = struct {
					io.Reader
					io.Closer
				}{src, out}
			}
			err = finishZipCopy(src, out, int64(len(body)))
			checkZipFailure(t, dir, nil, err, tc.want)
		})
	}
}

func TestFinishZipCopyKeepsReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cannot rename an open output without delete sharing")
	}
	dir := t.TempDir()
	dst := filepath.Join(dir, "file")
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dst, filepath.Join(dir, "original")); err != nil {
		t.Fatal(errors.Join(err, out.Close()))
	}
	createZipDestination(t, dst, "new owner")
	err = finishZipCopy(io.NopCloser(strings.NewReader("short")), out, 10)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected short copy, got %v", err)
	}
	checkZipFile(t, dst, "new owner")
}
