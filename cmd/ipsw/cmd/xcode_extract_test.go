package cmd

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/blacktop/ipsw/pkg/ota"
)

const xcodeTestData = "AEA1\x00\x00\x00\x00\x00\x00\x00\x00test"

type fakeXcodeReader struct {
	err        error
	extraPaths int
}

func (r fakeXcodeReader) List(in io.Reader, size int64, visit func(ota.PayloadEntry) error) error {
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	if string(data) != xcodeTestData || size != int64(len(data)) {
		return errors.New("wrong archive contents or length")
	}
	for _, e := range []ota.PayloadEntry{
		{Path: "Xcode.app", Type: 'D'},
		{Path: "Xcode.app/bin/tool", Type: 'F'},
		{Path: "Xcode.app/other/tool", Type: 'F'},
	} {
		if err := visit(e); err != nil {
			return err
		}
	}
	entry := ota.PayloadEntry{Path: strings.Repeat("x", 128), Type: 'F'}
	for range r.extraPaths {
		if err := visit(entry); err != nil {
			return err
		}
	}
	return r.err
}

func (r fakeXcodeReader) Extract(in io.Reader, size int64, dir string,
	take func(ota.PayloadEntry) bool) error {
	if r.err != nil {
		return r.err
	}
	return r.List(in, size, func(e ota.PayloadEntry) error {
		if !take(e) {
			return nil
		}
		dst := filepath.Join(dir, e.Path)
		if e.Type == 'D' {
			return os.MkdirAll(dst, 0o750)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		return os.WriteFile(dst, []byte(e.Path), 0o600)
	})
}

func useXcodeReader(t *testing.T, reader ota.PayloadReader) string {
	t.Helper()
	previous := ota.RegisteredPayloadReader()
	t.Cleanup(func() { ota.RegisterPayloadReader(previous) })
	ota.RegisterPayloadReader(reader)
	return writeXcodeTestArchive(t)
}

func writeXcodeTestArchive(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Xcode.aea")
	if err := os.WriteFile(path, []byte(xcodeTestData), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runXcodeExtract(out io.Writer, args ...string) error {
	cmd := newXcodeExtractCmd()
	cmd.SetOut(out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	return cmd.Execute()
}

func TestXcodeExtractList(t *testing.T) {
	src := useXcodeReader(t, fakeXcodeReader{})
	dir := filepath.Join(t.TempDir(), "out")
	var out bytes.Buffer
	if err := runXcodeExtract(&out, "--list", "--output", dir, src); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "Xcode.app\nXcode.app/bin/tool\nXcode.app/other/tool\n" {
		t.Fatalf("listing = %q", got)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("listing created output: %v", err)
	}
	out.Reset()
	if err := runXcodeExtract(&out, "-l", "-p", "^Xcode[.]app/bin/", src); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "Xcode.app/bin/tool\n" {
		t.Fatalf("filtered listing = %q", got)
	}
}

func TestXcodeExtractOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	src := useXcodeReader(t, fakeXcodeReader{})
	if err := runXcodeExtract(io.Discard, "--pattern", "/bin/tool$", "-o", "out", src); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("out/Xcode.app/other"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected unmatched output: %v", err)
	}
	if err := runXcodeExtract(io.Discard, src); err != nil {
		t.Fatal(err)
	}
	paths := []string{"out/Xcode.app/bin/tool", "Xcode.app/bin/tool", "Xcode.app/other/tool"}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != strings.TrimPrefix(path, "out/") {
			t.Fatalf("%q = %q, %v", path, data, err)
		}
	}
}

func TestXcodeExtractUnavailable(t *testing.T) {
	useXcodeReader(t, nil)
	err := runXcodeExtract(io.Discard, "missing.aea")
	if err == nil || !strings.Contains(err.Error(), "this build cannot read Xcode .aea archives") {
		t.Fatalf("unavailable = %v", err)
	}
}

func TestXcodeExtractErrors(t *testing.T) {
	src := useXcodeReader(t, fakeXcodeReader{err: errors.New("read failed")})
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "arg"},
		{[]string{src, src}, "arg"},
		{[]string{"-p", "[", src}, "invalid --pattern"},
		{[]string{src + ".missing"}, ".missing"},
		{[]string{t.TempDir()}, "expected an Xcode"},
		{[]string{"--list", src}, "read failed"},
		{[]string{src}, "read failed"},
	} {
		err := runXcodeExtract(io.Discard, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: expected %q, got %v", tc.args, tc.want, err)
		}
	}
}

func TestXcodeExtractWrongFormat(t *testing.T) {
	src := useXcodeReader(t, fakeXcodeReader{})
	inputs := []string{"", "AEA1", "AA01" + xcodeTestData[4:], "AEA1\x01" + xcodeTestData[5:]}
	for _, data := range inputs {
		if err := os.WriteFile(src, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runXcodeExtract(io.Discard, "-l", src)
		if err == nil || !strings.Contains(err.Error(), "Xcode .aea") {
			t.Errorf("wrong format %q: %v", data, err)
		}
	}
}

func TestXcodeExtractVerificationFailure(t *testing.T) {
	src := useXcodeReader(t, fakeXcodeReader{err: ota.ErrInvalidPayload})
	for _, args := range [][]string{{"-l", src}, {"-o", t.TempDir(), src}} {
		var out bytes.Buffer
		err := runXcodeExtract(&out, args...)
		const want = "failed Apple signature or integrity checks. Nothing was written"
		if err == nil || !strings.Contains(err.Error(), want) || out.Len() != 0 {
			t.Errorf("%q: got %v, output %q", args, err, out.String())
		}
	}
}

func TestXcodeExtractListWriteError(t *testing.T) {
	src := useXcodeReader(t, fakeXcodeReader{})
	r, w := io.Pipe()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := runXcodeExtract(w, "-l", src); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("list write error = %v", err)
	}
}

func TestXcodeExtractListSIGPIPE(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not deliver SIGPIPE")
	}
	const helper = "IPSW_TEST_XCODE_LIST_ARCHIVE"
	if src := os.Getenv(helper); src != "" {
		// Emit over 4 MiB so the child cannot finish before the pipe closes.
		ota.RegisterPayloadReader(fakeXcodeReader{extraPaths: 1 << 15})
		t.Fatalf("listing returned instead of receiving SIGPIPE: %v",
			runXcodeExtract(os.Stdout, "--list", src))
	}

	dir := t.TempDir()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestXcodeExtractListSIGPIPE$")
	cmd.Env = append(os.Environ(), "TMPDIR="+dir, helper+"="+writeXcodeTestArchive(t))
	closeXcodeListAfterFirstPath(t, cmd)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("TMPDIR after SIGPIPE contains %v", entries)
	}
}

func closeXcodeListAfterFirstPath(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, readErr := bufio.NewReader(stdout).ReadString('\n')
	closeErr := stdout.Close()
	waitErr := cmd.Wait()
	if err := errors.Join(readErr, closeErr); err != nil {
		t.Fatal(err)
	}
	if line != "Xcode.app\n" {
		t.Fatalf("first path = %q, want Xcode.app", line)
	}
	if cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGPIPE {
		t.Fatalf("child exit = %v, want SIGPIPE", waitErr)
	}
}

func TestXcodeCommandPaths(t *testing.T) {
	for _, args := range [][]string{{"xcode", "extract"}, {"download", "xcode"}} {
		cmd, rest, err := rootCmd.Find(args)
		if err != nil || len(rest) != 0 || cmd.CommandPath() != "ipsw "+strings.Join(args, " ") {
			t.Fatalf("find %q = %v, %q, %v", args, cmd, rest, err)
		}
	}
}
