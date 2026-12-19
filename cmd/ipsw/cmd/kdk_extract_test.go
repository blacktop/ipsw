package cmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/blacktop/ipsw/pkg/pkg"
)

type fakeKDKReader struct {
	paths []string
	err   error
}

func (r fakeKDKReader) List(src pkg.Source, visit func(string) error) error {
	if r.err != nil {
		return r.err
	}
	data, err := io.ReadAll(io.NewSectionReader(src.Reader, 0, src.Size))
	if err != nil {
		return err
	}
	if string(data) != "kit" || src.Size != 3 || src.PackagePath != "" {
		return errors.New("unexpected package source")
	}
	for _, path := range r.paths {
		if err := visit(path); err != nil {
			return err
		}
	}
	return nil
}

func (r fakeKDKReader) Extract(src pkg.Source, dir string, take func(string) bool) error {
	return r.List(src, func(path string) error {
		if !take(path) {
			return nil
		}
		dst := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		return os.WriteFile(dst, []byte(path), 0o600)
	})
}

func useKDKReader(t *testing.T, reader pkg.Reader) string {
	t.Helper()
	previous := pkg.RegisteredReader()
	t.Cleanup(func() { pkg.RegisterReader(previous) })
	pkg.RegisterReader(reader)
	path := filepath.Join(t.TempDir(), "test.dmg")
	if err := os.WriteFile(path, []byte("kit"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runKDKExtract(out io.Writer, args ...string) error {
	cmd := newKDKExtractCmd()
	cmd.SetOut(out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	return cmd.Execute()
}

func TestKDKExtractList(t *testing.T) {
	paths := []string{"System/kernel", "System/other", "Symbols/kernel"}
	src := useKDKReader(t, fakeKDKReader{paths: paths})
	dir := filepath.Join(t.TempDir(), "out")
	var out bytes.Buffer
	if err := runKDKExtract(&out, "--list", "--output", dir, src); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != strings.Join(paths, "\n")+"\n" {
		t.Fatalf("listing = %q", got)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("listing created output: %v", err)
	}
	out.Reset()
	if err := runKDKExtract(&out, "-l", "-p", "^System/kernel$", src); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "System/kernel\n" {
		t.Fatalf("filtered listing = %q", got)
	}
}

func TestKDKExtractOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	paths := []string{"System/kernel", "Symbols/kernel"}
	src := useKDKReader(t, fakeKDKReader{paths: paths})
	if err := runKDKExtract(io.Discard, "--pattern", "^System/", "-o", "out", src); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("out/Symbols"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unmatched output: %v", err)
	}
	if err := runKDKExtract(io.Discard, src); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"out/System/kernel", "System/kernel", "Symbols/kernel"} {
		data, err := os.ReadFile(path)
		if err != nil || string(data) != strings.TrimPrefix(path, "out/") {
			t.Fatalf("%q = %q, %v", path, data, err)
		}
	}
}

func TestKDKExtractSummary(t *testing.T) {
	previous := log.Log
	handler := memory.New()
	log.Log = &log.Logger{Handler: handler, Level: log.InfoLevel}
	t.Cleanup(func() { log.Log = previous })

	paths := []string{"System/kernel", "System/other", "Symbols/kernel"}
	src := useKDKReader(t, fakeKDKReader{paths: paths})
	// A file as the destination forces a write error after the first match.
	if err := runKDKExtract(io.Discard, "-o", src, src); err == nil {
		t.Fatal("expected extraction to a file to fail")
	}
	if len(handler.Entries) != 0 {
		t.Fatalf("failed extraction logged %v", handler.Entries)
	}

	dir := t.TempDir()
	if err := runKDKExtract(io.Discard, "-p", "^System/", "-o", dir, src); err != nil {
		t.Fatal(err)
	}
	if len(handler.Entries) != 1 {
		t.Fatalf("got %d log entries, want one summary", len(handler.Entries))
	}
	entry := handler.Entries[0]
	if entry.Message != "Extracted to "+dir || entry.Fields["entries"] != uint64(2) {
		t.Fatalf("unexpected summary: %q %v", entry.Message, entry.Fields)
	}
}

func TestKDKExtractUnavailable(t *testing.T) {
	useKDKReader(t, nil)
	err := runKDKExtract(io.Discard, "missing.pkg")
	if err == nil || !strings.Contains(err.Error(), "this build cannot read KDK packages") ||
		!strings.Contains(err.Error(), "ipsw pkg --pattern") {
		t.Fatalf("expected mounted package guidance, got %v", err)
	}
}

func TestKDKExtractErrors(t *testing.T) {
	failure := errors.New("bad package")
	src := useKDKReader(t, fakeKDKReader{err: failure})
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{}, "arg"},
		{[]string{src, src}, "arg"},
		{[]string{"-p", "[", src}, "invalid --pattern"},
		{[]string{src + ".missing"}, ".missing"},
		{[]string{t.TempDir()}, "expected a KDK"},
		{[]string{"--list", src}, "bad package"},
		{[]string{src}, "bad package"},
	} {
		if err := runKDKExtract(io.Discard, tc.args...); err == nil ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: expected %q, got %v", tc.args, tc.want, err)
		}
	}
}

func TestKDKExtractListWriteError(t *testing.T) {
	src := useKDKReader(t, fakeKDKReader{paths: []string{"System/kernel"}})
	r, w := io.Pipe()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := runKDKExtract(w, "-l", src); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("list write error = %v", err)
	}
}

func TestKDKCommandPaths(t *testing.T) {
	for _, args := range [][]string{{"kdk", "extract"}, {"kdk-diff"}} {
		cmd, rest, err := rootCmd.Find(args)
		if err != nil || len(rest) != 0 || cmd.CommandPath() != "ipsw "+strings.Join(args, " ") {
			t.Fatalf("find %q = %v, %q, %v", args, cmd, rest, err)
		}
	}
}
