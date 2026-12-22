package cmd

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/spf13/viper"
)

func buildPkgProduct(t *testing.T, reverse bool) string {
	t.Helper()
	dir := t.TempDir()
	run := func(tool string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), tool, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", tool, err, out)
		}
	}
	for _, name := range []string{"alpha", "beta"} {
		for path, data := range map[string]string{
			name + ".txt": name, "same.txt": "same", "clash.txt": name, name + "/flat.txt": name,
		} {
			p := filepath.Join(dir, name, path)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		run("pkgbuild", "--root", name, "--identifier", "org.example."+name,
			"--version", "1.0", name+".pkg")
	}
	a, b := "alpha.pkg", "beta.pkg"
	if reverse {
		a, b = b, a
	}
	run("productbuild", "--package", a, "--package", b, "duo.pkg")
	return filepath.Join(dir, "duo.pkg")
}

func runPkg(t *testing.T, pkg string, flags map[string]any) (string, error) {
	t.Helper()
	for key, value := range flags {
		prev := viper.Get("pkg." + key)
		t.Cleanup(func() { viper.Set("pkg."+key, prev) })
		viper.Set("pkg."+key, value)
	}
	out, err := os.CreateTemp(t.TempDir(), "listing")
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = out
	defer func() { os.Stdout = stdout }()
	runErr := pkgCmd.RunE(pkgCmd, []string{pkg})
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data), runErr
}

func TestPkgComponents(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		pkg := buildPkgProduct(t, reverse)
		for _, flag := range []string{"pay", "bom"} {
			t.Run(flag, func(t *testing.T) {
				out, err := runPkg(t, pkg, map[string]any{flag: true})
				a, b := strings.Index(out, "alpha.txt"), strings.Index(out, "beta.txt")
				if err != nil || a < 0 || b <= a {
					t.Fatalf("expected both components in order, got %q, %v", out, err)
				}
			})
		}
		t.Run("pattern", func(t *testing.T) {
			dir := t.TempDir()
			_, err := runPkg(t, pkg, map[string]any{
				"output": dir, "pattern": `(^|/)(alpha|beta|same)[.]txt$`,
			})
			if err != nil {
				t.Fatal(err)
			}
			checkPkgMatches(t, dir)
		})
	}
}

func TestPkgConflictingDestinations(t *testing.T) {
	pkg := buildPkgProduct(t, true)
	for _, name := range []string{"clash", "flat"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := runPkg(t, pkg, map[string]any{
				"output": dir, "pattern": "(^|/)" + name + "[.]txt$", "flat": name == "flat",
			})
			path := filepath.Join(dir, name+".txt")
			if err == nil || !strings.Contains(err.Error(), path) {
				t.Errorf("expected conflict naming %s, got %v", path, err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "alpha" {
				t.Errorf("first component lost: %q, %v", data, err)
			}
		})
	}
}

func TestPkgFailedWriteCanBeRetried(t *testing.T) {
	dir := t.TempDir()
	interrupted := errors.New("interrupted")
	for _, tail := range []error{interrupted, nil} {
		err := writePkgFile(dir, "file.txt", func() (io.ReadCloser, error) {
			if tail != nil {
				return io.NopCloser(io.MultiReader(strings.NewReader("par"), iotest.ErrReader(tail))), nil
			}
			return io.NopCloser(strings.NewReader("partial no more")), nil
		})
		if !errors.Is(err, tail) {
			t.Fatalf("got %v, want %v", err, tail)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "file.txt"))
	if err != nil || string(data) != "partial no more" {
		t.Errorf("got %q, %v", data, err)
	}
}

func checkPkgMatches(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"alpha", "beta", "same"} {
		data, err := os.ReadFile(filepath.Join(dir, name+".txt"))
		if err != nil || string(data) != name {
			t.Errorf("%s: got %q, %v", name, data, err)
		}
	}
}
