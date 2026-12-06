//go:build darwin

package macho

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/spf13/viper"
)

func TestPatchAddReSignUnsignedMachO(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.c")
	if err := os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "tool.bin")
	build := exec.Command("xcrun", "clang", "-arch", "arm64", "-Wl,-no_adhoc_codesign", "-o", path, src)
	if msg, err := build.CombinedOutput(); err != nil {
		t.Skipf("cannot build a test Mach-O: %v: %s", err, msg)
	}

	viper.Set("macho.patch.add.overwrite", true)
	viper.Set("macho.patch.add.re-sign", true)
	t.Cleanup(func() {
		viper.Set("macho.patch.add.overwrite", false)
		viper.Set("macho.patch.add.re-sign", false)
	})

	args := []string{path, "LC_RPATH", "@executable_path/Frameworks"}
	if err := machoPatchAddCmd.RunE(machoPatchAddCmd, args); err != nil {
		t.Fatalf("patch add --re-sign failed on an unsigned Mach-O: %v", err)
	}

	m, err := macho.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cs := m.CodeSignature()
	if cs == nil || len(cs.CodeDirectories) == 0 {
		t.Fatal("patched Mach-O was not signed")
	}
	if got := cs.CodeDirectories[0].ID; got != "tool" {
		t.Errorf("identifier = %q, want %q", got, "tool")
	}
	if msg, err := utils.CodesignVerify(path); err != nil {
		t.Errorf("codesign rejected the signature: %v: %s", err, msg)
	}
}
