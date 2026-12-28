//go:build unix

package diff

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/blacktop/ipsw/internal/testutil"
)

// TestMountedMachosIgnoreReplacementLink runs the two built-in jobs. The first
// FIFO holds back one worker, and with it every commit, until the other one
// runs and a script that was already listed is replaced.
func TestMountedMachosIgnoreReplacementLink(t *testing.T) {
	setWorkers(t, 2)
	testutil.SetTempDir(t, t.TempDir())
	outside := filepath.Join(t.TempDir(), "tool")
	writeProbe(t, outside)
	root := t.TempDir()
	writeFillers(t, root)
	first, second := filepath.Join(root, "0a"), filepath.Join(root, "0b")
	if err := errors.Join(syscall.Mkfifo(first, 0o600), syscall.Mkfifo(second, 0o600)); err != nil {
		t.Fatal(err)
	}
	replaced := make(chan struct{})
	go func() {
		defer close(replaced)
		openFIFO(t, second)
		script := filepath.Join(root, "z")
		if err := errors.Join(os.Remove(script), os.Symlink(outside, script)); err != nil {
			t.Error(err)
		}
		openFIFO(t, first)
	}()
	d := New(&Config{Entitlements: true})
	ctx := &Context{payloadRoot: root}
	if err := d.diffMountedMachos(nil, otaDiffMounts(ctx)); err != nil {
		t.Fatal(err)
	}
	<-replaced
	if got := d.Machos["filesystem"].New; len(got) != 75 || got[74] != "/a74" {
		t.Errorf("new = %q, want the 75 that end in /a74", got)
	}
	if text := d.Ents["filesystem"]; strings.Contains(text, "external-probe") {
		t.Errorf("entitlements from outside: %s", text)
	}
}

// openFIFO returns when a reader has opened the FIFO.
func openFIFO(t *testing.T, path string) {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Error(err)
		return
	}
	f.Close()
}
