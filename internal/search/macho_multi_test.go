package search

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestWithMachoPair(t *testing.T) {
	dir := t.TempDir()
	thin := testutil.MachoData(t, testutil.MachoArch{CPU: types.CPUArm64})
	fat := testutil.MachoData(t,
		testutil.MachoArch{CPU: types.CPUArm64}, testutil.MachoArch{CPU: types.CPUAmd64})
	for name, data := range map[string][]byte{
		"thin": thin, "copy": thin, "fat": fat, "script": []byte("#!/bin/sh"), "short": {0xcf},
		"empty": nil, "malformed": append(bytes.Clone(thin[:16]), 0xff, 0xff, 0xff, 0xff),
	} {
		mustWrite(t, filepath.Join(dir, name), string(data))
	}
	root := openTestRoot(t, dir)
	for _, tc := range []struct {
		oldName, newName   string
		oldCount, newCount int // of slices; no call if both are 0
	}{
		{"thin", "copy", 0, 0},
		{"thin", "thin", 0, 0},
		{"thin", "fat", 1, 2},
		{"fat", "", 2, 0},
		{"", "thin", 0, 1},
		{"script", "thin", 0, 1},
		{"thin", "malformed", 1, 0},
		{"thin", "missing", 1, 0},
		{"script", "empty", 0, 0},
		{"short", "malformed", 0, 0},
		{"", "", 0, 0},
	} {
		file := func(name string) MachoFile {
			if name == "" {
				return MachoFile{}
			}
			return MachoFile{Root: root, Path: filepath.Join(dir, name)}
		}
		calls, oldCount, newCount := 0, 0, 0
		err := WithMachoPair(file(tc.oldName), file(tc.newName),
			func(before, after []*macho.File) {
				calls, oldCount, newCount = calls+1, len(before), len(after)
			})
		wantCalls := min(tc.oldCount+tc.newCount, 1)
		if err != nil || calls != wantCalls || oldCount != tc.oldCount || newCount != tc.newCount {
			t.Errorf("%q and %q: %d calls with %d and %d slices, %v; want %d with %d and %d",
				tc.oldName, tc.newName, calls, oldCount, newCount, err,
				wantCalls, tc.oldCount, tc.newCount)
		}
	}
}

// TestWithMachoPairFollowsFolderLinksOnly has links that a walk leaves out, or
// that replaced an entry after it.
func TestWithMachoPairFollowsFolderLinksOnly(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	arm := testutil.MachoArch{CPU: types.CPUArm64}
	testutil.WriteMacho(t, filepath.Join(dir, "bin/tool"), arm)
	testutil.WriteMacho(t, filepath.Join(outside, "tool"), arm)
	up, err := filepath.Rel(dir, outside)
	if err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"file": "bin/tool", "chain": "file", "hostFile": filepath.Join(outside, "tool"),
		"folder": "bin", "hostFolder": outside, "upFolder": up, "dangling": "missing",
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	root := openTestRoot(t, dir)
	for name, want := range map[string]int{
		"bin/tool": 1, "folder/tool": 1, "file": 0, "chain": 0, "hostFile": 0,
		"folder": 0, "hostFolder/tool": 0, "upFolder/tool": 0, "dangling": 0,
		up + "/tool": 0,
	} {
		count := 0
		err := WithMachoPair(MachoFile{}, MachoFile{Root: root, Path: filepath.Join(dir, name)},
			func(_, after []*macho.File) { count = len(after) })
		if err != nil || count != want {
			t.Errorf("%s: %d slices, %v, want %d", name, count, err, want)
		}
	}
}

func TestSameFile(t *testing.T) {
	const chunk = len(compareChunks{}[0])
	base := bytes.Repeat([]byte("0123456789abcdef"), (2*chunk+64)/16)
	edited := func(offset int) []byte {
		data := bytes.Clone(base)
		data[offset] ^= 1
		return data
	}
	for name, tc := range map[string]struct {
		a, b []byte
		want bool
	}{
		"empty":        {nil, nil, true},
		"equal":        {base, base, true},
		"whole chunks": {base[:chunk], base[:chunk], true},
		"longer":       {base, base[:len(base)-1], false},
		"first byte":   {base, edited(0), false},
		"second chunk": {base, edited(chunk), false},
		"last byte":    {base, edited(len(base) - 1), false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			mustWrite(t, filepath.Join(dir, "a"), string(tc.a))
			mustWrite(t, filepath.Join(dir, "b"), string(tc.b))
			a, errA := os.Open(filepath.Join(dir, "a"))
			b, errB := os.Open(filepath.Join(dir, "b"))
			if err := errors.Join(errA, errB); err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if got := sameFile(a, b); got != tc.want {
				t.Errorf("same = %v, want %v", got, tc.want)
			}
			a.Close()
			if sameFile(a, b) {
				t.Error("an unreadable file counts as equal")
			}
		})
	}
}
