package diff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

const probeEntitlements = "<plist>external-probe</plist>"

func writeProbe(t *testing.T, path string) {
	t.Helper()
	testutil.WriteMacho(t, path,
		testutil.MachoArch{CPU: types.CPUArm64, Entitlements: probeEntitlements})
}

// swapForLink moves a link to target over path, as another process could.
func swapForLink(t *testing.T, path, target string) {
	t.Helper()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil {
		t.Fatal(err)
	} else if info.IsDir() { // a folder cannot be replaced by a link in one step
		if err := os.Rename(path, link+".old"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(link, path); err != nil {
		t.Fatal(err)
	}
}

// TestPairedScanIgnoresReplacementLinks replaces entries between the listing
// and the scan. Only /kept stays what it was.
func TestPairedScanIgnoresReplacementLinks(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	outside := t.TempDir()
	writeProbe(t, filepath.Join(outside, "tool"))
	for name, tc := range map[string]struct{ path, target string }{
		"file to outside":          {"script", filepath.Join(outside, "tool")},
		"file to inside":           {"script", "kept"},
		"macho to outside":         {"dir/sub/tool", filepath.Join(outside, "tool")},
		"parent to outside":        {"dir/sub", outside},
		"higher parent to outside": {"dir", filepath.Dir(outside)},
	} {
		for _, side := range []string{"old", "new"} {
			t.Run(name+" on the "+side+" side", func(t *testing.T) {
				root := t.TempDir()
				writeVersionedMacho(t, filepath.Join(root, "kept"), 1)
				writeDiffTestFile(t, filepath.Join(root, "script"), "#!/bin/sh")
				// The highest parent then has a file of this name outside, too.
				file := filepath.Join("dir", "sub", "tool")
				if tc.path == "dir" {
					file = filepath.Join("dir", filepath.Base(outside), "tool")
				}
				writeDiffTestFile(t, filepath.Join(root, file), "#!/bin/sh")
				tree := volumeTree{root: root}
				tree.list()
				if len(tree.files) != 3 {
					t.Fatalf("listed %q", tree.files)
				}
				swapForLink(t, filepath.Join(root, tc.path), tc.target)
				wantOnlyKept(t, tree, side)
			})
		}
	}
}

func wantOnlyKept(t *testing.T, tree volumeTree, side string) {
	t.Helper()
	before, after := volumeTree{}, tree
	if side == "old" {
		before, after = after, before
	}
	d := New(&Config{})
	machos, ents := newMachosJob(d), newEntitlementsJob(d)
	if errs := runMachoTasks("fs", before, after, []MachoVolumeTask{machos, ents}); errs != nil {
		t.Fatal(errs)
	}
	finalizeVolumeTasks(t, machos, ents)
	diff := d.Machos["filesystem"]
	if got := slices.Concat(diff.New, diff.Removed); !slices.Equal(got, []string{"/kept"}) {
		t.Errorf("machos = %q, want only /kept", got)
	}
	if text := d.Ents["filesystem"]; strings.Contains(text, "external-probe") {
		t.Errorf("entitlements from outside: %s", text)
	}
}

func finalizeVolumeTasks(t *testing.T, tasks ...VolumeTask) {
	t.Helper()
	for _, task := range tasks {
		if err := task.Finalize(); err != nil {
			t.Fatal(err)
		}
	}
}

// writeFillers writes the Mach-Os a00 to a74 and, after them, the script z.
func writeFillers(t *testing.T, root string) {
	t.Helper()
	for n := range 75 {
		writeVersionedMacho(t, filepath.Join(root, fmt.Sprintf("a%02d", n)), 1)
	}
	writeDiffTestFile(t, filepath.Join(root, "z"), "#!/bin/sh")
}

// TestPairedScanIgnoresLinkFromCommit replaces a script when the first result
// is committed, with workers running.
func TestPairedScanIgnoresLinkFromCommit(t *testing.T) {
	setWorkers(t, 2)
	outside := filepath.Join(t.TempDir(), "tool")
	writeProbe(t, outside)
	root := t.TempDir()
	writeFillers(t, root)
	job := &committingJob{machosJob: newMachosJob(New(&Config{}))}
	job.first = func() { swapForLink(t, filepath.Join(root, "z"), outside) }
	if errs := runVolumeTasks("fs", volumeRoots{new: root}, []Task{job}); errs != nil {
		t.Fatal(errs)
	}
	got := job.diffByVolume["filesystem"].New
	if job.first != nil || len(got) != 75 || got[74] != "/a74" {
		t.Errorf("new = %q, want the 75 that end in /a74", got)
	}
}

// committingJob calls first with the first commit.
type committingJob struct {
	*machosJob
	first func()
}

func (j *committingJob) PairHandler(typ string) MachoPairHandler {
	compare := j.machosJob.PairHandler(typ)
	return func(path string, before, after *macho.File) (func(), error) {
		commit, err := compare(path, before, after)
		return func() {
			commit()
			if first := j.first; first != nil {
				j.first = nil
				first()
			}
		}, err
	}
}

// TestPairedScanFollowsFolderLinks has a file that is listed through a link to
// a folder of the volume.
func TestPairedScanFollowsFolderLinks(t *testing.T) {
	root := t.TempDir()
	writeVersionedMacho(t, filepath.Join(root, "real/deep/tool"), 1)
	for link, target := range map[string]string{
		"alias": "real", "nested": "alias/deep", "absolute": "/real",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	job := &recordingPairJob{name: "pairs"}
	if errs := runVolumeTasks("fs", volumeRoots{new: root}, []Task{job}); errs != nil {
		t.Fatal(errs)
	}
	want := []string{"/real/deep/tool - AARCH64", "/alias/deep/tool - AARCH64"}
	if !slices.Equal(job.seen, want) {
		t.Errorf("seen = %q, want %q", job.seen, want)
	}
}

func TestPairedScanReportsMissingRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	writeVersionedMacho(t, filepath.Join(root, "tool"), 1)
	tree := volumeTree{root: root}
	tree.list()
	if err := os.Rename(root, root+".old"); err != nil {
		t.Fatal(err)
	}
	job := &recordingPairJob{name: "pairs"}
	errs := runMachoTasks("fs", volumeTree{}, tree, []MachoVolumeTask{job})
	if len(errs) != 1 || !strings.HasPrefix(errs[0].Error(), "pairs: ") {
		t.Errorf("errors = %v, want one of the task", errs)
	}
	job.wantOutcome(t, 0, true)
}

type failingPairEnd struct{ *machosJob }

func (failingPairEnd) EndVolume(string) error { return errPair }

type failingWalkEnd struct{ *recordingMachoJob }

func (failingWalkEnd) EndVolume(string) error { return errPair }

// TestEndVolumeFailureDropsVolume has a paired and a walking task that fail
// after the scan, beside one that does not.
func TestEndVolumeFailureDropsVolume(t *testing.T) {
	d := New(&Config{})
	pair := failingPairEnd{newMachosJob(d)}
	walk := failingWalkEnd{newRecordingMachoJob()}
	good := &recordingPairJob{name: "good"}
	errs := runVolumeTasks("fs", pairFixture(t), []Task{pair, walk, good})
	if len(errs) != 2 {
		t.Fatalf("errors = %v, want one for each failing task", errs)
	}
	for i, name := range []string{"machos", "machos-test"} {
		if got, _ := taskNameFromError(errs[i]); got != name || !errors.Is(errs[i], errPair) {
			t.Errorf("error = %v, want one of %s", errs[i], name)
		}
	}
	finalizeVolumeTasks(t, pair)
	if len(d.Machos) != 0 {
		t.Errorf("published %+v after a failure", d.Machos)
	}
	if !slices.Equal(walk.abortCalls, []string{"fs"}) {
		t.Errorf("walking task aborted %v, want fs", walk.abortCalls)
	}
	good.wantOutcome(t, 8, false)
}
