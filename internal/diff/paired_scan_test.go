package diff

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/ent"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/testutil"
)

// writeVersionedMacho writes a thin Mach-O. Two versions of it differ in the
// source version, which reports show, and in a header flag, which makes them
// worth a report.
func writeVersionedMacho(t *testing.T, path string, version int) {
	t.Helper()
	var data []byte
	for _, word := range []uint32{
		0xfeedfacf, uint32(types.CPUArm64), 0, 2, 1, 16, uint32(version), 0, // mach_header_64
		0x2a, 16, 0, uint32(version) << 8, // LC_SOURCE_VERSION
	} {
		data = binary.LittleEndian.AppendUint32(data, word)
	}
	writeDiffTestFile(t, path, string(data))
}

// recordingPairJob records what a paired task is given.
type recordingPairJob struct {
	name    string
	fail    string // path to fail on
	failEnd error
	pick    search.MachoSliceSelector
	first   func() // called with the first commit
	seen    []string
	ended   []string
	aborted []string
}

var errPair = errors.New("pair failed")

func (j *recordingPairJob) Name() string             { return j.name }
func (j *recordingPairJob) Needs(string) bool        { return true }
func (j *recordingPairJob) Finalize() error          { return nil }
func (j *recordingPairJob) BeginVolume(string) error { return nil }
func (j *recordingPairJob) AbortVolume(typ string)   { j.aborted = append(j.aborted, typ) }
func (j *recordingPairJob) EndVolume(typ string) error {
	j.ended = append(j.ended, typ)
	return j.failEnd
}
func (j *recordingPairJob) MachoSelector() search.MachoSliceSelector { return j.pick }
func (j *recordingPairJob) PairHandler(string) MachoPairHandler {
	describe := func(m *macho.File) string {
		if m == nil {
			return "-"
		}
		return m.CPU.String()
	}
	return func(path string, before, after *macho.File) (func(), error) {
		if path == j.fail {
			return nil, errPair
		}
		text := fmt.Sprintf("%s %s %s", path, describe(before), describe(after))
		return func() {
			if j.first != nil && len(j.seen) == 0 {
				j.first()
			}
			j.seen = append(j.seen, text)
		}, nil
	}
}

// wantOutcome checks how many files of one volume the task recorded, and which
// of its calls ended the volume.
func (j *recordingPairJob) wantOutcome(t *testing.T, seen, ended, aborted int) {
	t.Helper()
	if len(j.seen) != seen || len(j.ended) != ended || len(j.aborted) != aborted {
		t.Errorf("%s task: ended %v, aborted %v, saw %q", j.name, j.ended, j.aborted, j.seen)
	}
}

// pairFixture has 6 Mach-Os on each side, 8 of them not equal to the other's.
func pairFixture(t *testing.T) volumeRoots {
	t.Helper()
	const script = "#!/bin/sh\necho a script that is longer than a header\n"
	malformed := "\xcf\xfa\xed\xfe" + strings.Repeat("\xff", 28)
	roots := volumeRoots{old: t.TempDir(), new: t.TempDir()}
	for path, sides := range map[string][2]any{ // a Mach-O by its version, or a text
		"bin/same": {1, 1}, "bin/edit": {1, 2}, "lib/z": {nil, 1}, "a/new": {nil, 1},
		"z/gone": {1, nil}, "bin/gone": {1, nil}, "usr/edit": {3, 4},
		"bin/compiled": {script, 1}, "bin/scripted": {1, script},
		"text": {script, script + script}, "short": {"\xcf", nil},
		"bad": {malformed, malformed + "x"},
	} {
		for side, root := range []string{roots.old, roots.new} {
			switch content := sides[side].(type) {
			case int:
				writeVersionedMacho(t, filepath.Join(root, path), content)
			case string:
				writeDiffTestFile(t, filepath.Join(root, path), content)
			}
		}
	}
	return roots
}

// scanMachos runs the Mach-O and entitlement jobs, and any others, on a volume.
func scanMachos(t *testing.T, roots volumeRoots, others ...Task) *Diff {
	t.Helper()
	d := New(&Config{})
	machos, ents := newMachosJob(d), newEntitlementsJob(d)
	if errs := runVolumeTasks("fs", roots, append(others, ents, machos)); len(errs) != 0 {
		t.Fatal(errs)
	}
	finalizeAll(t, []VolumeTask{machos, ents})
	return d
}

func TestPairedScanPairsAndOrder(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	job := &recordingPairJob{name: "pairs"}
	got := scanMachos(t, pairFixture(t), job).Machos["filesystem"]
	// The new side's walk, then what is left of the old one. Neither the equal
	// files nor what is a Mach-O on no side is seen.
	want := []string{
		"/a/new - AARCH64", "/bin/compiled - AARCH64", "/bin/edit AARCH64 AARCH64",
		"/bin/scripted AARCH64 -", "/lib/z - AARCH64", "/usr/edit AARCH64 AARCH64",
		"/bin/gone AARCH64 -", "/z/gone AARCH64 -",
	}
	if !slices.Equal(job.seen, want) {
		t.Errorf("seen = %q\nwant %q", job.seen, want)
	}
	if want := []string{"/a/new", "/bin/compiled", "/lib/z"}; !slices.Equal(got.New, want) {
		t.Errorf("new = %q, want %q", got.New, want)
	}
	if want := []string{"/bin/gone", "/bin/scripted", "/z/gone"}; !slices.Equal(got.Removed, want) {
		t.Errorf("removed = %q, want %q", got.Removed, want)
	}
	const edit = "\n-1.0.0.0.0\n+2.0.0.0.0"
	if len(got.Updated) != 2 || !strings.Contains(got.Updated["/bin/edit"], edit) {
		t.Errorf("updated = %q, want /bin/edit and /usr/edit with their versions", got.Updated)
	}
	testutil.WantNoTempFiles(t)
}

// TestPairedScanOneSide gives the Mach-O job no config, without which it cannot
// generate the DiffInfo that a file on one side does not need.
func TestPairedScanOneSide(t *testing.T) {
	both := pairFixture(t)
	for _, roots := range []volumeRoots{{old: both.old}, {new: both.new}} {
		machos, ents := newMachosJobWithConf(nil, nil, nil), newEntitlementsJob(New(&Config{}))
		if errs := runVolumeTasks("fs", roots, []Task{machos, ents}); len(errs) != 0 {
			t.Fatal(errs)
		}
		finalizeAll(t, []VolumeTask{machos, ents})
		removed, added := 6, 0
		if roots.old == "" {
			removed, added = added, removed
		}
		diff, text := machos.d.Machos["filesystem"], ents.d.Ents["filesystem"]
		if len(diff.Removed) != removed || len(diff.New) != added || len(diff.Updated) != 0 {
			t.Errorf("machos = %+v, want %d removed and %d new", diff, removed, added)
		}
		if strings.Count(text, "🆕") != added {
			t.Errorf("entitlements = %s, want %d new files", text, added)
		}
	}
}

func TestPairedScanSlicePerTask(t *testing.T) {
	roots := volumeRoots{old: t.TempDir(), new: t.TempDir()}
	arm := testutil.MachoArch{CPU: types.CPUArm64}
	intel := testutil.MachoArch{CPU: types.CPUAmd64}
	testutil.WriteMacho(t, filepath.Join(roots.old, "tool"), arm, intel)
	testutil.WriteMacho(t, filepath.Join(roots.new, "tool"), intel, arm)
	last := &recordingPairJob{name: "last"}
	preferred := &recordingPairJob{name: "preferred", pick: ent.PreferredSlice}
	if errs := runVolumeTasks("fs", roots, []Task{last, preferred}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if want := []string{"/tool Amd64 AARCH64"}; !slices.Equal(last.seen, want) {
		t.Errorf("default slices = %q, want %q", last.seen, want)
	}
	if want := []string{"/tool AARCH64 AARCH64"}; !slices.Equal(preferred.seen, want) {
		t.Errorf("preferred slices = %q, want %q", preferred.seen, want)
	}
}

// TestPairedScanFailureIsolated has a walking task beside the paired ones.
func TestPairedScanFailureIsolated(t *testing.T) {
	bad := &recordingPairJob{name: "bad", fail: "/bin/edit"}
	badEnd := &recordingPairJob{name: "badEnd", failEnd: errPair}
	good := &recordingPairJob{name: "good"}
	walker := newRecordingMachoJob()
	errs := runVolumeTasks("fs", pairFixture(t), []Task{bad, badEnd, good, walker})
	if len(errs) != 2 || !strings.Contains(errs[0].Error(), "/bin/edit") {
		t.Fatalf("errors = %v, want one with the path, and one from the end", errs)
	}
	for i, want := range []string{"bad", "badEnd"} {
		if name, _ := taskNameFromError(errs[i]); name != want || !errors.Is(errs[i], errPair) {
			t.Errorf("error = %v, want one of the %s task", errs[i], want)
		}
	}
	bad.wantOutcome(t, 2, 0, 1)
	badEnd.wantOutcome(t, 8, 1, 1)
	good.wantOutcome(t, 8, 1, 0)
	if walker.oldCalls != 6 || walker.newCalls != 6 || walker.endCalls == nil {
		t.Errorf("walking task = %+v, want every Mach-O", walker)
	}
}

func TestPairedScanUnreadableSide(t *testing.T) {
	missing := volumeTree{
		root: filepath.Join(t.TempDir(), "gone"), listed: true, files: []string{"x"}}
	cut := volumeTree{root: t.TempDir(), listed: true, err: errPair}
	for want, tree := range map[error]volumeTree{os.ErrNotExist: missing, errPair: cut} {
		first, second := &recordingPairJob{name: "first"}, &recordingPairJob{name: "second"}
		errs := runMachoTasks("fs", volumeTree{}, tree, []MachoVolumeTask{first, second})
		if len(errs) != 2 || !errors.Is(errs[0], want) || !errors.Is(errs[1], want) {
			t.Errorf("errors = %v, want %v for each task", errs, want)
		}
		first.wantOutcome(t, 0, 0, 1)
		second.wantOutcome(t, 0, 0, 1)
	}
}

func setWorkers(t *testing.T, count int) {
	t.Helper()
	previous := runtime.GOMAXPROCS(count)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
}

// TestPairedScanMatchesInMemory compares many files on many workers with the
// reference that holds both sides in memory. Some are listed a second time, by a
// path that leads through a link to a folder.
func TestPairedScanMatchesInMemory(t *testing.T) {
	setWorkers(t, 8)
	d := New(&Config{Entitlements: true})
	d.Old.InputMode, d.New.InputMode = inputModeDirectory, inputModeDirectory
	for side, mounts := range []*map[string]mount{&d.Old.Mount, &d.New.Mount} {
		root := t.TempDir()
		*mounts = otaDiffMounts(&Context{payloadRoot: root})
		if err := errors.Join(os.Symlink("5", filepath.Join(root, "alias")),
			os.Symlink("alias/bin", filepath.Join(root, "link"))); err != nil {
			t.Fatal(err)
		}
		for n := range 300 {
			path := filepath.Join(root, fmt.Sprintf("%d/bin/tool%d", n%10, n))
			switch {
			case n%7 == side:
			case n%3 == 0:
				text := fmt.Sprintf("<plist>%d</plist>", n*(side+n%2))
				testutil.WriteMacho(t, path,
					testutil.MachoArch{CPU: types.CPUArm64, Entitlements: text})
			default:
				writeVersionedMacho(t, path, 1+n%20/19*side)
			}
		}
	}
	if err := d.parseMachos(); err != nil {
		t.Fatal(err)
	}
	want := inMemoryMachoDiff(t, d)
	diff := want["filesystem"]
	if !slices.Contains(diff.New, "/alias/bin/tool35") || len(diff.Removed)*len(diff.Updated) == 0 {
		t.Fatalf("fixture = %d new, %d removed, %d updated",
			len(diff.New), len(diff.Removed), len(diff.Updated))
	}
	if !reflect.DeepEqual(d.Machos, want) {
		t.Errorf("machos = %+v\nwant %+v", d.Machos["filesystem"], want["filesystem"])
	}
	if ents := databaseEntitlementsDiff(t, d); !reflect.DeepEqual(d.Ents, ents) {
		t.Errorf("entitlements = %v\nwant %v", d.Ents, ents)
	}
}

// swapForLink moves a link to target over path, as another process could.
func swapForLink(t *testing.T, path, target string) {
	t.Helper()
	if err := errors.Join(os.Rename(path, filepath.Join(t.TempDir(), "old")),
		os.Symlink(target, path)); err != nil {
		t.Fatal(err)
	}
}

// TestPairedScanIgnoresReplacementLinks replaces entries after the listing, when
// the first of many results is committed. Only the others stay what they were.
func TestPairedScanIgnoresReplacementLinks(t *testing.T) {
	setWorkers(t, 2)
	outside := t.TempDir()
	const probe = "<plist>external-probe</plist>"
	testutil.WriteMacho(t, filepath.Join(outside, "tool"),
		testutil.MachoArch{CPU: types.CPUArm64, Entitlements: probe})
	for name, tc := range map[string]struct{ path, target string }{
		"file to outside":          {"z/script", filepath.Join(outside, "tool")},
		"file to inside":           {"z/script", "../a00"},
		"macho to outside":         {"z/sub/tool", filepath.Join(outside, "tool")},
		"parent to outside":        {"z/sub", outside},
		"higher parent to outside": {"z", filepath.Dir(outside)},
	} {
		for side := range 2 {
			t.Run(fmt.Sprintf("%s on side %d", name, side), func(t *testing.T) {
				root := t.TempDir()
				for n := range 75 {
					writeVersionedMacho(t, filepath.Join(root, fmt.Sprintf("a%02d", n)), 1)
				}
				writeDiffTestFile(t, filepath.Join(root, "z/script"), "#!/bin/sh")
				writeVersionedMacho(t, filepath.Join(root, "z/sub/tool"), 1)
				// The highest parent then has a file of this name outside, too.
				writeVersionedMacho(t, filepath.Join(root, "z", filepath.Base(outside), "tool"), 1)
				hook := &recordingPairJob{name: "hook", first: func() {
					swapForLink(t, filepath.Join(root, tc.path), tc.target)
				}}
				roots := []volumeRoots{{old: root}, {new: root}}[side]
				d := scanMachos(t, roots, hook)
				seen := strings.Join(hook.seen, "\n")
				if len(hook.seen) < 75 || strings.Contains(seen, "/"+tc.path) {
					t.Errorf("saw %d files, want none in %s:\n%s", len(hook.seen), tc.path, seen)
				}
				if text := d.Ents["filesystem"]; strings.Contains(text, "external-probe") {
					t.Errorf("entitlements from outside: %s", text)
				}
			})
		}
	}
}

func TestRunOrderedCommitsInOrder(t *testing.T) {
	setWorkers(t, 4)
	const count, limit = 1000, 4*scanWindow + 4 + 2
	var committed atomic.Int64
	var got []int
	runOrdered(count, func(n int) int {
		if ahead := int64(n) - committed.Load(); ahead > limit {
			t.Errorf("work was %d ahead of the commits, want at most %d", ahead, limit)
		}
		return n * n
	}, func(n, square int) {
		if square != n*n {
			t.Errorf("result %d = %d", n, square)
		}
		got = append(got, n)
		committed.Store(int64(n))
	})
	if len(got) != count || !slices.IsSorted(got) {
		t.Errorf("committed %d, sorted %v", len(got), slices.IsSorted(got))
	}
	runOrdered(0, func(int) int { panic("work without jobs") }, func(int, int) {})
}

func TestRunOrderedPanics(t *testing.T) {
	setWorkers(t, 4)
	panicAt := func(n int) {
		if n == 10 {
			panic("boom")
		}
	}
	for name, run := range map[string]func(){
		"work": func() {
			runOrdered(1000, func(n int) int { panicAt(n); return n }, func(int, int) {})
		},
		"commit": func() {
			runOrdered(1000, func(n int) int { return n }, func(n, _ int) { panicAt(n) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if value := fmt.Sprint(recover()); !strings.Contains(value, "boom") {
					t.Errorf("panic = %s, want boom in the caller", value)
				}
			}()
			run()
		})
	}
}
