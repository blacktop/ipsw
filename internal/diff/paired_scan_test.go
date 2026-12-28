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
	compare func(path string)
	pick    search.MachoSliceSelector
	calls   atomic.Int32
	seen    []string
	begun   []string
	ended   []string
	aborted []string
}

var errPair = errors.New("pair failed")

func (j *recordingPairJob) Name() string           { return j.name }
func (j *recordingPairJob) Needs(string) bool      { return true }
func (j *recordingPairJob) Finalize() error        { return nil }
func (j *recordingPairJob) AbortVolume(typ string) { j.aborted = append(j.aborted, typ) }
func (j *recordingPairJob) BeginVolume(typ string) error {
	j.begun = append(j.begun, typ)
	return nil
}
func (j *recordingPairJob) EndVolume(typ string) error {
	j.ended = append(j.ended, typ)
	return nil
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
		j.calls.Add(1)
		if j.compare != nil {
			j.compare(path)
		}
		if path == j.fail {
			return nil, errPair
		}
		text := fmt.Sprintf("%s %s %s", path, describe(before), describe(after))
		return func() { j.seen = append(j.seen, text) }, nil
	}
}

// wantOutcome checks that the task recorded so many files of one volume, which
// then ended or, for a task that failed, was aborted.
func (j *recordingPairJob) wantOutcome(t *testing.T, seen int, failed bool) {
	t.Helper()
	ended, aborted := []string{"fs"}, []string(nil)
	if failed {
		ended, aborted = aborted, ended
	}
	if len(j.seen) != seen || !slices.Equal(j.ended, ended) || !slices.Equal(j.aborted, aborted) {
		t.Errorf("%s task: ended %v, aborted %v, saw %q", j.name, j.ended, j.aborted, j.seen)
	}
}

func pairFixture(t *testing.T) volumeRoots {
	t.Helper()
	roots := volumeRoots{old: t.TempDir(), new: t.TempDir()}
	for path, sides := range map[string][2]int{ // version on each side, 0 if absent
		"bin/same": {1, 1}, "bin/edit": {1, 2}, "lib/z": {0, 1}, "a/new": {0, 1},
		"z/gone": {1, 0}, "bin/gone": {1, 0}, "usr/edit": {3, 4},
	} {
		for side, root := range []string{roots.old, roots.new} {
			if sides[side] != 0 {
				writeVersionedMacho(t, filepath.Join(root, path), sides[side])
			}
		}
	}
	const script = "#!/bin/sh\necho a script that is longer than a header\n"
	writeDiffTestFile(t, filepath.Join(roots.old, "bin/compiled"), script)
	writeVersionedMacho(t, filepath.Join(roots.new, "bin/compiled"), 1)
	writeVersionedMacho(t, filepath.Join(roots.old, "bin/scripted"), 1)
	writeDiffTestFile(t, filepath.Join(roots.new, "bin/scripted"), script)
	writeDiffTestFile(t, filepath.Join(roots.old, "text"), script)
	writeDiffTestFile(t, filepath.Join(roots.new, "text"), script+script)
	writeDiffTestFile(t, filepath.Join(roots.old, "short"), "\xcf")
	malformed := "\xcf\xfa\xed\xfe" + strings.Repeat("\xff", 28)
	writeDiffTestFile(t, filepath.Join(roots.old, "bad"), malformed)
	writeDiffTestFile(t, filepath.Join(roots.new, "bad"), malformed+"x")
	return roots
}

func TestPairedScanPairsAndOrder(t *testing.T) {
	roots := pairFixture(t)
	job := &recordingPairJob{name: "pairs"}
	if errs := runVolumeTasks("fs", roots, []Task{job}); len(errs) != 0 {
		t.Fatal(errs)
	}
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
	if int(job.calls.Load()) != len(want) || !slices.Equal(job.ended, []string{"fs"}) {
		t.Errorf("calls = %d, ended = %v", job.calls.Load(), job.ended)
	}
}

func runMachosAndEnts(t *testing.T, roots volumeRoots) *Diff {
	t.Helper()
	d := New(&Config{})
	machos, ents := newMachosJob(d), newEntitlementsJob(d)
	if errs := runVolumeTasks("fs", roots, []Task{ents, machos}); len(errs) != 0 {
		t.Fatal(errs)
	}
	for _, job := range []VolumeTask{machos, ents} {
		if err := job.Finalize(); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func TestMachosJobReportsPairs(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	got := runMachosAndEnts(t, pairFixture(t)).Machos["filesystem"]
	if got == nil {
		t.Fatal("no diff for the volume")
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

// TestMachosJobOneSideSkipsDiffInfo has no config, without which generating a
// DiffInfo panics.
func TestMachosJobOneSideSkipsDiffInfo(t *testing.T) {
	both := pairFixture(t)
	for name, roots := range map[string]volumeRoots{
		"removed": {old: both.old}, "new": {new: both.new},
	} {
		job := newMachosJobWithConf(nil, nil, nil)
		if errs := runVolumeTasks("fs", roots, []Task{job}); len(errs) != 0 {
			t.Fatal(errs)
		}
		diff := job.diffByVolume["filesystem"]
		if len(diff.New)+len(diff.Removed) != 6 {
			t.Errorf("%s = %+v, want 6 paths", name, diff)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("a compared pair did not generate a DiffInfo")
		}
	}()
	runVolumeTasks("fs", both, []Task{newMachosJobWithConf(nil, nil, nil)})
}

func TestPairedScanOneSide(t *testing.T) {
	both := pairFixture(t)
	added := runMachosAndEnts(t, volumeRoots{new: both.new})
	removed := runMachosAndEnts(t, volumeRoots{old: both.old})
	newSide, oldSide := added.Machos["filesystem"], removed.Machos["filesystem"]
	if len(newSide.New) != 6 || newSide.Removed != nil || len(newSide.Updated) != 0 {
		t.Errorf("new side only = %+v, want 6 new", newSide)
	}
	if len(oldSide.Removed) != 6 || oldSide.New != nil || len(oldSide.Updated) != 0 {
		t.Errorf("old side only = %+v, want 6 removed", oldSide)
	}
	if ents := added.Ents["filesystem"]; strings.Count(ents, "🆕") != 6 {
		t.Errorf("entitlements = %s, want 6 new files", ents)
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
	roots := pairFixture(t)
	bad := &recordingPairJob{name: "bad", fail: "/bin/edit"}
	good := &recordingPairJob{name: "good"}
	walker := newRecordingMachoJob()
	errs := runVolumeTasks("fs", roots, []Task{bad, good, walker})
	if len(errs) != 1 || !errors.Is(errs[0], errPair) {
		t.Fatalf("errors = %v, want only that of the bad task", errs)
	}
	if name, _ := taskNameFromError(errs[0]); name != "bad" ||
		!strings.Contains(errs[0].Error(), "/bin/edit") {
		t.Errorf("error = %v, want the task first and the path", errs[0])
	}
	bad.wantOutcome(t, 2, true)
	good.wantOutcome(t, 8, false)
	if walker.oldCalls != 6 || walker.newCalls != 6 || walker.endCalls == nil {
		t.Errorf("walking task = %+v, want every Mach-O", walker)
	}
}

func TestPairedScanListingFailure(t *testing.T) {
	cut := volumeTree{root: t.TempDir(), listed: true, err: errPair}
	d := New(&Config{})
	machos, ents := newMachosJob(d), newEntitlementsJob(d)
	errs := runMachoTasks("fs", volumeTree{}, cut, []MachoVolumeTask{machos, ents})
	if len(errs) != 2 || !errors.Is(errs[0], errPair) || !errors.Is(errs[1], errPair) {
		t.Fatalf("errors = %v, want one for each task", errs)
	}
	if len(machos.volumes) != 0 || len(ents.volumes) != 0 {
		t.Errorf("volumes left: %v, %v", machos.volumes, ents.volumes)
	}
}

// TestListedTreeOmitsHostFile has the file macOS adds to a mount on one side.
func TestListedTreeOmitsHostFile(t *testing.T) {
	roots := volumeRoots{old: t.TempDir(), new: t.TempDir()}
	writeDiffTestFile(t, filepath.Join(roots.old, ".fseventsd/fseventsd-uuid"), "uuid")
	writeDiffTestFile(t, filepath.Join(roots.old, "usr/.fseventsd/fseventsd-uuid"), "kept")
	d := New(&Config{})
	job := newFilesJob(d)
	if errs := runVolumeTasks("fs", roots, []Task{job}); len(errs) != 0 {
		t.Fatal(errs)
	}
	finalizeAll(t, []MountTask{job})
	want := []string{"/usr/.fseventsd/fseventsd-uuid"}
	if got := d.Files.Removed["filesystem"]; !slices.Equal(got, want) {
		t.Errorf("removed = %q, want %q", got, want)
	}
}

func setWorkers(t *testing.T, count int) {
	t.Helper()
	previous := runtime.GOMAXPROCS(count)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
}

func writeManyMachos(t *testing.T, roots volumeRoots) {
	t.Helper()
	for n := range 300 {
		for side, root := range []string{roots.old, roots.new} {
			if n%7 == side {
				continue
			}
			path := filepath.Join(root, fmt.Sprintf("%d/tool%d", n%10, n))
			if n%3 == 0 {
				testutil.WriteMacho(t, path, testutil.MachoArch{
					CPU: types.CPUArm64, Entitlements: fmt.Sprintf("<plist>%d</plist>", n*(side+n%2))})
			} else {
				writeVersionedMacho(t, path, 1+n%20/19*side)
			}
		}
	}
}

// TestPairedScanMatchesInMemory compares many files on many workers with the
// reference that holds both sides in memory.
func TestPairedScanMatchesInMemory(t *testing.T) {
	setWorkers(t, 8)
	d := New(&Config{Entitlements: true})
	d.Old.InputMode, d.New.InputMode = inputModeDirectory, inputModeDirectory
	roots := volumeRoots{old: t.TempDir(), new: t.TempDir()}
	writeManyMachos(t, roots)
	d.Old.Mount = map[string]mount{"filesystem": {MountPath: roots.old}}
	d.New.Mount = map[string]mount{"filesystem": {MountPath: roots.new}}
	if err := d.parseMachos(); err != nil {
		t.Fatal(err)
	}
	want := inMemoryMachoDiff(t, d)
	diff := want["filesystem"]
	if len(diff.New) != 43 || len(diff.Removed) != 43 || len(diff.Updated) == 0 {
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

func TestMachosJobErrorDropsVolume(t *testing.T) {
	roots := pairFixture(t)
	testutil.SetTempDir(t, filepath.Join(t.TempDir(), "missing")) // git diff needs it
	d := New(&Config{})
	machos, other := newMachosJob(d), &recordingPairJob{name: "other"}
	errs := runVolumeTasks("fs", roots, []Task{machos, other})
	if len(errs) != 1 || !errors.Is(errs[0], os.ErrNotExist) ||
		!strings.HasPrefix(errs[0].Error(), "machos: ") {
		t.Fatalf("errors = %v, want one of machos", errs)
	}
	if err := machos.Finalize(); err != nil || len(d.Machos) != 0 || len(other.seen) != 8 {
		t.Errorf("finalize = %v, machos = %v, other saw %q", err, d.Machos, other.seen)
	}
}

// storeMax raises peak to value without losing a higher one of another worker.
func storeMax(peak *atomic.Int64, value int64) {
	for {
		seen := peak.Load()
		if value <= seen || peak.CompareAndSwap(seen, value) {
			return
		}
	}
}

func TestRunOrderedCommitsInOrder(t *testing.T) {
	setWorkers(t, 4)
	const count = 1000
	var ahead, committed atomic.Int64
	var got []int
	runOrdered(count, func(n int) int {
		storeMax(&ahead, int64(n)-committed.Load())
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
	if limit := int64(4*scanWindow + 4 + 2); ahead.Load() > limit {
		t.Errorf("work was %d ahead of the commits, want at most %d", ahead.Load(), limit)
	}
	runOrdered(0, func(int) int { panic("work without jobs") }, func(int, int) {})
}

func TestRunOrderedPanics(t *testing.T) {
	setWorkers(t, 4)
	for name, run := range map[string]func(){
		"work": func() {
			runOrdered(1000, func(n int) int {
				if n == 10 {
					panic("boom")
				}
				return n
			}, func(int, int) {})
		},
		"commit": func() {
			runOrdered(1000, func(n int) int { return n }, func(int, int) { panic("boom") })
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
