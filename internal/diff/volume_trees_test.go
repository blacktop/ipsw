package diff

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/ent"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/testutil"
)

// meetingSession makes every Root call wait until want calls are under way, so
// a pair that is mounted one side after the other never gets past it.
type meetingSession struct {
	arrive   *sync.WaitGroup
	root     string
	err      error
	mu       sync.Mutex
	mounted  bool
	released int
}

func (s *meetingSession) Root(string) (string, error) {
	s.arrive.Done()
	s.arrive.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mounted = s.err == nil
	return s.root, s.err
}

func (s *meetingSession) Release(string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mounted {
		s.mounted = false
		s.released++
	}
	return nil
}

// wantReleased checks that a side is released once if, and only if, it mounted.
func (s *meetingSession) wantReleased(t *testing.T) {
	t.Helper()
	want := 1
	if s.err != nil {
		want = 0
	}
	if s.released != want || s.mounted {
		t.Errorf("released = %d, want %d; still mounted = %v", s.released, want, s.mounted)
	}
}

func TestProcessVolumePairMountsBothSidesAtOnce(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		name           string
		oldErr, newErr error
	}{
		{"both", nil, nil},
		{"old fails", boom, nil},
		{"new fails", nil, boom},
		{"neither", boom, boom},
	} {
		t.Run(tc.name, func(t *testing.T) { checkMountPair(t, tc.oldErr, tc.newErr) })
	}
}

func checkMountPair(t *testing.T, oldErr, newErr error) {
	arrive := new(sync.WaitGroup)
	arrive.Add(2)
	before := &meetingSession{arrive: arrive, root: t.TempDir(), err: oldErr}
	after := &meetingSession{arrive: arrive, root: t.TempDir(), err: newErr}
	job := &recordingPlainSysJob{}
	err, errored := processVolumePair("sys",
		volumeSide{"Old", true, before}, volumeSide{"New", true, after}, []Task{job})

	failed := errors.Join(oldErr, newErr) != nil
	if (err != nil) != failed || errored[job.Name()] != failed || (job.gotOld == "") != failed {
		t.Fatalf("err = %v, errored = %v, job = %+v", err, errored, job)
	}
	for side, want := range map[string]error{"Old": oldErr, "New": newErr} {
		text := "failed to mount " + side + " sys volume: boom"
		if got := strings.Contains(fmt.Sprint(err), text); got != (want != nil) {
			t.Errorf("%s failure named = %v in %v", side, got, err)
		}
	}
	before.wantReleased(t)
	after.wantReleased(t)
}

// TestProcessVolumePairSharedSession has one session, and so one path, for both
// inputs.
func TestProcessVolumePairSharedSession(t *testing.T) {
	arrive := new(sync.WaitGroup)
	arrive.Add(2)
	session := &meetingSession{arrive: arrive, root: t.TempDir()}
	job := &recordingPlainSysJob{}
	err, _ := processVolumePair("sys",
		volumeSide{"Old", true, session}, volumeSide{"New", true, session}, []Task{job})
	if err != nil || job.gotOld != session.root || job.gotNew != session.root ||
		session.released != 1 {
		t.Fatalf("err = %v, job = %+v, released = %d", err, job, session.released)
	}
}

func TestProcessVolumePairFallbackRootsMountAtOnce(t *testing.T) {
	arrive := new(sync.WaitGroup)
	arrive.Add(2)
	before := &meetingSession{arrive: arrive, root: t.TempDir()}
	after := &meetingSession{arrive: arrive, err: errors.New("boom")}
	job := &recordingSessionFallbackJob{}
	err, _ := processVolumePair("sys",
		volumeSide{"Old", false, before}, volumeSide{"New", false, after}, []Task{job})
	if err != nil || job.gotOld != before.root || job.gotNew != "" || before.released != 1 {
		t.Fatalf("err = %v, job = %+v, released = %d", err, job, before.released)
	}
}

func TestProcessVolumePairNilSession(t *testing.T) {
	after := &fakeVolumeFileSession{roots: map[string]string{"sys": t.TempDir()}}
	err, errored := processVolumePair("sys",
		volumeSide{"Old", true, nil}, volumeSide{"New", true, after},
		[]Task{&recordingPlainSysJob{}})
	if err == nil || !strings.Contains(err.Error(), "Old IPSW mount session is not initialized") ||
		!errored["plain-sys-test"] || !slices.Equal(after.released, []string{"sys"}) {
		t.Fatalf("err = %v, errored = %v, released = %v", err, errored, after.released)
	}
}

const (
	featurePlist = `<plist version="1.0"><dict><key>Mode</key><string>%s</string></dict></plist>`
	localeTable  = `<plist version="1.0"><dict><key>Title</key><string>%s</string></dict></plist>`
)

func writeTreeFixture(t *testing.T, value string) string {
	t.Helper()
	root := t.TempDir()
	feature := strings.Replace(featurePlist, "%s", value, 1)
	for path, content := range map[string]string{
		"System/Library/FeatureFlags/Demo.plist":        feature,
		"nested/System/Library/FeatureFlags/Deep.plist": feature,
		"Applications/Demo.app/en.lproj/Localizable.strings": strings.Replace(
			localeTable, "%s", value, 1),
		"Applications/Demo.app/fr.lproj/Localizable.strings": "ignored",
		".hidden/only-" + value:                              "x",
	} {
		writeDiffTestFile(t, filepath.Join(root, path), content)
	}
	if err := os.Symlink("/nested", filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	return root
}

// intruderJob adds files to the volume after it was listed. A later task that
// walks the volume itself reports them.
type intruderJob struct {
	t       *testing.T
	content string
	trees   []volumeTree
}

func (j *intruderJob) Name() string      { return "intruder" }
func (j *intruderJob) Needs(string) bool { return true }
func (j *intruderJob) Finalize() error   { return nil }
func (j *intruderJob) ProcessVolume(string, string, string) error {
	return errors.New("not listed")
}
func (j *intruderJob) ProcessTrees(_ string, before, after volumeTree) error {
	j.trees = []volumeTree{before, after}
	late := filepath.Join(after.root, "System/Library/FeatureFlags/Late.plist")
	writeDiffTestFile(j.t, late, j.content)
	writeDiffTestFile(j.t, filepath.Join(after.root, "en.lproj/Late.strings"), j.content)
	for _, tree := range j.trees {
		writeDiffTestFile(j.t, filepath.Join(tree.root, "0/sbin/launchd"), "late")
	}
	return nil
}

func reportJSON(t *testing.T, d *Diff) string {
	t.Helper()
	report, err := buildReport(d)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func finalizeAll[T VolumeTask](t *testing.T, jobs []T) {
	t.Helper()
	for _, job := range jobs {
		if err := job.Finalize(); err != nil {
			t.Fatal(err)
		}
	}
}

// diffTreesSeparately is the reference: every job walks both sides itself.
func diffTreesSeparately(t *testing.T, roots volumeRoots) *Diff {
	t.Helper()
	d := New(&Config{})
	jobs := []MountTask{newFeaturesJob(d), newFilesJob(d), newLocalizationsJob(d)}
	for _, job := range jobs {
		if err := job.ProcessVolume("fs", roots.old, roots.new); err != nil {
			t.Fatal(err)
		}
	}
	finalizeAll(t, jobs)
	if len(d.Features["filesystem"].Updated) != 2 ||
		len(d.Localizations["FileSystem"].Updated) != 1 ||
		!slices.Equal(d.Files.New["filesystem"], []string{"/.hidden/only-two"}) {
		t.Fatalf("fixture shows no change in every section: %+v", d)
	}
	return d
}

func diffSharedTrees(t *testing.T, roots volumeRoots, first Task) *Diff {
	t.Helper()
	d := New(&Config{})
	jobs := []MountTask{newFeaturesJob(d), newFilesJob(d), newLocalizationsJob(d)}
	tasks := []Task{first}
	for _, job := range jobs {
		tasks = append(tasks, job)
	}
	errs := runVolumeTasks("fs", roots, append(tasks, newLaunchdJob(d)))
	// Neither listing has launchd; its own walk would find the late one, which
	// fails in another way because it is no Mach-O.
	const missing = "launchd: failed to read Old launchd config: " +
		"launchd not found under any OTA source root"
	if len(errs) != 1 || errs[0].Error() != missing {
		t.Fatalf("errors = %v, want only %q", errs, missing)
	}
	finalizeAll(t, jobs)
	return d
}

func TestRunVolumeTasksSharesOneListing(t *testing.T) {
	roots := volumeRoots{old: writeTreeFixture(t, "one"), new: writeTreeFixture(t, "two")}
	want := reportJSON(t, diffTreesSeparately(t, roots))
	intruder := &intruderJob{t: t, content: strings.Replace(featurePlist, "%s", "late", 1)}
	got := reportJSON(t, diffSharedTrees(t, roots, intruder))
	if got != want {
		t.Errorf("shared listing changed the report:\n got %s\nwant %s", got, want)
	}
	for _, tree := range intruder.trees {
		if !tree.listed || len(tree.files) != 5 {
			t.Errorf("tree = %+v, want 5 listed files", tree)
		}
		if _, err := launchdConfigFromTrees(tree); err == nil ||
			!strings.Contains(err.Error(), "launchd not found") {
			t.Errorf("listed tree without launchd: %v", err)
		}
	}
}

func treePaths(t *testing.T, tree volumeTree) (out []string) {
	t.Helper()
	if err := tree.walk(func(path string) error {
		out = append(out, path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVolumeTreeListedMatchesStream(t *testing.T) {
	root := writeTreeFixture(t, "one")
	listed, absent := volumeTree{root: root}, volumeTree{}
	listed.list()
	absent.list()
	got, want := treePaths(t, listed), treePaths(t, volumeTree{root: root})
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("listed = %q, streamed = %q", got, want)
	}
	if got := treePaths(t, absent); got != nil {
		t.Errorf("absent side has files: %q", got)
	}
}

// TestVolumeTreeCutShort fails every section, after the files that were listed.
func TestVolumeTreeCutShort(t *testing.T) {
	boom, visits := errors.New("boom"), 0
	cut := volumeTree{root: t.TempDir(), listed: true, files: []string{"a", "b"}, err: boom}
	err := cut.walk(func(string) error {
		visits++
		return nil
	})
	if !errors.Is(err, boom) || visits != 2 {
		t.Errorf("walk = %v after %d files", err, visits)
	}
	d := New(&Config{})
	for _, job := range []VolumeTreeTask{
		newFeaturesJob(d), newFilesJob(d), newLocalizationsJob(d), newLaunchdJob(d),
	} {
		if err := job.ProcessTrees("fs", cut, volumeTree{}); !errors.Is(err, boom) {
			t.Errorf("%s = %v, want the listing error", job.Name(), err)
		}
	}
}

func TestCompareLaunchdPaths(t *testing.T) {
	paths := []string{"/a/launchd", "/z/sbin/launchd", "/b/sbin/launchd", "/0/launchd"}
	slices.SortFunc(paths, compareLaunchdPaths)
	want := []string{"/b/sbin/launchd", "/z/sbin/launchd", "/0/launchd", "/a/launchd"}
	if !slices.Equal(paths, want) {
		t.Errorf("order = %q, want %q", paths, want)
	}
}

func writeMountMachos(t *testing.T, names map[string]string) map[string]mount {
	t.Helper()
	root := t.TempDir()
	for name, entitlement := range names {
		arch := testutil.MachoArch{CPU: types.CPUArm64}
		if entitlement != "" {
			arch.Entitlements = "<plist><dict><key>" + entitlement + "</key><true/></dict></plist>"
		}
		intel := testutil.MachoArch{CPU: types.CPUAmd64, Entitlements: "<plist/>"}
		testutil.WriteMacho(t, filepath.Join(root, name), arch, intel)
	}
	writeDiffTestFile(t, filepath.Join(root, "notes.txt"), "text")
	return map[string]mount{"filesystem": {MountPath: root}}
}

func mountedMachoFixture(t *testing.T) *Diff {
	d := New(&Config{Entitlements: true})
	d.Old.InputMode, d.New.InputMode = inputModeDirectory, inputModeDirectory
	d.Old.Mount = writeMountMachos(t, map[string]string{
		"bin/same": "a", "bin/changed": "b", "bin/z-gone": "", "bin/gone": "c"})
	d.New.Mount = writeMountMachos(t, map[string]string{
		"bin/same": "a", "bin/changed": "x", "z/added": "", "b/added": "d"})
	extra := writeMountMachos(t, map[string]string{"app": "e"})["filesystem"]
	d.New.Mount["AppOS"] = extra // only on the new side
	unchanged := writeMountMachos(t, map[string]string{"lib": "f"})["filesystem"]
	d.Old.Mount["SystemOS"], d.New.Mount["SystemOS"] = unchanged, unchanged
	return d
}

// inMemoryMachoDiff is the reference: both sides held in memory and compared.
func inMemoryMachoDiff(t *testing.T, d *Diff) map[string]*mcmd.MachoDiff {
	t.Helper()
	conf := d.machoDiffConfig()
	scan := func(mounts map[string]mount, name string) map[string]*mcmd.DiffInfo {
		infos := make(map[string]*mcmd.DiffInfo)
		if mnt, ok := mounts[name]; ok {
			record := func(path string, m *macho.File) error {
				infos[path] = mcmd.GenerateDiffInfo(m, conf)
				return nil
			}
			if err := search.ForEachMachoInMount(mnt.MountPath, record); err != nil {
				t.Fatal(err)
			}
		}
		return infos
	}
	out := make(map[string]*mcmd.MachoDiff)
	for _, name := range unionMountNames(d.Old.Mount, d.New.Mount) {
		diff := &mcmd.MachoDiff{Updated: make(map[string]string)}
		before, after := scan(d.Old.Mount, name), scan(d.New.Mount, name)
		if err := diff.Generate(before, after, conf); err != nil {
			t.Fatal(err)
		}
		if machoDiffHasContent(diff) {
			out[name] = diff
		}
	}
	return out
}

func databaseEntitlementsDiff(t *testing.T, d *Diff) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, name := range unionMountNames(d.Old.Mount, d.New.Mount) {
		var dbs [2]map[string]string
		for side, mounts := range []map[string]mount{d.Old.Mount, d.New.Mount} {
			if mnt, ok := mounts[name]; ok {
				conf := &ent.Config{Folder: mnt.MountPath, LaunchConstraints: true}
				db, err := ent.GetDatabase(conf)
				if err != nil {
					t.Fatal(err)
				}
				dbs[side] = db
			}
		}
		rendered, err := renderEntitlementsDiff(dbs[0], dbs[1])
		if err != nil {
			t.Fatal(err)
		}
		if entitlementsDiffHasContent(rendered) {
			out[name] = rendered
		}
	}
	return out
}

func wantParsedEnts(t *testing.T, d *Diff, want map[string]string) {
	t.Helper()
	if got, err := d.parseEntitlements(); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseEntitlements = %v, %v, want %v", got, err, want)
	}
}

func TestMountedMachosAndEntitlementsParity(t *testing.T) {
	tmp := t.TempDir()
	testutil.SetTempDir(t, tmp)
	d := mountedMachoFixture(t)
	if err := d.parseMachos(); err != nil {
		t.Fatal(err)
	}
	wantMachos, wantEnts := inMemoryMachoDiff(t, d), databaseEntitlementsDiff(t, d)
	if len(wantMachos) != 2 || len(wantEnts) != 2 {
		t.Fatalf("fixture: machos = %v, ents = %v, want 2 volumes each", wantMachos, wantEnts)
	}
	// DeepEqual tells nil from empty slices.
	if !reflect.DeepEqual(d.Machos, wantMachos) {
		t.Errorf("machos = %+v, want %+v", d.Machos["filesystem"], wantMachos["filesystem"])
	}
	if !reflect.DeepEqual(d.Ents, wantEnts) {
		t.Errorf("walk shared with machos: ents = %v, want %v", d.Ents, wantEnts)
	}

	// The entitlements are taken from the first walk: no mount is left to read.
	mounts := []map[string]mount{d.Old.Mount, d.New.Mount}
	d.Old.Mount, d.New.Mount = nil, nil
	wantParsedEnts(t, d, wantEnts)
	// Without them it scans.
	d.Old.Mount, d.New.Mount, d.Ents = mounts[0], mounts[1], nil
	wantParsedEnts(t, d, wantEnts)
	testutil.WantNoTempFiles(t)
}

// TestParseEntitlementsAfterFailedSecondPass must not get the first result.
func TestParseEntitlementsAfterFailedSecondPass(t *testing.T) {
	tmp := t.TempDir()
	testutil.SetTempDir(t, tmp)
	d := mountedMachoFixture(t)
	if err := d.parseMachos(); err != nil || len(d.Ents) != 2 {
		t.Fatalf("first pass: ents = %v, %v, want 2 volumes", d.Ents, err)
	}
	for version, mounts := range []map[string]mount{d.Old.Mount, d.New.Mount} {
		writeVersionedMacho(t, filepath.Join(mounts["filesystem"].MountPath, "tool"), version+1)
	}
	testutil.SetTempDir(t, filepath.Join(tmp, "missing"))
	if err := d.parseMachos(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second pass = %v, want no folder for the input of git diff", err)
	}
	testutil.SetTempDir(t, tmp)
	d.Old.Mount = d.New.Mount
	want := databaseEntitlementsDiff(t, d)
	if len(want) != 0 {
		t.Fatalf("fixture: equal sides differ: %v", want)
	}
	wantParsedEnts(t, d, want)
}

func TestDiffMachosInMountsFailure(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	d := mountedMachoFixture(t)
	boom := errors.New("boom")
	job := &recordingMachoJob{handlerErr: boom}
	got, err := diffMachosInMounts(d.Old.Mount, d.New.Mount, d.machoDiffConfig(), job)
	if got != nil || !errors.Is(err, boom) {
		t.Fatalf("diff = %v, %v, want the handler error", got, err)
	}
	testutil.WantNoTempFiles(t)
}

func TestDiffFirmwaresFromOTAStreamsNewSide(t *testing.T) {
	firmware := func(cpu types.CPU, entitlement string) []byte {
		arch := testutil.MachoArch{CPU: cpu, Entitlements: entitlement}
		return im4pFixture(t, testutil.MachoData(t, arch))
	}
	oldOTA := otaWithMembers(t, map[string][]byte{
		"AssetData/boot/Firmware/same.im4p": firmware(types.CPUArm64, ""),
		"AssetData/boot/Firmware/edit.im4p": firmware(types.CPUArm64, ""),
		"AssetData/boot/Firmware/z.im4p":    firmware(types.CPUArm64, ""),
		"AssetData/boot/Firmware/gone.im4p": firmware(types.CPUArm64, ""),
	})
	newOTA := otaWithMembers(t, map[string][]byte{
		"AssetData/boot/Firmware/same.im4p": firmware(types.CPUArm64, ""),
		"AssetData/boot/Firmware/edit.im4p": firmware(types.CPUArm64, "<plist><dict/></plist>"),
		"AssetData/boot/Firmware/y.im4p":    firmware(types.CPUArm64, ""),
		"AssetData/boot/Firmware/add.im4p":  firmware(types.CPUArm64, ""),
		"AssetData/boot/Firmware/raw.im4p":  im4pFixture(t, []byte("not a Mach-O")),
	})
	conf := New(&Config{}).machoDiffConfig()
	diffOf := func(oldFile, newFile *Context) *mcmd.MachoDiff {
		t.Helper()
		diff, err := diffFirmwaresFromOTA(oldFile, newFile, conf)
		if err != nil {
			t.Fatal(err)
		}
		infos := make([]map[string]*mcmd.DiffInfo, 2)
		for side, ctx := range []*Context{oldFile, newFile} {
			infos[side] = make(map[string]*mcmd.DiffInfo)
			if err := forEachOTAFirmware(ctx.otaFile, func(name string, m *macho.File) error {
				infos[side][name] = mcmd.GenerateDiffInfo(m, conf)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		want := &mcmd.MachoDiff{Updated: make(map[string]string)}
		if err := want.Generate(infos[0], infos[1], conf); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(diff, want) {
			t.Errorf("diff = %+v, want %+v", diff, want)
		}
		return diff
	}
	diff := diffOf(oldOTA, newOTA)
	if !slices.Equal(diff.New, []string{"Firmware/add.im4p", "Firmware/y.im4p"}) ||
		!slices.Equal(diff.Removed, []string{"Firmware/gone.im4p", "Firmware/z.im4p"}) {
		t.Errorf("diff = %+v", diff)
	}
	diffOf(oldOTA, oldOTA)
}

func TestRecordUpdatedMachoKeepsLast(t *testing.T) {
	conf := New(&Config{}).machoDiffConfig()
	old, edited := &mcmd.DiffInfo{Functions: 1}, &mcmd.DiffInfo{Functions: 2}
	updated := make(map[string]string)
	for _, step := range []struct {
		newer *mcmd.DiffInfo
		want  int
	}{{edited, 1}, {old, 0}} {
		if err := recordUpdatedMacho(updated, "fw", old, step.newer, conf); err != nil {
			t.Fatal(err)
		}
		if len(updated) != step.want {
			t.Errorf("updated = %v, want %d entries", updated, step.want)
		}
	}
}

func TestListedTreeSkipsDeniedFolder(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs file modes that apply")
	}
	root := writeTreeFixture(t, "one")
	denied := filepath.Join(root, "nested")
	if err := os.Chmod(denied, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(denied, 0o700) })
	tree := volumeTree{root: root}
	tree.list()
	if tree.err != nil || len(tree.files) != 4 {
		t.Errorf("files = %q, %v, want the 4 outside the denied folder", tree.files, tree.err)
	}
}

// TestVolumeJobsIgnoreUnusedVolumeMetadata has an entry that cannot be resolved.
func TestVolumeJobsIgnoreUnusedVolumeMetadata(t *testing.T) {
	inf := testIPSWInfo(map[string]testManifestEntry{
		"Cryptex1,SystemOS": {path: "sys.dmg", digest: []byte{0x01}},
		"Cryptex1,AppOS":    {digest: []byte{0x02}},
	})
	delete(inf.Plists.BuildIdentities[0].Manifest["Cryptex1,AppOS"].Info, "Path")
	before := &fakeVolumeFileSession{roots: map[string]string{"sys": t.TempDir()}}
	after := &fakeVolumeFileSession{roots: map[string]string{"sys": t.TempDir()}}
	job := &recordingPlainSysJob{}
	err := runVolumeJobsAcrossSessions(
		inf, inf, before, after, nil, []Task{job}, storage.NewMemoryStore())
	if err != nil || job.gotOld != before.roots["sys"] || job.gotNew != after.roots["sys"] {
		t.Fatalf("err = %v, job = %+v", err, job)
	}
}

// writeUnreachable writes a file into folders under dir that are so deep that
// the system refuses the path of the file, but not that of its folder.
func writeUnreachable(t *testing.T, dir string) {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name := strings.Repeat("n", 200)
	for {
		_, err := os.Lstat(filepath.Join(dir, name))
		if errors.Is(err, syscall.ENAMETOOLONG) {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := root.Mkdir(name, 0o755); err != nil {
			t.Fatal(err)
		}
		name = filepath.Join(name, strings.Repeat("n", 200))
	}
	if err := root.WriteFile(name, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFilesReportOmitsUnreachablePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("has no such path limit")
	}
	roots := volumeRoots{old: t.TempDir(), new: t.TempDir()}
	writeDiffTestFile(t, filepath.Join(roots.new, "reachable"), "x")
	writeUnreachable(t, roots.new)
	d := New(&Config{})
	job := newFilesJob(d)
	if errs := runVolumeTasks("fs", roots, []Task{job}); len(errs) != 0 {
		t.Fatal(errs)
	}
	finalizeAll(t, []MountTask{job})
	if added := d.Files.New["filesystem"]; !slices.Equal(added, []string{"/reachable"}) {
		t.Errorf("added = %q, want only /reachable", added)
	}
	report := reportJSON(t, d)
	if !strings.Contains(report, "/reachable") || strings.Contains(report, "nnnn") {
		t.Errorf("report = %s, want only /reachable", report)
	}
}
