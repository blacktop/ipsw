package diff

import (
	"errors"
	"maps"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

// entTree has one binary for each name, with the given entitlements.
func entTree(t *testing.T, binaries map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, entitlements := range binaries {
		testutil.WriteMacho(t, filepath.Join(root, name), testutil.MachoArch{
			CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Entitlements: entitlements,
		})
	}
	return root
}

func renderedEnts(t *testing.T, before, after map[string]string) string {
	t.Helper()
	rendered, err := renderEntitlementsDiff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	return rendered
}

func TestEntsJobIgnoresFatOrder(t *testing.T) {
	x1 := testutil.MachoArch{CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64EX1}
	e := testutil.MachoArch{CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E}
	intel := testutil.MachoArch{CPU: types.CPUAmd64, SubCPU: types.CPUSubtypeX8664All}
	x1.Entitlements, e.Entitlements, intel.Entitlements = "<preferred/>", "<other/>", "<other/>"
	same := entTree(t, map[string]string{"tool": "<preferred/>"})
	changed := entTree(t, map[string]string{"tool": "<other/>"})
	want := renderedEnts(t,
		map[string]string{"/tool": "<preferred/>"}, map[string]string{"/tool": "<other/>"})
	for _, arches := range [][]testutil.MachoArch{{x1, e, intel}, {intel, x1, e}, {e, intel, x1}} {
		root := t.TempDir()
		testutil.WriteMacho(t, filepath.Join(root, "tool"), arches...)
		got := scanMachos(t, volumeRoots{old: root, new: changed}).Ents["filesystem"]
		if got != want {
			t.Errorf("entitlement diff = %q, want %q", got, want)
		}
		if got := scanMachos(t, volumeRoots{old: root, new: same}).Ents; len(got) != 0 {
			t.Errorf("architecture order produced an entitlement diff: %v", got)
		}
	}
}

func TestEntsJobRendersEachVolume(t *testing.T) {
	before := entTree(t,
		map[string]string{"same": "<same/>", "changed": "<old/>", "gone": "<gone/>"})
	after := entTree(t,
		map[string]string{"same": "<same/>", "changed": "<new/>", "added": ""})
	job := newEntitlementsJob(New(&Config{}))
	// A volume that fails has no end. What it left must not get into the next one.
	beginErr := job.BeginVolume("exc")
	commit, err := job.PairHandler("exc")("/failed", nil, &macho.File{})
	if err := errors.Join(beginErr, err); err != nil {
		t.Fatal(err)
	}
	commit()
	for typ, root := range map[string]string{"sys": after, "fs": after, "app": before} {
		roots := volumeRoots{old: before, new: root}
		if errs := runVolumeTasks(typ, roots, []Task{job}); len(errs) != 0 {
			t.Fatal(errs)
		}
	}
	finalizeAll(t, []VolumeTask{job})
	// The rendering of the complete databases is what the report must hold.
	want := renderedEnts(t,
		map[string]string{"/same": "<same/>", "/changed": "<old/>", "/gone": "<gone/>"},
		map[string]string{"/same": "<same/>", "/changed": "<new/>", "/added": ""})
	if !maps.Equal(job.d.Ents, map[string]string{"SystemOS": want, "filesystem": want}) {
		t.Fatalf("d.Ents = %q, want %q", job.d.Ents, want)
	}
}

func TestEntsJobReportsRenderErrorInFinalize(t *testing.T) {
	roots := volumeRoots{
		old: entTree(t, map[string]string{"tool": "<old/>"}),
		new: entTree(t, map[string]string{"tool": "<new/>"}),
	}
	testutil.SetTempDir(t, filepath.Join(t.TempDir(), "missing")) // git diff needs it
	job := newEntitlementsJob(New(&Config{}))
	if errs := runVolumeTasks("fs", roots, []Task{job}); len(errs) != 0 {
		t.Fatal(errs)
	}
	if err := job.Finalize(); err == nil || job.d.Ents != nil {
		t.Fatalf("Finalize = %v, d.Ents = %v; want the rendering error", err, job.d.Ents)
	}
}
