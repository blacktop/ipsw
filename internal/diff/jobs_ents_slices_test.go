package diff

import (
	"path/filepath"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

func TestEntsJobIgnoresFatOrder(t *testing.T) {
	const want = `<plist version="1.0"><dict><key>synthetic.preferred</key><true/></dict></plist>`
	const other = `<plist version="1.0"><dict><key>synthetic.other</key><true/></dict></plist>`
	x1 := testutil.MachoArch{CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64EX1, Entitlements: want}
	e := testutil.MachoArch{CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Entitlements: other}
	intel := testutil.MachoArch{CPU: types.CPUAmd64, SubCPU: types.CPUSubtypeX8664All, Entitlements: other}
	for _, arches := range [][]testutil.MachoArch{{x1, e, intel}, {intel, x1, e}, {e, intel, x1}} {
		oldRoot, newRoot := t.TempDir(), t.TempDir()
		testutil.WriteMacho(t, filepath.Join(oldRoot, "tool"), arches...)
		testutil.WriteMacho(t, filepath.Join(newRoot, "tool"), x1)
		// Equal entitlements are in neither bucket, so read the old side against a
		// binary that differs from it.
		changedRoot := t.TempDir()
		changed := x1
		changed.Entitlements = other
		testutil.WriteMacho(t, filepath.Join(changedRoot, "tool"), changed)
		buckets := &entsBuckets{entsJob: newEntitlementsJob(&Diff{conf: &Config{}})}
		roots := volumeRoots{old: oldRoot, new: changedRoot}
		if errs := runVolumeTasks("fs", roots, []Task{buckets}); len(errs) != 0 {
			t.Fatal(errs)
		}
		if buckets.prev["/tool"] != want || buckets.next["/tool"] != other {
			t.Errorf("entitlement scan = %q, %q", buckets.prev["/tool"], buckets.next["/tool"])
		}
		job := newEntitlementsJob(&Diff{conf: &Config{}})
		if errs := runVolumeTasks("fs", volumeRoots{old: oldRoot, new: newRoot}, []Task{job}); len(errs) != 0 {
			t.Fatal(errs)
		}
		if err := job.Finalize(); err != nil {
			t.Fatal(err)
		}
		if len(job.d.Ents) != 0 {
			t.Errorf("architecture order produced an entitlement diff: %v", job.d.Ents)
		}
	}
}

// entsBuckets keeps the buckets that EndVolume releases.
type entsBuckets struct {
	*entsJob
	prev, next map[string]string
}

func (b *entsBuckets) EndVolume(typ string) error {
	b.prev, b.next = b.prevByVolume[volumeLabel(typ)], b.nextByVolume[volumeLabel(typ)]
	return b.entsJob.EndVolume(typ)
}
