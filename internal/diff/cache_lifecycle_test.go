package diff

import (
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/pkg/info"
)

// cacheTestInfos describes two IPSWs with a different OS volume.
func cacheTestInfos() (oldInfo, newInfo *info.Info) {
	return testIPSWInfo(map[string]testManifestEntry{
			"OS": {path: "old-fs.dmg", digest: []byte{0x01}},
		}), testIPSWInfo(map[string]testManifestEntry{
			"OS": {path: "new-fs.dmg", digest: []byte{0x02}},
		})
}

func TestNoCacheRunWritesNothing(t *testing.T) {
	oldInfo, newInfo := cacheTestInfos()
	temp, cleanup, err := storage.OpenCacheStore(storage.CacheOptions{NoCache: true})
	if err != nil {
		t.Fatalf("OpenCacheStore: %v", err)
	}
	t.Cleanup(cleanup)

	for name, store := range map[string]storage.Store{
		"no-cache": temp, "default": (&Diff{}).acquireStore(),
	} {
		t.Run(name, func(t *testing.T) {
			job := &fakeCacheableJob{name: "cacheable", version: 1}
			lc := newCacheLifecycle(oldInfo, newInfo, []Task{job}, store)
			lc.persistAndComplete(store)
			done, err := store.Complete(lc.scopes[job.Name()])
			if err != nil || done || job.persisted != 0 {
				t.Fatalf("(complete, persisted) = (%v, %d), %v", done, job.persisted, err)
			}
		})
	}
}

func TestPersistentCacheHydratesAcrossRuns(t *testing.T) {
	oldInfo, newInfo := cacheTestInfos()
	path := filepath.Join(t.TempDir(), "diff.db")
	run := func(job Task) *cacheLifecycle {
		store, err := storage.NewSQLiteStore(path)
		if err != nil {
			t.Fatalf("NewSQLiteStore: %v", err)
		}
		defer store.Close()
		lc := newCacheLifecycle(oldInfo, newInfo, []Task{job}, store)
		lc.persistAndComplete(store)
		return lc
	}
	cold := &Diff{Old: Context{Info: oldInfo}, New: Context{Info: newInfo}, Launchd: "changed"}
	run(newLaunchdJob(cold))

	warm := &Diff{Old: cold.Old, New: cold.New}
	job := newLaunchdJob(warm)
	if !run(job).isHydrated(job) {
		t.Fatal("second run did not hydrate")
	}
	if err := job.Finalize(); err != nil || warm.Launchd != "changed" {
		t.Fatalf("hydrated Launchd = %q, %v", warm.Launchd, err)
	}
}
