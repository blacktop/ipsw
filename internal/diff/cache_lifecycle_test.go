package diff

import (
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/pkg/info"
)

func persistTestInfos() (*info.Info, *info.Info) {
	return testIPSWInfo(map[string]testManifestEntry{
			"OS": {path: "old-fs.dmg", digest: []byte{0x01}},
		}), testIPSWInfo(map[string]testManifestEntry{
			"OS": {path: "new-fs.dmg", digest: []byte{0x02}},
		})
}

func TestNoCacheRunWritesNothing(t *testing.T) {
	oldInfo, newInfo := persistTestInfos()
	temp, cleanup, err := storage.OpenCacheStore(storage.CacheOptions{NoCache: true})
	if err != nil {
		t.Fatalf("OpenCacheStore: %v", err)
	}
	t.Cleanup(cleanup)

	for name, store := range map[string]storage.Store{
		"no-cache": temp, "runtime": storage.NewEphemeralStore(),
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
	oldInfo, newInfo := persistTestInfos()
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

func TestNonIPSWRunUsesEphemeralStore(t *testing.T) {
	d := &Diff{conf: &Config{}, Old: Context{InputMode: inputModeOTA}}
	cleanup := d.openCacheStore()
	if cleanup == nil || d.store == nil || d.store.Persistent() {
		t.Fatalf("store = %v, want an ephemeral one", d.store)
	}
	cleanup()
	if d.store != nil {
		t.Fatal("cleanup left the store installed")
	}

	kept := storage.NewMemoryStore()
	d.SetStore(kept)
	if d.openCacheStore() != nil || d.store != storage.Store(kept) {
		t.Fatal("caller's store was replaced")
	}
}
