package storage

import "testing"

func assertStored(t *testing.T, s Store, rows int, complete bool) {
	t.Helper()
	got := 0
	count := func(string, func(any) error) error { got++; return nil }
	if err := s.Iter(baseScope(), count); err != nil {
		t.Fatalf("Iter: %v", err)
	}
	done, err := s.Complete(baseScope())
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if got != rows || done != complete {
		t.Fatalf("stored (rows, complete) = (%d, %v), want (%d, %v)", got, done, rows, complete)
	}
}

func TestPutBatch(t *testing.T) {
	rows := []Entry{{Key: "a", Value: payload{Path: "a"}}, {Key: "b", Value: payload{Path: "b"}}}
	bad := []Entry{rows[0], {Key: "bad", Value: func() {}}}
	for name, store := range map[string]Store{
		"sqlite": newTestSQLiteStore(t), "memory": NewMemoryStore(),
	} {
		t.Run(name, func(t *testing.T) {
			if err := store.PutBatch(baseScope(), bad, true); err == nil {
				t.Fatal("PutBatch accepted a value gob cannot encode")
			}
			assertStored(t, store, 0, false)
			if err := store.PutBatch(baseScope(), rows, true); err != nil {
				t.Fatalf("PutBatch: %v", err)
			}
			assertStored(t, store, 2, true)
		})
	}
}

func TestPutBatchRollsBackRowsWhenCompletionFails(t *testing.T) {
	s := newTestSQLiteStore(t)
	if _, err := s.db.Exec(`CREATE TRIGGER fail_mark BEFORE INSERT ON diff_complete
		BEGIN SELECT RAISE(ABORT, 'synthetic'); END`); err != nil {
		t.Fatal(err)
	}
	err := s.PutBatch(baseScope(), []Entry{{Key: "a", Value: payload{Path: "a"}}}, true)
	if err == nil {
		t.Fatal("PutBatch succeeded although the completion record failed")
	}
	assertStored(t, s, 0, false)
}

func TestSchemaHasNoSecondaryIndex(t *testing.T) {
	var n int
	row := newTestSQLiteStore(t).db.QueryRow(
		`SELECT count(*) FROM sqlite_master WHERE type='index' AND name='idx_diff_state_updated'`)
	if err := row.Scan(&n); err != nil || n != 0 {
		t.Fatalf("idx_diff_state_updated count = %d, %v; want 0", n, err)
	}
}

func TestStorePersistence(t *testing.T) {
	temp, cleanup, err := OpenCacheStore(CacheOptions{NoCache: true})
	if err != nil {
		t.Fatalf("OpenCacheStore: %v", err)
	}
	t.Cleanup(cleanup)
	if temp.Persistent() || NewEphemeralStore().Persistent() {
		t.Fatal("a store dropped with the run reports itself persistent")
	}
	if !newTestSQLiteStore(t).Persistent() || !NewMemoryStore().Persistent() {
		t.Fatal("a kept store reports itself ephemeral")
	}
}
