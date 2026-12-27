package ent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/internal/db"
)

// sparseDatabase returns a database with deleted pages, which compacting drops.
func sparseDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ents.db")
	database, err := db.NewSqlite(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Connect(); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"CREATE TABLE filler (data BLOB)",
		"INSERT INTO filler VALUES (zeroblob(100000))",
		"DROP TABLE filler",
	} {
		if err := database.(*db.Sqlite).GetDB().Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSQLiteQueriesLeaveDatabaseAlone(t *testing.T) {
	path := sparseDatabase(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := SearchSQLiteEntitlements(path, "fake.key", "", "", "", false, 10); err != nil {
		t.Errorf("SearchSQLiteEntitlements() = %v", err)
	}
	if err := ShowSQLiteStatistics(path); err != nil {
		t.Errorf("ShowSQLiteStatistics() = %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Errorf("queries changed the database from %d to %d bytes, %v",
			len(before), len(after), err)
	}
}
