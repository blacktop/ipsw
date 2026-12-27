package db

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/ipsw/internal/model"
)

// leaveDeletedPages makes a database larger than a VACUUM would leave it.
var leaveDeletedPages = []string{
	"CREATE TABLE filler (data BLOB)",
	"INSERT INTO filler VALUES (zeroblob(100000))",
	"DROP TABLE filler",
}

// newSqliteFile writes a database with one IPSW and changes it with statements.
func newSqliteFile(t *testing.T, statements ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ent.db")
	database, err := NewSqlite(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&model.Ipsw{ID: "fake", Name: "Fake.ipsw"}); err != nil {
		t.Fatal(err)
	}
	for _, statement := range statements {
		if err := database.(*Sqlite).GetDB().Exec(statement).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func readBack(t *testing.T, path string) {
	t.Helper()
	database, err := OpenSqliteForReading(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if _, err := database.GetIpswByName("Fake.ipsw"); err != nil {
		t.Fatalf("GetIpswByName() = %v", err)
	}
	if current, err := database.(*Sqlite).hasCurrentSchema(); err != nil || !current {
		t.Fatalf("hasCurrentSchema() = %t, %v", current, err)
	}
}

func TestOpenSqliteForReadingLeavesFileAlone(t *testing.T) {
	path := newSqliteFile(t, leaveDeletedPages...)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	readBack(t, path)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("reading changed the database (%d to %d bytes, %v)", len(before), len(after), err)
	}
}

func TestOpenSqliteForReadingUpdatesOldSchema(t *testing.T) {
	for name, statement := range map[string]string{
		"table":            "DROP TABLE entitlements",
		"referenced table": "DROP TABLE names",
		"join table":       "DROP TABLE ipsw_devices",
		"column":           "ALTER TABLE kernelcaches DROP COLUMN version",
		"index":            "DROP INDEX idx_platform_version",
	} {
		t.Run(name, func(t *testing.T) { readBack(t, newSqliteFile(t, statement)) })
	}
}

func TestOpenSqliteForReadingCompletesJoinTable(t *testing.T) {
	database, err := OpenSqliteForReading(newSqliteFile(t,
		"DROP TABLE ipsw_devices", "CREATE TABLE ipsw_devices(ipsw_id text)"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	var names []string
	query := database.(*Sqlite).GetDB().Raw("SELECT device_name FROM ipsw_devices")
	if err := query.Scan(&names).Error; err != nil {
		t.Fatal(err)
	}
}

// The driver's own column check mistakes these longer names for the missing one.
func TestOpenSqliteForReadingAddsShadowedJoinColumn(t *testing.T) {
	for _, column := range []string{"legacy_device_name", "deviceXname"} {
		t.Run(column, func(t *testing.T) {
			database, err := OpenSqliteForReading(newSqliteFile(t,
				"DROP TABLE ipsw_devices",
				"CREATE TABLE ipsw_devices(ipsw_id text, "+column+" text)"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = database.Close() }()
			db := database.(*Sqlite).GetDB()
			var names []string
			query := db.Raw("SELECT device_name FROM ipsw_devices")
			if err := query.Scan(&names).Error; err != nil {
				t.Error(err)
			}
			for _, statement := range []string{
				"UPDATE ipsws SET version = 'x', buildid = 'x' WHERE id = 'fake'",
				"INSERT INTO devices(name) VALUES ('x')",
				"INSERT INTO ipsw_devices(ipsw_id, device_name) VALUES ('fake', 'x')",
			} {
				if err := db.Exec(statement).Error; err != nil {
					t.Fatal(err)
				}
			}
			if ipsw, err := database.GetIPSW("x", "x", "x"); err != nil || ipsw.ID != "fake" {
				t.Errorf("GetIPSW() = %v, %v", ipsw, err)
			}
		})
	}
}

func TestOpenSqliteForReadingAddsShadowedModelColumn(t *testing.T) {
	database, err := OpenSqliteForReading(newSqliteFile(t,
		"ALTER TABLE kernelcaches DROP COLUMN version",
		"ALTER TABLE kernelcaches ADD COLUMN legacy_version text"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	var versions []string
	query := database.(*Sqlite).GetDB().Raw("SELECT version FROM kernelcaches")
	if err := query.Scan(&versions).Error; err != nil {
		t.Fatal(err)
	}
}

func TestOpenSqliteForReadingIgnoresColumnCase(t *testing.T) {
	path := newSqliteFile(t, "ALTER TABLE kernelcaches RENAME COLUMN version TO VERSION")
	// Migrating a read-only file would fail.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	readBack(t, path)
}

func TestOpenSqliteForReadingCreatesMissingDatabase(t *testing.T) {
	database, err := OpenSqliteForReading(filepath.Join(t.TempDir(), "new.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	if current, err := database.(*Sqlite).hasCurrentSchema(); err != nil || !current {
		t.Fatalf("hasCurrentSchema() = %t, %v", current, err)
	}
}

func TestOpenSqliteForReadingRefusesBadPaths(t *testing.T) {
	notDatabase := filepath.Join(t.TempDir(), "text")
	if err := os.WriteFile(notDatabase, bytes.Repeat([]byte("text "), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", notDatabase} {
		if database, err := OpenSqliteForReading(path); err == nil {
			_ = database.Close()
			t.Errorf("OpenSqliteForReading(%q) succeeded", path)
		}
	}
}

func TestConnectCompactsDatabase(t *testing.T) {
	path := newSqliteFile(t, leaveDeletedPages...)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	database, err := NewSqlite(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || after.Size() >= before.Size() {
		t.Fatalf("Connect() left %d of %d bytes, %v", after.Size(), before.Size(), err)
	}
}
