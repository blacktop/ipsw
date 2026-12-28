package ent

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/db"
	"github.com/blacktop/ipsw/internal/model"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/plist"
)

func testEntitlementDB(t *testing.T) *DatabaseService {
	t.Helper()
	conn, err := db.NewSqlite(filepath.Join(t.TempDir(), "ents.db"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewDatabaseService(conn)
}

func entPlist(body string) string {
	return `<?xml version="1.0"?><plist version="1.0"><dict>` + body + `</dict></plist>`
}

// entRows lists every stored entitlement, joined, in insertion order.
func entRows(t *testing.T, ds *DatabaseService) []string {
	t.Helper()
	var rows []string
	err := ds.gormDB.Raw(`SELECT e.ipsw_id || '|' || p.path || '|' || k.key || '|' ||
		v.value_type || '|' || v.value
		FROM entitlements e JOIN paths p ON p.id = e.path_id
		JOIN entitlement_keys k ON k.id = e.key_id
		JOIN entitlement_values v ON v.id = e.value_id ORDER BY e.id`).Scan(&rows).Error
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// tableCounts is the rows of ipsws, paths, keys, values and entitlements.
func tableCounts(t *testing.T, ds *DatabaseService) [5]int64 {
	t.Helper()
	var counts [5]int64
	for i, table := range []any{&model.Ipsw{}, &model.Path{}, &model.EntitlementKey{},
		&model.EntitlementValue{}, &model.Entitlement{}} {
		if err := ds.gormDB.Model(table).Count(&counts[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	return counts
}

func TestEntitlementValue(t *testing.T) {
	for _, tc := range []struct {
		value      any
		text, kind string
	}{
		{true, "true", "bool"},
		{false, "false", "bool"},
		{"s", "s", "string"},
		{int64(-2), "-2", "number"},
		{uint64(3), "3", "number"},
		{4, "4", "number"},
		{[]any{"a", uint64(1)}, `["a",1]`, "array"},
		{map[string]any{"b": true, "a": false}, `{"a":false,"b":true}`, "dict"},
		{1.5, "1.5", "unknown"},
	} {
		if text, kind := entitlementValue(tc.value); text != tc.text || kind != tc.kind {
			t.Errorf("entitlementValue(%#v) = %q, %q, want %q, %q",
				tc.value, text, kind, tc.text, tc.kind)
		}
	}
}

func TestStoreEntitlementsContents(t *testing.T) {
	ds := testEntitlementDB(t)
	entDB := map[string]string{
		"/b": entPlist(`<key>z</key><true/><key>a</key><string>x</string>`),
		"/a": entPlist(`<key>n</key><integer>7</integer><key>neg</key><integer>-7</integer>` +
			`<key>l</key><array><string>x</string></array>` +
			`<key>d</key><dict><key>k</key><false/></dict><key>a</key><string>x</string>`),
		"/empty":   "",
		"/invalid": "not a plist <",
	}
	const id = "iOS_unknown_unknown"
	want := []string{
		id + "|/a|a|string|x",
		id + `|/a|d|dict|{"k":false}`,
		id + `|/a|l|array|["x"]`,
		id + "|/a|n|number|7",
		id + "|/a|neg|number|-7",
		id + "|/b|a|string|x",
		id + "|/b|z|bool|true",
	}
	for range 2 { // a second ingest adds nothing
		if err := ds.StoreEntitlements("", entDB); err != nil {
			t.Fatal(err)
		}
		if got := entRows(t, ds); !slices.Equal(got, want) {
			t.Fatalf("rows:\n%q\nwant:\n%q", got, want)
		}
		// The invalid plist has a path row and no entitlements.
		if got := tableCounts(t, ds); got != [5]int64{0, 3, 6, 6, 7} {
			t.Fatalf("table counts = %v", got)
		}
	}
	found, err := ds.SearchEntitlements("", "neg", "/a", 0)
	if err != nil || len(found) != 1 || found[0].Value.Value != "-7" {
		t.Fatalf("search = %v, %v", found, err)
	}
}

func TestStoreEntitlementsChunks(t *testing.T) {
	ds := testEntitlementDB(t)
	const n = 2*lookupChunkSize + 101
	entDB := make(map[string]string, n)
	for i := range n {
		entDB[fmt.Sprintf("/p%05d", i)] = entPlist(fmt.Sprintf(
			"<key>k%05d</key><string>v%05d</string>", i, i))
	}
	for range 2 {
		if err := ds.StoreEntitlements("", entDB); err != nil {
			t.Fatal(err)
		}
		if got := tableCounts(t, ds); got != [5]int64{0, n, n, n, n} {
			t.Fatalf("table counts = %v, want %d of each", got, n)
		}
	}
	for i, row := range entRows(t, ds) {
		want := fmt.Sprintf("iOS_unknown_unknown|/p%05d|k%05d|string|v%05d", i, i, i)
		if row != want {
			t.Fatalf("row %d = %q, want %q", i, row, want)
		}
	}
}

func testIPSWDetails() *info.Info {
	return &info.Info{Plists: &plist.Plists{BuildManifest: &plist.BuildManifest{
		ProductVersion: "1.0", ProductBuildVersion: "1A1",
		SupportedProductTypes: []string{"Test1,1"},
	}}}
}

func TestStoreEntitlementsRollsBack(t *testing.T) {
	for name, tc := range map[string]struct{ setup, value, message string }{
		"last insert": {
			setup: `CREATE TRIGGER refuse BEFORE INSERT ON entitlements
				BEGIN SELECT RAISE(ABORT, 'refused'); END`,
			value: "<true/>", message: "refused",
		},
		// The schema has no value type for a real number.
		"unknown value": {value: "<real>1.5</real>", message: "CHECK constraint"},
	} {
		t.Run(name, func(t *testing.T) {
			ds := testEntitlementDB(t)
			if tc.setup != "" {
				if err := ds.gormDB.Exec(tc.setup).Error; err != nil {
					t.Fatal(err)
				}
			}
			entDB := map[string]string{"/a": entPlist("<key>k</key>" + tc.value)}
			err := ds.StoreEntitlementsWithInfo("Test.ipsw", testIPSWDetails(), entDB)
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("error = %v, want %q", err, tc.message)
			}
			if got := tableCounts(t, ds); got != [5]int64{} {
				t.Fatalf("a failed ingest left rows: %v", got)
			}
		})
	}
}

func TestCreateDatabaseFromIPSW(t *testing.T) {
	ipsw := entIPSW(t, map[string]map[string]string{
		"system.dmg": {"tool": signed(t, entPlist("<key>k</key><true/>"))},
	}, "system.dmg")
	for name, create := range map[string]func(string) error{
		"create": func(path string) error {
			return CreateSQLiteDatabase(path, []string{ipsw}, nil)
		},
		"replace": func(path string) error {
			return CreateSQLiteDatabaseWithReplacement(path, []string{ipsw}, nil, "latest", false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ents.db")
			if err := create(path); err != nil {
				t.Fatal(err)
			}
			conn, err := db.OpenSqliteForReading(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			ds := NewDatabaseService(conn)
			rows := entRows(t, ds)
			if len(rows) != 1 || !strings.HasSuffix(rows[0], "|/tool|k|bool|true") {
				t.Fatalf("rows = %q", rows)
			}
			if got := tableCounts(t, ds); got[0] != 1 {
				t.Fatalf("IPSW records = %d, want 1", got[0])
			}
		})
	}
}
