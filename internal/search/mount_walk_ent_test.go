package search_test

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/ent"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/testutil"
)

// mountedIPSW returns the configuration of a database for an IPSW whose only
// image goes to a mount of root, and a count of the mounts still in use.
func mountedIPSW(t *testing.T, root string) (conf *ent.Config, mounted *int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no mounts on Windows")
	}
	search.UseReader(t, nil)
	mounted = new(int)
	search.SetMounter(t, func(string) (string, func() error, error) {
		*mounted++
		return root, func() error { *mounted--; return nil }, nil
	})
	hfs := make([]byte, 8192)
	copy(hfs[1024:], "H+")
	return &ent.Config{
		IPSW: testutil.WriteIPSW(t, map[string]testutil.IPSWMember{"system.dmg": {Data: hfs}},
			map[string]string{"Cryptex1,SystemOS": "system.dmg"}),
		Database: filepath.Join(t.TempDir(), "ents.gob"),
	}, mounted
}

// writeTools writes a signed Mach-O at each path under a new folder.
func writeTools(t *testing.T, names ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range names {
		testutil.WriteMacho(t, filepath.Join(root, name), testutil.MachoArch{
			CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Entitlements: "<tool/>",
		})
	}
	return root
}

// onWarning calls do for each warning, which are logged during a scan.
func onWarning(t *testing.T, do func(message string)) {
	t.Helper()
	previous := log.Log
	log.Log = &log.Logger{Level: log.WarnLevel, Handler: log.HandlerFunc(func(e *log.Entry) error {
		do(e.Message)
		return nil
	})}
	t.Cleanup(func() { log.Log = previous })
}

func wantNoDatabase(t *testing.T, conf *ent.Config, mounted *int, name string) {
	t.Helper()
	db, err := ent.GetDatabase(conf)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "read "+name+":") {
		t.Errorf("database %q, %v, want an error for %s", db, err, name)
	}
	if _, err := os.Stat(conf.Database); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a scan that failed saved a database: %v", err)
	}
	if *mounted != 0 {
		t.Errorf("%d images stay mounted", *mounted)
	}
}

func TestMountedDatabase(t *testing.T) {
	conf, _ := mountedIPSW(t, writeTools(t, "alpha", "zeta/tool"))
	want := map[string]string{"/alpha": "<tool/>", "/zeta/tool": "<tool/>"}
	if db, err := ent.GetDatabase(conf); err != nil || !maps.Equal(db, want) {
		t.Fatalf("database %q, %v", db, err)
	}
	if _, err := os.Stat(conf.Database); err != nil {
		t.Error(err)
	}
}

func TestMountedDatabaseMissingRoot(t *testing.T) {
	conf, mounted := mountedIPSW(t, filepath.Join(t.TempDir(), "gone"))
	wantNoDatabase(t, conf, mounted, "/")
}

// TestMountedDatabaseLostEntry removes what is still to come when the scan warns
// of a malformed Mach-O.
func TestMountedDatabaseLostEntry(t *testing.T) {
	for _, lost := range []string{"/zeta", "/tool"} {
		t.Run(lost, func(t *testing.T) {
			root := writeTools(t, "alpha", "tool", "zeta/tool")
			short := []byte("\xcf\xfa\xed\xfe")
			if err := os.WriteFile(filepath.Join(root, "broken"), short, 0o600); err != nil {
				t.Fatal(err)
			}
			conf, mounted := mountedIPSW(t, root)
			away := filepath.Join(t.TempDir(), "away")
			onWarning(t, func(message string) {
				if strings.Contains(message, "entitlements for /broken") {
					if err := os.Rename(filepath.Join(root, lost), away); err != nil {
						t.Error(err)
					}
				}
			})
			wantNoDatabase(t, conf, mounted, lost)
			if _, err := os.Stat(away); err != nil {
				t.Errorf("%s was not lost during the scan: %v", lost, err)
			}
		})
	}
}
