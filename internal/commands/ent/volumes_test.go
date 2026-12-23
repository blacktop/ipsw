package ent

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/text"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
)

// entIPSW writes an IPSW whose disk images hold the given files. It has one
// product for each SystemOS image.
func entIPSW(t *testing.T, images map[string]map[string]string, systems ...string) string {
	t.Helper()
	testutil.SetTempDir(t, t.TempDir())
	previous := explore.RegisteredImageReader()
	explore.RegisterImageReader(nil)
	t.Cleanup(func() { explore.RegisterImageReader(previous) })
	members := make(map[string]testutil.IPSWMember)
	for name, files := range images {
		// As in real IPSWs, only AppOS is compressed.
		members[name] = testutil.IPSWMember{
			Data: testutil.APFSImage(t, files), Deflate: name == "app.dmg",
		}
	}
	var identities []map[string]string
	for _, system := range systems {
		identity := map[string]string{"Cryptex1,SystemOS": system}
		for component, name := range map[string]string{
			"OS": "fs.dmg", "Cryptex1,AppOS": "app.dmg", "Ap,ExclaveOS": "exclave.dmg",
		} {
			if images[name] != nil {
				identity[component] = name
			}
		}
		identities = append(identities, identity)
	}
	return testutil.WriteIPSW(t, members, identities...)
}

func signed(t *testing.T, entitlements string) string {
	t.Helper()
	return string(testutil.MachoData(t, testutil.MachoArch{
		CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Entitlements: entitlements,
	}))
}

func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := log.Log
	log.Log = &log.Logger{Handler: text.New(&buf), Level: log.WarnLevel}
	t.Cleanup(func() { log.Log = previous })
	return &buf
}

func wantDatabase(t *testing.T, conf *Config, want map[string]string) {
	t.Helper()
	got, err := GetDatabase(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("database %q\nwant %q", got, want)
	}
}

// TestIPSWDatabasePrecedence has each volume share a path with the ones scanned
// before it.
func TestIPSWDatabasePrecedence(t *testing.T) {
	files := func(volume string, names ...string) map[string]string {
		out := make(map[string]string)
		for _, name := range names {
			out[name] = signed(t, "<"+volume+"/>")
		}
		return out
	}
	images := map[string]map[string]string{
		"app.dmg":     files("app", "a", "s", "f", "x"),
		"system.dmg":  files("system", "s", "f", "x"),
		"fs.dmg":      files("fs", "f", "x"),
		"exclave.dmg": files("exclave", "x"),
	}
	ipsw := entIPSW(t, images, "system.dmg")
	want := map[string]string{"/a": "<app/>", "/s": "<system/>", "/f": "<fs/>", "/x": "<exclave/>"}
	wantDatabase(t, &Config{IPSW: ipsw}, want)
	wantDatabase(t, &Config{IPSW: ipsw, AllDevices: true}, want)
}

func TestIPSWDatabaseSeveralSystems(t *testing.T) {
	ipsw := entIPSW(t, map[string]map[string]string{
		"one.dmg": {"usr/tool": signed(t, "<one/>")},
		"two.dmg": {"usr/tool": signed(t, "<two/>")},
		"fs.dmg":  {"usr/tool": signed(t, "<fs/>")},
	}, "one.dmg", "two.dmg")
	wantDatabase(t, &Config{IPSW: ipsw, AllDevices: true}, map[string]string{
		"SystemOS/one.dmg/usr/tool": "<one/>", "SystemOS/two.dmg/usr/tool": "<two/>",
		"/usr/tool": "<fs/>",
	})
	// The one image of a device keeps its paths, which FileSystem then replaces.
	wantDatabase(t, &Config{IPSW: ipsw, Device: "Mac99,2"}, map[string]string{"/usr/tool": "<fs/>"})
	if db, err := GetDatabase(&Config{IPSW: ipsw}); err == nil {
		t.Errorf("no device for two SystemOS images: %q", db)
	}
}

// signatureIPSW has one Mach-O for each thing a signature can hold.
func signatureIPSW(t *testing.T) string {
	t.Helper()
	arm := testutil.MachoArch{CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E}
	x1, intel, der, launch := arm, arm, arm, arm
	x1.SubCPU, x1.Entitlements = types.CPUSubtypeArm64EX1, "<x1/>"
	intel.CPU, intel.SubCPU = types.CPUAmd64, types.CPUSubtypeX8664All
	intel.Entitlements = "<intel/>"
	der.EntitlementsDER = []byte(
		"\x70\x19\x02\x01\x01\xb0\x14\x30\x12\x0c\x0dsynthetic.der\x01\x01\xff")
	launch.Entitlements = "<launch/>"
	launch.LaunchConstraint = []byte("\x70\x10\x02\x01\x01\xb0\x0b\x30\x09\x0c\x04vers\x02\x01\x01")
	data := func(arches ...testutil.MachoArch) string {
		return string(testutil.MachoData(t, arches...))
	}
	return entIPSW(t, map[string]map[string]string{"system.dmg": {
		"unsigned": data(arm), "fat": data(x1, intel), "der": data(der),
		"launch": data(launch), "text": "text", "broken": data(arm)[:20],
	}}, "system.dmg")
}

func wantParts(t *testing.T, name, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("%s: %q lacks %q", name, text, part)
		}
	}
}

func TestIPSWDatabaseOutput(t *testing.T) {
	ipsw := signatureIPSW(t)
	warnings := captureWarnings(t)
	db, err := GetDatabase(&Config{IPSW: ipsw, LaunchConstraints: true})
	if err != nil {
		t.Fatal(err)
	}
	if output, ok := db["/unsigned"]; !ok || output != "" || len(db) != 4 {
		t.Errorf("unsigned: %q, %t, want an empty entry among 4 in %q", output, ok, db)
	}
	wantParts(t, "fat", db["/fat"], "<x1/>")
	wantParts(t, "DER", db["/der"], "synthetic.der")
	wantParts(t, "launch", db["/launch"], "<launch/>", "<!-- Launch Constraints (Self) -->")
	wantParts(t, "warnings", warnings.String(),
		"entitlements differ between x86_64 and ARM64e_X1 slices of /fat",
		"using DER entitlements for /der", "failed to get entitlements for /broken")
	if db, err = GetDatabase(&Config{IPSW: ipsw}); err != nil || db["/launch"] != "<launch/>" {
		t.Errorf("launch constraints not asked for: %q, %v", db["/launch"], err)
	}
}

// TestIPSWDatabaseCache checks that a scan which fails leaves no database, one
// that succeeds saves what it found, and the saved one is used from then on.
func TestIPSWDatabaseCache(t *testing.T) {
	images := map[string]map[string]string{
		"system.dmg": {"tool": signed(t, "<tool/>")}, "fs.dmg": {"other": signed(t, "<other/>")},
	}
	ipsw := entIPSW(t, images, "system.dmg")
	want := map[string]string{"/tool": "<tool/>", "/other": "<other/>"}
	conf := &Config{IPSW: ipsw, Database: filepath.Join(t.TempDir(), "ents.gob")}

	data, err := os.ReadFile(ipsw)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(data)
	at := bytes.Index(damaged, []byte("fs.dmg")) + len("fs.dmg")
	clear(damaged[at+7*4096 : at+9*4096]) // the file system tree
	bad := *conf
	bad.IPSW = filepath.Join(t.TempDir(), "damaged.ipsw")
	if err := os.WriteFile(bad.IPSW, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if db, err := GetDatabase(&bad); err == nil {
		t.Fatalf("damaged volume gave %q", db)
	}
	if _, err := os.Stat(conf.Database); !os.IsNotExist(err) {
		t.Fatalf("failed scan saved a database: %v", err)
	}
	wantDatabase(t, conf, want)
	if err := os.Truncate(ipsw, 0); err != nil {
		t.Fatal(err)
	}
	wantDatabase(t, conf, want)
}
