package launchd

import (
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
)

const daemonPlist = `<plist version="1.0"><dict>` +
	`<key>Label</key><string>com.example.daemon</string><key>XPCService</key><dict/></dict></plist>`

func volumeImage(t *testing.T, files ...string) testutil.IPSWMember {
	t.Helper()
	contents := make(map[string]string)
	for _, name := range files {
		contents[name] = daemonPlist
	}
	return testutil.IPSWMember{Data: testutil.APFSImage(t, contents), Deflate: true}
}

// walkSynthetic returns what WalkIPSW found, as "volume kind path", and what it
// skipped.
func walkSynthetic(
	t *testing.T, members map[string]testutil.IPSWMember, identity map[string]string,
) (found, skipped []string, err error) {
	t.Helper()
	previous := explore.RegisteredImageReader()
	explore.RegisterImageReader(nil)
	t.Cleanup(func() { explore.RegisterImageReader(previous) })
	testutil.SetTempDir(t, t.TempDir())
	records, skips, err := WalkIPSW(testutil.WriteIPSW(t, members, identity), nil)
	for _, r := range records {
		found = append(found, r.Volume+" "+r.SourceKind+" "+r.PlistPath)
	}
	for _, s := range skips {
		skipped = append(skipped, s.Volume)
	}
	testutil.WantNoTempFiles(t)
	return found, skipped, err
}

func TestWalkIPSW(t *testing.T) {
	const daemon, xpc = "System/Library/LaunchDaemons/a.plist", "A.app/PlugIns/B.xpc/Info.plist"
	damaged := volumeImage(t, daemon)
	damaged.Data[100] ^= 1
	members := map[string]testutil.IPSWMember{
		"fs.dmg":  volumeImage(t, daemon, xpc, "A.app/Info.plist", "Info.plist", "other.plist"),
		"sys.dmg": volumeImage(t, "System/Library/LaunchAgents/b.plist"), "bad.dmg": damaged,
	}
	fromFS := []string{
		"FileSystem app_xpc /A.app/Info.plist", "FileSystem xpc_bundle /" + xpc,
		"FileSystem launchd_daemon /" + daemon,
	}
	for name, tc := range map[string]struct {
		identity       map[string]string
		found, skipped []string
	}{
		"volumes": {
			map[string]string{"OS": "fs.dmg", "Cryptex1,SystemOS": "sys.dmg", "Cryptex1,AppOS": "bad.dmg"},
			append(slices.Clone(fromFS), "SystemOS launchd_agent /System/Library/LaunchAgents/b.plist"),
			[]string{"AppOS", "ExclaveOS"},
		},
		"no cryptexes": {
			map[string]string{"OS": "fs.dmg"}, fromFS, []string{"AppOS", "ExclaveOS"},
		},
		"one image twice": {
			map[string]string{"OS": "fs.dmg", "Cryptex1,AppOS": "fs.dmg"},
			[]string{
				"AppOS app_xpc /A.app/Info.plist", "AppOS xpc_bundle /" + xpc,
				"AppOS launchd_daemon /" + daemon,
			},
			[]string{"ExclaveOS"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			found, skipped, err := walkSynthetic(t, members, tc.identity)
			if err != nil || !slices.Equal(found, tc.found) || !slices.Equal(skipped, tc.skipped) {
				t.Errorf("found %q, skipped %q, %v\nwant %q, %q", found, skipped, err, tc.found, tc.skipped)
			}
		})
	}
}

func TestWalkIPSWNothingOpens(t *testing.T) {
	damaged := volumeImage(t, "a")
	damaged.Data[100] ^= 1
	found, skipped, err := walkSynthetic(t, map[string]testutil.IPSWMember{"bad.dmg": damaged},
		map[string]string{"OS": "bad.dmg"})
	if err == nil || !strings.Contains(err.Error(), "could be opened") ||
		len(found) != 0 || len(skipped) != len(ipswFilesystemVolumes) {
		t.Errorf("found %q, skipped %q, %v", found, skipped, err)
	}
}
