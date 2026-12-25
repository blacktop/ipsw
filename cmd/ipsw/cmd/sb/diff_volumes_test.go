//go:build sandbox

package sb

import (
	"maps"
	"regexp"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
)

func TestReadSandboxProfiles(t *testing.T) {
	previous := explore.RegisteredImageReader()
	explore.RegisterImageReader(nil)
	t.Cleanup(func() { explore.RegisterImageReader(previous) })
	image := func(files map[string]string) testutil.IPSWMember {
		return testutil.IPSWMember{Data: testutil.APFSImage(t, files)}
	}
	members := map[string]testutil.IPSWMember{
		"app.dmg": image(map[string]string{"a/app.sb": "app", "a/shared.sb": "app"}),
		"fs.dmg":  image(map[string]string{"b/fs.sb": "fs", "a/shared.sb": "fs", "b/fs.txt": ""}),
		"sys.dmg": image(map[string]string{"sys.sb": "sys"}),
	}
	identity := map[string]string{
		"Cryptex1,AppOS": "app.dmg", "OS": "fs.dmg", "Cryptex1,SystemOS": "sys.dmg",
	}
	ipsw := testutil.WriteIPSW(t, members, identity)
	for name, tc := range map[string]struct {
		filter *regexp.Regexp
		want   map[string]string
	}{
		"all": {nil, map[string]string{
			"/a/app.sb": "app", "/b/fs.sb": "fs", "/a/shared.sb": "fs", "/sys.sb": "sys",
		}},
		"path":      {regexp.MustCompile("^/b/"), map[string]string{"/b/fs.sb": "fs"}},
		"base name": {regexp.MustCompile("^sys$"), map[string]string{"/sys.sb": "sys"}},
		"none":      {regexp.MustCompile("nothing"), map[string]string{}},
	} {
		got, err := sbProfileReader{filter: tc.filter}.read(t.Context(), ipsw)
		if err != nil || !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, %v, want %v", name, got, err, tc.want)
		}
	}

	damaged := members["sys.dmg"]
	damaged.Data[100] ^= 1
	ipsw = testutil.WriteIPSW(t, members, identity)
	if got, err := (sbProfileReader{}).read(t.Context(), ipsw); err == nil {
		t.Errorf("read %v from a damaged volume", got)
	}
}
