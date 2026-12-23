package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
)

const runAsCLI = "IPSW_TEST_RUN_CLI"

// TestMain lets the test binary stand in for ipsw, with the disk image reader
// this build has.
func TestMain(m *testing.M) {
	if os.Getenv(runAsCLI) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

type damagedCase struct {
	step string
	ipsw string
	want string
}

// damagedIPSWs builds images that fail at explicit stages for this build.
// With a registered image reader, the minimal synthetic APFS image is rejected
// at open rather than ReadDir; registered listing redaction is covered at the
// API boundary in internal/explore/local_errors_test.go.
func damagedIPSWs(t *testing.T) []damagedCase {
	t.Helper()
	cases := []damagedCase{{
		step: "open",
		ipsw: testutil.WriteIPSW(t,
			map[string]testutil.IPSWMember{"system.dmg": {Data: make([]byte, 8192)}},
			map[string]string{"Cryptex1,SystemOS": "system.dmg"}),
		want: "failed to open disk image system.dmg: the image may be damaged",
	}}
	if explore.RegisteredImageReader() == nil {
		tool := testutil.MachoData(t, testutil.MachoArch{
			CPU: types.CPUArm64, Entitlements: "<tool/>",
		})
		tree := testutil.APFSImage(t, map[string]string{"usr/bin/tool": string(tool)})
		clear(tree[7*4096 : 9*4096])
		cases = append(cases, damagedCase{
			step: "walk",
			ipsw: testutil.WriteIPSW(t,
				map[string]testutil.IPSWMember{"system.dmg": {Data: tree}},
				map[string]string{"Cryptex1,SystemOS": "system.dmg"}),
			want: "failed to list a folder in disk image system.dmg: the image may be damaged",
		})
	}
	return cases
}

// TestDamagedImageOutput checks that commands describe a damaged image in their
// own words and do not repeat what its reader said.
func TestDamagedImageOutput(t *testing.T) {
	t.Logf("registered reader: %t", explore.RegisteredImageReader() != nil)
	home := t.TempDir()
	for _, tc := range damagedIPSWs(t) {
		for name, args := range map[string][]string{
			"macho search": {"macho", "search", "-l", "^LC_UUID$", tc.ipsw},
			"ent":          {"ent", "--fs", "--ipsw", tc.ipsw, "--key", "tool"},
		} {
			for _, verbose := range []bool{false, true} {
				args := append(slices.Clone(args), fmt.Sprintf("--verbose=%t", verbose))
				t.Run(tc.step+"/"+fmt.Sprintf("%s/verbose=%t", name, verbose), func(t *testing.T) {
					cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
					cmd.Env = append(os.Environ(), runAsCLI+"=1", "HOME="+home, "USERPROFILE="+home)
					out, err := cmd.CombinedOutput()
					if err == nil {
						t.Errorf("a damaged image was scanned:\n%s", out)
					}
					wantOwnWords(t, out, tc.want)
				})
			}
		}
	}
}

func wantOwnWords(t *testing.T, out []byte, want string) {
	t.Helper()
	if !bytes.Contains(out, []byte(want)) {
		t.Errorf("output lacks %q:\n%s", want, out)
	}
	for _, internal := range []string{"checksum", "mismatch", "hash", "block", "node", "0x"} {
		if bytes.Contains(bytes.ToLower(out), []byte(internal)) {
			t.Errorf("output has %q of a reader:\n%s", internal, out)
		}
	}
}
