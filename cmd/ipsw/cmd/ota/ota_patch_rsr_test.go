package ota

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/pkg/info"
	otapkg "github.com/blacktop/ipsw/pkg/ota"
	"github.com/blacktop/ipsw/pkg/ota/ridiff"
	"github.com/blacktop/ipsw/pkg/plist"
	"github.com/spf13/viper"
)

// TestRsrSystemCryptexREDefaultCoversArm64_32 pins the unfiltered RSR selector.
// `arm64e?` cannot match arm64_32, so an unfiltered patch would skip a watchOS
// system cryptex it was asked to handle.
func TestRsrSystemCryptexREDefaultCoversArm64_32(t *testing.T) {
	re := rsrSystemCryptexRE(nil)
	for _, name := range []string{
		"cryptex-system-arm64",
		"cryptex-system-arm64e",
		"cryptex-system-arm64_32",
		"cryptex-system-x86_64",
		"cryptex-system-x86_64h",
	} {
		if !re.MatchString(name) {
			t.Errorf("rsrSystemCryptexRE(nil) does not match %q", name)
		}
	}
	if re.MatchString("cryptex-app") {
		t.Error("rsrSystemCryptexRE(nil) unexpectedly matches cryptex-app")
	}
	if !rsrSystemCryptexRE([]string{"arm64_32"}).MatchString("cryptex-system-arm64_32") {
		t.Error("rsrSystemCryptexRE([arm64_32]) does not match its own arch")
	}
}

func TestRsrCryptexTypeNumberedArm64e(t *testing.T) {
	for _, variant := range []string{"arm64e_x1", "arm64e_x2", "arm64e_x12"} {
		for _, arches := range [][]string{nil, {variant}} {
			name := "AssetData/payloadv2/image_patches/" + otapkg.SystemCryptexBasename(variant)
			typ, arch := rsrCryptexType(name, rsrSystemCryptexRE(arches))
			if typ != "system" || arch != variant {
				t.Errorf("arches %v: type = %q, arch = %q", arches, typ, arch)
			}
		}
		base := otapkg.SystemCryptexBasename(variant)
		if typ, _ := rsrCryptexType(base, rsrSystemCryptexRE([]string{"arm64e"})); typ != "" {
			t.Error("arm64e selector also selected " + variant)
		}
	}
}

func rsrTestOTA(t *testing.T, members map[string]string) *otapkg.AA {
	t.Helper()
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	for name, content := range members {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	o, err := otapkg.NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// registerPatcher makes p the raw image patcher for the length of the test.
func registerPatcher(t *testing.T, p ridiff.Patcher) {
	t.Helper()
	ridiff.RegisterPatcher(p)
	t.Cleanup(func() { ridiff.RegisterPatcher(nil) })
}

// TestRsrDeltaBase pins how `ota patch rsr --dyld-arch arm64e_x1` finds the
// image the .x1 delta applies to when its base was not selected.
func TestRsrDeltaBase(t *testing.T) {
	const (
		base  = "AssetData/payloadv2/image_patches/cryptex-system-arm64e"
		delta = base + ".x1"
	)
	// No SystemOS/arm64e_x1 input exists: the delta must not look for one.
	in := t.TempDir()
	baseDMG := filepath.Join(in, "SystemOS", "arm64e", "base.dmg")
	if err := os.MkdirAll(filepath.Dir(baseDMG), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseDMG, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	deltaOnly := map[string]string{delta: "delta"}
	withBase := map[string]string{delta: "delta", base: "base"}

	for _, tt := range []struct {
		name     string
		members  map[string]string
		inFolder string
		patched  map[string]string
		want     string // the base image, when no patch is needed
		wantErr  string
	}{
		{
			name: "reuses base patched this run", members: deltaOnly,
			patched: map[string]string{"cryptex-system-arm64e": "/out/SystemOS/arm64e/x.dmg"},
			want:    "/out/SystemOS/arm64e/x.dmg",
		},
		{
			name: "missing base member", members: deltaOnly,
			wantErr: "which the OTA does not contain",
		},
		{
			name: "input folder patches base from its own input", members: withBase,
			inFolder: in,
			wantErr:  fmt.Sprintf("refused %q on %q (<nil>)", "base", baseDMG),
		},
		{
			name: "input folder without base input", members: withBase,
			inFolder: t.TempDir(),
			wantErr:  "failed to find input for base cryptex-system-arm64e",
		},
		{
			name: "patches unselected base", members: withBase,
			wantErr: `refused "base" on "" (<nil>)`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Refusing the patch shows which input the staged base member got.
			registerPatcher(t, func(input, patch, _ string, _ uint32) error {
				staged, err := os.ReadFile(patch)
				return fmt.Errorf("refused %q on %q (%v)", staged, input, err)
			})
			o := rsrTestOTA(t, tt.members)
			got, cleanup, err := rsrDeltaBase(o, delta, tt.inFolder, tt.patched, 0)
			checkError(t, err, tt.wantErr)
			if got != tt.want {
				t.Fatalf("rsrDeltaBase() = %q, want %q", got, tt.want)
			}
			if err == nil {
				cleanup()
			}
		})
	}
}

// checkError fails the test unless err contains want, or is nil when want is empty.
func checkError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err == nil {
		return
	}
	if want == "" || err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

func TestOTAPatchRSRCommand(t *testing.T) {
	cmd, _, err := OtaCmd.Find([]string{"patch", "rsr"})
	if err != nil || cmd != otaPatchRsrCmd {
		t.Fatalf("Find(patch rsr) = %v, %v", cmd, err)
	}
	for _, tt := range []struct {
		name    string
		flags   map[string]any
		args    []string
		wantErr string
	}{
		{name: "OTA", args: []string{"ota.zip"}},
		{name: "no OTA", wantErr: "accepts 1 arg(s), received 0"},
		{name: "two OTAs", args: []string{"a.zip", "b.zip"}, wantErr: "received 2"},
		{name: "cryptex", flags: map[string]any{"cryptex": "patch"}},
		{
			name: "cryptex with OTA", flags: map[string]any{"cryptex": "patch"},
			args: []string{"ota.zip"}, wantErr: "cannot use OTA path argument",
		},
		{
			name:    "cryptex with input",
			flags:   map[string]any{"cryptex": "patch", "input": "in"},
			wantErr: "--input cannot be used",
		},
		{
			name:    "cryptex with output",
			flags:   map[string]any{"cryptex": "patch", "output": "out"},
			wantErr: "--output cannot be used",
		},
		{
			name:    "cryptex with arch",
			flags:   map[string]any{"cryptex": "patch", "dyld-arch": []string{"arm64e"}},
			wantErr: "--dyld-arch cannot be used",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setRSRFlags(t, tt.flags)
			checkError(t, cmd.ValidateArgs(tt.args), tt.wantErr)
		})
	}
}

func setRSRFlags(t *testing.T, flags map[string]any) {
	t.Helper()
	for name, value := range flags {
		key := "ota.patch." + name
		old := viper.Get(key)
		viper.Set(key, value)
		t.Cleanup(func() { viper.Set(key, old) })
	}
}

func TestOTAPatchRSRRunsRegisteredPatcher(t *testing.T) {
	patch := filepath.Join(t.TempDir(), "cryptex-app")
	setRSRFlags(t, map[string]any{"cryptex": patch})
	var got []string
	registerPatcher(t, func(input, patch, output string, _ uint32) error {
		got = []string{input, patch, output}
		return nil
	})

	if err := otaPatchRsrCmd.RunE(otaPatchRsrCmd, nil); err != nil {
		t.Fatal(err)
	}
	if want := []string{"", patch, patch + ".dmg"}; !slices.Equal(got, want) {
		t.Fatalf("patcher got %q, want %q", got, want)
	}
}

func TestOTAPatchRSRRejectsUnknownArch(t *testing.T) {
	setRSRFlags(t, map[string]any{"dyld-arch": []string{"mips"}})
	err := otaPatchRsrCmd.RunE(otaPatchRsrCmd, []string{"ota.zip"})
	checkError(t, err, "invalid --dyld-arch: 'mips'")
}

// TestRsrPatcher pins where each cryptex of an OTA is written and that a
// delta is patched against the image written for its base.
func TestRsrPatcher(t *testing.T) {
	const dir = "AssetData/payloadv2/image_patches/"
	out := t.TempDir()
	manifest := map[string]plist.IdentityManifest{
		"Cryptex1,AppOS":    {Info: map[string]any{"Path": "app.dmg"}},
		"Cryptex1,SystemOS": {Info: map[string]any{"Path": "system.dmg"}},
	}
	p := &rsrPatcher{
		ota: rsrTestOTA(t, map[string]string{
			dir + "cryptex-app":              "app",
			dir + "cryptex-system-arm64e":    "base",
			dir + "cryptex-system-arm64e.x1": "delta",
		}),
		info: &info.Info{Plists: &plist.Plists{BuildManifest: &plist.BuildManifest{
			BuildIdentities: []plist.BuildIdentity{{Manifest: manifest}},
		}}},
		outFolder: out,
		patched:   map[string]string{},
	}
	inputs := map[string]string{}
	registerPatcher(t, func(input, _, output string, _ uint32) error {
		inputs[output] = input
		return nil
	})

	re := rsrSystemCryptexRE(nil)
	if err := errors.Join(
		p.patch(dir+"cryptex-app", re),
		p.patch(dir+"cryptex-system-arm64e", re),
		p.patch(dir+"cryptex-system-arm64e.x1", re),
		p.patch(dir+"unrelated", re),
	); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(out, "SystemOS", "arm64e", "system.dmg")
	want := map[string]string{
		filepath.Join(out, "AppOS", "app.dmg"): "",
		base:                                   "",
		filepath.Join(out, "SystemOS", "arm64e_x1", "system.dmg"): base,
	}
	if !maps.Equal(inputs, want) {
		t.Fatalf("patched %v, want %v", inputs, want)
	}
}
