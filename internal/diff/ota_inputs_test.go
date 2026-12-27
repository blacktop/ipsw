package diff

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	otapkg "github.com/blacktop/ipsw/pkg/ota"
	"github.com/blacktop/ipsw/pkg/ota/types"
	"github.com/blacktop/ipsw/pkg/plist"
)

func TestExtractOTASystemCryptexPreference(t *testing.T) {
	for _, tc := range []struct {
		name   string
		arches []string
		want   string
	}{
		{"generic arm64e first", []string{"arm64", "arm64e.x1", "arm64e"}, "arm64e"},
		{"generic before delta", []string{"arm64e.x2", "arm64e"}, "arm64e"},
		{"other architecture fallback", []string{"arm64"}, "arm64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			zw := zip.NewWriter(&data)
			for _, arch := range tc.arches {
				w, err := zw.Create("AssetData/payloadv2/cryptex-system-" + arch)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write([]byte("synthetic cryptex")); err != nil {
					t.Fatal(err)
				}
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			ota, err := otapkg.NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
			if err != nil {
				t.Fatal(err)
			}
			// Block all output files with directories. Extraction reports which
			// source it selected, before patching or mounting the synthetic data.
			output := t.TempDir()
			for _, arch := range tc.arches {
				if err := os.Mkdir(filepath.Join(output, "cryptex-system-"+arch+".dmg"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			_, err = extractOTASystemCryptex(&Context{IsMacOS: true, otaFile: ota}, output)
			if err == nil || !strings.Contains(err.Error(), "cryptex-system-"+tc.want+".dmg") {
				t.Fatalf("expected extraction of %s to reach blocked output, got %v", tc.want, err)
			}
		})
	}
}

func writeDiffTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
}

func TestUnsupportedFlagsForOTAMode(t *testing.T) {
	tests := []struct {
		name     string
		conf     Config
		expected []string
	}{
		{
			name:     "no flags",
			conf:     Config{},
			expected: nil,
		},
		{
			name: "now-supported flags not blocked",
			conf: Config{
				LaunchD:      true,
				Firmware:     true,
				Features:     true,
				Entitlements: true,
				Files:        true,
				Sandbox:      true,
				CStrings:     true,
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := unsupportedFlagsForOTAMode(&tt.conf)
			if len(got) != len(tt.expected) {
				t.Fatalf(
					"got %v, want %v", got, tt.expected,
				)
			}
			for i := range got {
				if got[i] != tt.expected[i] {
					t.Errorf(
						"got[%d] = %q, want %q",
						i, got[i], tt.expected[i],
					)
				}
			}
		})
	}
}

func TestUnsupportedFlagsForDirectoryMode(t *testing.T) {
	tests := []struct {
		name     string
		conf     Config
		expected []string
	}{
		{
			name:     "no flags",
			conf:     Config{},
			expected: nil,
		},
		{
			name:     "launchd blocked",
			conf:     Config{LaunchD: true},
			expected: []string{"--launchd"},
		},
		{
			name:     "sandbox blocked",
			conf:     Config{Sandbox: true},
			expected: []string{"--sandbox"},
		},
		{
			name: "supported flags not blocked",
			conf: Config{
				Files:        true,
				Features:     true,
				Entitlements: true,
			},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := unsupportedFlagsForDirectoryMode(&tt.conf)
			if len(got) != len(tt.expected) {
				t.Fatalf("got %v, want %v", got, tt.expected)
			}
			for i := range got {
				if got[i] != tt.expected[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], tt.expected[i])
				}
			}
		})
	}
}

func TestLaunchdConfigFromRootsPrefersSbinLaunchd(t *testing.T) {
	tmpDir := t.TempDir()
	sbinDir := filepath.Join(tmpDir, "sbin")
	if err := os.MkdirAll(sbinDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	launchdPath := filepath.Join(sbinDir, "launchd")
	if err := os.WriteFile(launchdPath, []byte("not-a-macho"), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	_, err := launchdConfigFromRoots([]string{tmpDir})
	if err == nil {
		t.Fatal("expected error for invalid launchd binary")
	}
	if !strings.Contains(err.Error(), launchdPath) && !strings.Contains(err.Error(), "launchd") {
		t.Fatalf("error = %q, want mention of launchd path", err)
	}
}

func TestOTALaunchdSearchRootsIncludesPayloadAndMounts(t *testing.T) {
	ctx := &Context{
		payloadRoot: "/tmp/payload",
		Mount: map[string]mount{
			"SystemOS": {MountPath: "/tmp/system"},
			"AppOS":    {MountPath: "/tmp/app"},
		},
	}

	got := otaLaunchdSearchRoots(ctx)
	want := []string{"/tmp/payload", "/tmp/app", "/tmp/system"}
	if len(got) != len(want) {
		t.Fatalf("roots = %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("roots[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestValidateOTAScope(t *testing.T) {
	tests := []struct {
		name    string
		info    *info.Info
		wantErr bool
		errMsg  string
	}{
		{
			name: "full OTA passes",
			info: &info.Info{
				Plists: &plist.Plists{
					OTAInfo: &plist.OTAInfo{
						MobileAssetProperties: types.Asset{},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "nil OTAInfo passes",
			info: &info.Info{
				Plists: &plist.Plists{},
			},
			wantErr: false,
		},
		{
			name: "partial OTA rejected",
			info: &info.Info{
				Plists: &plist.Plists{
					OTAInfo: &plist.OTAInfo{
						MobileAssetProperties: types.Asset{
							PrerequisiteBuild: "22A5282m",
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "partial/delta OTA detected",
		},
		{
			name: "RSR OTA rejected",
			info: &info.Info{
				Plists: &plist.Plists{
					OTAInfo: &plist.OTAInfo{
						MobileAssetProperties: types.Asset{
							SplatOnly: true,
						},
					},
				},
			},
			wantErr: true,
			errMsg:  "RSR",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateOTAScope(tt.info)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if tt.errMsg != "" {
					if !strings.Contains(
						err.Error(), tt.errMsg,
					) {
						t.Errorf(
							"error %q should contain %q",
							err.Error(), tt.errMsg,
						)
					}
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}

func TestConfigureOTAContextFallbackFolderIncludesProduct(t *testing.T) {
	tmpDir := t.TempDir()
	ctx := &Context{}
	inf := &info.Info{
		Plists: &plist.Plists{
			AssetDataInfo: &plist.AssetDataInfo{
				ProductVersion: "26.5",
				Build:          "23F5043k",
				ProductType:    "iPhone18,1",
			},
		},
	}

	if err := configureOTAContext(ctx, inf, tmpDir); err != nil {
		t.Fatal(err)
	}

	if ctx.InputMode != inputModeOTA {
		t.Fatalf("InputMode = %v, want %v", ctx.InputMode, inputModeOTA)
	}
	if ctx.Version != "26.5" {
		t.Fatalf("Version = %q, want %q", ctx.Version, "26.5")
	}
	if ctx.Build != "23F5043k" {
		t.Fatalf("Build = %q, want %q", ctx.Build, "23F5043k")
	}

	wantFolder := filepath.Join(tmpDir, "23F5043k__iPhone18,1")
	if ctx.Folder != wantFolder {
		t.Fatalf("Folder = %q, want %q", ctx.Folder, wantFolder)
	}
}

func TestConfigureOTAContextRejectsTraversal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		plists *plist.Plists
	}{
		{"manifest", &plist.Plists{BuildManifest: &plist.BuildManifest{
			ProductBuildVersion: "x/../../escaped", SupportedProductTypes: []string{"iPhone17,1"},
		}}},
		{"fallback", &plist.Plists{AssetDataInfo: &plist.AssetDataInfo{Build: "A", ProductType: "x/../../escaped"}}},
		{"nested mount path", &plist.Plists{AssetDataInfo: &plist.AssetDataInfo{Build: "A/cryptex-system-arm64e.dmg.mount/redirect"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &Context{}
			err := configureOTAContext(ctx, &info.Info{Plists: tc.plists}, t.TempDir())
			if err == nil || !strings.Contains(err.Error(), "unsafe output folder name") || ctx.Folder != "" {
				t.Fatalf("unsafe OTA folder = %q, error = %v", ctx.Folder, err)
			}
		})
	}
}

func TestIsMacOSOTAFallsBackToProductSystemName(t *testing.T) {
	tests := []struct {
		name string
		info *info.Info
		want bool
	}{
		{
			name: "macOS OTA without BuildManifest",
			info: &info.Info{
				Plists: &plist.Plists{
					OTAInfo: &plist.OTAInfo{
						MobileAssetProperties: types.Asset{
							ProductSystemName: "macOS",
						},
					},
				},
			},
			want: true,
		},
		{
			name: "non-macOS OTA without BuildManifest",
			info: &info.Info{
				Plists: &plist.Plists{
					OTAInfo: &plist.OTAInfo{
						MobileAssetProperties: types.Asset{
							ProductSystemName: "iOS",
						},
					},
				},
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isMacOSOTA(tt.info); got != tt.want {
				t.Fatalf("isMacOSOTA() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCollectFeatureFlagsFromMountsSkipsMissingMountDirs(t *testing.T) {
	tmpDir := t.TempDir()
	systemRoot := filepath.Join(tmpDir, "system")
	featureDir := filepath.Join(systemRoot, "System", "Library", "FeatureFlags", "Domain")
	if err := os.MkdirAll(featureDir, 0o755); err != nil {
		t.Fatalf("MkdirAll() error = %v", err)
	}

	featurePath := filepath.Join(featureDir, "SoftwareUpdate.plist")
	wantContent := "<plist>system</plist>"
	if err := os.WriteFile(featurePath, []byte(wantContent), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// Test the single-mount helper directly: a missing FeatureFlags dir
	// should be skipped without erroring, and a present one should be walked.
	out := make(map[string]string)
	if err := collectFeatureFlagsFromMount(filepath.Join(tmpDir, "app-missing"), "AppOS", out); err != nil {
		t.Fatalf("collectFeatureFlagsFromMount(missing) error = %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("missing-mount walk populated %v, want empty", out)
	}

	if err := collectFeatureFlagsFromMount(systemRoot, "SystemOS", out); err != nil {
		t.Fatalf("collectFeatureFlagsFromMount(present) error = %v", err)
	}

	got, ok := out[filepath.Join("Domain", "SoftwareUpdate.plist")]
	if !ok {
		t.Fatalf("expected extracted FeatureFlags entry, got map=%v", out)
	}
	if got != wantContent {
		t.Fatalf("FeatureFlags content = %q, want %q", got, wantContent)
	}
}

func TestWalkFolderFilesConfinesSymlinkDirsToRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeDiffTestFile(t, filepath.Join(root, "plain.txt"), "plain")
	writeDiffTestFile(t, filepath.Join(root, "real", "inside.txt"), "inside")
	writeDiffTestFile(t, filepath.Join(outside, "outside.txt"), "outside")

	if err := os.Symlink(outside, filepath.Join(root, "outside-link")); err != nil {
		t.Fatalf("symlink outside dir: %v", err)
	}
	if err := os.Symlink("/real", filepath.Join(root, "abs-real-link")); err != nil {
		t.Fatalf("symlink absolute in-root dir: %v", err)
	}

	var got []string
	if err := walkFolderFiles(root, func(relPath, _ string) error {
		got = append(got, filepath.ToSlash(relPath))
		return nil
	}); err != nil {
		t.Fatalf("walkFolderFiles() error = %v", err)
	}
	slices.Sort(got)
	want := []string{"plain.txt", "real/inside.txt"}
	if !slices.Equal(got, want) {
		t.Fatalf("walkFolderFiles() = %v, want %v", got, want)
	}
}

func TestOTAFirmwareMemberKeySourceQualifiesDuplicateBasenames(t *testing.T) {
	restore := search.FirmwareMemberKey(
		"AssetData/Firmware/image4/exclavecore_bundle.t8150.RELEASE.restore.im4p",
		"exclave_sharedcache",
	)
	release := search.FirmwareMemberKey(
		"AssetData/Firmware/image4/exclavecore_bundle.t8150.RELEASE.im4p",
		"exclave_sharedcache",
	)
	if restore == release {
		t.Fatalf("duplicate firmware basename keys collapsed: %q", restore)
	}
	if !strings.Contains(restore, "RELEASE.restore.im4p/exclave_sharedcache") {
		t.Fatalf("restore key %q does not retain containing member path", restore)
	}
}

func TestOTAFirmwareKeyMatchesIPSWLayout(t *testing.T) {
	for member, want := range map[string]string{
		"AssetData/boot/Firmware/agx/armfw_g99.im4p":         "Firmware/agx/armfw_g99.im4p/agx_fw",
		"AssetData/payload/replace/usr/all_flash/fake.im4p":  "AssetData/payload/replace/usr/all_flash/fake.im4p/agx_fw",
		"Firmware/AssetData/boot/Firmware/dcp/fake_dcp.im4p": "Firmware/AssetData/boot/Firmware/dcp/fake_dcp.im4p/agx_fw",
	} {
		if got := otaFirmwareKey(member, "agx_fw"); got != want {
			t.Errorf("otaFirmwareKey(%q) = %q, want %q", member, got, want)
		}
	}
}

func TestDetectInputMode(t *testing.T) {
	tmpDir := t.TempDir()

	// Create two temp directories.
	dir1 := filepath.Join(tmpDir, "dir1")
	dir2 := filepath.Join(tmpDir, "dir2")
	os.MkdirAll(dir1, 0o755)
	os.MkdirAll(dir2, 0o755)

	// Create two temp files (non-directories).
	file1 := filepath.Join(tmpDir, "file1.ipsw")
	file2 := filepath.Join(tmpDir, "file2.ipsw")
	os.WriteFile(file1, []byte("PK\x03\x04fake"), 0o644)
	os.WriteFile(file2, []byte("PK\x03\x04fake"), 0o644)

	tests := []struct {
		name     string
		old, new string
		wantMode inputMode
		wantErr  bool
	}{
		{
			name:     "both directories",
			old:      dir1,
			new:      dir2,
			wantMode: inputModeDirectory,
		},
		{
			name:     "both files (IPSW default)",
			old:      file1,
			new:      file2,
			wantMode: inputModeIPSW,
		},
		{
			name:    "mixed dir and file",
			old:     dir1,
			new:     file1,
			wantErr: true,
		},
		{
			name:    "nonexistent old",
			old:     filepath.Join(tmpDir, "nope"),
			new:     file1,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode, err := detectInputMode(tt.old, tt.new)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if mode != tt.wantMode {
				t.Errorf(
					"got mode %d, want %d",
					mode, tt.wantMode,
				)
			}
		})
	}
}

func TestTryOpenOTARejectsIPSW(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a minimal zip file pretending to be an IPSW.
	ipswPath := filepath.Join(tmpDir, "test.ipsw")
	os.WriteFile(ipswPath, []byte("PK\x03\x04fake"), 0o644)

	conf := &Config{}
	o, inf, err := tryOpenOTA(ipswPath, conf)
	if err != nil {
		t.Fatalf("expected nil error for .ipsw, got: %v", err)
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle for .ipsw file")
	}
}

func TestTryOpenOTARejectsDMG(t *testing.T) {
	tmpDir := t.TempDir()

	// Test .dmg extension.
	dmgPath := filepath.Join(tmpDir, "test.dmg")
	os.WriteFile(dmgPath, []byte("fake"), 0o644)

	conf := &Config{}
	o, inf, err := tryOpenOTA(dmgPath, conf)
	if err != nil {
		t.Fatalf("expected nil error for .dmg, got: %v", err)
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle for .dmg file")
	}

	// Test numeric DMG payload name.
	payloadPath := filepath.Join(
		tmpDir, "090-43228-337.dmg.aea",
	)
	os.WriteFile(payloadPath, []byte("fake"), 0o644)

	o, inf, err = tryOpenOTA(payloadPath, conf)
	if err != nil {
		t.Fatalf(
			"expected nil error for DMG payload, got: %v", err,
		)
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle for DMG payload name")
	}
}

func TestTryOpenOTANonexistentFile(t *testing.T) {
	conf := &Config{}
	o, inf, err := tryOpenOTA("/nonexistent/path.ota", conf)
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle for nonexistent file")
	}
}

func TestTryOpenOTAAEAMagicPropagatesError(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file with valid AEA magic but truncated/invalid
	// content. ota.Open should fail to decrypt, and since the
	// file has AEA magic, tryOpenOTA must propagate the error
	// rather than silently downgrading to "not an OTA".
	aeaPath := filepath.Join(tmpDir, "test.ota")
	// AEA1 magic: 0x41 0x45 0x41 0x31 (big-endian)
	aeaData := []byte{0x41, 0x45, 0x41, 0x31}
	// Pad with garbage to avoid trivial short-read rejections.
	aeaData = append(aeaData, make([]byte, 256)...)
	os.WriteFile(aeaPath, aeaData, 0o644)

	conf := &Config{}
	o, inf, err := tryOpenOTA(aeaPath, conf)
	if err == nil {
		// If handle was returned, close it to avoid leak.
		if o != nil {
			o.Close()
		}
		t.Fatal(
			"expected error for AEA file with invalid " +
				"content, got nil — decryption failure " +
				"should propagate, not be swallowed",
		)
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle on error")
	}
	// Verify error mentions the key flags.
	if !strings.Contains(err.Error(), "--key-db") &&
		!strings.Contains(err.Error(), "failed to open") {
		t.Errorf(
			"error should mention key flags or open failure, "+
				"got: %v", err,
		)
	}
}

func TestTryOpenOTAAAMagicPropagatesError(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file with valid YAA1 magic (little-endian:
	// 0x59 0x41 0x41 0x31) but invalid content.
	aaPath := filepath.Join(tmpDir, "test.ota")
	// YAA1 = 0x31414159 little-endian = bytes Y A A 1
	aaData := []byte{0x59, 0x41, 0x41, 0x31}
	aaData = append(aaData, make([]byte, 256)...)
	os.WriteFile(aaPath, aaData, 0o644)

	conf := &Config{}
	o, inf, err := tryOpenOTA(aaPath, conf)
	if err == nil {
		if o != nil {
			o.Close()
		}
		t.Fatal(
			"expected error for AA file with invalid " +
				"content, got nil — parse failure should " +
				"propagate for AA-magic files",
		)
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle on error")
	}
}

func TestTryOpenOTAZipNonOTASilentMiss(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a file with ZIP magic but obviously not a real
	// ZIP (let alone an OTA). For ZIP-magic files, tryOpenOTA
	// should downgrade to nil, nil, nil — not propagate.
	zipPath := filepath.Join(tmpDir, "test.zip")
	// ZIP magic: PK\x03\x04
	zipData := []byte{0x50, 0x4b, 0x03, 0x04}
	zipData = append(zipData, make([]byte, 256)...)
	os.WriteFile(zipPath, zipData, 0o644)

	conf := &Config{}
	o, inf, err := tryOpenOTA(zipPath, conf)
	if err != nil {
		t.Fatalf(
			"expected silent miss for non-OTA ZIP, got: %v",
			err,
		)
	}
	if o != nil || inf != nil {
		t.Fatal("expected nil handle for non-OTA ZIP")
	}
}

func TestLookupAEAKeyUsesArchiveStemFromDownloadedFilename(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "keys.json")
	data := `[{"filename":"e42aba0a3cb6684dc58eeef17d40bcdf987637c551987afd433ae1b31b1665f3.aea","key":"db-key"}]`
	if err := os.WriteFile(dbPath, []byte(data), 0o644); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	otaPath := filepath.Join(tmpDir, "iPhone18,1_23F5054h_e42aba0a3cb6684dc58eeef17d40bcdf987637c551987afd433ae1b31b1665f3.aea")
	key, err := lookupAEAKey(otaPath, dbPath)
	if err != nil {
		t.Fatalf("lookupAEAKey() error = %v", err)
	}
	if key != "db-key" {
		t.Fatalf("lookupAEAKey() = %q, want %q", key, "db-key")
	}
}

// otaWithKernelcaches builds a synthetic OTA whose BuildManifest lists one
// kernelcache per board, with a member for each under AssetData/boot/.
func otaWithKernelcaches(t *testing.T, boards map[string]string) (*otapkg.AA, *info.Info) {
	t.Helper()
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	manifest := &plist.BuildManifest{}
	for board, kernel := range boards {
		w, err := zw.Create("AssetData/boot/" + kernel)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("synthetic kernelcache")); err != nil {
			t.Fatal(err)
		}
		manifest.BuildIdentities = append(manifest.BuildIdentities, plist.BuildIdentity{
			ApProductType: "Mac" + board,
			Info:          plist.IdentityInfo{DeviceClass: board},
			Manifest:      map[string]plist.IdentityManifest{"KernelCache": {Info: map[string]any{"Path": kernel}}},
		})
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	ota, err := otapkg.NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return ota, &info.Info{Plists: &plist.Plists{BuildManifest: manifest}}
}

// TestSelectOTAKernelcachePairFollowsSelectedDevice pins the kernelcache pair
// to the device --device selects: without it the first shared board in sorted
// order is used, with it the manifest narrowed by ForDevice decides.
func TestSelectOTAKernelcachePairFollowsSelectedDevice(t *testing.T) {
	boards := map[string]string{"J132AP": "kernelcache.release.mac14j", "J474SAP": "kernelcache.release.mac17j"}
	oldOTA, oldInfo := otaWithKernelcaches(t, boards)
	newOTA, newInfo := otaWithKernelcaches(t, boards)
	oldCtx := &Context{otaFile: oldOTA, Info: oldInfo, IsMacOS: true}
	newCtx := &Context{otaFile: newOTA, Info: newInfo, IsMacOS: true}

	oldMember, newMember, err := selectOTAKernelcachePair(oldCtx, newCtx)
	if err != nil || filepath.Base(oldMember) != "kernelcache.release.mac14j" || oldMember != newMember {
		t.Fatalf("default pair = (%q, %q, %v), want the first board's kernelcache", oldMember, newMember, err)
	}

	for _, device := range []string{"MacJ474SAP", "j474sap"} {
		selOld, err := oldInfo.ForDevice(device)
		if err != nil {
			t.Fatal(err)
		}
		selNew, err := newInfo.ForDevice(device)
		if err != nil {
			t.Fatal(err)
		}
		oldMember, newMember, err = selectOTAKernelcachePair(
			&Context{otaFile: oldOTA, Info: selOld, IsMacOS: true},
			&Context{otaFile: newOTA, Info: selNew, IsMacOS: true})
		if err != nil || filepath.Base(oldMember) != "kernelcache.release.mac17j" || oldMember != newMember {
			t.Fatalf("--device %s pair = (%q, %q, %v), want that board's kernelcache", device, oldMember, newMember, err)
		}
	}

	if _, err := oldInfo.ForDevice("Mac99,9"); err == nil {
		t.Fatal("ForDevice accepted a device the manifest does not list")
	}
}

func TestOTASystemCryptexTags(t *testing.T) {
	identity := func(tag string) plist.BuildIdentity {
		entry := plist.IdentityManifest{Info: map[string]any{"Path": "000-00000-001.dmg.aea"}}
		if tag != "" {
			entry.Info["ImagePatchTag"] = tag
		}
		return plist.BuildIdentity{Manifest: map[string]plist.IdentityManifest{"Cryptex1,SystemOS": entry}}
	}
	recovery := plist.BuildIdentity{Manifest: map[string]plist.IdentityManifest{}}
	manifest := func(ids ...plist.BuildIdentity) *info.Info {
		return &info.Info{Plists: &plist.Plists{BuildManifest: &plist.BuildManifest{BuildIdentities: ids}}}
	}
	for _, tc := range []struct {
		name string
		inf  *info.Info
		want []string
	}{
		{name: "selected device names its variant",
			inf:  manifest(identity("cryptex-system-arm64e.x1"), recovery),
			want: []string{"cryptex-system-arm64e.x1"}},
		{name: "unselected devices disagree",
			inf: manifest(identity("cryptex-system-arm64e.x1"), identity("cryptex-system-arm64e"),
				identity("cryptex-system-arm64e")),
			want: []string{"cryptex-system-arm64e", "cryptex-system-arm64e.x1"}},
		{name: "manifest without patch tags", inf: manifest(identity(""), recovery)},
		{name: "no manifest", inf: &info.Info{}},
		{name: "no info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := otaSystemCryptexTags(tc.inf); !slices.Equal(got, tc.want) {
				t.Fatalf("tags = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestExtractOTAExclaveOS(t *testing.T) {
	exclaveManifest := func(path string) *info.Info {
		manifest := &plist.BuildManifest{BuildIdentities: []plist.BuildIdentity{{
			Manifest: map[string]plist.IdentityManifest{"Ap,ExclaveOS": {Info: map[string]any{"Path": path}}},
		}}}
		return &info.Info{Plists: &plist.Plists{BuildManifest: manifest}}
	}
	for _, tc := range []struct {
		name    string
		members []string
		content string
		inf     *info.Info
		want    string
	}{
		{name: "shipped whole under boot", members: []string{"AssetData/boot/000-00000-001.dmg"},
			inf: exclaveManifest("000-00000-001.dmg"), want: "000-00000-001.dmg"},
		{name: "encrypted image keeps its name", members: []string{"AssetData/boot/000-00000-002.dmg.aea"},
			content: "AEA1 synthetic", inf: exclaveManifest("000-00000-002.dmg.aea"), want: "000-00000-002.dmg.aea"},
		{name: "plain image named .aea loses the suffix", members: []string{"AssetData/boot/000-00000-003.dmg.aea"},
			inf: exclaveManifest("000-00000-003.dmg.aea"), want: "000-00000-003.dmg"},
		{name: "device without exclaves", members: []string{"AssetData/boot/000-00000-001.dmg"},
			inf: &info.Info{Plists: &plist.Plists{BuildManifest: &plist.BuildManifest{}}}},
		{name: "manifest names an image the OTA lacks", members: []string{"AssetData/boot/other.dmg"},
			inf: exclaveManifest("000-00000-001.dmg")},
		{name: "no manifest", members: []string{"AssetData/boot/000-00000-001.dmg"}, inf: &info.Info{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.content == "" {
				tc.content = "synthetic exclave image"
			}
			var data bytes.Buffer
			zw := zip.NewWriter(&data)
			for _, member := range tc.members {
				w, err := zw.Create(member)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write([]byte(tc.content)); err != nil {
					t.Fatal(err)
				}
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			ota, err := otapkg.NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
			if err != nil {
				t.Fatal(err)
			}
			outDir := t.TempDir()
			got, err := extractOTAExclaveOS(&Context{otaFile: ota, Info: tc.inf}, outDir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if got != "" {
					t.Fatalf("extracted %q, want no ExclaveOS image", got)
				}
				return
			}
			if got != filepath.Join(outDir, tc.want) {
				t.Fatalf("path = %q, want %q", got, filepath.Join(outDir, tc.want))
			}
			if content, err := os.ReadFile(got); err != nil || string(content) != tc.content {
				t.Fatalf("image content = %q, %v", content, err)
			}
		})
	}
}

func im4pFixture(t *testing.T, data []byte) []byte {
	t.Helper()
	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type: "test", Version: "synthetic", Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := payload.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func otaWithMembers(t *testing.T, members map[string][]byte) *Context {
	t.Helper()
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	for name, content := range members {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	ota, err := otapkg.NewOTA(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return &Context{otaFile: ota}
}
