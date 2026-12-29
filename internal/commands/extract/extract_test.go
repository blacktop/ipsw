package extract

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/download"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/bundle"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/img3"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/plist"
)

func TestDecryptPayloadWithKeysImg3(t *testing.T) {
	iv := bytes.Repeat([]byte{0x11}, aes.BlockSize)
	key := bytes.Repeat([]byte{0x22}, 32)
	plain := []byte("synthetic DeviceTree payload")
	stored := make([]byte, 32)
	copy(stored, plain)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(stored, stored)
	var image bytes.Buffer
	for _, value := range []any{
		img3.Header{Magic: [4]byte{'3', 'g', 'm', 'I'}, FullSize: 64, SizeNoPack: 44},
		img3.TagHeader{Magic: [4]byte{'A', 'T', 'A', 'D'}, TotalLength: 44, DataLength: uint32(len(plain))},
		stored,
	} {
		if err := binary.Write(&image, binary.LittleEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(t.TempDir(), "DeviceTree.synthetic.img3")
	if err := os.WriteFile(input, image.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	keys := download.WikiFWKeys{"DeviceTree": {
		Filename: []string{filepath.Base(input)}, Iv: []string{hex.EncodeToString(iv)}, Key: []string{hex.EncodeToString(key)},
	}}
	target := filepath.Join(t.TempDir(), "payload")
	if err := os.WriteFile(target, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if ok, err := DecryptPayloadWithKeys(input, link, keys); err != nil || !ok {
		t.Fatalf("decrypt through output symlink: %t, %v", ok, err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("symlink target = %q, %v", got, err)
	}
	if got, err := os.Readlink(link); err != nil || got != target {
		t.Fatalf("output symlink = %q, %v", got, err)
	}
	if st, err := os.Stat(target); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("output permissions changed: %v, %v", st, err)
	}
	output, err := decryptExtractedIM4P(input, keys)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypted payload = %q, %v; want %q", got, err, plain)
	}
	if _, err := os.Stat(input); !os.IsNotExist(err) {
		t.Fatalf("encrypted input remains: %v", err)
	}
}

func TestExtractFromDMGUsesLegacyKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.dmg")
	data := []byte("encrcdsa synthetic encrypted DMG")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	keys := download.WikiFWKeys{"RootFS": {Filename: []string{filepath.Base(path)}, Key: []string{"00"}}}
	_, err := extractFromDMG(path, path, t.TempDir(), dmgExtractOptions{pattern: regexp.MustCompile("test"), keys: keys})
	if err == nil || !strings.Contains(err.Error(), "invalid key length") {
		t.Fatalf("legacy decryption key was not consumed: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("failed decryption changed the source: %v", err)
	}
}

func TestExtractFromDMGValidKeyKeepsSource(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	filesystem := make([]byte, 1024)
	copy(filesystem, "synthetic filesystem")
	plain := testutil.UDIFImage(t, filesystem)
	path := filepath.Join(t.TempDir(), "058-12345-678.dmg")
	key := testutil.WriteEncryptedDMG(t, path, plain)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	keys := download.WikiFWKeys{"RootFS": {Filename: []string{filepath.Base(path)}, Key: []string{key}}}
	for _, input := range []string{path, path + ".aea"} {
		_, err = extractFromDMG(path, input, t.TempDir(), dmgExtractOptions{pattern: regexp.MustCompile("test"), keys: keys})
		if err == nil || strings.Contains(err.Error(), "failed to decrypt") {
			t.Fatalf("%s: expected the plaintext to fail at mount, got %v", input, err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
			t.Fatalf("%s: valid-key decryption replaced the caller's DMG: %v", input, err)
		}
		leftovers, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw-decrypted-*.dmg"))
		if err != nil || len(leftovers) != 0 {
			t.Fatalf("%s: decrypted copy was not removed: %v %v", input, leftovers, err)
		}
	}
}

func TestCleanupDMGFileHonorsLateRetention(t *testing.T) {
	for _, retain := range []bool{false, true} {
		t.Run(map[bool]string{false: "detached", true: "still mounted"}[retain], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "decrypted.dmg")
			if err := os.WriteFile(path, []byte("backing image"), 0o600); err != nil {
				t.Fatal(err)
			}
			func() {
				skipCleanup := false
				defer cleanupDMGFile(path, &skipCleanup)
				defer func() { skipCleanup = retain }()
			}()
			got, err := os.ReadFile(path)
			if retain {
				if err != nil || string(got) != "backing image" {
					t.Fatalf("retained backing image = %q, %v", got, err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("detached backing image remains: %v", err)
			}
		})
	}
}

// systemFileHelpers are the functions that read one file of the filesystem DMG.
var systemFileHelpers = map[string]func(*Config) (string, error){
	"launchd": LaunchdConfig,
	"system version": func(c *Config) (string, error) {
		version, err := SystemVersion(c)
		if err != nil {
			return "", err
		}
		return version.ProductBuildVersion, nil
	},
}

// wantUnchanged checks at the end of the test that a file still has its bytes.
func wantUnchanged(t *testing.T, path string) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
			t.Errorf("%s changed: %v", path, err)
		}
	})
}

func TestSystemFileHelpersUseConfiguredKeys(t *testing.T) {
	const image = "synthetic.dmg"
	testutil.SetTempDir(t, t.TempDir())
	ipsw := testutil.WriteIPSW(t, map[string]testutil.IPSWMember{
		image: {Data: []byte("encrcdsa synthetic encrypted DMG"), Deflate: true},
	}, map[string]string{"OS": image})
	keys := download.WikiFWKeys{"RootFS": {Filename: []string{image}, Key: []string{"00"}}}
	metadata := map[string]*info.Info{
		"build manifest": nil,
		// Pre-BuildManifest IPSWs only name the filesystem in Restore.plist.
		"restore plist": {Plists: &plist.Plists{Restore: &plist.Restore{
			SystemRestoreImages: map[string]string{"User": image},
		}}},
	}
	for helper, run := range systemFileHelpers {
		for name, meta := range metadata {
			t.Run(helper+"/"+name, func(t *testing.T) {
				wantUnchanged(t, ipsw)
				c := &Config{IPSW: ipsw, Lookup: true, FirmwareKeys: keys, info: meta}
				if _, err := run(c); err == nil || !strings.Contains(err.Error(), "invalid key length") {
					t.Fatalf("configured key did not reach DMG decryption: %v", err)
				}
				if _, err := run(&Config{IPSW: ipsw, info: meta}); !errors.Is(err, explore.ErrEncryptedImage) {
					t.Fatalf("without a key: %v", err)
				}
				testutil.WantNoTempFiles(t)
			})
		}
	}
}

// TestSystemFileHelpersInPlace reads both files without a mount, and nothing
// else that has a similar path.
func TestSystemFileHelpersInPlace(t *testing.T) {
	registerTestImage(t, nil)
	testutil.SetTempDir(t, t.TempDir())
	const version = "System/Library/CoreServices/SystemVersion.plist"
	plistFor := func(build string) string {
		return `<plist version="1.0"><dict><key>ProductBuildVersion</key><string>` + build +
			"</string></dict></plist>"
	}
	sound := testutil.APFSImage(t, map[string]string{
		"sbin/launchd": string(testutil.MachoData(t, testutil.MachoArch{
			CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E,
		})),
		version:                        plistFor("99A1"),
		"System/iOSSupport/" + version: plistFor("99B2"), "usr/sbin/launchd": "",
	})
	damaged := bytes.Clone(sound)
	damaged[100] ^= 1
	empty := testutil.APFSImage(t, map[string]string{"x": ""})
	const absent, broken = "does not exist", "may be damaged"
	for _, tc := range []struct {
		helper, name string
		image        []byte
		want, fail   string
	}{
		{"system version", "sound", sound, "99A1", ""},
		{"system version", "empty", empty, "", absent},
		{"system version", "damaged", damaged, "", broken},
		{"launchd", "sound", sound, "", "launchd has no __TEXT.__config section"},
		{"launchd", "empty", empty, "", absent},
		{"launchd", "damaged", damaged, "", broken},
	} {
		t.Run(tc.helper+"/"+tc.name, func(t *testing.T) {
			ipsw := testutil.WriteIPSW(t, map[string]testutil.IPSWMember{
				"os.dmg": {Data: tc.image, Deflate: true},
			}, map[string]string{"OS": "os.dmg"})
			got, err := systemFileHelpers[tc.helper](&Config{IPSW: ipsw})
			if got != tc.want || !strings.Contains(fmt.Sprint(err), cmp.Or(tc.fail, "<nil>")) {
				t.Errorf("%q, %v, want %q, %q", got, err, tc.want, tc.fail)
			}
			testutil.WantNoTempFiles(t)
		})
	}
}

func TestLeavesImage(t *testing.T) {
	for target, want := range map[string]bool{
		"tool": false, "../lib/tool": false, "../../tool": true, "/usr/lib": true, "/": true, "": false,
	} {
		if got := leavesImage("bin/alias", target); got != want {
			t.Errorf("link to %q leaves the image: %t, want %t", target, got, want)
		}
	}
}

func TestFirmwareTypeRestoreOnly(t *testing.T) {
	c := &Config{IPSW: "synthetic.ipsw", info: &info.Info{Plists: &plist.Plists{
		Type: "IPSW", Restore: &plist.Restore{SystemRestoreImages: map[string]string{"User": "root.dmg"}},
	}}}
	if got, err := FirmwareType(c); err != nil || got != "IPSW" {
		t.Fatalf("Restore.plist-only precheck = %q, %v", got, err)
	}
}

func TestRemoteKeybagsStoredPayloadUsesSmallRanges(t *testing.T) {
	key := bytes.Repeat([]byte{0x22}, 32)
	keybag, err := asn1.Marshal([]img4.Keybag{{Type: img4.PRODUCTION, IV: bytes.Repeat([]byte{0x11}, 16), Key: key}})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := asn1.Marshal(img4.IM4P{
		Tag: "IM4P", Type: "test", Version: "synthetic", Data: bytes.Repeat([]byte{0x55}, 2<<20), Keybag: keybag,
	})
	if err != nil {
		t.Fatal(err)
	}
	c, transferred := exclaveTestSource(t, exclaveTestArchive(t, payload), true)
	defer c.Close()
	c.Pattern = `exclavecore_bundle\.runtime\.im4p$`
	c.JSON = true
	out, err := Keybags(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, hex.EncodeToString(key)) {
		t.Fatalf("keybag missing from output: %s", out)
	}
	if got := transferred.Load(); got >= 512<<10 {
		t.Fatalf("metadata lookup read %d bytes for a 2 MiB stored payload", got)
	}
}

func TestSearchHonorsTemporaryDirectory(t *testing.T) {
	data := exclaveTestArchive(t, []byte("synthetic firmware"))
	for _, remote := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "remote"}[remote], func(t *testing.T) {
			c, _ := exclaveTestSource(t, data, remote)
			defer c.Close()
			c.Pattern = `exclavecore_bundle\.runtime\.im4p$`
			c.Output = filepath.Join(t.TempDir(), "output")
			staging := t.TempDir()
			out, err := Search(c, staging)
			if err != nil {
				t.Fatal(err)
			}
			want := filepath.Join(staging, "Firmware/exclavecore_bundle.runtime.im4p")
			if len(out) != 1 || out[0] != want {
				t.Fatalf("artifacts = %v, want [%s]", out, want)
			}
			if _, err := os.Stat(c.Output); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("output directory created: %v", err)
			}
		})
	}
}

func TestExclaveSelectsBeforeExtractingAndCleansInfoStaging(t *testing.T) {
	config, err := asn1.Marshal(bundle.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var bund bytes.Buffer
	for _, header := range []any{
		bundle.Header{Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 3},
		bundle.Type3{FooterOffset: uint64(len(config)), FooterSz: uint64(len(config))},
	} {
		if err := binary.Write(&bund, binary.LittleEndian, header); err != nil {
			t.Fatal(err)
		}
	}
	bund.Write(config)
	valid, err := asn1.Marshal(img4.IM4P{Tag: "IM4P", Type: "excl", Version: "synthetic", Data: bund.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	for _, remote := range []bool{false, true} {
		for _, malformed := range []bool{false, true} {
			name := map[bool]string{false: "local", true: "remote"}[remote] + map[bool]string{false: "/valid", true: "/malformed"}[malformed]
			t.Run(name, func(t *testing.T) {
				payload := valid
				if malformed {
					payload = []byte("invalid payload")
				}
				archive := exclaveTestArchive(t, payload)
				c, transferred := exclaveTestSource(t, archive, remote)
				defer c.Close()
				staging := t.TempDir()
				t.Setenv("TMPDIR", staging)
				c.Output = filepath.Join(t.TempDir(), "output")
				c.Info = true
				_, err := Exclave(c)
				if (err != nil) != malformed {
					t.Fatalf("error = %v, malformed = %v", err, malformed)
				}
				if _, err := os.Stat(c.Output); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("output directory created: %v", err)
				}
				entries, err := os.ReadDir(staging)
				if err != nil || len(entries) != 0 {
					t.Fatalf("temporary files remain: %v, %v", entries, err)
				}
				if remote && transferred.Load() >= int64(len(archive)/2) {
					t.Fatalf("read %d of %d archive bytes; restore bundle should be skipped", transferred.Load(), len(archive))
				}
			})
		}
	}
}

func TestSelectExclaveBundlesDefault(t *testing.T) {
	files := []*zip.File{
		{Name: "Firmware/exclavecore_bundle.restore.im4p"},
		{Name: "Firmware/exclavecore_bundle.runtime.im4p"},
		{Name: "Firmware/other.im4p"},
	}
	got, err := selectExclaveBundles(files, false)
	if err != nil || !reflect.DeepEqual(got, []string{files[1].Name}) {
		t.Fatalf("selection = %v, %v", got, err)
	}
	if _, err := selectExclaveBundles(files[:1], false); err == nil || !strings.Contains(err.Error(), "all 1 matches are restore") {
		t.Fatalf("restore-only selection error = %v", err)
	}
	if _, err := selectExclaveBundles(files[2:], false); err == nil || !strings.Contains(err.Error(), "no Exclave bundles found") {
		t.Fatalf("no-match selection error = %v", err)
	}
}

func TestExclaveRetainsSavedBundleOnCoreFailure(t *testing.T) {
	data := []byte("synthetic invalid bundle")
	payload, err := asn1.Marshal(img4.IM4P{Tag: "IM4P", Type: "excl", Version: "synthetic", Data: data})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := exclaveTestSource(t, exclaveTestArchive(t, payload), false)
	defer c.Close()
	c.Output = t.TempDir()
	out, err := Exclave(c)
	if err == nil || !strings.Contains(err.Error(), "failed to extract files from exclave bundle") {
		t.Fatalf("expected core extraction failure, got %v", err)
	}
	want := filepath.Join(c.Output, "exclavecore_bundle.runtime")
	if len(out) != 1 || out[0] != want {
		t.Fatalf("completed bundle omitted: paths = %v, want [%s]", out, want)
	}
	saved, err := os.ReadFile(want)
	if err != nil || !bytes.Equal(saved, data) {
		t.Fatalf("reported bundle is not complete: bytes = %q, error = %v", saved, err)
	}
}

func syntheticType3ExclaveBundle(t *testing.T, code string) []byte {
	t.Helper()
	const hdrOff, secOff = 0x100, 0x200
	seg := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 72, Offset: 32 + 72}
	copy(seg.Name[:], "__TEXT")
	var macho bytes.Buffer
	for _, v := range []any{
		[]uint32{uint32(types.Magic64), uint32(types.CPUArm64), 0, 2, 1, 72, 0, 0}, seg,
	} {
		if err := binary.Write(&macho, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	raw := func(b []byte) asn1.RawValue {
		return asn1.RawValue{Tag: asn1.TagOctetString, Bytes: b}
	}
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	var comp bundle.Compartment
	for _, md := range []struct {
		k string
		v []byte
	}{
		{"__COMPONENTNAME", []byte("kernel")},
		{"__COMPONENTTYPE", []byte("SYSTEM")},
		{"__MACHO__TEXTOFF", u32(secOff)},
		{"__MACHO__TEXTSZ", u32(uint32(len(code)))},
	} {
		comp.Metadata = append(comp.Metadata, struct {
			Raw        asn1.RawContent
			Key, Value asn1.RawValue
		}{Key: raw([]byte(md.k)), Value: raw(md.v)})
	}
	cfg, err := asn1.Marshal(bundle.Config{
		Assets: []bundle.Asset{
			{Name: raw([]byte("header")), Type: 1, Offset: hdrOff, Size: macho.Len()},
		},
		Compartments: []bundle.Compartment{comp},
	})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, secOff+len(code)+len(cfg))
	var head bytes.Buffer
	for _, v := range []any{
		bundle.Header{Magic: [4]byte{'D', 'N', 'U', 'B'}, Type: 3},
		bundle.Type3{FooterOffset: uint64(len(cfg)), FooterSz: uint64(len(cfg))},
	} {
		if err := binary.Write(&head, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	copy(buf, head.Bytes())
	copy(buf[hdrOff:], macho.Bytes())
	copy(buf[secOff:], code)
	copy(buf[secOff+len(code):], cfg)
	return buf
}

func TestExclaveExtractsMultipleBundlesIntoSubdirs(t *testing.T) {
	wrapIM4P := func(data []byte) []byte {
		payload, err := asn1.Marshal(img4.IM4P{Tag: "IM4P", Type: "excl", Data: data})
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}

	bundA := syntheticType3ExclaveBundle(t, "kernA")
	bundB := syntheticType3ExclaveBundle(t, "kernB")
	archive := zipArchive(t, append(exclaveTestPlists(),
		zipEntry{"Firmware/exclavecore_bundle.a.im4p", wrapIM4P(bundA)},
		zipEntry{"Firmware/exclavecore_bundle.b.im4p", wrapIM4P(bundB)},
	))
	c, _ := exclaveTestSource(t, archive, false)
	defer c.Close()
	c.Output = t.TempDir()

	out, err := Exclave(c)
	if err != nil {
		t.Fatalf("Exclave() error = %v", err)
	}
	wantPaths := []string{
		filepath.Join(c.Output, "exclavecore_bundle.a", "exclavecore_bundle.a"),
		filepath.Join(c.Output, "exclavecore_bundle.a", "SYSTEM", "kernel"),
		filepath.Join(c.Output, "exclavecore_bundle.b", "exclavecore_bundle.b"),
		filepath.Join(c.Output, "exclavecore_bundle.b", "SYSTEM", "kernel"),
	}
	if !reflect.DeepEqual(out, wantPaths) {
		t.Fatalf("Exclave() paths = %v, want %v", out, wantPaths)
	}
	for _, tc := range []struct {
		dir, code string
		bundle    []byte
	}{
		{"exclavecore_bundle.a", "kernA", bundA},
		{"exclavecore_bundle.b", "kernB", bundB},
	} {
		saved, err := os.ReadFile(filepath.Join(c.Output, tc.dir, tc.dir))
		if err != nil || !bytes.Equal(saved, tc.bundle) {
			t.Errorf("%s bundle mismatch: len=%d, err=%v", tc.dir, len(saved), err)
		}
		core, err := os.ReadFile(filepath.Join(c.Output, tc.dir, "SYSTEM", "kernel"))
		if err != nil || !bytes.HasSuffix(core, []byte(tc.code)) {
			t.Errorf("%s core = %q, %v; want suffix %q", tc.dir, core, err, tc.code)
		}
	}
}

func TestExclaveRejectsBundleSymlinkEscape(t *testing.T) {
	payload, err := asn1.Marshal(img4.IM4P{Tag: "IM4P", Type: "excl", Data: []byte("new")})
	if err != nil {
		t.Fatal(err)
	}
	bundles := []zipEntry{
		{"Firmware/exclavecore_bundle.a.im4p", payload},
		{"Firmware/exclavecore_bundle.b.im4p", payload},
	}
	const name = "exclavecore_bundle.a" // the file of a single bundle, the folder of one of many
	for _, tt := range []struct {
		name, target string
		bundles      []zipEntry
	}{{"file", name, bundles[:1]}, {"folder", ".", bundles}} {
		t.Run(tt.name, func(t *testing.T) {
			outside := t.TempDir()
			victim := filepath.Join(outside, name)
			if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			c, _ := exclaveTestSource(t, zipArchive(t, append(exclaveTestPlists(), tt.bundles...)), false)
			defer c.Close()
			c.Output = t.TempDir()
			link := filepath.Join(c.Output, name)
			if err := os.Symlink(filepath.Join(outside, tt.target), link); err != nil {
				t.Fatal(err)
			}
			out, err := Exclave(c)
			if err == nil || !strings.Contains(err.Error(), link) || len(out) != 0 {
				t.Errorf("Exclave = %v, %v; want only an error that names %s", out, err, link)
			}
			if got, err := os.ReadFile(victim); err != nil || string(got) != "keep" {
				t.Errorf("file outside the output folder = %q, %v", got, err)
			}
		})
	}
}

type zipEntry struct {
	name string
	data []byte
}

// zipArchive stores entries uncompressed, in order, and returns the archive bytes.
func zipArchive(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, entry := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func exclaveTestArchive(t *testing.T, runtime []byte) []byte {
	t.Helper()
	return zipArchive(t, append(exclaveTestPlists(), []zipEntry{
		{"Firmware/exclavecore_bundle.runtime.im4p", runtime},
		// A large STORE member makes unintended restore downloads measurable.
		{"Firmware/exclavecore_bundle.restore.im4p", bytes.Repeat([]byte("restore"), 1<<20)},
	}...))
}

// exclaveTestPlists are the archive entries that Exclave needs to read the version.
func exclaveTestPlists() []zipEntry {
	return []zipEntry{
		{"BuildManifest.plist", []byte(`<plist version="1.0"><dict><key>ProductVersion</key><string>99.0</string><key>ProductBuildVersion</key><string>99A1</string><key>SupportedProductTypes</key><array><string>iPhone99,1</string></array></dict></plist>`)},
		{"Restore.plist", []byte(`<plist version="1.0"><dict><key>SupportedProductTypes</key><array><string>iPhone99,1</string></array></dict></plist>`)},
	}
}

type countingZipResponse struct {
	http.ResponseWriter
	count *atomic.Int64
}

func (w countingZipResponse) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.count.Add(int64(n))
	return n, err
}

func exclaveTestSource(t *testing.T, data []byte, remote bool) (*Config, *atomic.Int64) {
	t.Helper()
	transferred := new(atomic.Int64)
	if remote {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"synthetic-exclave"`)
			http.ServeContent(countingZipResponse{w, transferred}, r, "synthetic.ipsw", time.Time{}, bytes.NewReader(data))
		}))
		t.Cleanup(server.Close)
		return &Config{URL: server.URL + "/synthetic.ipsw"}, transferred
	}
	path := filepath.Join(t.TempDir(), "synthetic.ipsw")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return &Config{IPSW: path}, transferred
}

func TestFirmwareKeyForFileMatchesNormalizedSuffix(t *testing.T) {
	keys := download.WikiFWKeys{
		"kernel": {
			Filename: []string{"kernelcache release n66"},
			Iv:       []string{"00112233445566778899aabbccddeeff"},
			Key:      []string{"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"},
		},
	}

	iv, key, ok, err := firmwareKeyForFile(keys, "/tmp/out/kernelcache_release_n66")
	if err != nil {
		t.Fatalf("firmwareKeyForFile returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected matching key")
	}
	if got, want := len(iv), aes.BlockSize; got != want {
		t.Fatalf("iv length = %d, want %d", got, want)
	}
	if got, want := len(key), 32; got != want {
		t.Fatalf("key length = %d, want %d", got, want)
	}
}

func TestFirmwareKeyForFileUsesMatchingFilenameIndex(t *testing.T) {
	kbag := append(bytes.Repeat([]byte{0x11}, aes.BlockSize), bytes.Repeat([]byte{0x22}, 32)...)
	keys := download.WikiFWKeys{
		"kernel": {
			Filename: []string{"DeviceTree.n66ap.im4p", "kernelcache.release.n66"},
			Iv:       []string{"Unknown"},
			Key:      []string{"Unknown"},
			Kbag:     []string{"Unknown", "111111111111111111111111111111112222222222222222222222222222222222222222222222222222222222222222"},
		},
	}

	iv, key, ok, err := firmwareKeyForFile(keys, "kernelcache.release.n66")
	if err != nil {
		t.Fatalf("firmwareKeyForFile returned error: %v", err)
	}
	if !ok {
		t.Fatal("expected matching kbag")
	}
	if !bytes.Equal(iv, kbag[:aes.BlockSize]) {
		t.Fatalf("iv = %x, want %x", iv, kbag[:aes.BlockSize])
	}
	if !bytes.Equal(key, kbag[aes.BlockSize:]) {
		t.Fatalf("key = %x, want %x", key, kbag[aes.BlockSize:])
	}
}

func TestFirmwareKeyForFileIgnoresUnknownMaterial(t *testing.T) {
	keys := download.WikiFWKeys{
		"kernel": {
			Filename: []string{"kernelcache.release.n66"},
			Iv:       []string{"Unknown"},
			Key:      []string{"Unknown"},
		},
	}

	_, _, ok, err := firmwareKeyForFile(keys, "kernelcache.release.n66")
	if err != nil {
		t.Fatalf("firmwareKeyForFile returned error: %v", err)
	}
	if ok {
		t.Fatal("unexpected matching key")
	}
}

func TestRemoteKernelcacheWithKeysDecryptsSelectedMember(t *testing.T) {
	plaintext := append([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}, bytes.Repeat([]byte("kernel-data"), 128)...)
	iv := bytes.Repeat([]byte{0x11}, aes.BlockSize)
	key := bytes.Repeat([]byte{0x22}, 32)
	payloadData := makeEncryptedKernelPayload(t, plaintext, iv, key)

	zr := newKernelZipReader(t, payloadData, "kernelcache.release.n66")
	inf := testKernelInfo("kernelcache.release.n66")
	keys := download.WikiFWKeys{
		"kernel": {
			Filename: []string{"kernelcache.release.n66"},
			Iv:       []string{"11111111111111111111111111111111"},
			Key:      []string{"2222222222222222222222222222222222222222222222222222222222222222"},
		},
	}

	outDir := t.TempDir()
	out, err := remoteKernelcacheWithKeys(inf, zr, outDir, "iPhone8,2", keys, false)
	if err != nil {
		t.Fatalf("remoteKernelcacheWithKeys() error = %v", err)
	}
	if got, want := len(out), 1; got != want {
		t.Fatalf("output count = %d, want %d: %#v", got, want, out)
	}
	var outPath string
	for path := range out {
		outPath = path
	}
	if filepath.Dir(outPath) != outDir {
		t.Fatalf("output dir = %q, want %q", filepath.Dir(outPath), outDir)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted kernelcache mismatch: got %d bytes with prefix %x, want %d bytes with prefix %x",
			len(got), got[:8], len(plaintext), plaintext[:8])
	}
}

func TestRemoteKernelcacheWithKeysPreflightsAllSelectedMembers(t *testing.T) {
	plaintext := append([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}, bytes.Repeat([]byte("kernel-data"), 128)...)
	iv := bytes.Repeat([]byte{0x11}, aes.BlockSize)
	key := bytes.Repeat([]byte{0x22}, 32)
	payloadData := makeEncryptedKernelPayload(t, plaintext, iv, key)

	zr := newKernelZipReader(t, payloadData, "kernelcache.release.n66", "kernelcache.release.n66m")
	inf := testKernelInfo("kernelcache.release.n66", "kernelcache.release.n66m")
	keys := download.WikiFWKeys{
		"kernel": {
			Filename: []string{"kernelcache.release.n66"},
			Iv:       []string{"11111111111111111111111111111111"},
			Key:      []string{"2222222222222222222222222222222222222222222222222222222222222222"},
		},
	}

	outDir := t.TempDir()
	_, err := remoteKernelcacheWithKeys(inf, zr, outDir, "iPhone8,2", keys, false)
	if !errors.Is(err, ErrNoDecryptionKey) {
		t.Fatalf("remoteKernelcacheWithKeys() error = %v, want %v", err, ErrNoDecryptionKey)
	}
	if _, err := os.Stat(filepath.Join(outDir, "kernelcache.release.n66")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no partial output, stat error = %v", err)
	}
}

func TestRemoteKernelcacheWithKeysPassesThroughUnencrypted(t *testing.T) {
	plaintext := append([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01}, bytes.Repeat([]byte("kernel-data"), 128)...)
	payloadData := makeUnencryptedKernelPayload(t, plaintext)

	zr := newKernelZipReader(t, payloadData, "kernelcache.release.n66")
	inf := testKernelInfo("kernelcache.release.n66")
	// Keys map is non-empty (so the keyed path runs) but contains no entry for this kernelcache.
	keys := download.WikiFWKeys{
		"unrelated": {
			Filename: []string{"DeviceTree.n66ap.im4p"},
			Iv:       []string{"11111111111111111111111111111111"},
			Key:      []string{"2222222222222222222222222222222222222222222222222222222222222222"},
		},
	}

	outDir := t.TempDir()
	out, err := remoteKernelcacheWithKeys(inf, zr, outDir, "iPhone8,2", keys, false)
	if err != nil {
		t.Fatalf("remoteKernelcacheWithKeys() error = %v", err)
	}
	if got, want := len(out), 1; got != want {
		t.Fatalf("output count = %d, want %d: %#v", got, want, out)
	}
	var outPath string
	for path := range out {
		outPath = path
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("kernelcache mismatch: got %d bytes with prefix %x, want %d bytes with prefix %x",
			len(got), got[:8], len(plaintext), plaintext[:8])
	}
}

func TestRemoteZipReaderCacheResetsWhenURLChanges(t *testing.T) {
	first := newRemoteZipServer(t, "first.txt")
	second := newRemoteZipServer(t, "second.txt")

	c := &Config{URL: first.URL}
	zr, err := c.remoteZipReader(download.DefaultRemoteZipBlockSize)
	if err != nil {
		t.Fatalf("remoteZipReader(first) error = %v", err)
	}
	if got, want := zr.File[0].Name, "first.txt"; got != want {
		t.Fatalf("first reader member = %q, want %q", got, want)
	}

	c.URL = second.URL
	zr, err = c.remoteZipReader(download.DefaultRemoteZipBlockSize)
	if err != nil {
		t.Fatalf("remoteZipReader(second) error = %v", err)
	}
	if got, want := zr.File[0].Name, "second.txt"; got != want {
		t.Fatalf("second reader member = %q, want %q", got, want)
	}
}

func newRemoteZipServer(t *testing.T, name string) *httptest.Server {
	t.Helper()

	var zipData bytes.Buffer
	zw := zip.NewWriter(&zipData)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatalf("Create(%s) error = %v", name, err)
	}
	if _, err := w.Write([]byte(name)); err != nil {
		t.Fatalf("Write(%s) error = %v", name, err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	data := append([]byte(nil), zipData.Bytes()...)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+name+`"`)
		http.ServeContent(w, r, "payload.zip", time.Unix(0, 0), bytes.NewReader(data))
	}))
	t.Cleanup(server.Close)
	return server
}

func newKernelZipReader(t *testing.T, payloadData []byte, names ...string) *zip.Reader {
	t.Helper()

	var zipData bytes.Buffer
	zw := zip.NewWriter(&zipData)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("Create(%s) error = %v", name, err)
		}
		if _, err := w.Write(payloadData); err != nil {
			t.Fatalf("Write(%s) error = %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipData.Bytes()), int64(zipData.Len()))
	if err != nil {
		t.Fatalf("NewReader() error = %v", err)
	}
	return zr
}

func makeEncryptedKernelPayload(t *testing.T, plaintext, iv, key []byte) []byte {
	t.Helper()

	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type:        img4.IM4P_KERNELCACHE,
		Version:     "KernelCacheBuilder-test",
		Data:        plaintext,
		Compression: "lzss",
		Keybags: []img4.Keybag{
			{
				Type: img4.PRODUCTION,
				IV:   iv,
				Key:  key,
			},
		},
	})
	if err != nil {
		t.Fatalf("CreatePayload() error = %v", err)
	}
	if rem := len(payload.Data) % aes.BlockSize; rem != 0 {
		payload.Data = append(payload.Data, bytes.Repeat([]byte{0}, aes.BlockSize-rem)...)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher() error = %v", err)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(payload.Data, payload.Data)

	data, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	return data
}

func makeUnencryptedKernelPayload(t *testing.T, plaintext []byte) []byte {
	t.Helper()

	payload, err := img4.CreatePayload(&img4.CreatePayloadConfig{
		Type:        img4.IM4P_KERNELCACHE,
		Version:     "KernelCacheBuilder-test",
		Data:        plaintext,
		Compression: "lzss",
	})
	if err != nil {
		t.Fatalf("CreatePayload() error = %v", err)
	}
	data, err := payload.Marshal()
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	return data
}

// resolvedDscStep pairs a planned step's resolved remote DMG path with its
// arches, mirroring what the remote DSC loop feeds extractRemoteDscDMG.
type resolvedDscStep struct {
	dmgPath    string
	arches     []string
	allowEmpty bool
}

func TestRemoteDscPlanRouting(t *testing.T) {
	tests := []struct {
		name        string
		info        *info.Info
		arches      []string
		driverKit   bool
		want        []resolvedDscStep
		wantErr     bool
		errContains string
	}{
		{
			name:   "macOS 27 routes rosetta arches to rosetta dmg",
			info:   testDscInfo(true, "27.0"),
			arches: []string{"arm64e", "x86_64"},
			want: []resolvedDscStep{
				{dmgPath: "system.dmg.aea", arches: []string{"arm64e"}},
				{dmgPath: "rosetta.dmg", arches: []string{"x86_64"}},
			},
		},
		{
			name:   "macOS 27 default arches cover both dmgs",
			info:   testDscInfo(true, "27.0"),
			arches: nil,
			want: []resolvedDscStep{
				{dmgPath: "system.dmg.aea"},
				{dmgPath: "rosetta.dmg"},
			},
		},
		{
			name:      "macOS 27 driverkit default treats rosetta as best effort",
			info:      testDscInfo(true, "27.0"),
			driverKit: true,
			want: []resolvedDscStep{
				{dmgPath: "system.dmg.aea", allowEmpty: true},
				{dmgPath: "rosetta.dmg", allowEmpty: true},
			},
		},
		{
			name:   "x86 stays in system os when rosetta is missing pre-27",
			info:   testDscInfo(false),
			arches: []string{"x86_64"},
			want:   []resolvedDscStep{{dmgPath: "system.dmg.aea", arches: []string{"x86_64"}}},
		},
		{
			name:   "manifest rosetta dmg routes x86 before macOS 27",
			info:   testDscInfo(true, "26.5"),
			arches: []string{"x86_64"},
			want:   []resolvedDscStep{{dmgPath: "rosetta.dmg", arches: []string{"x86_64"}}},
		},
		{
			name: "manifest rosetta dmg joins default picker before macOS 27",
			info: testDscInfo(true, "26.5"),
			want: []resolvedDscStep{
				{dmgPath: "system.dmg.aea"},
				{dmgPath: "rosetta.dmg"},
			},
		},
		{
			name:   "macOS 27 arm-only ignores malformed rosetta metadata",
			info:   testDscInfoWithConflictingRosetta(),
			arches: []string{"arm64e"},
			want:   []resolvedDscStep{{dmgPath: "system.dmg.aea", arches: []string{"arm64e"}}},
		},
		{
			name:    "macOS 27 x86 without rosetta dmg fails",
			info:    testDscInfo(false, "27.0"),
			arches:  []string{"x86_64"},
			wantErr: true,
		},
		{
			name:        "macOS 27 with conflicting rosetta dmgs fails instead of treating rosetta as absent",
			info:        testDscInfoWithConflictingRosetta(),
			arches:      []string{"x86_64"},
			wantErr:     true,
			errContains: "failed to determine RosettaOS DMG availability",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			steps, err := dyld.DscExtractionPlan(test.info, test.arches, test.driverKit)
			if test.wantErr {
				if err == nil {
					t.Fatal("DscExtractionPlan() error = nil, want error")
				}
				if test.errContains != "" && !strings.Contains(err.Error(), test.errContains) {
					t.Fatalf("DscExtractionPlan() error = %q, want it to contain %q", err, test.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("DscExtractionPlan() error = %v", err)
			}
			got := make([]resolvedDscStep, 0, len(steps))
			for _, step := range steps {
				dmgPath, err := remoteDmgPathForDscStep(test.info, step.Kind)
				if err != nil {
					t.Fatalf("remoteDmgPathForDscStep(%q) error = %v", step.Kind, err)
				}
				got = append(got, resolvedDscStep{dmgPath: dmgPath, arches: step.Arches, allowEmpty: step.AllowEmpty})
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("resolved steps = %#v, want %#v", got, test.want)
			}
		})
	}
}

func testDscInfo(hasRosetta bool, version ...string) *info.Info {
	manifest := map[string]plist.IdentityManifest{
		"Cryptex1,SystemOS": {
			Info: map[string]any{"Path": "system.dmg.aea"},
		},
	}
	if hasRosetta {
		manifest["Cryptex1,RosettaOS"] = plist.IdentityManifest{
			Info: map[string]any{"Path": "rosetta.dmg"},
		}
	}
	productVersion := "26.0"
	if len(version) > 0 {
		productVersion = version[0]
	}
	return &info.Info{
		Plists: &plist.Plists{
			BuildManifest: &plist.BuildManifest{
				ProductVersion:        productVersion,
				SupportedProductTypes: []string{"Mac17,1"},
				BuildIdentities: []plist.BuildIdentity{
					{Manifest: manifest},
				},
			},
		},
	}
}

func testDscInfoWithConflictingRosetta() *info.Info {
	i := testDscInfo(true, "27.0")
	i.Plists.BuildManifest.BuildIdentities = append(i.Plists.BuildManifest.BuildIdentities,
		plist.BuildIdentity{Manifest: map[string]plist.IdentityManifest{
			"Cryptex1,RosettaOS": {Info: map[string]any{"Path": "rosetta-other.dmg"}},
		}})
	return i
}

func testKernelInfo(kernelPaths ...string) *info.Info {
	identities := make([]plist.BuildIdentity, 0, len(kernelPaths))
	for _, kernelPath := range kernelPaths {
		identities = append(identities, testKernelBuildIdentity(boardIDForKernelPath(kernelPath), kernelPath))
	}
	return &info.Info{
		Plists: &plist.Plists{
			BuildManifest: &plist.BuildManifest{
				SupportedProductTypes: []string{"iPhone8,2"},
				BuildIdentities:       identities,
			},
		},
	}
}

func boardIDForKernelPath(kernelPath string) string {
	switch {
	case strings.HasSuffix(kernelPath, ".n66m"):
		return "n66map"
	case strings.HasSuffix(kernelPath, ".n66"):
		return "n66ap"
	default:
		return filepath.Base(kernelPath)
	}
}

func testKernelBuildIdentity(deviceClass, kernelPath string) plist.BuildIdentity {
	return plist.BuildIdentity{
		Info: plist.IdentityInfo{
			DeviceClass: deviceClass,
		},
		Manifest: map[string]plist.IdentityManifest{
			"KernelCache": {
				Info: map[string]any{
					"Path": kernelPath,
				},
			},
		},
	}
}

func TestSearchRefusesTraversingMetadataFolder(t *testing.T) {
	archive := zipArchive(t, []zipEntry{
		{"BuildManifest.plist", []byte(`<plist version="1.0"><dict><key>ProductVersion</key><string>18.0</string><key>ProductBuildVersion</key><string>A</string><key>SupportedProductTypes</key><array><string>x/../../escaped</string></array></dict></plist>`)},
		{"ipsw_poc_pwned.txt", []byte("written outside the extraction directory")},
	})
	for _, remote := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "remote"}[remote], func(t *testing.T) {
			c, _ := exclaveTestSource(t, archive, remote)
			defer c.Close()
			root := t.TempDir()
			c.Pattern = "pwned"
			c.Output = filepath.Join(root, "out")
			out, err := Search(c)
			if err == nil || !strings.Contains(err.Error(), "unsafe output folder name") {
				t.Fatalf("Search() = %v, %v; want unsafe folder error", out, err)
			}
			if _, err := os.Stat(filepath.Join(root, "escaped")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("file escaped the output directory: %v", err)
			}
			if _, err := os.Stat(c.Output); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("output directory created: %v", err)
			}
		})
	}
}

func TestFcsKeysRejectsShortZipPrefix(t *testing.T) {
	archive := imageArchiveMembers(t, map[string]zipEntry{
		"Cryptex1,SystemOS": {"system.dmg.aea", []byte("short")},
	})
	c, _ := exclaveTestSource(t, archive, false)
	defer c.Close()
	c.Output = t.TempDir()
	out, err := FcsKeys(c)
	if len(out) != 0 || !errors.Is(err, io.ErrUnexpectedEOF) ||
		!strings.Contains(err.Error(), "failed to extract fcs-keys from DMG") {
		t.Fatalf("want prefix transfer error before metadata parsing, got %v, %v", out, err)
	}
}

func TestSearchZipAccounting(t *testing.T) {
	const manifest = `<plist version="1.0"><dict>
		<key>ProductBuildVersion</key><string>99A1</string>
		<key>SupportedProductTypes</key><array><string>iPhone99,1</string></array>
	</dict></plist>`
	data := zipArchive(t, []zipEntry{
		{"BuildManifest.plist", []byte(manifest)},
		{"a.txt", []byte("first")},
		{"folder/b.txt", []byte("second")},
	})
	for _, tc := range []struct {
		name          string
		remote, files bool
	}{
		{"local", false, false},
		{"local files", false, true},
		{"remote", true, false},
		{"remote files", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := exclaveTestSource(t, data, tc.remote)
			defer c.Close()
			c.DMGs = tc.files
			c.Pattern = `[.]txt$`
			dir := t.TempDir()
			blocker := filepath.Join(dir, "folder")
			if err := os.WriteFile(blocker, []byte("blocker"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := Search(c, dir)
			want := filepath.Join(dir, "a.txt")
			var cause *os.PathError
			if !errors.As(err, &cause) || (cause.Path != blocker && cause.Path != "folder") {
				t.Errorf("want original folder conflict, got %v", err)
			}
			if !reflect.DeepEqual(out, []string{want}) {
				t.Errorf("artifacts = %v, want [%s]", out, want)
			}
			if b, err := os.ReadFile(want); err != nil || string(b) != "first" {
				t.Fatalf("completed output = %q, %v", b, err)
			}
			checkZipNoMatch(t, c, dir, tc.files)
		})
	}
}

func checkZipNoMatch(t *testing.T, c *Config, dir string, files bool) {
	t.Helper()
	c.Pattern = "^missing$"
	out, err := Search(c, dir)
	if len(out) != 0 || (err == nil) != files {
		t.Fatalf("no ZIP match with files=%v: %v, %v", files, out, err)
	}
}

func TestIsAEALocal(t *testing.T) {
	for data, want := range map[string]bool{"AEA1data": true, "AA01data": false, "YAA1data": false} {
		path := filepath.Join(t.TempDir(), "ota")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := IsAEA(&Config{IPSW: path}); err != nil || got != want {
			t.Errorf("IsAEA(%q) = %t, %v; want %t", data, got, err, want)
		}
	}
}

// The server ignores the range and holds the response open after the magic, as
// a multi-GB body would. The check must answer without waiting for the rest.
func TestIsAEARemoteReadsOnlyMagic(t *testing.T) {
	for data, want := range map[string]bool{"AEA1data": true, "PK\x03\x04data": false} {
		gaveUp := make(chan bool, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, data)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
				gaveUp <- false
			case <-time.After(5 * time.Second):
				gaveUp <- true
			}
		}))
		got, err := IsAEA(&Config{URL: server.URL + "/ota.zip"})
		server.Close()
		if err != nil || got != want {
			t.Errorf("IsAEA(%q) = %t, %v; want %t", data, got, err, want)
		}
		if <-gaveUp {
			t.Errorf("IsAEA(%q) waited for the whole body", data)
		}
	}
}
