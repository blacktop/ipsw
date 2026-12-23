package search

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/aea"
)

var errNeedsMount = fmt.Errorf("%w: HFS+", explore.ErrUnsupportedImage)

var volumeOrder = []string{"fs.dmg", "system.dmg", "app.dmg", "exclave.dmg"}

// scanVolumes scans several volumes with the same path in them until the visitor
// has been called more than stopAt times.
func scanVolumes(t *testing.T, stopAt int) (images fakeImages, calls int, err error) {
	t.Helper()
	images = fakeImages{}
	for _, name := range volumeOrder {
		images[name] = newFakeImage(map[string]*fakeNode{
			"/same": machoNode(t), "/only/" + name: {data: "text"},
		})
	}
	ipsw := useImages(t, images, map[string]string{
		"OS": volumeOrder[0], "Cryptex1,SystemOS": volumeOrder[1],
		"Cryptex1,AppOS": volumeOrder[2], "Ap,ExclaveOS": volumeOrder[3],
	})
	// A file of that name in the working folder has nothing to do with the IPSW.
	t.Chdir(t.TempDir())
	mustWrite(t, volumeOrder[0], "other")
	err = ForEachMachoInIPSWForDevice(ipsw, "", "", func(name string, m *macho.File) error {
		if name != "/same" || m.CodeSignature() == nil {
			t.Errorf("visited %s", name)
		}
		if calls++; calls > stopAt {
			return errStop
		}
		return nil
	})
	return images, calls, err
}

func TestIPSWVolumes(t *testing.T) {
	if _, calls, err := scanVolumes(t, len(volumeOrder)); err != nil || calls != len(volumeOrder) {
		t.Fatalf("%d calls, %v", calls, err)
	}
}

// TestIPSWVolumesStop stops inside each of the volumes.
func TestIPSWVolumesStop(t *testing.T) {
	for stopAt, volume := range volumeOrder {
		images, calls, err := scanVolumes(t, stopAt)
		if !errors.Is(err, errStop) || calls != stopAt+1 || !strings.Contains(err.Error(), volume) {
			t.Fatalf("stopped after %d calls with %v, want %d", calls, err, stopAt+1)
		}
		for n, name := range volumeOrder {
			if opened := images[name].opened.Load() > 0; opened != (n <= stopAt) {
				t.Errorf("stopped in volume %d, but opened volume %d: %t", stopAt, n, opened)
			}
		}
	}
}

// TestVolumesBuiltInReader reads real volumes, stored, compressed and encrypted.
func TestVolumesBuiltInReader(t *testing.T) {
	volume := testutil.APFSImage(t, map[string]string{
		"usr/bin/tool": machoNode(t).data, "usr/text": "text",
	})
	key, other := bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32)
	damaged := bytes.Clone(volume)
	damaged[100] ^= 1
	for name, tc := range map[string]struct {
		member testutil.IPSWMember
		fails  bool
	}{
		"stored":      {testutil.IPSWMember{Data: volume}, false},
		"deflated":    {testutil.IPSWMember{Data: volume, Deflate: true}, false},
		"AEA":         {testutil.IPSWMember{Data: sealAEA(t, volume, key, key)}, false},
		"missing key": {testutil.IPSWMember{Data: sealAEA(t, volume, key, nil)}, true},
		"wrong key":   {testutil.IPSWMember{Data: sealAEA(t, volume, key, other)}, true},
		"damaged":     {testutil.IPSWMember{Data: damaged}, true},
	} {
		t.Run(name, func(t *testing.T) {
			useReader(t, nil)
			ipsw := testutil.WriteIPSW(t, map[string]testutil.IPSWMember{testDMG: tc.member})
			volumes, err := OpenVolumes(ipsw, "")
			if err != nil {
				t.Fatal(err)
			}
			mounted := false
			volumes.mount = func(string) (string, func() error, error) {
				mounted = true
				return "", nil, errStop
			}
			var got []string
			err = volumes.ForEachMacho(testDMG, MachoVisitor{
				Slices: func(name string, _ []*macho.File) error {
					got = append(got, name)
					return nil
				},
			})
			if tc.fails != (err != nil) || mounted {
				t.Errorf("scanned %q, %v, mounted %t", got, err, mounted)
			}
			if !tc.fails && !slices.Equal(got, []string{"/usr/bin/tool"}) {
				t.Errorf("scanned %q", got)
			}
			if err := volumes.Close(); err != nil {
				t.Error(err)
			}
			wantTempFiles(t, 0)
		})
	}
}

// sealAEA encrypts data. The archive carries stored as its key, or no key.
func sealAEA(t *testing.T, data, key, stored []byte) []byte {
	t.Helper()
	name := filepath.Join(t.TempDir(), "image")
	mustWrite(t, name, string(data))
	var auth []byte
	if stored != nil {
		field := "encryption_key\x00" + hex.EncodeToString(stored)
		auth = append(binary.LittleEndian.AppendUint32(nil, uint32(4+len(field))), field...)
	}
	conf := &aea.EncryptConfig{Output: filepath.Dir(name), SymmetricKey: key, AuthData: auth}
	if err := aea.Encrypt(name, conf); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(name + ".aea")
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func wantTempFiles(t *testing.T, want int) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw_*"))
	if err != nil || len(left) != want {
		t.Errorf("temp folder holds %v, %v, want %d", left, err, want)
	}
}

// TestMountDecision checks which failures lead to a mount.
func TestMountDecision(t *testing.T) {
	for name, tc := range map[string]struct {
		fail  error
		sound int32
		mount bool
	}{
		"unsupported":                 {errNeedsMount, 0, true},
		"unsupported, failed cleanup": {errors.Join(errNeedsMount, os.ErrClosed), 0, false},
		"wrong key":                   {errors.New("authentication failed"), 0, false},
		"damaged":                     {io.ErrUnexpectedEOF, 0, false},
		"second handle":               {errNeedsMount, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			setProcs(t, 4)
			image := newFakeImage(map[string]*fakeNode{"/tool": machoNode(t)})
			image.fail, image.sound = tc.fail, tc.sound
			volumes := openTestVolumes(t, useImages(t, fakeImages{testDMG: image}, nil))
			mounts := 0
			volumes.mount = func(string) (string, func() error, error) {
				mounts++
				return t.TempDir(), func() error { return nil }, nil
			}
			calls := 0
			err := volumes.ForEachMacho(testDMG, MachoVisitor{
				Slices: func(string, []*macho.File) error { calls++; return nil },
			})
			mount := tc.mount && runtime.GOOS != "windows"
			if (mounts > 0) != mount || (err == nil) != mount || calls != 0 {
				t.Fatalf("mounted %d times, %d calls, %v, want a mount: %t", mounts, calls, err, mount)
			}
			if err != nil && !errors.Is(err, tc.fail) {
				t.Errorf("lost the cause: %v", err)
			}
			wantTempFiles(t, 0)
		})
	}
}

func TestCheckCanMount(t *testing.T) {
	err := checkCanMount("windows", errNeedsMount)
	if !errors.Is(err, explore.ErrUnsupportedImage) || !strings.Contains(err.Error(), "Windows") {
		t.Errorf("on Windows: %v", err)
	}
	for _, goos := range []string{"darwin", "linux"} {
		if err := checkCanMount(goos, errNeedsMount); err != nil {
			t.Errorf("on %s: %v", goos, err)
		}
	}
}

// mountTest is a scan that goes to a mount. Its archive has other members of a
// similar name. Some mounts have a folder, the wrapper, around the file system.
type mountTest struct {
	wrapper            string
	visit, unmount     error
	unmounted          int
	visited, malformed []string
}

func (m *mountTest) scan(t *testing.T) error {
	t.Helper()
	images := fakeImages{}
	for _, member := range []string{"a/" + testDMG, testDMG, "z/" + testDMG} {
		images[member] = newFakeImage(nil)
		images[member].fail = errNeedsMount
	}
	volumes := openTestVolumes(t, useImages(t, images, nil))
	root := t.TempDir()
	tool := machoNode(t).data
	mustWrite(t, filepath.Join(root, m.wrapper, "usr", "bin", "tool"), tool)
	mustWrite(t, filepath.Join(root, m.wrapper, "usr", "bin", "broken"), tool[:20])
	volumes.mount = func(name string) (string, func() error, error) {
		if data, err := os.ReadFile(name); err != nil || !bytes.Equal(data, fakeContent(testDMG)) {
			t.Errorf("mounted %q, %v, want %s", data, err, testDMG)
		}
		return root, func() error { m.unmounted++; return m.unmount }, nil
	}
	return volumes.ForEachMacho(testDMG, MachoVisitor{
		Slices: func(name string, _ []*macho.File) error {
			m.visited = append(m.visited, name)
			return m.visit
		},
		Skipped: func(name string, _ error) { m.malformed = append(m.malformed, name) },
	})
}

// wantError checks for each failure that was set up, and for no other.
func (m *mountTest) wantError(t *testing.T, err error) {
	t.Helper()
	failures := 0
	for _, want := range []error{m.visit, m.unmount} {
		if want == nil {
			continue
		}
		failures++
		if !errors.Is(err, want) {
			t.Errorf("scan returned %v, which lacks %v", err, want)
		}
	}
	if failures == 0 && err != nil {
		t.Error(err)
	}
}

func TestMountedScan(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no mounts on Windows")
	}
	busy := fmt.Errorf("%w: busy", utils.ErrMountCleanup)
	for name, tc := range map[string]*mountTest{
		"plain":            {},
		"wrapped":          {wrapper: "root"},
		"stopped":          {visit: errStop},
		"stays mounted":    {unmount: busy},
		"stopped, mounted": {visit: errStop, unmount: busy},
	} {
		t.Run(name, func(t *testing.T) {
			tc.wantError(t, tc.scan(t))
			if !slices.Equal(tc.visited, []string{"/usr/bin/tool"}) ||
				!slices.Equal(tc.malformed, []string{"/usr/bin/broken"}) || tc.unmounted != 1 {
				t.Errorf("%+v", tc)
			}
			left := 0
			if tc.unmount != nil {
				left = 1 // the image that is still in use
			}
			wantTempFiles(t, left)
		})
	}
}
