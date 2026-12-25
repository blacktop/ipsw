package search

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
)

// fileVolumes are images with the same files, a link to a folder and one to a
// file.
func fileVolumes(t *testing.T) (fakeImages, string) {
	t.Helper()
	images := fakeImages{}
	for _, name := range volumeOrder {
		images[name] = newFakeImage(map[string]*fakeNode{
			"/sys/b.plist": {data: name}, "/sys/a/c.plist": {data: "deep"}, "/sys/text": {data: "x"},
			"/other.plist": {data: "other"}, "/alias": {link: "/sys/a"},
			"/link.plist": {link: "other.plist"},
		})
	}
	return images, useImages(t, images, map[string]string{
		"OS": volumeOrder[0], "Cryptex1,SystemOS": volumeOrder[1],
		"Cryptex1,AppOS": volumeOrder[2], "Ap,ExclaveOS": volumeOrder[3],
	})
}

func TestForEachPlistInIPSW(t *testing.T) {
	_, ipsw := fileVolumes(t)
	var got []string
	visit := func(name, data string) error {
		got = append(got, name+"="+data)
		return nil
	}
	if err := ForEachPlistInIPSWForDevice(ipsw, "/sys", "", "", visit); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, name := range volumeOrder {
		want = append(want, "a/c.plist=deep", "b.plist="+name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("visited %q, want %q", got, want)
	}
}

func TestForEachFileInIPSW(t *testing.T) {
	images, ipsw := fileVolumes(t)
	var got []string
	visit := func(dmg, name string) error {
		got = append(got, dmg+" "+name)
		return nil
	}
	if err := ForEachFileInIPSWForDevice(ipsw, "", "", "", visit); err != nil {
		t.Fatal(err)
	}
	want := []string{"IPSW BuildManifest.plist"}
	for _, name := range volumeOrder { // these are not named like DMGs of an IPSW
		want = append(want, "IPSW "+name)
	}
	slices.Sort(want)
	for _, label := range []string{"filesystem", "SystemOS", "AppOS", "ExclaveOS"} {
		for _, name := range []string{"/sys/a/c.plist", "/other.plist", "/sys/b.plist", "/sys/text"} {
			want = append(want, label+" "+name)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("visited\n%q, want\n%q", got, want)
	}

	images["app.dmg"].failList = "/sys"
	err := ForEachFileInIPSWForDevice(ipsw, "", "", "", visit)
	if !errors.Is(err, errBackend) || !strings.Contains(err.Error(), "AppOS app.dmg") {
		t.Errorf("a folder that cannot be read: %v", err)
	}
}

func TestForEachPlistFailures(t *testing.T) {
	images, ipsw := fileVolumes(t)
	scan := func(fail error) (calls int, err error) {
		err = ForEachPlistInIPSWForDevice(ipsw, "/sys", "", "", func(string, string) error {
			calls++
			return fail
		})
		return calls, err
	}
	if calls, err := scan(errStop); err == nil || calls != 1 {
		t.Errorf("stopped after %d calls with %v", calls, err)
	}
	images["fs.dmg"].nodes["/sys/b.plist"].broken = errBackend
	if calls, err := scan(nil); !errors.Is(err, errBackend) || calls != 1 {
		t.Errorf("a file that cannot be read: %d calls, %v", calls, err)
	}
	images["fs.dmg"].fail = errBackend
	if calls, err := scan(nil); !errors.Is(err, errBackend) || calls != 0 {
		t.Errorf("an image that cannot be opened: %d calls, %v", calls, err)
	}
}

// TestForEachFileMounted scans a mount that has a folder its owner cannot read.
func TestForEachFileMounted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no mounts on Windows")
	}
	image := newFakeImage(nil)
	image.fail = errNeedsMount
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "sys", "a.plist"), "text")
	mustWrite(t, filepath.Join(root, "closed", "b.plist"), "text")
	if err := os.Chmod(filepath.Join(root, "closed"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "closed"), 0o700) })
	volumes := openTestVolumes(t, useImages(t, fakeImages{testDMG: image}, nil))
	unmounted := 0
	volumes.mount = func(string) (string, func() error, error) {
		return root, func() error { unmounted++; return nil }, nil
	}
	var got []string
	err := volumes.forEachFile(testDMG, func(image explore.Image, file imageFile) error {
		data, err := explore.ReadImageFile(image, file.id)
		got = append(got, file.path+"="+string(data))
		return err
	})
	want := []string{"/sys/a.plist=text"}
	if os.Geteuid() == 0 {
		want = []string{"/closed/b.plist=text", "/sys/a.plist=text"}
	}
	if err != nil || !slices.Equal(got, want) || unmounted != 1 {
		t.Errorf("visited %q, %v, unmounted %d times, want %q", got, err, unmounted, want)
	}
	wantTempFiles(t, 0)
}
