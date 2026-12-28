package extract

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	gplist "github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/plist"
)

type testImage struct {
	payload       []byte
	key           []byte
	refuse        bool
	opens, closes int
}

func (f *testImage) OpenImage(
	src io.ReaderAt, size int64, key []byte,
) (explore.Image, uint64, error) {
	f.opens++
	if f.refuse {
		return nil, 0, errors.ErrUnsupported
	}
	got := make([]byte, len(f.payload)+1)
	n, err := src.ReadAt(got, 0)
	if size != int64(len(f.payload)) || err != io.EOF || !bytes.Equal(got[:n], f.payload) {
		return nil, 0, errors.New("wrong image section")
	}
	if !bytes.Equal(key, f.key) {
		return nil, 0, errors.New("wrong image key")
	}
	return f, 42, nil
}

func (f *testImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	switch id {
	case 42:
		return []explore.ImageEntry{
			{ID: 1, Name: "bin", Kind: explore.Folder},
			{ID: 2, Name: "unrelated", Kind: explore.Folder},
		}, nil
	case 1:
		return []explore.ImageEntry{
			{ID: 3, Name: "alias", Kind: explore.Link},
			{ID: 4, Name: "tool"},
			{ID: 5, Name: "broken"},
		}, nil
	}
	return nil, fmt.Errorf("unexpected directory %d", id)
}

func (f *testImage) Stat(id uint64) (explore.ImageInfo, error) {
	return explore.ImageInfo{Mode: 0755, Size: 4}, nil
}

func (f *testImage) Readlink(uint64) (string, error) { return "tool", nil }

func (f *testImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if id == 4 {
		return strings.NewReader("data"), 4, nil
	}
	return strings.NewReader("bad"), 4, nil
}

func (f *testImage) Close() error {
	f.closes++
	return nil
}

func imageArchive(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	return imageArchiveMembers(t, map[string]zipEntry{"OS": {name, payload}})
}

func imageArchiveMembers(t *testing.T, images map[string]zipEntry) []byte {
	t.Helper()
	i := testKernelInfo("kernelcache.release.n66")
	manifest := i.Plists.BuildManifest
	manifest.ProductBuildVersion = "99A1"
	var members []zipEntry
	for key, image := range images {
		manifest.BuildIdentities[0].Manifest[key] = plist.IdentityManifest{
			Info: map[string]any{"Path": image.name},
		}
		members = append(members, image)
	}
	data, err := gplist.Marshal(manifest, gplist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	return zipArchive(t, append(members, zipEntry{"BuildManifest.plist", data}))
}

func registerTestImage(t *testing.T, f *testImage) {
	t.Helper()
	prev := explore.RegisteredImageReader()
	t.Cleanup(func() { explore.RegisterImageReader(prev) })
	if f == nil {
		explore.RegisterImageReader(nil)
		return
	}
	explore.RegisterImageReader(f)
}

func TestSearchImageReader(t *testing.T) {
	for _, mode := range []string{"local", "remote", "ranged"} {
		t.Run(mode, func(t *testing.T) {
			f := &testImage{payload: []byte("AEA1archive"), key: bytes.Repeat([]byte{7}, 32)}
			registerTestImage(t, f)
			data := imageArchive(t, "image.dmg.aea", f.payload)
			c, _ := exclaveTestSource(t, data, mode != "local")
			defer c.Close()
			c.DMGs, c.Ranged = true, mode == "ranged"
			c.AEAKey = "base64:" + base64.StdEncoding.EncodeToString(f.key)
			c.Pattern = "^/bin/(tool|alias)$"
			dir := t.TempDir()
			paths, err := Search(c, dir)
			want := filepath.Join(dir, "bin", "tool")
			if err != nil || !slices.Equal(paths, []string{want}) {
				t.Fatalf("outputs %v, error %v", paths, err)
			}
			if got, err := os.ReadFile(want); err != nil || string(got) != "data" {
				t.Fatalf("content %q, error %v", got, err)
			}
			mode := os.FileMode(0755)
			if !c.Ranged {
				mode = creationMode(t, mode)
			}
			if stat, err := os.Lstat(want); err != nil || stat.Mode() != mode {
				t.Fatalf("stat %v, error %v", stat, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "bin", "alias")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unexpected alias: %v", err)
			}
			if f.opens != 1 || f.closes != 1 {
				t.Fatalf("opened %d, closed %d", f.opens, f.closes)
			}
		})
	}
}

func TestSearchImageNoMatchesAndPartialOutput(t *testing.T) {
	f := &testImage{payload: []byte("image")}
	registerTestImage(t, f)
	c, _ := exclaveTestSource(t, imageArchive(t, "image.dmg", f.payload), false)
	defer c.Close()
	c.DMGs, c.Pattern = true, "^bin/absent$"
	dir := filepath.Join(t.TempDir(), "output")
	if out, err := Search(c, dir); err != nil || len(out) != 0 {
		t.Fatalf("no match: %v, %v", out, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected destination: %v", err)
	}
	c.Pattern = "^bin/(tool|broken)$"
	logs := captureCopyLogs(t)
	out, err := Search(c, dir)
	checkCopyDiagnostics(t, logs, []string{filepath.Join(dir, "bin", "broken")})
	tool := filepath.Join(dir, "bin", "tool")
	if err != nil || !slices.Equal(out, []string{tool}) {
		t.Fatalf("ordinary output %v, error %v", out, err)
	}
	if f.opens != 2 || f.closes != 2 {
		t.Fatalf("opened %d, closed %d", f.opens, f.closes)
	}
}

func TestRangedImagePartialOutput(t *testing.T) {
	f := &testImage{payload: []byte("image")}
	registerTestImage(t, f)
	c, _ := exclaveTestSource(t, imageArchive(t, "image.dmg", f.payload), true)
	defer c.Close()
	c.DMGs, c.Ranged, c.Pattern = true, true, "^bin/(tool|broken)$"
	dir := t.TempDir()
	out, err := Search(c, dir)
	if !errors.Is(err, io.ErrUnexpectedEOF) || len(out) != 1 ||
		out[0] != filepath.Join(dir, "bin", "tool") {
		t.Fatalf("partial output %v, error %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bin", "broken")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected partial file: %v", err)
	}
}

func TestSearchImageFallback(t *testing.T) {
	for _, registered := range []bool{false, true} {
		for _, mode := range []string{"local", "remote", "ranged"} {
			t.Run(fmt.Sprintf("%s/registered=%t", mode, registered), func(t *testing.T) {
				var f *testImage
				if registered {
					f = &testImage{refuse: true}
				}
				registerTestImage(t, f)
				// An invalid archive reaches the mount path's decrypt step without mounting.
				payload := []byte("invalid")
				if mode == "ranged" {
					payload = rangedFixture(t)
				}
				data := imageArchive(t, "image.dmg.aea", payload)
				c, _ := exclaveTestSource(t, data, mode != "local")
				defer c.Close()
				c.DMGs, c.Ranged = true, mode == "ranged"
				c.Pattern = "^/fixture.loctable$"
				out, err := Search(c, t.TempDir())
				if registered && f.opens != 1 {
					t.Fatalf("reader attempts %d", f.opens)
				}
				if c.Ranged {
					if err != nil || len(out) != 1 || filepath.Base(out[0]) != "fixture.loctable" {
						t.Fatalf("ranged fallback %v, %v", out, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "failed to parse AEA encrypted DMG") {
					t.Fatalf("mount fallback %v, %v", out, err)
				}
			})
		}
	}
}

var testAEAKey = bytes.Repeat([]byte{5}, 32)

func encryptImage(t *testing.T, plain []byte) []byte {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "image")
	if err := os.WriteFile(name, plain, 0600); err != nil {
		t.Fatal(err)
	}
	conf := &aea.EncryptConfig{Output: dir, SymmetricKey: testAEAKey}
	if err := aea.Encrypt(name, conf); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(name + ".aea")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// noTempDir makes every use of the folder for temporary files fail.
func noTempDir(t *testing.T) {
	t.Helper()
	testutil.SetTempDir(t, filepath.Join(t.TempDir(), "missing"))
}

func TestSearchReadsStoredImageInPlace(t *testing.T) {
	registerTestImage(t, nil)
	volume := rangedFixture(t)
	udif := testutil.UDIFImage(t, volume)
	for name, image := range map[string][]byte{
		"apfs": volume, "udif": udif,
		"apfs.aea": encryptImage(t, volume), "udif.aea": encryptImage(t, udif),
	} {
		for _, remote := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/remote=%t", name, remote), func(t *testing.T) {
				c, _ := exclaveTestSource(t, imageArchive(t, name, image), remote)
				defer c.Close()
				c.DMGs, c.Pattern = true, "^/fixture.loctable$"
				c.AEAKey = base64.StdEncoding.EncodeToString(testAEAKey)
				dir := t.TempDir()
				noTempDir(t)
				got, err := Search(c, dir)
				want := filepath.Join(dir, "fixture.loctable")
				if err != nil || !slices.Equal(got, []string{want}) {
					t.Fatalf("outputs %v, error %v", got, err)
				}
				checkCopyBytes(t, map[string]string{want: "fixture"})
			})
		}
	}
}

func TestSearchUnpacksDeflatedImage(t *testing.T) {
	registerTestImage(t, nil)
	noTempDir(t)
	ipsw := testutil.WriteIPSW(t, map[string]testutil.IPSWMember{
		"os.dmg": {Data: rangedFixture(t), Deflate: true},
	}, map[string]string{"OS": "os.dmg"})
	_, err := Search(&Config{IPSW: ipsw, DMGs: true, Pattern: "^/fixture.loctable$"}, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "failed to create temp dir") {
		t.Fatalf("error %v, want an attempt to unpack", err)
	}
}

// A damaged segment is found only when the file in it is read. The fallback
// then fails in its decrypt step, before mounting.
func TestSearchDamagedFileFallsBack(t *testing.T) {
	registerTestImage(t, nil)
	noise := make([]byte, 3<<20)
	rng := rand.NewChaCha8([32]byte{})
	_, _ = rng.Read(noise)
	image := encryptImage(t, testutil.APFSImage(t, map[string]string{
		"a": "first", "b": string(noise),
	}))
	image[len(image)/2] ^= 1
	const decryptStep = "failed to parse AEA encrypted DMG"
	for _, ranged := range []bool{false, true} {
		t.Run(fmt.Sprintf("ranged=%t", ranged), func(t *testing.T) {
			c, _ := exclaveTestSource(t, imageArchive(t, "image.dmg.aea", image), ranged)
			defer c.Close()
			c.DMGs, c.Ranged, c.Pattern = true, ranged, "^/(a|b)$"
			c.AEAKey = base64.StdEncoding.EncodeToString(testAEAKey)
			dir := t.TempDir()
			got, err := Search(c, dir)
			if err == nil || strings.Contains(err.Error(), decryptStep) == ranged {
				t.Fatalf("outputs %v, error %v", got, err)
			}
			_, err = os.Lstat(filepath.Join(dir, "a"))
			if kept := err == nil; kept != ranged || len(got) == 1 != ranged {
				t.Errorf("first file kept %t, outputs %v", kept, got)
			}
			if _, err := os.Lstat(filepath.Join(dir, "b")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("damaged file left: %v", err)
			}
		})
	}
}

// binSearch looks for a sound and a short file of testImage.
func binSearch(t *testing.T) (search dmgSearch, tool, broken string) {
	t.Helper()
	registerTestImage(t, nil)
	dir := t.TempDir()
	pattern := regexp.MustCompile("^bin/(tool|broken)$")
	return dmgSearch{config: &Config{}, dest: dir, pattern: pattern},
		filepath.Join(dir, "bin", "tool"), filepath.Join(dir, "bin", "broken")
}

// A destination that cannot be written is not a reason to mount.
func TestCopyFilesBlockedDestination(t *testing.T) {
	search, tool, broken := binSearch(t)
	mustDo(t, os.MkdirAll(broken, 0755))
	got, err := search.copyFiles(&testImage{}, 42)
	if err != nil || !slices.Equal(got, []string{tool}) {
		t.Fatalf("outputs %v, error %v", got, err)
	}
}

// Only files the search made are removed for the mount, which writes over the
// rest.
func TestCopyFilesBeforeMount(t *testing.T) {
	search, tool, broken := binSearch(t)
	mustDo(t, os.MkdirAll(filepath.Dir(tool), 0755))
	mustDo(t, os.WriteFile(tool, []byte("old"), 0600))
	got, err := search.copyFiles(&testImage{}, 42)
	if !isSourceError(err) || !errors.Is(err, io.ErrUnexpectedEOF) || len(got) != 0 {
		t.Fatalf("outputs %v, error %v", got, err)
	}
	checkCopyBytes(t, map[string]string{tool: "data"})
	if _, err := os.Lstat(broken); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("short file left: %v", err)
	}
	mustDo(t, os.WriteFile(broken, []byte("earlier output"), 0600))
	if _, err = search.copyFiles(&testImage{}, 42); !isSourceError(err) {
		t.Fatalf("short file over another: error %v", err)
	}
	checkCopyBytes(t, map[string]string{broken: "earlier output"})
}

// A file made through an output link that led nowhere is removed as well.
func TestCopyFilesBeforeMountThroughLink(t *testing.T) {
	search, tool, _ := binSearch(t)
	bin := filepath.Dir(tool)
	mustDo(t, os.MkdirAll(bin, 0755))
	mustDo(t, os.Symlink("real", tool))
	image := &interruptedImage{content: "new", failOn: 1}
	got, err := search.copyFiles(image, 42)
	if !errors.Is(err, errInterrupted) || !isSourceError(err) || len(got) != 0 {
		t.Fatalf("outputs %v, error %v", got, err)
	}
	checkDirNames(t, bin, "tool")
}

// interruptedImage fails halfway through the file "broken" from the pass
// failOn on. Every Open starts a pass.
type interruptedImage struct {
	testImage
	content        string
	failOn, passes int
}

var errInterrupted = errors.New("transfer interrupted")

func (f *interruptedImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if id != 5 {
		return f.testImage.Open(id)
	}
	f.passes++
	var file io.ReaderAt = strings.NewReader(f.content)
	if f.passes >= f.failOn {
		file = interruptedReader{file, int64(len(f.content) / 2)}
	}
	return file, int64(len(f.content)), nil
}

type interruptedReader struct {
	io.ReaderAt
	limit int64
}

func (r interruptedReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= r.limit {
		return 0, errInterrupted
	}
	n, err := r.ReaderAt.ReadAt(p[:min(int64(len(p)), r.limit-off)], off)
	if err == nil && n < len(p) {
		err = errInterrupted
	}
	return n, err
}

func checkDirNames(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	mustDo(t, err)
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s holds %v, want %v", dir, got, want)
	}
}

// The transfer itself is interrupted, or would be if it were not the first
// time that the file is read. A link is followed to the file it leads to.
func TestCopyFilesInterruptedOverwrite(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, failOn := range []int{1, 2} {
			t.Run(fmt.Sprintf("linked=%t/failOn=%d", linked, failOn), func(t *testing.T) {
				checkInterruptedOverwrite(t, linked, failOn)
			})
		}
	}
}

func checkInterruptedOverwrite(t *testing.T, linked bool, failOn int) {
	t.Helper()
	search, _, broken := binSearch(t)
	search.pattern = regexp.MustCompile("^bin/broken$")
	bin, output, names := filepath.Dir(broken), broken, []string{"broken"}
	mustDo(t, os.MkdirAll(bin, 0755))
	if linked {
		output, names = filepath.Join(bin, "real"), []string{"broken", "real"}
		mustDo(t, os.Symlink("real", broken))
	}
	mustDo(t, os.WriteFile(output, []byte("earlier output"), 0600))
	image := &interruptedImage{content: strings.Repeat("new", 1<<16), failOn: failOn}
	want, paths, cause := image.content, []string{broken}, error(nil)
	if failOn == 1 {
		want, paths, cause = "earlier output", nil, errInterrupted
	}
	got, err := search.copyFiles(image, 42)
	if !errors.Is(err, cause) || isSourceError(err) != (cause != nil) || !slices.Equal(got, paths) {
		t.Errorf("outputs %v, error %v", got, err)
	}
	checkCopyBytes(t, map[string]string{output: want})
	if stat, err := os.Lstat(output); err != nil || stat.Mode() != 0600 {
		t.Errorf("stat %v, error %v", stat, err)
	}
	checkDirNames(t, bin, names...)
}

// Neither a read-only output nor a folder without room for the staged file is
// a reason to mount, even if the image could not be read either.
func TestCopyFilesUnwritableOutput(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("needs permission bits that bind the user") // not root, nor Windows
	}
	for name, modes := range map[string][2]os.FileMode{
		"file": {0400, 0700}, "folder": {0600, 0500},
	} {
		t.Run(name, func(t *testing.T) {
			search, _, broken := binSearch(t)
			search.pattern = regexp.MustCompile("^bin/broken$")
			bin := filepath.Dir(broken)
			mustDo(t, os.MkdirAll(bin, 0700))
			mustDo(t, os.WriteFile(broken, []byte("earlier output"), modes[0]))
			mustDo(t, os.Chmod(bin, modes[1]))
			t.Cleanup(func() { _ = os.Chmod(bin, 0700) })
			logs := captureCopyLogs(t)
			got, err := search.copyFiles(&testImage{}, 42)
			if err != nil || len(got) != 0 {
				t.Errorf("outputs %v, error %v", got, err)
			}
			checkCopyDiagnostics(t, logs, []string{broken})
			checkCopyBytes(t, map[string]string{broken: "earlier output"})
			checkDirNames(t, bin, "broken")
		})
	}
}

type countingReaderAt struct {
	io.ReaderAt
	reads int
}

func (r *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.reads++
	return r.ReaderAt.ReadAt(p, off)
}

// The image has no partition table, like those of cryptexes.
func TestLoadUDIFCachesChunks(t *testing.T) {
	image := testutil.UDIFImage(t, rangedFixture(t))
	source := &countingReaderAt{ReaderAt: bytes.NewReader(image)}
	volume, _, err := loadUDIF(io.NewSectionReader(source, 0, int64(len(image))))
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 4096)
	if _, err := volume.ReadAt(block, 0); err != nil {
		t.Fatal(err)
	}
	reads := source.reads
	if _, err := volume.ReadAt(block, int64(len(block))); err != nil {
		t.Fatal(err)
	}
	if source.reads != reads {
		t.Error("decoded one chunk twice")
	}
	part, ok := volume.(*dmg.Partition)
	if !ok || part.CacheBytes != udifCacheBytes {
		t.Errorf("volume %T without a cache of %d bytes", volume, udifCacheBytes)
	}
}
