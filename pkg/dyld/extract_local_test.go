package dyld

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/plist"
)

const (
	systemDMG  = "system.dmg"
	rosettaDMG = "rosetta.dmg"
	macCaches  = "/System/Library/dyld/"
	iosCaches  = "/System/Library/Caches/com.apple.dyld/"
)

// fakeFile is a file of a fakeVolume; link makes it a symbolic link.
type fakeFile struct {
	io.ReaderAt
	size int64
	mode fs.FileMode
	link string
}

func textFile(data string) fakeFile {
	return fakeFile{ReaderAt: strings.NewReader(data), size: int64(len(data)), mode: 0o640}
}

// fakeVolume is a disk image by absolute path. Every node's id is its place
// in nodes, the root's is 0.
type fakeVolume struct {
	files map[string]fakeFile
	fail  error // from opening the image
	sound int32 // opens that succeed before fail

	once  sync.Once
	nodes []string

	opened, closed atomic.Int32
	opts           sync.Map
}

func (v *fakeVolume) index() {
	folders := map[string]bool{"/": true}
	for name := range v.files {
		for at, r := range name {
			if r == '/' && at > 0 {
				folders[name[:at]] = true
			}
		}
	}
	v.nodes = append(slices.Sorted(maps.Keys(folders)), slices.Sorted(maps.Keys(v.files))...)
}

// fakeVolumes opens the volume that an image names in its content.
type fakeVolumes map[string]*fakeVolume

func (r fakeVolumes) OpenImage(
	src io.ReaderAt, size int64, key []byte,
) (explore.Image, uint64, error) {
	return r.OpenImageWithOptions(src, size, key, explore.ImageOpenOptions{})
}

func (r fakeVolumes) OpenImageWithOptions(
	src io.ReaderAt, size int64, _ []byte, opts explore.ImageOpenOptions,
) (explore.Image, uint64, error) {
	name := make([]byte, size)
	if _, err := src.ReadAt(name, 0); err != nil && err != io.EOF {
		return nil, 0, err
	}
	v := r[string(name)]
	if v.fail != nil && v.opened.Load() >= v.sound {
		return nil, 0, v.fail
	}
	v.once.Do(v.index)
	v.opened.Add(1)
	v.opts.Store(opts, true)
	return &fakeHandle{fakeVolume: v}, 0, nil
}

// fakeHandle panics when two goroutines use it at once or it is used after
// it was closed.
type fakeHandle struct {
	*fakeVolume
	busy atomic.Bool
	shut bool
}

func (h *fakeHandle) enter() func() {
	if !h.busy.CompareAndSwap(false, true) || h.shut {
		panic("image handle shared between goroutines or used after Close")
	}
	return func() { h.busy.Store(false) }
}

func (h *fakeHandle) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	defer h.enter()()
	prefix := strings.TrimSuffix(h.nodes[id], "/") + "/"
	var entries []explore.ImageEntry
	for n, name := range slices.Backward(h.nodes) { // not in the order of their names
		child, ok := strings.CutPrefix(name, prefix)
		if !ok || child == "" || strings.Contains(child, "/") {
			continue
		}
		entry := explore.ImageEntry{ID: uint64(n), Name: child, Kind: explore.Folder}
		if f, ok := h.files[name]; ok {
			entry.Kind = explore.File
			if f.link != "" {
				entry.Kind = explore.Link
			}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (h *fakeHandle) Stat(id uint64) (explore.ImageInfo, error) {
	defer h.enter()()
	return explore.ImageInfo{Size: -1, Mode: h.files[h.nodes[id]].mode}, nil
}

func (h *fakeHandle) Readlink(id uint64) (string, error) {
	defer h.enter()()
	return h.files[h.nodes[id]].link, nil
}

func (h *fakeHandle) Open(id uint64) (io.ReaderAt, int64, error) {
	defer h.enter()()
	f := h.files[h.nodes[id]]
	return heldFile{h, f}, f.size, nil
}

func (h *fakeHandle) Close() error {
	defer h.enter()()
	h.shut = true
	h.closed.Add(1)
	return nil
}

type heldFile struct {
	handle *fakeHandle
	file   fakeFile
}

func (f heldFile) ReadAt(p []byte, off int64) (int, error) {
	defer f.handle.enter()()
	return f.file.ReadAt(p, off)
}

// useVolumes registers the volumes and returns an IPSW that holds them.
func useVolumes(t *testing.T, volumes fakeVolumes) string {
	t.Helper()
	previous := explore.RegisteredImageReader()
	explore.RegisterImageReader(volumes)
	t.Cleanup(func() {
		explore.RegisterImageReader(previous)
		for name, v := range volumes {
			if v.opened.Load() != v.closed.Load() {
				t.Errorf("%s: %d handles opened, %d closed", name, v.opened.Load(), v.closed.Load())
			}
		}
	})
	members := make(map[string][]byte)
	for name := range volumes {
		members[name] = []byte(name)
	}
	return writeIPSW(t, zip.Store, members)
}

func writeIPSW(t *testing.T, method uint16, members map[string][]byte) string {
	t.Helper()
	return writeOrderedIPSW(t, method, members, slices.Sorted(maps.Keys(members)))
}

func writeOrderedIPSW(
	t *testing.T, method uint16, members map[string][]byte, order []string,
) string {
	t.Helper()
	testutil.SetTempDir(t, t.TempDir())
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, name := range order {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(members[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "fake.ipsw")
	if err := os.WriteFile(name, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func localInfo(product string, images map[string]string) *info.Info {
	manifest := make(map[string]plist.IdentityManifest)
	for kind, name := range images {
		manifest[kind] = plist.IdentityManifest{Info: map[string]any{"Path": name}}
	}
	return &info.Info{Plists: &plist.Plists{BuildManifest: &plist.BuildManifest{
		ProductVersion: "27.0", SupportedProductTypes: []string{product},
		BuildIdentities: []plist.BuildIdentity{{Manifest: manifest}},
	}}}
}

func localMac() *info.Info {
	return localInfo("Mac99,1", map[string]string{
		"Cryptex1,SystemOS": systemDMG, "Cryptex1,RosettaOS": rosettaDMG,
	})
}

func localPhone() *info.Info {
	return localInfo("iPhone99,1", map[string]string{"Cryptex1,SystemOS": systemDMG})
}

func neverPick([]dscCandidate) ([]dscCandidate, error) {
	return nil, errors.New("unexpected cache picker")
}

func noMount(DscExtractionDMG) (string, func() error, error) {
	return "", nil, errors.New("unexpected mount")
}

// extractLocal is ExtractLocal with a picker of its own and no way to mount.
func extractLocal(
	ctx context.Context, i *info.Info, ipsw string, opts LocalDscOptions, pick dscCandidateSelector,
) ([]string, error) {
	return dscExtractor{pick: pick, mount: noMount}.extract(ctx, i, ipsw, opts)
}

func pickAll(candidates []dscCandidate) ([]dscCandidate, error) { return candidates, nil }

// treeOf maps every file below root to its content.
func treeOf(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := make(map[string]string)
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			tree[filepath.ToSlash(rel)] = "-> " + filepath.ToSlash(target)
			return err
		}
		data, err := os.ReadFile(name)
		tree[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return tree
}

func relPaths(t *testing.T, root string, paths []string) []string {
	t.Helper()
	rel := make([]string, 0, len(paths))
	for _, name := range paths {
		r, err := filepath.Rel(root, name)
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	return rel
}

func localMacVolumes() fakeVolumes {
	return fakeVolumes{
		systemDMG: {files: map[string]fakeFile{
			macCaches + "dyld_shared_cache_arm64e":                       textFile("arm"),
			macCaches + "dyld_shared_cache_arm64e.01":                    textFile("arm 1"),
			macCaches + "dyld_shared_cache_arm64e_x1":                    textFile("x1"),
			macCaches + "unrelated":                                      textFile("no"),
			"/System/DriverKit" + macCaches + "dyld_shared_cache_arm64e": textFile("driver"),
			"/Other" + macCaches + "dyld_shared_cache_arm64e":            textFile("elsewhere"),
		}},
		rosettaDMG: {files: map[string]fakeFile{
			macCaches + "aot_shared_cache.0":                              textFile("aot"),
			macCaches + "dyld_shared_cache_x86_64":                        textFile("x86"),
			"/System/x86Support" + macCaches + "dyld_shared_cache_x86_64": textFile("support"),
		}},
	}
}

func TestExtractLocalSelection(t *testing.T) {
	const arm, x86 = "dyld_shared_cache_arm64e", "dyld_shared_cache_x86_64"
	layout := strings.TrimPrefix(macCaches, "/")
	arches := func(names ...string) LocalDscOptions { return LocalDscOptions{Arches: names} }
	every := arches("arm64e", "x86_64")
	every.All = true
	for _, tc := range []struct {
		name string
		info *info.Info
		opts LocalDscOptions
		want []string // in order
	}{
		{"arm", localMac(), arches("arm64e"), []string{arm, arm + ".01"}},
		{"rosetta only", localMac(), arches("x86_64"), []string{x86}},
		{"aot", localMac(), arches("aot"), []string{"aot_shared_cache.0", x86}},
		{"mixed", localMac(), arches("x86_64", "arm64e"), []string{arm, arm + ".01", x86}},
		{"every kind", localMac(), every, []string{
			"System/DriverKit/" + layout + arm, layout + arm, layout + arm + ".01",
			layout + x86, "System/x86Support/" + layout + x86,
		}},
		{"DriverKit misses are optional", localMac(),
			LocalDscOptions{DriverKit: true}, []string{arm}},
		{"no filter outside macOS", localPhone(), arches("arm64"),
			[]string{arm, arm + ".01", arm + "_x1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipsw := useVolumes(t, localMacVolumes())
			tc.opts.Output, tc.opts.Folder = t.TempDir(), "99A1__Fake"
			pick := neverPick
			if len(tc.opts.Arches) == 0 {
				pick = pickAll
			}
			out, err := extractLocal(t.Context(), tc.info, ipsw, tc.opts, pick)
			root := filepath.Join(tc.opts.Output, tc.opts.Folder)
			if err != nil || !slices.Equal(relPaths(t, root, out), tc.want) {
				t.Fatalf("extracted %v, %v, want %v", out, err, tc.want)
			}
			if tree := treeOf(t, root); len(tree) != len(tc.want) {
				t.Fatalf("output holds %v, want %v", tree, tc.want)
			}
		})
	}
}

func TestExtractLocalMisses(t *testing.T) {
	empty := func() fakeVolumes { return fakeVolumes{systemDMG: {}, rosettaDMG: {}} }
	for _, tc := range []struct {
		name    string
		volumes fakeVolumes
		opts    LocalDscOptions
		want    error
	}{
		{"all empty", empty(), LocalDscOptions{DriverKit: true}, ErrNoDscFound},
		{"no cache", empty(), LocalDscOptions{}, ErrNoDscFound},
		{"no such architecture", localMacVolumes(),
			LocalDscOptions{Arches: []string{"arm64"}}, ErrNoDscForArch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipsw := useVolumes(t, tc.volumes)
			tc.opts.Output = filepath.Join(t.TempDir(), "output")
			out, err := extractLocal(t.Context(), localMac(), ipsw, tc.opts, neverPick)
			if !errors.Is(err, tc.want) || len(out) != 0 {
				t.Fatalf("extracted %v, %v, want %v", out, err, tc.want)
			}
			if _, err := os.Stat(tc.opts.Output); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("created the output folder: %v", err)
			}
		})
	}
}

// TestExtractLocalPicker checks that one picker offers the caches of every
// image, before anything is written, and that only the picked ones are.
func TestExtractLocalPicker(t *testing.T) {
	ipsw := useVolumes(t, localMacVolumes())
	output := filepath.Join(t.TempDir(), "output")
	var labels []string
	pick := func(candidates []dscCandidate) ([]dscCandidate, error) {
		if _, err := os.Stat(output); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("wrote before the selection: %v", err)
		}
		for _, c := range candidates {
			labels = append(labels, c.label())
		}
		return []dscCandidate{candidates[1], candidates[3]}, nil
	}
	_, err := extractLocal(t.Context(), localMac(), ipsw, LocalDscOptions{Output: output}, pick)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"SystemOS: " + macCaches + "dyld_shared_cache_arm64e",
		"SystemOS: " + macCaches + "dyld_shared_cache_arm64e.01",
		"SystemOS: " + macCaches + "dyld_shared_cache_arm64e_x1",
		"RosettaOS: " + macCaches + "aot_shared_cache.0",
		"RosettaOS: " + macCaches + "dyld_shared_cache_x86_64",
	}
	if !slices.Equal(labels, want) {
		t.Fatalf("picker offered %v, want %v", labels, want)
	}
	tree := map[string]string{"dyld_shared_cache_arm64e.01": "arm 1", "aot_shared_cache.0": "aot"}
	if got := treeOf(t, output); !maps.Equal(got, tree) {
		t.Fatalf("output %v, want %v", got, tree)
	}
}

// TestExtractLocalPickerEmpty covers an interrupted picker, which is no error, and
// one that ends with nothing selected.
func TestExtractLocalPickerEmpty(t *testing.T) {
	ipsw := useVolumes(t, localMacVolumes())
	opts := LocalDscOptions{Output: filepath.Join(t.TempDir(), "output")}
	for _, tc := range []struct {
		picked []dscCandidate
		want   error
	}{{nil, nil}, {[]dscCandidate{}, ErrNoDscFound}} {
		pick := func([]dscCandidate) ([]dscCandidate, error) { return tc.picked, nil }
		out, err := extractLocal(t.Context(), localMac(), ipsw, opts, pick)
		if !errors.Is(err, tc.want) || out != nil {
			t.Fatalf("picked %v: extracted %v, %v, want %v", tc.picked, out, err, tc.want)
		}
	}
	if _, err := os.Stat(opts.Output); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("created the output folder: %v", err)
	}
}

func TestCheckCanMount(t *testing.T) {
	reason := fmt.Errorf("%w: HFS+", explore.ErrUnsupportedImage)
	if err := checkCanMount("windows", reason); !errors.Is(err, explore.ErrUnsupportedImage) {
		t.Fatalf("Windows: %v", err)
	}
	for _, goos := range []string{"darwin", "linux"} {
		if err := checkCanMount(goos, reason); err != nil {
			t.Fatal(err)
		}
	}
}

func TestExtractLocalLegacyEncryptionDoesNotMount(t *testing.T) {
	name := filepath.Join(t.TempDir(), "encrypted")
	testutil.WriteEncryptedDMG(t, name, make([]byte, 4096))
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	ipsw := writeIPSW(t, zip.Deflate, map[string][]byte{systemDMG: data})
	_, err = ExtractLocal(t.Context(), localPhone(), ipsw, LocalDscOptions{Output: t.TempDir()})
	if !errors.Is(err, explore.ErrEncryptedImage) {
		t.Fatalf("encrypted image: %v", err)
	}
}

// TestExtractLocalBuiltInReader runs the whole extraction on a synthetic
// image without a registered reader. The image stands for the file system of
// firmware that has no SystemOS.
func TestExtractLocalBuiltInReader(t *testing.T) {
	previous := explore.RegisteredImageReader()
	explore.RegisterImageReader(nil)
	t.Cleanup(func() { explore.RegisterImageReader(previous) })
	image := testutil.APFSImage(t, map[string]string{
		iosCaches[1:] + "dyld_shared_cache_arm64":    "main",
		iosCaches[1:] + "dyld_shared_cache_arm64.01": strings.Repeat("sub", 5000),
		"System/Library/other":                       "no",
	})
	ipsw := writeIPSW(t, zip.Deflate, map[string][]byte{"filesystem.dmg": image})
	i := localInfo("iPhone99,1", map[string]string{"OS": "filesystem.dmg"})
	output := t.TempDir()
	if _, err := ExtractLocal(t.Context(), i, ipsw, LocalDscOptions{Output: output}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"dyld_shared_cache_arm64":    "main",
		"dyld_shared_cache_arm64.01": strings.Repeat("sub", 5000),
	}
	if got := treeOf(t, output); !maps.Equal(got, want) {
		t.Fatalf("output %v", slices.Sorted(maps.Keys(got)))
	}
	left, err := filepath.Glob(filepath.Join(os.TempDir(), "ipsw_*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("temp files left: %v, %v", left, err)
	}
}

func TestExtractLocalLinks(t *testing.T) {
	link := func(target string) fakeFile { return fakeFile{link: target} }
	const main = "dyld_shared_cache_arm64e"
	files := map[string]fakeFile{
		iosCaches + main:           textFile("main"),
		iosCaches + main + ".near": link(main),
		iosCaches + main + ".kin":  link("../../dyld/" + main),
		iosCaches + main + ".abs":  link("/System/Library/dyld/" + main),
		iosCaches + main + ".out":  link("../../../../../../../../System/Library/dyld/" + main),
		iosCaches + main + ".etc":  link("../../../../etc/passwd"),
		iosCaches + main + ".far":  link("unused/../../com.apple.dyld/./" + main),
		macCaches + main:           textFile("mac"),
	}
	for _, all := range []bool{false, true} {
		delete(files, macCaches+main)
		want := map[string]string{main: "main", main + ".near": "-> " + main}
		if all {
			files[macCaches+main] = textFile("mac")
			dir := iosCaches[1:]
			want = map[string]string{
				dir + main: "main", dir + main + ".near": "-> " + main, macCaches[1:] + main: "mac",
				dir + main + ".kin": "-> ../../dyld/" + main, dir + main + ".far": "-> " + main,
			}
		}
		ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: files}})
		opts := LocalDscOptions{Output: t.TempDir(), All: all}
		for range 2 { // a second run replaces the links of the first
			if _, err := ExtractLocal(t.Context(), localPhone(), ipsw, opts); err != nil {
				t.Fatal(err)
			}
			if got := treeOf(t, opts.Output); !maps.Equal(got, want) {
				t.Fatalf("all=%t: output %v, want %v", all, got, want)
			}
			for name := range want {
				if _, err := os.Stat(filepath.Join(opts.Output, name)); err != nil {
					t.Errorf("all=%t: %v", all, err)
				}
			}
		}
	}
}

// TestExtractLocalDanglingLinks checks that a link is extracted only together
// with the file it ends at.
func TestExtractLocalDanglingLinks(t *testing.T) {
	const arm, x1 = "dyld_shared_cache_arm64e", "dyld_shared_cache_arm64e_x1"
	link := func(target string) fakeFile { return fakeFile{link: target} }
	mac := map[string]fakeFile{macCaches + arm: textFile("arm"), macCaches + x1: link(arm)}
	phone := map[string]fakeFile{
		iosCaches + arm: textFile("arm"), iosCaches + arm + ".a": link(arm + ".b"),
		iosCaches + arm + ".b": link(arm), iosCaches + arm + ".gone": link(arm + ".missing"),
		iosCaches + arm + ".x": link(arm + ".y"), iosCaches + arm + ".y": link(arm + ".x"),
	}
	for _, tc := range []struct {
		name   string
		info   *info.Info
		files  map[string]fakeFile
		arches []string
		err    error
		want   map[string]string
	}{
		{"file left out", localMac(), mac, []string{"arm64e_x1"}, ErrNoDscFound, nil},
		{"file selected", localMac(), mac, []string{"arm64e_x1", "arm64e"}, nil,
			map[string]string{arm: "arm", x1: "-> " + arm}},
		{"chain, missing file and circle", localPhone(), phone, nil, nil,
			map[string]string{arm: "arm", arm + ".a": "-> " + arm + ".b", arm + ".b": "-> " + arm}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipsw := useVolumes(t, fakeVolumes{systemDMG: {files: tc.files}})
			opts := LocalDscOptions{Output: t.TempDir(), Arches: tc.arches}
			out, err := ExtractLocal(t.Context(), tc.info, ipsw, opts)
			if !errors.Is(err, tc.err) || len(out) != len(tc.want) {
				t.Fatalf("extracted %v, %v, want %v", out, err, tc.err)
			}
			if got := treeOf(t, opts.Output); !maps.Equal(got, tc.want) {
				t.Fatalf("output %v, want %v", got, tc.want)
			}
		})
	}
}

func TestExtractLocalFolderCycle(t *testing.T) {
	image := &dscImage{first: cyclicImage{}}
	_, err := findInImage(image, LocalDscOptions{})
	if err == nil || !strings.Contains(err.Error(), "contains itself") {
		t.Fatalf("cycle: %v", err)
	}
}

type cyclicImage struct{ explore.Image }

func (cyclicImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	path := []string{"System", "Library", "dyld", "loop", "loop"}
	return []explore.ImageEntry{{ID: (id + 1) % 5, Name: path[id], Kind: explore.Folder}}, nil
}
