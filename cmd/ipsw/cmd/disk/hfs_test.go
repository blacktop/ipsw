package disk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/blacktop/go-apfs/pkg/disk/hfsplus"
)

const hfsTestBlock = 4096

// hfsNode is a folder when id is set, else a file that contains its own name.
type hfsNode struct {
	parent, id hfsplus.CatalogNodeID
	name       string
}

func encode(t *testing.T, values ...any) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, value := range values {
		if err := binary.Write(&buf, binary.BigEndian, value); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// hfsImage lays out a volume whose catalog, one header node and one leaf, is in
// blocks 1 and 2. The contents of file n are in block 3+n.
func hfsImage(t *testing.T, nodes ...hfsNode) []byte {
	t.Helper()
	image := make([]byte, (3+len(nodes))*hfsTestBlock)
	header := hfsplus.VolumeHeader{Signature: hfsplus.HFSPlusSigWord, BlockSize: hfsTestBlock}
	header.CatalogFile.LogicalSize = 2 * hfsTestBlock
	header.CatalogFile.TotalBlocks = 2
	header.CatalogFile.Extents[0] = hfsplus.ExtentDescriptor{StartBlock: 1, BlockCount: 2}
	copy(image[1024:], encode(t, header))
	copy(image[hfsTestBlock:], encode(t,
		hfsplus.BTNodeDescriptor{Kind: hfsplus.BTHeaderNodeKind},
		hfsplus.BTHeaderRec{RootNode: 1, NodeSize: hfsTestBlock}))

	leaf := image[2*hfsTestBlock : 3*hfsTestBlock]
	used := copy(leaf, encode(t, hfsplus.BTNodeDescriptor{
		Kind: hfsplus.BTLeafNodeKind, NumRecords: uint16(len(nodes)),
	}))
	for n, node := range nodes {
		binary.BigEndian.PutUint16(leaf[len(leaf)-2*(n+1):], uint16(used))
		name := utf16.Encode([]rune(node.name))
		used += copy(leaf[used:], encode(t,
			uint16(6+2*len(name)), node.parent, uint16(len(name)), name))
		if node.id != 0 {
			used += copy(leaf[used:], encode(t, hfsplus.HFSPlusCatalogFolder{
				RecordType: hfsplus.HFSPlusFolderRecord, FolderID: node.id,
			}))
			continue
		}
		file := hfsplus.HFSPlusCatalogFile{RecordType: hfsplus.HFSPlusFileRecord}
		file.DataFork.LogicalSize = uint64(copy(image[(3+n)*hfsTestBlock:], node.name))
		file.DataFork.Extents[0] = hfsplus.ExtentDescriptor{
			StartBlock: uint32(3 + n), BlockCount: 1,
		}
		used += copy(leaf[used:], encode(t, file))
	}
	return image
}

func hfsFiles(t *testing.T, image []byte) []*hfsplus.FileRecord {
	t.Helper()
	name := filepath.Join(t.TempDir(), "test.hfs")
	if err := os.WriteFile(name, image, 0o600); err != nil {
		t.Fatal(err)
	}
	files, closeImage, err := openHFS(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeImage() })
	return files
}

// hfsOutput makes base/out, with links to base/outside and to the file in it.
func hfsOutput(t *testing.T) (base, out string) {
	t.Helper()
	base = t.TempDir()
	out = filepath.Join(base, "out")
	kept := filepath.Join(base, "outside", "kept")
	for _, err := range []error{
		os.Mkdir(out, 0o750), os.Mkdir(filepath.Dir(kept), 0o750),
		os.WriteFile(kept, []byte("old"), 0o600),
		os.Symlink(filepath.Dir(kept), filepath.Join(out, "alias")),
		os.Symlink(kept, filepath.Join(out, "link")),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return base, out
}

func wantContents(t *testing.T, name, want string) {
	t.Helper()
	if got, err := os.ReadFile(name); err != nil || string(got) != want {
		t.Errorf("%s = %q, %v, want %q", name, got, err, want)
	}
}

// wantConfined requires base to hold no more than hfsOutput put there.
func wantConfined(t *testing.T, base string) {
	t.Helper()
	wantContents(t, filepath.Join(base, "outside", "kept"), "old")
	for dir, count := range map[string]int{base: 2, filepath.Join(base, "outside"): 1} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != count {
			t.Errorf("%s holds %v, %v, want %d entries", dir, entries, err, count)
		}
	}
}

func TestExtractHFS(t *testing.T) {
	const root = hfsplus.HFSRootFolderID
	files := hfsFiles(t, hfsImage(t,
		hfsNode{root, 0, "link"},
		hfsNode{root, 20, "Größe"}, hfsNode{20, 21, "日本"}, hfsNode{21, 0, "файл..txt"}))
	for flat, names := range map[bool]map[string]string{
		false: {"link": "link", "Größe/日本/файл..txt": "файл..txt"},
		true:  {"link": "link", "файл..txt": "файл..txt"},
	} {
		base, out := hfsOutput(t)
		if err := extractHFS(files, out, flat); err != nil {
			t.Fatal(err)
		}
		for name, want := range names {
			wantContents(t, filepath.Join(out, name), want)
		}
		wantConfined(t, base) // The link was replaced, not followed.
	}

	t.Chdir(t.TempDir())
	if err := extractHFS(files, "", true); err != nil {
		t.Fatal(err)
	}
	wantContents(t, "link", "link")
}

func TestExtractHFSRefusesNames(t *testing.T) {
	const root = hfsplus.HFSRootFolderID
	for _, nodes := range [][]hfsNode{
		{{root, 0, ".."}},
		{{root, 0, "."}},
		{{root, 0, ""}},
		{{root, 20, ".."}, {20, 0, "new"}},
		{{root, 20, "."}, {20, 0, "new"}},
	} {
		t.Run("open/"+nodes[len(nodes)-1].name, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "bad.hfs")
			if err := os.WriteFile(name, hfsImage(t, nodes...), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, closeImage, err := openHFS(name); err == nil {
				_ = closeImage()
				t.Fatalf("openHFS succeeded, want unsafe catalog name error")
			}
		})
	}
	for _, path := range []string{
		"/../outside/kept",
		"/../new",
		"/..",
		"/.",
		"/",
		"",
		"/a/../b",
		"/a\x00b",
		"/dir/../../new",
		"/dir\x00/new",
	} {
		t.Run("output/"+path, func(t *testing.T) {
			for _, flat := range []bool{false, true} {
				if _, err := hfsOutputName(path, flat); err == nil || !strings.Contains(err.Error(), "invalid name") {
					t.Errorf("flat=%t: hfsOutputName(%q) error = %v, want invalid name", flat, path, err)
				}
			}
		})
	}
	if runtime.GOOS != "windows" {
		// HFS+ stores POSIX ':' as '/' and maps NUL to U+2400; verify both stay confined.
		for _, nodes := range [][]hfsNode{
			{{root, 0, "../outside/kept"}},
			{{root, 0, "a\x00b"}},
		} {
			files := hfsFiles(t, hfsImage(t, nodes...))
			base, out := hfsOutput(t)
			if err := extractHFS(files, out, false); err != nil {
				t.Fatalf("extractHFS(%q): %v", nodes[0].name, err)
			}
			wantConfined(t, base)
		}
	}
}

// HFS+ stores the ':' of a POSIX name as '/'.
func TestExtractHFSColonNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such names")
	}
	const root = hfsplus.HFSRootFolderID
	files := hfsFiles(t, hfsImage(t,
		hfsNode{root, 0, "a/b"}, hfsNode{root, 0, "/"},
		hfsNode{root, 20, "man3"}, hfsNode{20, 0, "File//Spec.3pm"}))
	for flat, names := range map[bool]map[string]string{
		false: {"a:b": "a/b", ":": "/", "man3/File::Spec.3pm": "File//Spec.3pm"},
		true:  {"a:b": "a/b", ":": "/", "File::Spec.3pm": "File//Spec.3pm"},
	} {
		out := t.TempDir()
		if err := extractHFS(files, out, flat); err != nil {
			t.Fatal(err)
		}
		for name, want := range names {
			wantContents(t, filepath.Join(out, name), want)
		}
	}
}

// The library joins names with the separator of the host.
func TestHFSOutputNameHostSeparator(t *testing.T) {
	path := filepath.Join("/dir", "sub", "file")
	name, err := hfsOutputName(path, false)
	if want := filepath.Join("dir", "sub", "file"); err != nil || name != want {
		t.Errorf("name of %s = %q, %v, want %q", path, name, err, want)
	}
}

func TestExtractHFSRefusesLinkedFolder(t *testing.T) {
	for _, name := range []string{"kept", "new"} {
		files := hfsFiles(t, hfsImage(t,
			hfsNode{hfsplus.HFSRootFolderID, 20, "alias"}, hfsNode{20, 0, name}))
		base, out := hfsOutput(t)
		if err := extractHFS(files, out, false); err == nil {
			t.Errorf("wrote %s through a link that leads outside", name)
		}
		wantConfined(t, base)
	}
}

func TestExtractHFSKeepsFileOnShortData(t *testing.T) {
	image := hfsImage(t, hfsNode{hfsplus.HFSRootFolderID, 0, "file"})
	files := hfsFiles(t, image[:3*hfsTestBlock+2])
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "file"), []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extractHFS(files, out, false); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("error = %v, want io.ErrUnexpectedEOF", err)
	}
	wantContents(t, filepath.Join(out, "file"), "previous")
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 1 {
		t.Errorf("output holds %v, %v, want one file", entries, err)
	}
}

// One file that cannot be read must not cost the others.
func TestExtractHFSContinuesAfterFailure(t *testing.T) {
	const root = hfsplus.HFSRootFolderID
	files := hfsFiles(t, hfsImage(t,
		hfsNode{root, 0, "short"}, hfsNode{root, 20, "alias"}, hfsNode{20, 0, "escaped"}, hfsNode{root, 0, "last"}))
	files[0].FileInfo.DataFork.LogicalSize = 2 * hfsTestBlock // It has one block.
	base, out := hfsOutput(t)
	err := extractHFS(files, out, false)
	if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "alias/escaped") {
		t.Errorf("error = %v, want both failures", err)
	}
	wantContents(t, filepath.Join(out, "last"), "last")
	wantConfined(t, base)
}
