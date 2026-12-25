package explore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// MaxImageLinks is MAXSYMLINKS of Darwin: a path that takes more links than
// that does not resolve on a mounted image either.
const MaxImageLinks = 32

var errIsFolder = fmt.Errorf("%w: is a folder", fs.ErrInvalid)

// ImageFS is the file system of a disk image as an fs.FS. Links are followed
// inside the image, never on this computer. It is used by one goroutine at a
// time and keeps the listings of the folders it was in until Close.
type ImageFS struct {
	image   Image
	root    uint64
	folders map[uint64][]ImageEntry // by name
}

// OpenVolume opens the disk image that the manifest of the IPSW at ipsw calls
// name, or mounts it if its format needs that. Each image has an AEA key of its
// own, so AEAKey is not used.
func OpenVolume(ctx context.Context, ipsw, name string, opts Options) (*ImageFS, error) {
	archive, err := openLocalIPSW(ctx, ipsw, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to open IPSW: %w", err)
	}
	image, root, err := archive.openOrMount(name)
	if err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	return newImageFS(volumeImage{image, archive}, root), nil
}

func (a *LocalIPSW) openOrMount(name string) (Image, uint64, error) {
	source, err := a.Image(name)
	if err != nil {
		return nil, 0, err
	}
	return source.OpenOrMount(MountDiskImage)
}

// volumeImage is the only image that is opened from its archive.
type volumeImage struct {
	Image
	archive *LocalIPSW
}

func (v volumeImage) Close() error { return errors.Join(v.Image.Close(), v.archive.Close()) }

func newImageFS(image Image, root uint64) *ImageFS {
	return &ImageFS{image: image, root: root, folders: make(map[uint64][]ImageEntry)}
}

// Close closes the image. Close its files first.
func (f *ImageFS) Close() error { return f.image.Close() }

// Open opens a folder or a regular file.
func (f *ImageFS) Open(name string) (fs.File, error) {
	file, err := f.open(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return file, nil
}

func (f *ImageFS) open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	node, err := f.find(name)
	if err != nil {
		return nil, err
	}
	info, err := f.image.Stat(node.ID)
	if err != nil {
		return nil, err
	}
	stat := imageFileInfo{name: path.Base(name), info: info}
	if node.Kind == Folder {
		entries, err := f.list(node.ID)
		if err != nil {
			return nil, err
		}
		return &openFolder{stat: stat, image: f.image, entries: entries}, nil
	}
	content, err := openRegular(f.image, node.ID, info)
	if err != nil {
		return nil, err
	}
	stat.info.Size = content.Size
	return &openFile{io.NewSectionReader(content, 0, content.Size), content, stat}, nil
}

// ReadDir lists a folder by name.
func (f *ImageFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := f.readDir(name)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return dirEntries(f.image, entries), nil
}

func (f *ImageFS) readDir(name string) ([]ImageEntry, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	node, err := f.find(name)
	if err != nil {
		return nil, err
	}
	if node.Kind != Folder {
		return nil, fmt.Errorf("%w: not a folder", fs.ErrInvalid)
	}
	return f.list(node.ID)
}

// ReadFile returns a file's bytes.
func (f *ImageFS) ReadFile(name string) ([]byte, error) {
	data, err := f.readFile(name)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: err}
	}
	return data, nil
}

func (f *ImageFS) readFile(name string) ([]byte, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	node, err := f.find(name)
	if err != nil {
		return nil, err
	}
	if node.Kind == Folder {
		return nil, errIsFolder
	}
	return ReadImageFile(f.image, node.ID)
}

// ReadImageFile returns the bytes of a regular file of an image. The result
// grows as bytes arrive, so a size a damaged image declares allocates nothing.
func ReadImageFile(image Image, id uint64) ([]byte, error) {
	info, err := image.Stat(id)
	if err != nil {
		return nil, err
	}
	content, err := openRegular(image, id, info)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.NewSectionReader(content, 0, content.Size))
	if err == nil && int64(len(data)) != content.Size {
		err = io.ErrUnexpectedEOF
	}
	return data, errors.Join(err, content.close())
}

// openRegular opens a file that no other one ends. It refuses a device or a
// pipe, which can block or have side effects on a mount.
func openRegular(image Image, id uint64, info ImageInfo) (*Content, error) {
	if !info.Mode.IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", fs.ErrInvalid)
	}
	if volume, ok := image.(volumeImage); ok {
		image = volume.Image
	}
	if owner, ok := image.(mountOwner); ok {
		image = owner.Image
	}
	if mounted, ok := image.(*mountedImage); ok {
		file, size, err := mounted.openFile(id)
		return &Content{ReaderAt: file, Size: size, closer: file}, err
	}
	content, size, err := image.Open(id)
	return &Content{ReaderAt: content, Size: size}, err
}

// list returns the entries of a folder by name.
func (f *ImageFS) list(id uint64) ([]ImageEntry, error) {
	if entries, ok := f.folders[id]; ok {
		return entries, nil
	}
	entries, err := f.image.ReadDir(id)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Name == "." || strings.Contains(entry.Name, "/") || !fs.ValidPath(entry.Name) {
			return nil, fmt.Errorf("invalid entry %q", entry.Name)
		}
	}
	slices.SortFunc(entries, func(a, b ImageEntry) int { return strings.Compare(a.Name, b.Name) })
	f.folders[id] = entries
	return entries, nil
}

// imageNode is an entry at its real path, which has no links in it.
type imageNode struct {
	ImageEntry
	parent *imageNode
}

// find follows a path from the root, and the links on it.
func (f *ImageFS) find(name string) (*imageNode, error) {
	root := &imageNode{ImageEntry: ImageEntry{ID: f.root, Kind: Folder}}
	at, links := root, 0
	for names := strings.Split(name, "/"); len(names) > 0; {
		next, err := f.enter(at, names[0])
		if err != nil {
			return nil, err
		}
		names = names[1:]
		if next.Kind != Link {
			at = next
			continue
		}
		if links++; links > MaxImageLinks {
			return nil, fmt.Errorf("%w: more than %d links", fs.ErrInvalid, MaxImageLinks)
		}
		target, err := f.image.Readlink(next.ID)
		if err != nil {
			return nil, err
		}
		if target == "" {
			return nil, fmt.Errorf("%w: empty link", fs.ErrNotExist)
		}
		if path.IsAbs(target) {
			at = root
		}
		names = append(strings.Split(target, "/"), names...)
	}
	return at, nil
}

// enter follows one name of a path. The parts of an absolute link, "a//b" and
// "a/" can be empty.
func (f *ImageFS) enter(at *imageNode, name string) (*imageNode, error) {
	if at.Kind != Folder {
		return nil, fs.ErrNotExist
	}
	switch name {
	case "", ".":
		return at, nil
	case "..":
		if at.parent == nil {
			return nil, fmt.Errorf("%w: outside the image", fs.ErrNotExist)
		}
		return at.parent, nil
	}
	entries, err := f.list(at.ID)
	if err != nil {
		return nil, err
	}
	n, found := slices.BinarySearchFunc(entries, name, func(e ImageEntry, name string) int {
		return strings.Compare(e.Name, name)
	})
	if !found {
		return nil, fs.ErrNotExist
	}
	return at.child(entries[n])
}

// child refuses a folder that a damaged image has inside itself, where a walk
// would never end.
func (n *imageNode) child(entry ImageEntry) (*imageNode, error) {
	for above := n; entry.Kind == Folder && above != nil; above = above.parent {
		if above.ID == entry.ID {
			return nil, fmt.Errorf("folder %q contains itself", entry.Name)
		}
	}
	return &imageNode{ImageEntry: entry, parent: n}, nil
}

type imageFileInfo struct {
	name string
	info ImageInfo
}

func (i imageFileInfo) Name() string       { return i.name }
func (i imageFileInfo) Size() int64        { return i.info.Size }
func (i imageFileInfo) Mode() fs.FileMode  { return i.info.Mode }
func (i imageFileInfo) ModTime() time.Time { return i.info.ModTime }
func (i imageFileInfo) IsDir() bool        { return i.info.Mode.IsDir() }
func (i imageFileInfo) Sys() any           { return nil }

type openFile struct {
	*io.SectionReader
	content *Content
	stat    imageFileInfo
}

func (f *openFile) Stat() (fs.FileInfo, error) { return f.stat, nil }
func (f *openFile) Close() error               { return f.content.close() }

type openFolder struct {
	image   Image
	stat    imageFileInfo
	entries []ImageEntry // still to return
}

func (f *openFolder) Stat() (fs.FileInfo, error) { return f.stat, nil }
func (f *openFolder) Close() error               { return nil }

func (f *openFolder) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: f.stat.name, Err: errIsFolder}
}

func (f *openFolder) ReadDir(n int) ([]fs.DirEntry, error) {
	count := len(f.entries)
	if n > 0 {
		if count == 0 {
			return nil, io.EOF
		}
		count = min(n, count)
	}
	entries := dirEntries(f.image, f.entries[:count])
	f.entries = f.entries[count:]
	return entries, nil
}

func dirEntries(image Image, entries []ImageEntry) []fs.DirEntry {
	rows := make([]fs.DirEntry, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, imageDirEntry{image: image, entry: entry})
	}
	return rows
}

// imageDirEntry is a row of a folder. The Type of a device, a socket or the
// like is that of a regular file, as an Image tells them apart only in Stat.
type imageDirEntry struct {
	image Image
	entry ImageEntry
}

func (e imageDirEntry) Name() string { return e.entry.Name }
func (e imageDirEntry) IsDir() bool  { return e.entry.Kind == Folder }

func (e imageDirEntry) Type() fs.FileMode {
	switch e.entry.Kind {
	case Folder:
		return fs.ModeDir
	case Link:
		return fs.ModeSymlink
	default:
		return 0
	}
}

// Info opens a regular file if only that tells its size.
func (e imageDirEntry) Info() (fs.FileInfo, error) {
	info, err := e.image.Stat(e.entry.ID)
	if err == nil && info.Size < 0 && info.Mode.IsRegular() {
		info.Size, err = regularSize(e.image, e.entry.ID, info)
	}
	return imageFileInfo{name: e.entry.Name, info: info}, err
}

func regularSize(image Image, id uint64, info ImageInfo) (int64, error) {
	content, err := openRegular(image, id, info)
	if err != nil {
		return 0, err
	}
	return content.Size, content.close()
}
