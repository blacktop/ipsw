package dyld

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"

	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/utils"
)

// dscMounter mounts an unpacked DMG and returns the root of its file system.
// An error of unmount wraps utils.ErrMountCleanup.
type dscMounter func(DscExtractionDMG) (root string, unmount func() error, err error)

func mountLocalDMG(dmg DscExtractionDMG) (string, func() error, error) {
	mounted, err := mountDscDMG(dmg, "")
	if err != nil {
		return "", nil, err
	}
	return mounted.mountedRoot, mounted.close, nil
}

// mountImage serves an image from a mount. The caches in it are selected and
// published like those of an image that is read in place.
func (x dscExtractor) mountImage(
	ctx context.Context, source *explore.LocalImage, dmg DscExtractionDMG,
) (*dscImage, error) {
	dir, err := os.MkdirTemp("", "ipsw_extract_dyld")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory: %w", err)
	}
	image, err := x.mountFrom(ctx, dir, source, dmg)
	if err != nil {
		return nil, errors.Join(err, removeUnpacked(dir, err))
	}
	return image, nil
}

// removeUnpacked keeps the unpacked image when it is still mounted.
func removeUnpacked(dir string, unmounted error) error {
	if errors.Is(unmounted, utils.ErrMountCleanup) {
		return nil
	}
	return os.RemoveAll(dir)
}

func (x dscExtractor) mountFrom(
	ctx context.Context, dir string, source *explore.LocalImage, dmg DscExtractionDMG,
) (*dscImage, error) {
	name, err := source.Unpack(dir)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unpacked := dmg
	unpacked.Path = name
	folder, unmount, err := x.mount(unpacked)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, errors.Join(err, unmount())
	}
	volume := &mountedVolume{root: root, names: []string{"."}}
	open := func() (explore.Image, error) { return &mountedImage{mountedVolume: volume}, nil }
	return &dscImage{
		DscExtractionDMG: dmg,
		open:             open,
		first:            &mountedImage{mountedVolume: volume},
		release: func() error {
			err := errors.Join(root.Close(), unmount())
			return errors.Join(err, removeUnpacked(dir, err))
		},
	}, nil
}

// mountedVolume is what the handles on a mounted image share.
type mountedVolume struct {
	root *os.Root
	// names has the path of each file and folder at its id. It grows only while
	// the first handle, then the only one, searches the image.
	names []string
}

// mountedImage is an explore.Image on a mounted volume. A file it opened can be
// read until the next Open or Close.
type mountedImage struct {
	*mountedVolume
	file *os.File
}

func (m *mountedImage) ReadDir(id uint64) ([]explore.ImageEntry, error) {
	folder, err := m.root.Open(m.names[id])
	if err != nil {
		return nil, err
	}
	items, err := folder.ReadDir(-1)
	if err := errors.Join(err, folder.Close()); err != nil {
		return nil, err
	}
	entries := make([]explore.ImageEntry, 0, len(items))
	for _, item := range items {
		entry := explore.ImageEntry{ID: uint64(len(m.names)), Name: item.Name()}
		switch {
		case item.IsDir():
			entry.Kind = explore.Folder
		case item.Type()&fs.ModeSymlink != 0:
			entry.Kind = explore.Link
		}
		m.names = append(m.names, path.Join(m.names[id], item.Name()))
		entries = append(entries, entry)
	}
	return entries, nil
}

func (m *mountedImage) Stat(id uint64) (explore.ImageInfo, error) {
	stat, err := m.root.Lstat(m.names[id])
	if err != nil {
		return explore.ImageInfo{}, err
	}
	return explore.ImageInfo{Size: stat.Size(), Mode: stat.Mode(), ModTime: stat.ModTime()}, nil
}

func (m *mountedImage) Readlink(id uint64) (string, error) {
	return m.root.Readlink(m.names[id])
}

func (m *mountedImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if err := m.Close(); err != nil {
		return nil, 0, err
	}
	file, err := m.root.Open(m.names[id])
	if err != nil {
		return nil, 0, err
	}
	stat, err := file.Stat()
	if err != nil {
		return nil, 0, errors.Join(err, file.Close())
	}
	m.file = file
	return file, stat.Size(), nil
}

func (m *mountedImage) Close() error {
	if m.file == nil {
		return nil
	}
	file := m.file
	m.file = nil
	return file.Close()
}
