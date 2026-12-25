package explore

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/utils"
)

// Mounter mounts an unpacked disk image and returns its mount point. An error
// of unmount wraps utils.ErrMountCleanup.
type Mounter func(image string) (mountPoint string, unmount func() error, err error)

// MountDiskImage is the Mounter of this system.
func MountDiskImage(image string) (string, func() error, error) {
	utils.Indent(log.Debug, 2)("Mounting " + image)
	m, err := utils.MountDMG(image, "")
	if err != nil {
		return "", nil, err
	}
	return m.MountPoint, func() error {
		if m.AlreadyMounted {
			return nil
		}
		utils.Indent(log.Debug, 2)("Unmounting " + image)
		err := utils.Retry(3, 2*time.Second, func() error { return m.Unmount(true) })
		if err != nil {
			return fmt.Errorf("%w: failed to unmount %s at %s: %w",
				utils.ErrMountCleanup, image, m.MountPoint, err)
		}
		return nil
	}, nil
}

// CheckCanMount returns the reason a mount is needed as the error on systems
// that have no way to mount a disk image.
func CheckCanMount(goos string, reason error) error {
	if goos == "windows" {
		return fmt.Errorf("this image cannot be read on Windows: %w", reason)
	}
	return nil
}

// loneHandle lets the only handle on an image use as many threads as its reader
// likes.
var loneHandle = ImageOpenOptions{CacheBytes: 64 << 20}

// OpenOrMount is Open for a caller that needs one handle. An image in a format
// that no reader takes is mounted, and unmounted when the handle is closed.
func (m *LocalImage) OpenOrMount(mount Mounter) (Image, uint64, error) {
	image, root, mounted, err := m.OpenShared(loneHandle, mount)
	if err != nil || mounted == nil {
		return image, root, err
	}
	image, err = mounted.Image()
	if err != nil {
		return nil, 0, errors.Join(err, mounted.Close())
	}
	return mountOwner{image, mounted}, 0, nil
}

// OpenShared is Open for a caller that needs more handles. An image in a format
// that no reader takes is mounted: mounted, which is nil otherwise, then stands
// in for the handle. Any other failure to open the image, and every later one,
// is final.
func (m *LocalImage) OpenShared(
	opts ImageOpenOptions, mount Mounter,
) (image Image, root uint64, mounted *ImageMount, err error) {
	image, root, err = m.Open(opts)
	if errors.Is(err, ErrUnsupportedImage) {
		mounted, err = m.mount(err, mount)
	}
	return image, root, mounted, err
}

// mountOwner is the only handle on a mount.
type mountOwner struct {
	Image
	mount *ImageMount
}

// ReadDir leaves out what is in a folder that denies access, as a walk of a
// mount does. Readers that work in place never deny it.
func (m mountOwner) ReadDir(id uint64) ([]ImageEntry, error) {
	entries, err := m.Image.ReadDir(id)
	if id != 0 && errors.Is(err, fs.ErrPermission) {
		log.Debugf("skipping folder due to permission denied: %v", err)
		return nil, nil
	}
	return entries, err
}

func (m mountOwner) Close() error { return errors.Join(m.Image.Close(), m.mount.Close()) }

// ImageMount is a disk image that was unpacked and mounted.
type ImageMount struct {
	Root string // folder of the image's file system

	dir     string // holds the unpacked image
	unmount func() error
	volume  *mountedVolume // nil before the first handle
}

// mount unpacks and mounts the image, whose name and key are not looked up
// again. reason is the ErrUnsupportedImage that Open returned.
func (m *LocalImage) mount(reason error, mount Mounter) (*ImageMount, error) {
	if err := m.ctx.Err(); err != nil {
		return nil, err
	}
	if err := CheckCanMount(runtime.GOOS, reason); err != nil {
		return nil, err
	}
	log.Debugf("Cannot read the image in place, trying a mount: %v", reason)
	dir, err := os.MkdirTemp("", "ipsw_mount")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory: %w", err)
	}
	mounted, err := m.mountFrom(dir, mount)
	if err != nil {
		return nil, errors.Join(err, removeUnpacked(dir, err))
	}
	return mounted, nil
}

func (m *LocalImage) mountFrom(dir string, mount Mounter) (*ImageMount, error) {
	name, err := m.Unpack(dir)
	if err != nil {
		return nil, err
	}
	if err := m.ctx.Err(); err != nil {
		return nil, err
	}
	mountPoint, unmount, err := mount(name)
	if err != nil {
		return nil, fmt.Errorf("failed to mount DMG: %w", err)
	}
	return &ImageMount{
		Root: utils.MountedFilesystemRoot(mountPoint), dir: dir, unmount: unmount,
	}, nil
}

// removeUnpacked keeps the unpacked image when it is still mounted.
func removeUnpacked(dir string, unmounted error) error {
	if errors.Is(unmounted, utils.ErrMountCleanup) {
		return nil
	}
	return os.RemoveAll(dir)
}

// Image returns one more handle on the mount. The id of its root is 0. Close
// every handle before the mount.
func (m *ImageMount) Image() (Image, error) {
	if m.volume == nil {
		root, err := os.OpenRoot(m.Root)
		if err != nil {
			return nil, err
		}
		m.volume = &mountedVolume{root: root, names: []string{"."}}
	}
	return &mountedImage{mountedVolume: m.volume}, nil
}

// Close unmounts the image and removes what was unpacked. An image that stays
// mounted keeps its file.
func (m *ImageMount) Close() error {
	var err error
	if m.volume != nil {
		err = m.volume.root.Close()
	}
	err = errors.Join(err, m.unmount())
	return errors.Join(err, removeUnpacked(m.dir, err))
}

// mountedVolume is what the handles on a mounted image share.
type mountedVolume struct {
	root *os.Root
	// names has the path of each file and folder at its id. It grows only while
	// the first handle, then the only one, searches the image.
	names []string
}

// mountedImage is an Image on a mounted volume. A file it opened can be read
// until the next Open or Close. Nothing outside the volume can be opened.
type mountedImage struct {
	*mountedVolume
	file *os.File
}

func (m *mountedImage) ReadDir(id uint64) ([]ImageEntry, error) {
	folder, err := m.root.Open(m.names[id])
	if err != nil {
		return nil, err
	}
	items, err := folder.ReadDir(-1)
	if err := errors.Join(err, folder.Close()); err != nil {
		return nil, err
	}
	entries := make([]ImageEntry, 0, len(items))
	for _, item := range items {
		entry := ImageEntry{ID: uint64(len(m.names)), Name: item.Name()}
		switch {
		case item.IsDir():
			entry.Kind = Folder
		case item.Type()&fs.ModeSymlink != 0:
			entry.Kind = Link
		}
		m.names = append(m.names, path.Join(m.names[id], item.Name()))
		entries = append(entries, entry)
	}
	return entries, nil
}

func (m *mountedImage) Stat(id uint64) (ImageInfo, error) {
	stat, err := m.root.Lstat(m.names[id])
	if err != nil {
		return ImageInfo{}, err
	}
	return ImageInfo{Size: stat.Size(), Mode: stat.Mode(), ModTime: stat.ModTime()}, nil
}

func (m *mountedImage) Readlink(id uint64) (string, error) {
	return m.root.Readlink(m.names[id])
}

func (m *mountedImage) Open(id uint64) (io.ReaderAt, int64, error) {
	if err := m.Close(); err != nil {
		return nil, 0, err
	}
	file, size, err := m.openFile(id)
	if err != nil {
		return nil, 0, err
	}
	m.file = file
	return file, size, nil
}

// openFile is Open for a file that the caller closes.
func (m *mountedVolume) openFile(id uint64) (*os.File, int64, error) {
	file, err := m.root.Open(m.names[id])
	if err != nil {
		return nil, 0, err
	}
	stat, err := file.Stat()
	if err != nil {
		return nil, 0, errors.Join(err, file.Close())
	}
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
