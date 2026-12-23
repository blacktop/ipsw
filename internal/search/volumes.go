package search

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/utils"
)

// Volumes scans the disk images of a local IPSW. It reads them in place and
// mounts only those in a format that needs it.
type Volumes struct {
	archive *explore.LocalIPSW
	mount   volumeMounter
}

// volumeMounter mounts an unpacked disk image and returns its mount point. An
// error of unmount wraps utils.ErrMountCleanup.
type volumeMounter func(image string) (mountPoint string, unmount func() error, err error)

// mounter is replaced only in tests.
var mounter volumeMounter = mountVolume

// OpenVolumes opens the IPSW at name. pemDB is the AEA private-key database,
// or empty.
func OpenVolumes(name, pemDB string) (*Volumes, error) {
	archive, err := explore.OpenLocalIPSW(context.Background(), name, pemDB)
	if err != nil {
		return nil, fmt.Errorf("failed to open IPSW: %w", err)
	}
	return &Volumes{archive: archive, mount: mounter}, nil
}

// Close closes the IPSW and removes what was unpacked from it.
func (v *Volumes) Close() error { return v.archive.Close() }

// ForEachMacho visits the Mach-Os in the disk image the manifest calls dmg.
// The scan ends at the first error of the visitor. It also ends when the image
// cannot be read, so that a scan without an error has seen every file.
func (v *Volumes) ForEachMacho(dmg string, visit MachoVisitor) error {
	source, err := v.archive.Image(dmg)
	if err != nil {
		return err
	}
	first, err := openHandle(source)
	if errors.Is(err, explore.ErrUnsupportedImage) {
		if err := checkCanMount(runtime.GOOS, err); err != nil {
			return err
		}
		log.Debugf("Cannot read the image in place, trying a mount: %v", err)
		return v.scanMounted(source, visit)
	}
	if err != nil {
		return err
	}
	return scanImage(source, first, visit)
}

// checkCanMount returns the reason a mount is needed as the error on systems
// that have no way to mount a disk image.
func checkCanMount(goos string, reason error) error {
	if goos == "windows" {
		return fmt.Errorf("this image cannot be read on Windows: %w", reason)
	}
	return nil
}

// scanMounted unpacks and mounts the image that was found, whose name and key
// are not looked up again.
func (v *Volumes) scanMounted(source *explore.LocalImage, visit MachoVisitor) (err error) {
	dir, err := os.MkdirTemp("", "ipsw_search")
	if err != nil {
		return fmt.Errorf("failed to create temporary directory: %w", err)
	}
	unmount := func() error { return nil }
	defer func() {
		cleanup := unmount()
		if cleanup == nil { // else the image is still in use
			cleanup = os.RemoveAll(dir)
		}
		err = withCleanup(err, cleanup)
	}()
	image, err := source.Unpack(dir)
	if err != nil {
		return err
	}
	mountPoint, detach, err := v.mount(image)
	if err != nil {
		return fmt.Errorf("failed to mount DMG: %w", err)
	}
	unmount = detach
	return walkMounted(utils.MountedFilesystemRoot(mountPoint), visit)
}

func mountVolume(image string) (string, func() error, error) {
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

// withCleanup adds a failure of the cleanup to the error of a scan. It is also
// logged then, since a caller that ended the scan itself ignores that error.
func withCleanup(err, cleanup error) error {
	if cleanup == nil {
		return err
	}
	if err != nil {
		log.WithError(cleanup).Error("failed to clean up after a scan")
	}
	return errors.Join(err, cleanup)
}
