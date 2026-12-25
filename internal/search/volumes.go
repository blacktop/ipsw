package search

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/explore"
)

// Volumes scans the disk images of a local IPSW. It reads them in place and
// mounts only those in a format that needs it.
type Volumes struct {
	archive *explore.LocalIPSW
	mount   explore.Mounter
}

// mounter is replaced only in tests.
var mounter explore.Mounter = explore.MountDiskImage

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
func (v *Volumes) ForEachMacho(dmg string, visit MachoVisitor) (err error) {
	source, err := v.archive.Image(dmg)
	if err != nil {
		return err
	}
	image, root, mounted, err := source.OpenShared(scanImageOptions, v.mount)
	if err != nil {
		return err
	}
	if mounted != nil {
		defer func() { err = withCleanup(err, mounted.Close()) }()
		return walkMounted(mounted.Root, visit)
	}
	return scanImage(source, imageHandle{image, root, new(sync.Mutex)}, visit)
}

// forEachFile visits every file of the disk image the manifest calls dmg, in
// the order WalkFilesInRoot has on a mount.
func (v *Volumes) forEachFile(
	dmg string, visit func(image explore.Image, file imageFile) error,
) (err error) {
	source, err := v.archive.Image(dmg)
	if err != nil {
		return err
	}
	image, root, err := source.OpenOrMount(v.mount)
	if err != nil {
		return err
	}
	defer func() { err = withCleanup(err, image.Close()) }()
	tree, err := listImage([]imageHandle{{Image: image, root: root}})
	if err != nil {
		return err
	}
	return tree.walk(func(file imageFile) error { return visit(image, file) })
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
