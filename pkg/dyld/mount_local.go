package dyld

import (
	"errors"

	"github.com/blacktop/ipsw/internal/explore"
)

// dscMounter is an explore.Mounter that is also told which image it mounts.
type dscMounter func(DscExtractionDMG) (mountPoint string, unmount func() error, err error)

func mountLocalDMG(dmg DscExtractionDMG) (string, func() error, error) {
	return explore.MountDiskImage(dmg.Path)
}

// mounter mounts what was unpacked from the planned DMG.
func (x dscExtractor) mounter(dmg DscExtractionDMG) explore.Mounter {
	return func(image string) (string, func() error, error) {
		unpacked := dmg
		unpacked.Path = image
		return x.mount(unpacked)
	}
}

// mountedImage serves an image from its mount. The caches in it are selected
// and published like those of an image that is read in place.
func mountedImage(dmg DscExtractionDMG, mounted *explore.ImageMount) (*dscImage, error) {
	first, err := mounted.Image()
	if err != nil {
		return nil, errors.Join(err, mounted.Close())
	}
	return &dscImage{
		DscExtractionDMG: dmg, open: mounted.Image, first: first, release: mounted.Close,
	}, nil
}
