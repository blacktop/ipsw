//go:build !darwin || !cgo

package ridiff

import "errors"

// RawImagePatch rebuilds an APFS image at output from patch and an optional input image.
func RawImagePatch(input, patch, output string, verbose uint32) error {
	err := errors.New("RawImagePatch: only supported on darwin")
	return fallbackPatch(input, patch, output, verbose, err)
}
