package ridiff

import "errors"

// ErrUnsupported asks RawImagePatch to use the platform patcher instead.
var ErrUnsupported = errors.New("unsupported raw image patch")

// Patcher applies patch to input, which is empty for a standalone patch.
// It may return ErrUnsupported only if it has left output untouched.
type Patcher func(input, patch, output string, verbose uint32) error

var patcher Patcher

// RegisterPatcher sets the preferred patcher during initialization.
func RegisterPatcher(p Patcher) { patcher = p }

// RawImagePatch rebuilds an APFS image at output from patch and an optional input image.
func RawImagePatch(input, patch, output string, verbose uint32) error {
	if patcher != nil {
		err := patcher(input, patch, output, verbose)
		if !errors.Is(err, ErrUnsupported) {
			return err
		}
	}
	return platformPatch(input, patch, output, verbose)
}
