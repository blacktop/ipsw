package ridiff

import "errors"

// ErrUnsupported indicates the registered patcher cannot apply this patch.
var ErrUnsupported = errors.New("unsupported raw image patch")

// Patcher applies patch to input, which is empty for a standalone patch.
// It may return ErrUnsupported only if it has left output untouched.
type Patcher func(input, patch, output string, verbose uint32) error

var patcher Patcher

// RegisterPatcher sets the first patcher tried by RawImagePatch during initialization.
// A nil patcher or ErrUnsupported leaves the patch to the system where available.
func RegisterPatcher(p Patcher) { patcher = p }

// On platforms without a system patcher, preserve the platform diagnostic.
func fallbackPatch(input, patch, output string, verbose uint32, unavailable error) error {
	if patcher != nil {
		err := patcher(input, patch, output, verbose)
		if !errors.Is(err, ErrUnsupported) {
			return err
		}
	}
	return unavailable
}
