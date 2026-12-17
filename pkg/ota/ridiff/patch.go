package ridiff

import "errors"

// ErrUnsupported indicates the registered patcher cannot apply this patch.
var ErrUnsupported = errors.New("unsupported raw image patch")

// Patcher applies patch to input, which is empty for a standalone patch.
// It may return ErrUnsupported only if it has left output untouched.
type Patcher func(input, patch, output string, verbose uint32) error

var patcher Patcher

// RegisterPatcher sets the fallback patcher during initialization.
func RegisterPatcher(p Patcher) { patcher = p }

// If neither patcher can handle the patch, preserve the platform diagnostic.
func fallbackPatch(input, patch, output string, verbose uint32, unavailable error) error {
	if patcher != nil {
		err := patcher(input, patch, output, verbose)
		if !errors.Is(err, ErrUnsupported) {
			return err
		}
	}
	return unavailable
}
