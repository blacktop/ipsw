//go:build !darwin || !cgo

package ridiff

import "fmt"

func platformPatch(input, patch, output string, verbose uint32) error {
	return fmt.Errorf("RawImagePatch: only supported on darwin")
}
