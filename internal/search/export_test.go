package search

import "testing"

var UseReader = useReader

// SetMounter replaces how every later OpenVolumes mounts an image.
func SetMounter(t *testing.T, mount func(string) (string, func() error, error)) {
	t.Helper()
	previous := mounter
	mounter = mount
	t.Cleanup(func() { mounter = previous })
}
