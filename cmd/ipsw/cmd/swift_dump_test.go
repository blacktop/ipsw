package cmd

import (
	"errors"
	"reflect"
	"testing"

	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/pkg/dyld"
)

// checkFreedImages checks that only the first count images were freed.
func checkFreedImages(t *testing.T, images []*dyld.CacheImage, count int) {
	t.Helper()
	for idx, image := range images {
		if freed := image.PublicSymbols == nil; freed != (idx < count) {
			t.Errorf("image %s freed = %t after visiting %d", image.Name, freed, count)
		}
	}
}

func TestRunSwiftDumpImages(t *testing.T) {
	first, last := errors.New("first malformed image"), errors.New("last malformed image")
	results := map[string]error{"no-swift": mcmd.ErrNoSwift, "first": first, "last": last}
	images := []*dyld.CacheImage{{Name: "no-swift"}, {Name: "first"}, {Name: "good"}, {Name: "last"}}
	for _, tc := range []struct {
		name string
		all  bool
		seen []string
	}{
		{"selected", false, []string{"no-swift", "first"}},
		{"all", true, []string{"no-swift", "first", "good", "last"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seen []string
			for _, image := range images {
				image.PublicSymbols = []*dyld.Symbol{{Name: "_parsed"}}
			}
			err := runSwiftDumpImages(images, tc.all, func(image *dyld.CacheImage) error {
				seen = append(seen, image.Name)
				return results[image.Name]
			})
			if !reflect.DeepEqual(seen, tc.seen) || !errors.Is(err, first) || errors.Is(err, last) != tc.all || errors.Is(err, mcmd.ErrNoSwift) {
				t.Fatalf("visited %v, error %v; want visits %v", seen, err, tc.seen)
			}
			checkFreedImages(t, images, len(seen))
		})
	}
}
