package dsc

import (
	"context"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"sync"

	"github.com/apex/log"

	"github.com/blacktop/go-macho"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
)

// maxDiffWorkers bounds how many image pairs are held in memory at once.
const maxDiffWorkers = 8

// imagePair is an image that is present in both caches.
type imagePair struct {
	prev, next *dyld.CacheImage
}

// Diff compares two DSC files. Images are matched by name and each compared image is freed.
func Diff(f1 *dyld.File, f2 *dyld.File, conf *mcmd.DiffConfig) (*mcmd.MachoDiff, error) {
	prev, next := imagesByName(f1), imagesByName(f2)
	prevNames := slices.Sorted(maps.Keys(prev))
	nextNames := slices.Sorted(maps.Keys(next))

	diff := &mcmd.MachoDiff{
		New:     utils.Difference(nextNames, prevNames),
		Removed: utils.Difference(prevNames, nextNames),
		Updated: make(map[string]string),
	}
	// Keep output stable for callers
	slices.Sort(diff.New)
	slices.Sort(diff.Removed)

	var pairs []imagePair
	for _, name := range nextNames {
		if img, ok := prev[name]; ok {
			pairs = append(pairs, imagePair{prev: img, next: next[name]})
		}
	}

	for _, f := range []*dyld.File{f1, f2} {
		if len(f.Images) > 0 {
			// Older caches parse the libobjc image to answer this. Do it before the workers
			// start, so none of them touches an image another one is comparing. GetMacho
			// reports any failure.
			_, _ = f.GetOptimizations()
		}
	}

	outs, err := diffPairs(pairs, func(pair imagePair) (string, error) {
		return diffPair(pair, conf)
	})
	if err != nil {
		return nil, err
	}
	for idx, out := range outs {
		if out != "" {
			diff.Updated[pairs[idx].next.Name] = out
		}
	}

	return diff, nil
}

// imagesByName indexes the images of f. The last of several images with one name wins, so no
// image is in two pairs.
func imagesByName(f *dyld.File) map[string]*dyld.CacheImage {
	images := make(map[string]*dyld.CacheImage, len(f.Images))
	for _, img := range f.Images {
		images[img.Name] = img
	}
	return images
}

// diffPairs runs diff on every pair concurrently and returns the outputs in pair order.
// On failure it stops starting diffs and returns the error of the first failing pair.
func diffPairs(pairs []imagePair, diff func(imagePair) (string, error)) ([]string, error) {
	outs := make([]string, len(pairs))
	errs := make([]error, len(pairs))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	slots := make(chan struct{}, min(runtime.GOMAXPROCS(0), maxDiffWorkers))
	var wg sync.WaitGroup
	for idx, pair := range pairs {
		slots <- struct{}{}
		// A failing diff cancels before it releases its slot, so check only once a slot is held.
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			outs[idx], errs[idx] = diff(pair)
			if errs[idx] != nil {
				cancel()
			}
		})
	}
	wg.Wait()
	// Started diffs always finish, so every pair before a failing one has been compared and the
	// first error by index does not depend on scheduling.
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}

	return outs, nil
}

// diffPair returns the rendered differences between the images of pair and frees both, which
// keeps only the pairs in flight in memory. An image that cannot be parsed is logged and skipped.
func diffPair(pair imagePair, conf *mcmd.DiffConfig) (string, error) {
	defer pair.prev.Free()
	defer pair.next.Free()

	m1, err := machoWithLocals(pair.prev)
	if err != nil {
		log.Error(err.Error())
		return "", nil
	}
	m2, err := machoWithLocals(pair.next)
	if err != nil {
		log.Error(err.Error())
		return "", nil
	}

	info1 := mcmd.GenerateContainerDiffInfo(m1, conf)
	info2 := mcmd.GenerateContainerDiffInfo(m2, conf)
	if info2.Equivalent(*info1, conf) {
		return "", nil
	}
	return mcmd.FormatUpdatedDiff(info1, info2, conf)
}

// machoWithLocals parses img and adds its private symbols, when available, to its symbol table
// for better symbol identity.
func machoWithLocals(img *dyld.CacheImage) (*macho.File, error) {
	m, err := img.GetMacho()
	if err != nil {
		return nil, fmt.Errorf("failed to parse MachO for image %s: %w", img.Name, err)
	}
	if m.Symtab == nil {
		return m, nil
	}
	locals, err := img.ReadLocalSymbols()
	if err != nil {
		// non-fatal: continue using whatever public symbols we have
		log.Debugf("failed to read local symbols for image %s: %v", img.Name, err)
		return m, nil
	}
	m.Symtab.Syms = append(m.Symtab.Syms, locals...)
	return m, nil
}
