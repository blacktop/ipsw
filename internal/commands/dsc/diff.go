package dsc

import (
	"fmt"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"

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
func diffPairs(pairs []imagePair, diff func(imagePair) (string, error)) ([]string, error) {
	return runWorkers(pairs, maxDiffWorkers, diff)
}

// outcome is what a call of work ended with.
type outcome[R any] struct {
	value    R
	err      error
	panicked any // what work panicked with, and where
}

// runWorkers calls work on every item, at most limit at once, and returns the values in item
// order. After a call fails or panics it starts no more, waits for those that run, and reports
// the first failing item: it returns the error, or panics on this goroutine, where deferred calls
// of the caller can unmount.
func runWorkers[T, R any](items []T, limit int, work func(T) (R, error)) ([]R, error) {
	outcomes := make([]outcome[R], len(items))
	var stopped atomic.Bool
	slots := make(chan struct{}, min(runtime.GOMAXPROCS(0), limit))
	var wg sync.WaitGroup
	for idx, item := range items {
		slots <- struct{}{}
		// A failing call stops the loop before it releases its slot, so check only once a slot
		// is held.
		if stopped.Load() {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			outcomes[idx] = attempt(item, work)
			if outcomes[idx].err != nil || outcomes[idx].panicked != nil {
				stopped.Store(true)
			}
		})
	}
	wg.Wait()
	// Started calls always finish, so every item before a failing one is done and the first
	// failure by index does not depend on scheduling.
	values := make([]R, len(items))
	for idx, out := range outcomes {
		if out.panicked != nil {
			panic(out.panicked)
		}
		if out.err != nil {
			return nil, out.err
		}
		values[idx] = out.value
	}
	return values, nil
}

// attempt calls work and keeps a panic with the stack it came from.
func attempt[T, R any](item T, work func(T) (R, error)) (out outcome[R]) {
	defer func() {
		if value := recover(); value != nil {
			out.panicked = fmt.Sprintf("%v\n\n%s", value, debug.Stack())
		}
	}()
	out.value, out.err = work(item)
	return out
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
