package diff

import (
	"cmp"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/search"
)

// scanWindow is how many files per worker may be compared ahead of the one
// whose turn it is. One that waits holds only its result, so a large Mach-O
// does not leave the other workers idle.
const scanWindow = 16

// pairedFile is a file by its path in the volume. The path of a side without
// the file is empty.
type pairedFile struct{ rel, oldPath, newPath string }

// pairFiles joins two listings: the files of the new side in its order, then
// those that only the old side has in theirs.
func pairFiles(before, after volumeTree) []pairedFile {
	unmatched := make(map[string]string, len(before.files))
	for _, path := range before.files {
		unmatched[search.MountKey(before.root, path)] = path
	}
	pairs := make([]pairedFile, 0, max(len(before.files), len(after.files)))
	for _, path := range after.files {
		rel := search.MountKey(after.root, path)
		pairs = append(pairs, pairedFile{rel, unmatched[rel], path})
		delete(unmatched, rel)
	}
	for _, path := range before.files {
		rel := search.MountKey(before.root, path)
		if _, ok := unmatched[rel]; ok {
			pairs = append(pairs, pairedFile{rel: rel, oldPath: path})
		}
	}
	return pairs
}

// pairComparer is a [MachoPairTask] during the scan of one volume.
type pairComparer struct {
	name    string
	compare MachoPairHandler
	pick    search.MachoSliceSelector
	// failed is set by the committing goroutine, after which no result of the
	// task is used. Workers read it only to save the work.
	failed atomic.Bool
}

// pairResult is what a task made of a pair. The zero value changes nothing.
type pairResult struct {
	commit func()
	err    error
}

func (w *machoVolumeWalk) comparers() []*pairComparer {
	var out []*pairComparer
	for _, task := range w.tasks {
		paired, ok := task.(MachoPairTask)
		if !ok || w.disabled[task.Name()] {
			continue
		}
		if compare := paired.PairHandler(w.typ); compare != nil {
			out = append(out, &pairComparer{
				name: task.Name(), compare: compare, pick: machoSelector(task)})
		}
	}
	return out
}

// volumeOpener opens the listed files of both sides, each inside its root. A
// side without files has no root.
type volumeOpener struct{ before, after *os.Root }

func openVolumes(before, after volumeTree) (o volumeOpener, err error) {
	if o.before, err = before.openRoot(); err != nil {
		return o, err
	}
	if o.after, err = after.openRoot(); err != nil {
		o.close()
	}
	return o, err
}

func (o volumeOpener) close() {
	for _, root := range []*os.Root{o.before, o.after} {
		if root != nil {
			root.Close()
		}
	}
}

// scanPairs hands every Mach-O that differs between the sides to the paired
// tasks. Files are compared in parallel and committed in the order of pairFiles.
func (w *machoVolumeWalk) scanPairs(before, after volumeTree) {
	comparers := w.comparers()
	if len(comparers) == 0 {
		return
	}
	if err := cmp.Or(before.err, after.err); err != nil {
		w.failAll(comparers, fmt.Errorf("walk: %w", err))
		return
	}
	volumes, err := openVolumes(before, after)
	if err != nil {
		w.failAll(comparers, fmt.Errorf("open root: %w", err))
		return
	}
	defer volumes.close()
	pairs := pairFiles(before, after)
	runOrdered(len(pairs),
		func(n int) []pairResult { return volumes.compare(pairs[n], comparers) },
		func(n int, results []pairResult) {
			for i, result := range results {
				w.commit(comparers[i], pairs[n], result)
			}
		})
}

func (w *machoVolumeWalk) commit(c *pairComparer, pair pairedFile, result pairResult) {
	switch {
	case c.failed.Load():
	case result.err != nil:
		w.fail(c, fmt.Errorf("failed to compare macho %s: %w", pair.rel, result.err))
	case result.commit != nil:
		result.commit()
	}
}

// fail keeps the task name as the leading prefix (see taskNameFromError).
func (w *machoVolumeWalk) fail(c *pairComparer, err error) {
	c.failed.Store(true)
	w.disable(c.name)
	w.errs = append(w.errs, fmt.Errorf("%s: %s volume: %w", c.name, volumeLabel(w.typ), err))
}

func (w *machoVolumeWalk) failAll(comparers []*pairComparer, err error) {
	for _, c := range comparers {
		w.fail(c, err)
	}
}

// compare returns one result for each comparer, or none if there is nothing
// to compare.
func (o volumeOpener) compare(pair pairedFile, comparers []*pairComparer) []pairResult {
	if !slices.ContainsFunc(comparers, func(c *pairComparer) bool { return !c.failed.Load() }) {
		return nil
	}
	var results []pairResult
	oldFile := search.MachoFile{Root: o.before, Path: pair.oldPath}
	newFile := search.MachoFile{Root: o.after, Path: pair.newPath}
	err := search.WithMachoPair(oldFile, newFile, func(before, after []*macho.File) {
		results = make([]pairResult, len(comparers))
		for i, c := range comparers {
			if c.failed.Load() {
				continue
			}
			results[i].commit, results[i].err = c.compare(
				pair.rel, c.pick.Pick(pair.rel, before), c.pick.Pick(pair.rel, after))
		}
	})
	if err != nil {
		return slices.Repeat([]pairResult{{err: err}}, len(comparers))
	}
	return results
}

// orderedJob is one call of work on its way from a worker to commit.
type orderedJob[T any] struct {
	index int
	done  chan orderedResult[T]
}

type orderedResult[T any] struct {
	value    T
	panicked any // what work panicked with, and where
}

// runOrdered calls work for 0 to count-1 on all cores, and commit with each
// result from this goroutine, in order. A bounded number of results waits for
// its turn. A panic in work continues here, where deferred calls can unmount.
func runOrdered[T any](count int, work func(int) T, commit func(int, T)) {
	workers := min(runtime.GOMAXPROCS(0), count)
	jobs := make(chan orderedJob[T])
	ordered := make(chan orderedJob[T], workers*scanWindow)
	var stopped atomic.Bool
	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			for job := range jobs {
				job.done <- recoverWork(job.index, work)
			}
		})
	}
	group.Go(func() {
		defer close(ordered)
		defer close(jobs)
		for n := 0; n < count && !stopped.Load(); n++ {
			job := orderedJob[T]{n, make(chan orderedResult[T], 1)}
			ordered <- job
			jobs <- job
		}
	})
	defer func() { // also after a panic: no worker may outlive the mounts
		stopped.Store(true)
		for range ordered {
		}
		group.Wait()
	}()
	for job := range ordered {
		result := <-job.done
		if result.panicked != nil {
			panic(result.panicked)
		}
		commit(job.index, result.value)
	}
}

func recoverWork[T any](index int, work func(int) T) (result orderedResult[T]) {
	defer func() {
		if value := recover(); value != nil {
			result.panicked = fmt.Sprintf("%v\n\n%s", value, debug.Stack())
		}
	}()
	result.value = work(index)
	return result
}
