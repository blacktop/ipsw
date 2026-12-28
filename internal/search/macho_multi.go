package search

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
)

// MachoScanHandler is invoked once per Mach-O encountered during a shared
// per-volume walk, before the next binary is opened.
type MachoScanHandler func(path string, m *macho.File) error

// MachoSliceSelector chooses one of a nonempty list of open Mach-O slices.
// The returned slice stays open through the handler call and must not be closed.
type MachoSliceSelector func(path string, slices []*macho.File) *macho.File

func selectMachoSlice(path string, slices []*macho.File, selector ...MachoSliceSelector) *macho.File {
	if len(selector) > 0 {
		return selector[0].Pick(path, slices)
	}
	return MachoSliceSelector(nil).Pick(path, slices)
}

// Pick applies s, or takes the last slice if s is nil. No slices give nil.
func (s MachoSliceSelector) Pick(path string, slices []*macho.File) *macho.File {
	switch {
	case len(slices) == 0:
		return nil
	case s != nil:
		return s(path, slices)
	default:
		return slices[len(slices)-1]
	}
}

// NamedMachoScanHandler binds a [MachoScanHandler] to a stable task name so
// the orchestrator can attribute per-handler errors back to the registering
// task without forcing every caller to wrap closures by hand.
type NamedMachoScanHandler struct {
	// Task is the stable task identifier used for error attribution and
	// per-walk disable bookkeeping.
	Task string
	// Handle is the per-Mach-O callback. A nil Handle is treated as
	// "this task does not participate in the current walk" and is
	// silently skipped.
	Handle MachoScanHandler
	// Select chooses the slice for Handle; nil keeps the last FAT slice.
	Select MachoSliceSelector
}

// ForEachMachoInMountMulti walks root exactly like [ForEachMachoInMount]
// and dispatches each opened Mach-O to every registered handler in
// registration order before opening the next binary. This lets independent
// jobs (e.g. machos+ents) share one filesystem walk and one Mach-O open
// per file instead of paying that cost per task.
//
// Error handling is per-task: a handler that returns an error is
// recorded against its task name and disabled for the remainder of THIS
// walk. Other handlers keep receiving subsequent Mach-Os. The returned
// error is a [errors.Join] of per-task errors, each prefixed with the
// task name. The caller is responsible for translating those errors into
// cross-side / cross-volume disable state.
func ForEachMachoInMountMulti(root string, handlers []NamedMachoScanHandler) error {
	if len(handlers) == 0 {
		return nil
	}
	// disabled[i] mirrors handlers[i] so we never reorder caller-visible
	// state mid-walk.
	disabled := make([]bool, len(handlers))
	taskErrs := make(map[string]error, len(handlers))
	order := make([]string, 0, len(handlers))
	recordErr := func(idx int, err error) {
		name := handlers[idx].Task
		if _, ok := taskErrs[name]; !ok {
			order = append(order, name)
		}
		taskErrs[name] = fmt.Errorf("%s: %w", name, err)
		disabled[idx] = true
	}

	dispatch := func(path string, slices []*macho.File) error {
		for i := range handlers {
			if disabled[i] || handlers[i].Handle == nil {
				continue
			}
			m := selectMachoSlice(path, slices, handlers[i].Select)
			if err := handlers[i].Handle(path, m); err != nil {
				recordErr(i, err)
			}
		}
		return nil
	}
	walkErr := walkFilesInMount(root, func(path string) error {
		return handleMachoInMount(root, path, dispatch)
	})
	if walkErr != nil {
		// A walker-level error cut the walk short, so no handler saw the
		// whole tree: fail every one that had not already failed.
		for i := range handlers {
			if !disabled[i] && handlers[i].Handle != nil {
				recordErr(i, fmt.Errorf("walk: %w", walkErr))
			}
		}
	}

	if len(taskErrs) == 0 {
		return nil
	}
	joined := make([]error, 0, len(order))
	for _, name := range order {
		joined = append(joined, taskErrs[name])
	}
	return errors.Join(joined...)
}

// MachoFile is a file by the path that a walk of the root gave it. The zero
// value is an absent file.
type MachoFile struct {
	Root *os.Root
	Path string
}

// WithMachoPair opens the two versions of a file and calls handler with the
// slices of each, which stay open until it returns. A version that is absent,
// unreadable, not a Mach-O, or that a link has replaced since the walk (see
// openMachoInRoot) has no slices. The handler is not called if neither has any,
// or if both files have the same bytes: these are compared before either file is
// parsed. The only errors are those that have to end a scan.
func WithMachoPair(
	before, after MachoFile, handler func(oldSlices, newSlices []*macho.File),
) error {
	oldFile, err := before.open()
	if err != nil {
		return err
	}
	defer oldFile.Close() // does nothing for a nil file
	newFile, err := after.open()
	if err != nil {
		return err
	}
	defer newFile.Close()
	if oldFile != nil && newFile != nil && sameContent(oldFile, newFile) {
		return nil
	}
	oldSlices, newSlices := readableSlices(oldFile), readableSlices(newFile)
	if oldSlices != nil || newSlices != nil {
		handler(oldSlices, newSlices)
	}
	return nil
}

func (f MachoFile) open() (*os.File, error) {
	if f.Path == "" {
		return nil, nil
	}
	return openMachoInRoot(f.Root, f.Path)
}

// compareChunks has room for a chunk of each of two files.
type compareChunks [2][256 << 10]byte

var compareBuffers = sync.Pool{New: func() any { return new(compareChunks) }}

// sameContent reports whether two files hold the same bytes. It looks at the
// sizes first. Files that cannot be read to the end count as different, which
// leaves it to the parser to judge them.
func sameContent(a, b *os.File) bool {
	size, err := commonSize(a, b)
	if err != nil {
		log.WithError(err).Debugf("cannot compare the sizes of %s and %s", a.Name(), b.Name())
	}
	if size < 0 {
		return false
	}
	chunks := compareBuffers.Get().(*compareChunks)
	defer compareBuffers.Put(chunks)
	for offset := int64(0); offset < size; {
		n := min(size-offset, int64(len(chunks[0])))
		left, right := chunks[0][:n], chunks[1][:n]
		_, errA := a.ReadAt(left, offset)
		_, errB := b.ReadAt(right, offset)
		if err := errors.Join(errA, errB); err != nil {
			log.WithError(err).Debugf("cannot compare %s with %s", a.Name(), b.Name())
			return false
		}
		if !bytes.Equal(left, right) {
			return false
		}
		offset += n
	}
	return true
}

// commonSize returns -1 if the sizes differ or one is unknown.
func commonSize(a, b *os.File) (int64, error) {
	infoA, errA := a.Stat()
	infoB, errB := b.Stat()
	if err := errors.Join(errA, errB); err != nil {
		return -1, err
	}
	if infoA.Size() != infoB.Size() {
		return -1, nil
	}
	return infoA.Size(), nil
}
