package explore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"reflect"
	"slices"
	"syscall"
)

// reportedImage is an open local image. Its errors name the image and the step
// that failed, not the diagnostics of its reader.
type reportedImage struct {
	Image
	name string
}

func (m reportedImage) ReadDir(id uint64) ([]ImageEntry, error) {
	entries, err := m.Image.ReadDir(id)
	return entries, m.failure("list a folder in", err)
}

func (m reportedImage) Stat(id uint64) (ImageInfo, error) {
	info, err := m.Image.Stat(id)
	return info, m.failure("look up a file in", err)
}

func (m reportedImage) Readlink(id uint64) (string, error) {
	target, err := m.Image.Readlink(id)
	return target, m.failure("read a link in", err)
}

func (m reportedImage) Open(id uint64) (io.ReaderAt, int64, error) {
	file, size, err := m.Image.Open(id)
	if err != nil {
		return nil, 0, m.failure("open a file in", err)
	}
	return reportedFile{file, m}, size, nil
}

func (m reportedImage) Close() error { return m.failure("close", m.Image.Close()) }

func (m reportedImage) failure(step string, err error) error {
	if err == nil {
		return nil
	}
	return &imageError{step: step, name: m.name, cause: err}
}

type reportedFile struct {
	io.ReaderAt
	image reportedImage
}

func (f reportedFile) ReadAt(p []byte, off int64) (int, error) {
	n, err := f.ReaderAt.ReadAt(p, off)
	if err == io.EOF { // callers compare it
		return n, err
	}
	return n, f.image.failure("read a file in", err)
}

// imageError is a failure to read a disk image. The cause answers errors.Is
// and errors.As, but its text is not shown and Unwrap does not return it.
type imageError struct {
	step, name string
	keyed      bool
	cause      error
}

func (e *imageError) Error() string {
	return fmt.Sprintf("failed to %s disk image %s: %s", e.step, e.name, e.reason())
}

func (e *imageError) reason() string {
	for _, known := range []error{
		context.Canceled, context.DeadlineExceeded, ErrUnsupportedImage,
		fs.ErrNotExist, fs.ErrPermission, fs.ErrClosed, io.ErrUnexpectedEOF,
	} {
		if errors.Is(e.cause, known) {
			return known.Error()
		}
	}
	if errno, ok := errors.AsType[syscall.Errno](e.cause); ok {
		return errno.Error()
	}
	if e.keyed {
		return "the image may be damaged or its key wrong"
	}
	return "the image may be damaged"
}

func (e *imageError) Is(target error) bool {
	if target == ErrUnsupportedImage {
		return errors.Is(e.cause, target) && onlyUnsupported(e.cause)
	}
	return errors.Is(e.cause, target)
}

func (e *imageError) As(target any) bool { return errors.As(e.cause, target) }

// formattedCauses is the type of an error that fmt.Errorf made of several.
var formattedCauses = reflect.TypeOf(fmt.Errorf("%w: %w", ErrUnsupportedImage, fs.ErrInvalid))

// onlyUnsupported reports whether err, which wraps ErrUnsupportedImage, says no
// more than that and the reason, which fmt.Errorf puts in the same message. A
// failure joined to it, as of the cleanup, is one more problem, which another
// way to read the image does not solve.
func onlyUnsupported(err error) bool {
	if err == ErrUnsupportedImage {
		return true
	}
	if own, ok := err.(interface{ Is(error) bool }); ok && own.Is(ErrUnsupportedImage) {
		return true
	}
	switch wrapper := err.(type) {
	case interface{ Unwrap() error }:
		return onlyUnsupported(wrapper.Unwrap())
	case interface{ Unwrap() []error }:
		causes := wrapper.Unwrap()
		if reflect.TypeOf(err) == formattedCauses {
			return slices.ContainsFunc(causes, onlyUnsupported)
		}
		return !slices.ContainsFunc(causes, func(cause error) bool {
			return !onlyUnsupported(cause)
		})
	default:
		return false
	}
}
