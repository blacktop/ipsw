package comp

import (
	"errors"
	"sync/atomic"
)

// ErrUnsupported indicates that a codec does not implement an algorithm.
var ErrUnsupported = errors.New("unsupported compression algorithm")

// Codec implements algorithms that the platform may lack. Its methods must be safe
// for concurrent use and return ErrUnsupported for an algorithm they do not implement.
type Codec interface {
	Compress(data []byte, algorithm Algorithm) ([]byte, error)
	Decompress(data []byte, algorithm Algorithm) ([]byte, error)
}

var registered atomic.Pointer[Codec]

// RegisterCodec sets the codec tried when the system library is absent or fails.
// A nil codec or ErrUnsupported leaves the data to the portable codecs.
func RegisterCodec(c Codec) {
	if c == nil {
		registered.Store(nil)
		return
	}
	registered.Store(&c)
}

type codecFunc func(data []byte, algorithm Algorithm) ([]byte, error)

// run tries the system library, then the registered codec, then the portable one.
// Where the system library exists but fails, as it does for an algorithm this macOS
// lacks, its error stands for an algorithm that the others do not implement either.
func run(
	data []byte, algorithm Algorithm, system codecFunc,
	method func(Codec, []byte, Algorithm) ([]byte, error), portable codecFunc,
) ([]byte, error) {
	if len(data) == 0 {
		return nil, errEmpty
	}
	out, systemErr := system(data, algorithm)
	if systemErr == nil {
		return out, nil
	}
	if c := registered.Load(); c != nil {
		out, err := method(*c, data, algorithm)
		if !errors.Is(err, ErrUnsupported) {
			return out, err
		}
	}
	out, err := portable(data, algorithm)
	if errors.Is(err, ErrUnsupported) && !errors.Is(systemErr, ErrUnsupported) {
		return nil, systemErr
	}
	return out, err
}
