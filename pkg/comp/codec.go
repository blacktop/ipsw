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

func fallbackCompress(data []byte, algorithm Algorithm) ([]byte, error) {
	if c := registered.Load(); c != nil {
		out, err := (*c).Compress(data, algorithm)
		if !errors.Is(err, ErrUnsupported) {
			return out, err
		}
	}
	return portableCompress(data, algorithm)
}

func fallbackDecompress(data []byte, algorithm Algorithm) ([]byte, error) {
	if c := registered.Load(); c != nil {
		out, err := (*c).Decompress(data, algorithm)
		if !errors.Is(err, ErrUnsupported) {
			return out, err
		}
	}
	return portableDecompress(data, algorithm)
}
