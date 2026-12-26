package pbzx

import (
	"io"
	"sync"
)

// chunk is one piece of the stream. Its data is compressed until a worker
// replaces it with the size decoded bytes.
type chunk struct {
	idx  int
	size int
	data *[]byte
}

// minGrowth is the first allocation of a buffer. It is not a limit.
const minGrowth = 1 << 20

func getBuffer(pool *sync.Pool) *[]byte {
	if buf, ok := pool.Get().(*[]byte); ok {
		return buf
	}
	return new([]byte)
}

// fill replaces the contents of buf with size bytes of r, or with those there
// are before an error. A header may declare any size, so the storage grows only
// as data arrives, to four times as much. An early end of r is always
// io.ErrUnexpectedEOF.
func fill(buf *[]byte, r io.Reader, size int) error {
	data := (*buf)[:0]
	defer func() { *buf = data }()
	for len(data) < size {
		if len(data) == cap(data) {
			more := min(size-len(data), max(3*len(data), minGrowth))
			grown := make([]byte, len(data), len(data)+more)
			copy(grown, data)
			data = grown
		}
		n, err := io.ReadFull(r, data[len(data):min(size, cap(data))])
		data = data[:len(data)+n]
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return err
		}
	}
	return nil
}
