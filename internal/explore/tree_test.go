package explore

import (
	"bytes"
	"io"
	"sync"
	"testing"
)

func TestSpoolConcurrentReads(t *testing.T) {
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	session := &Session{tmp: t.TempDir()}
	content := session.sequential(int64(len(payload)), func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	})
	t.Cleanup(func() {
		if err := content.close(); err != nil {
			t.Error(err)
		}
	})
	const readers = 8
	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() {
			// Later readers ask for earlier bytes, so reads arrive out of order.
			off := (readers - 1 - i) * len(payload) / readers
			b := make([]byte, 4096)
			if _, err := content.ReadAt(b, int64(off)); err != nil {
				t.Error(err)
			} else if !bytes.Equal(b, payload[off:off+len(b)]) {
				t.Errorf("wrong bytes at offset %d", off)
			}
		})
	}
	wg.Wait()
}

func TestSpoolWrongSize(t *testing.T) {
	for _, data := range []string{"ab", "abcd"} {
		s := &Session{tmp: t.TempDir()}
		content := s.sequential(3, func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewBufferString(data)), nil
		})
		defer content.close()
		for range 2 {
			if _, err := content.ReadAt(make([]byte, 1), 2); err == nil {
				t.Errorf("accepted %q as a three-byte stream", data)
			}
		}
	}
}
