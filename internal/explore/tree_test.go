package explore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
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

type interruptedStream struct {
	cancel context.CancelFunc
	reads  int
}

func (r *interruptedStream) Read(p []byte) (int, error) {
	r.reads++
	if r.reads > 1 {
		return 0, io.EOF
	}
	r.cancel()
	p[0] = 1
	return 1, nil
}

func TestInterruptSpool(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Session{ctx: ctx}
	in := &interruptedStream{cancel: cancel}
	content := s.sequential(2, func() (io.ReadCloser, error) {
		return io.NopCloser(in), nil
	})
	_, err := content.ReadAt(make([]byte, 1), 1)
	if !errors.Is(err, context.Canceled) || in.reads != 1 {
		t.Errorf("spool returned %v after %d reads, want cancellation after one", err, in.reads)
	}
	if err := errors.Join(content.close(), s.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.tmp); s.tmp == "" || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary directory %q after close: %v", s.tmp, err)
	}
}
