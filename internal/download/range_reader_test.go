package download

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// serveRange answers a range request with the bytes of payload it asks for.
func serveRange(w http.ResponseWriter, r *http.Request, payload []byte) {
	var start, end int
	fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end)
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
	w.WriteHeader(206)
	w.Write(payload[start : end+1])
}

func TestRangeReader(t *testing.T) {
	payload := bytes.Repeat([]byte("range"), 3<<20)
	for _, mode := range []string{"valid", "ignored", "wrong-range", "short", "changed"} {
		t.Run(mode, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", `"v1"`)
				if r.Method == "HEAD" {
					w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
					return
				}
				if mode == "ignored" {
					w.WriteHeader(200)
					return
				}
				var start, end int
				fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end)
				cr := fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload))
				if mode == "wrong-range" {
					cr = "bytes 0-1/2"
				}
				if mode == "changed" {
					w.Header().Set("ETag", `"v2"`)
				}
				w.Header().Set("Content-Range", cr)
				w.WriteHeader(206)
				if mode == "short" {
					w.Write([]byte{0})
					return
				}
				w.Write(payload[start : end+1])
			}))
			defer s.Close()
			r, err := NewRangeReader(s.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 100)
			_, err = r.ReadAt(b, 3)
			if mode != "valid" {
				if err == nil {
					t.Fatal("accepted invalid range")
				}
				return
			}
			if err != nil || !bytes.Equal(b, payload[3:103]) {
				t.Fatal(err)
			}
			calls, _ := r.Stats()
			r.ReadAt(b, 4)
			again, _ := r.Stats()
			if calls != again {
				t.Fatal("metadata cache miss")
			}
			for off := int64(0); off < int64(len(payload)); off += rangePageSize {
				if _, err := r.ReadAt(b, off); err != nil {
					t.Fatal(err)
				}
			}
			if r.cache.Len()*rangePageSize > rangeCacheSize {
				t.Fatal("unbounded cache")
			}
			if n, err := r.ReadAt(b, int64(len(payload)-3)); n != 3 || err != io.EOF {
				t.Fatalf("EOF: %d %v", n, err)
			}
			if _, err := r.ReadAt(b, -1); err == nil {
				t.Fatal("accepted negative offset")
			}
		})
	}
}

func TestRangeReaderPinsGETValidator(t *testing.T) {
	data := make([]byte, 3*rangePageSize)
	matches := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			return
		}
		switch req.Header.Get("Range") {
		case fmt.Sprintf("bytes=0-%d", rangePageSize-1):
			w.Header().Set("ETag", `"one"`)
		case fmt.Sprintf("bytes=%d-%d", rangePageSize, 2*rangePageSize-1):
			w.Header().Set("ETag", `"two"`)
		default:
			matches <- req.Header.Get("If-Match")
			w.Header().Set("ETag", `"three"`)
		}
		serveRange(w, req, data)
	}))
	defer server.Close()
	r, err := NewRangeReader(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Either page can pin the validator, but only that page may succeed.
	var errs [2]error
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = r.ReadAt(make([]byte, 1), int64(i*rangePageSize))
		})
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("expected one successful read, got %v", errs)
	}
	want := `"one"`
	if errs[1] == nil {
		want = `"two"`
	}
	_, err = r.ReadAt(make([]byte, 1), 2*rangePageSize)
	if err == nil || !strings.Contains(err.Error(), "ETag") {
		t.Fatalf("changed GET validator returned %v", err)
	}
	if got := <-matches; got != want {
		t.Fatalf("If-Match = %q, want %q", got, want)
	}
}

func TestRangeReaderRetries(t *testing.T) {
	delay := rangeRetryDelay
	t.Cleanup(func() { rangeRetryDelay = delay })
	rangeRetryDelay = time.Millisecond
	payload := bytes.Repeat([]byte("retry"), 1000)
	for _, tc := range []struct {
		name     string
		failures int
		ok       bool
	}{{"transient", rangeAttempts - 1, true}, {"persistent", rangeAttempts, false}} {
		t.Run(tc.name, func(t *testing.T) {
			gets := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "HEAD" {
					w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
					return
				}
				if gets++; gets <= tc.failures {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				serveRange(w, r, payload)
			}))
			defer s.Close()
			r, err := NewRangeReader(s.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 10)
			_, err = r.ReadAt(b, 5)
			if (err == nil) != tc.ok || (tc.ok && !bytes.Equal(b, payload[5:15])) {
				t.Fatalf("read after %d failures: %v", tc.failures, err)
			}
			if requests, _ := r.Stats(); requests != int64(min(tc.failures+1, rangeAttempts)) {
				t.Fatalf("requests: %d", requests)
			}
		})
	}
}

func TestRangeReaderConcurrentReads(t *testing.T) {
	const readers = 4
	delay := rangeRetryDelay
	t.Cleanup(func() { rangeRetryDelay = delay })
	rangeRetryDelay = time.Millisecond
	payload := make([]byte, readers*rangePageSize)
	for i := range payload {
		payload[i] = byte(i / rangePageSize)
	}
	var (
		mu       sync.Mutex
		inFlight int
		together = make(chan struct{})
	)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
			return
		}
		mu.Lock()
		if inFlight++; inFlight == readers {
			close(together)
		}
		mu.Unlock()
		// Hold every request until all of them have arrived. A reader that
		// sends one request at a time never gets there.
		select {
		case <-together:
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		serveRange(w, r, payload)
	}))
	defer s.Close()
	r, err := NewRangeReader(s.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() {
			b := make([]byte, 16)
			if _, err := r.ReadAt(b, int64(i*rangePageSize)+7); err != nil {
				t.Error(err)
			} else if !bytes.Equal(b, bytes.Repeat([]byte{byte(i)}, len(b))) {
				t.Errorf("page %d holds %x", i, b)
			}
		})
	}
	wg.Wait()
	if requests, _ := r.Stats(); requests != readers {
		t.Fatalf("requests: %d, want %d", requests, readers)
	}
}

func TestRangeReaderSharesOnePageFetch(t *testing.T) {
	const readers = 8
	payload := bytes.Repeat([]byte("share"), 1000)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "HEAD" {
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
			return
		}
		// Long enough for every reader to have asked for the page.
		time.Sleep(200 * time.Millisecond)
		serveRange(w, r, payload)
	}))
	defer s.Close()
	r, err := NewRangeReader(s.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() {
			b := make([]byte, 10)
			if _, err := r.ReadAt(b, int64(i*5)); err != nil {
				t.Error(err)
			} else if !bytes.Equal(b, payload[i*5:i*5+10]) {
				t.Errorf("reader %d got %q", i, b)
			}
		})
	}
	wg.Wait()
	if requests, _ := r.Stats(); requests != 1 {
		t.Fatalf("requests: %d, want 1", requests)
	}
}

func TestRangeReaderCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "4096")
			return
		}
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("range request remained active after cancellation")
		}
	}))
	defer server.Close()
	reader, err := NewRangeReaderContext(ctx, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = reader.ReadAt(make([]byte, 1), 0)
	if n, _ := reader.Stats(); !errors.Is(err, context.Canceled) || n != 1 {
		t.Errorf("ReadAt = %v after %d requests, want cancellation without retry", err, n)
	}
}
