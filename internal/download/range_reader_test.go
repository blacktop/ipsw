package download

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// objectTime is the Last-Modified of the object that serveObject serves.
var objectTime = time.Unix(1_700_000_000, 0)

// objectModified is objectTime as a header.
var objectModified = objectTime.UTC().Format(http.TimeFormat)

// serveObject serves data over HTTP. If intercept returns true, it has answered
// the request itself.
func serveObject(
	t *testing.T, data []byte, intercept func(http.ResponseWriter, *http.Request) bool,
) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !intercept(w, r) {
			http.ServeContent(w, r, "", objectTime, bytes.NewReader(data))
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func retryQuickly(t *testing.T) {
	t.Helper()
	delay := rangeRetryDelay
	t.Cleanup(func() { rangeRetryDelay = delay })
	rangeRetryDelay = time.Millisecond
}

func openRange(t *testing.T, url string) *RangeReader {
	t.Helper()
	r, err := NewRangeReader(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func wantObject(t *testing.T, r *RangeReader, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := r.ReadAt(got, 0); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ReadAt = %q, %v, want %q", got, err, want)
	}
}

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Fatalf("err = %v, want one with %q", err, text)
	}
}

func TestRangeReaderDetectsReplacedObject(t *testing.T) {
	first, later := objectTime.UTC(), objectTime.Add(time.Hour).UTC()
	for _, tc := range []struct {
		name             string
		oldTag, newTag   string
		oldTime, newTime time.Time
		want             string
	}{
		{"strong ETag", `"v1"`, `"v2"`, first, first, "ETag"},
		{"weak ETag", `W/"v1"`, `W/"v2"`, first, later, "Last-Modified"},
		{"no ETag", "", "", first, later, "Last-Modified"},
		{"unterminated ETag", `"bad`, `"bad`, first, later, "Last-Modified"},
		{"ETag with space", `"a b"`, `"a b"`, first, later, "Last-Modified"},
		{"ETag with tab", "\"a\tb\"", "\"a\tb\"", first, later, "Last-Modified"},
		{"empty ETag", `""`, `"v2"`, first, first, "ETag"},
		{"non-ASCII ETag", "\"\xe9\"", "\"\xe8\"", first, first, "ETag"},
		{"strong ETag appears", "", `"v2"`, first, later, "Last-Modified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := make([]byte, 2*rangePageSize)
			var replaced atomic.Bool
			url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
				tag, modified := tc.oldTag, tc.oldTime
				if replaced.Load() {
					tag, modified = tc.newTag, tc.newTime
				}
				w.Header().Set("ETag", tag)
				w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
				if r.Method == http.MethodHead {
					return false
				}
				match, unmodified := tc.oldTag, ""
				if tc.want == "Last-Modified" {
					match, unmodified = "", first.Format(http.TimeFormat)
				}
				if got := r.Header.Get("If-Match"); got != match {
					t.Errorf("If-Match = %q, want %q", got, match)
				}
				if got := r.Header.Get("If-Unmodified-Since"); got != unmodified {
					t.Errorf("If-Unmodified-Since = %q, want %q", got, unmodified)
				}
				// Ignores preconditions, so only the validators tell.
				serveRange(w, r, data)
				return true
			})
			r := openRange(t, url)
			if _, err := r.ReadAt(make([]byte, 1), 0); err != nil {
				t.Fatal(err)
			}
			replaced.Store(true)
			_, err := r.ReadAt(make([]byte, 1), rangePageSize)
			wantError(t, err, tc.want+" changed")
		})
	}
}

// TestRangeReaderSendsPreconditions replaces the object on a server that
// answers failed preconditions with 412.
func TestRangeReaderSendsPreconditions(t *testing.T) {
	for _, tag := range []string{`"v1"`, ""} {
		t.Run("ETag="+tag, func(t *testing.T) {
			data := make([]byte, 100)
			url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("ETag", tag)
				if r.Method == http.MethodHead {
					return false
				}
				w.Header().Set("ETag", `"v2"`)
				http.ServeContent(w, r, "", objectTime.Add(time.Hour), bytes.NewReader(data))
				return true
			})
			_, err := openRange(t, url).ReadAt(make([]byte, 1), 0)
			wantError(t, err, "412")
		})
	}
}

func TestRangeReaderFullResponse(t *testing.T) {
	small := bytes.Repeat([]byte("small"), 20)
	large := make([]byte, 2*rangePageSize)
	for _, tc := range []struct {
		name string
		data []byte
		body []byte
		tag  string
		want string
	}{
		{"whole object", small, small, `"v1"`, ""},
		{"Range ignored", large, large, `"v1"`, "ignored"},
		{"replaced", small, small, `"v2"`, "changed"},
		{"no validator", small, small, "", "changed"},
		{"short", small, small[1:], `"v1"`, "Content-Length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := serveObject(t, tc.data, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					w.Header().Set("ETag", `"v1"`)
					return false
				}
				w.Header().Set("ETag", tc.tag)
				w.Header().Set("Content-Length", fmt.Sprint(len(tc.body)))
				_, _ = w.Write(tc.body)
				return true
			})
			got := make([]byte, len(small))
			_, err := openRange(t, url).ReadAt(got, 0)
			if tc.want != "" {
				wantError(t, err, tc.want)
			} else if err != nil || !bytes.Equal(got, small) {
				t.Fatalf("ReadAt = %q, %v", got, err)
			}
		})
	}
}

func TestRangeReaderRejectsWrongBody(t *testing.T) {
	retryQuickly(t)
	data := make([]byte, 100)
	for _, tc := range []struct {
		name     string
		size     int
		chunked  bool
		encoding string
		want     string
		requests int64
	}{
		{"short", 99, false, "", "Content-Length", 1},
		{"short chunked", 99, true, "", "truncated", 1},
		{"empty chunked", 0, true, "", "truncated", 1},
		{"oversized", 101, false, "", "Content-Length", 1},
		{"oversized chunked", 101, true, "", "oversized", 1},
		{"encoded", 100, false, "gzip", "Content-Encoding", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					return false
				}
				w.Header().Set("Last-Modified", objectModified)
				w.Header().Set("Content-Range", "bytes 0-99/100")
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				if !tc.chunked {
					w.Header().Set("Content-Length", fmt.Sprint(tc.size))
				}
				w.WriteHeader(http.StatusPartialContent)
				w.(http.Flusher).Flush()
				_, _ = w.Write(make([]byte, tc.size))
				return true
			})
			r := openRange(t, url)
			_, err := r.ReadAt(make([]byte, 1), 0)
			wantError(t, err, tc.want)
			if errors.Is(err, io.EOF) {
				t.Fatalf("%v is io.EOF", err)
			}
			if requests, _ := r.Stats(); requests != tc.requests {
				t.Fatalf("requests: %d, want %d", requests, tc.requests)
			}
		})
	}
}

// failRequest breaks a request in the named way.
func failRequest(w http.ResponseWriter, failure string) {
	switch failure {
	case "reset":
		panic(http.ErrAbortHandler)
	case "reset in body":
		w.Header().Set("Last-Modified", objectModified)
		w.Header().Set("Content-Range", "bytes 0-99/100")
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(make([]byte, 50))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	case "429":
		w.WriteHeader(http.StatusTooManyRequests)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func TestRangeReaderRetriesTransientFailures(t *testing.T) {
	retryQuickly(t)
	data := bytes.Repeat([]byte("retry"), 20)
	for _, tc := range []struct{ method, failure string }{
		{http.MethodHead, "reset"},
		{http.MethodHead, "503"},
		{http.MethodGet, "reset"},
		{http.MethodGet, "reset in body"},
		{http.MethodGet, "429"},
		{http.MethodGet, "503"},
	} {
		t.Run(tc.method+" "+tc.failure, func(t *testing.T) {
			var failed atomic.Bool
			url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != tc.method || failed.Swap(true) {
					return false
				}
				failRequest(w, tc.failure)
				return true
			})
			wantObject(t, openRange(t, url), data)
			if !failed.Load() {
				t.Fatal("no request failed")
			}
		})
	}
}

// trackBodies counts the response bodies that are open.
type trackBodies struct{ open atomic.Int64 }

type trackedBody struct {
	io.ReadCloser
	closed func()
}

func (b trackedBody) Close() error {
	b.closed()
	return b.ReadCloser.Close()
}

func (b *trackBodies) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err == nil {
		b.open.Add(1)
		resp.Body = trackedBody{resp.Body, sync.OnceFunc(func() { b.open.Add(-1) })}
	}
	return resp, err
}

func TestRangeReaderHeadForbidden(t *testing.T) {
	signed := bytes.Repeat([]byte("signed"), 20)
	for _, tc := range []struct {
		status int
		data   []byte
	}{
		{http.StatusForbidden, signed},
		{http.StatusForbidden, signed[:1]},
		{http.StatusMethodNotAllowed, signed},
	} {
		t.Run(fmt.Sprintf("%d with %d bytes", tc.status, len(tc.data)), func(t *testing.T) {
			url := serveObject(t, tc.data, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					w.WriteHeader(tc.status)
					return true
				}
				if r.Header.Get("Range") == "" {
					t.Error("GET without Range")
				}
				return false
			})
			bodies := &trackBodies{}
			r, err := NewRangeReader(url, &RemoteConfig{Client: &http.Client{Transport: bodies}})
			if err != nil {
				t.Fatal(err)
			}
			wantObject(t, r, tc.data)
			if open := bodies.open.Load(); open != 0 {
				t.Fatalf("%d response bodies left open", open)
			}
		})
	}
}

func TestRangeReaderRejectsBadSize(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		head, get            int
		length, contentRange string
	}{
		{"empty", 200, 0, "0", ""},
		{"not found", 404, 0, "", ""},
		{"GET forbidden", 403, 403, "", ""},
		{"GET ignores Range", 403, 200, "100", ""},
		{"GET zero", 403, 206, "1", "bytes 0-0/0"},
		{"GET negative", 403, 206, "1", "bytes 0-0/-5"},
		{"GET unknown", 403, 206, "1", "bytes 0-0/*"},
		{"GET no Content-Range", 403, 206, "1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
				status := tc.head
				if r.Method == http.MethodGet {
					status = tc.get
				}
				if tc.length != "" {
					w.Header().Set("Content-Length", tc.length)
				}
				if tc.contentRange != "" {
					w.Header().Set("Content-Range", tc.contentRange)
				}
				w.WriteHeader(status)
				return true
			})
			bodies := &trackBodies{}
			_, err := NewRangeReader(url, &RemoteConfig{Client: &http.Client{Transport: bodies}})
			wantError(t, err, "size unavailable")
			if open := bodies.open.Load(); open != 0 {
				t.Fatalf("%d response bodies left open", open)
			}
		})
	}
}

func TestRangeReaderEOF(t *testing.T) {
	data := []byte("0123456789")
	url := serveObject(t, data, func(http.ResponseWriter, *http.Request) bool { return false })
	r := openRange(t, url)
	for _, tc := range []struct {
		off  int64
		size int
		want string
		err  error
	}{
		{6, 4, "6789", nil},
		{6, 5, "6789", io.EOF},
		{0, 2 * rangePageSize, "0123456789", io.EOF},
		{10, 1, "", io.EOF},
		{11, 1, "", io.EOF},
	} {
		got := make([]byte, tc.size)
		n, err := r.ReadAt(got, tc.off)
		if string(got[:n]) != tc.want || err != tc.err {
			t.Errorf("ReadAt(%d bytes, %d) = %q, %v, want %q, %v",
				tc.size, tc.off, got[:n], err, tc.want, tc.err)
		}
	}
}

// TestRangeReaderResumes reads a page from a server that never sends more than a
// part of it in one response, as a link that is too slow for rangeTimeout does.
// It takes more responses than rangeAttempts, which only ends a read that stands
// still.
func TestRangeReaderResumes(t *testing.T) {
	retryQuickly(t)
	const parts = 2 * rangeAttempts
	const most = rangePageSize/parts + 1
	data := numberedBytes(3 * rangePageSize)
	for _, tc := range []struct {
		name     string
		answered int
		requests int
	}{
		{"slow", parts, parts},
		{"slow, then dead", rangeAttempts, 2*rangeAttempts - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex // a response without a header synchronizes nothing
			var ranges, want []string
			url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					return false
				}
				mu.Lock()
				defer mu.Unlock()
				if ranges = append(ranges, r.Header.Get("Range")); len(ranges) > tc.answered {
					panic(http.ErrAbortHandler)
				}
				servePart(t, w, r, data, most)
				return true
			})
			const last = 2*rangePageSize - 1
			for i := range tc.requests {
				start := rangePageSize + min(i, tc.answered)*most
				want = append(want, fmt.Sprintf("bytes=%d-%d", start, last))
			}
			got := make([]byte, 10)
			_, err := openRange(t, url).ReadAt(got, last-9)
			if tc.answered < parts {
				if err == nil {
					t.Error("read a page that was never complete")
				}
			} else if err != nil || !bytes.Equal(got, data[last-9:last+1]) {
				t.Errorf("ReadAt = %x, %v", got, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(ranges, want) {
				t.Errorf("ranges %q, want %q", ranges, want)
			}
		})
	}
}

// servePart answers a range request, but breaks off after most bytes.
func servePart(t *testing.T, w http.ResponseWriter, r *http.Request, data []byte, most int) {
	t.Helper()
	var start, end int
	if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &start, &end); err != nil {
		t.Error(err)
	}
	w.Header().Set("Last-Modified", objectModified)
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
	w.Header().Set("Content-Length", fmt.Sprint(end+1-start))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = w.Write(data[start:min(end+1, start+most)])
	w.(http.Flusher).Flush()
	if end+1-start > most {
		panic(http.ErrAbortHandler)
	}
}

// TestRangeReaderMalformedETag checks that a malformed tag, which matches no
// If-Match header, does not stand in for a strong one.
func TestRangeReaderMalformedETag(t *testing.T) {
	data := []byte("0123456789")
	for _, tag := range []string{
		"v1", `"`, `"bad`, `bad"`, `"b"ad"`, `"a b"`, "\"a\tb\"",
	} {
		t.Run(tag, func(t *testing.T) {
			url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
				if match := r.Header.Get("If-Match"); match != "" {
					t.Errorf("If-Match: %s", match)
				}
				w.Header().Set("ETag", tag)
				return false
			})
			wantObject(t, openRange(t, url), data)
		})
	}
}

// TestRangeReaderFullResponseNeedsPin answers a request for the whole object
// with 200. Only a validator known before the request can vouch for that.
func TestRangeReaderFullResponseNeedsPin(t *testing.T) {
	data := []byte("0123456789")
	for _, tc := range []struct {
		name, header, head, get string
		ok                      bool
	}{
		{"no validator", "ETag", "", "", false},
		{"weak ETag", "ETag", "", `W/"v1"`, false},
		{"new strong ETag", "ETag", "", `"v1"`, false},
		{"new Last-Modified", "Last-Modified", "", objectModified, false},
		{"malformed ETag", "ETag", `"a b"`, `"a b"`, false},
		{"malformed date", "Last-Modified", "not-a-date", "not-a-date", false},
		{"matching ETag", "ETag", `"v1"`, `"v1"`, true},
		{"empty ETag", "ETag", `""`, `""`, true},
		{"non-ASCII ETag", "ETag", "\"\xe9\"", "\"\xe9\"", true},
		{"matching Last-Modified", "Last-Modified", objectModified, objectModified, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("Content-Length", fmt.Sprint(len(data)))
				if r.Method == http.MethodHead {
					w.Header().Set(tc.header, tc.head)
					return true
				}
				w.Header().Set(tc.header, tc.get)
				_, _ = w.Write(data)
				return true
			})
			r := openRange(t, url)
			if tc.ok {
				wantObject(t, r, data)
				return
			}
			// The second read finds nothing pinned by the rejected response.
			for range 2 {
				_, err := r.ReadAt(make([]byte, 1), 0)
				wantError(t, err, "without validator")
			}
		})
	}
}

// TestRangeReaderRejectsShortPage ends the first response early, but cleanly.
func TestRangeReaderRejectsShortPage(t *testing.T) {
	retryQuickly(t)
	data := bytes.Repeat([]byte("b"), 2*rangePageSize)
	var gets atomic.Int64
	url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			return true
		}
		if gets.Add(1) > 1 {
			serveRange(w, r, data)
			return true
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", rangePageSize-1, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte("a"))
		return true
	})
	r := openRange(t, url)
	_, err := r.ReadAt(make([]byte, 2), 0)
	wantError(t, err, "truncated")
	if n := gets.Load(); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
	wantObject(t, r, []byte("bb"))
}

// TestRangeReaderInterruptedPage breaks off the first response half way. Its
// bytes differ from those of the second, so the page shows which were kept.
func TestRangeReaderInterruptedPage(t *testing.T) {
	retryQuickly(t)
	const half = rangePageSize / 2
	first := bytes.Repeat([]byte("a"), 2*rangePageSize)
	second := bytes.Repeat([]byte("b"), 2*rangePageSize)
	for _, tc := range []struct {
		name, header, head, get string
		kept                    int
	}{
		{"validator", "ETag", `"v1"`, `"v1"`, half},
		{"validator not in HEAD", "ETag", "", `"v1"`, half},
		{"date not in HEAD", "Last-Modified", "", objectModified, half},
		{"no validator", "ETag", "", "", 0},
		{"weak validator", "ETag", `W/"v1"`, `W/"v1"`, 0},
		{"malformed ETag", "ETag", `"a b"`, `"a b"`, 0},
		{"malformed date", "Last-Modified", "not-a-date", "not-a-date", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ranges []string
			url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					w.Header().Set(tc.header, tc.head)
					w.Header().Set("Content-Length", fmt.Sprint(len(first)))
					return true
				}
				w.Header().Set(tc.header, tc.get)
				ranges = append(ranges, r.Header.Get("Range"))
				if len(ranges) > 1 {
					serveRange(w, r, second)
					return true
				}
				w.Header().Set("Content-Length", fmt.Sprint(rangePageSize))
				w.Header().Set("Content-Range",
					fmt.Sprintf("bytes 0-%d/%d", rangePageSize-1, len(first)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(first[:half])
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			})
			want := slices.Concat(first[:tc.kept], second[tc.kept:rangePageSize])
			got := make([]byte, rangePageSize)
			if _, err := openRange(t, url).ReadAt(got, 0); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("ReadAt: %v, %d bytes of the first response, want %d",
					err, bytes.Count(got, []byte("a")), tc.kept)
			}
			wantRanges := []string{
				fmt.Sprintf("bytes=0-%d", rangePageSize-1),
				fmt.Sprintf("bytes=%d-%d", tc.kept, rangePageSize-1),
			}
			if !slices.Equal(ranges, wantRanges) {
				t.Fatalf("ranges %q, want %q", ranges, wantRanges)
			}
		})
	}
}

// TestRangeReaderFailedBodyPinsNothing sends a new ETag with a body that is
// rejected or that no retry can resume. That tag must not vouch for a later 200.
func TestRangeReaderFailedBodyPinsNothing(t *testing.T) {
	retryQuickly(t)
	for _, tc := range []struct {
		name, body string
		reset      bool
	}{
		{"truncated", "o", false},
		{"oversized", "old+", false},
		{"reset before body", "", true},
		{"reset in whole object", "o", true},
		{"reset after last byte", "old", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gets atomic.Int64
			url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Length", "3")
					return true
				}
				if match := r.Header.Get("If-Match"); match != "" {
					t.Errorf("If-Match: %s", match)
				}
				w.Header().Set("ETag", `"v2"`)
				if gets.Add(1) > 1 {
					_, _ = w.Write([]byte("new"))
					return true
				}
				w.Header().Set("Content-Range", "bytes 0-2/3")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write([]byte(tc.body))
				w.(http.Flusher).Flush()
				if tc.reset {
					panic(http.ErrAbortHandler)
				}
				return true
			})
			r := openRange(t, url)
			if _, err := r.ReadAt(make([]byte, 3), 0); err == nil {
				t.Fatal("accepted a failed body")
			}
			_, err := r.ReadAt(make([]byte, 3), 0)
			wantError(t, err, "without validator")
		})
	}
}

// hookedBody calls onRead before every read.
type hookedBody struct {
	io.ReadCloser
	onRead func()
}

func (b hookedBody) Read(p []byte) (int, error) {
	b.onRead()
	return b.ReadCloser.Read(p)
}

// hookFirstPage returns a client that calls onRead before it reads the body of
// the first page.
func hookFirstPage(onRead func()) *http.Client {
	return &http.Client{Transport: adcRoundTripFunc(
		func(req *http.Request) (*http.Response, error) {
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err == nil && strings.HasPrefix(req.Header.Get("Range"), "bytes=0-") {
				resp.Body = hookedBody{resp.Body, onRead}
			}
			return resp, err
		})}
}

// TestRangeReaderRechecksPinAfterBody reads the second page, which has a later
// date, between the headers and the body of the first. Nothing is pinned before,
// so only the ETags tell whether both pages are of the same object.
func TestRangeReaderRechecksPinAfterBody(t *testing.T) {
	data := make([]byte, 2*rangePageSize)
	for _, tc := range []struct{ name, first, second, want string }{
		{"other ETag", `"v1"`, `"v2"`, "ETag changed"},
		{"same ETag", `"v1"`, `"v1"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Length", fmt.Sprint(len(data)))
					return true
				}
				tag, modified := tc.first, objectTime
				if !strings.HasPrefix(r.Header.Get("Range"), "bytes=0-") {
					tag, modified = tc.second, objectTime.Add(time.Hour)
				}
				w.Header().Set("ETag", tag)
				w.Header().Set("Last-Modified", modified.UTC().Format(http.TimeFormat))
				serveRange(w, r, data)
				return true
			})
			var r *RangeReader
			client := hookFirstPage(sync.OnceFunc(func() {
				if _, err := r.ReadAt(make([]byte, 1), rangePageSize); err != nil {
					t.Error(err)
				}
			}))
			r, err := NewRangeReader(url, &RemoteConfig{Client: client})
			if err != nil {
				t.Fatal(err)
			}
			_, err = r.ReadAt(make([]byte, 1), 0)
			if tc.want != "" {
				wantError(t, err, tc.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestRangeReaderChecksAllHeaders serves the first page as announced by HEAD
// and the second with one header replaced.
func TestRangeReaderChecksAllHeaders(t *testing.T) {
	data := make([]byte, 2*rangePageSize)
	page := fmt.Sprintf("bytes %d-%d/%d", rangePageSize, len(data)-1, len(data))
	later := objectTime.Add(24 * time.Hour).UTC().Format(http.TimeFormat)
	for _, tc := range []struct {
		name, header string
		values       []string
		want         string
	}{
		{"identity", "Content-Encoding", []string{"Identity", "identity, "}, ""},
		{"two encodings", "Content-Encoding", []string{"identity", "gzip"}, "Content-Encoding"},
		{"encoding list", "Content-Encoding", []string{"identity, gzip"}, "Content-Encoding"},
		{"two ranges", "Content-Range", []string{page, "bytes 0-65535/131072"}, "Content-Range"},
		{"two ETags", "Etag", []string{`"v1"`, `"v2"`}, "ambiguous"},
		{"two dates", "Last-Modified", []string{objectModified, later}, "ambiguous"},
		{"ETag omitted", "Etag", nil, "ETag changed"},
		{"date omitted", "Last-Modified", nil, "Last-Modified changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinned, value := "ETag", `"v1"`
			if tc.header == "Last-Modified" {
				pinned, value = tc.header, objectModified
			}
			url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set(pinned, value)
				if r.Method == http.MethodHead {
					w.Header().Set("Content-Length", fmt.Sprint(len(data)))
					return true
				}
				if strings.HasPrefix(r.Header.Get("Range"), "bytes=0-") {
					serveRange(w, r, data)
					return true
				}
				w.Header().Set("Content-Range", page)
				w.Header()[tc.header] = tc.values
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(data[rangePageSize:])
				return true
			})
			r := openRange(t, url)
			if _, err := r.ReadAt(make([]byte, 1), 0); err != nil {
				t.Fatal(err)
			}
			_, err := r.ReadAt(make([]byte, 1), rangePageSize)
			if tc.want != "" {
				wantError(t, err, tc.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRangeReaderRejectsAmbiguousSize(t *testing.T) {
	url := serveObject(t, nil, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		w.Header()["Content-Range"] = []string{"bytes 0-0/10", "bytes 0-0/20"}
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("0"))
		return true
	})
	_, err := NewRangeReader(url, nil)
	wantError(t, err, "ambiguous")
}

// endedClient sends its requests with a context of its own.
type endedClient struct{ ctx context.Context }

func (c endedClient) RoundTrip(req *http.Request) (*http.Response, error) {
	return http.DefaultTransport.RoundTrip(req.Clone(c.ctx))
}

func TestRangeReaderEndedClient(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	serve := func(http.ResponseWriter, *http.Request) bool { return false }
	url := serveObject(t, []byte("x"), serve)
	for _, ctx := range []context.Context{canceled, expired} {
		start := time.Now()
		client := &http.Client{Transport: endedClient{ctx}}
		_, err := NewRangeReader(url, &RemoteConfig{Client: client})
		if !errors.Is(err, ctx.Err()) || time.Since(start) >= rangeRetryDelay {
			t.Errorf("err = %v after %s, want %v without a retry", err, time.Since(start), ctx.Err())
		}
	}
}
