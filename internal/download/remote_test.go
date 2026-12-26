package download

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeRemoteZipBlockSize(t *testing.T) {
	tests := []struct {
		name      string
		blockSize int
		want      int
	}{
		{name: "unset", blockSize: 0, want: DefaultRemoteZipBlockSize},
		{name: "negative", blockSize: -1, want: DefaultRemoteZipBlockSize},
		{name: "tiny", blockSize: 1, want: DefaultRemoteZipBlockSize},
		{name: "default", blockSize: DefaultRemoteZipBlockSize, want: DefaultRemoteZipBlockSize},
		{name: "custom", blockSize: 4 * 1024 * 1024, want: 4 * 1024 * 1024},
		{name: "too large", blockSize: math.MaxInt, want: LargeRemoteZipBlockSize},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := NormalizeRemoteZipBlockSize(test.blockSize); got != test.want {
				t.Fatalf("NormalizeRemoteZipBlockSize(%d) = %d, want %d", test.blockSize, got, test.want)
			}
		})
	}
}

func TestRemoteZipBlockSizeForMemberSize(t *testing.T) {
	tests := []struct {
		name string
		size uint64
		want int
	}{
		{name: "tiny", size: 1024, want: DefaultRemoteZipBlockSize},
		{name: "one megabyte", size: 1 * 1024 * 1024, want: DefaultRemoteZipBlockSize},
		{name: "small", size: 2 * 1024 * 1024, want: smallRemoteZipBlockSize},
		{name: "medium", size: 12 * 1024 * 1024, want: mediumRemoteZipBlockSize},
		{name: "large", size: 64 * 1024 * 1024, want: LargeRemoteZipBlockSize},
		{name: "huge", size: 1024 * 1024 * 1024, want: LargeRemoteZipBlockSize},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := RemoteZipBlockSizeForMemberSize(test.size); got != test.want {
				t.Fatalf("RemoteZipBlockSizeForMemberSize(%d) = %d, want %d", test.size, got, test.want)
			}
		})
	}
}

func TestNewRemoteZipReaderUsesConfiguredBlockSize(t *testing.T) {
	spans := readRemoteZipMemberRangeSpans(t, smallRemoteZipBlockSize)
	if !hasBlockMultiple(spans, smallRemoteZipBlockSize) {
		t.Fatalf("range spans %v do not include a multiple of configured block size %d", spans, smallRemoteZipBlockSize)
	}
}

func TestNewRemoteZipReaderClampsTinyBlockSize(t *testing.T) {
	spans := readRemoteZipMemberRangeSpans(t, 1)
	if !hasBlockMultiple(spans, DefaultRemoteZipBlockSize) {
		t.Fatalf("range spans %v do not include a multiple of default block size %d", spans, DefaultRemoteZipBlockSize)
	}
}

func readRemoteZipMemberRangeSpans(t *testing.T, blockSize int) []int64 {
	t.Helper()

	zipData := storedZip(t, bytes.Repeat([]byte("A"), 2*1024*1024))

	var (
		mu    sync.Mutex
		spans []int64
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"remote-test"`)
		rangeSpans, err := parseRangeSpans(r.Header.Get("Range"), int64(len(zipData)))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(rangeSpans) > 0 {
			mu.Lock()
			spans = append(spans, rangeSpans...)
			mu.Unlock()
		}
		http.ServeContent(w, r, "payload.zip", time.Unix(0, 0), bytes.NewReader(zipData))
	}))
	defer server.Close()

	zr, err := NewRemoteZipReader(server.URL, &RemoteConfig{BlockSize: blockSize})
	if err != nil {
		t.Fatalf("NewRemoteZipReader: %v", err)
	}
	if len(zr.File) != 1 {
		t.Fatalf("zip file count = %d, want 1", len(zr.File))
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatalf("open zip member: %v", err)
	}
	defer rc.Close()
	if _, err := io.ReadAll(rc); err != nil {
		t.Fatalf("read zip member: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	return append([]int64(nil), spans...)
}

func hasBlockMultiple(spans []int64, blockSize int) bool {
	for _, span := range spans {
		if span >= int64(blockSize) && span%int64(blockSize) == 0 {
			return true
		}
	}
	return false
}

func parseRangeSpans(header string, length int64) ([]int64, error) {
	if header == "" {
		return nil, nil
	}
	value, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return nil, fmt.Errorf("unsupported range %q", header)
	}
	parts := strings.Split(value, ",")
	spans := make([]int64, 0, len(parts))
	for _, part := range parts {
		start, end, err := parseRangeSpan(strings.TrimSpace(part), length)
		if err != nil {
			return nil, err
		}
		spans = append(spans, end-start+1)
	}
	return spans, nil
}

func parseRangeSpan(value string, length int64) (int64, int64, error) {
	startText, endText, ok := strings.Cut(value, "-")
	if !ok {
		return 0, 0, fmt.Errorf("bad range %q", value)
	}
	var start int64
	var err error
	if startText == "" {
		suffix, err := strconv.ParseInt(endText, 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("bad suffix range: %w", err)
		}
		start = length - suffix
		endText = ""
	} else {
		start, err = strconv.ParseInt(startText, 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("bad range start: %w", err)
		}
	}

	end := length - 1
	if endText != "" {
		end, err = strconv.ParseInt(endText, 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("bad range end: %w", err)
		}
	}
	if end >= length {
		end = length - 1
	}
	if start < 0 || start > end {
		return 0, 0, fmt.Errorf("invalid range %q", value)
	}
	return start, end, nil
}

func TestNewRemoteZipReaderReportsAppleIDSignInRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://idmsa.apple.com/IDMSWebAuth/signin?appIdKey=abc&path=%2Fservices-account%2Fdownload", http.StatusFound)
	}))
	defer server.Close()

	zipURL := server.URL + "/services-account/download?path=/WWDC_2020/iOS_14_beta/Restore.ipsw"
	_, err := NewRemoteZipReader(zipURL, nil)
	if !errors.Is(err, ErrDevPortalAuthRequired) {
		t.Fatalf("err = %v, want ErrDevPortalAuthRequired", err)
	}
	if got := err.Error(); got != ErrDevPortalAuthRequired.Error() {
		t.Fatalf("err = %q, want the bare sign-in error without range-request noise", got)
	}
}

func TestNewRemoteHTTPClientFollowsOrdinaryRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	resp, err := NewRemoteHTTPClient("", false).Get(server.URL + "/start")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want %q", body, "ok")
	}
}

func TestNewRemoteHTTPClientStopsRedirectLoops(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer server.Close()

	_, err := NewRemoteHTTPClient("", false).Get(server.URL + "/loop")
	if err == nil || !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Fatalf("err = %v, want redirect loop to be stopped", err)
	}
}

// TestNewRemoteHTTPClientReusesConnectionsOfConcurrentRequests sends two
// rounds of concurrent requests and checks that the second round opens no
// connection of its own.
func TestNewRemoteHTTPClientReusesConnectionsOfConcurrentRequests(t *testing.T) {
	const together = 6
	var opened atomic.Int64
	arrived := make(chan struct{}, together)
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-release
		_, _ = w.Write([]byte("ok"))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	client := NewRemoteHTTPClient("", false)
	for round := 1; round <= 2; round++ {
		var group sync.WaitGroup
		failed := make(chan error, together)
		for range together {
			group.Go(func() {
				resp, err := client.Get(server.URL)
				if err != nil {
					failed <- err
					return
				}
				defer resp.Body.Close()
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					failed <- err
				}
			})
		}
		// Every request of the round is in flight before any is answered.
		for range together {
			select {
			case <-arrived:
			case <-time.After(5 * time.Second):
				t.Fatalf("round %d: requests did not all arrive", round)
			}
		}
		for range together {
			release <- struct{}{}
		}
		group.Wait()
		close(failed)
		for err := range failed {
			t.Fatal(err)
		}
	}
	if got := opened.Load(); got != together {
		t.Fatalf("%d connections opened for two rounds of %d requests, want %d", got, together, together)
	}
}

// storedZip returns a ZIP with one uncompressed member for each payload.
func storedZip(t *testing.T, payloads ...[]byte) []byte {
	t.Helper()
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	for i, payload := range payloads {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

// numberedBytes returns size bytes that differ between blocks.
func numberedBytes(size int) []byte {
	data := make([]byte, 0, size+8)
	for i := 0; len(data) < size; i++ {
		data = binary.LittleEndian.AppendUint64(data, uint64(i))
	}
	return data[:size]
}

func TestNewRemoteZipReaderExtractsMembers(t *testing.T) {
	payloads := [][]byte{[]byte("small"), numberedBytes(3*DefaultRemoteZipBlockSize + 5)}
	// Without Accept-Ranges, Content-Type and validators on HEAD.
	data := storedZip(t, payloads...)
	url := serveObject(t, data, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		} else {
			w.Header()["Content-Type"] = nil
			serveRange(w, r, data)
		}
		return true
	})
	zr, err := NewRemoteZipReader(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range payloads {
		got, err := fs.ReadFile(zr, fmt.Sprint(i))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("member %d: %d bytes, %v, want %d", i, len(got), err, len(want))
		}
	}
}

func TestNewRemoteZipReaderReportsReplacedObject(t *testing.T) {
	var replaced atomic.Bool
	data := storedZip(t, make([]byte, 4*DefaultRemoteZipBlockSize))
	url := serveObject(t, data, func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("ETag", fmt.Sprintf(`"%t"`, replaced.Load()))
		return false
	})
	zr, err := NewRemoteZipReader(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	replaced.Store(true)
	_, err = fs.ReadFile(zr, "0")
	wantError(t, err, "changed")
}

func TestRemoteZipCacheIsBounded(t *testing.T) {
	const blockSize = smallRemoteZipBlockSize
	data := make([]byte, remoteZipCacheSize+4*blockSize)
	url := serveObject(t, data, func(http.ResponseWriter, *http.Request) bool { return false })
	r, err := newRangeReader(t.Context(), url, nil, blockSize, remoteZipCacheSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, io.NewSectionReader(r, 0, r.Size())); err != nil {
		t.Fatal(err)
	}
	// The object is a multiple of the block size, so every block is full.
	if kept := r.cache.Len() * blockSize; kept != remoteZipCacheSize {
		t.Fatalf("cache keeps %d bytes, want %d", kept, remoteZipCacheSize)
	}
	before, _ := r.Stats()
	if want := int64(len(data) / blockSize); before != want {
		t.Fatalf("sequential read took %d requests, want %d", before, want)
	}
	for _, read := range []struct{ off, requests int64 }{
		{r.Size() - 1, before}, // still cached
		{0, before + 1},        // evicted
	} {
		if _, err := r.ReadAt(make([]byte, 1), read.off); err != nil {
			t.Fatal(err)
		}
		if got, _ := r.Stats(); got != read.requests {
			t.Fatalf("read at %d: %d requests in all, want %d", read.off, got, read.requests)
		}
	}
}

func TestRemoteReadersShareDefaultClient(t *testing.T) {
	var opened atomic.Int64
	data := storedZip(t, []byte("shared"))
	server := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			http.ServeContent(w, r, "", objectTime, bytes.NewReader(data))
		}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	for range 3 {
		if _, err := NewRemoteZipReader(server.URL, &RemoteConfig{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := opened.Load(); got != 1 {
		t.Errorf("%d connections opened by three readers, want 1", got)
	}
	shared := sharedRemoteHTTPClient("", false)
	if shared != sharedRemoteHTTPClient("", false) {
		t.Error("same settings, different clients")
	}
	if shared == sharedRemoteHTTPClient("", true) ||
		shared == sharedRemoteHTTPClient("http://127.0.0.1:1", false) {
		t.Error("different settings, same client")
	}
}
