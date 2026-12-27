package download

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blacktop/ipsw/internal/utils"
	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/sync/singleflight"
)

// RangeReader is a bounded, immutable HTTP ReaderAt. Every response is checked
// against the request and the object first seen, so a server that ignores Range
// or an object replaced mid-read is an error, not wrong bytes.
// ReadAt may be called concurrently: each call sends its own requests, and
// concurrent misses of one page share a single request. No goroutine outlives a
// call, so a RangeReader needs no Close.
type RangeReader struct {
	ctx                   context.Context
	client                *http.Client
	url, agent            string
	size                  int64
	mu                    sync.Mutex // guards pinned
	pinned                validators
	pageSize              int64
	cache                 *lru.Cache[int64, []byte] // page offset -> page, never modified
	pages                 singleflight.Group
	requests, transferred atomic.Int64
}

// rangeRetryDelay is scaled by the attempt number.
var rangeRetryDelay = 500 * time.Millisecond

const (
	rangePageSize   = 64 << 10
	rangeCacheSize  = 8 << 20
	rangeMaxRequest = 4 << 20 // keeps one uncached request within rangeTimeout on slow links
	rangeTimeout    = 2 * time.Minute
	rangeAttempts   = 3 // failures in a row without progress
)

func NewRangeReader(url string, config *RemoteConfig) (*RangeReader, error) {
	return NewRangeReaderContext(context.Background(), url, config)
}

// NewRangeReaderContext binds the initial size check and all subsequent reads to ctx.
func NewRangeReaderContext(
	ctx context.Context, url string, config *RemoteConfig,
) (*RangeReader, error) {
	return newRangeReader(ctx, url, config, rangePageSize, rangeCacheSize)
}

// newRangeReader opens url with pages of pageSize bytes, of which at most
// cacheSize bytes are kept.
func newRangeReader(
	ctx context.Context, url string, config *RemoteConfig, pageSize, cacheSize int,
) (*RangeReader, error) {
	if config == nil {
		config = &RemoteConfig{}
	}
	client := config.Client
	if client == nil {
		client = sharedRemoteHTTPClient(config.Proxy, config.Insecure)
	}
	// Keep the shared client's transport and redirect policy without changing it.
	bounded := *client
	bounded.Timeout = rangeTimeout
	cache, err := lru.New[int64, []byte](cacheSize / pageSize)
	if err != nil {
		return nil, err
	}
	r := &RangeReader{
		ctx: ctx, client: &bounded, url: url, agent: utils.RandomAgent(),
		pageSize: int64(pageSize), cache: cache,
	}
	err = r.retry(func() (kept int64, retry bool, err error) {
		retry, err = r.probeSize()
		return 0, retry, err
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// validators are the headers that identify an object, empty if unknown.
type validators struct{ etag, modified string }

func (r *RangeReader) pins() validators {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pinned
}

// usableValidators returns the validators of resp that a request can be
// conditional on. Servers ignore a condition they cannot parse, so a weak or
// malformed ETag and a malformed date count as missing.
func usableValidators(resp *http.Response) (validators, error) {
	tag, err := singleHeader(resp, "ETag")
	if err != nil {
		return validators{}, err
	}
	modified, err := singleHeader(resp, "Last-Modified")
	if err != nil {
		return validators{}, err
	}
	if !isStrongETag(tag) {
		tag = ""
	}
	if _, err := http.ParseTime(modified); err != nil {
		modified = ""
	}
	return validators{etag: tag, modified: modified}, nil
}

// merge adds the validators got from a response to those pinned. It fails if
// the response lacks a pinned one or has another one. Last-Modified only counts
// while no strong ETag is pinned, even if the request went out before that.
func (pinned validators) merge(got validators) (validators, error) {
	if pinned.etag == "" {
		if err := checkPin("Last-Modified", pinned.modified, got.modified); err != nil {
			return pinned, err
		}
		pinned.modified = got.modified
	}
	if err := checkPin("ETag", pinned.etag, got.etag); err != nil {
		return pinned, err
	}
	pinned.etag = got.etag
	return pinned, nil
}

// pin merges got into the pinned validators, which stay as they are on error.
func (r *RangeReader) pin(got validators) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	merged, err := r.pinned.merge(got)
	if err != nil {
		return err
	}
	r.pinned = merged
	return nil
}

func checkPin(name, want, got string) error {
	if want == "" || got == want {
		return nil
	}
	return fmt.Errorf("remote object %s changed from %q to %q", name, want, got)
}

// isStrongETag reports whether tag is a strong entity tag as RFC 9110 defines
// it: quoted, without spaces, control characters or further quotes.
func isStrongETag(tag string) bool {
	opaque, opened := strings.CutPrefix(tag, `"`)
	opaque, closed := strings.CutSuffix(opaque, `"`)
	for i := range len(opaque) {
		if b := opaque[i]; b <= ' ' || b == '"' || b == 0x7F {
			return false
		}
	}
	return opened && closed
}

// singleHeader returns the value of a header that must not occur twice, or ""
// if it is missing.
func singleHeader(resp *http.Response, name string) (string, error) {
	values := resp.Header.Values(name)
	if len(values) > 1 {
		return "", fmt.Errorf("ambiguous HTTP response: %s=%q", name, values)
	}
	return resp.Header.Get(name), nil
}

func (r *RangeReader) Size() int64 { return r.size }
func (r *RangeReader) Stats() (requests, bytes int64) {
	return r.requests.Load(), r.transferred.Load()
}

// retry runs request until it succeeds, fails for good or is out of attempts. A
// failure that leaves bytes for the next request to keep starts the count again.
func (r *RangeReader) retry(request func() (kept int64, retry bool, err error)) error {
	for attempt := 1; ; attempt++ {
		kept, retry, err := request()
		if canceled := r.ctx.Err(); canceled != nil {
			return canceled
		}
		if kept > 0 {
			attempt = 1
		}
		if err == nil || !retry || attempt == rangeAttempts {
			return err
		}
		if err := waitForContext(r.ctx, time.Duration(attempt)*rangeRetryDelay); err != nil {
			return err
		}
	}
}

// do sends one request that asks for the object with the ETag in want, or for
// the one with its Last-Modified if that is empty. Transport failures and
// transient server errors can be retried. The caller closes the body of a
// response.
func (r *RangeReader) do(
	method, byteRange string, want validators,
) (*http.Response, bool, error) {
	req, err := http.NewRequestWithContext(r.ctx, method, r.url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", r.agent)
	req.Header.Set("Accept-Encoding", "identity")
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	if want.etag != "" {
		req.Header.Set("If-Match", want.etag)
	} else if want.modified != "" {
		req.Header.Set("If-Unmodified-Since", want.modified)
	}
	resp, err := r.client.Do(req)
	if errors.Is(err, ErrDevPortalAuthRequired) {
		return nil, false, ErrDevPortalAuthRequired
	}
	if err != nil {
		return nil, !endedByCaller(err), err
	}
	if transientStatus(resp.StatusCode) {
		_ = resp.Body.Close()
		return nil, true, fmt.Errorf("HTTP %s request failed: %s", method, resp.Status)
	}
	return resp, false, nil
}

// endedByCaller reports whether a context that the transport of the caller's
// client brings along ended the request. The client's own timeout returns
// another error, which only matches context.DeadlineExceeded.
func endedByCaller(err error) bool {
	cause := errors.Unwrap(err)
	return cause == context.Canceled || cause == context.DeadlineExceeded
}

func transientStatus(code int) bool {
	return code >= 500 || code == http.StatusTooManyRequests || code == http.StatusRequestTimeout
}

// probeSize sets the object size and pins its validators.
func (r *RangeReader) probeSize() (retry bool, err error) {
	resp, retry, err := r.do(http.MethodHead, "", validators{})
	if err != nil {
		return retry, err
	}
	_ = resp.Body.Close()
	// Signed URLs may allow GET only.
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusMethodNotAllowed {
		return r.probeSizeWithGet()
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
		return false, fmt.Errorf("remote object size unavailable: %s, Content-Length=%d",
			resp.Status, resp.ContentLength)
	}
	r.size = resp.ContentLength
	got, err := usableValidators(resp)
	if err != nil {
		return false, err
	}
	return false, r.pin(got)
}

// probeSizeWithGet reads the size from the response to a request for one byte.
func (r *RangeReader) probeSizeWithGet() (retry bool, err error) {
	resp, retry, err := r.do(http.MethodGet, "bytes=0-0", validators{})
	if err != nil {
		return retry, err
	}
	defer func() { _ = resp.Body.Close() }()
	if r.size, err = probedSize(resp); err != nil {
		return false, err
	}
	_, _, retry, err = r.receive(resp, 0, make([]byte, 1))
	return retry, err
}

// probedSize returns the object size stated by a response to "bytes=0-0".
func probedSize(resp *http.Response) (int64, error) {
	if resp.StatusCode == http.StatusOK && resp.ContentLength == 1 {
		return 1, nil
	}
	contentRange := resp.Header.Get("Content-Range")
	total, ok := strings.CutPrefix(contentRange, "bytes 0-0/")
	size, err := strconv.ParseUint(total, 10, 63)
	if resp.StatusCode != http.StatusPartialContent || !ok || err != nil || size == 0 {
		return 0, fmt.Errorf("remote object size unavailable: %s, Content-Range=%q",
			resp.Status, contentRange)
	}
	return int64(size), nil
}

// fetch fills dst with the bytes at offset. Transport failures and transient
// server errors are retried; a response that contradicts the request is not.
// A retry asks only for what is missing, so that a link too slow to bring a
// large page within rangeTimeout still gets it, however many requests that takes.
// It starts over if no validator ties the missing bytes to those already read, or
// if the request is for the whole object, the only one a server without ranges
// can answer.
func (r *RangeReader) fetch(offset int64, dst []byte) error {
	return r.retry(func() (int64, bool, error) {
		kept, retry, err := r.fetchOnce(offset, dst)
		offset, dst = offset+kept, dst[kept:]
		return kept, retry, err
	})
}

// fetchOnce sends one request for the bytes at offset. A retry can keep the
// first kept bytes of dst.
func (r *RangeReader) fetchOnce(offset int64, dst []byte) (kept int64, retry bool, err error) {
	r.requests.Add(1)
	byteRange := fmt.Sprintf("bytes=%d-%d", offset, offset+int64(len(dst))-1)
	sent := r.pins()
	resp, retry, err := r.do(http.MethodGet, byteRange, sent)
	if err != nil {
		return 0, retry, err
	}
	defer func() { _ = resp.Body.Close() }()
	// Nothing ties a whole object to the one opened but a validator known before.
	if resp.StatusCode == http.StatusOK && sent == (validators{}) {
		return 0, false, fmt.Errorf(
			"server ignored HTTP range request for %q of an object without validator: %s",
			byteRange, resp.Status)
	}
	read, kept, retry, err := r.receive(resp, offset, dst)
	r.transferred.Add(read)
	return kept, retry, err
}

// receive fills dst from the response to a request for the bytes at offset. It
// pins the validators of the response, but only once the body is complete or a
// retry can keep the first kept bytes of it.
func (r *RangeReader) receive(
	resp *http.Response, offset int64, dst []byte,
) (read, kept int64, retry bool, err error) {
	size := int64(len(dst))
	got, err := r.checkHeaders(resp, offset, size)
	if err != nil {
		return 0, 0, false, err
	}
	read, retry, err = readBody(resp.Body, dst)
	if retry && r.canResume(got, read, size) {
		kept = read
	}
	if err != nil && kept == 0 {
		return read, 0, retry, err
	}
	// Another response may have pinned its validators in the meantime.
	if err := r.pin(got); err != nil {
		return read, 0, false, err
	}
	return read, kept, retry, err
}

// checkHeaders returns the usable validators of resp if it is the answer to a
// request for size bytes at offset of the pinned object.
func (r *RangeReader) checkHeaders(
	resp *http.Response, offset, size int64,
) (validators, error) {
	if err := r.checkResponse(resp, offset, size); err != nil {
		return validators{}, err
	}
	got, err := usableValidators(resp)
	if err != nil {
		return validators{}, err
	}
	_, err = r.pins().merge(got)
	return got, err
}

// canResume reports whether a request for the rest of size bytes can follow a
// response with the validators got that broke off after read bytes.
func (r *RangeReader) canResume(got validators, read, size int64) bool {
	return got != (validators{}) && read < size && size < r.size
}

// checkResponse reports whether the body of resp is the size bytes at offset.
// A 200 is the whole object, so it only answers a request for all of it.
func (r *RangeReader) checkResponse(resp *http.Response, offset, size int64) error {
	if encodings := resp.Header.Values("Content-Encoding"); !isIdentity(encodings) {
		return fmt.Errorf("invalid HTTP range response: Content-Encoding=%q", encodings)
	}
	want := fmt.Sprintf("bytes %d-%d/%d", offset, offset+size-1, r.size)
	if err := checkStatus(resp, want, size == r.size); err != nil {
		return err
	}
	if resp.ContentLength >= 0 && resp.ContentLength != size {
		return fmt.Errorf("invalid HTTP range response: Content-Length=%d, expected %d",
			resp.ContentLength, size)
	}
	return nil
}

// isIdentity reports whether the Content-Encoding header fields leave a body as
// it is.
func isIdentity(encodings []string) bool {
	for encoding := range strings.SplitSeq(strings.Join(encodings, ","), ",") {
		encoding = strings.TrimSpace(encoding)
		if encoding != "" && !strings.EqualFold(encoding, "identity") {
			return false
		}
	}
	return true
}

// checkStatus checks the status and range of a response to a request for the
// Content-Range want, which is the whole object or a part of it.
func checkStatus(resp *http.Response, want string, whole bool) error {
	got, err := singleHeader(resp, "Content-Range")
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusPartialContent && got == want:
		return nil
	case resp.StatusCode == http.StatusOK && whole:
		return nil
	case resp.StatusCode == http.StatusOK:
		return fmt.Errorf("server ignored HTTP range request for %q: %s", want, resp.Status)
	case resp.StatusCode == http.StatusPreconditionFailed:
		return fmt.Errorf("remote object changed: %s", resp.Status)
	default:
		return fmt.Errorf("invalid HTTP range response: %s, Content-Range=%q, expected %q",
			resp.Status, got, want)
	}
}

// readBody fills dst from body, which must end there. Its errors do not wrap
// io.EOF, which would tell a caller of ReadAt that the object ends here.
// A body that the server ended early is wrong; one that broke off can be retried.
func readBody(body io.Reader, dst []byte) (read int64, retry bool, err error) {
	n := 0
	// io.ReadFull would report both as io.ErrUnexpectedEOF.
	for n < len(dst) && err == nil {
		var count int
		count, err = body.Read(dst[n:])
		n += count
	}
	if n < len(dst) {
		return int64(n), err != io.EOF,
			fmt.Errorf("truncated range body: %d != %d: %v", n, len(dst), err)
	}
	extra, err := io.ReadFull(body, make([]byte, 1))
	if extra > 0 {
		return int64(n + extra), false, fmt.Errorf("oversized range body: expected %d bytes", n)
	}
	if err != io.EOF {
		return int64(n), true, fmt.Errorf("range body of %d bytes did not end: %w", n, err)
	}
	return int64(n), false, nil
}

// page returns the cached page that starts at offset, fetching it on a miss.
func (r *RangeReader) page(offset int64) ([]byte, error) {
	if data, ok := r.cache.Get(offset); ok {
		return data, nil
	}
	fetched, err, _ := r.pages.Do(strconv.FormatInt(offset, 10), func() (any, error) {
		if data, ok := r.cache.Get(offset); ok {
			return data, nil
		}
		data := make([]byte, min(r.pageSize, r.size-offset))
		if err := r.fetch(offset, data); err != nil {
			return nil, err
		}
		r.cache.Add(offset, data)
		return data, nil
	})
	if err != nil {
		return nil, err
	}
	data, ok := fetched.([]byte)
	if !ok {
		return nil, fmt.Errorf("range page at offset %d has type %T", offset, fetched)
	}
	return data, nil
}

// ReadAt implements io.ReaderAt.
func (r *RangeReader) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, fmt.Errorf("negative read offset: %d", off)
	}
	if off >= r.size {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && off < r.size {
		count, err := r.readChunk(p[n:], off)
		if err != nil {
			return n, err
		}
		n += count
		off += int64(count)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// readChunk copies the start of the bytes at off, which is within the object.
func (r *RangeReader) readChunk(p []byte, off int64) (int, error) {
	// Large reads are contiguous payload and bypass the page cache.
	if int64(len(p)) > r.pageSize {
		size := min(int64(len(p)), r.size-off, rangeMaxRequest)
		return int(size), r.fetch(off, p[:size])
	}
	page := off / r.pageSize * r.pageSize
	data, err := r.page(page)
	if err != nil {
		return 0, err
	}
	return copy(p, data[off-page:]), nil
}
