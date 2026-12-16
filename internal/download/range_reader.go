package download

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/blacktop/ipsw/internal/utils"
	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/sync/singleflight"
)

// RangeReader is a bounded, immutable HTTP ReaderAt. Unlike the ZIP reader's
// sequential-download cache, it is intended for sparse filesystem access.
// ReadAt may be called concurrently: each call sends its own requests, and
// concurrent misses of one page share a single request.
type RangeReader struct {
	ctx                   context.Context
	client                *http.Client
	url, agent            string
	size                  int64
	etag                  atomic.Pointer[string]    // first strong validator from HEAD or a range GET
	cache                 *lru.Cache[int64, []byte] // page offset -> page, never modified
	pages                 singleflight.Group
	requests, transferred atomic.Int64
}

// rangeRetryDelay is scaled by the attempt number.
var rangeRetryDelay = 500 * time.Millisecond

const (
	rangePageSize   = 64 << 10
	rangeCacheSize  = 8 << 20
	rangeMaxRequest = 4 << 20 // keeps one request within rangeTimeout on slow links
	rangeTimeout    = 2 * time.Minute
	rangeAttempts   = 3
)

func NewRangeReader(url string, config *RemoteConfig) (*RangeReader, error) {
	return NewRangeReaderContext(context.Background(), url, config)
}

// NewRangeReaderContext binds the initial size check and all subsequent reads to ctx.
func NewRangeReaderContext(
	ctx context.Context, url string, config *RemoteConfig,
) (*RangeReader, error) {
	if config == nil {
		config = &RemoteConfig{}
	}
	client := config.Client
	if client == nil {
		client = NewRemoteHTTPClient(config.Proxy, config.Insecure)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return nil, err
	}
	agent := utils.RandomAgent()
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Accept-Encoding", "identity")
	// Keep the shared client's transport and redirect policy without changing it.
	bounded := *client
	bounded.Timeout = rangeTimeout
	resp, err := bounded.Do(req)
	if err != nil {
		if errors.Is(err, ErrDevPortalAuthRequired) {
			return nil, ErrDevPortalAuthRequired
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
		return nil, fmt.Errorf("remote image size unavailable: %s", resp.Status)
	}
	cache, err := lru.New[int64, []byte](rangeCacheSize / rangePageSize)
	if err != nil {
		return nil, err
	}
	r := &RangeReader{
		ctx: ctx, client: &bounded, url: url, agent: agent, size: resp.ContentLength, cache: cache,
	}
	r.pinETag(resp.Header.Get("ETag"))
	return r, nil
}

func (r *RangeReader) pinETag(tag string) {
	if tag != "" && !strings.HasPrefix(tag, "W/") {
		r.etag.CompareAndSwap(nil, &tag)
	}
}

func (r *RangeReader) Size() int64 { return r.size }
func (r *RangeReader) Stats() (requests, bytes int64) {
	return r.requests.Load(), r.transferred.Load()
}

// fetch fills dst with the bytes at offset. Transport failures and transient
// server errors are retried; a response that contradicts the request is not.
func (r *RangeReader) fetch(offset int64, dst []byte) error {
	for attempt := 1; ; attempt++ {
		retry, err := r.fetchOnce(offset, dst)
		if canceled := r.ctx.Err(); canceled != nil {
			return canceled
		}
		if err == nil || !retry || attempt == rangeAttempts {
			return err
		}
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-time.After(time.Duration(attempt) * rangeRetryDelay):
		}
	}
}

func (r *RangeReader) fetchOnce(offset int64, dst []byte) (retry bool, err error) {
	size := len(dst)
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", r.agent)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+int64(size)-1))
	pinned := r.etag.Load()
	if pinned != nil {
		req.Header.Set("If-Match", *pinned)
	}
	r.requests.Add(1)
	resp, err := r.client.Do(req)
	if err != nil {
		return !errors.Is(err, ErrDevPortalAuthRequired), err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return true, fmt.Errorf("HTTP range request failed: %s", resp.Status)
	}
	want := fmt.Sprintf("bytes %d-%d/%d", offset, offset+int64(size)-1, r.size)
	if resp.StatusCode != http.StatusPartialContent || resp.Header.Get("Content-Range") != want ||
		(resp.ContentLength >= 0 && resp.ContentLength != int64(size)) ||
		(resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") {
		return false, fmt.Errorf("invalid HTTP range response: %s, Content-Range=%q, expected %q", resp.Status, resp.Header.Get("Content-Range"), want)
	}
	tag := resp.Header.Get("ETag")
	if pinned == nil {
		// Concurrent first requests may have gone out without If-Match.
		r.pinETag(tag)
		pinned = r.etag.Load()
	}
	if pinned != nil && tag != "" && *pinned != tag {
		return false, fmt.Errorf("remote image ETag changed from %q to %q", *pinned, tag)
	}
	n, err := io.ReadFull(resp.Body, dst)
	r.transferred.Add(int64(n))
	if err != nil {
		return true, fmt.Errorf("truncated range body: %d != %d: %v", n, size, err)
	}
	if extra, _ := resp.Body.Read(make([]byte, 1)); extra > 0 {
		r.transferred.Add(int64(extra))
		return false, fmt.Errorf("oversized range body: expected %d bytes", size)
	}
	return false, nil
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
		data := make([]byte, min(int64(rangePageSize), r.size-offset))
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

func (r *RangeReader) ReadAt(p []byte, off int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if off < 0 {
		return 0, fmt.Errorf("negative read offset: %d", off)
	}
	n := 0
	for n < len(p) && off < r.size {
		// Large reads are contiguous payload and bypass the metadata page cache.
		if len(p)-n > rangePageSize {
			size := int(min(int64(len(p)-n), r.size-off, rangeMaxRequest))
			if err := r.fetch(off, p[n:n+size]); err != nil {
				return n, err
			}
			off += int64(size)
			n += size
			continue
		}
		page := off / int64(rangePageSize) * int64(rangePageSize)
		data, err := r.page(page)
		if err != nil {
			return n, err
		}
		count := copy(p[n:], data[off-page:])
		n += count
		off += int64(count)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
