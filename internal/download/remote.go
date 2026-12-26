package download

import (
	"archive/zip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// ErrDevPortalAuthRequired is returned when a request is redirected to the
// Apple ID sign-in page: the URL is served by the Apple Developer Portal and
// cannot be fetched without a signed-in developer account.
var ErrDevPortalAuthRequired = errors.New(
	"requires a signed-in Apple Developer account (redirected to the Apple ID sign-in page)")

const appleIDSignInHost = "idmsa.apple.com"

// RemoteConfig is the remote reader config
type RemoteConfig struct {
	Proxy    string
	Insecure bool
	// Client overrides Proxy/Insecure when set and is safe to share across
	// readers for connection reuse.
	Client *http.Client
	// BlockSize is the size of one HTTP range request of a remote ZIP. Values are
	// clamped to [DefaultRemoteZipBlockSize, LargeRemoteZipBlockSize]; if unset,
	// DefaultRemoteZipBlockSize is used.
	BlockSize int
}

const (
	// DefaultRemoteZipBlockSize suits metadata and tiny member reads.
	DefaultRemoteZipBlockSize = 128 * 1024
	// LargeRemoteZipBlockSize is tuned for multi-GB firmware members.
	LargeRemoteZipBlockSize = 8 * 1024 * 1024

	mediumRemoteZipBlockSize = 4 * 1024 * 1024
	smallRemoteZipBlockSize  = 1 * 1024 * 1024

	// remoteZipCacheSize bounds the blocks a remote ZIP reader keeps. It holds
	// two of the largest, so a read across a boundary does not evict its own.
	remoteZipCacheSize = 2 * LargeRemoteZipBlockSize
)

// NormalizeRemoteZipBlockSize clamps blockSize to the supported range.
func NormalizeRemoteZipBlockSize(blockSize int) int {
	switch {
	case blockSize <= 0:
		return DefaultRemoteZipBlockSize
	case blockSize < DefaultRemoteZipBlockSize:
		return DefaultRemoteZipBlockSize
	case blockSize > LargeRemoteZipBlockSize:
		return LargeRemoteZipBlockSize
	default:
		return blockSize
	}
}

// remoteIdleConnsPerHost is how many idle connections a remote client keeps
// to one host. A caller that reads N ranges at once needs N of them, or each
// round of reads opens N-2 new TLS connections (net/http keeps 2). Measured
// on 2026-12-12 against updates.cdn-apple.com, which speaks HTTP/1.1 only,
// 6 ranges at once over a 170 ms round trip: 13 to 31 new connections for
// 27 to 50 requests with 2 kept, 6 to 10 with enough kept, and 19% to 35%
// less time. Connections are only kept after they were used, so the number
// bounds sockets, not speed.
const remoteIdleConnsPerHost = 16

// NewRemoteHTTPClient returns an HTTP client configured for remote ZIP range
// requests. Its timeouts bound a stalled connection, not a slow transfer.
func NewRemoteHTTPClient(proxy string, insecure bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: GetProxy(proxy),
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: insecure},
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   remoteIdleConnsPerHost,
		},
		CheckRedirect: rejectAppleIDSignInRedirect,
	}
}

type remoteClientKey struct {
	proxy    string
	insecure bool
}

var (
	remoteClientsMu sync.Mutex
	remoteClients   = make(map[remoteClientKey]*http.Client)
)

// sharedRemoteHTTPClient returns the client that all readers with the same
// settings use, so that repeated calls reuse connections.
func sharedRemoteHTTPClient(proxy string, insecure bool) *http.Client {
	key := remoteClientKey{proxy: proxy, insecure: insecure}
	remoteClientsMu.Lock()
	defer remoteClientsMu.Unlock()
	client, ok := remoteClients[key]
	if !ok {
		client = NewRemoteHTTPClient(proxy, insecure)
		remoteClients[key] = client
	}
	return client
}

// rejectAppleIDSignInRedirect keeps net/http's default redirect limit but fails
// fast when an anonymous request is bounced to the Apple ID sign-in page, which
// would otherwise be followed and served as an HTML login form.
func rejectAppleIDSignInRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Host == appleIDSignInHost {
		return ErrDevPortalAuthRequired
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// RemoteZipBlockSizeForMemberSize picks a range-request block size for the
// compressed bytes expected to be read from a remote ZIP member.
func RemoteZipBlockSizeForMemberSize(size uint64) int {
	switch {
	case size <= 1*1024*1024:
		return DefaultRemoteZipBlockSize
	case size <= 8*1024*1024:
		return smallRemoteZipBlockSize
	case size <= 16*1024*1024:
		return mediumRemoteZipBlockSize
	default:
		return LargeRemoteZipBlockSize
	}
}

// RemoteZipBlockSizeForFiles picks a block size based on the largest compressed
// ZIP member in files.
func RemoteZipBlockSizeForFiles(files []*zip.File) int {
	var maxSize uint64
	for _, file := range files {
		if file != nil && file.CompressedSize64 > maxSize {
			maxSize = file.CompressedSize64
		}
	}
	return RemoteZipBlockSizeForMemberSize(maxSize)
}

// NewRemoteZipReader returns a new remote zip file reader. It keeps at most
// remoteZipCacheSize bytes of the file in memory and needs no Close.
func NewRemoteZipReader(zipURL string, config *RemoteConfig) (*zip.Reader, error) {
	if config == nil {
		config = &RemoteConfig{}
	}

	blockSize := NormalizeRemoteZipBlockSize(config.BlockSize)
	reader, err := newRangeReader(
		context.Background(), zipURL, config, blockSize, remoteZipCacheSize)
	if err != nil {
		if errors.Is(err, ErrDevPortalAuthRequired) {
			return nil, err
		}
		return nil, fmt.Errorf("failed to open remote zip: %w", err)
	}

	zr, err := zip.NewReader(reader, reader.Size())
	if err != nil {
		return nil, fmt.Errorf("failed to create zip reader: %w", err)
	}

	return zr, nil
}
