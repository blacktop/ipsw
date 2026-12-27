package info

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
)

// 192.0.2.1 is reserved for documentation, so no real host has it.
const publicTestURL = "http://192.0.2.1/test.ipsw"

// proxyPublicClient makes handler answer publicClient's requests for public hosts.
func proxyPublicClient(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	proxy := httptest.NewServer(handler)
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := newPublicClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is a %T", client.Transport)
	}
	transport.Proxy = func(req *http.Request) (*url.URL, error) {
		if req.URL.Hostname() == "127.0.0.1" {
			return nil, nil
		}
		return proxyURL, nil
	}
	t.Cleanup(client.CloseIdleConnections)
	previous := publicClient
	t.Cleanup(func() { publicClient = previous })
	publicClient = func() *http.Client { return client }
}

func remoteInfo(t *testing.T, target string) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	query := "/info/remote?url=" + url.QueryEscape(target)
	c.Request = httptest.NewRequest(http.MethodGet, query, nil)
	getRemoteInfo(c)
	return rec
}

func privateServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the private server got a request")
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestRemoteInfoRefusesPrivateRedirect(t *testing.T) {
	private := privateServer(t)
	var public atomic.Int32
	proxyPublicClient(t, func(w http.ResponseWriter, r *http.Request) {
		public.Add(1)
		http.Redirect(w, r, private, http.StatusFound)
	})
	rec := remoteInfo(t, publicTestURL)
	if rec.Code != http.StatusInternalServerError ||
		!strings.Contains(rec.Body.String(), "refusing redirect") {
		t.Errorf("got %d %s, want a refused redirect", rec.Code, rec.Body)
	}
	if public.Load() == 0 {
		t.Error("the public URL was not requested")
	}
}

func TestPublicClientRefusesRedirect(t *testing.T) {
	private := privateServer(t)
	for _, target := range []string{private, "file:///etc/passwd", "http://169.254.169.254/"} {
		// The refused target follows a redirect that is allowed.
		proxyPublicClient(t, func(w http.ResponseWriter, r *http.Request) {
			next := target
			if r.URL.Path != "/again" {
				next = "http://192.0.2.1/again"
			}
			http.Redirect(w, r, next, http.StatusFound)
		})
		resp, err := publicClient().Get(publicTestURL)
		if err == nil {
			_ = resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
			t.Errorf("%s: error = %v, want a refused redirect", target, err)
		}
	}
}

func TestPublicClientBoundsRedirects(t *testing.T) {
	proxyPublicClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, publicTestURL, http.StatusFound)
	})
	resp, err := publicClient().Get(publicTestURL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("followed an endless redirect")
	}
	if !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Errorf("error = %v, want the redirect limit", err)
	}
}

func TestRemoteInfoRefusesPrivateURL(t *testing.T) {
	if rec := remoteInfo(t, "http://127.0.0.1/test.ipsw"); rec.Code != http.StatusBadRequest {
		t.Errorf("got %d %s, want a bad request", rec.Code, rec.Body)
	}
}
