package aea

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func metadataEntry(key, value string) []byte {
	entry := binary.LittleEndian.AppendUint32(nil, uint32(5+len(key)+len(value)))
	entry = append(entry, key...)
	entry = append(entry, 0)
	return append(entry, value...)
}

func TestInfo(t *testing.T) {
	valid := append(metadataEntry("first", "one"), metadataEntry("second", "two")...)
	for _, tc := range []struct {
		name     string
		auth     []byte
		declared uint32
		wantErr  bool
	}{
		{name: "empty"},
		{name: "key_value", auth: valid},
		{name: "partial_length", auth: []byte{1}, wantErr: true},
		{name: "zero_length", auth: make([]byte, 4), wantErr: true},
		{name: "short_length", auth: binary.LittleEndian.AppendUint32(nil, 3), wantErr: true},
		{name: "overrun", auth: binary.LittleEndian.AppendUint32(nil, math.MaxUint32), wantErr: true},
		{name: "missing_separator", auth: append(binary.LittleEndian.AppendUint32(nil, 5), 'x'), wantErr: true},
		{name: "truncated_table", auth: valid[:len(valid)-1], declared: uint32(len(valid)), wantErr: true},
		{name: "oversized_table", declared: math.MaxUint32, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			length := uint32(len(tc.auth))
			if tc.declared != 0 {
				length = tc.declared
			}
			var data bytes.Buffer
			if err := binary.Write(&data, binary.LittleEndian, Header{Magic: [4]byte{'A', 'E', 'A', '1'}, AuthDataLength: length}); err != nil {
				t.Fatal(err)
			}
			data.Write(tc.auth)
			name := filepath.Join(t.TempDir(), "synthetic.aea")
			if err := os.WriteFile(name, data.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := Info(name)
			if tc.wantErr {
				if err == nil {
					t.Fatal("accepted invalid metadata")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.auth) == 0 {
				if len(got) != 0 {
					t.Fatalf("unexpected metadata: %v", got)
				}
			} else if len(got) != 2 || string(got["first"]) != "one" || string(got["second"]) != "two" {
				t.Fatalf("unexpected metadata: %v", got)
			}
		})
	}
}

func TestCheckKeyURL(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://wkms-public.apple.com/fcs-keys/name":           "",
		"https://WKMS-Public.apple.com:443/fcs-keys/name":       "",
		"https://fcs-keys-pub-prod.cdn-apple.com/name":          "",
		"http://wkms-public.apple.com/name":                     "scheme",
		"file:///etc/passwd":                                    "scheme",
		"https://user:pass@wkms-public.apple.com/name":          "credentials",
		"https://wkms-public.apple.com@127.0.0.1/name":          "credentials",
		"https://wkms-public.apple.com:8443/name":               "port",
		"https://127.0.0.1/name":                                "host",
		"https://[::1]/name":                                    "host",
		"https://wkms-public.apple.com.example.com/name":        "host",
		"https://example.com/https://wkms-public.apple.com/key": "host",
		"https:wkms-public.apple.com/name":                      "host",
		"https:///name":                                         "host",
	} {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		err = checkKeyURL(u)
		if want == "" && err != nil {
			t.Errorf("%s: %v", rawURL, err)
		}
		if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: error = %v, want a refused %s", rawURL, err, want)
		}
	}
}

// keyServer answers for every host the key client connects to.
func keyServer(t *testing.T, handler http.HandlerFunc) (*http.Client, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			handler(w, r)
		}))
	t.Cleanup(server.Close)
	client := newKeyClient("", true)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is a %T", client.Transport)
	}
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return client, &requests
}

const testKeyURL = "https://wkms-public.apple.com/fcs-keys/name"

func TestFetchPrivateKeyFollowsCDN(t *testing.T) {
	client, _ := keyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "wkms-public.apple.com" {
			http.Redirect(w, r, "https://fcs-keys-pub-prod.cdn-apple.com/name", http.StatusFound)
			return
		}
		_, _ = w.Write(bytes.Repeat([]byte("k"), maxKeySize))
	})
	key, err := fetchPrivateKey(client, testKeyURL)
	if err != nil || len(key) != maxKeySize {
		t.Fatalf("got %d bytes, %v, want %d", len(key), err, maxKeySize)
	}
}

func TestFetchPrivateKeyRefusesRedirect(t *testing.T) {
	for _, tc := range []struct {
		target, want string
		requests     int32
	}{
		{"http://wkms-public.apple.com/name", "scheme", 1},
		{"https://127.0.0.1/name", "host", 1},
		{"https://user@wkms-public.apple.com/name", "credentials", 1},
		{"https://wkms-public.apple.com:8443/name", "port", 1},
		{testKeyURL, "stopped after 3 redirects", 1 + maxKeyRedirects},
	} {
		t.Run(tc.want, func(t *testing.T) {
			client, requests := keyServer(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, tc.target, http.StatusFound)
			})
			_, err := fetchPrivateKey(client, testKeyURL)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
			if n := requests.Load(); n != tc.requests {
				t.Errorf("sent %d requests, want %d", n, tc.requests)
			}
		})
	}
}

func TestFetchPrivateKeyRefusesResponse(t *testing.T) {
	for want, handler := range map[string]http.HandlerFunc{
		"exceeds the limit of 65536 bytes": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, maxKeySize+1))
		},
		"404": http.NotFound,
	} {
		client, _ := keyServer(t, handler)
		if _, err := fetchPrivateKey(client, testKeyURL); err == nil ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
	if newKeyClient("", false).Timeout <= 0 {
		t.Error("the key client has no timeout")
	}
}

// The URL in the metadata is refused before anything is sent, also by the option
// that turns off certificate verification.
func TestGetPrivateKeyRefusesURL(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(
		func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer server.Close()
	md := Metadata{"com.apple.wkms.fcs-key-url": []byte(server.URL + "/name")}
	for _, insecure := range []bool{false, true} {
		_, err := md.GetPrivateKey(nil, "", false, "", insecure)
		if err == nil || !strings.Contains(err.Error(), "refusing fcs-key URL") {
			t.Errorf("insecure=%t: error = %v, want a refusal", insecure, err)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("sent %d requests, want none", n)
	}

	// A key at hand needs no request, so its URL does not matter.
	db := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(db, []byte(`{"NAME": "a2V5"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := md.GetPrivateKey(nil, db, true, "", false)
	if err != nil || string(keys["NAME"]) != "key" {
		t.Errorf("keys = %q, %v, want the one in the PEM DB", keys, err)
	}
}
