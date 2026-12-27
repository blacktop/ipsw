package aea

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/download"
)

//go:embed data/fcs-keys.gz
var keyData []byte

type fcsResponse struct {
	EncRequest string `json:"enc-request,omitempty"`
	WrappedKey string `json:"wrapped-key,omitempty"`
}

type Keys map[string][]byte

func getKeys() (Keys, error) {
	keys := make(Keys)

	zr, err := gzip.NewReader(bytes.NewReader(keyData))
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	if err := json.NewDecoder(zr).Decode(&keys); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return make(Keys), nil
		}
		return nil, fmt.Errorf("failed unmarshaling fcs-keys data: %w", err)
	}

	return keys, nil
}

func keyNameFromURL(privKeyURL []byte) (string, error) {
	u, err := url.Parse(string(privKeyURL))
	if err != nil {
		return "", err
	}
	return path.Base(u.Path), nil
}

func lookupPrivateKey(keys Keys, keyName string) (string, PrivateKey, bool) {
	for k, v := range keys {
		if strings.EqualFold(k, keyName) {
			return k, PrivateKey(v), true
		}
	}
	return "", nil, false
}

type PrivateKey []byte

func (k PrivateKey) UnmarshalBinaryPrivateKey() ([]byte, error) {
	block, _ := pem.Decode(k)
	if block == nil {
		return nil, fmt.Errorf("failed to decode p8 key")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse p8 key: %v", err)
	}
	pkey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key must be of type ecdsa.PrivateKey")
	}
	return pkey.D.Bytes(), nil
}

type Metadata map[string][]byte

func (md Metadata) GetPrivateKey(data []byte, pemDB string, skipEmbedded bool, proxy string, insecure bool) (map[string]PrivateKey, error) {
	if len(data) > 0 {
		return map[string]PrivateKey{"com.apple.wkms.fcs-key-url": data}, nil
	}

	privKeyURL, ok := md["com.apple.wkms.fcs-key-url"]
	if !ok {
		return nil, fmt.Errorf("fcs-key-url key NOT found")
	}
	keyName, err := keyNameFromURL(privKeyURL)
	if err != nil {
		return nil, err
	}

	if name, pk, found := lookupSavedKey(keyName, pemDB, skipEmbedded); found {
		return map[string]PrivateKey{name: pk}, nil
	}

	pk, err := fetchPrivateKey(newKeyClient(proxy, insecure), string(privKeyURL))
	if err != nil {
		return nil, err
	}
	return map[string]PrivateKey{keyName: pk}, nil
}

// lookupSavedKey looks in the built-in keys, then in the JSON file pemDB.
func lookupSavedKey(keyName, pemDB string, skipEmbedded bool) (string, PrivateKey, bool) {
	if !skipEmbedded {
		if name, pk, found := lookupPrivateKey(embeddedKeys(), keyName); found {
			return name, pk, true
		}
	}
	if pemDB == "" {
		return "", nil, false
	}
	return lookupPrivateKey(pemDBKeys(pemDB), keyName)
}

// embeddedKeys returns the built-in keys, or none after a warning.
func embeddedKeys() Keys {
	keys, err := getKeys()
	if err != nil {
		log.WithError(err).Warn("failed to parse embedded FCS keys DB; " +
			"falling back to PEM DB/online lookup")
	} else if len(keys) == 0 {
		log.Warn("embedded FCS keys DB is empty; falling back to PEM DB/online lookup")
	}
	return keys
}

// pemDBKeys returns the keys in the JSON file name, or none after a warning.
func pemDBKeys(name string) Keys {
	data, err := os.ReadFile(name)
	if err != nil {
		log.WithError(err).Warnf(
			"failed to read PEM DB JSON '%s'; falling back to online lookup", name)
		return nil
	}
	var keys Keys
	err = json.NewDecoder(bytes.NewReader(data)).Decode(&keys)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		log.Warnf("PEM DB JSON '%s' is empty/corrupt; falling back to online lookup", name)
		return nil
	}
	if err != nil {
		log.WithError(err).Warnf(
			"failed to parse PEM DB JSON '%s'; falling back to online lookup", name)
		return nil
	}
	return keys
}

const (
	// maxKeySize bounds a key response. All 388 embedded keys, which are earlier
	// responses, have 241 bytes, so this leaves room for one 271 times as large.
	maxKeySize = 64 << 10
	// maxKeyRedirects is more than the one from the key service to its CDN.
	maxKeyRedirects = 3
	keyTimeout      = 30 * time.Second
)

// keyHosts are the key service and the CDN it redirects to.
var keyHosts = []string{"wkms-public.apple.com", "fcs-keys-pub-prod.cdn-apple.com"}

// checkKeyURL refuses a URL that is not HTTPS to one of keyHosts. The URL comes
// from metadata that nothing has authenticated before the key is known.
func checkKeyURL(u *url.URL) error {
	allowed := func(host string) bool { return strings.EqualFold(host, u.Hostname()) }
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("refusing fcs-key URL with scheme %q, expected https", u.Scheme)
	case u.User != nil:
		return errors.New("refusing fcs-key URL that contains credentials")
	case u.Port() != "" && u.Port() != "443":
		return fmt.Errorf("refusing fcs-key URL with port %s, expected 443", u.Port())
	case !slices.ContainsFunc(keyHosts, allowed):
		return fmt.Errorf("refusing fcs-key URL on host %q, expected one of %s "+
			"(supply the key with a PEM file or PEM DB instead)",
			u.Hostname(), strings.Join(keyHosts, ", "))
	}
	return nil
}

// newKeyClient returns a client that applies checkKeyURL to each redirect.
// insecure only turns off certificate verification.
func newKeyClient(proxy string, insecure bool) *http.Client {
	return &http.Client{
		Timeout: keyTimeout,
		Transport: &http.Transport{
			Proxy:             download.GetProxy(proxy),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecure},
			DisableKeepAlives: true, // The client is used for one key.
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxKeyRedirects {
				return fmt.Errorf("stopped after %d redirects", maxKeyRedirects)
			}
			return checkKeyURL(req.URL)
		},
	}
}

func fetchPrivateKey(cli *http.Client, rawURL string) (_ PrivateKey, err error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request for fcs-key URL: %w", err)
	}
	if err := checkKeyURL(req.URL); err != nil {
		return nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to fcs-key URL: %w", err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to connect to fcs-key URL: %s", resp.Status)
	}
	key, err := io.ReadAll(io.LimitReader(resp.Body, maxKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read fcs-key: %w", err)
	}
	if len(key) > maxKeySize {
		return nil, fmt.Errorf("fcs-key response exceeds the limit of %d bytes", maxKeySize)
	}
	return key, nil
}

func (md Metadata) DecryptFCS(pemData []byte, pemDB string, proxy string, insecure bool) ([]byte, error) {
	ddata, ok := md["com.apple.wkms.fcs-response"]
	if !ok {
		return nil, fmt.Errorf("no 'com.apple.wkms.fcs-response' found in AEA metadata")
	}
	var fcsResp fcsResponse
	if err := json.Unmarshal(ddata, &fcsResp); err != nil {
		return nil, err
	}
	encRequestData, err := base64.StdEncoding.WithPadding(base64.StdPadding).DecodeString(fcsResp.EncRequest)
	if err != nil {
		return nil, err
	}
	wrappedKeyData, err := base64.StdEncoding.WithPadding(base64.StdPadding).DecodeString(fcsResp.WrappedKey)
	if err != nil {
		return nil, err
	}

	pkmap, err := md.GetPrivateKey(pemData, pemDB, false, proxy, insecure)
	if err != nil {
		return nil, err
	}
	var privKey []byte
	for _, pk := range pkmap {
		privKey, err = pk.UnmarshalBinaryPrivateKey()
		if err != nil {
			return nil, err
		}
	}

	// TODO: write my own HPKE implementation
	if len(privKey) > 32 {
		return nil, fmt.Errorf("private key must be 32 bytes")
	} else if len(privKey) < 32 {
		delta := 32 - len(privKey)
		// prepend zeros to make 32 bytes
		privKey = append(bytes.Repeat([]byte{0}, delta), privKey...)
	}

	kemID := hpke.DHKEM(ecdh.P256())
	kdfID := hpke.HKDFSHA256()
	aeadID := hpke.AES256GCM()

	privateKey, err := kemID.NewPrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	recv, err := hpke.NewRecipient(encRequestData, privateKey, kdfID, aeadID, nil)
	if err != nil {
		return nil, err
	}
	return recv.Open(nil, wrappedKeyData)
}

// SymmetricKey resolves the archive key from metadata: an embedded key if
// present, otherwise the HPKE-wrapped FCS key.
func (md Metadata) SymmetricKey(pemData []byte, pemDB string, proxy string, insecure bool) ([]byte, error) {
	if encKey, ok := md["encryption_key"]; ok {
		key, err := hex.DecodeString(string(encKey))
		if err != nil {
			return nil, fmt.Errorf("failed to decode hex sym key: %w", err)
		}
		return key, nil
	}
	key, err := md.DecryptFCS(pemData, pemDB, proxy, insecure)
	if err != nil {
		return nil, fmt.Errorf("failed to HPKE decrypt fcs-key: %w", err)
	}
	return key, nil
}

func Info(in string) (Metadata, error) {
	f, err := os.Open(in)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return ReadMetadata(f, info.Size())
}

// ReadMetadata reads bounded AEA metadata without reading the encrypted payload.
func ReadMetadata(source io.ReaderAt, size int64) (Metadata, error) {
	// Structured metadata is small. Opaque auth data can be larger and is
	// streamed by decryption when an explicit symmetric key is provided.
	const maxMetadataSize = 16 << 20
	f := io.NewSectionReader(source, 0, size)

	var hdr Header
	if err := binary.Read(f, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}

	if string(hdr.Magic[:]) != "AEA1" {
		return nil, fmt.Errorf("invalid AEA header: found '%s' expected 'AEA1'", string(hdr.Magic[:]))
	}

	if hdr.AuthDataLength > maxMetadataSize {
		return nil, fmt.Errorf("AEA metadata exceeds %d bytes", maxMetadataSize)
	}
	if int64(hdr.AuthDataLength) > size-int64(binary.Size(hdr)) {
		return nil, fmt.Errorf("truncated AEA metadata: %w", io.ErrUnexpectedEOF)
	}
	metadata := make(Metadata)
	mdr := io.NewSectionReader(f, int64(binary.Size(hdr)), int64(hdr.AuthDataLength))

	// parse key-value pairs
	for remaining := hdr.AuthDataLength; remaining > 0; {
		if remaining < 4 {
			return nil, fmt.Errorf("truncated AEA metadata length: %w", io.ErrUnexpectedEOF)
		}
		var length uint32
		if err := binary.Read(mdr, binary.LittleEndian, &length); err != nil {
			return nil, err
		}
		remaining -= 4
		if length < 5 || length-4 > remaining {
			return nil, fmt.Errorf("invalid AEA metadata entry length %d", length)
		}
		keyval := make([]byte, length-4)
		if _, err := io.ReadFull(mdr, keyval); err != nil {
			return nil, err
		}
		remaining -= length - 4
		k, v, found := bytes.Cut(keyval, []byte{0x00})
		if !found {
			return nil, fmt.Errorf("invalid AEA metadata entry: missing key separator")
		}
		metadata[string(k)] = v
	}

	return metadata, nil
}
