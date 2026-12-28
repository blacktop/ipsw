package cmd

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/blacktop/go-macho/pkg/xar"
)

func TestReportPkgSignature(t *testing.T) {
	cert, key := newTestPkgSigner(t)
	noCerts := testPkgXar{}.open(t)
	noCerts.SignatureError = xar.ErrNoCertificates
	for name, test := range map[string]struct {
		pkg  *xar.Reader
		want string
	}{
		"unsigned": {testPkgXar{}.open(t), "warn: PKG/XAR file is not signed"},
		"valid": {testPkgXar{signer: cert, key: key}.open(t),
			`info: PKG/XAR file signature is valid, signer trust not checked: "CN=Test Signer"`},
		"invalid": {testPkgXar{signer: cert, key: key, corrupt: true}.open(t),
			"warn: PKG/XAR file signature is invalid, this may be a corrupted file"},
		"no certificates": {noCerts,
			"warn: PKG/XAR file signature is invalid, this may be a corrupted file"},
	} {
		t.Run(name, func(t *testing.T) {
			got := capturePkgLog(t, func() { reportPkgSignature(test.pkg) })
			if got != test.want {
				t.Errorf("got log %q, want %q", got, test.want)
			}
		})
	}
}

// The signature stays valid if only the content of a file changes.
func TestExtractPkgReportsModifiedFile(t *testing.T) {
	cert, key := newTestPkgSigner(t)
	for name, test := range map[string]struct {
		mask byte
		want bool
	}{"intact": {0, false}, "modified": {1, true}} {
		t.Run(name, func(t *testing.T) {
			data := testPkgXar{names: []string{"Bom"}, signer: cert, key: key}.build(t)
			data[len(data)-1] ^= test.mask // The content of the file ends the archive.
			pkg, err := xar.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			if !pkg.ValidSignature() {
				t.Fatalf("got %v, want a valid signature", pkg.SignatureError)
			}
			files := slices.Collect(maps.Values(pkg.Files))
			got := capturePkgLog(t, func() { err = extractPkg(files, "Bom", t.TempDir(), false) })
			if err != nil {
				t.Fatal(err)
			}
			const warning = `warn: PKG/XAR file "Bom" does not match its checksum`
			if strings.Contains(got, warning) != test.want {
				t.Errorf("got log %q, want warning: %t", got, test.want)
			}
		})
	}
}

// extractTestPkg extracts a package with the file Bom, without its last cut bytes.
func extractTestPkg(t *testing.T, output string, cut int) error {
	t.Helper()
	data := testPkgXar{names: []string{"Bom"}}.build(t)
	data = data[:len(data)-cut] // The content of the file ends the archive.
	pkg, err := xar.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return extractPkg(slices.Collect(maps.Values(pkg.Files)), "Bom", output, false)
}

func TestPkgExtractTruncatedMember(t *testing.T) {
	output := t.TempDir()
	dest := filepath.Join(output, "Bom")
	check := func() {
		t.Helper()
		const want = `PKG/XAR file "Bom" is truncated: got 2 bytes, expected 3`
		if err := extractTestPkg(t, output, 1); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got error %v, want %q", err, want)
		}
	}
	check()
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a partial file was left: %v", err)
	}
	// An equal partial file from before is no reason to accept the content.
	if err := os.WriteFile(dest, []byte("Bo"), 0o600); err != nil {
		t.Fatal(err)
	}
	check()
	if got, err := os.ReadFile(dest); err != nil || string(got) != "Bo" {
		t.Errorf("got %q, %v, want the previous file", got, err)
	}
}

func TestPkgExtractWholeMember(t *testing.T) {
	output := t.TempDir()
	for range 2 { // the second run compares with the file of the first
		if err := extractTestPkg(t, output, 0); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(filepath.Join(output, "Bom")); err != nil || string(got) != "Bom" {
		t.Errorf("got %q, %v, want the whole file", got, err)
	}
}

// A file without a declared size is read up to its end.
func TestPkgMemberReaderUndeclaredSize(t *testing.T) {
	r := &pkgMemberReader{ReadCloser: io.NopCloser(strings.NewReader("data"))}
	if got, err := io.ReadAll(r); err != nil || string(got) != "data" {
		t.Errorf("got %q, %v", got, err)
	}
}

// testPkgXar describes a XAR archive whose files all hold their own name.
type testPkgXar struct {
	names  []string
	signer *x509.Certificate
	key    *rsa.PrivateKey
	// corrupt changes the signature after signing.
	corrupt bool
}

func (x testPkgXar) open(t *testing.T) *xar.Reader {
	t.Helper()
	data := x.build(t)
	r, err := xar.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (x testPkgXar) build(t *testing.T) []byte {
	t.Helper()
	const sigSize = 256
	heap := make([]byte, sha1.Size+sigSize)
	var files, signature strings.Builder
	for i, name := range x.names {
		sum := sha1.Sum([]byte(name))
		fmt.Fprintf(&files, `<file id="%d"><name>%s</name><type>file</type>`+
			`<file-type>Bitcode</file-type><data><length>%d</length><offset>%d</offset>`+
			`<size>%[3]d</size><encoding style="application/octet-stream"/>`+
			`<archived-checksum style="sha1">%[5]x</archived-checksum>`+
			`<extracted-checksum style="sha1">%[5]x</extracted-checksum></data></file>`,
			10*(i+1), name, len(name), len(heap), sum)
		heap = append(heap, name...)
	}
	if x.signer != nil {
		fmt.Fprintf(&signature, `<signature style="RSA"><offset>%d</offset><size>%d</size>`+
			`<KeyInfo><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo>`+
			`</signature>`, sha1.Size, sigSize, base64.StdEncoding.EncodeToString(x.signer.Raw))
	}
	var toc bytes.Buffer
	zw := zlib.NewWriter(&toc)
	size, err := fmt.Fprintf(zw, `<xar><toc><checksum style="sha1"><offset>0</offset>`+
		`<size>%d</size></checksum>%s%s</toc></xar>`, sha1.Size, &signature, &files)
	if err := errors.Join(err, zw.Close()); err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(toc.Bytes())
	copy(heap, sum[:])
	if x.signer != nil {
		sig, err := rsa.SignPKCS1v15(nil, x.key, crypto.SHA1, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		if x.corrupt {
			sig[0] ^= 1
		}
		copy(heap[sha1.Size:], sig)
	}
	out := binary.BigEndian.AppendUint32([]byte("xar!"), 28<<16|1)
	out = binary.BigEndian.AppendUint64(out, uint64(toc.Len()))
	out = binary.BigEndian.AppendUint64(out, uint64(size))
	out = binary.BigEndian.AppendUint32(out, 1) // SHA-1
	return append(append(out, toc.Bytes()...), heap...)
}

func newTestPkgSigner(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Signer"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// capturePkgLog returns the level and message of everything fn logs.
func capturePkgLog(t *testing.T, fn func()) string {
	t.Helper()
	logger, ok := log.Log.(*log.Logger)
	if !ok {
		t.Fatalf("unexpected logger %T", log.Log)
	}
	handler := memory.New()
	prev := logger.Handler
	log.SetHandler(handler)
	defer log.SetHandler(prev)
	fn()
	var lines []string
	for _, entry := range handler.Entries {
		lines = append(lines, entry.Level.String()+": "+entry.Message)
	}
	return strings.Join(lines, "\n")
}
