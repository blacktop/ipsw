package macho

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

func TestExtractBitcode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "out")
	xr := testBitcodeXar{names: []string{"1", "2"}}.open(t)
	// The second run replaces the files of the first.
	for range 2 {
		if err := extractBitcode(xr, dir); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("got %v, %v, want two files", entries, err)
	}
	for _, name := range []string{"1", "2"} {
		data, err := os.ReadFile(filepath.Join(dir, name+".bc"))
		if err != nil || string(data) != name {
			t.Errorf("%s: got %q, %v", name, data, err)
		}
	}
}

func TestExtractBitcodeRefusesNames(t *testing.T) {
	for _, name := range []string{"../up", "../../up", "/abs", "a/b", "a/../../up", `a\b`,
		"", ".", "..", "a\tb", "a\u0085b"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "out", "bc")
			if err := extractBitcode(testBitcodeXar{names: []string{name}}.open(t), dir); err == nil {
				t.Error("name was accepted")
			}
			err := filepath.WalkDir(parent, func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					t.Errorf("wrote %s", path)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExtractBitcodeReplacesLink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "1.bc")); err != nil {
		t.Skip(err)
	}
	if err := extractBitcode(testBitcodeXar{names: []string{"1"}}.open(t), dir); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "keep" {
		t.Errorf("file outside the folder: got %q, %v", data, err)
	}
	info, err := os.Lstat(filepath.Join(dir, "1.bc"))
	if err != nil || !info.Mode().IsRegular() {
		t.Errorf("destination: got %v, %v, want a regular file", info, err)
	}
}

func TestExtractBitcodeKeepsMode(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "1.bc")
	if err := os.WriteFile(name, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := extractBitcode(testBitcodeXar{names: []string{"1"}}.open(t), dir); err != nil {
		t.Fatal(err)
	}
	got, err := os.Stat(name)
	if err != nil || got.Mode() != want.Mode() {
		t.Errorf("got %v, %v, want mode %v", got, err, want.Mode())
	}
}

func TestExtractBitcodeRemovesPartialFile(t *testing.T) {
	dir := t.TempDir()
	xr := testBitcodeXar{names: []string{"1"}}.open(t)
	// The content is not a bzip2 stream, so reading it fails.
	xr.Files[10].EncodingMimetype = "application/x-bzip2"
	if err := extractBitcode(xr, dir); err == nil {
		t.Fatal("corrupt file was accepted")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("left %v, %v", entries, err)
	}
}

func TestExtractBitcodeTruncated(t *testing.T) {
	const name = "partial"
	data := testBitcodeXar{names: []string{name}}.build(t)
	data = data[:len(data)-2]
	xr, err := xar.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for test, before := range map[string][]string{
		"new file": nil, "existing file": {name + ".bc: original"},
	} {
		t.Run(test, func(t *testing.T) {
			dir := t.TempDir()
			if before != nil {
				err := os.WriteFile(filepath.Join(dir, name+".bc"), []byte("original"), 0o600)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := extractBitcode(xr, dir); err == nil {
				t.Error("truncated file was accepted")
			}
			if after := readTestDir(t, dir); !slices.Equal(after, before) {
				t.Errorf("got files %q, want %q", after, before)
			}
		})
	}
}

// readTestDir returns the name and content of every file in dir.
func readTestDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, entry.Name()+": "+string(data))
	}
	return files
}

// The signature stays valid if only the content of a file changes.
func TestExtractBitcodeReportsModifiedFile(t *testing.T) {
	cert, key := newTestBitcodeSigner(t)
	for name, test := range map[string]struct {
		mask byte
		want bool
	}{"intact": {0, false}, "modified": {1, true}} {
		t.Run(name, func(t *testing.T) {
			data := testBitcodeXar{names: []string{"1"}, signer: cert, key: key}.build(t)
			data[len(data)-1] ^= test.mask // The content of the file ends the archive.
			xr, err := xar.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			if !xr.ValidSignature() {
				t.Fatalf("got %v, want a valid signature", xr.SignatureError)
			}
			got := captureBitcodeLog(t, func() { err = extractBitcode(xr, t.TempDir()) })
			if err != nil {
				t.Fatal(err)
			}
			const warning = `warn: Embedded llvm bitcode file "1" does not match its checksum`
			if strings.Contains(got, warning) != test.want {
				t.Errorf("got log %q, want warning: %t", got, test.want)
			}
		})
	}
}

func TestReportBitcodeSignature(t *testing.T) {
	cert, key := newTestBitcodeSigner(t)
	noCerts := testBitcodeXar{}.open(t)
	noCerts.SignatureError = xar.ErrNoCertificates
	for name, test := range map[string]struct {
		xr   *xar.Reader
		want string
	}{
		"unsigned": {testBitcodeXar{}.open(t), "warn: Embedded llvm bitcode is not signed"},
		"valid": {testBitcodeXar{signer: cert, key: key}.open(t),
			"info: Embedded llvm bitcode signature is valid, signer trust not checked"},
		"invalid": {testBitcodeXar{signer: cert, key: key, corrupt: true}.open(t),
			"warn: Embedded llvm bitcode signature is invalid"},
		"no certificates": {noCerts, "warn: Embedded llvm bitcode signature is invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			got := captureBitcodeLog(t, func() { reportBitcodeSignature(test.xr) })
			if got != test.want {
				t.Errorf("got log %q, want %q", got, test.want)
			}
		})
	}
}

// testBitcodeXar describes a XAR archive whose files all hold their own name.
type testBitcodeXar struct {
	names  []string
	signer *x509.Certificate
	key    *rsa.PrivateKey
	// corrupt changes the signature after signing.
	corrupt bool
}

func (x testBitcodeXar) open(t *testing.T) *xar.Reader {
	t.Helper()
	data := x.build(t)
	r, err := xar.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (x testBitcodeXar) build(t *testing.T) []byte {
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

func newTestBitcodeSigner(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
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

// captureBitcodeLog returns the level and message of everything fn logs.
func captureBitcodeLog(t *testing.T, fn func()) string {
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
