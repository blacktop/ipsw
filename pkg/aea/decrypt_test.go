package aea

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blacktop/lzfse-cgo"
	"golang.org/x/crypto/hkdf"
)

func TestDecryptAuthData(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	payload := []byte("synthetic payload\n")
	for _, tc := range []struct {
		name     string
		auth     []byte
		implicit bool
	}{
		{"raw", []byte{1}, false},
		{"large_raw", bytes.Repeat([]byte{0xa5}, 16<<20+1), false},
		{"explicit_key_wins", metadataEntry("encryption_key", strings.Repeat("00", 32)), false},
		{"embedded_key", metadataEntry("encryption_key", hex.EncodeToString(key)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			in := filepath.Join(dir, "synthetic.bin")
			if err := os.WriteFile(in, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := Encrypt(in, &EncryptConfig{Output: dir, SymmetricKey: key, AuthData: tc.auth}); err != nil {
				t.Fatal(err)
			}
			archive := in + ".aea"
			out := filepath.Join(dir, "decoded.bin")
			if _, err := decrypt(archive, out, key); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("Go decoder plaintext differs: %v", err)
			}
			conf := &DecryptConfig{Input: archive, Output: dir}
			if !tc.implicit {
				conf.B64SymKey = base64.StdEncoding.EncodeToString(key)
			}
			decoded, err := Decrypt(conf)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(decoded); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("public decoder plaintext differs: %v", err)
			}
		})
	}
}

func TestDecryptRejectsModifiedAuthData(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x5a}, 32)
	in := filepath.Join(dir, "synthetic.bin")
	if err := os.WriteFile(in, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Encrypt(in, &EncryptConfig{Output: dir, SymmetricKey: key, AuthData: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	archive := in + ".aea"
	f, err := os.OpenFile(archive, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{2}, int64(binary.Size(Header{}))); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "decoded.bin")
	if _, err := decrypt(archive, out, key); err == nil || !strings.Contains(err.Error(), "root header HMAC") {
		t.Fatalf("modified auth data was not rejected: %v", err)
	}
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := exec.CommandContext(ctx, aeaBinPath, "decrypt", "-i", archive, "-o", out,
			"-key-value", "base64:"+base64.StdEncoding.EncodeToString(key)).Run(); err == nil {
			t.Fatal("native decoder accepted modified auth data")
		}
	}
}

func TestDecryptTruncatedPrologue(t *testing.T) {
	var data bytes.Buffer
	if err := binary.Write(&data, binary.LittleEndian, Header{
		Magic: [4]byte{'A', 'E', 'A', '1'}, ProfileAndScryptStrength: uint32(SymmetricEncryption), AuthDataLength: math.MaxUint32,
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "synthetic.aea")
	if err := os.WriteFile(in, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decrypt(in, filepath.Join(dir, "decoded.bin"), make([]byte, 32)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDecryptNativeChecksums(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("native AEA is only available on macOS")
	}
	key := bytes.Repeat([]byte{0x5a}, 32)
	for _, tc := range []struct{ compression, checksum string }{
		{"none", "none"}, {"lzfse", "murmur64"}, {"zlib", "sha256"}, {"lzbitmap", "sha256"},
	} {
		t.Run(tc.compression+"_"+tc.checksum, func(t *testing.T) {
			dir := t.TempDir()
			in, archive, out := filepath.Join(dir, "input"), filepath.Join(dir, "input.aea"), filepath.Join(dir, "output")
			payload := bytes.Repeat([]byte("synthetic archive data\n"), 4097)
			if err := os.WriteFile(in, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			result, err := exec.CommandContext(ctx, aeaBinPath, "encrypt", "-i", in, "-o", archive,
				"-profile", "1", "-a", tc.compression, "-checksum", tc.checksum, "-padding", "1m", "-t", "2",
				"-key-value", "base64:"+base64.StdEncoding.EncodeToString(key)).CombinedOutput()
			if err != nil {
				t.Fatalf("native encryption: %v: %s", err, result)
			}
			if _, err := decrypt(archive, out, key); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("plaintext differs: %v", err)
			}
			if tc.compression == "none" {
				f, err := os.OpenFile(archive, os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				info, err := f.Stat()
				if err != nil {
					t.Fatal(err)
				}
				var last [1]byte
				if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
					t.Fatal(err)
				}
				last[0] ^= 1
				if _, err := f.WriteAt(last[:], info.Size()-1); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := decrypt(archive, out, key); err == nil || !strings.Contains(err.Error(), "padding HMAC") {
					t.Fatalf("modified padding was not rejected: %v", err)
				}
			}
		})
	}
}

func encryptedTestSegment(t *testing.T, encoded []byte, decodedSize uint32) ([]byte, decryptSegment) {
	t.Helper()
	prk := hkdf.Extract(sha256.New, bytes.Repeat([]byte{0x5a}, 32), nil)
	var key headerKey
	if err := binary.Read(hkdf.Expand(sha256.New, prk, binary.LittleEndian.AppendUint32([]byte(SegmentKeyInfo), 0)), binary.LittleEndian, &key); err != nil {
		t.Fatal(err)
	}
	data, err := cryptCTR(encoded, key.Key[:], key.IV[:])
	if err != nil {
		t.Fatal(err)
	}
	job := decryptSegment{
		header: SegmentHeader{CompressedSize: uint32(len(data)), DecompressedSize: decodedSize},
		mac:    getHMAC(key.MAC[:], data, nil), clusterPRK: prk,
	}
	return data, job
}

func TestDecryptRawSegmentChecksum(t *testing.T) {
	plain := []byte("synthetic raw segment")
	data, job := encryptedTestSegment(t, plain, uint32(len(plain)))
	var decoder segmentDecoder
	if _, err := decoder.decrypt(bytes.NewReader(data), job, LZFSE, Sha256); err == nil || !strings.Contains(err.Error(), "SHA256 checksum") {
		t.Fatalf("invalid raw-segment checksum was not rejected: %v", err)
	}
}

func TestDecryptRejectsWrongDecodedLength(t *testing.T) {
	for _, tc := range []struct {
		name        string
		compression compressionType
		encoded     []byte
		decodedSize uint32
	}{
		{"lzbitmap_short", LZBITMAP, []byte{'Z', 'B', 'M', 9, 6, 0, 0, 0, 0, 0}, 100},
		{"lzfse_long", LZFSE, lzfse.EncodeBuffer(bytes.Repeat([]byte{0xa5}, 1024)), 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, job := encryptedTestSegment(t, tc.encoded, tc.decodedSize)
			decoder := segmentDecoder{decoded: bytes.Repeat([]byte{0x5a}, 2048)}
			if _, err := decoder.decrypt(bytes.NewReader(data), job, tc.compression, None); err == nil {
				t.Fatal("accepted incorrect decoded length")
			}
		})
	}
}

func TestMurmur64(t *testing.T) {
	// Checksum emitted by /usr/bin/aea -checksum murmur64.
	payload := bytes.Repeat([]byte("synthetic archive data\n"), 4097)
	if got := murmur64(payload); got != 0xd512fdb49149a3af {
		t.Fatalf("MurmurHash2-64 = %016x", got)
	}
}

func TestDecryptRejectsInvalidDimensions(t *testing.T) {
	dir := t.TempDir()
	in, err := os.Create(filepath.Join(dir, "input.aea"))
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, root := range []RootHeader{
		{FileSize: math.MaxUint64, SegmentSize: segmentSize, SegmentsPerCluster: segmentsPerCluster, Checksum: Sha256},
		{FileSize: 1, SegmentsPerCluster: segmentsPerCluster, Checksum: Sha256},
		{FileSize: 1, SegmentSize: maxAEASegmentSize + 1, SegmentsPerCluster: segmentsPerCluster, Checksum: Sha256},
		{FileSize: 1, SegmentSize: segmentSize, SegmentsPerCluster: maxAEASegmentsPerCluster + 1, Checksum: Sha256},
	} {
		if err := decryptClusters(context.Background(), in, 0, 0, out, make([]byte, 32), HMAC{}, root); err == nil {
			t.Fatal("accepted invalid root dimensions")
		}
	}
	if info, err := out.Stat(); err != nil || info.Size() != 0 {
		t.Fatalf("invalid dimensions changed output: %v", err)
	}
}

// padArchive adds padding to an archive of one cluster and seals it again.
func padArchive(t *testing.T, archive, key, padding []byte) []byte {
	t.Helper()
	out := append(bytes.Clone(archive), padding...)
	mainKey, root, _, offset, err := readPrologue(
		bytes.NewReader(archive), int64(len(archive)), key)
	if err != nil {
		t.Fatal(err)
	}
	derive := func(info string) (key headerKey) {
		t.Helper()
		r := hkdf.New(sha256.New, mainKey, nil, []byte(info))
		if err := binary.Read(r, binary.LittleEndian, &key); err != nil {
			t.Fatal(err)
		}
		return key
	}
	paddingKey, rootKey := derive(PaddingKeyInfo), derive(RootHeaderEncryptedKeyInfo)
	headersSize := binary.Size(SegmentHeader{}) * segmentsPerCluster
	cluster := out[offset:][:headersSize+32+32*segmentsPerCluster]
	mac := hmac.New(sha256.New, paddingKey.MAC[:])
	mac.Write(padding)
	copy(cluster[headersSize:], mac.Sum(nil))
	_, material, err := clusterKeyMaterial(mainKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	header := encRootHeader{
		ClusterHmac: getHMAC(material.MAC[:], cluster[:headersSize], cluster[headersSize:]),
	}
	root.EncyptedSize = uint64(len(out))
	if _, err := binary.Encode(header.Data[:], binary.LittleEndian, root); err != nil {
		t.Fatal(err)
	}
	if err := decryptCTRInPlace(header.Data[:], rootKey.Key[:], rootKey.IV[:]); err != nil {
		t.Fatal(err)
	}
	header.Hmac, err = getRootHeaderHMAC(
		rootKey.MAC[:], header.Data[:], header.ClusterHmac, bytes.NewReader(nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	at := int(offset) - binary.Size(header)
	if _, err := binary.Encode(out[at:], binary.LittleEndian, header); err != nil {
		t.Fatal(err)
	}
	return out
}

func encryptArchive(t *testing.T, plain, auth, key []byte) []byte {
	t.Helper()
	in := filepath.Join(t.TempDir(), "synthetic.bin")
	if err := os.WriteFile(in, plain, 0o600); err != nil {
		t.Fatal(err)
	}
	conf := &EncryptConfig{Output: filepath.Dir(in), SymmetricKey: key, AuthData: auth}
	if err := Encrypt(in, conf); err != nil {
		t.Fatal(err)
	}
	archive, err := os.ReadFile(in + ".aea")
	if err != nil {
		t.Fatal(err)
	}
	return archive
}

// paddedArchive returns random plaintext of several segments, its archive, and
// the size of the padding at the end of that.
func paddedArchive(t *testing.T, key []byte) (plain, archive []byte, padding int) {
	t.Helper()
	plain = make([]byte, 12*segmentSize+17)
	rand.New(rand.NewSource(3)).Read(plain)
	archive = encryptArchive(t, plain, nil, key)
	padding = 100 << 10
	return plain, padArchive(t, archive, key, bytes.Repeat([]byte{9}, padding)), padding
}

func createOutput(t *testing.T) *os.File {
	t.Helper()
	out, err := os.Create(filepath.Join(t.TempDir(), "output"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	return out
}

func TestDecryptFrom(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	plain, archive, _ := paddedArchive(t, key)
	// The archive lies inside a larger file, as in a ZIP.
	source := append(append([]byte("before"), archive...), "after"...)
	size := int64(len(archive))
	out := createOutput(t)
	section := io.NewSectionReader(bytes.NewReader(source), 6, size)
	if err := DecryptFrom(t.Context(), section, size, out, key); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out.Name()); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("plaintext differs: %d bytes, %v", len(got), err)
	}
	// The output now holds the plaintext, so a second copy makes it too long.
	err := DecryptFrom(t.Context(), section, size, out, key)
	if err == nil || !strings.Contains(err.Error(), "invalid file size") {
		t.Fatalf("output that is not empty: %v", err)
	}
}

// eofWithData reports the end of data along with its last bytes, as io.ReaderAt
// allows.
func eofWithData(data []byte) readerAtFunc {
	return func(p []byte, off int64) (int, error) {
		n := copy(p, data[off:])
		if off+int64(n) == int64(len(data)) {
			return n, io.EOF
		}
		return n, nil
	}
}

// TestDecryptFromEOFWithData reads last bytes that are padding or a segment.
func TestDecryptFromEOFWithData(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	plain, padded, padding := paddedArchive(t, key)
	for name, archive := range map[string][]byte{
		"padding": padded, "segment": padArchive(t, padded[:len(padded)-padding], key, nil),
	} {
		t.Run(name, func(t *testing.T) {
			size, out := int64(len(archive)), createOutput(t)
			if err := DecryptFrom(t.Context(), eofWithData(archive), size, out, key); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(out.Name()); err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("plaintext differs: %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestDecryptFromRejectsDamage(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	_, archive, padding := paddedArchive(t, key)
	damaged := func(at int) []byte {
		data := bytes.Clone(archive)
		data[at] ^= 1
		return data
	}
	for _, tc := range []struct {
		name string
		data []byte
		key  []byte
		want string
	}{
		{"segment", damaged(len(archive) - padding - 1), key, "segment #12 HMAC"},
		{"padding", damaged(len(archive) - padding), key, "padding HMAC"},
		{"last byte", damaged(len(archive) - 1), key, "padding HMAC"},
		{"short", archive[:len(archive)-1], key, "encrypted file size"},
		{"wrong key", archive, make([]byte, 32), "root header HMAC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, size := bytes.NewReader(tc.data), int64(len(tc.data))
			err := DecryptFrom(t.Context(), source, size, createOutput(t), tc.key)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

type readerAtFunc func([]byte, int64) (int, error)

func (f readerAtFunc) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

// TestDecryptFromCanceled relies on synctest, which fails when a goroutine is
// left behind.
func TestDecryptFromCanceled(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	_, archive, padding := paddedArchive(t, key)
	source, size := bytes.NewReader(archive), int64(len(archive))
	for name, at := range map[string]int64{
		"at the start": 0, "in the segments": size / 2, "in the padding": size - int64(padding),
	} {
		t.Run(name, func(t *testing.T) {
			out := createOutput(t)
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				canceling := readerAtFunc(func(p []byte, off int64) (int, error) {
					if off >= at {
						cancel()
					}
					return source.ReadAt(p, off)
				})
				err := DecryptFrom(ctx, canceling, size, out, key)
				if !errors.Is(err, context.Canceled) {
					t.Errorf("error = %v", err)
				}
			})
		})
	}
}

func TestDecryptFromEmpty(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	archive := encryptArchive(t, nil, nil, key)
	for name, source := range map[string]io.ReaderAt{
		"EOF alone": bytes.NewReader(archive), "EOF with data": eofWithData(archive),
	} {
		t.Run(name, func(t *testing.T) {
			out := createOutput(t)
			if err := DecryptFrom(t.Context(), source, int64(len(archive)), out, key); err != nil {
				t.Fatal(err)
			}
			if info, err := out.Stat(); err != nil || info.Size() != 0 {
				t.Fatalf("output is not empty: %v, %v", info, err)
			}
		})
	}
}

// TestDecryptFromCanceledInPrologue cancels during a read that succeeds. No other
// read may follow, and an empty plaintext must not make that a success.
func TestDecryptFromCanceledInPrologue(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	auth := bytes.Repeat([]byte{0xa5}, 2<<20)
	authOffset := int64(binary.Size(Header{}))
	for _, tc := range []struct {
		name        string
		plain, auth []byte
		at          int64
	}{
		{"empty, first read", nil, nil, 0},
		{"empty, last read", nil, nil, authOffset + 32},
		{"empty, auth data", nil, auth, authOffset},
		{"not empty, auth data", []byte("not void"), auth, authOffset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := encryptArchive(t, tc.plain, tc.auth, key)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var late atomic.Int64
			source := readerAtFunc(func(p []byte, off int64) (int, error) {
				if ctx.Err() != nil {
					late.Add(1)
				}
				if off == tc.at {
					cancel()
				}
				return eofWithData(archive)(p, off)
			})
			err := DecryptFrom(ctx, source, int64(len(archive)), createOutput(t), key)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v", err)
			}
			if n := late.Load(); n != 0 {
				t.Errorf("%d reads after the cancellation", n)
			}
		})
	}
}

// TestDecryptWrongKeyKeepsOutput covers the output of an earlier run.
func TestDecryptWrongKeyKeepsOutput(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "synthetic.bin"), filepath.Join(dir, "decoded.bin")
	for _, name := range []string{in, out} {
		if err := os.WriteFile(name, []byte("previous"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conf := &EncryptConfig{Output: dir, SymmetricKey: bytes.Repeat([]byte{0x5a}, 32)}
	if err := Encrypt(in, conf); err != nil {
		t.Fatal(err)
	}
	if _, err := decrypt(in+".aea", out, make([]byte, 32)); err == nil {
		t.Fatal("accepted a wrong key")
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "previous" {
		t.Fatalf("output = %q, %v", got, err)
	}
}

func BenchmarkDecrypt(b *testing.B) {
	const size = 128 << 20
	for _, compressed := range []bool{false, true} {
		name := "raw"
		if compressed {
			name = "lzfse"
		}
		b.Run(name, func(b *testing.B) {
			dir := b.TempDir()
			in := filepath.Join(dir, "synthetic.bin")
			f, err := os.Create(in)
			if err != nil {
				b.Fatal(err)
			}
			data := make([]byte, segmentSize)
			if _, err := rand.New(rand.NewSource(1)).Read(data); err != nil {
				b.Fatal(err)
			}
			if compressed {
				for i := range data {
					if i%4096 >= 512 {
						data[i] = byte(i % 251)
					}
				}
			}
			want := sha256.New()
			for written := 0; written < size; written += len(data) {
				if _, err := f.Write(data); err != nil {
					b.Fatal(err)
				}
				want.Write(data)
			}
			if err := f.Close(); err != nil {
				b.Fatal(err)
			}
			key := bytes.Repeat([]byte{0x5a}, 32)
			if err := Encrypt(in, &EncryptConfig{Output: dir, SymmetricKey: key}); err != nil {
				b.Fatal(err)
			}
			if err := os.Remove(in); err != nil {
				b.Fatal(err)
			}
			archive := in + ".aea"
			for _, native := range []bool{false, true} {
				implementation := "go"
				if native {
					implementation = "native"
				}
				b.Run(implementation, func(b *testing.B) {
					if native && runtime.GOOS != "darwin" {
						b.Skip("native AEA is only available on macOS")
					}
					out := filepath.Join(dir, implementation+".out")
					b.SetBytes(size)
					b.ReportAllocs()
					for b.Loop() {
						if native {
							ctx, cancel := context.WithTimeout(b.Context(), 2*time.Minute)
							result, err := exec.CommandContext(ctx, aeaBinPath, "decrypt", "-i", archive, "-o", out,
								"-key-value", "base64:"+base64.StdEncoding.EncodeToString(key)).CombinedOutput()
							cancel()
							if err != nil {
								b.Fatalf("native decryption: %v: %s", err, result)
							}
						} else if _, err := decrypt(archive, out, key); err != nil {
							b.Fatal(err)
						}
					}
					if !bytes.Equal(fileDigest(b, out), want.Sum(nil)) {
						b.Fatal("plaintext differs")
					}
				})
			}
		})
	}
}
