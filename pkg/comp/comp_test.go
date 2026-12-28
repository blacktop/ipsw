package comp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ulikunitz/xz"
)

// testSamples covers what the encoders treat differently: tiny, repetitive, random
// and mixed input. Both random and mixed need several LZFSE blocks.
func testSamples() map[string][]byte {
	random := make([]byte, 100_000)
	_, _ = rand.NewChaCha8([32]byte{1}).Read(random) // never fails
	mixed := slices.Clone(random)
	for i := range mixed {
		mixed[i] &= 0x0f
		if i%64 > 40 {
			mixed[i] = 'a'
		}
	}
	return map[string][]byte{
		"one byte":   {7},
		"short":      []byte("abcabcabcabcabc"),
		"repetitive": bytes.Repeat([]byte("hello wire format "), 6000),
		"zeros":      make([]byte, 3<<20),
		"random":     random,
		"mixed":      mixed,
	}
}

// portableAlgorithms returns the algorithms that this build has portable codecs for.
func portableAlgorithms(t *testing.T) []Algorithm {
	t.Helper()
	algorithms := []Algorithm{ZLIB, LZMA}
	for _, algorithm := range []Algorithm{LZFSE, LZFSE_IBOOT} {
		_, err := portableCompress([]byte("probe"), algorithm)
		if errors.Is(err, ErrUnsupported) {
			t.Logf("%s needs cgo", algorithm)
			continue
		}
		algorithms = append(algorithms, algorithm)
	}
	return algorithms
}

func forEachSample(t *testing.T, check func(*testing.T, Algorithm, []byte)) {
	samples := testSamples()
	for _, algorithm := range portableAlgorithms(t) {
		for name, data := range samples {
			t.Run(fmt.Sprintf("%s/%s", algorithm, name), func(t *testing.T) {
				check(t, algorithm, data)
			})
		}
	}
}

func mustEqual(t *testing.T, got, want []byte, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes that differ from the %d expected", len(got), len(want))
	}
}

func TestRoundTrip(t *testing.T) {
	forEachSample(t, func(t *testing.T, algorithm Algorithm, data []byte) {
		stream, err := Compress(data, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decompress(stream, algorithm)
		mustEqual(t, got, data, err)
	})
}

func TestEmptyInput(t *testing.T) {
	for _, algorithm := range []Algorithm{ZLIB, LZMA, LZFSE, LZRAVEN} {
		for name, f := range map[string]func([]byte, Algorithm) ([]byte, error){
			"Compress": Compress, "Decompress": Decompress,
		} {
			if _, err := f(nil, algorithm); !errors.Is(err, errEmpty) {
				t.Errorf("%s(nil, %s) error = %v", name, algorithm, err)
			}
		}
	}
}

func TestUnknownAlgorithm(t *testing.T) {
	if _, err := Compress([]byte("data"), 0xffff); err == nil {
		t.Error("Compress() with an unknown algorithm succeeded")
	}
	if _, err := Decompress([]byte("data"), 0xffff); err == nil {
		t.Error("Decompress() with an unknown algorithm succeeded")
	}
	if _, err := portableCompress([]byte("data"), LZMESH); !errors.Is(err, ErrUnsupported) {
		t.Errorf("portableCompress(lzmesh) error = %v", err)
	}
	if _, err := portableDecompress([]byte("data"), LZMESH); !errors.Is(err, ErrUnsupported) {
		t.Errorf("portableDecompress(lzmesh) error = %v", err)
	}
}

func TestDamagedStream(t *testing.T) {
	data := testSamples()["mixed"]
	for _, algorithm := range portableAlgorithms(t) {
		stream, err := portableCompress(data, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		for name, damaged := range map[string][]byte{
			"truncated": stream[:len(stream)/2],
			"garbage":   bytes.Repeat([]byte{0xff}, 64),
		} {
			if _, err := portableDecompress(damaged, algorithm); err == nil {
				t.Errorf("portableDecompress(%s %s) succeeded", name, algorithm)
			}
			if _, err := Decompress(damaged, algorithm); err == nil {
				t.Errorf("Decompress(%s %s) succeeded", name, algorithm)
			}
		}
	}
}

func TestStreamWithoutData(t *testing.T) {
	// The final empty block of raw deflate.
	if out, err := portableDecompress([]byte{3, 0}, ZLIB); err == nil {
		t.Fatalf("portableDecompress() = %q, want an error", out)
	}
}

// declareXZDict replaces the dictionary size in the block header that follows the
// 12-byte stream header. The header's CRC32 is its last 4 bytes.
func declareXZDict(t *testing.T, stream []byte, size byte) []byte {
	t.Helper()
	header := stream[12:24]
	if !bytes.Equal(header[:4], []byte{2, 0, 0x21, 1}) {
		t.Fatalf("unexpected block header % x", header)
	}
	header[4] = size
	binary.LittleEndian.PutUint32(header[8:], crc32.ChecksumIEEE(header[:8]))
	return stream
}

func xzStream(t *testing.T, config xz.WriterConfig, data []byte) []byte {
	t.Helper()
	var stream bytes.Buffer
	w, err := config.NewWriter(&stream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return stream.Bytes()
}

// The xz package refuses dictionaries over 128 MiB unless told otherwise.
func TestXZLargeDictionary(t *testing.T) {
	want := []byte("small data, large dictionary")
	stream := xzStream(t, xz.WriterConfig{DictCap: 1 << 20, NoCheckSum: true}, want)
	got, err := portableDecompress(declareXZDict(t, stream, 34), LZMA) // 512 MiB
	mustEqual(t, got, want, err)
}

// The xz package reports the end of the data when a stream is cut between blocks.
func TestXZCutStream(t *testing.T) {
	data := bytes.Repeat([]byte("several blocks "), 20)
	stream := xzStream(t, xz.WriterConfig{NoCheckSum: true, BlockSize: 100}, data)
	got, err := portableDecompress(stream, LZMA)
	mustEqual(t, got, data, err)
	for size := 1; size < len(stream); size++ {
		if out, err := portableDecompress(stream[:size], LZMA); err == nil {
			t.Errorf("%d of %d bytes gave %d bytes, want an error", size, len(stream), len(out))
		}
	}
}

// libcompression reads the first stream and ignores what follows it.
func TestTrailingData(t *testing.T) {
	want := testSamples()["repetitive"]
	for _, algorithm := range portableAlgorithms(t) {
		stream, err := portableCompress(want, algorithm)
		if err != nil {
			t.Fatal(err)
		}
		for name, tail := range map[string][]byte{
			"byte": {0}, "padding": make([]byte, 16), "text": []byte("more"), "stream": stream,
		} {
			t.Run(fmt.Sprintf("%s/%s", algorithm, name), func(t *testing.T) {
				data := slices.Concat(stream, tail)
				got, err := portableDecompress(data, algorithm)
				mustEqual(t, got, want, err)
				got, err = Decompress(data, algorithm)
				mustEqual(t, got, want, err)
			})
		}
	}
}

type fakeCodec struct {
	algorithm Algorithm
	err       error
}

func (c fakeCodec) run(prefix string, data []byte, algorithm Algorithm) ([]byte, error) {
	if algorithm != c.algorithm {
		return nil, fmt.Errorf("fake codec: %w", ErrUnsupported)
	}
	return append([]byte(prefix), data...), c.err
}

func (c fakeCodec) Compress(data []byte, algorithm Algorithm) ([]byte, error) {
	return c.run("C:", data, algorithm)
}

func (c fakeCodec) Decompress(data []byte, algorithm Algorithm) ([]byte, error) {
	return c.run("D:", data, algorithm)
}

func registerForTest(t *testing.T, c Codec) {
	t.Helper()
	RegisterCodec(c)
	t.Cleanup(func() { RegisterCodec(nil) })
}

// fakeAlgorithm is one that no system library or portable codec implements.
const fakeAlgorithm Algorithm = 0xffff

func TestRegisteredCodec(t *testing.T) {
	registerForTest(t, fakeCodec{algorithm: fakeAlgorithm})
	got, err := Compress([]byte("data"), fakeAlgorithm)
	mustEqual(t, got, []byte("C:data"), err)
	got, err = Decompress([]byte("data"), fakeAlgorithm)
	mustEqual(t, got, []byte("D:data"), err)

	RegisterCodec(nil)
	if _, err := Decompress([]byte("data"), fakeAlgorithm); err == nil {
		t.Fatal("Decompress() used a codec that is no longer registered")
	}
}

func TestRegisteredCodecPrecedesPortable(t *testing.T) {
	registerForTest(t, fakeCodec{algorithm: ZLIB})
	got, err := fallbackCompress([]byte("data"), ZLIB)
	mustEqual(t, got, []byte("C:data"), err)
	got, err = fallbackDecompress([]byte("data"), ZLIB)
	mustEqual(t, got, []byte("D:data"), err)
}

func TestRegisteredCodecUnsupportedFallsThrough(t *testing.T) {
	registerForTest(t, fakeCodec{algorithm: fakeAlgorithm})
	want := []byte("falls through to the portable codec")
	stream, err := fallbackCompress(want, ZLIB)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fallbackDecompress(stream, ZLIB)
	mustEqual(t, got, want, err)
}

func TestRegisteredCodecError(t *testing.T) {
	errCodec := errors.New("codec failed")
	registerForTest(t, fakeCodec{algorithm: fakeAlgorithm, err: errCodec})
	if _, err := Compress([]byte("data"), fakeAlgorithm); !errors.Is(err, errCodec) {
		t.Errorf("Compress() error = %v", err)
	}
	if _, err := Decompress([]byte("data"), fakeAlgorithm); !errors.Is(err, errCodec) {
		t.Errorf("Decompress() error = %v", err)
	}
}

func TestRegisterCodecConcurrently(t *testing.T) {
	registerForTest(t, fakeCodec{algorithm: fakeAlgorithm})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				RegisterCodec(fakeCodec{algorithm: fakeAlgorithm})
				got, err := Compress([]byte("data"), fakeAlgorithm)
				if err != nil || !strings.HasPrefix(string(got), "C:") {
					t.Errorf("Compress() = %q, %v", got, err)
				}
			}
		})
	}
	wg.Wait()
}
