//go:build cgo

package lzfse

import (
	"bytes"
	"math/rand/v2"
	"testing"

	native "github.com/blacktop/lzfse-cgo"
)

// sampleInputs returns data that the native encoder stores as V2 blocks only.
func sampleInputs() map[string][]byte {
	rng := rand.New(rand.NewPCG(1, 2))
	text := make([]byte, 0, 300_000)
	for len(text) < cap(text)-32 {
		text = append(text, "device-tree/"[:rng.IntN(12)]...)
		text = append(text, byte(rng.IntN(64)), byte(rng.IntN(8)))
	}
	return map[string][]byte{
		"repeated byte": bytes.Repeat([]byte{0xa5}, 5000),
		"short period":  bytes.Repeat([]byte("abc"), 40_000),
		"many blocks":   text,
	}
}

func TestDecodeMatchesNativeEncoder(t *testing.T) {
	for name, want := range sampleInputs() {
		t.Run(name, func(t *testing.T) {
			encoded := native.EncodeBuffer(want)
			got, err := NewDecoder(encoded).DecodeBuffer()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("decoded data differs from the original")
			}
		})
	}
}

func TestV1BlockMatchesNativeDecoder(t *testing.T) {
	stream := goldenV1(t).stream(t)
	want := make([]byte, 2*len(goldenPlain()))
	n := native.DecodeBufferInto(stream, want)
	got, err := NewDecoder(stream).DecodeBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want[:n]) {
		t.Fatalf("got %d bytes, native decoder gave %d", len(got), n)
	}
}

// The native decoder reads on into the bytes before a shortened payload.
func TestTruncatedLiteralsOfNativeEncoder(t *testing.T) {
	want := bytes.Repeat([]byte("abcdefghijklmnopqrstuvwxyz012345"), 200)
	encoded := native.EncodeBuffer(want)
	block := parseV2Block(t, encoded)
	requireDecoded(t, block.stream(t), want)
	requireDecoded(t, block.streamV2(t), want)
	for n := uint32(1); n < block.NLiteralPayloadBytes; n++ {
		block := parseV2Block(t, encoded)
		block.cutLiterals(n)
		requireTruncated(t, block)
	}
}

func TestInvalidDistanceMatchesNativeDecoder(t *testing.T) {
	for symbol, want := range map[int]int{0: 0, 1: 4, 9: 0} {
		block := literalBlock()
		clear(block.DFreq[:])
		block.DFreq[symbol] = LZFSE_ENCODE_D_STATES
		for _, stream := range [][]byte{block.stream(t), block.streamV2(t)} {
			got, err := NewDecoder(stream).DecodeBuffer()
			n := native.DecodeBufferInto(stream, make([]byte, 100))
			if n != want || len(got) != want || (err == nil) != (want > 0) {
				t.Errorf("symbol %d: got %d bytes, %v, native %d, want %d",
					symbol, len(got), err, n, want)
			}
		}
	}
}
