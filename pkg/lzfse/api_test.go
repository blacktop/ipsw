package lzfse_test

import (
	"encoding/hex"
	"testing"

	"github.com/blacktop/ipsw/pkg/lzfse"
)

// Other modules can read the exported state fields, although their type is unexported.
func TestDecoderLiteralFields(t *testing.T) {
	state := decodeGolden(t).CompressedLzfseBlockState
	if len(state.Literals) != 40_064 || state.CurrentLiteral != state.Literals {
		t.Errorf("got %d literals that differ from the current ones", len(state.Literals))
	}
	if string(state.Literals[:11]) != "ipsw lzfse " {
		t.Errorf("got literals %q", state.Literals[:11])
	}
}

func TestDecoderStreamFields(t *testing.T) {
	state := decodeGolden(t).CompressedLzfseBlockState
	var size, offset uint32 = state.NLmdPayloadBytes, state.LmdInBuf
	if size == 0 || offset >= size {
		t.Errorf("got L, M, D payload of %d bytes, read from offset %d", size, offset)
	}
	var bits uint64 = state.LmdInStream.Accum
	if held := state.LmdInStream.AccumNbits; held <= 0 || bits>>held != 0 {
		t.Errorf("got stream bits %#x, %d of them valid", bits, held)
	}
}

func decodeGolden(t *testing.T) *lzfse.Decoder {
	t.Helper()
	stream, err := hex.DecodeString(lzfse.GoldenHex)
	if err != nil {
		t.Fatal(err)
	}
	decoder := lzfse.NewDecoder(stream)
	if _, err := decoder.DecodeBuffer(); err != nil {
		t.Fatal(err)
	}
	return decoder
}
