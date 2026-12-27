package lzfse

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
)

// goldenHex is goldenPlain as stored by Apple's reference encoder: one V2 block.
const goldenHex = "62767832301100000c00400000030070ee99e9efd60d0000910000003790b00d" +
	"e7d700005c03005c03000000c04ff03e7c0f007c0f0000000000000000000000" +
	"0000000000000000000000af0e00000000000000000000000000000000c0f7f0" +
	"3dc0f700df03f03dc04f027c0ff03d0000000000000000000000000000000000" +
	"000000000000000000000000000000000000bb44c30000000000000000a8d6f5" +
	"ff0062767824"

func goldenPlain() []byte { return bytes.Repeat([]byte("ipsw lzfse "), 400) }

func goldenStream(t testing.TB) []byte {
	t.Helper()
	stream, err := hex.DecodeString(goldenHex)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// testBlock is a compressed block whose header a test can change.
type testBlock struct {
	compressedBlockHeaderV1
	payload []byte
}

func goldenV1(t testing.TB) *testBlock {
	t.Helper()
	return parseV2Block(t, goldenStream(t))
}

// parseV2Block returns the block of a stream that holds a single V2 block.
func parseV2Block(t testing.TB, stream []byte) *testBlock {
	t.Helper()
	header, err := NewDecoder(stream).readHeader(LZFSE_COMPRESSEDV2_BLOCK_MAGIC)
	if err != nil {
		t.Fatal(err)
	}
	header.Magic = LZFSE_COMPRESSEDV1_BLOCK_MAGIC
	return &testBlock{header.compressedBlockHeaderV1, stream[header.size : len(stream)-4]}
}

// literalBlock returns a block that decodes to "AAAA" with one triplet. Its tables
// hold a single symbol each, so decoding consumes no bits of its empty literal payload
// or of its zeroed L, M, D payload.
func literalBlock() *testBlock {
	b := &testBlock{payload: make([]byte, 9)}
	b.Magic = LZFSE_COMPRESSEDV1_BLOCK_MAGIC
	b.NRawBytes, b.NLiterals, b.NMatches = 4, 4, 1
	b.NLmdPayloadBytes = uint32(len(b.payload))
	b.LFreq[4] = LZFSE_ENCODE_L_STATES
	b.MFreq[0] = LZFSE_ENCODE_M_STATES
	b.DFreq[1] = LZFSE_ENCODE_D_STATES
	b.LiteralFreq['A'] = LZFSE_ENCODE_LITERAL_STATES
	return b
}

// cutLiterals removes the first n bytes of the literal payload.
func (b *testBlock) cutLiterals(n uint32) {
	b.payload = b.payload[n:]
	b.NLiteralPayloadBytes -= n
	b.NPayloadBytes -= n
}

// cutLMD removes the first n bytes of the L, M, D payload.
func (b *testBlock) cutLMD(n uint32) {
	literals := b.payload[:b.NLiteralPayloadBytes]
	b.payload = append(bytes.Clone(literals), b.payload[b.NLiteralPayloadBytes+n:]...)
	b.NLmdPayloadBytes -= n
	b.NPayloadBytes -= n
}

// finish appends the payload and the end of stream marker to a header.
func (b *testBlock) finish(header []byte) []byte {
	return append(append(header, b.payload...), "bvx$"...)
}

func (b *testBlock) stream(t testing.TB) []byte {
	t.Helper()
	header, err := binary.Append(nil, binary.LittleEndian, b.compressedBlockHeaderV1)
	if err != nil {
		t.Fatal(err)
	}
	return b.finish(append(header, make([]byte, compressedBlockHeaderV1Size-len(header))...))
}

func (b *testBlock) streamV2(t testing.TB) []byte {
	t.Helper()
	return b.streamV2Tables(t, b.encodeFreqTables())
}

// streamV2Tables stores the block with a V2 header and the given encoded tables.
func (b *testBlock) streamV2Tables(t testing.TB, tables []byte) []byte {
	t.Helper()
	in := compressedBlockHeaderV2{Magic: LZFSE_COMPRESSEDV2_BLOCK_MAGIC, NRawBytes: b.NRawBytes}
	in.PackedFields[0] = uint64(b.NLiterals) | uint64(b.NLiteralPayloadBytes)<<20 |
		uint64(b.NMatches)<<40 | uint64(b.LiteralBits+7)<<60
	for i, state := range b.LiteralState {
		in.PackedFields[1] |= uint64(state) << (10 * i)
	}
	in.PackedFields[1] |= uint64(b.NLmdPayloadBytes)<<40 | uint64(b.LmdBits+7)<<60
	in.PackedFields[2] = uint64(compressedBlockHeaderV2Size+len(tables)) |
		uint64(b.LState)<<32 | uint64(b.MState)<<42 | uint64(b.DState)<<52
	header, err := binary.Append(nil, binary.LittleEndian, in)
	if err != nil {
		t.Fatal(err)
	}
	return b.finish(append(header, tables...))
}

func (b *testBlock) encodeFreqTables() []byte {
	small := [8]struct{ code, nbits uint64 }{
		{0, 2}, {2, 2}, {1, 3}, {5, 3}, {3, 5}, {11, 5}, {19, 5}, {27, 5},
	}
	var out []byte
	var accum, nbits uint64
	for _, table := range [][]uint16{b.LFreq[:], b.MFreq[:], b.DFreq[:], b.LiteralFreq[:]} {
		for _, f := range table {
			code, n := uint64(0), uint64(0)
			switch {
			case f < 8:
				code, n = small[f].code, small[f].nbits
			case f < 24:
				code, n = 7|uint64(f-8)<<4, 8
			default:
				code, n = 15|uint64(f-24)<<4, 14
			}
			accum |= code << nbits
			for nbits += n; nbits >= 8; nbits -= 8 {
				out = append(out, byte(accum))
				accum >>= 8
			}
		}
	}
	if nbits > 0 {
		out = append(out, byte(accum))
	}
	return out
}

func TestDecodeGolden(t *testing.T) {
	for name, stream := range map[string][]byte{
		"encoder output": goldenStream(t),
		"V1":             goldenV1(t).stream(t),
		"V2":             goldenV1(t).streamV2(t),
		"trailing data":  append(goldenStream(t), "trailing"...),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := NewDecoder(stream).DecodeBuffer()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, goldenPlain()) {
				t.Fatal("decoded data differs from the original")
			}
		})
	}
}

func TestDecodeMultipleBlocks(t *testing.T) {
	block := bytes.TrimSuffix(goldenStream(t), []byte("bvx$"))
	omitted := goldenV1(t).streamV2Tables(t, nil)
	// A block without tables uses those of the block before it.
	got, err := NewDecoder(append(append(block, block...), omitted...)).DecodeBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.Repeat(goldenPlain(), 3)) {
		t.Fatal("decoded data differs from the original")
	}
	if _, err := NewDecoder(omitted).DecodeBuffer(); err == nil {
		t.Fatal("first block without tables was accepted")
	}
}

func TestDecodeKeepsInput(t *testing.T) {
	backing := append(goldenStream(t), bytes.Repeat([]byte{0xff}, 4096)...)
	want := bytes.Clone(backing)
	if _, err := NewDecoder(backing[:len(goldenHex)/2]).DecodeBuffer(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backing, want) {
		t.Fatal("decoder changed the memory behind its input")
	}
}

func TestDecodeMalformedHeader(t *testing.T) {
	for _, test := range []struct {
		name, want string
		change     func(b *testBlock)
	}{
		{"L total high", "L table", func(b *testBlock) { b.LFreq[0] += 1000 }},
		{"L total low", "L table", func(b *testBlock) { clear(b.LFreq[:]) }},
		{"M total high", "M table", func(b *testBlock) { b.MFreq[19]++ }},
		{"M total low", "M table", func(b *testBlock) { clear(b.MFreq[:]) }},
		{"D total high", "D table", func(b *testBlock) { b.DFreq[63] += 257 }},
		{"D total low", "D table", func(b *testBlock) { clear(b.DFreq[:]) }},
		{"literal total high", "literal table", func(b *testBlock) { b.LiteralFreq[255]++ }},
		{"literal total low", "literal table", func(b *testBlock) { clear(b.LiteralFreq[:]) }},
		{"L state", "states", func(b *testBlock) { b.LState = LZFSE_ENCODE_L_STATES }},
		{"M state", "states", func(b *testBlock) { b.MState = LZFSE_ENCODE_M_STATES }},
		{"D state", "states", func(b *testBlock) { b.DState = LZFSE_ENCODE_D_STATES }},
		{"too many literals", "literals exceed", func(b *testBlock) { b.NLiterals = 40_004 }},
		{"most literals", "literals exceed", func(b *testBlock) { b.NLiterals = 1<<20 - 4 }},
		{"unaligned literals", "multiple of 4", func(b *testBlock) { b.NLiterals++ }},
		{"too few literals", "literals", func(b *testBlock) { b.NLiterals = 0 }},
		{"too many matches", "matches exceed", func(b *testBlock) { b.NMatches = 10_001 }},
		{"no matches", "short", func(b *testBlock) { b.NMatches = 0 }},
		{"output over", "exceeds its declared", func(b *testBlock) { b.NRawBytes-- }},
		{"output short", "short of its declared", func(b *testBlock) { b.NRawBytes++ }},
		{"literal payload", "bytes, ", func(b *testBlock) { b.NLiteralPayloadBytes = 1<<20 - 1 }},
		{"LMD payload", "bytes, ", func(b *testBlock) { b.NLmdPayloadBytes = 1<<20 - 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			block := goldenV1(t)
			test.change(block)
			requireDecodeError(t, block.stream(t), test.want)
			requireDecodeError(t, block.streamV2(t), test.want)
		})
	}
}

// V1 headers hold fields wider than the packed ones of V2.
func TestDecodeMalformedV1Fields(t *testing.T) {
	for _, test := range []struct {
		name, want string
		change     func(b *testBlock)
	}{
		{"literal state", "literal state", func(b *testBlock) { b.LiteralState[3] = 1024 }},
		{"literal bits high", "bit count", func(b *testBlock) { b.LiteralBits = 1<<31 - 1 }},
		{"literal bits low", "bit count", func(b *testBlock) { b.LiteralBits = -1 << 31 }},
		{"literal bits -8", "bit count", func(b *testBlock) { b.LiteralBits = -8 }},
		{"literal bits 1", "bit count", func(b *testBlock) { b.LiteralBits = 1 }},
		{"LMD bits", "bit count", func(b *testBlock) { b.LmdBits = -9 }},
		{"LMD bits -8", "bit count", func(b *testBlock) { b.LmdBits = -8 }},
		{"payload sum", "bytes, ", func(b *testBlock) {
			b.NLiteralPayloadBytes, b.NLmdPayloadBytes = 1<<32-1, 1<<32-1
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			block := goldenV1(t)
			test.change(block)
			requireDecodeError(t, block.stream(t), test.want)
		})
	}
}

func TestDecodeInvalidDistance(t *testing.T) {
	for name, distance := range map[string]int{"before output": 4, "none before": 0} {
		t.Run(name, func(t *testing.T) {
			block := goldenV1(t)
			// Make every state decode to one distance that needs no extra bits.
			clear(block.DFreq[:])
			block.DFreq[distance] = LZFSE_ENCODE_D_STATES
			block.LFreq = [LZFSE_ENCODE_L_SYMBOLS]uint16{LZFSE_ENCODE_L_STATES}
			requireDecodeError(t, block.stream(t), "invalid match distance")
			requireDecodeError(t, block.streamV2(t), "invalid match distance")
		})
	}
}

// A triplet without match bytes still needs a valid distance.
func TestDecodeInvalidDistanceWithoutMatch(t *testing.T) {
	for _, test := range []struct {
		name   string
		symbol int
		valid  bool
	}{
		{"none before", 0, false},
		{"start of output", 4, true}, // Distance 4 with the extra bit 0
		{"before output", 9, false},  // Distance 16
	} {
		t.Run(test.name, func(t *testing.T) {
			block := literalBlock()
			clear(block.DFreq[:])
			block.DFreq[test.symbol] = LZFSE_ENCODE_D_STATES
			for _, stream := range [][]byte{block.stream(t), block.streamV2(t)} {
				if test.valid {
					requireDecoded(t, stream, []byte("AAAA"))
				} else {
					requireDecodeError(t, stream, "invalid match distance")
				}
			}
		})
	}
}

// The distance is valid only if the output of an earlier failed call is still there.
func TestDecodeAgainAfterError(t *testing.T) {
	block := literalBlock()
	clear(block.DFreq[:])
	block.DFreq[6] = LZFSE_ENCODE_D_STATES // Distance 8
	decoder := NewDecoder(block.stream(t))
	for range 3 {
		got, err := decoder.DecodeBuffer()
		const want = "invalid match distance 8 at output offset 4"
		if got != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %q, %v, want error %q", got, err, want)
		}
	}
}

// requireTruncated checks both encodings of a block with a payload that is too short.
func requireTruncated(t *testing.T, block *testBlock) {
	t.Helper()
	for _, stream := range [][]byte{block.stream(t), block.streamV2(t)} {
		got, err := NewDecoder(stream).DecodeBuffer()
		if !errors.Is(err, io.ErrUnexpectedEOF) || got != nil {
			t.Errorf("got %d bytes, %v, want %v", len(got), err, io.ErrUnexpectedEOF)
		}
	}
}

// The stream around a shortened payload stays valid, up to its end marker.
func TestDecodeTruncatedPayload(t *testing.T) {
	golden := goldenV1(t)
	for n := uint32(1); n <= golden.NLiteralPayloadBytes; n++ {
		block := goldenV1(t)
		// The empty payload has no last byte that could have unused bits.
		if block.cutLiterals(n); block.NLiteralPayloadBytes == 0 {
			block.LiteralBits = 0
		}
		requireTruncated(t, block)
	}
	// The payload starts with 8 bytes that hold no triplets.
	for n := uint32(9); n < golden.NLmdPayloadBytes; n++ {
		block := goldenV1(t)
		block.cutLMD(n)
		requireTruncated(t, block)
	}
}

func TestDecodeEmptyLiteralPayload(t *testing.T) {
	block := literalBlock()
	requireDecoded(t, block.stream(t), []byte("AAAA"))
	requireDecoded(t, block.streamV2(t), []byte("AAAA"))

	// State 0 now consumes 10 bits, which no payload byte supplies.
	block.LiteralFreq['A'], block.LiteralFreq['B'] = 1, LZFSE_ENCODE_LITERAL_STATES-1
	block.NLiterals, block.NRawBytes = 8, 8
	block.LFreq[4], block.LFreq[8] = 0, LZFSE_ENCODE_L_STATES
	requireTruncated(t, block)
	stream := block.stream(t)
	stream[compressedBlockHeaderV1Size-1] = 0xf0 // Header padding, next to the payload
	requireDecodeError(t, stream, io.ErrUnexpectedEOF.Error())

	block.LiteralBits = -5
	requireDecodeError(t, block.stream(t), "empty FSE stream")
	requireDecodeError(t, block.streamV2(t), "empty FSE stream")
}

func TestDecodeShortLMDPayload(t *testing.T) {
	block := literalBlock()
	// Match length 16 plus 3 extra bits.
	block.MFreq[0], block.MFreq[16] = 0, LZFSE_ENCODE_M_STATES
	block.NRawBytes, block.LmdBits = 20, -5
	want := bytes.Repeat([]byte("A"), 20)
	requireDecoded(t, block.stream(t), want)
	requireDecoded(t, block.streamV2(t), want)

	block.LmdBits = 0
	for size := range 7 {
		block.payload, block.NLmdPayloadBytes = make([]byte, size), uint32(size)
		requireTruncated(t, block)
	}
	// 56 bits hold the extra bits of 18 triplets, not of 19.
	block.payload, block.NLmdPayloadBytes = make([]byte, 7), 7
	block.NMatches, block.NLiterals, block.NRawBytes = 18, 18*4, 18*20
	requireDecoded(t, block.stream(t), bytes.Repeat(want, 18))
	requireDecoded(t, block.streamV2(t), bytes.Repeat(want, 18))
	block.NMatches, block.NLiterals, block.NRawBytes = 19, 19*4, 19*20
	requireTruncated(t, block)
}

func TestDecodeMalformedTables(t *testing.T) {
	block := goldenV1(t)
	tables := block.encodeFreqTables()
	requireDecodeError(t, block.streamV2Tables(t, tables[:40]), "frequency tables")
	requireDecodeError(t, block.streamV2Tables(t, append(tables, 0)), "left after")
	for name, size := range map[string]uint32{"small": 31, "zero": 0, "large": 1<<32 - 1} {
		t.Run(name, func(t *testing.T) {
			stream := goldenStream(t)
			binary.LittleEndian.PutUint32(stream[24:], size)
			requireDecodeError(t, stream, "header size")
		})
	}
}

func TestDecodeTruncated(t *testing.T) {
	for _, stream := range [][]byte{goldenStream(t), goldenV1(t).stream(t)} {
		for size := range stream {
			_, err := NewDecoder(stream[:size]).DecodeBuffer()
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%d of %d bytes: got %v", size, len(stream), err)
			}
		}
	}
}

func TestDecodeOtherBlocks(t *testing.T) {
	for stream, want := range map[string]string{
		"bvx-\x01\x00\x00\x00a": "not implemented",
		"bvxn\x01\x00\x00\x00":  "not implemented",
		"bvx9....":              "invalid LZFSE block magic",
	} {
		requireDecodeError(t, []byte(stream), want)
	}
	if got, err := NewDecoder([]byte("bvx$")).DecodeBuffer(); err != nil || len(got) != 0 {
		t.Fatalf("empty stream: got %d bytes, %v", len(got), err)
	}
}

func TestOutputEnd(t *testing.T) {
	if end, err := outputEnd(math.MaxInt-1, 1); err != nil || end != math.MaxInt {
		t.Errorf("largest output: got %d, %v", end, err)
	}
	if end, err := outputEnd(math.MaxInt, 1); err == nil {
		t.Errorf("output past the largest slice was accepted: %d", end)
	}
}

func TestNewDecoderAllocatesNoOutput(t *testing.T) {
	if size := cap(NewDecoder(make([]byte, 1<<20)).dst); size != 0 {
		t.Errorf("allocated %d bytes before reading a header", size)
	}
}

func requireDecoded(t *testing.T, stream, want []byte) {
	t.Helper()
	if got, err := NewDecoder(stream).DecodeBuffer(); err != nil || !bytes.Equal(got, want) {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}

func requireDecodeError(t *testing.T, stream []byte, want string) {
	t.Helper()
	got, err := NewDecoder(stream).DecodeBuffer()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got error %v, want one with %q", err, want)
	}
	if got != nil {
		t.Errorf("got %d bytes with an error", len(got))
	}
}

func FuzzDecodeBuffer(f *testing.F) {
	f.Add(goldenStream(f))
	f.Add(goldenV1(f).stream(f))
	f.Fuzz(func(t *testing.T, data []byte) {
		if got, err := NewDecoder(data).DecodeBuffer(); err != nil && got != nil {
			t.Fatal("got data with an error")
		}
	})
}
