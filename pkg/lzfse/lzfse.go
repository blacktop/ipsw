package lzfse

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"slices"
)

// Sizes in bytes of the block headers in the stream.
const (
	// The fixed part, before the compressed tables.
	compressedBlockHeaderV2Size = 32
	// The C structure ends with two bytes of padding.
	compressedBlockHeaderV1Size = 772
)

// Decoder lzfse_decoder_state object
type Decoder struct {
	src []byte // Input from the next block on
	dst []byte

	CompressedLzfseBlockState lzfseCompressedBlockDecoderState
	CompressedLzvnBlockState  lzvnCompressedBlockDecoderState
	UncompressedBlockState    uncompressedBlockDecoderState
}

// NewDecoder creates a new lzfse decoder
func NewDecoder(data []byte) *Decoder {
	return &Decoder{src: data, dst: []byte{}}
}

// DecodeBuffer decompresses a buffer using LZFSE.
func (s *Decoder) DecodeBuffer() ([]byte, error) {
	if err := s.decode(); err != nil {
		return nil, err
	}
	return s.dst, nil
}

// decodeV1FreqValue decode an entry value from next bits of stream.
// Return value, and nbits, the number of bits to consume (starting with LSB).
func decodeV1FreqValue(bits uint32, nbits *int) uint16 {
	freqNbitsTable := [32]int8{
		2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
		2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14,
	}
	freqValueTable := [32]int8{
		0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1,
		0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1,
	}

	b := bits & 31 // lower 5 bits
	*nbits = int(freqNbitsTable[b])

	// Special cases for > 5 bits encoding
	if *nbits == 8 {
		return uint16(8 + (bits>>4)&0xf)
	}
	if *nbits == 14 {
		return uint16(24 + (bits>>4)&0x3ff)
	}

	// <= 5 bits encoding from table
	return uint16(freqValueTable[b])
}

// Extracts up to 32 bits from a 64-bit field beginning at offset, and zero-extends them to a  uint32.
// If we number the bits of  v from 0 (least significant) to 63 (most significant), the result is bits
// offset to  offset+nbits-1.
func getField(v uint64, offset, nbits int) uint32 {
	if nbits == 32 {
		return uint32(v >> offset)
	}
	return uint32((v >> offset) & ((1 << nbits) - 1))
}

// blockHeader is a compressed block header in either encoding.
type blockHeader struct {
	compressedBlockHeaderV1
	size          int // Size in the stream
	tablesOmitted bool
}

// readHeader reads the header of the block at the start of src.
func (s *Decoder) readHeader(blockMagic magic) (*blockHeader, error) {
	if blockMagic == LZFSE_COMPRESSEDV2_BLOCK_MAGIC {
		return s.readHeaderV2()
	}
	if len(s.src) < compressedBlockHeaderV1Size {
		return nil, io.ErrUnexpectedEOF
	}
	header := &blockHeader{size: compressedBlockHeaderV1Size}
	_, err := binary.Decode(s.src, binary.LittleEndian, &header.compressedBlockHeaderV1)
	return header, err
}

func (s *Decoder) readHeaderV2() (*blockHeader, error) {
	if len(s.src) < compressedBlockHeaderV2Size {
		return nil, io.ErrUnexpectedEOF
	}
	var in compressedBlockHeaderV2
	if _, err := binary.Decode(s.src, binary.LittleEndian, &in); err != nil {
		return nil, err
	}
	size := uint64(getField(in.PackedFields[2], 0, 32))
	if size < compressedBlockHeaderV2Size {
		return nil, fmt.Errorf("header size %d is below %d", size, compressedBlockHeaderV2Size)
	}
	if size > uint64(len(s.src)) {
		return nil, fmt.Errorf("header size %d exceeds the %d bytes left: %w",
			size, len(s.src), io.ErrUnexpectedEOF)
	}
	header := &blockHeader{
		size:          int(size),
		tablesOmitted: size == compressedBlockHeaderV2Size,
	}
	unpackFields(&header.compressedBlockHeaderV1, in)
	if header.tablesOmitted {
		return header, nil
	}
	return header, decodeFreqTables(s.src[compressedBlockHeaderV2Size:size],
		header.LFreq[:], header.MFreq[:], header.DFreq[:], header.LiteralFreq[:])
}

// unpackFields decodes the packed fields of a V2 header into a V1 header.
func unpackFields(out *compressedBlockHeaderV1, in compressedBlockHeaderV2) {
	v0 := in.PackedFields[0]
	v1 := in.PackedFields[1]
	v2 := in.PackedFields[2]

	out.Magic = LZFSE_COMPRESSEDV1_BLOCK_MAGIC
	out.NRawBytes = in.NRawBytes

	// Literal state
	out.NLiterals = getField(v0, 0, 20)
	out.NLiteralPayloadBytes = getField(v0, 20, 20)
	out.LiteralBits = fseBitCount(getField(v0, 60, 3) - 7)
	out.LiteralState[0] = uint16(getField(v1, 0, 10))
	out.LiteralState[1] = uint16(getField(v1, 10, 10))
	out.LiteralState[2] = uint16(getField(v1, 20, 10))
	out.LiteralState[3] = uint16(getField(v1, 30, 10))

	// L,M,D state
	out.NMatches = getField(v0, 40, 20)
	out.NLmdPayloadBytes = getField(v1, 40, 20)
	out.LmdBits = fseBitCount(getField(v1, 60, 3) - 7)
	out.LState = uint16(getField(v2, 32, 10))
	out.MState = uint16(getField(v2, 42, 10))
	out.DState = uint16(getField(v2, 52, 10))

	// Total payload size
	out.NPayloadBytes = out.NLiteralPayloadBytes + out.NLmdPayloadBytes
}

// decodeFreqTables decodes consecutive frequency tables, which must use all of src.
func decodeFreqTables(src []byte, tables ...[]uint16) error {
	var accum uint32
	var accumNbits int
	for _, table := range tables {
		for i := range table {
			// Refill accum, one byte at a time, until src is empty or accum is full
			for len(src) > 0 && accumNbits+8 <= 32 {
				accum |= uint32(src[0]) << accumNbits
				accumNbits += 8
				src = src[1:]
			}

			nbits := 0
			table[i] = decodeV1FreqValue(accum, &nbits)
			if nbits > accumNbits {
				return fmt.Errorf("frequency tables: %w", io.ErrUnexpectedEOF)
			}
			accum >>= nbits
			accumNbits -= nbits
		}
	}
	if left := accumNbits/8 + len(src); left > 0 {
		return fmt.Errorf("%d bytes left after the frequency tables", left)
	}
	return nil
}

// validate checks the counts and initial states, which later index fixed tables.
func (h *compressedBlockHeaderV1) validate() error {
	if h.NLiterals > LZFSE_LITERALS_PER_BLOCK {
		return fmt.Errorf("%d literals exceed the block maximum %d",
			h.NLiterals, LZFSE_LITERALS_PER_BLOCK)
	}
	if h.NLiterals%4 != 0 {
		return fmt.Errorf("literal count %d is not a multiple of 4", h.NLiterals)
	}
	if h.NMatches > LZFSE_MATCHES_PER_BLOCK {
		return fmt.Errorf("%d matches exceed the block maximum %d",
			h.NMatches, LZFSE_MATCHES_PER_BLOCK)
	}
	return h.validateStates()
}

func (h *compressedBlockHeaderV1) validateStates() error {
	for _, state := range h.LiteralState {
		if state >= LZFSE_ENCODE_LITERAL_STATES {
			return fmt.Errorf("invalid literal state %d", state)
		}
	}
	if h.LState >= LZFSE_ENCODE_L_STATES || h.MState >= LZFSE_ENCODE_M_STATES ||
		h.DState >= LZFSE_ENCODE_D_STATES {
		return fmt.Errorf("invalid L, M, D states %d, %d, %d", h.LState, h.MState, h.DState)
	}
	return nil
}

// loadTables builds the decoder tables of a block.
func (bs *lzfseCompressedBlockDecoderState) loadTables(header *blockHeader) error {
	if header.tablesOmitted {
		if !bs.TablesReady {
			return fmt.Errorf("first block omits its frequency tables")
		}
		return nil
	}
	if err := fseInitDecoderTable(header.LiteralFreq[:], bs.LiteralDecoder[:]); err != nil {
		return fmt.Errorf("literal table: %w", err)
	}
	for _, t := range []struct {
		name  string
		freq  []uint16
		vbits []uint8
		vbase []int32
		table []fseValueDecoderEntry
	}{
		{"L", header.LFreq[:], lExtraBits[:], lBaseValue[:], bs.LDecoder[:]},
		{"M", header.MFreq[:], mExtraBits[:], mBaseValue[:], bs.MDecoder[:]},
		{"D", header.DFreq[:], dExtraBits[:], dBaseValue[:], bs.DDecoder[:]},
	} {
		if err := fseInitValueDecoderTable(t.freq, t.vbits, t.vbase, t.table); err != nil {
			return fmt.Errorf("%s table: %w", t.name, err)
		}
	}
	bs.TablesReady = true
	return nil
}

// decodeLiterals decodes the literals of a block from their payload.
func (bs *lzfseCompressedBlockDecoderState) decodeLiterals(
	payload []byte, header *blockHeader,
) ([]byte, error) {
	in, err := newFseReader(new(fseInStream), payload, header.LiteralBits)
	if err != nil {
		return nil, err
	}
	states := header.LiteralState
	literals := bs.Literals[:header.NLiterals]
	for group := range slices.Chunk(literals, len(states)) {
		in.flush()
		for i := range group {
			group[i] = fseDecode(&states[i], bs.LiteralDecoder[:], in.fseInStream)
		}
		if err := in.checkConsumed(); err != nil {
			return nil, err
		}
	}
	bs.CurrentLiteral = bs.Literals
	return literals, nil
}

// startLMD prepares the state for the triplets of a block, which are in payload.
func (bs *lzfseCompressedBlockDecoderState) startLMD(
	payload []byte, header *blockHeader,
) (*fseReader, error) {
	in, err := newFseReader(&bs.LmdInStream, payload, header.LmdBits)
	if err != nil {
		return nil, err
	}
	// The encoder starts this payload with 8 zero bytes, so it always fills the stream.
	if in.padding > 0 {
		return nil, fmt.Errorf("payload of %d bytes is too short: %w",
			len(payload), io.ErrUnexpectedEOF)
	}
	bs.NMatches = header.NMatches
	bs.NLmdPayloadBytes = header.NLmdPayloadBytes
	bs.LmdInBuf = uint32(len(in.buf))
	bs.LState, bs.MState, bs.DState = header.LState, header.MState, header.DState
	// An illegal distance, so that a missing "previous" value is not used.
	bs.LValue, bs.MValue, bs.DValue = 0, 0, -1
	return in, nil
}

// nextTriplet decodes one L, M, D triplet. A distance of 0 repeats the previous one.
func (bs *lzfseCompressedBlockDecoderState) nextTriplet(in *fseReader) error {
	in.flush()
	bs.LValue = fseValueDecode(&bs.LState, bs.LDecoder[:], in.fseInStream)
	bs.MValue = fseValueDecode(&bs.MState, bs.MDecoder[:], in.fseInStream)
	if d := fseValueDecode(&bs.DState, bs.DDecoder[:], in.fseInStream); d != 0 {
		bs.DValue = d
	}
	return in.checkConsumed()
}

// outputEnd returns the output size after a block of rawBytes, which a slice must be
// able to hold.
func outputEnd(size int, rawBytes uint32) (int, error) {
	end := uint64(size) + uint64(rawBytes)
	if end > math.MaxInt {
		return 0, fmt.Errorf("output of %d bytes exceeds the maximum %d", end, math.MaxInt)
	}
	return int(end), nil
}

// decodeLMD emits the literals and matches of a block, whose triplets are in payload.
func (s *Decoder) decodeLMD(payload, literals []byte, header *blockHeader) error {
	end, err := outputEnd(len(s.dst), header.NRawBytes)
	if err != nil {
		return err
	}
	bs := &s.CompressedLzfseBlockState
	in, err := bs.startLMD(payload, header)
	if err != nil {
		return err
	}
	for ; bs.NMatches > 0; bs.NMatches-- {
		if err := bs.nextTriplet(in); err != nil {
			return err
		}
		if int(bs.LValue)+int(bs.MValue) > end-len(s.dst) {
			return fmt.Errorf("block output exceeds its declared %d bytes", header.NRawBytes)
		}
		if literals, err = s.executeMatch(literals); err != nil {
			return err
		}
	}
	if short := end - len(s.dst); short != 0 {
		return fmt.Errorf("block output is %d bytes short of its declared %d",
			short, header.NRawBytes)
	}
	return nil
}

// executeMatch emits the current L, M, D triplet and returns the literals left.
func (s *Decoder) executeMatch(literals []byte) ([]byte, error) {
	bs := &s.CompressedLzfseBlockState
	l, m, d := int(bs.LValue), int(bs.MValue), int(bs.DValue)
	if l > len(literals) {
		return nil, fmt.Errorf("match needs %d literals, %d left", l, len(literals))
	}
	s.dst = append(s.dst, literals[:l]...)
	// The format requires a valid distance even if there are no bytes to copy.
	if d < 1 || d > len(s.dst) {
		return nil, fmt.Errorf("invalid match distance %d at output offset %d", d, len(s.dst))
	}
	for m > 0 {
		// A match longer than its distance repeats the bytes it has just emitted.
		from := len(s.dst) - d
		n := min(m, d)
		s.dst = append(s.dst, s.dst[from:from+n]...)
		m -= n
	}
	return literals[l:], nil
}

// decodeBlock decodes the compressed block at the start of src and skips it.
func (s *Decoder) decodeBlock(blockMagic magic) error {
	header, err := s.readHeader(blockMagic)
	if err != nil {
		return fmt.Errorf("failed to read header: %w", err)
	}
	if err := header.validate(); err != nil {
		return fmt.Errorf("invalid header: %w", err)
	}
	literalEnd := uint64(header.size) + uint64(header.NLiteralPayloadBytes)
	lmdEnd := literalEnd + uint64(header.NLmdPayloadBytes)
	if lmdEnd > uint64(len(s.src)) {
		return fmt.Errorf("block needs %d bytes, %d left: %w",
			lmdEnd, len(s.src), io.ErrUnexpectedEOF)
	}
	bs := &s.CompressedLzfseBlockState
	if err := bs.loadTables(header); err != nil {
		return fmt.Errorf("invalid header: %w", err)
	}
	literals, err := bs.decodeLiterals(s.src[header.size:literalEnd], header)
	if err != nil {
		return fmt.Errorf("failed to decode literals: %w", err)
	}
	start := len(s.dst)
	if err := s.decodeLMD(s.src[literalEnd:lmdEnd], literals, header); err != nil {
		// Another call decodes this block again, so it must not find a part of it.
		s.dst = s.dst[:start]
		return fmt.Errorf("failed to decode matches: %w", err)
	}
	s.src = s.src[lmdEnd:]
	return nil
}

// decode decodes blocks up to the end of stream marker.
func (s *Decoder) decode() error {
	for {
		if len(s.src) < 4 {
			return fmt.Errorf("failed to read block magic: %w", io.ErrUnexpectedEOF)
		}
		switch blockMagic := magic(binary.LittleEndian.Uint32(s.src)); blockMagic {
		case LZFSE_ENDOFSTREAM_BLOCK_MAGIC:
			return nil
		case LZFSE_COMPRESSEDV1_BLOCK_MAGIC, LZFSE_COMPRESSEDV2_BLOCK_MAGIC:
			if err := s.decodeBlock(blockMagic); err != nil {
				return fmt.Errorf("LZFSE block: %w", err)
			}
		case LZFSE_UNCOMPRESSED_BLOCK_MAGIC:
			return fmt.Errorf("uncompressed LZFSE blocks are not implemented")
		case LZFSE_COMPRESSEDLZVN_BLOCK_MAGIC:
			return fmt.Errorf("LZVN compressed LZFSE blocks are not implemented")
		default:
			return fmt.Errorf("invalid LZFSE block magic %#x", uint32(blockMagic))
		}
	}
}
