package lzfse

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
)

// fseBitCount signed type used to represent bit count.
type fseBitCount int32

// fseState unsigned type used to represent FSE state.
type fseState uint16

// fseInStream object representing an input stream.
type fseInStream struct {
	Accum      uint64      // Input bits
	AccumNbits fseBitCount // Number of valid bits in ACCUM, other bits are 0
}

// fseDecoderEntry entry for one state in the decoder table (32b).
type fseDecoderEntry struct { // DO NOT REORDER THE FIELDS
	k      int8  // Number of bits to read
	symbol uint8 // Emitted symbol
	delta  int16 // Signed increment used to compute next state (+bias)
}

func (f fseDecoderEntry) ToInt32() int32 {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.LittleEndian, f)
	return int32(binary.LittleEndian.Uint32(buf.Bytes()))
}

// fseValueDecoderEntry entry for one state in the value decoder table (64b).
type fseValueDecoderEntry struct {
	TotalBits uint8 // state bits + extra value bits = shift for next decode
	ValueBits uint8 // extra value bits
	Delta     int16 // state base (delta)
	Vbase     int32 // value base
}

func (f fseValueDecoderEntry) ToInt64() int64 {
	buf := new(bytes.Buffer)
	binary.Write(buf, binary.LittleEndian, f)
	return int64(binary.LittleEndian.Uint64(buf.Bytes()))
}

// checkFreqTotal verifies that the frequencies fill a decoder table of nstates
// entries. A shorter total leaves states that decode to nothing.
func checkFreqTotal(freq []uint16, nstates int) error {
	total := 0
	for _, f := range freq {
		total += int(f)
	}
	if total != nstates {
		return fmt.Errorf("frequency total is %d, expected %d", total, nstates)
	}
	return nil
}

// fseTransition returns the number of bits to read and the delta to add to them for
// the next state, in the j-th of the f states that decode to one symbol.
func fseTransition(nstates, f, j int) (k int, delta int16) {
	// shift needed to ensure N <= (F<<K) < 2*N
	k = bits.LeadingZeros(uint(f)) - bits.LeadingZeros(uint(nstates))
	j0 := ((2 * nstates) >> k) - f
	if j < j0 {
		return k, int16(((f + j) << k) - nstates)
	}
	return k - 1, int16((j - j0) << (k - 1))
}

// fseInitDecoderTable fills t, which has one entry per state, from the symbol
// frequencies.
func fseInitDecoderTable(freq []uint16, t []int32) error {
	if err := checkFreqTotal(freq, len(t)); err != nil {
		return err
	}
	next := 0
	for symbol := range freq {
		f := int(freq[symbol])
		for j := range f {
			k, delta := fseTransition(len(t), f, j)
			t[next] = fseDecoderEntry{k: int8(k), symbol: uint8(symbol), delta: delta}.ToInt32()
			next++
		}
	}
	return nil
}

// fseInitValueDecoderTable fills t, which has one entry per state, from the symbol
// frequencies and the extra bits and base value of each symbol.
func fseInitValueDecoderTable(
	freq []uint16, vbits []uint8, vbase []int32, t []fseValueDecoderEntry,
) error {
	if err := checkFreqTotal(freq, len(t)); err != nil {
		return err
	}
	next := 0
	for symbol := range freq {
		f := int(freq[symbol])
		for j := range f {
			k, delta := fseTransition(len(t), f, j)
			t[next] = fseValueDecoderEntry{
				TotalBits: uint8(k) + vbits[symbol],
				ValueBits: vbits[symbol],
				Delta:     delta,
				Vbase:     vbase[symbol],
			}
			next++
		}
	}
	return nil
}

// fseReader fills an fseInStream backwards from the end of one payload. Past the start
// of the payload it supplies zero bits, which may be looked at but not consumed.
type fseReader struct {
	*fseInStream
	buf     []byte      // Payload not read yet, consumed from its end
	padding fseBitCount // Number of lowest bits in Accum that the payload did not supply
}

// newFseReader starts reading payload into in. n, from -7 to 0, is the encoder's final
// bit count: the last byte has -n unused upper bits, all zero.
func newFseReader(in *fseInStream, payload []byte, n fseBitCount) (*fseReader, error) {
	if n < -7 || n > 0 {
		return nil, fmt.Errorf("invalid FSE stream bit count %d", n)
	}
	*in = fseInStream{}
	r := &fseReader{fseInStream: in, buf: payload}
	if last := len(payload) - 1; last >= 0 {
		in.Accum = uint64(payload[last])
		in.AccumNbits = 8 + n
		r.buf = payload[:last]
	} else if n != 0 {
		return nil, fmt.Errorf("empty FSE stream has bit count %d", n)
	}
	if in.Accum>>in.AccumNbits != 0 {
		return nil, fmt.Errorf("FSE stream has bits set above its bit count %d", n)
	}
	r.flush()
	return r, nil
}

// flush reads bytes until the stream holds between 56 and 63 bits again. That is
// enough for four literals (40 bits) or one L, M, D triplet (54 bits).
func (r *fseReader) flush() {
	for r.AccumNbits < 56 {
		r.Accum <<= 8
		r.AccumNbits += 8
		if last := len(r.buf) - 1; last >= 0 {
			r.Accum |= uint64(r.buf[last])
			r.buf = r.buf[:last]
		} else {
			r.padding += 8
		}
	}
}

// checkConsumed fails if more bits were consumed than the payload holds.
func (r *fseReader) checkConsumed() error {
	if r.AccumNbits < r.padding {
		return fmt.Errorf("FSE stream: %w", io.ErrUnexpectedEOF)
	}
	return nil
}

/* fseDecode - decode and return symbol using the decoder table, and update *pstate, in.
 *  @note The caller must ensure we have enough bits available in the input
 *  stream accumulator. */
func fseDecode(pstate *uint16, decoderTable []int32, in *fseInStream) uint8 {
	e := decoderTable[*pstate]
	// Update state from K bits of input + DELTA
	*pstate = uint16(e>>16) + uint16(fseInPull(in, fseBitCount(e&0xff)))
	// Return the symbol for this state
	return uint8(fseExtractBits(uint64(e), 8, 8)) // symbol
}

/* fseValueDecode - decode and return value using the decoder table, and update *pstate, in value_decoder_table[nstates]
 * @note The caller must ensure we have enough bits available in the input
 * stream accumulator. */
func fseValueDecode(pstate *uint16, valueDecoderTable []fseValueDecoderEntry, in *fseInStream) int32 {
	entry := valueDecoderTable[*pstate]
	stateAndValueBits := uint32(fseInPull(in, fseBitCount(entry.TotalBits)))
	*pstate = uint16(entry.Delta) + uint16(stateAndValueBits>>entry.ValueBits)
	return entry.Vbase + int32(fseMaskLsb64(uint64(stateAndValueBits), fseBitCount(entry.ValueBits)))
}

// fseInPull - pull n bits out of the fse stream object.
func fseInPull(s *fseInStream, n fseBitCount) uint64 {
	//   assert(n >= 0 && n <= s.AccumNbits);
	s.AccumNbits -= n
	result := s.Accum >> s.AccumNbits
	s.Accum = fseMaskLsb64(s.Accum, s.AccumNbits)
	return result
}

// Mask the NBITS lsb of X. 0 <= NBITS < 64
func fseMaskLsb64(x uint64, nbits fseBitCount) uint64 {
	mtable := [65]uint64{
		0x0000000000000000, 0x0000000000000001, 0x0000000000000003,
		0x0000000000000007, 0x000000000000000f, 0x000000000000001f,
		0x000000000000003f, 0x000000000000007f, 0x00000000000000ff,
		0x00000000000001ff, 0x00000000000003ff, 0x00000000000007ff,
		0x0000000000000fff, 0x0000000000001fff, 0x0000000000003fff,
		0x0000000000007fff, 0x000000000000ffff, 0x000000000001ffff,
		0x000000000003ffff, 0x000000000007ffff, 0x00000000000fffff,
		0x00000000001fffff, 0x00000000003fffff, 0x00000000007fffff,
		0x0000000000ffffff, 0x0000000001ffffff, 0x0000000003ffffff,
		0x0000000007ffffff, 0x000000000fffffff, 0x000000001fffffff,
		0x000000003fffffff, 0x000000007fffffff, 0x00000000ffffffff,
		0x00000001ffffffff, 0x00000003ffffffff, 0x00000007ffffffff,
		0x0000000fffffffff, 0x0000001fffffffff, 0x0000003fffffffff,
		0x0000007fffffffff, 0x000000ffffffffff, 0x000001ffffffffff,
		0x000003ffffffffff, 0x000007ffffffffff, 0x00000fffffffffff,
		0x00001fffffffffff, 0x00003fffffffffff, 0x00007fffffffffff,
		0x0000ffffffffffff, 0x0001ffffffffffff, 0x0003ffffffffffff,
		0x0007ffffffffffff, 0x000fffffffffffff, 0x001fffffffffffff,
		0x003fffffffffffff, 0x007fffffffffffff, 0x00ffffffffffffff,
		0x01ffffffffffffff, 0x03ffffffffffffff, 0x07ffffffffffffff,
		0x0fffffffffffffff, 0x1fffffffffffffff, 0x3fffffffffffffff,
		0x7fffffffffffffff, 0xffffffffffffffff,
	}
	return x & mtable[nbits]
}

// fseExtractBits - select nbits at index start from x.
// 0 <= start <= start+nbits <= 64
func fseExtractBits(x uint64, start, nbits fseBitCount) uint64 {
	return fseMaskLsb64(x>>start, nbits)
}
