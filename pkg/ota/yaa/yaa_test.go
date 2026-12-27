package yaa

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/ipsw/pkg/ota/pbzx"
)

func TestParseInvalidMagicOffset(t *testing.T) {
	var record bytes.Buffer
	record.WriteString("YAA1")
	binary.Write(&record, binary.LittleEndian, uint16(11))
	record.WriteString("TYP1D")
	for _, prefix := range [][]byte{nil, record.Bytes()} {
		data := append(bytes.Clone(prefix), []byte("BAD!")...)
		err := new(YAA).Parse(bytes.NewReader(data))
		if !errors.Is(err, ErrInvalidMagic) {
			t.Fatalf("error = %v, want ErrInvalidMagic", err)
		}
		for _, want := range []string{fmt.Sprintf("offset %#x", len(prefix)), "0x21444142", "YAA1 or AA01"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %v, want %q", err, want)
			}
		}
	}
}

func TestDecodeEntryOneByteMode(t *testing.T) {
	entry, err := DecodeEntry(bytes.NewReader(append([]byte("TYP1FMOD1"), 0o100)))
	if err != nil {
		t.Fatal(err)
	}
	if entry.Mod != fs.FileMode(0o100) {
		t.Fatalf("mode = %o, want 100", entry.Mod)
	}
	if _, err := DecodeEntry(bytes.NewReader([]byte("TYP1FMOD1"))); err == nil {
		t.Fatal("truncated MOD1 accepted")
	}
}

// record encodes one archive record: header fields, then the entry's data.
func record(fields string, data []byte) []byte {
	var out bytes.Buffer
	out.WriteString("AA01")
	binary.Write(&out, binary.LittleEndian, uint16(6+len(fields)))
	out.WriteString(fields)
	out.Write(data)
	return out.Bytes()
}

func sizeField(n int) string {
	return "DATA" + string(binary.LittleEndian.AppendUint16(nil, uint16(n)))
}

func fileRecord(path, content string) []byte {
	pathLen := string(binary.LittleEndian.AppendUint16(nil, uint16(len(path))))
	return record("TYP1F"+"PATP"+pathLen+path+sizeField(len(content)), []byte(content))
}

// seekOnly hides ReadAt so Parse has to adapt the reader itself.
type seekOnly struct{ io.ReadSeeker }

// TestParseNestedPayloadReadsInPlace covers an extract entry whose data is a
// nested archive. Its files must be readable, the outer archive must resume
// after it, and the nested files must read from the backing reader: a private
// copy of the payload would be retained for the life of the archive.
func TestParseNestedPayloadReadsInPlace(t *testing.T) {
	nested := append(fileRecord("bin/tool", "nested-one"), fileRecord("bin/other", "nested-two")...)
	archive := append(record("TYP1M"+"YOP1E"+sizeField(len(nested)), nested), fileRecord("after", "outer")...)

	for name, wrap := range map[string]func(*bytes.Reader) io.ReadSeeker{
		"ReaderAt":  func(r *bytes.Reader) io.ReadSeeker { return r },
		"seek only": func(r *bytes.Reader) io.ReadSeeker { return seekOnly{r} },
	} {
		t.Run(name, func(t *testing.T) {
			backing := bytes.Clone(archive)
			var aa YAA
			if err := aa.Parse(wrap(bytes.NewReader(backing))); err != nil {
				t.Fatal(err)
			}
			read := func(path string) string {
				t.Helper()
				for _, ent := range aa.Entries {
					if ent.Path == path {
						out := make([]byte, ent.Size)
						if _, err := ent.Read(out); err != nil {
							t.Fatalf("read %s: %v", path, err)
						}
						return string(out)
					}
				}
				t.Fatalf("entry %s not found in %d entries", path, len(aa.Entries))
				return ""
			}
			for path, want := range map[string]string{"bin/tool": "nested-one", "bin/other": "nested-two", "after": "outer"} {
				if got := read(path); got != want {
					t.Errorf("%s = %q, want %q", path, got, want)
				}
			}

			copy(backing[bytes.Index(backing, []byte("nested-one")):], "CHANGED!!!")
			if got := read("bin/tool"); got != "CHANGED!!!" {
				t.Errorf("bin/tool = %q after the backing data changed; the nested payload was copied", got)
			}
		})
	}
}

func TestParseNestedPayloadTruncated(t *testing.T) {
	nested := fileRecord("bin/tool", "nested-one")
	archive := record("TYP1M"+"YOP1E"+sizeField(len(nested)+64), nested)
	if err := new(YAA).Parse(bytes.NewReader(archive)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want io.ErrUnexpectedEOF for an extract entry longer than the archive", err)
	}
}

func TestDecodeEntryIndexAndSizeWidths(t *testing.T) {
	value := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	for code, want := range map[string]uint64{
		"1": 0x08, "2": 0x0708, "4": 0x05060708, "8": 0x0102030405060708,
	} {
		data := string(value[:int(code[0]-'0')])
		entry, err := DecodeEntry(bytes.NewReader([]byte("IDX" + code + data)))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Index != want || entry.ESize != 0 {
			t.Errorf("IDX%s: index=%#x size=%#x, want index %#x",
				code, entry.Index, entry.ESize, want)
		}
		entry, err = DecodeEntry(bytes.NewReader([]byte("IDZ" + code + data)))
		if err != nil {
			t.Fatal(err)
		}
		if entry.ESize != want || entry.Index != 0 {
			t.Errorf("IDZ%s: index=%#x size=%#x, want size %#x",
				code, entry.Index, entry.ESize, want)
		}
	}
}

func TestDecodeEntryRefusesBadFields(t *testing.T) {
	for data, want := range map[string]string{
		"IDX8\x01":       "failed to read IDX8 field",
		"IDXA\x01\x02":   "found unknown IDX field: IDXA",
		"DAT8":           "found unknown DAT field: DAT8",
		"PATP\x05\x00ab": "failed to read PATP path",
		"LBLX":           "found unknown LBL field: LBLX",
		"MTMT\x01":       "failed to read MTMT field",
		"SH2H\x01":       "failed to read SH2H field",
		"DEV1":           "found unsupported DEV field: DEV1",
		"ZZZ1":           "found unknown YAA header field: ZZZ1",
		"TY":             "failed to read YAA header field",
	} {
		if _, err := DecodeEntry(bytes.NewReader([]byte(data))); err == nil ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("DecodeEntry(%q) error = %v, want %q", data, err, want)
		}
	}
}

func uint64Field(name string, v uint64) string {
	return name + "8" + string(binary.LittleEndian.AppendUint64(nil, v))
}

func TestParseRefusesDataPastEnd(t *testing.T) {
	first := fileRecord("first", "contents")
	size := func(n uint64) string {
		return "DATC" + string(binary.LittleEndian.AppendUint64(nil, n))
	}
	const path = "PATP\x03\x00cut"
	for name, fields := range map[string]string{
		"file":          "TYP1F" + path + size(9),
		"file SIZ":      "TYP1F" + path + uint64Field("SIZ", 9),
		"negative":      "TYP1F" + path + size(math.MaxUint64),
		"past MaxInt64": "TYP1F" + path + size(math.MaxInt64+1),
		"ECC":           "TYP1F" + path + size(8) + "YECA\x01\x00",
		"attributes":    "TYP1D" + path + "XATB\x00\x00\x00\x80",
		"manifest":      "TYP1MYOP1M" + path + size(9),
		"payload":       "TYP1MYOP1E" + path + size(9),
		"fixup":         "TYP1MYOP1O" + path + size(math.MaxUint64),
	} {
		t.Run(name, func(t *testing.T) {
			var aa YAA
			archive := append(bytes.Clone(first), record(fields, []byte("8 bytes."))...)
			err := aa.Parse(bytes.NewReader(archive))
			var cut *ExtentError
			if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.As(err, &cut) {
				t.Fatalf("error = %v, want an ExtentError", err)
			}
			if cut.Entry.Path != "cut" {
				t.Errorf("refused %q, want cut", cut.Entry.Path)
			}
			if len(aa.Entries) != 1 || aa.Entries[0].Path != "first" {
				t.Errorf("kept %v, want only the first record", aa.Entries)
			}
		})
	}
}

func TestParseDataUpToEnd(t *testing.T) {
	fields := "TYP1F" + "PATP\x04\x00last" + sizeField(4) + "YECA\x02\x00" + "XATA\x01\x00"
	var aa YAA
	if err := aa.Parse(bytes.NewReader(record(fields, []byte("dataECX")))); err != nil {
		t.Fatal(err)
	}
	section, ok := aa.Entries[0].Section()
	if !ok {
		t.Fatal("no data")
	}
	if got, err := io.ReadAll(section); err != nil || string(got) != "data" {
		t.Errorf("data = %q, %v", got, err)
	}
}

func payloadRecord(data []byte) []byte {
	size := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
	return record("TYP1M"+"YOP1E"+"DATB"+string(size), data)
}

// A nested file must end inside its own payload, not only inside the OTA.
func TestParseRefusesNestedDataPastPayload(t *testing.T) {
	nested := fileRecord("bin/tool", "contents")
	archive := append(payloadRecord(nested[:len(nested)-1]), fileRecord("after", "outer")...)
	var aa YAA
	if err := aa.Parse(bytes.NewReader(archive)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v, want io.ErrUnexpectedEOF", err)
	}
	if len(aa.Entries) != 0 {
		t.Errorf("kept %v, want nothing", aa.Entries)
	}
}

func TestParseBoundsNesting(t *testing.T) {
	archive := fileRecord("innermost", "contents")
	for range maxNesting {
		archive = payloadRecord(archive)
	}
	if err := new(YAA).Parse(bytes.NewReader(archive)); err != nil {
		t.Fatalf("%d levels: %v", maxNesting, err)
	}
	err := new(YAA).Parse(bytes.NewReader(payloadRecord(archive)))
	if err == nil || !strings.Contains(err.Error(), "nested more than 64 levels") {
		t.Fatalf("error = %v, want the nesting limit", err)
	}
}

// storedPBZX is a stream with one chunk per element of chunks, not compressed.
func storedPBZX(chunks ...[]byte) []byte {
	out := binary.BigEndian.AppendUint64([]byte("pbzx"), 1<<24)
	for _, chunk := range chunks {
		out = binary.BigEndian.AppendUint64(out, uint64(len(chunk)))
		out = binary.BigEndian.AppendUint64(out, uint64(len(chunk)))
		out = append(out, chunk...)
	}
	return out
}

func TestParseSharesDecodedBudget(t *testing.T) {
	one, two := fileRecord("one", "first file"), fileRecord("two", "second file")
	// The second payload is one level further down than the first.
	inner := payloadRecord(storedPBZX(two[:5], two[5:]))
	archive := append(payloadRecord(storedPBZX(one)), payloadRecord(storedPBZX(inner))...)
	total := int64(len(one) + len(inner) + len(two))

	aa := YAA{MaxDecoded: total}
	if err := aa.Parse(bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"one", "two"} {
		found := slices.ContainsFunc(aa.Entries, func(e *Entry) bool { return e.Path == want })
		if !found {
			t.Errorf("no entry %q", want)
		}
	}
	aa = YAA{MaxDecoded: total - 1}
	err := aa.Parse(bytes.NewReader(archive))
	want := fmt.Sprintf("payload of %d bytes after %d decoded bytes exceeds the limit of %d",
		len(two), total-int64(len(two)), total-1)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

// The header alone must refuse a payload, before any decoder allocates for it.
func TestParseRefusesDeclaredSize(t *testing.T) {
	previous := pbzx.RegisteredDecoder()
	t.Cleanup(func() { pbzx.RegisterDecoder(previous) })
	pbzx.RegisterDecoder(func(context.Context, io.Reader, io.Writer, int) error {
		t.Error("the payload was decoded")
		return errors.New("unexpected")
	})
	stream := storedPBZX([]byte("x"))
	binary.BigEndian.PutUint64(stream[12:], DefaultMaxDecoded+1)
	err := new(YAA).Parse(bytes.NewReader(payloadRecord(stream)))
	if err == nil || !strings.Contains(err.Error(), "exceeds the limit of 4294967296") {
		t.Errorf("error = %v, want the default limit", err)
	}
}

func TestParseRefusesDecoderPastDeclaredSize(t *testing.T) {
	previous := pbzx.RegisteredDecoder()
	t.Cleanup(func() { pbzx.RegisterDecoder(previous) })
	for name, decode := range map[string]func(io.Writer) error{
		"Write": func(dst io.Writer) error {
			_, err := dst.Write(make([]byte, 100))
			return err
		},
		"Copy": func(dst io.Writer) error {
			_, err := io.CopyN(dst, zeros{}, 100)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			pbzx.RegisterDecoder(func(_ context.Context, _ io.Reader, dst io.Writer, _ int) error {
				return decode(dst)
			})
			archive := payloadRecord(storedPBZX(make([]byte, 99)))
			err := new(YAA).Parse(bytes.NewReader(archive))
			if err == nil || !strings.Contains(err.Error(), "more than its declared size") {
				t.Errorf("error = %v, want an overlong stream", err)
			}
		})
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A reader can claim more bytes than it has, as for a file that shrinks.
func TestPostBOMBoundsMemory(t *testing.T) {
	for size, want := range map[uint64]string{
		1 << 31: "read 0 of 2147483648 bytes",
		1 << 50: "exceeds the limit of 4294967296",
	} {
		header := record("TYP1F"+"PATP\x08\x00post.bom"+uint64Field("SIZ", size), nil)
		claimed := int64(len(header)) + int64(size)
		var aa YAA
		if err := aa.Parse(io.NewSectionReader(bytes.NewReader(header), 0, claimed)); err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := aa.PostBOM()
		runtime.ReadMemStats(&after)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 1<<20 {
			t.Errorf("allocated %d bytes for a BOM without data", used)
		}
	}
}

func sectionData(t *testing.T, e *Entry) (data string, ok bool) {
	t.Helper()
	section, ok := e.Section()
	if !ok {
		return "", false
	}
	got, err := io.ReadAll(section)
	if err != nil {
		t.Fatal(err)
	}
	return string(got), true
}

// The size in an operation without data must not turn the next record into data.
func TestParseIgnoresSizeWithoutData(t *testing.T) {
	for _, op := range []string{"C", "P", "R", "?"} {
		t.Run(op, func(t *testing.T) {
			meta := record("TYP1MYOP1"+op+"PATP\x08\x00post.bom"+sizeField(4), nil)
			var aa YAA
			archive := append(meta, fileRecord("next", "contents")...)
			if err := aa.Parse(bytes.NewReader(archive)); err != nil {
				t.Fatal(err)
			}
			if len(aa.Entries) != 2 {
				t.Fatalf("entries = %v, want 2", aa.Entries)
			}
			if got, ok := sectionData(t, aa.Entries[0]); ok {
				t.Errorf("metadata has data %q", got)
			}
			if n, err := aa.Entries[0].Read(make([]byte, 4)); err == nil {
				t.Errorf("read %d bytes of metadata", n)
			}
			if _, err := aa.PostBOM(); !errors.Is(err, ErrPostBomNotFound) {
				t.Errorf("PostBOM error = %v, want ErrPostBomNotFound", err)
			}
			if got, _ := sectionData(t, aa.Entries[1]); got != "contents" {
				t.Errorf("next record has data %q", got)
			}
		})
	}
}

// Err tells a cut in the data from a cut in what follows the data.
func TestExtentErrorEntry(t *testing.T) {
	const file = "TYP1FPATP\x03\x00cut"
	for name, tc := range map[string]struct {
		fields string
		inData bool
	}{
		"data":       {file + sizeField(5), true},
		"ECC":        {file + sizeField(4) + "YECA\x01\x00", false},
		"attributes": {file + sizeField(4) + "XATA\x01\x00", false},
	} {
		err := new(YAA).Parse(bytes.NewReader(record(tc.fields, []byte("data"))))
		cut, ok := errors.AsType[*ExtentError](err)
		if !ok {
			t.Fatalf("%s: error = %v, want an ExtentError", name, err)
		}
		if inData := cut.Entry.Err() != nil; inData != tc.inData {
			t.Errorf("%s: entry error = %v", name, cut.Entry.Err())
		}
		if _, ok := cut.Entry.Section(); ok == tc.inData {
			t.Errorf("%s: has a section: %t", name, ok)
		}
	}
}
