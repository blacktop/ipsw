package yaa

//go:generate go tool stringer -type=entryType,yopType -trimprefix=Patch_ -output yaa_string.go

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/apex/log"
	util "github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/pkg/bom"
	"github.com/blacktop/ipsw/pkg/ota/pbzx"
	"github.com/dustin/go-humanize"
)

const (
	MagicYAA1 = 0x31414159 // "YAA1"
	MagicAA01 = 0x31304141 // "AA01"
)

var (
	ErrInvalidMagic    = fmt.Errorf("invalid magic")
	ErrPostBomNotFound = fmt.Errorf("post.bom not found")
)

type entryType byte

const (
	BlockSpecial     entryType = 'B'
	CharacterSpecial entryType = 'C'
	Directory        entryType = 'D'
	RegularFile      entryType = 'F'
	SymbolicLink     entryType = 'L'
	Metadata         entryType = 'M'
	Fifo             entryType = 'P'
	Socket           entryType = 'S'
)

type yopType byte

const (
	YOP_COPY      yopType = 'C'
	YOP_EXTRACT   yopType = 'E'
	YOP_MANIFEST  yopType = 'M'
	YOP_PATCH     yopType = 'P'
	YOP_REMOVE    yopType = 'R'
	YOP_DST_FIXUP yopType = 'O' // fixup regular file metadata (add additional fields)
)

// Entry is a YAA entry type
type Entry struct {
	Type  entryType   // entry type
	Path  string      // entry path
	Link  string      // link path
	Uid   uint16      // user id
	Gid   uint16      // group id
	Mod   fs.FileMode // access mode
	Flag  uint32      // BSD flags
	Mtm   time.Time   // modification time
	Btm   time.Time   // backup time
	Ctm   time.Time   // creation time
	Size  uint64      // file data size
	Data  uint64      // file contents
	Index uint64      // entry index in input archive
	ESize uint64      // entry size in input archive
	Aft   uint32
	Afr   uint32
	Hlc   uint32
	Hlo   uint32
	Fli   uint32
	Yop   yopType // operation ?
	Yec   uint32  // file data error correcting codes
	Sh2   [32]byte
	Label string
	Xat   uint32 // extended attributes

	r          *io.ReadSeeker // nil until the data is known to be in the archive
	fileOffset int64
	err        error // why the data is not in the archive
}

func (e *Entry) String() string {
	switch e.Type {
	case Metadata:
		switch e.Yop {
		case YOP_COPY:
			return fmt.Sprintf("[%s    ] %s: %s", e.Type, e.Yop, e.Path)
		case YOP_EXTRACT:
			return fmt.Sprintf("[%s    ] %s: '%s' size: %#x (%s), index: %#x (%s), in_size: %#x (%s)", e.Type, e.Yop, e.Label, e.Size, humanize.Bytes(uint64(e.Size)), e.Index, humanize.Bytes(uint64(e.Index)), e.ESize, humanize.Bytes(uint64(e.ESize)))
		case YOP_MANIFEST:
			return fmt.Sprintf("[%s    ] %s: size: %#x (%s)", e.Type, e.Yop, e.Size, humanize.Bytes(uint64(e.Size)))
		case YOP_PATCH:
			return fmt.Sprintf("[%s    ] %s: %s", e.Type, e.Yop, e.Path)
		case YOP_REMOVE:
			return fmt.Sprintf("[%s    ] %s: %s", e.Type, e.Yop, e.Path)
		case YOP_DST_FIXUP:
			return fmt.Sprintf("[%s    ] %s: '%s' size: %#x (%s), index: %#x, in_size: %#x (%s)", e.Type, e.Yop, e.Label, e.Size, humanize.Bytes(uint64(e.Size)), e.Index, e.ESize, humanize.Bytes(uint64(e.ESize)))
		default:
			return fmt.Sprintf("[%s    ] YOP_UNK: '%c'", e.Type, e.Yop)
		}
	case Directory:
		if e.Path == "" {
			e.Path = "."
		}
		return fmt.Sprintf("[%s   ] %s uid: %d gid: %d flag: %d '%s'",
			e.Type,
			unixModeToFileMode(uint32(e.Mod)),
			e.Uid,
			e.Gid,
			e.Flag,
			e.Path)
	case RegularFile:
		var sh2 string
		if e.Sh2 != [32]byte{} {
			sh2 = fmt.Sprintf(" sha256: %s", hex.EncodeToString(e.Sh2[:]))
		}
		return fmt.Sprintf("[%s ] %s uid: %d gid: %d flag: %d size: %s hlc: %d hlo: %d aft: %d afr: %d%s '%s'",
			e.Type,
			unixModeToFileMode(uint32(e.Mod)),
			e.Uid,
			e.Gid,
			e.Flag,
			humanize.Bytes(uint64(e.Size)),
			e.Hlc,
			e.Hlo,
			e.Aft,
			e.Afr,
			sh2,
			e.Path)
	case SymbolicLink:
		return fmt.Sprintf("[%s] %s uid: %d gid: %d flag: %d '%s' -> '%s'",
			e.Type,
			unixModeToFileMode(uint32(e.Mod)),
			e.Uid,
			e.Gid,
			e.Flag,
			e.Path,
			e.Link)
	default:
		return fmt.Sprintf("%s: %s", e.Type, e.Path)
	}
}

func (e *Entry) IsDir() bool {
	return e.Type == Directory
}

func (e *Entry) Read(out []byte) (int, error) {
	if e.r == nil {
		return 0, fmt.Errorf("yaa entry reader is nil")
	}
	if _, err := (*e.r).Seek(e.fileOffset, io.SeekStart); err != nil {
		return 0, fmt.Errorf("failed to seek to file offset: %w", err)
	}
	if uint64(len(out)) > e.Size {
		out = out[:e.Size]
	}
	return (*e.r).Read(out)
}

// Err returns the ExtentError of an entry whose data runs past the end of its
// archive. Such an entry has no Section.
func (e *Entry) Err() error { return e.err }

// inline reports whether Size bytes of data follow the entry's header. The size
// in any other entry only describes something that is stored elsewhere.
func (e *Entry) inline() bool {
	if e.Type != Metadata {
		return e.Type == RegularFile
	}
	return e.Yop == YOP_MANIFEST || e.Yop == YOP_EXTRACT || e.Yop == YOP_DST_FIXUP
}

// isPostBOM reports whether e is a BOM that the archive holds, whole or cut.
func (e *Entry) isPostBOM() bool {
	return e.Size > 0 && (e.r != nil || e.err != nil) &&
		strings.EqualFold(filepath.Base(e.Path), "post.bom")
}

// Section returns the entry's stored bytes for random access, without loading
// them. ok is false when the entry has no data to read in place.
func (e *Entry) Section() (section *io.SectionReader, ok bool) {
	if e.r == nil || e.Size > math.MaxInt64 {
		return nil, false
	}
	return io.NewSectionReader(readerAt(*e.r), e.fileOffset, int64(e.Size)), true
}

// uintField is a header field holding one little-endian unsigned integer.
type uintField struct {
	codes string // widths the field is stored in, as uintWidths keys
	set   func(e *Entry, v uint64)
}

// uintWidths maps the last byte of a field's name to the size of its value.
var uintWidths = map[byte]int{'1': 1, '2': 2, '4': 4, '8': 8, 'A': 2, 'B': 4, 'C': 8}

var uintFields = map[string]uintField{
	"TYP": {"1", func(e *Entry, v uint64) { e.Type = entryType(v) }},
	"UID": {"12", func(e *Entry, v uint64) { e.Uid = uint16(v) }},
	"GID": {"12", func(e *Entry, v uint64) { e.Gid = uint16(v) }},
	"MOD": {"12", func(e *Entry, v uint64) { e.Mod = fs.FileMode(v) }},
	"FLG": {"124", func(e *Entry, v uint64) { e.Flag = uint32(v) }},
	"DAT": {"ABC", func(e *Entry, v uint64) { e.Size = v }},
	"XAT": {"AB", func(e *Entry, v uint64) { e.Xat = uint32(v) }},
	"IDX": {"1248", func(e *Entry, v uint64) { e.Index = v }},
	"IDZ": {"1248", func(e *Entry, v uint64) { e.ESize = v }},
	"SIZ": {"1248", func(e *Entry, v uint64) { e.Size = v }},
	"AFR": {"124", func(e *Entry, v uint64) { e.Afr = uint32(v) }},
	"AFT": {"124", func(e *Entry, v uint64) { e.Aft = uint32(v) }},
	"HLC": {"124", func(e *Entry, v uint64) { e.Hlc = uint32(v) }},
	"HLO": {"124", func(e *Entry, v uint64) { e.Hlo = uint32(v) }},
	"FLI": {"4", func(e *Entry, v uint64) { e.Fli = uint32(v) }},
	"YOP": {"1", func(e *Entry, v uint64) { e.Yop = yopType(v) }},
	"YEC": {"AB", func(e *Entry, v uint64) { e.Yec = uint32(v) }},
}

// DecodeEntry decodes the fields of one record header.
func DecodeEntry(r *bytes.Reader) (*Entry, error) {
	entry := &Entry{}
	var field [4]byte
	for {
		if _, err := io.ReadFull(r, field[:]); err == io.EOF {
			return entry, nil
		} else if err != nil {
			return nil, fmt.Errorf("failed to read YAA header field: %w", err)
		}
		if err := entry.decodeField(r, string(field[:])); err != nil {
			return nil, err
		}
	}
}

func (e *Entry) decodeField(r *bytes.Reader, field string) (err error) {
	name := field[:3]
	if f, ok := uintFields[name]; ok {
		return e.decodeUint(r, field, f)
	}
	switch name {
	case "PAT": // entry path (always included for filesystem objects)
		e.Path, err = decodeString(r, field, "path")
	case "LNK": // link path (always included for symbolic links)
		e.Link, err = decodeString(r, field, "path")
	case "LBL":
		e.Label, err = decodeString(r, field, "label")
	case "MTM":
		e.Mtm, err = decodeTime(r, field)
	case "BTM":
		e.Btm, err = decodeTime(r, field)
	case "CTM":
		e.Ctm, err = decodeTime(r, field)
	default:
		return e.decodeOther(r, field)
	}
	return err
}

func (e *Entry) decodeOther(r *bytes.Reader, field string) error {
	switch field[:3] {
	case "SH2": // SHA2-256 digest
		if field[3] != 'H' {
			return errUnknownField(field)
		}
		if _, err := io.ReadFull(r, e.Sh2[:]); err != nil {
			return fmt.Errorf("failed to read %s field: %w", field, err)
		}
		return nil
	case "DEV": // device id (always included for block/character devices)
		return fmt.Errorf("found unsupported DEV field: %s", field)
	default:
		return fmt.Errorf("found unknown YAA header field: %s", field)
	}
}

func (e *Entry) decodeUint(r *bytes.Reader, field string, f uintField) error {
	if strings.IndexByte(f.codes, field[3]) < 0 {
		return errUnknownField(field)
	}
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:uintWidths[field[3]]]); err != nil {
		return fmt.Errorf("failed to read %s field: %w", field, err)
	}
	f.set(e, binary.LittleEndian.Uint64(buf[:]))
	return nil
}

func decodeString(r *bytes.Reader, field, what string) (string, error) {
	if field[3] != 'P' {
		return "", errUnknownField(field)
	}
	var size uint16
	if err := binary.Read(r, binary.LittleEndian, &size); err != nil {
		return "", fmt.Errorf("failed to read %s field: %w", field, err)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return "", fmt.Errorf("failed to read %s %s: %w", field, what, err)
	}
	return string(data), nil
}

func decodeTime(r *bytes.Reader, field string) (time.Time, error) {
	if field[3] != 'T' && field[3] != 'S' {
		return time.Time{}, errUnknownField(field)
	}
	var secs int64
	var nsecs int32
	if err := binary.Read(r, binary.LittleEndian, &secs); err != nil {
		return time.Time{}, fmt.Errorf("failed to read %s field: %w", field, err)
	}
	if field[3] == 'T' {
		if err := binary.Read(r, binary.LittleEndian, &nsecs); err != nil {
			return time.Time{}, fmt.Errorf("failed to read %s nsecs: %w", field, err)
		}
	}
	return time.Unix(secs, int64(nsecs)), nil
}

func errUnknownField(field string) error {
	return fmt.Errorf("found unknown %s field: %s", field[:3], field)
}

const (
	// DefaultMaxDecoded is 4 GiB. Decoded payloads stay in memory, so 64 times a
	// real size does not fit. None of the 349 nested payloads in 14 iOS and
	// watchOS OTAs (26.5 to 27.2) is compressed, so there is no real decoded size
	// to compare with. The largest of them has 1.5 GB, and is read in place. The
	// largest post.bom has 48.4 MB, which leaves room for one 88 times as large.
	DefaultMaxDecoded = 4 << 30

	// maxNesting bounds recursion. The payloads in the same OTAs hold no further
	// archives, which is one level.
	maxNesting = 64
)

type YAA struct {
	Entries []*Entry
	// MaxDecoded limits the bytes that the compressed payloads inside one archive
	// decode to, all together, and the size of its BOM. Zero means DefaultMaxDecoded.
	MaxDecoded int64

	sr      io.ReadSeeker
	seen    map[string]int // track seen entries across recursive calls
	decoded int64          // bytes decoded so far, which the entries keep in memory
}

// ExtentError reports a record whose data runs past the end of its archive.
// YAA.Entries holds the records before it, but not Entry.
type ExtentError struct {
	Entry *Entry
	Size  uint64 // bytes that the record declares
	Left  int64  // bytes from there to the end of the archive
}

func (e *ExtentError) Error() string {
	return fmt.Sprintf("YAA.Parse: record '%s' declares %d bytes with %d left in the archive: %v",
		e.Entry.Path, e.Size, e.Left, io.ErrUnexpectedEOF)
}

func (e *ExtentError) Unwrap() error { return io.ErrUnexpectedEOF }

func (y *YAA) ReadAt(p []byte, off int64) (n int, err error) {
	y.sr.Seek(off, io.SeekStart)
	return y.sr.Read(p)
}

func (y *YAA) PostBOM() ([]fs.FileInfo, error) {
	for _, ent := range y.Entries {
		if ent.isPostBOM() {
			bdata, err := y.readAll(ent)
			if err != nil {
				return nil, fmt.Errorf("init: failed to read BOM data: %w", err)
			}
			bom, err := bom.New(bytes.NewReader(bdata))
			if err != nil {
				return nil, fmt.Errorf("init: failed to parse BOM: %v", err)
			}
			return bom.GetPaths()
		}
	}
	return nil, ErrPostBomNotFound
}

// readAll returns ent's data. Memory grows with the bytes that are there, since
// the size is only what the record declares.
func (y *YAA) readAll(ent *Entry) ([]byte, error) {
	if ent.err != nil { // a cut BOM counts as missing, so that other entries stay usable
		return nil, fmt.Errorf("%w: %w", ErrPostBomNotFound, ent.err)
	}
	section, ok := ent.Section()
	if !ok {
		return nil, fmt.Errorf("no data for %s", ent.Path)
	}
	if limit := y.maxDecoded(); section.Size() > limit {
		return nil, fmt.Errorf("%s of %d bytes exceeds the limit of %d",
			ent.Path, section.Size(), limit)
	}
	data, err := io.ReadAll(section)
	if err == nil && uint64(len(data)) != ent.Size {
		err = fmt.Errorf("read %d of %d bytes: %w", len(data), ent.Size, io.ErrUnexpectedEOF)
	}
	return data, err
}

func (y *YAA) maxDecoded() int64 { return cmp.Or(y.MaxDecoded, DefaultMaxDecoded) }

func (y *YAA) FileSize() uint64 {
	var total uint64
	for _, ent := range y.Entries {
		if ent.Type == RegularFile {
			total += ent.Size
		}
	}
	return total
}

// readerAt returns r as an io.ReaderAt. Readers without ReadAt are adapted by
// seeking, which is safe here because Parse repositions r after every nested read.
func readerAt(r io.ReadSeeker) io.ReaderAt {
	if ra, ok := r.(io.ReaderAt); ok {
		return ra
	}
	return seekReaderAt{r}
}

type seekReaderAt struct{ rs io.ReadSeeker }

func (s seekReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if _, err := s.rs.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	return io.ReadFull(s.rs, p)
}

// Parse adds the entries of the archive from the current position of r to its end.
func (y *YAA) Parse(r io.ReadSeeker) error {
	if y.sr == nil {
		y.sr = r
	}
	if y.seen == nil {
		y.seen = make(map[string]int)
	}
	return y.parse(r, 0)
}

func (y *YAA) parse(r io.ReadSeeker, depth int) error {
	a, err := newArchive(r)
	if err != nil {
		return err
	}
	for a.pos < a.end {
		ent, err := a.next()
		if err != nil {
			return err
		}
		if err := y.parseData(a, ent, depth); err != nil {
			return err
		}
		if err := a.skip(ent, uint64(ent.Xat)); err != nil {
			return err
		}
		y.add(ent)
	}
	return nil
}

// archive is a position in the records of an archive. pos never passes end.
type archive struct {
	r        io.ReadSeeker
	at       io.ReaderAt // the same bytes as r
	pos, end int64
}

func newArchive(r io.ReadSeeker) (*archive, error) {
	pos, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, fmt.Errorf("YAA.Parse: failed to get record offset: %w", err)
	}
	end, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("YAA.Parse: failed to find the end of the archive: %w", err)
	}
	return &archive{r: r, at: readerAt(r), pos: pos, end: end}, nil
}

// next reads the header of the next record, up to its data.
func (a *archive) next() (*Entry, error) {
	offset := a.pos
	var fixed struct {
		Magic uint32
		Size  uint16 // of the whole header
	}
	in := io.NewSectionReader(a.at, a.pos, a.end-a.pos)
	if err := binary.Read(in, binary.LittleEndian, &fixed.Magic); err != nil {
		return nil, fmt.Errorf("YAA.Parse: failed to read magic: %w", err)
	}
	if fixed.Magic != MagicYAA1 && fixed.Magic != MagicAA01 {
		return nil, fmt.Errorf("YAA.Parse: %w at offset %#x: got %#08x, expected YAA1 or AA01",
			ErrInvalidMagic, offset, fixed.Magic)
	}
	if err := binary.Read(in, binary.LittleEndian, &fixed.Size); err != nil {
		return nil, fmt.Errorf("YAA.Parse: failed to read header size: %w", err)
	}
	if int(fixed.Size) < binary.Size(fixed) {
		return nil, fmt.Errorf("YAA.Parse: invalid header size: %d", fixed.Size)
	}
	header := make([]byte, int(fixed.Size)-binary.Size(fixed))
	if _, err := io.ReadFull(in, header); err != nil {
		return nil, fmt.Errorf("YAA.Parse: failed to read header: %w", err)
	}
	ent, err := DecodeEntry(bytes.NewReader(header))
	if err != nil {
		return nil, fmt.Errorf("YAA.Parse: failed to decode AA entry at offset %#x: %w",
			offset, err)
	}
	log.Debug(ent.String())
	a.pos += int64(fixed.Size)
	return ent, nil
}

// skip moves past size bytes of ent's data, which must all be in the archive.
func (a *archive) skip(ent *Entry, size uint64) error {
	if left := a.end - a.pos; size > uint64(left) {
		return &ExtentError{Entry: ent, Size: size, Left: left}
	}
	a.pos += int64(size)
	return nil
}

// parseData moves past the data of ent, and past its ECC data.
func (y *YAA) parseData(a *archive, ent *Entry, depth int) error {
	if !ent.inline() {
		if ent.Type == Metadata {
			log.Warnf("YAA.Parse: unsupported YOP operation: %s (let author know)", ent.Yop)
		}
		return nil
	}
	start := a.pos
	if err := a.skip(ent, ent.Size); err != nil {
		ent.err = err
		return err
	}
	ent.fileOffset, ent.r = start, &a.r
	switch {
	case ent.Type == RegularFile:
		return a.skip(ent, uint64(ent.Yec))
	case ent.Yop == YOP_MANIFEST:
		return nil
	default:
		return y.parseNested(io.NewSectionReader(a.at, start, int64(ent.Size)), depth+1)
	}
}

// parseNested parses a payload that is itself an archive. An uncompressed one is
// parsed in place: a copy would stay referenced by every nested entry, keeping
// the whole payload in memory for the life of the archive.
func (y *YAA) parseNested(payload *io.SectionReader, depth int) error {
	if depth > maxNesting {
		return fmt.Errorf("YAA.Parse: archives are nested more than %d levels deep", maxNesting)
	}
	isPBZX, err := util.IsPBZXData(payload)
	if err != nil {
		return fmt.Errorf("YAA.Parse: failed to check if data is pbzx: %w", err)
	}
	if _, err := payload.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("YAA.Parse: failed to rewind aa patch data: %w", err)
	}
	nested := io.ReadSeeker(payload)
	if isPBZX {
		if nested, err = y.decode(payload); err != nil {
			return fmt.Errorf("YAA.Parse: failed to extract aa pbzx patch data: %w", err)
		}
	}
	if err := y.parse(nested, depth); err != nil {
		return fmt.Errorf("YAA.Parse: failed to parse aa patch: %w", err)
	}
	return nil
}

// decode inflates a PBZX payload into memory, and charges it to MaxDecoded.
func (y *YAA) decode(payload *io.SectionReader) (*bytes.Reader, error) {
	limit := y.maxDecoded()
	size, err := pbzx.DecodedSize(payload)
	if err != nil {
		return nil, err
	}
	if size > limit-y.decoded {
		return nil, fmt.Errorf("payload of %d bytes after %d decoded bytes exceeds the limit of %d",
			size, y.decoded, limit)
	}
	if _, err := payload.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	out := limitedBuffer{left: size}
	if err := pbzx.Extract(context.Background(), payload, &out, runtime.NumCPU()); err != nil {
		return nil, err
	}
	y.decoded += size
	return bytes.NewReader(out.buf.Bytes()), nil
}

// limitedBuffer refuses more bytes than the stream declares, whichever decoder
// writes them. The buffer is not embedded: io.Copy would use its ReadFrom, which
// skips the check.
type limitedBuffer struct {
	buf  bytes.Buffer
	left int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if int64(len(p)) > b.left {
		return 0, fmt.Errorf("the stream decodes to more than its declared size")
	}
	b.left -= int64(len(p))
	return b.buf.Write(p)
}

// add keeps ent, or updates the entry that already has its path.
func (y *YAA) add(ent *Entry) {
	idx, ok := y.seen[ent.Path]
	if !ok {
		y.Entries = append(y.Entries, ent)
		if len(ent.Path) > 0 {
			y.seen[ent.Path] = len(y.Entries)
		}
		return
	}
	old := y.Entries[idx-1]
	old.Uid = ent.Uid
	old.Gid = ent.Gid
	old.Mod = ent.Mod
	old.Flag = ent.Flag
	old.Mtm = ent.Mtm
	old.Btm = ent.Btm
	old.Ctm = ent.Ctm
	old.Sh2 = ent.Sh2
}

const (
	// Unix constants. The specification doesn't mention them,
	// but these seem to be the values agreed on by tools.
	s_IFMT   = 0xf000
	s_IFSOCK = 0xc000
	s_IFLNK  = 0xa000
	s_IFREG  = 0x8000
	s_IFBLK  = 0x6000
	s_IFDIR  = 0x4000
	s_IFCHR  = 0x2000
	s_IFIFO  = 0x1000
	s_ISUID  = 0x800
	s_ISGID  = 0x400
	s_ISVTX  = 0x200

	msdosDir      = 0x10
	msdosReadOnly = 0x01
)

func unixModeToFileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0777)
	switch m & s_IFMT {
	case s_IFBLK:
		mode |= fs.ModeDevice
	case s_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case s_IFDIR:
		mode |= fs.ModeDir
	case s_IFIFO:
		mode |= fs.ModeNamedPipe
	case s_IFLNK:
		mode |= fs.ModeSymlink
	case s_IFREG:
		// nothing to do
	case s_IFSOCK:
		mode |= fs.ModeSocket
	}
	if m&s_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&s_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&s_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}
