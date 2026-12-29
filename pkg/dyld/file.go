package dyld

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"unsafe"

	"github.com/AlecAivazis/survey/v2"
	"github.com/apex/log"
	"github.com/blacktop/go-macho/pkg/codesign"
	cstypes "github.com/blacktop/go-macho/pkg/codesign/types"
	"github.com/blacktop/go-macho/pkg/trie"
	mtypes "github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/disass"
	"golang.org/x/sync/errgroup"
	"golang.org/x/term"
)

// Known good magic
var knownMagic = []string{
	"dyld_v1    i386",
	"dyld_v1  x86_64",
	"dyld_v1 x86_64h",
	"dyld_v1   armv5",
	"dyld_v1   armv6",
	"dyld_v1   armv7",
	"dyld_v1  armv7",
	"dyld_v1   arm64",
	"dyld_v1arm64_32",
	"dyld_v1  arm64e",
	// arm64e_x1 caches shorten the arch to fit the 15-byte magic; read from
	// dyld_shared_cache_arm64e_x1 in the macOS 27.0 (26A428) Mac18,5 SystemOS
	// (cache UUID 6604B460-0217-3363-BDA7-E3F51BFF874A, header cputype
	// 0x0100000c / cpusubtype 0x8000000c).
	"dyld_v1arm64ex1",
}

type localSymbolInfo struct {
	CacheLocalSymbolsInfo
	NListFileOffset   uint32
	NListByteSize     uint32
	StringsFileOffset uint32
}

type cacheImages []*CacheImage
type cacheMappings []*CacheMapping
type codesignature *codesign.CodeSignature
type cacheMappingsWithSlideInfo []*CacheMappingWithSlideInfo

func (m cacheMappingsWithSlideInfo) Len() int {
	return len(m)
}
func (m cacheMappingsWithSlideInfo) Swap(i, j int) {
	m[i], m[j] = m[j], m[i]
}
func (m cacheMappingsWithSlideInfo) Less(i, j int) bool {
	return m[i].Address < m[j].Address
}

// A File represents an open dyld file.
type File struct {
	UUID    mtypes.UUID
	Headers map[mtypes.UUID]CacheHeader

	ByteOrder binary.ByteOrder

	// Mappings and MappingsWithSlideInfo are read-only once Open returns:
	// GetOffset and GetMappingForVMAddress search an index Open builds from
	// them and do not see mappings added later.
	Mappings              map[mtypes.UUID]cacheMappings
	MappingsWithSlideInfo map[mtypes.UUID]cacheMappingsWithSlideInfo

	Images cacheImages

	slideInfoMu      sync.Mutex
	slideInfos       map[slideInfoKey]*cachedSlideInfo
	slideInfosClosed bool

	SlideInfo        slideInfo
	PatchInfoVersion uint32
	LocalSymInfo     localSymbolInfo
	AcceleratorInfo  CacheAcceleratorInfo
	ImageArray       map[uint32]*CImage
	Closures         []*LaunchClosure

	BranchPools []uint64

	// CodeSignatures holds the signatures parsed so far, by cache file UUID. Open
	// leaves it empty: CodeSignature and AllCodeSignatures fill it on demand and
	// Close clears it. Use those methods, as reading the map directly races with
	// them and misses every signature that nothing has asked for yet.
	CodeSignatures       map[mtypes.UUID]codesignature
	codeSignatureMu      sync.Mutex
	codeSignatureRanges  map[mtypes.UUID]codeSignatureRange
	codeSignaturesClosed bool

	AddressToSymbol *A2STable
	// symParseMu serializes symbol lookups: the first one in an image parses its
	// symbols, which writes to AddressToSymbol and to any image it re-exports from.
	// imageSegmentsMu may be taken while holding it, but not the other way round.
	// ParsePublicSymbols and ParseLocalSymbols do not take it when called directly.
	symParseMu sync.Mutex
	// a2sBuilt is set once createA2SCache has named every address. Parsing an
	// image's symbols again then only names addresses that have no name.
	a2sBuilt bool

	IsDyld4          bool
	SymCacheLoaded   bool
	SubCacheInfo     []SubcacheEntry
	TPROMappings     []TPROMapping
	symUUID          mtypes.UUID
	dyldImageAddr    uint64
	dyldStartFnAddr  uint64
	objcOptRoAddr    uint64
	objcOpt          Optimization
	objcOptOnce      sync.Once
	objcOptErr       error
	objcDylibMap     map[uint16]string
	objcDylibMapOnce sync.Once
	rsBaseOnce       sync.Once
	rsBase           uint64
	rsBaseErr        error
	islandStubs      map[uint64]uint64
	prewarmData      *PrewarmingHeader
	size             int64
	path             string // on-disk path of the main cache file (set by Open)

	r       map[mtypes.UUID]io.ReaderAt
	closers map[mtypes.UUID]io.Closer

	// strtabs holds, per cache file that isn't mmap'd, the one copy of the
	// LC_SYMTAB string pool that every dylib pointing at the pool shares
	strtabMu sync.Mutex
	strtabs  map[mtypes.UUID]cachedStrtab

	// dylibsTrieData is the raw dylibs trie, kept once a read of it succeeds
	dylibsTrieMu   sync.Mutex
	dylibsTrieData []byte

	// sortedImages is Images sorted by LoadAddress for O(log N) binary search
	sortedImages []*CacheImage

	// offsetIndex and slideIndex are Mappings and MappingsWithSlideInfo sorted by
	// Address for O(log N) binary search. Open builds them; a nil index (no
	// Open, or overlapping ranges) leaves its lookups scanning the map.
	offsetIndex, slideIndex []flatMapping

	imageSegmentsMu     sync.Mutex
	imageSegmentsNext   int
	imageSegmentsClosed bool
	imageSegments       []imageSegmentRange
	imageSegmentsErr    error
}

// maxEnd is the largest end through this entry. It bounds the backward search
// for overlapping ranges, whose winner must follow Images order, not VM order.
type imageSegmentRange struct {
	start, end, maxEnd uint64
	image              *CacheImage
	order              int
}

// Name returns the on-disk path of the main cache file, or "" if the File was
// created without one (e.g. via NewFile).
func (f *File) Name() string {
	return f.path
}

// FormatError is returned by some operations if the data does
// not have the correct format for an object file.
type FormatError struct {
	off int64
	msg string
	val any
}

func (e *FormatError) Error() string {
	msg := e.msg
	if e.val != nil {
		msg += fmt.Sprintf(" '%v'", e.val)
	}
	msg += fmt.Sprintf(" in record at byte %#x", e.off)
	return msg
}

// readCacheHeader decodes the original fixed prefix and only the appended
// fields covered by MappingOffset. Future header bytes are not needed here.
func readCacheHeader(r io.ReaderAt) (CacheHeader, error) {
	var header CacheHeader
	var prefix [0x28]byte // through dyldBaseAddress
	if _, err := io.ReadFull(io.NewSectionReader(r, 0, int64(len(prefix))), prefix[:]); err != nil {
		return header, err
	}
	length := binary.LittleEndian.Uint32(prefix[0x10:0x14])
	if length < uint32(len(prefix)) {
		return header, &FormatError{0x10, "cache header is shorter than its fixed prefix", length}
	}
	data := make([]byte, binary.Size(header))
	copy(data, prefix[:])
	end := int(min(uint64(length), uint64(len(data))))
	if _, err := io.ReadFull(io.NewSectionReader(r, int64(len(prefix)), int64(end-len(prefix))), data[len(prefix):end]); err != nil {
		return header, err
	}
	if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &header); err != nil {
		return header, err
	}
	if !header.HasUUIDField() {
		header.UUID = mtypes.UUID{}
	}
	return header, nil
}

func getUUID(r io.ReaderAt) (mtypes.UUID, error) {
	header, err := readCacheHeader(r)
	if err != nil {
		return mtypes.UUID{}, err
	}
	if header.HasUUIDField() && header.UUID.IsNull() {
		return mtypes.UUID{}, fmt.Errorf("file's UUID is empty")
	}
	return header.UUID, nil
}

// codeSignatureRange is where a cache header places its code signature. A zero
// size means to the end of the file, and a negative fileSize means unknown.
type codeSignatureRange struct {
	offset, size uint64
	fileSize     int64
}

// extent returns the number of bytes the signature may occupy.
func (c codeSignatureRange) extent() (uint64, error) {
	length := c.size
	if c.fileSize >= 0 {
		if c.offset > uint64(c.fileSize) {
			return 0, fmt.Errorf("offset %#x exceeds file size %#x", c.offset, c.fileSize)
		}
		remaining := uint64(c.fileSize) - c.offset
		if length == 0 {
			length = remaining
		} else if length > remaining {
			return 0, fmt.Errorf("size %#x exceeds remaining file size %#x", length, remaining)
		}
	} else if length == 0 {
		return 0, errors.New("zero code-signature size requires a reader with a known size")
	}
	if c.offset > math.MaxInt64 || length > math.MaxInt64-c.offset {
		return 0, errors.New("code-signature range overflows the reader")
	}
	return length, nil
}

// superBlobLength checks the superblob header against the range that holds it
// and returns the length it declares. It does not read the blobs.
func (c codeSignatureRange) superBlobLength(r io.ReaderAt) (uint64, error) {
	extent, err := c.extent()
	if err != nil {
		return 0, err
	}
	var header cstypes.SbHeader
	sr := io.NewSectionReader(r, int64(c.offset), int64(extent))
	if err := binary.Read(sr, binary.BigEndian, &header); err != nil {
		return 0, err
	}
	switch header.Magic {
	case cstypes.MAGIC_EMBEDDED_SIGNATURE, cstypes.MAGIC_EMBEDDED_SIGNATURE_OLD:
	default:
		return 0, fmt.Errorf("invalid superblob magic %#x", header.Magic)
	}
	headerSize, length := uint64(binary.Size(header)), uint64(header.Length)
	if length < headerSize || length > min(extent, math.MaxInt) {
		return 0, fmt.Errorf("superblob length %#x exceeds signature extent %#x", length, extent)
	}
	if uint64(header.Count) > (length-headerSize)/uint64(binary.Size(cstypes.BlobIndex{})) {
		return 0, errors.New("superblob index exceeds its declared length")
	}
	return length, nil
}

// parse reads the whole signature. The result owns its memory: the parser
// copies what it keeps, so none of it points into a mapped cache file.
func (c codeSignatureRange) parse(r io.ReaderAt) (*codesign.CodeSignature, error) {
	length, err := c.superBlobLength(r)
	if err != nil {
		return nil, err
	}
	if data, ok := mappedBytes(r); ok {
		end := c.offset + length
		if end > uint64(len(data)) {
			return nil, io.ErrUnexpectedEOF
		}
		return codesign.ParseCodeSignature(data[c.offset:end])
	}
	data := make([]byte, length)
	if _, err := r.ReadAt(data, int64(c.offset)); err != nil {
		return nil, err
	}
	return codesign.ParseCodeSignature(data)
}

// CodeSignature returns the code signature of the cache file with the given
// UUID: the main cache, a subcache or the symbols file. The first call parses it
// and later calls return the same value, which stays valid after Close. Open
// checks only the signature's header, so a malformed body is reported here.
// It is safe for concurrent use.
func (f *File) CodeSignature(uuid mtypes.UUID) (*codesign.CodeSignature, error) {
	f.codeSignatureMu.Lock()
	defer f.codeSignatureMu.Unlock()
	return f.codeSignatureLocked(uuid)
}

// AllCodeSignatures returns the code signature of every cache file by UUID,
// parsing those not parsed yet. The map is the caller's own; the signatures are
// shared with CodeSignature. It is safe for concurrent use.
func (f *File) AllCodeSignatures() (map[mtypes.UUID]*codesign.CodeSignature, error) {
	f.codeSignatureMu.Lock()
	defer f.codeSignatureMu.Unlock()
	sigs := make(map[mtypes.UUID]*codesign.CodeSignature, len(f.codeSignatureRanges))
	for uuid := range f.codeSignatureRanges {
		sig, err := f.codeSignatureLocked(uuid)
		if err != nil {
			return nil, err
		}
		sigs[uuid] = sig
	}
	return sigs, nil
}

// codeSignatureLocked implements CodeSignature. The caller holds codeSignatureMu,
// which also keeps Close from unmapping the file during the parse.
func (f *File) codeSignatureLocked(uuid mtypes.UUID) (*codesign.CodeSignature, error) {
	if f.codeSignaturesClosed {
		return nil, fmt.Errorf("failed to read code signature of cache %s: %w", uuid, os.ErrClosed)
	}
	if sig := f.CodeSignatures[uuid]; sig != nil {
		return sig, nil
	}
	location, ok := f.codeSignatureRanges[uuid]
	if !ok {
		return nil, fmt.Errorf("no code signature for cache %s", uuid)
	}
	sig, err := location.parse(f.r[uuid])
	if err != nil {
		return nil, fmt.Errorf("failed to read code signature of cache %s: %w", uuid, err)
	}
	if f.CodeSignatures == nil {
		f.CodeSignatures = make(map[mtypes.UUID]codesignature)
	}
	f.CodeSignatures[uuid] = sig
	return sig, nil
}

// readLegacyImageTextInfo recovers the text_info fields from load commands in
// caches that predate that table. Only fixed-size commands are decoded here.
func (f *File) readLegacyImageTextInfo(uuid mtypes.UUID, info CacheImageInfo, fileSize int64) (CacheImageTextInfo, error) {
	var text CacheImageTextInfo
	var offset, available uint64
	for _, mapping := range f.Mappings[uuid] {
		if info.Address >= mapping.Address && info.Address-mapping.Address < mapping.Size {
			delta := info.Address - mapping.Address
			if mapping.FileOffset > math.MaxInt64 || delta > math.MaxInt64-mapping.FileOffset {
				return text, errors.New("image offset overflows the reader")
			}
			offset = mapping.FileOffset + delta
			available = min(mapping.Size-delta, uint64(math.MaxInt64)-offset)
			break
		}
	}
	if fileSize >= 0 {
		if offset > uint64(fileSize) {
			return text, errors.New("image offset exceeds the file")
		}
		available = min(available, uint64(fileSize)-offset)
	}
	sr := io.NewSectionReader(f.r[uuid], int64(offset), int64(available))
	var header mtypes.FileHeader
	if err := binary.Read(sr, f.ByteOrder, &header); err != nil {
		return text, err
	}
	headerSize := uint64(mtypes.FileHeaderSize32)
	switch header.Magic {
	case mtypes.Magic32:
	case mtypes.Magic64:
		headerSize = mtypes.FileHeaderSize64
	default:
		return text, fmt.Errorf("invalid Mach-O magic %#x", header.Magic)
	}
	commandSize := uint64(header.SizeCommands)
	if available < headerSize || commandSize > available-headerSize || uint64(header.NCommands) > commandSize/8 {
		return text, errors.New("Mach-O load commands exceed the image mapping")
	}
	commands := io.NewSectionReader(sr, int64(headerSize), int64(commandSize))
	var pos, textSize uint64
	for range header.NCommands {
		var cmd struct {
			Kind mtypes.LoadCmd
			Size uint32
		}
		if err := binary.Read(io.NewSectionReader(commands, int64(pos), 8), f.ByteOrder, &cmd); err != nil {
			return text, err
		}
		if cmd.Size < 8 || uint64(cmd.Size) > commandSize-pos {
			return text, errors.New("invalid Mach-O load command size")
		}
		cr := io.NewSectionReader(commands, int64(pos), int64(cmd.Size))
		var name [16]byte
		var addr, size uint64
		switch cmd.Kind {
		case mtypes.LC_SEGMENT:
			var segment mtypes.Segment32
			if err := binary.Read(cr, f.ByteOrder, &segment); err != nil {
				return text, err
			}
			name, addr, size = segment.Name, uint64(segment.Addr), uint64(segment.Memsz)
		case mtypes.LC_SEGMENT_64:
			var segment mtypes.Segment64
			if err := binary.Read(cr, f.ByteOrder, &segment); err != nil {
				return text, err
			}
			name, addr, size = segment.Name, segment.Addr, segment.Memsz
		case mtypes.LC_UUID:
			var command mtypes.UUIDCmd
			if err := binary.Read(cr, f.ByteOrder, &command); err != nil {
				return text, err
			}
			text.UUID = command.UUID
		}
		if strings.TrimRight(string(name[:]), "\x00") == "__TEXT" {
			if textSize != 0 || addr != info.Address || size == 0 || size > math.MaxUint32 || size > available || size > math.MaxUint64-addr {
				return text, errors.New("invalid Mach-O __TEXT range")
			}
			text.LoadAddress, textSize = addr, size
		}
		pos += uint64(cmd.Size)
	}
	if textSize < headerSize+commandSize {
		return text, errors.New("Mach-O __TEXT does not contain its load commands")
	}
	text.TextSegmentSize = uint32(textSize)
	text.PathOffset = info.PathFileOffset
	return text, nil
}

// Open opens the named file and prepares it for use as a dyld binary.
func Open(name string) (*File, error) {

	log.WithFields(log.Fields{
		"cache": name,
	}).Debug("Parsing Cache")

	r, closer, size, err := openCacheFile(name)
	if err != nil {
		return nil, err
	}

	ff, err := newFile(r, size)
	if err != nil {
		closer.Close()
		return nil, err
	}

	// Register the primary before any member can fail so Close releases it
	// alongside whatever subcaches were mapped up to that point.
	ff.closers[ff.UUID] = closer
	ff.size = size
	ff.path = name

	if ff.IsDyld4 {
		if err := ff.openSubCaches(name); err != nil {
			// When cleanup succeeds the member error is returned as-is, so a
			// missing file is still a bare *fs.PathError for os.IsNotExist.
			if cerr := ff.Close(); cerr != nil {
				return nil, errors.Join(err, cerr)
			}
			return nil, err
		}
	}

	// Build sorted image index for O(log N) text address lookups
	ff.sortedImages = make([]*CacheImage, len(ff.Images))
	copy(ff.sortedImages, ff.Images)
	sort.Slice(ff.sortedImages, func(i, j int) bool {
		return ff.sortedImages[i].LoadAddress < ff.sortedImages[j].LoadAddress
	})

	// Every member is parsed by now: index their mappings for O(log N) address lookups
	ff.indexMappings()

	return ff, nil
}

// openSubCaches maps every subcache the primary header declares, plus the
// .symbols file when one is referenced. Any member it maps is registered in
// f.closers before it can fail, so the caller only has to Close f on error.
// parseCache guarantees SubCacheInfo holds exactly SubCacheArrayCount entries.
func (f *File) openSubCaches(name string) error {
	hdr := f.Headers[f.UUID]
	for i, info := range f.SubCacheInfo {
		subSize, err := f.openCacheMember(cacheMemberPath(name, hdr, subCacheSuffix(info, i)), info.UUID)
		if err != nil {
			return err
		}
		f.size += subSize
	}
	if hdr.SymbolFileUUID.IsNull() {
		return nil
	}
	// Size() reports the mapped runtime cache; .symbols is not part of it.
	if _, err := f.openCacheMember(cacheMemberPath(name, hdr, ".symbols"), hdr.SymbolFileUUID); err != nil {
		return err
	}
	f.symUUID = hdr.SymbolFileUUID
	return nil
}

// cacheMemberPath follows dyld's recorded-suffix rule for modern universal
// caches. Their development main shares the family base (and symbols file)
// with the customer main. Older numbered members use the full primary name.
func cacheMemberPath(name string, header CacheHeader, suffix string) string {
	if header.MappingOffset >= 0x200 && header.CacheType == CacheTypeUniversal {
		name = strings.TrimSuffix(name, ".development")
	}
	return name + suffix
}

// subCacheSuffix is the filename suffix of the idx-th subcache entry: the
// suffix the header records, or the 1-based ".N" that pre-iOS 16 caches used
// before headers carried one.
func subCacheSuffix(info SubcacheEntry, idx int) string {
	if len(info.Extention) > 0 {
		return info.Extention
	}
	return fmt.Sprintf(".%d", idx+1)
}

// openCacheMember maps one subcache or symbols file, checks that it is the
// member the primary expects, parses it, and registers its closer under the
// member's UUID. The UUID check runs before parsing so a stale member from
// another build fails with the mismatch rather than with whatever parsing it
// happens to trip over.
func (f *File) openCacheMember(name string, want mtypes.UUID) (int64, error) {
	r, closer, size, err := openCacheFile(name)
	if err != nil {
		return 0, err
	}
	// Until the closer is registered in f.closers, every failure releases it here.
	fail := func(err error) (int64, error) { return 0, errors.Join(err, closer.Close()) }
	uuid, err := getUUID(r)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", name, err))
	}
	if uuid != want {
		return fail(fmt.Errorf("%s UUID %s did NOT match expected UUID %s", name, uuid, want))
	}
	if _, loaded := f.closers[uuid]; loaded {
		return fail(fmt.Errorf("%s: UUID %s is already loaded by another cache member", name, uuid))
	}
	f.closers[uuid] = closer
	if err := f.parseCache(r, uuid, size); err != nil {
		return 0, fmt.Errorf("failed to parse cache %s: %w", name, err)
	}
	return size, nil
}

// Close releases the address-to-symbol table, the string table copies held for
// cache files that aren't mmap'd, the cached dylibs trie, the image segment
// index, the slide-info tables, the parsed code signatures, and every mapping
// Open created.
// A File built with NewFile owns no mappings.
func (f *File) Close() error {
	f.imageSegmentsMu.Lock()
	defer f.imageSegmentsMu.Unlock()
	f.imageSegments = nil
	f.imageSegmentsNext = 0
	f.imageSegmentsErr = nil
	f.imageSegmentsClosed = true
	var errs []error
	if f.AddressToSymbol != nil {
		if err := f.AddressToSymbol.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	f.strtabMu.Lock()
	f.strtabs = nil
	f.strtabMu.Unlock()
	f.dylibsTrieMu.Lock()
	f.dylibsTrieData = nil
	f.dylibsTrieMu.Unlock()
	f.slideInfoMu.Lock()
	f.slideInfos = nil
	f.slideInfosClosed = true
	f.slideInfoMu.Unlock()
	f.codeSignatureMu.Lock()
	f.CodeSignatures = nil
	f.codeSignaturesClosed = true
	f.codeSignatureMu.Unlock()
	for uuid, closer := range f.closers {
		delete(f.closers, uuid)
		delete(f.r, uuid) // a lookup after Close fails as a nil reader, not a fault
		if err := closer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ReadHeader opens a given cache and returns the dyld_cache_header
func ReadHeader(name string) (*CacheHeader, error) {
	log.WithFields(log.Fields{
		"cache": name,
	}).Debug("Parsing Cache Header")

	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	header, err := readCacheHeader(f)
	if err != nil {
		return nil, err
	}

	return &header, nil
}

// NewFile creates a new File for accessing a dyld binary in an underlying reader.
// The dyld binary is expected to start at position 0 in the ReaderAt.
func NewFile(r io.ReaderAt) (*File, error) {
	size := int64(-1)
	switch r := r.(type) {
	case interface{ Size() int64 }:
		size = r.Size()
	case interface{ Stat() (os.FileInfo, error) }:
		info, err := r.Stat()
		if err != nil {
			return nil, err
		}
		size = info.Size()
	}
	return newFile(r, size)
}

func newFile(r io.ReaderAt, size int64) (*File, error) {

	f := new(File)

	// init all maps
	f.Headers = make(map[mtypes.UUID]CacheHeader)
	f.Mappings = make(map[mtypes.UUID]cacheMappings)
	f.MappingsWithSlideInfo = make(map[mtypes.UUID]cacheMappingsWithSlideInfo)
	f.codeSignatureRanges = make(map[mtypes.UUID]codeSignatureRange)
	f.r = make(map[mtypes.UUID]io.ReaderAt)
	f.closers = make(map[mtypes.UUID]io.Closer)
	f.AddressToSymbol = NewA2STable(0)
	f.ImageArray = make(map[uint32]*CImage)
	f.islandStubs = make(map[uint64]uint64)

	// Read and decode dyld magic
	var ident [16]byte
	if _, err := r.ReadAt(ident[0:], 0); err != nil {
		return nil, err
	}
	// Verify magic
	if !utils.StrSliceHas(knownMagic, strings.Trim(string(ident[:16]), "\x00")) {
		return nil, &FormatError{0, "invalid dyld_shared_cache magic", string(ident[:16])}
	}

	f.ByteOrder = binary.LittleEndian

	uuid, err := getUUID(r)
	if err != nil {
		return nil, err
	}
	f.UUID = uuid

	if err := f.parseCache(r, f.UUID, size); err != nil {
		return nil, fmt.Errorf("failed to parse cache %s: %w", f.UUID, err)
	}

	return f, nil
}

// parseCache parses dyld shared cache file
func (f *File) parseCache(r io.ReaderAt, uuid mtypes.UUID, size int64) error {

	readerSize := size
	if readerSize < 0 {
		readerSize = math.MaxInt64
	}
	sr := io.NewSectionReader(r, 0, readerSize)

	// Read and decode dyld magic
	var ident [16]byte
	if _, err := r.ReadAt(ident[0:], 0); err != nil {
		return err
	}
	// Verify magic
	if !utils.StrSliceHas(knownMagic, strings.Trim(string(ident[:16]), "\x00")) {
		return &FormatError{0, "invalid dyld_shared_cache magic", string(ident[:16])}
	}

	f.r[uuid] = r

	hdr, err := readCacheHeader(r)
	if err != nil {
		return err
	}
	f.Headers[uuid] = hdr

	if f.Headers[f.UUID].ImagesOffsetOld == 0 && f.Headers[f.UUID].ImagesCountOld == 0 {
		f.IsDyld4 = true // NEW macOS12.5+/iOS15+ dyld4 style caches
	}

	// Read dyld mappings.
	sr.Seek(int64(f.Headers[uuid].MappingOffset), io.SeekStart)

	for i := uint32(0); i != f.Headers[uuid].MappingCount; i++ {
		cmInfo := CacheMappingInfo{}
		if err := binary.Read(sr, f.ByteOrder, &cmInfo); err != nil {
			return err
		}
		cm := &CacheMapping{CacheMappingInfo: cmInfo}
		if cmInfo.InitProt.Execute() {
			cm.Name = "__TEXT"
		} else if cmInfo.InitProt.Write() {
			cm.Name = "__DATA"
		} else if cmInfo.InitProt.Read() {
			cm.Name = "__LINKEDIT"
		}
		f.Mappings[uuid] = append(f.Mappings[uuid], cm)
	}

	/***********************
	 * Read dyld slide info
	 ***********************/
	if f.Headers[uuid].SlideInfoOffsetUnused > 0 {
		for _, m := range f.Mappings[uuid] {
			cm := &CacheMappingWithSlideInfo{
				Address:    m.Address,
				Size:       m.Size,
				FileOffset: m.FileOffset,
				MaxProt:    m.MaxProt,
				InitProt:   m.InitProt, Name: m.Name}
			if m.Name == "__DATA" {
				cm.SlideInfoOffset = f.Headers[uuid].SlideInfoOffsetUnused
				cm.SlideInfoSize = f.Headers[uuid].SlideInfoSizeUnused
				f.GetSlideInfo(uuid, cm)
			}
			f.MappingsWithSlideInfo[uuid] = append(f.MappingsWithSlideInfo[uuid], cm)
		}
	} else {
		// Read NEW (in iOS 14) dyld mappings with slide info.
		sr.Seek(int64(f.Headers[uuid].MappingWithSlideOffset), io.SeekStart)
		for i := uint32(0); i != f.Headers[uuid].MappingWithSlideCount; i++ {
			cxmInfo := CacheMappingAndSlideInfo{}
			if err := binary.Read(sr, f.ByteOrder, &cxmInfo); err != nil {
				return err
			}

			cm := &CacheMappingWithSlideInfo{CacheMappingAndSlideInfo: cxmInfo, Name: "UNKNOWN"}
			if cxmInfo.MaxProt.Execute() {
				if cm.Flags.IsTextStubs() {
					cm.Name = "__TEXT_STUBS"
				} else {
					cm.Name = "__TEXT"
				}
			} else if cxmInfo.MaxProt.Write() {
				if cm.Flags.IsAuthData() {
					cm.Name = "__AUTH"
				} else if cm.Flags.IsTPRO() {
					cm.Name = "__TPRO"
				} else {
					cm.Name = "__DATA"
				}
				switch {
				case cm.Flags.IsDirtyData():
					cm.Name += "_DIRTY"
				case cm.Flags.IsConstData():
					cm.Name += "_CONST"
				case cm.Flags.IsConfigData():
					cm.Name += "_CONFIG"
				}
			} else if cxmInfo.InitProt.Read() {
				cm.Name = "__LINKEDIT"
			}

			if cm.SlideInfoSize > 0 {
				f.GetSlideInfo(uuid, cm)
			}

			f.MappingsWithSlideInfo[uuid] = append(f.MappingsWithSlideInfo[uuid], cm)
		}
	}

	// Read dyld images.
	var imagesCount uint32
	if f.Headers[uuid].ImagesOffsetOld > 0 {
		imagesCount = f.Headers[uuid].ImagesCountOld
		sr.Seek(int64(f.Headers[uuid].ImagesOffsetOld), io.SeekStart)
	} else {
		imagesCount = f.Headers[uuid].ImagesCount
		sr.Seek(int64(f.Headers[uuid].ImagesOffset), io.SeekStart)
	}

	if len(f.Images) == 0 {
		for i := uint32(0); i != imagesCount; i++ {
			iinfo := CacheImageInfo{}
			if err := binary.Read(sr, f.ByteOrder, &iinfo); err != nil {
				return fmt.Errorf("failed to read %T: %v", iinfo, err)
			}
			f.Images = append(f.Images, &CacheImage{
				Index: i,
				Info:  iinfo,
				cache: f,
			})
		}
		for idx, image := range f.Images {
			sr.Seek(int64(image.Info.PathFileOffset), io.SeekStart)
			r := bufio.NewReader(sr)
			if name, err := r.ReadString(byte(0)); err == nil {
				f.Images[idx].Name = strings.Trim(name, "\x00")
			}
			// if offset, err := f.GetOffset(image.Info.Address); err == nil {
			// 	f.Images[idx].CacheLocalSymbolsEntry.DylibOffset = offset
			// }
		}
	}
	for idx, img := range f.Images {
		if f.IsAddressInCache(uuid, img.Info.Address) {
			f.Images[idx].cuuid = uuid
		}
	}

	// Check the code signature's header; CodeSignature parses the rest on demand.
	signature := codeSignatureRange{hdr.CodeSignatureOffset, hdr.CodeSignatureSize, size}
	if _, err := signature.superBlobLength(r); err != nil {
		return fmt.Errorf("failed to read code signature: %w", err)
	}
	f.codeSignatureRanges[uuid] = signature

	// Read dyld local symbol entries.
	if f.Headers[uuid].LocalSymbolsOffset != 0 {
		sr.Seek(int64(f.Headers[uuid].LocalSymbolsOffset), io.SeekStart)

		if err := binary.Read(sr, f.ByteOrder, &f.LocalSymInfo.CacheLocalSymbolsInfo); err != nil {
			return err
		}

		f.LocalSymInfo.NListByteSize = f.LocalSymInfo.NlistCount * uint32(nlistSize(f.Is64bit()))
		f.LocalSymInfo.NListFileOffset = uint32(f.Headers[uuid].LocalSymbolsOffset) + f.LocalSymInfo.NlistOffset
		f.LocalSymInfo.StringsFileOffset = uint32(f.Headers[uuid].LocalSymbolsOffset) + f.LocalSymInfo.StringsOffset

		sr.Seek(int64(f.Headers[uuid].LocalSymbolsOffset+uint64(f.LocalSymInfo.EntriesOffset)), io.SeekStart)

		for i := range int(f.LocalSymInfo.EntriesCount) {
			// if err := binary.Read(sr, f.ByteOrder, &f.Images[i].CacheLocalSymbolsEntry); err != nil {
			// 	return nil, err
			// }
			var localSymEntry CacheLocalSymbolsEntry64
			if f.Headers[uuid].ImagesOffsetOld == 0 && f.Headers[uuid].ImagesCountOld == 0 { // NEW iOS15 dyld4 style caches
				if err := binary.Read(sr, f.ByteOrder, &localSymEntry); err != nil {
					return err
				}
			} else {
				var preDyld4LSEntry CacheLocalSymbolsEntry
				if err := binary.Read(sr, f.ByteOrder, &preDyld4LSEntry); err != nil {
					return err
				}
				localSymEntry.DylibOffset = uint64(preDyld4LSEntry.DylibOffset)
				localSymEntry.NlistStartIndex = preDyld4LSEntry.NlistStartIndex
				localSymEntry.NlistCount = preDyld4LSEntry.NlistCount
			}

			if len(f.Images) > i {
				f.Images[i].CacheLocalSymbolsEntry64 = localSymEntry
			} else {
				f.Images = append(f.Images, &CacheImage{
					Index: uint32(i),
					// Info:      iinfo,
					cache:                    f,
					CacheLocalSymbolsEntry64: localSymEntry,
				})
			}
			// f.Images[i].ReaderAt = io.NewSectionReader(r, int64(f.Images[i].DylibOffset), 1<<63-1)
		}
	}

	// Read dyld branch pool.
	if f.Headers[uuid].BranchPoolsOffset != 0 {
		sr.Seek(int64(f.Headers[uuid].BranchPoolsOffset), io.SeekStart)

		var bPools []uint64
		bpoolBytes := make([]byte, 8)
		for i := uint32(0); i != f.Headers[uuid].BranchPoolsCount; i++ {
			if _, err := io.ReadFull(sr, bpoolBytes); err != nil {
				return err
			}
			bPools = append(bPools, binary.LittleEndian.Uint64(bpoolBytes))
		}
		f.BranchPools = bPools
	}

	if f.Headers[uuid].AccelerateInfoAddrUnusedOrDyldAddr != 0 {
		if f.IsDyld4 { // iOS16 added dyld to the shared cache and resued these fields to point to the dyld image and _dyld_start
			f.dyldImageAddr = f.Headers[uuid].AccelerateInfoAddrUnusedOrDyldAddr
			f.dyldStartFnAddr = f.Headers[uuid].AccelerateInfoSizeUnusedOrDyldStartFuncAddr
		} else {
			// Read dyld optimization info.
			for _, mapping := range f.Mappings[uuid] {
				if mapping.Address <= f.Headers[uuid].AccelerateInfoAddrUnusedOrDyldAddr && f.Headers[uuid].AccelerateInfoAddrUnusedOrDyldAddr < mapping.Address+mapping.Size {
					accelInfoPtr := int64(f.Headers[uuid].AccelerateInfoAddrUnusedOrDyldAddr - mapping.Address + mapping.FileOffset)
					sr.Seek(accelInfoPtr, io.SeekStart)
					if err := binary.Read(sr, f.ByteOrder, &f.AcceleratorInfo); err != nil {
						return err
					}
					// Read dyld 16-bit array of sorted image indexes.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.BottomUpListOffset), io.SeekStart)
					bottomUpList := make([]uint16, f.AcceleratorInfo.ImageExtrasCount)
					if err := binary.Read(sr, f.ByteOrder, bottomUpList); err != nil {
						return err
					}
					// Read dyld 16-bit array of dependencies.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.DepListOffset), io.SeekStart)
					depList := make([]uint16, f.AcceleratorInfo.DepListCount)
					if err := binary.Read(sr, f.ByteOrder, depList); err != nil {
						return err
					}
					// Read dyld 16-bit array of re-exports.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.ReExportListOffset), io.SeekStart)
					reExportList := make([]uint16, f.AcceleratorInfo.ReExportCount)
					if err := binary.Read(sr, f.ByteOrder, reExportList); err != nil {
						return err
					}
					// Read dyld image info extras.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.ImagesExtrasOffset), io.SeekStart)
					for i := uint32(0); i != f.AcceleratorInfo.ImageExtrasCount; i++ {
						imgXtrInfo := CacheImageInfoExtra{}
						if err := binary.Read(sr, f.ByteOrder, &imgXtrInfo); err != nil {
							return err
						}
						f.Images[i].CacheImageInfoExtra = imgXtrInfo
					}
					// Read dyld initializers list.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.InitializersOffset), io.SeekStart)
					for i := uint32(0); i != f.AcceleratorInfo.InitializersCount; i++ {
						accelInit := CacheAcceleratorInitializer{}
						if err := binary.Read(sr, f.ByteOrder, &accelInit); err != nil {
							return err
						}
						// fmt.Printf("  image[%3d] 0x%X\n", accelInit.ImageIndex, f.Mappings[0].Address+uint64(accelInit.FunctionOffset))
						f.Images[accelInit.ImageIndex].Initializer = f.Mappings[uuid][0].Address + uint64(accelInit.FunctionOffset)
					}
					// Read dyld DOF sections list.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.DofSectionsOffset), io.SeekStart)
					for i := uint32(0); i != f.AcceleratorInfo.DofSectionsCount; i++ {
						accelDOF := CacheAcceleratorDof{}
						if err := binary.Read(sr, f.ByteOrder, &accelDOF); err != nil {
							return err
						}
						// fmt.Printf("  image[%3d] 0x%X -> 0x%X\n", accelDOF.ImageIndex, accelDOF.SectionAddress, accelDOF.SectionAddress+uint64(accelDOF.SectionSize))
						f.Images[accelDOF.ImageIndex].DOFSectionAddr = accelDOF.SectionAddress
						f.Images[accelDOF.ImageIndex].DOFSectionSize = accelDOF.SectionSize
					}
					// Read dyld offset to start of ss.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.RangeTableOffset), io.SeekStart)
					for i := uint32(0); i != f.AcceleratorInfo.RangeTableCount; i++ {
						rEntry := CacheRangeEntry{}
						if err := binary.Read(sr, f.ByteOrder, &rEntry); err != nil {
							return err
						}
						// fmt.Printf("  0x%X -> 0x%X %s\n", rangeEntry.StartAddress, rangeEntry.StartAddress+uint64(rangeEntry.Size), f.Images[rangeEntry.ImageIndex].Name)
						offset, err := f.GetOffsetForUUID(uuid, rEntry.StartAddress)
						if err != nil {
							return fmt.Errorf("failed to get range entry's file offset: %v", err)
						}
						f.Images[rEntry.ImageIndex].RangeEntries = append(f.Images[rEntry.ImageIndex].RangeEntries, rangeEntry{
							StartAddr:  rEntry.StartAddress,
							FileOffset: offset,
							Size:       rEntry.Size,
						})
					}
					// Read dyld trie containing all dylib paths.
					sr.Seek(accelInfoPtr+int64(f.AcceleratorInfo.DylibTrieOffset), io.SeekStart)
					dylibTrie := make([]byte, f.AcceleratorInfo.DylibTrieSize)
					if _, err := io.ReadFull(sr, dylibTrie); err != nil {
						return err
					}
				}
			}
		}
	}

	// Read dyld text_info entries.
	if f.Headers[uuid].HasImagesTextFields() {
		if f.Headers[uuid].ImagesTextCount > uint64(len(f.Images)) {
			return &FormatError{int64(f.Headers[uuid].ImagesTextOffset),
				fmt.Sprintf("header declares %d text_info entries for %d images",
					f.Headers[uuid].ImagesTextCount, len(f.Images)), nil}
		}
		sr.Seek(int64(f.Headers[uuid].ImagesTextOffset), io.SeekStart)
		for i := uint64(0); i != f.Headers[uuid].ImagesTextCount; i++ {
			if err := binary.Read(sr, f.ByteOrder, &f.Images[i].CacheImageTextInfo); err != nil {
				return err
			}
		}
	} else {
		// Pre-iOS 9 caches carry no text_info table.
		for _, image := range f.Images {
			image.CacheImageTextInfo, err = f.readLegacyImageTextInfo(uuid, image.Info, size)
			if err != nil {
				return fmt.Errorf("failed to read legacy image %s: %w", image.Name, err)
			}
		}
	}

	// The subcache array and TPRO mappings describe the family and are only
	// meaningful in the primary; dyld zeroes both counts in every member, so a
	// member that carries them is malformed and must not replace the primary's.
	if uuid != f.UUID {
		return nil
	}
	if f.Headers[uuid].SubCacheArrayCount > 0 && f.Headers[uuid].SubCacheArrayOffset == 0 {
		return fmt.Errorf("header declares %d subcaches but no subcache array",
			f.Headers[uuid].SubCacheArrayCount)
	}
	if f.Headers[uuid].SubCacheArrayCount > 0 {
		sr.Seek(int64(f.Headers[uuid].SubCacheArrayOffset), io.SeekStart)
		f.SubCacheInfo = make([]SubcacheEntry, f.Headers[uuid].SubCacheArrayCount)
		// TODO: gross hack to read the subcache info for pre iOS 16.
		if f.Headers[f.UUID].MappingOffset >= 0x200 {
			subCacheInfo := make([]subcacheEntry, f.Headers[uuid].SubCacheArrayCount)
			if err := binary.Read(sr, f.ByteOrder, subCacheInfo); err != nil {
				return err
			}
			for idx, scinfo := range subCacheInfo {
				f.SubCacheInfo[idx].UUID = scinfo.UUID
				f.SubCacheInfo[idx].CacheVMOffset = scinfo.CacheVMOffset
				f.SubCacheInfo[idx].Extention = string(bytes.Trim(scinfo.FileSuffix[:], "\x00"))
			}
		} else {
			subCacheInfo := make([]subcacheEntryV1, f.Headers[uuid].SubCacheArrayCount)
			if err := binary.Read(sr, f.ByteOrder, subCacheInfo); err != nil {
				return err
			}
			for idx, scinfo := range subCacheInfo {
				f.SubCacheInfo[idx].UUID = scinfo.UUID
				f.SubCacheInfo[idx].CacheVMOffset = scinfo.CacheVMOffset
			}
		}
	}

	if f.Headers[uuid].MappingOffset >= 0x208 {
		// read TPRO mapping info
		sr.Seek(int64(f.Headers[uuid].TPROMappingsOffset), io.SeekStart)
		f.TPROMappings = make([]TPROMapping, f.Headers[uuid].TPROMappingsCount)
		if err := binary.Read(sr, f.ByteOrder, f.TPROMappings); err != nil {
			return fmt.Errorf("failed to read DSC TPRO mappings (new in iOS18.0): %v", err)
		}
	}

	return nil
}

// Size returns the size of the cache file(s)
func (f *File) Size() int64 {
	return f.size
}

// GetSubCacheInfo returns the subcache info for the given UUID.
func (f *File) GetSubCacheInfo(uuid mtypes.UUID) *SubcacheEntry {
	for _, info := range f.SubCacheInfo {
		if info.UUID == uuid {
			return &info
		}
	}
	if f.UUID == uuid {
		return &SubcacheEntry{
			UUID:          uuid,
			CacheVMOffset: 0,
			Extention:     "primary",
		}
	}
	if f.symUUID == uuid {
		// The symbols file follows the last subcache in VM order, or the
		// primary when the family has no subcaches.
		last := SubcacheEntry{UUID: f.UUID}
		if n := len(f.SubCacheInfo); n > 0 {
			last = f.SubCacheInfo[n-1]
		}
		mapping, err := f.GetMappingForOffsetForUUID(last.UUID, 0)
		if err != nil {
			return nil
		}
		return &SubcacheEntry{
			UUID:          uuid,
			CacheVMOffset: last.CacheVMOffset + mapping.Size,
			Extention:     ".symbols",
		}
	}
	log.Errorf("UUID not found in subcache info %s", uuid)
	return nil
}

// GetNextSubCacheInfo returns the subcache info after the given UUID.
func (f *File) GetNextSubCacheInfo(uuid mtypes.UUID) *SubcacheEntry {
	for idx, info := range f.SubCacheInfo {
		if info.UUID == uuid {
			if idx+1 < len(f.SubCacheInfo) {
				return &f.SubCacheInfo[idx+1]
			}
		}
	}
	return nil
}

func (f *File) ParseImageArrays() error {
	// Read dyld image array info
	if f.Headers[f.UUID].DylibsImageArrayAddr > 0 || f.Headers[f.UUID].DylibsPblSetAddr > 0 {
		if err := f.GetDylibsImageArray(); err != nil {
			return fmt.Errorf("failed to parse dylibs image array: %v", err)
		}
	}

	// Read other image array info
	if f.Headers[f.UUID].OtherImageArrayAddr > 0 {
		if err := f.GetDlopenOtherImageArray(); err != nil {
			return fmt.Errorf("failed to parse other image array: %v", err)
		}
	}

	// Read program closure image array info
	if f.Headers[f.UUID].ProgClosuresTrieAddr > 0 || f.Headers[f.UUID].ProgramTrieAddr > 0 {
		if err := f.GetProgClosureImageArray(); err != nil {
			return fmt.Errorf("failed to parse program launch closures: %v", err)
		}
	}

	return nil
}

func (f *File) ParseStubIslands() error {
	for _, sc := range f.SubCacheInfo {
		for _, mapping := range f.MappingsWithSlideInfo[sc.UUID] {
			if mapping.Flags.IsTextStubs() {
				// found a stub island
				dat := make([]byte, f.Headers[sc.UUID].CodeSignatureOffset-0x4000)
				if _, err := f.r[sc.UUID].ReadAt(dat, 0x4000); err != nil {
					return fmt.Errorf("ParseStubIslands: failed to read stub island data: %v", err)
				}
				stubs, err := disass.ParseStubsASM(dat, mapping.Address+0x4000, func(u uint64) (uint64, error) {
					return f.ReadPointerAtAddress(u)
				})
				if err != nil {
					return fmt.Errorf("ParseStubIslands: failed to parse stub island assembly: %v", err)
				}
				maps.Copy(f.islandStubs, stubs)
			}
		}
	}
	return nil
}

// GetStubIslandPointerSlots returns pointer slots keyed by stub-island entry point.
func (f *File) GetStubIslandPointerSlots() (map[uint64]uint64, error) {
	slots := make(map[uint64]uint64)
	for _, sc := range f.SubCacheInfo {
		for _, mapping := range f.MappingsWithSlideInfo[sc.UUID] {
			if !mapping.Flags.IsTextStubs() {
				continue
			}
			dat := make([]byte, f.Headers[sc.UUID].CodeSignatureOffset-0x4000)
			if _, err := f.r[sc.UUID].ReadAt(dat, 0x4000); err != nil {
				return nil, fmt.Errorf("GetStubIslandPointerSlots: failed to read stub island data: %v", err)
			}
			stubs, err := disass.ParseStubsASM(dat, mapping.Address+0x4000, func(u uint64) (uint64, error) {
				return u, nil
			})
			if err != nil {
				return nil, fmt.Errorf("GetStubIslandPointerSlots: failed to parse stub island assembly: %v", err)
			}
			maps.Copy(slots, stubs)
		}
	}
	return slots, nil
}

func (f *File) ParsePrewarmData() error {
	if f.Headers[f.UUID].MappingOffset <= uint32(unsafe.Offsetof(CacheHeader{}.PrewarmingDataOffset)) {
		return fmt.Errorf("prewarm data not supported in this DSC format")
	}
	// Read prewarm data
	if f.Headers[f.UUID].PrewarmingDataOffset > 0 && f.Headers[f.UUID].PrewarmingDataSize > 0 {
		uuid, off, err := f.GetOffset(f.Headers[f.UUID].SharedRegionStart + f.Headers[f.UUID].PrewarmingDataOffset)
		if err != nil {
			return fmt.Errorf("failed to get offset for prewarm data header at addr %#x: %v",
				f.Headers[f.UUID].SharedRegionStart+f.Headers[f.UUID].PrewarmingDataOffset, err)
		}
		sr := io.NewSectionReader(f.r[uuid], int64(off), int64(f.Headers[f.UUID].PrewarmingDataSize))
		var pw PrewarmingHeader
		if err := binary.Read(sr, f.ByteOrder, &pw.Version); err != nil {
			return fmt.Errorf("failed to read prewarming header version: %v", err)
		}
		if pw.Version != 1 {
			return fmt.Errorf("unsupported prewarming data version: %d", pw.Version)
		}
		if err := binary.Read(sr, f.ByteOrder, &pw.Count); err != nil {
			return fmt.Errorf("failed to read prewarming header count: %v", err)
		}
		pw.Entries = make([]PrewarmingEntry, pw.Count)
		if err := binary.Read(sr, f.ByteOrder, &pw.Entries); err != nil {
			return fmt.Errorf("failed to read prewarming entries: %v", err)
		}
		f.prewarmData = &pw
		return nil
	}
	return fmt.Errorf("no prewarm data found in DSC %s", f.UUID)
}

func (f *File) ParseFunctionVariantInfo() error {
	if f.Headers[f.UUID].MappingOffset <= uint32(unsafe.Offsetof(CacheHeader{}.FunctionVariantInfoAddr)) {
		return fmt.Errorf("function variant info not supported in this DSC format")
	}
	// Read function variant info
	if f.Headers[f.UUID].FunctionVariantInfoAddr > 0 && f.Headers[f.UUID].FunctionVariantInfoSize > 0 {
		uuid, off, err := f.GetOffset(f.Headers[f.UUID].FunctionVariantInfoAddr)
		if err != nil {
			return fmt.Errorf("failed to get offset for function variant info header at addr %#x: %v",
				f.Headers[f.UUID].SharedRegionStart+f.Headers[f.UUID].FunctionVariantInfoAddr, err)
		}
		sr := io.NewSectionReader(f.r[uuid], int64(off), int64(f.Headers[f.UUID].FunctionVariantInfoSize))
		var fv CacheFunctionVariantInfo
		if err := binary.Read(sr, f.ByteOrder, &fv.Version); err != nil {
			return fmt.Errorf("failed to read function variant info version: %v", err)
		}
		if fv.Version != 1 {
			return fmt.Errorf("unsupported function variant info version: %d", fv.Version)
		}
		if err := binary.Read(sr, f.ByteOrder, &fv.Count); err != nil {
			return fmt.Errorf("failed to read function variant info count: %v", err)
		}
		fv.Entries = make([]CacheFunctionVariantEntry, fv.Count)
		if err := binary.Read(sr, f.ByteOrder, &fv.Entries); err != nil {
			return fmt.Errorf("failed to read function variant entries: %v", err)
		}
		return nil
	}
	return fmt.Errorf("no function variant info found in DSC %s", f.UUID)
}

// slidePagesForRange returns the half-open slide page range [start, end) that covers
// size bytes starting at offset within a mapping.
func slidePagesForRange(offset, size, pageSize uint64) (start, end uint64) {
	return offset / pageSize, (offset+size-1)/pageSize + 1
}

// clampSlidePages clamps a half-open page range to the page-starts table; end == 0 selects
// every page.
func clampSlidePages(start, end uint64, count int) (uint64, uint64, error) {
	pages := uint64(count)
	if end == 0 || end > pages {
		end = pages
	}
	if start > end {
		return 0, 0, fmt.Errorf("slide page range [%d, %d) starts past the last page %d", start, end, pages)
	}
	return start, end, nil
}

// GetSlideInfo returns just the slideinfo header info
func (f *File) GetSlideInfo(uuid mtypes.UUID, mapping *CacheMappingWithSlideInfo) error {
	_, err := f.loadSlideInfo(uuid, mapping, false)
	return err
}

// DumpSlideInfo dumps dyld slide info for a given mapping
func (f *File) DumpSlideInfo(uuid mtypes.UUID, mapping *CacheMappingWithSlideInfo) error {
	_, err := f.parseSlideInfo(uuid, mapping, slideOptions{dump: true})
	return err
}

// GetRebaseInfoForPages returns the rebases in slide pages [start, end); end == 0 selects every page
func (f *File) GetRebaseInfoForPages(uuid mtypes.UUID, mapping *CacheMappingWithSlideInfo, start, end uint64) ([]Rebase, error) {
	return f.parseSlideInfo(uuid, mapping,
		slideOptions{resolve: true, startPage: start, endPage: end})
}

// Headers and tables belong to a File, while pointer bytes and symbols are read
// afresh for each walk. Mapping values also let equivalent mapping copies share
// the same metadata without conflating offsets in different subcaches.
type slideInfoKey struct {
	uuid    mtypes.UUID
	mapping CacheMappingAndSlideInfo
}

type cachedSlideInfo struct {
	header         slideInfo
	headerErr      error
	tablesOnce     sync.Once
	tablesErr      error
	starts, extras []uint16
	entries        []CacheSlideInfoEntry
}

func (f *File) loadSlideInfo(uuid mtypes.UUID, mapping *CacheMappingWithSlideInfo, pages bool) (*cachedSlideInfo, error) {
	f.slideInfoMu.Lock()
	if f.slideInfosClosed {
		f.slideInfoMu.Unlock()
		return nil, os.ErrClosed
	}
	key := slideInfoKey{uuid, mapping.CacheMappingAndSlideInfo}
	cached := f.slideInfos[key]
	if cached == nil {
		cached = &cachedSlideInfo{}
		sr := io.NewSectionReader(f.r[uuid], int64(mapping.SlideInfoOffset), 1<<63-1-int64(mapping.SlideInfoOffset))
		var version [4]byte
		if _, err := sr.ReadAt(version[:], 0); err != nil {
			cached.headerErr = err
		} else {
			switch binary.LittleEndian.Uint32(version[:]) {
			case 1:
				var h CacheSlideInfo
				cached.headerErr = binary.Read(sr, f.ByteOrder, &h)
				cached.header = h
			case 2:
				var h CacheSlideInfo2
				cached.headerErr = binary.Read(sr, f.ByteOrder, &h)
				cached.header = h
			case 3:
				var h CacheSlideInfo3
				cached.headerErr = binary.Read(sr, binary.LittleEndian, &h)
				cached.header = h
			case 4:
				var h CacheSlideInfo4
				cached.headerErr = binary.Read(sr, f.ByteOrder, &h)
				cached.header = h
			case 5:
				var h CacheSlideInfo5
				cached.headerErr = binary.Read(sr, binary.LittleEndian, &h)
				cached.header = h
			default:
				log.Errorf("got unexpected dyld slide info version: %d", binary.LittleEndian.Uint32(version[:]))
			}
		}
		if f.slideInfos == nil {
			f.slideInfos = make(map[slideInfoKey]*cachedSlideInfo)
		}
		f.slideInfos[key] = cached
	}
	err := cached.headerErr
	if err == nil && cached.header != nil {
		// Version 5 historically accepts a preceding different version.
		if cached.header.GetVersion() != 5 && f.SlideInfo != nil && f.SlideInfo.GetVersion() != cached.header.GetVersion() {
			err = fmt.Errorf("found mixed slide info versions: %d and %d", f.SlideInfo.GetVersion(), cached.header.GetVersion())
		} else if f.SlideInfo != cached.header {
			f.SlideInfo = cached.header
		}
	}
	f.slideInfoMu.Unlock()
	if err != nil {
		return nil, err
	}
	if pages && cached.header != nil {
		cached.tablesOnce.Do(func() { cached.tablesErr = cached.readTables(f.r[uuid], mapping) })
		if cached.tablesErr != nil {
			return nil, cached.tablesErr
		}
	}
	return cached, nil
}

func (c *cachedSlideInfo) readTables(reader io.ReaderAt, mapping *CacheMappingWithSlideInfo) error {
	sr := io.NewSectionReader(reader, int64(mapping.SlideInfoOffset), 1<<63-1-int64(mapping.SlideInfoOffset))
	readStarts := func(offset, count uint32) ([]uint16, error) {
		if mapping.SlideInfoSize != 0 && (uint64(offset) > mapping.SlideInfoSize || uint64(count)*2 > mapping.SlideInfoSize-uint64(offset)) {
			return nil, io.ErrUnexpectedEOF
		}
		if _, err := sr.Seek(int64(offset), io.SeekStart); err != nil {
			return nil, err
		}
		values := make([]uint16, count)
		if err := binary.Read(sr, binary.LittleEndian, values); err != nil {
			return nil, err
		}
		return values, nil
	}
	var startsOffset, startsCount, extrasOffset, extrasCount uint32
	switch h := c.header.(type) {
	case CacheSlideInfo:
		if mapping.SlideInfoSize != 0 && (uint64(h.EntriesOffset) > mapping.SlideInfoSize || uint64(h.EntriesCount)*128 > mapping.SlideInfoSize-uint64(h.EntriesOffset)) {
			return io.ErrUnexpectedEOF
		}
		if _, err := sr.Seek(int64(h.EntriesOffset), io.SeekStart); err != nil {
			return err
		}
		c.entries = make([]CacheSlideInfoEntry, h.EntriesCount)
		for i := range c.entries {
			if _, err := io.ReadFull(sr, c.entries[i].bits[:]); err != nil {
				return err
			}
		}
		startsOffset, startsCount = h.TocOffset, h.TocCount
	case CacheSlideInfo2:
		startsOffset, startsCount = h.PageStartsOffset, h.PageStartsCount
		extrasOffset, extrasCount = h.PageExtrasOffset, h.PageExtrasCount
	case CacheSlideInfo3:
		startsOffset, startsCount = uint32(binary.Size(h)), h.PageStartsCount
	case CacheSlideInfo4:
		startsOffset, startsCount = h.PageStartsOffset, h.PageStartsCount
		extrasOffset, extrasCount = h.PageExtrasOffset, h.PageExtrasCount
	case CacheSlideInfo5:
		startsOffset, startsCount = uint32(binary.Size(h)), h.PageStartsCount
	}
	var err error
	c.starts, err = readStarts(startsOffset, startsCount)
	if err != nil {
		return err
	}
	if extrasCount != 0 {
		c.extras, err = readStarts(extrasOffset, extrasCount)
	}
	return err
}

// slideOptions selects what one slide info walk does.
type slideOptions struct {
	dump      bool // print every pointer instead of collecting rebases
	resolve   bool // fill Rebase.Symbol
	startPage uint64
	endPage   uint64
}

// slideWalk is the state of one walk over a mapping's slide pages.
type slideWalk struct {
	slideOptions
	f       *File
	reader  io.ReaderAt
	mapping *CacheMappingWithSlideInfo
	rebases []Rebase
	word    [8]byte // read buffer, reused by every pointer of the walk
}

type slidePage struct {
	index   int
	address uint64
	offset  uint64
}

type chainedSlidePointer interface {
	CacheSlidePointer
	OffsetToNextPointer() uint64
}

func (w *slideWalk) symbol(target uint64) string {
	if !w.dump && !w.resolve {
		return ""
	}
	if sym, ok := w.f.AddressToSymbol.Get(target); ok {
		return sym
	}
	if w.dump {
		return "?"
	}
	return ""
}

func (w *slideWalk) add(fileOffset, vmAddr, target uint64, pointer CacheSlidePointer) {
	w.rebases = append(w.rebases, Rebase{
		CacheFileOffset: fileOffset,
		CacheVMAddress:  vmAddr,
		Target:          target,
		Pointer:         pointer,
		Symbol:          w.symbol(target),
	})
}

func (w *slideWalk) pages(
	starts []uint16, pageSize uint32, visit func(slidePage, uint16) error) error {
	startPage, endPage, err := clampSlidePages(w.startPage, w.endPage, len(starts))
	if err != nil {
		return err
	}
	for i, start := range starts[startPage:endPage] {
		i += int(startPage)
		delta := uint64(uint32(i) * pageSize)
		page := slidePage{index: i, address: w.mapping.Address + delta}
		page.offset = w.mapping.FileOffset + delta
		if err := visit(page, start); err != nil {
			return err
		}
	}
	return nil
}

func (w *slideWalk) walkV1(info CacheSlideInfo, cached *cachedSlideInfo) error {
	output(w.dump, "slide info version = %d\n", info.Version)
	output(w.dump, "toc_count          = %d\n", info.TocCount)
	output(w.dump, "data page count    = %d\n", w.mapping.Size/4096)

	entries, tocs := cached.entries, cached.starts
	// FIXME: what should I do for version 1 rebases ?
	for i, toc := range tocs {
		output(w.dump, "%#08x: [% 5d,% 5d] ", int(w.mapping.Address)+i*4096, i, toc)
		if int(toc) >= len(entries) {
			return fmt.Errorf("slide info toc uses entry %d of %d", toc, len(entries))
		}
		bitmap := entries[toc].bits[:]
		for _, b := range bitmap[:min(int(info.EntriesSize), len(bitmap))] {
			output(w.dump, "%02x", b)
		}
		output(w.dump, "\n")
	}
	return nil
}

func (w *slideWalk) walkV2(info CacheSlideInfo2, starts, extras []uint16) error {
	output(w.dump, "slide info version = %d\n", info.Version)
	output(w.dump, "page_size          = %d\n", info.PageSize)
	output(w.dump, "delta_mask         = %#016x\n", info.DeltaMask)
	output(w.dump, "value_add          = %#x\n", info.ValueAdd)
	output(w.dump, "page_starts_count  = %d\n", info.PageStartsCount)
	output(w.dump, "page_extras_count  = %d\n", info.PageExtrasCount)

	return w.pages(starts, info.PageSize, func(page slidePage, start uint16) error {
		return w.pageV2(info, extras, page, start)
	})
}

// pageV2 walks the chains of one page; a chain that cannot be read ends there.
func (w *slideWalk) pageV2(
	info CacheSlideInfo2, extras []uint16, page slidePage, start uint16) error {
	if start == DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE {
		output(w.dump, "page[% 5d]: no rebasing\n", page.index)
		return nil
	}
	if start&DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA == 0 {
		output(w.dump, "page[% 5d]: start=%#04X\n", page.index, start)
		w.chainV2(info, page, uint32(start*4))
		return nil
	}
	output(w.dump, "page[% 5d]: ", page.index)
	j := int(start & 0x3FFF)
	for done := false; !done; j++ {
		if j >= len(extras) {
			return extrasRangeError(page, j, len(extras))
		}
		aStart := extras[j]
		output(w.dump, "start=%#04x ", aStart&0x3FFF)
		w.chainV2(info, page, uint32((aStart&0x3FFF)*4))
		done = (extras[j] & DYLD_CACHE_SLIDE_PAGE_ATTR_END) != 0
	}
	output(w.dump, "\n")
	return nil
}

func extrasRangeError(page slidePage, index, count int) error {
	return fmt.Errorf("slide info page %d uses extra start %d of %d", page.index, index, count)
}

func (w *slideWalk) chainV2(info CacheSlideInfo2, page slidePage, startOffset uint32) {
	deltaShift := uint64(bits.TrailingZeros64(info.DeltaMask) - 2)
	delta := uint32(1)
	for delta != 0 {
		at := int64(page.offset + uint64(startOffset))
		if _, err := w.reader.ReadAt(w.word[:], at); err != nil {
			return
		}
		pointer := CacheSlidePointer2(w.f.ByteOrder.Uint64(w.word[:]))

		delta = uint32(uint64(pointer) & info.DeltaMask >> deltaShift)
		target := info.SlidePointer(uint64(pointer))

		if w.dump {
			fmt.Printf("    [% 5d + %#04x]: %#016x = %#016x, sym: %s\n",
				page.index, startOffset, pointer, target, w.symbol(target))
		} else {
			from := uint64(startOffset)
			w.add(from+page.offset, from+page.address, target, pointer)
		}
		startOffset += delta
	}
}

// walk64 walks the pages of a version 3 or 5 mapping, one chain per page.
func (w *slideWalk) walk64(starts []uint16, pageSize uint32, noRebase uint16,
	decode func(uint64) (chainedSlidePointer, uint64)) error {
	return w.pages(starts, pageSize, func(page slidePage, start uint16) error {
		if start == noRebase {
			output(w.dump, "page[% 5d]: no rebasing\n", page.index)
			return nil
		}
		output(w.dump, "page[% 5d]: start=0x%04X\n", page.index, start)
		return w.chain64(page, start, decode)
	})
}

// chain64 walks a version 3 or 5 chain, whose links count 8-byte strides.
func (w *slideWalk) chain64(
	page slidePage, start uint16, decode func(uint64) (chainedSlidePointer, uint64)) error {
	delta := uint64(start)
	location, address := page.offset, page.address
	for {
		location += delta
		address += delta
		if _, err := w.reader.ReadAt(w.word[:], int64(location)); err != nil {
			return err
		}
		pointer, target := decode(w.f.ByteOrder.Uint64(w.word[:]))

		if w.dump {
			const format = "    [% 5d + 0x%05X] (off: %#x @ vaddr: %#x; raw: %#x => target: %#x)" +
				" %s, sym: %s\n"
			fmt.Printf(format, page.index, location-page.offset, location, address,
				pointer.Raw(), target, pointer, w.symbol(target))
		} else {
			w.add(location, address, target, pointer)
		}

		if pointer.OffsetToNextPointer() == 0 {
			return nil
		}
		delta = pointer.OffsetToNextPointer() * 8
	}
}

func (w *slideWalk) walkV3(info CacheSlideInfo3, starts []uint16) error {
	output(w.dump, "slide info version = %d\n", info.Version)
	output(w.dump, "page_size          = %d\n", info.PageSize)
	output(w.dump, "page_starts_count  = %d\n", info.PageStartsCount)
	output(w.dump, "auth_value_add     = %#x\n", info.AuthValueAdd)

	decode := func(raw uint64) (chainedSlidePointer, uint64) {
		pointer := CacheSlidePointer3(raw)
		if pointer.Authenticated() {
			return pointer, info.AuthValueAdd + pointer.OffsetFromSharedCacheBase()
		}
		return pointer, pointer.SignExtend51()
	}
	return w.walk64(starts, info.PageSize, DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE, decode)
}

func (w *slideWalk) walkV4(info CacheSlideInfo4, starts, extras []uint16) error {
	output(w.dump, "slide info version = %d\n", info.Version)
	output(w.dump, "page_size          = %d\n", info.PageSize)
	output(w.dump, "delta_mask         = %#016x\n", info.DeltaMask)
	output(w.dump, "value_add          = %#016x\n", info.ValueAdd)
	output(w.dump, "page_starts_count  = %d\n", info.PageStartsCount)
	output(w.dump, "page_extras_count  = %d\n", info.PageExtrasCount)

	return w.pages(starts, info.PageSize, func(page slidePage, start uint16) error {
		return w.pageV4(info, extras, page, start)
	})
}

// pageV4 walks the chains of one page; a chain that cannot be read ends there.
func (w *slideWalk) pageV4(
	info CacheSlideInfo4, extras []uint16, page slidePage, start uint16) error {
	if start == DYLD_CACHE_SLIDE4_PAGE_NO_REBASE {
		output(w.dump, "page[% 5d]: no rebasing\n", page.index)
		return nil
	}
	if start&DYLD_CACHE_SLIDE4_PAGE_USE_EXTRA == 0 {
		output(w.dump, "page[% 5d]: start=0x%04X\n", page.index, start)
		w.chainV4(info, page, start*4)
		return nil
	}
	output(w.dump, "page[% 5d]: ", page.index)
	j := int(start & DYLD_CACHE_SLIDE4_PAGE_INDEX)
	for done := false; !done; j++ {
		if j >= len(extras) {
			return extrasRangeError(page, j, len(extras))
		}
		aStart := extras[j]
		output(w.dump, "start=0x%04X ", aStart&DYLD_CACHE_SLIDE4_PAGE_INDEX)
		w.chainV4(info, page, (aStart&DYLD_CACHE_SLIDE4_PAGE_INDEX)*4)
		done = (extras[j] & DYLD_CACHE_SLIDE4_PAGE_EXTRA_END) != 0
	}
	output(w.dump, "\n")
	return nil
}

func (w *slideWalk) chainV4(info CacheSlideInfo4, page slidePage, startOffset uint16) {
	deltaShift := uint64(bits.TrailingZeros64(info.DeltaMask) - 2)
	pageOffset := uint32(startOffset)
	delta := uint32(1)
	for delta != 0 {
		at := int64(page.offset + uint64(pageOffset))
		if _, err := w.reader.ReadAt(w.word[:4], at); err != nil {
			return
		}
		pointer := CacheSlidePointer4(w.f.ByteOrder.Uint32(w.word[:4]))

		delta = uint32(uint64(pointer) & info.DeltaMask >> deltaShift)
		target := info.SlidePointer(uint64(pointer))

		if w.dump {
			fmt.Printf("    [% 5d + %#04x]: %#08x = %#08x, sym: %s\n",
				page.index, pageOffset, pointer, target, w.symbol(target))
		} else {
			w.add(page.offset+uint64(pageOffset), page.address+uint64(pageOffset), target, pointer)
		}
		pageOffset += delta
	}
}

func (w *slideWalk) walkV5(info CacheSlideInfo5, starts []uint16) error {
	output(w.dump, "slide info version = %d\n", info.Version)
	output(w.dump, "page_size          = %#x\n", info.PageSize)
	output(w.dump, "page_starts_count  = %d\n", info.PageStartsCount)
	output(w.dump, "auth_value_add     = %#x\n", info.ValueAdd)

	decode := func(raw uint64) (chainedSlidePointer, uint64) {
		pointer := CacheSlidePointer5(raw)
		if pointer.Authenticated() {
			return pointer, info.ValueAdd + pointer.Value()
		}
		return pointer, info.ValueAdd + pointer.RegularTarget()
	}
	return w.walk64(starts, info.PageSize, DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE, decode)
}

func (f *File) parseSlideInfo(
	uuid mtypes.UUID, mapping *CacheMappingWithSlideInfo, opts slideOptions) ([]Rebase, error) {
	cached, err := f.loadSlideInfo(uuid, mapping, true)
	if err != nil {
		return nil, err
	}
	if cached.header == nil {
		return nil, nil
	}
	w := &slideWalk{slideOptions: opts, f: f, reader: f.r[uuid], mapping: mapping}
	if err := w.walk(cached); err != nil {
		return nil, err
	}
	return w.rebases, nil
}

func (w *slideWalk) walk(cached *cachedSlideInfo) error {
	switch info := cached.header.(type) {
	case CacheSlideInfo:
		return w.walkV1(info, cached)
	case CacheSlideInfo2:
		return w.walkV2(info, cached.starts, cached.extras)
	case CacheSlideInfo3:
		return w.walkV3(info, cached.starts)
	case CacheSlideInfo4:
		return w.walkV4(info, cached.starts, cached.extras)
	case CacheSlideInfo5:
		return w.walkV5(info, cached.starts)
	}
	return nil
}

func (f *File) patchInfoVersion() (uint32, error) {
	if f.IsDyld4 {
		uuid, patchInfoOffset, err := f.GetOffset(f.Headers[f.UUID].PatchInfoAddr)
		if err != nil {
			return 0, fmt.Errorf("failed to get patch info v2 offset: %v", err)
		}

		sr := io.NewSectionReader(f.r[uuid], 0, 1<<63-1)
		sr.Seek(int64(patchInfoOffset), io.SeekStart)

		var pinfo CachePatchInfoV2
		if err := binary.Read(sr, f.ByteOrder, &pinfo); err != nil {
			return 0, fmt.Errorf("failed to read patch info v2: %v", err)
		}

		return pinfo.TableVersion, nil
	}

	return 1, nil
}

// ParsePatchInfo parses dyld patch info
func (f *File) ParsePatchInfo() error {
	var err error
	if f.Headers[f.UUID].PatchInfoAddr > 0 {
		f.PatchInfoVersion, err = f.patchInfoVersion()
		if err != nil {
			return fmt.Errorf("failed to get patch info version: %v", err)
		}
		switch f.PatchInfoVersion {
		case 1:
			if err := f.parsePatchInfoV1(); err != nil {
				return fmt.Errorf("failed to parse patch info v1: %v", err)
			}
		case 2, 3:
			if err := f.parsePatchInfoV2(); err != nil {
				return fmt.Errorf("failed to parse patch info v%d: %v", f.PatchInfoVersion, err)
			}
		case 4:
			if err := f.parsePatchInfoV4(); err != nil {
				return fmt.Errorf("failed to parse patch info v%d: %v", f.PatchInfoVersion, err)
			}
		default:
			return fmt.Errorf("unsupported patch info version: %d", f.PatchInfoVersion)
		}
		return nil
	}
	return fmt.Errorf("cache does NOT contain patch info")
}

// patchNames resolves names in a patch info export-name region, sharing one
// string between every export that refers to the same offset.
type patchNames struct {
	data    []byte
	size    uint64 // declared region size
	fileOff uint64 // region offset in its cache file, for error messages
	readErr error
	cache   map[uint32]string
}

func newPatchNames(r io.ReaderAt, off, size uint64) *patchNames {
	// ReadAll grows with the bytes present, not with the declared size
	data, err := io.ReadAll(io.NewSectionReader(r, int64(off), int64(size)))
	return &patchNames{
		data: data, size: size, fileOff: off, readErr: err, cache: map[uint32]string{},
	}
}

// nameAt returns the NUL-terminated name at off, or "" when off is outside the region.
func (n *patchNames) nameAt(off uint32) (string, error) {
	if uint64(off) >= n.size {
		return "", nil
	}
	if name, ok := n.cache[off]; ok {
		return name, nil
	}
	if uint64(off) < uint64(len(n.data)) {
		if end := bytes.IndexByte(n.data[off:], 0); end >= 0 {
			name := string(n.data[off : int(off)+end])
			n.cache[off] = name
			return name, nil
		}
	}
	if n.readErr != nil {
		return "", n.readErr
	}
	return "", io.EOF
}

func (n *patchNames) exportName(off, rawOff uint32) (string, error) {
	name, err := n.nameAt(off)
	if err != nil {
		at := uint32(n.fileOff) + rawOff
		return "", fmt.Errorf("failed to read patch info export string at %x: %v", at, err)
	}
	return name, nil
}

// patchRange returns table[start:start+count] with its capacity clipped.
func patchRange[T any](table []T, start, count uint32, what string) ([]T, error) {
	if count == 0 {
		return table[:0:0], nil // start is meaningless for an empty range
	}
	end := uint64(start) + uint64(count)
	if end > uint64(len(table)) {
		return nil, fmt.Errorf("%s range [%d, %d) exceeds %d entries", what, start, end, len(table))
	}
	return table[start:end:end], nil
}

func patchEntry[T any](table []T, index uint32, what string) (T, error) {
	entry, err := patchRange(table, index, 1, what)
	if err != nil {
		var zero T
		return zero, err
	}
	return entry[0], nil
}

func (f *File) patchImage(index int) (*CacheImage, error) {
	if index >= len(f.Images) {
		return nil, fmt.Errorf("patch table index %d exceeds %d images", index, len(f.Images))
	}
	return f.Images[index], nil
}

func readPatchTable[T any](
	r io.ReaderAt, order binary.ByteOrder, off, count uint64, what string) ([]T, error) {
	var entry T
	sr := io.NewSectionReader(r, int64(off), 1<<63-1)
	// The count comes from the cache, so check that the file holds it first.
	if err := checkArrayExtent(sr, uint64(binary.Size(entry)), count, "array"); err != nil {
		return nil, fmt.Errorf("failed to read %s array of %d entries: %w", what, count, err)
	}
	table := make([]T, count)
	if err := binary.Read(sr, order, table); err != nil {
		return nil, fmt.Errorf("failed to read %s array: %v", what, err)
	}
	return table, nil
}

// patchTableAt reads a table from whichever cache file maps addr.
func patchTableAt[T any](f *File, addr, count uint64, what string) ([]T, error) {
	uuid, off, err := f.GetOffset(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to get %s array offset: %v", what, err)
	}
	return readPatchTable[T](f.r[uuid], f.ByteOrder, off, count, what)
}

type patchTablesV1 struct {
	images    []CacheImagePatchesV1
	exports   []CachePatchableExportV1
	locations []CachePatchableLocationV1
	names     *patchNames
}

// patchTableV1 reads the table at addr through reader, the file holding the
// patch info header, which every v1 table is read from.
func patchTableV1[T any](
	f *File, reader io.ReaderAt, addr, count uint64, what string) ([]T, error) {
	_, off, err := f.GetOffset(addr)
	if err != nil {
		return nil, fmt.Errorf("failed to get %s array offset: %v", what, err)
	}
	return readPatchTable[T](reader, f.ByteOrder, off, count, what)
}

func (f *File) loadPatchTablesV1() (*patchTablesV1, error) {
	// Read dyld patch_info entries.
	uuid, patchInfoOffset, err := f.GetOffset(f.Headers[f.UUID].PatchInfoAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to get patch info v1 offset: %v", err)
	}
	reader := f.r[uuid]
	sr := io.NewSectionReader(reader, int64(patchInfoOffset), 1<<63-1)
	var info CachePatchInfoV1
	if err := binary.Read(sr, f.ByteOrder, &info); err != nil {
		return nil, fmt.Errorf("failed to read patch info v1: %v", err)
	}

	var t patchTablesV1
	t.images, err = patchTableV1[CacheImagePatchesV1](
		f, reader, info.PatchTableArrayAddr, info.PatchTableArrayCount, "patch table v1")
	if err != nil {
		return nil, err
	}
	namesUUID, namesOff, err := f.GetOffset(info.PatchExportNamesAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to get patch export v1 names offset: %v", err)
	}
	t.exports, err = patchTableV1[CachePatchableExportV1](
		f, reader, info.PatchExportArrayAddr, info.PatchExportArrayCount, "patch export v1")
	if err != nil {
		return nil, err
	}
	t.locations, err = patchTableV1[CachePatchableLocationV1](
		f, reader, info.PatchLocationArrayAddr, info.PatchLocationArrayCount, "patch location v1")
	if err != nil {
		return nil, err
	}
	t.names = newPatchNames(f.r[namesUUID], namesOff, info.PatchExportNamesSize)
	return &t, nil
}

func (f *File) parsePatchInfoV1() error {
	t, err := f.loadPatchTablesV1()
	if err != nil {
		return err
	}
	// Add patchabled export info to images
	for i, iPatch := range t.images {
		if iPatch.PatchExportsCount == 0 {
			continue
		}
		if err := f.addPatchExportsV1(t, i, iPatch); err != nil {
			return err
		}
	}
	return nil
}

func (f *File) addPatchExportsV1(t *patchTablesV1, index int, patch CacheImagePatchesV1) error {
	image, err := f.patchImage(index)
	if err != nil {
		return err
	}
	exports, err := patchRange(
		t.exports, patch.PatchExportsStartIndex, patch.PatchExportsCount, "patch export")
	if err != nil {
		return err
	}
	image.PatchableExports = slices.Grow(image.PatchableExports, len(exports))
	for _, export := range exports {
		name, err := t.names.exportName(export.ExportNameOffset, export.ExportNameOffset)
		if err != nil {
			return err
		}
		locations, err := patchRange(
			t.locations, export.PatchLocationsStartIndex, export.PatchLocationsCount,
			"patch location")
		if err != nil {
			return err
		}
		image.PatchableExports = append(image.PatchableExports, PatchableExport{
			Name:           name,
			OffsetOfImpl:   export.CacheOffsetOfImpl,
			PatchLocations: locations,
		})
	}
	return nil
}

// patchTables holds the tables shared by patch info versions 2 through 4; L and
// G are the version's patch location and GOT patch location types.
type patchTables[L, G any] struct {
	info          CachePatchInfoV3
	images        []CacheImagePatchesV2
	imageExports  []CacheImageExportV2
	clients       []CacheImageClientsV2
	clientExports []CachePatchableExportV2
	locations     []L
	names         *patchNames

	gotClients   []CacheImageGotClientsV3
	gotExports   []CachePatchableExportV3
	gotLocations []G
}

func loadPatchTables[L, G any](f *File) (*patchTables[L, G], error) {
	uuid, off, err := f.GetOffset(f.Headers[f.UUID].PatchInfoAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to get patch info offset: %v", err)
	}
	t := &patchTables[L, G]{}
	sr := io.NewSectionReader(f.r[uuid], int64(off), 1<<63-1)
	if err := binary.Read(sr, f.ByteOrder, &t.info); err != nil {
		return nil, fmt.Errorf("failed to read patch info: %v", err)
	}
	if err := t.readClientTables(f); err != nil {
		return nil, err
	}
	namesUUID, namesOff, err := f.GetOffset(t.info.ExportNamesAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to get patch export names offset: %v", err)
	}
	t.names = newPatchNames(f.r[namesUUID], namesOff, t.info.ExportNamesSize)
	return t, nil
}

func (t *patchTables[L, G]) readClientTables(f *File) (err error) {
	info := &t.info
	t.images, err = patchTableAt[CacheImagePatchesV2](
		f, info.TableArrayAddr, info.TableArrayCount, "patch table")
	if err != nil {
		return err
	}
	t.imageExports, err = patchTableAt[CacheImageExportV2](
		f, info.ImageExportsArrayAddr, info.ImageExportsArrayCount,
		"patch image exports")
	if err != nil {
		return err
	}
	t.clients, err = patchTableAt[CacheImageClientsV2](
		f, info.ClientsArrayAddr, info.ClientsArrayCount, "patch clients")
	if err != nil {
		return err
	}
	t.clientExports, err = patchTableAt[CachePatchableExportV2](
		f, info.ClientExportsArrayAddr, info.ClientExportsArrayCount,
		"patch client exports")
	if err != nil {
		return err
	}
	t.locations, err = patchTableAt[L](
		f, info.LocationArrayAddr, info.LocationArrayCount, "patch location")
	return err
}

func (t *patchTables[L, G]) readGotTables(f *File) (err error) {
	info := &t.info
	t.gotClients, err = patchTableAt[CacheImageGotClientsV3](
		f, info.GotClientsArrayAddr, info.GotClientsArrayCount, "patch GOT clients")
	if err != nil {
		return err
	}
	t.gotExports, err = patchTableAt[CachePatchableExportV3](
		f, info.GotClientExportsArrayAddr, info.GotClientExportsArrayCount,
		"patch GOT client exports")
	if err != nil {
		return err
	}
	t.gotLocations, err = patchTableAt[G](
		f, info.GotLocationArrayAddr, info.GotLocationArrayCount, "patch GOT location")
	return err
}

// export resolves the image export that a client or GOT export refers to.
func (t *patchTables[L, G]) export(index uint32) (CacheImageExportV2, string, error) {
	export, err := patchEntry(t.imageExports, index, "patch image export")
	if err != nil {
		return export, "", err
	}
	name, err := t.names.exportName(export.GetExportNameOffset(), export.ExportNameOffset)
	return export, name, err
}

// addClientExports appends the exports each client of each image patches.
func (t *patchTables[L, G]) addClientExports(
	f *File, setLocations func(*PatchableExport, []L)) error {
	for i, patch := range t.images {
		clients, err := patchRange(
			t.clients, patch.ClientsStartIndex, patch.ClientsCount, "patch client")
		if err != nil {
			return err
		}
		total, err := t.countClientExports(clients)
		if err != nil {
			return err
		}
		if total == 0 {
			continue
		}
		image, err := f.patchImage(i)
		if err != nil {
			return err
		}
		image.PatchableExports = slices.Grow(image.PatchableExports, total)
		for _, client := range clients {
			if err := t.addClient(image, client, setLocations); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *patchTables[L, G]) exportsOf(
	client CacheImageClientsV2) ([]CachePatchableExportV2, error) {
	return patchRange(
		t.clientExports, client.PatchExportsStartIndex, client.PatchExportsCount,
		"patch client export")
}

// countClientExports returns how many exports the clients patch between them.
func (t *patchTables[L, G]) countClientExports(clients []CacheImageClientsV2) (int, error) {
	total := 0
	for _, client := range clients {
		exports, err := t.exportsOf(client)
		if err != nil {
			return 0, err
		}
		total += len(exports)
	}
	return total, nil
}

func (t *patchTables[L, G]) addClient(
	image *CacheImage, client CacheImageClientsV2, setLocations func(*PatchableExport, []L)) error {
	exports, err := t.exportsOf(client)
	if err != nil {
		return err
	}
	for _, clientExport := range exports {
		export, name, err := t.export(clientExport.ImageExportIndex)
		if err != nil {
			return err
		}
		locations, err := patchRange(t.locations,
			clientExport.PatchLocationsStartIndex, clientExport.PatchLocationsCount,
			"patch location")
		if err != nil {
			return err
		}
		patchable := PatchableExport{
			Name:         name,
			Kind:         export.GetPatchKind().String(),
			ClientIndex:  client.ClientDylibIndex,
			OffsetOfImpl: export.DylibOffsetOfImpl,
		}
		setLocations(&patchable, locations)
		image.PatchableExports = append(image.PatchableExports, patchable)
	}
	return nil
}

// addGotExports appends the exports each image reaches through a GOT.
func (t *patchTables[L, G]) addGotExports(
	f *File, setLocations func(*PatchableGotExport, CachePatchableExportV3, []G)) error {
	for i, client := range t.gotClients {
		exports, err := patchRange(
			t.gotExports, client.PatchExportsStartIndex, client.PatchExportsCount,
			"patch GOT export")
		if err != nil {
			return err
		}
		if len(exports) == 0 {
			continue
		}
		image, err := f.patchImage(i)
		if err != nil {
			return err
		}
		image.PatchableGOTs = slices.Grow(image.PatchableGOTs, len(exports))
		for _, gotExport := range exports {
			export, name, err := t.export(gotExport.ImageExportIndex)
			if err != nil {
				return err
			}
			locations, err := patchRange(t.gotLocations,
				gotExport.PatchLocationsStartIndex, gotExport.PatchLocationsCount,
				"patch GOT location")
			if err != nil {
				return err
			}
			patchable := PatchableGotExport{
				Name:         name,
				Kind:         export.GetPatchKind().String(),
				OffsetOfImpl: export.DylibOffsetOfImpl,
			}
			setLocations(&patchable, gotExport, locations)
			image.PatchableGOTs = append(image.PatchableGOTs, patchable)
		}
	}
	return nil
}

func (f *File) parsePatchInfoV2() error {
	t, err := loadPatchTables[CachePatchableLocationV2, CachePatchableLocationV3](f)
	if err != nil {
		return err
	}
	if err := t.addClientExports(f, func(e *PatchableExport, l []CachePatchableLocationV2) {
		e.PatchLocationsV2 = l
	}); err != nil {
		return err
	}
	if f.PatchInfoVersion != 3 {
		return nil
	}
	if err := t.readGotTables(f); err != nil {
		return err
	}
	return t.addGotExports(f,
		func(e *PatchableGotExport, _ CachePatchableExportV3, l []CachePatchableLocationV3) {
			e.GotLocationsV3 = l
		})
}

func (f *File) parsePatchInfoV4() error {
	t, err := loadPatchTables[CachePatchableLocationV4, CachePatchableLocationV4Got](f)
	if err != nil {
		return err
	}
	if err := t.addClientExports(f, func(e *PatchableExport, l []CachePatchableLocationV4) {
		e.PatchLocationsV4 = l
	}); err != nil {
		return err
	}
	if err := t.readGotTables(f); err != nil {
		return err
	}
	return t.addGotExports(f,
		func(e *PatchableGotExport, got CachePatchableExportV3, l []CachePatchableLocationV4Got) {
			e.ImageIndex = got.ImageExportIndex
			e.GotLocationsV4 = l
		})
}

// Image returns the Image with the given name, or nil if no such image exists.
func (f *File) Image(name string) (*CacheImage, error) {
	// fast path
	if idx, err := f.GetDylibIndex(name); err == nil {
		if idx >= uint64(len(f.Images)) {
			return nil, fmt.Errorf("dylibs trie index %d for %q exceeds image count %d", idx, name, len(f.Images))
		}
		return f.Images[idx], nil
	}
	// slow path
	var matches []*CacheImage
	for _, i := range f.Images {
		if strings.EqualFold(strings.ToLower(i.Name), strings.ToLower(name)) {
			matches = append(matches, i)
		} else if strings.EqualFold(strings.ToLower(filepath.Base(i.Name)), strings.ToLower(name)) {
			matches = append(matches, i)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	} else if len(matches) > 1 {
		var names []string
		for _, m := range matches {
			names = append(names, m.Name)
		}
		sort.Strings(names)
		ambiguity := fmt.Errorf("multiple images found for %q; supply a full image path:\n\t- %s", name, strings.Join(names, "\n\t- "))
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			return nil, ambiguity
		}
		var choice string
		prompt := &survey.Select{
			Message: "Multiple images found for " + name + ", please select one:",
			Options: names,
		}
		if err := survey.AskOne(prompt, &choice); err != nil {
			return nil, fmt.Errorf("%w\nselection failed: %w", ambiguity, err)
		}
		for _, image := range matches {
			if image.Name == choice {
				return image, nil
			}
		}
		return nil, ambiguity
	}
	return nil, &ImageNotFoundError{Name: name}
}

// searchWindowSize is how much of a cache file one search step covers. It sizes the
// buffer for readers that are not mapped; it does not limit the file or the matches.
const searchWindowSize = 2 << 20

// Search finds the C strings that contain search in every cache file.
//
// Args:
//
//	search: the bytes to look for. It must not be empty.
//
// Returns:
//
//	For each cache file UUID with a match, the sorted, unique file offsets at which
//	the matching strings start.
func (f *File) Search(search []byte) (map[mtypes.UUID][]uint64, error) {
	found, err := f.SearchMany([][]byte{search})
	if err != nil {
		return nil, err
	}
	matches := make(map[mtypes.UUID][]uint64, len(found))
	for uuid, offsets := range found {
		if len(offsets[0]) > 0 {
			matches[uuid] = offsets[0]
		}
	}
	return matches, nil
}

// SearchMany is Search for several strings, passing over each cache file once.
//
// Args:
//
//	searches: the byte strings to look for. None may be empty.
//
// Returns:
//
//	For each cache file UUID, one offset list per entry of searches, in the same order.
func (f *File) SearchMany(searches [][]byte) (map[mtypes.UUID][][]uint64, error) {
	for _, search := range searches {
		if len(search) == 0 {
			return nil, errors.New("search string cannot be empty")
		}
	}
	uuids := slices.Collect(maps.Keys(f.r))
	results := make([][][]uint64, len(uuids))
	var group errgroup.Group
	group.SetLimit(runtime.GOMAXPROCS(0))
	for i, uuid := range uuids {
		group.Go(func() error {
			offsets, err := searchCacheFile(f.r[uuid], searches)
			if err != nil {
				return fmt.Errorf("failed to search cache file %s: %w", uuid, err)
			}
			results[i] = offsets
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}
	found := make(map[mtypes.UUID][][]uint64, len(uuids))
	for i, uuid := range uuids {
		found[uuid] = results[i]
	}
	return found, nil
}

// cstringSearch collects the starts of the C strings that contain needle.
type cstringSearch struct {
	needle  []byte
	start   uint64 // start of the C string at scanned
	scanned uint64 // offset up to which terminators have been looked for
	offsets []uint64
}

// scan records the matches that begin in the first own bytes of win, which is at
// offset base. The rest of win completes matches that cross into the next window.
func (s *cstringSearch) scan(base uint64, win []byte, own int) {
	hay := win[:min(len(win), own+len(s.needle)-1)]
	for pos := 0; ; {
		i := bytes.Index(hay[pos:], s.needle)
		if i < 0 {
			break
		}
		s.skipTo(base, win, pos+i)
		if n := len(s.offsets); n == 0 || s.offsets[n-1] != s.start {
			s.offsets = append(s.offsets, s.start)
		}
		pos += i + 1
	}
	s.skipTo(base, win, min(own, len(win)))
}

// skipTo moves start past the last terminator before win[to].
func (s *cstringSearch) skipTo(base uint64, win []byte, to int) {
	from := int(s.scanned - base)
	if to <= from {
		return
	}
	if i := bytes.LastIndexByte(win[from:to], 0); i >= 0 {
		s.start = base + uint64(from+i+1)
	}
	s.scanned = base + uint64(to)
}

// searchWindows returns a function that reads up to size bytes of r at an offset.
// A mapped cache file is sliced in place; other readers share one buffer.
func searchWindows(r io.ReaderAt, size int) func(off int) ([]byte, error) {
	if data, ok := mappedBytes(r); ok {
		return func(off int) ([]byte, error) {
			return data[off:min(off+size, len(data))], nil
		}
	}
	buf := make([]byte, size)
	return func(off int) ([]byte, error) {
		n, err := r.ReadAt(buf, int64(off))
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return buf[:n], err
	}
}

func searchCacheFile(r io.ReaderAt, searches [][]byte) ([][]uint64, error) {
	states := make([]cstringSearch, len(searches))
	longest := 1
	for i, search := range searches {
		states[i].needle = search
		longest = max(longest, len(search))
	}
	step := max(searchWindowSize, longest)
	// A window runs at least one byte past its step, even for a one byte search,
	// so a read of step bytes or fewer means the file has no more.
	window := searchWindows(r, step+longest)
	for base := 0; ; base += step {
		win, err := window(base)
		if err != nil {
			return nil, err
		}
		for i := range states {
			states[i].scan(uint64(base), win, step)
		}
		if len(win) <= step {
			break
		}
	}
	offsets := make([][]uint64, len(states))
	for i := range states {
		offsets[i] = states[i].offsets
	}
	return offsets, nil
}

// GetImageContainingTextAddr returns a dylib whose __TEXT segment contains a given virtual address.
// Uses binary search on the sorted image index for O(log N) performance.
// NOTE: this can be faster than GetImageContainingVMAddr as it avoids parsing the MachO
func (f *File) GetImageContainingTextAddr(addr uint64) (*CacheImage, error) {
	n := len(f.sortedImages)
	if n == 0 {
		return nil, fmt.Errorf("address %#x not in any dylib __TEXT", addr)
	}
	// Binary search: find the last image whose LoadAddress <= addr
	idx := sort.Search(n, func(i int) bool {
		return f.sortedImages[i].LoadAddress > addr
	}) - 1
	if idx >= 0 {
		img := f.sortedImages[idx]
		if addr < img.LoadAddress+uint64(img.TextSegmentSize) {
			return img, nil
		}
	}
	return nil, fmt.Errorf("address %#x not in any dylib __TEXT", addr)
}

// GetImageContainingVMAddr returns a dylib whose segment contains a given virtual address
func (f *File) GetImageContainingVMAddr(address uint64) (*CacheImage, error) {
	f.imageSegmentsMu.Lock()
	defer f.imageSegmentsMu.Unlock()
	if f.imageSegmentsClosed {
		return nil, os.ErrClosed
	}
	idx := sort.Search(len(f.imageSegments), func(i int) bool {
		return f.imageSegments[i].start > address
	}) - 1
	var image *CacheImage
	order := len(f.Images)
	for ; idx >= 0 && f.imageSegments[idx].maxEnd > address; idx-- {
		r := &f.imageSegments[idx]
		if address < r.end && r.order < order {
			image, order = r.image, r.order
		}
	}
	if image != nil {
		return image, nil
	}
	if f.imageSegmentsErr != nil {
		return nil, f.imageSegmentsErr
	}
	// Only scan the unseen prefix needed by this lookup. Sort once after the
	// batch, including on parse failure, so subsequent hits need no allocation.
	if f.imageSegmentsNext < len(f.Images) {
		defer f.sortImageSegmentIndex()
	}
	for f.imageSegmentsNext < len(f.Images) {
		order := f.imageSegmentsNext
		img := f.Images[order]
		m, err := img.GetPartialMacho()
		if err != nil {
			// The old scan could still find an address in an earlier image.
			// Keep that prefix and return this error only when it misses.
			f.imageSegmentsErr = err
			return nil, err
		}
		contains := false
		for _, seg := range m.Segments() {
			end := seg.Addr + seg.Memsz
			// Empty and wrapping ranges cannot match FindSegmentForVMAddr.
			if end > seg.Addr {
				contains = contains || (address >= seg.Addr && address < end)
				f.imageSegments = append(f.imageSegments, imageSegmentRange{
					start: seg.Addr, end: end, image: img, order: order,
				})
			}
		}
		// GetPartialMacho caches m on the image. Match the old scan's Close
		// calls without retaining Mach-O files or accumulating deferred closes.
		m.Close()
		f.imageSegmentsNext++
		if contains {
			return img, nil
		}
	}
	return nil, fmt.Errorf("address %#x not in any dylib", address)
}

func (f *File) sortImageSegmentIndex() {
	sort.Slice(f.imageSegments, func(i, j int) bool {
		return f.imageSegments[i].start < f.imageSegments[j].start
	})
	var maxEnd uint64
	for i := range f.imageSegments {
		maxEnd = max(maxEnd, f.imageSegments[i].end)
		f.imageSegments[i].maxEnd = maxEnd
	}
}

// HasImagePath returns the index of a given image path
func (f *File) HasImagePath(path string) (int, error) {
	var imageIndex uint64
	if f.Headers[f.UUID].MappingOffset >= 0x118 {
		dylibTrie, err := f.dylibsTrie()
		if err != nil {
			return -1, fmt.Errorf("failed to read dylibs trie: %w", err)
		}
		imageNode, err := trie.WalkTrie(bytes.NewReader(dylibTrie), path)
		if err != nil {
			return -1, err
		}
		imageIndex, _, err = trie.ReadUleb128FromBuffer(bytes.NewBuffer(dylibTrie[imageNode:]))
		if err != nil {
			return -1, err
		}
	} else {
		img, err := f.Image(path)
		if err != nil {
			return -1, err
		}
		imageIndex = uint64(img.Index)
	}

	if imageIndex > uint64(^uint(0)>>1) {
		return -1, fmt.Errorf("dylibs trie index %d for %q overflows int", imageIndex, path)
	}
	return int(imageIndex), nil
}

// cachedStrtab is a range of a cache file that isn't mmap'd, held in memory
// because it contains the LC_SYMTAB string pool the file's dylibs share.
type cachedStrtab struct {
	off int64
	buf []byte
}

// maxStrtabUnionGrowth allows nearby tables to share a buffer without copying
// arbitrarily large gaps between distant LC_SYMTAB ranges into memory.
const maxStrtabUnionGrowth = 64 << 20

// stringTableLookup implements go-macho's FileConfig.StringTableLookup for an
// image whose __LINKEDIT lives in cache file uuid: it returns a function that
// yields the NUL-terminated name at an offset into the shared LC_SYMTAB string
// pool. The pool's bytes never leave this package; go-macho only ever receives
// copied strings.
func (f *File) stringTableLookup(uuid mtypes.UUID, off int64, size uint64) (func(uint64) string, error) {
	tab, err := f.sharedStringTable(uuid, off, size)
	if err != nil {
		return nil, err
	}
	return func(o uint64) string {
		// go-macho checks o < size before calling; guard anyway so a bad
		// offset yields an empty name rather than a panic.
		if o >= uint64(len(tab)) {
			return ""
		}
		b := tab[o:]
		if n := bytes.IndexByte(b, 0); n >= 0 {
			b = b[:n]
		}
		return string(b)
	}, nil
}

// sharedStringTable returns the bytes [off, off+size) of cache file uuid, the
// LC_SYMTAB string table of an image whose __LINKEDIT lives there. Every dylib
// in a cache points its symtab at the same shared pool, so rather than copying
// it per image, the pool is sliced out of the mmap'd cache file or, where the
// file isn't mmap'd, read from disk once per cache file.
func (f *File) sharedStringTable(uuid mtypes.UUID, off int64, size uint64) ([]byte, error) {
	if size == 0 {
		return []byte{}, nil
	}
	r, ok := f.r[uuid]
	if !ok {
		return nil, fmt.Errorf("no cache file with UUID %s", uuid)
	}
	end := off + int64(size)
	if off < 0 {
		return nil, fmt.Errorf("string table offset %#x is negative", off)
	}

	// mmap'd cache file: hand back the mapping itself. Nothing is copied onto
	// the heap and nothing needs releasing; the slice stays inside this package
	// (see stringTableLookup).
	if data, ok := mappedBytes(r); ok {
		if end > int64(len(data)) {
			return nil, fmt.Errorf("string table %#x-%#x extends past the end of the cache file", off, end)
		}
		return data[off:end:end], nil
	}

	f.strtabMu.Lock()
	defer f.strtabMu.Unlock()
	c, cached := f.strtabs[uuid]
	if cached && off >= c.off && end <= c.off+int64(len(c.buf)) {
		return c.buf[off-c.off : end-c.off : end-c.off], nil
	}
	// Union nearby ranges so tables that differ slightly can share a buffer.
	// For distant ranges, replace the cache with only the requested table.
	readOff, readEnd := off, end
	if cached {
		if c.off < readOff {
			readOff = c.off
		}
		if cend := c.off + int64(len(c.buf)); cend > readEnd {
			readEnd = cend
		}
		// Subtract the larger range rather than adding the allowance to it,
		// avoiding overflow in the allocation bound.
		if uint64(readEnd-readOff)-max(size, uint64(len(c.buf))) > maxStrtabUnionGrowth {
			readOff, readEnd = off, end
		}
	}
	// Probe the range's last byte before allocating, so a corrupt LC_SYMTAB
	// can't make us allocate up to 4 GiB for a range the file doesn't contain.
	// This bounds against the reader itself, so it holds for any File, not
	// just one built by Open.
	var last [1]byte
	if n, err := r.ReadAt(last[:], readEnd-1); n != 1 {
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("failed to read string table end at %#x: %w", readEnd-1, err)
		}
		return nil, fmt.Errorf("string table %#x-%#x extends past the end of the cache file", off, end)
	}
	buf := make([]byte, readEnd-readOff)
	if n, err := r.ReadAt(buf, readOff); err != nil && !(errors.Is(err, io.EOF) && n == len(buf)) {
		return nil, fmt.Errorf("failed to read string table at %#x: %w", readOff, err)
	}
	if f.strtabs == nil {
		f.strtabs = make(map[mtypes.UUID]cachedStrtab)
	}
	f.strtabs[uuid] = cachedStrtab{off: readOff, buf: buf}
	return buf[off-readOff : end-readOff : end-readOff], nil
}
