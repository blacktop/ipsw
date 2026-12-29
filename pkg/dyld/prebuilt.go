package dyld

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unsafe"

	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
)

func (f *File) SupportsProgramTrie() bool {
	if f.Headers[f.UUID].MappingOffset < uint32(unsafe.Offsetof(f.Headers[f.UUID].ProgramTrieSize)) {
		return false
	}
	if f.Headers[f.UUID].ProgramTrieAddr == 0 {
		return false
	}
	return true
}

func (f *File) ForEachLaunchLoaderSet(handler func(execPath string, pset *PrebuiltLoaderSet)) error {
	if !f.SupportsProgramTrie() {
		return ErrProgramTrieNotSupported
	}

	uuid, off, err := f.GetOffset(f.Headers[f.UUID].ProgramTrieAddr)
	if err != nil {
		return err
	}

	dat, err := f.ReadBytesForUUID(uuid, int64(off), uint64(f.Headers[f.UUID].ProgramTrieSize))
	if err != nil {
		return err
	}

	r := bytes.NewReader(dat)

	nodes, err := trie.ParseTrie(r)
	if err != nil {
		return err
	}

	for _, node := range nodes {
		r.Seek(int64(node.Offset), io.SeekStart)

		pblsOff, err := trie.ReadUleb128(r)
		if err != nil {
			return err
		}

		uuid, psetOffset, err := f.GetOffset(f.Headers[f.UUID].ProgramsPblSetPoolAddr + uint64(pblsOff))
		if err != nil {
			return err
		}

		pset, err := f.parsePrebuiltLoaderSet(io.NewSectionReader(f.r[uuid], int64(psetOffset), 1<<63-1))
		if err != nil {
			return err
		}

		handler(string(node.Data), pset)
	}

	return nil
}

func (f *File) ForEachLaunchLoaderSetPath(handler func(execPath string)) error {
	if !f.SupportsProgramTrie() {
		return ErrProgramTrieNotSupported
	}

	uuid, off, err := f.GetOffset(f.Headers[f.UUID].ProgramTrieAddr)
	if err != nil {
		return err
	}

	dat, err := f.ReadBytesForUUID(uuid, int64(off), uint64(f.Headers[f.UUID].ProgramTrieSize))
	if err != nil {
		return err
	}

	r := bytes.NewReader(dat)

	nodes, err := trie.ParseTrie(r)
	if err != nil {
		return err
	}

	for _, node := range nodes {
		handler(string(node.Data))
	}

	return nil
}

// GetLaunchLoaderSet returns the PrebuiltLoaderSet for the given executable app path.
func (f *File) GetLaunchLoaderSet(executablePath string) (*PrebuiltLoaderSet, error) {
	if !f.SupportsProgramTrie() {
		return nil, ErrProgramTrieNotSupported
	}
	if !f.SupportsDylibPrebuiltLoader() {
		return nil, ErrPrebuiltLoaderSetNotSupported
	}

	var psetOffset uint64

	uuid, off, err := f.GetOffset(f.Headers[f.UUID].ProgramTrieAddr)
	if err != nil {
		return nil, err
	}

	dat, err := f.ReadBytesForUUID(uuid, int64(off), uint64(f.Headers[f.UUID].ProgramTrieSize))
	if err != nil {
		return nil, err
	}

	r := bytes.NewReader(dat)

	if _, err = trie.WalkTrie(r, executablePath); err != nil {
		return nil, fmt.Errorf("could not find executable %s in the ProgramTrie: %w", executablePath, err)
	}

	poolOffset, err := trie.ReadUleb128(r)
	if err != nil {
		return nil, err
	}

	uuid, psetOffset, err = f.GetOffset(f.Headers[f.UUID].ProgramsPblSetPoolAddr + uint64(poolOffset))
	if err != nil {
		return nil, err
	}

	return f.parsePrebuiltLoaderSet(io.NewSectionReader(f.r[uuid], int64(psetOffset), 1<<63-1))
}

func (f *File) SupportsDylibPrebuiltLoader() bool {
	if f.Headers[f.UUID].MappingOffset < uint32(unsafe.Offsetof(f.Headers[f.UUID].ProgramTrieSize)) {
		return false
	}
	if f.Headers[f.UUID].MappingOffset < uint32(unsafe.Offsetof(f.Headers[f.UUID].DylibsPblSetAddr)) {
		return false
	}
	// FIXME: REMOVE once I have added iOS 18.x support
	// if f.Headers[f.UUID].MappingOffset > uint32(unsafe.Offsetof(f.Headers[f.UUID].TPROMappingOffset)) {
	// 	return false
	// }
	if f.Headers[f.UUID].DylibsPblSetAddr == 0 {
		return false
	}
	return true
}

// GetDylibPrebuiltLoader returns the PrebuiltLoader for the given in-cache dylib path.
func (f *File) GetDylibPrebuiltLoader(executablePath string) (*PrebuiltLoader, error) {
	if !f.SupportsDylibPrebuiltLoader() {
		return nil, ErrPrebuiltLoaderSetNotSupported
	}
	uuid, off, err := f.GetOffset(f.Headers[f.UUID].DylibsPblSetAddr)
	if err != nil {
		return nil, err
	}
	r, ok := f.r[uuid]
	if !ok || off > 1<<63-1 {
		return nil, fmt.Errorf("invalid prebuilt loader set location in cache %s at %#x", uuid, off)
	}
	sr := io.NewSectionReader(r, int64(off), 1<<63-1)
	pset, err := readPrebuiltLoaderSetHeader(sr)
	if err != nil {
		return nil, err
	}
	imgIdx, err := f.HasImagePath(executablePath)
	if err != nil {
		return nil, err
	}
	if imgIdx < 0 || uint64(imgIdx) >= uint64(pset.LoadersArrayCount) {
		return nil, fmt.Errorf("dylibs trie index %d for %q exceeds loader count %d", imgIdx, executablePath, pset.LoadersArrayCount)
	}

	// Only the selected offset is needed; never allocate the cache-wide array.
	var entry [4]byte
	if n, err := sr.ReadAt(entry[:], int64(pset.LoadersArrayOffset)+int64(imgIdx)*4); n != len(entry) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("failed to read prebuilt loader offset: %w", err)
	}
	loaderOffset := binary.LittleEndian.Uint32(entry[:])
	if loaderOffset >= pset.Length {
		return nil, fmt.Errorf("prebuilt loader offset %#x exceeds set size %#x", loaderOffset, pset.Length)
	}
	return f.parsePrebuiltLoader(io.NewSectionReader(sr, int64(loaderOffset), 1<<63-1))
}

// readPrebuiltLoaderSetHeader bounds the offset array before callers allocate
// or index it. Probe the declared end because section readers may be unbounded.
func readPrebuiltLoaderSetHeader(sr *io.SectionReader) (prebuiltLoaderSetHeader, error) {
	var header prebuiltLoaderSetHeader
	if err := binary.Read(sr, binary.LittleEndian, &header); err != nil {
		return header, err
	}
	if header.Magic != PrebuiltLoaderSetMagic {
		return header, fmt.Errorf("invalid magic for PrebuiltLoaderSet: expected %x got %x", PrebuiltLoaderSetMagic, header.Magic)
	}
	if header.Length < uint32(binary.Size(header)) || int64(header.Length) > sr.Size() {
		return header, fmt.Errorf("invalid prebuilt loader set size %#x", header.Length)
	}
	arrayBytes := uint64(header.LoadersArrayCount) * 4
	if header.LoadersArrayOffset > header.Length || arrayBytes > uint64(header.Length-header.LoadersArrayOffset) || arrayBytes > uint64(^uint(0)>>1) {
		return header, fmt.Errorf("prebuilt loader array offset %#x count %d exceeds set size %#x", header.LoadersArrayOffset, header.LoadersArrayCount, header.Length)
	}
	var last [1]byte
	if n, err := sr.ReadAt(last[:], int64(header.Length)-1); n != len(last) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return header, fmt.Errorf("failed to read prebuilt loader set end: %w", err)
	}
	return header, nil
}

// checkPrebuiltArray validates the on-disk extent at the reader's current
// position before allocating. Nested payloads may lie beyond the set Length;
// only the reader used for the actual array read determines their extent.
func checkPrebuiltArray(sr *io.SectionReader, elementSize, count uint64, field string) error {
	return checkArrayExtent(sr, elementSize, count, "prebuilt "+field)
}

// checkArrayExtent reads the last byte of count elements at the reader's
// current position, so that a bad count fails before anything is allocated.
func checkArrayExtent(sr *io.SectionReader, elementSize, count uint64, what string) error {
	if count == 0 {
		return nil
	}
	maxBytes := uint64(^uint(0) >> 1)
	if elementSize == 0 || count > maxBytes/elementSize {
		return fmt.Errorf("%s byte length overflows: count %d, element size %d",
			what, count, elementSize)
	}
	length := count * elementSize
	offset, err := sr.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("%s position: %w", what, err)
	}
	if offset < 0 || uint64(offset) > uint64(1<<63-1)-(length-1) {
		return fmt.Errorf("%s final offset overflows", what)
	}
	var last [1]byte
	if n, err := sr.ReadAt(last[:], offset+int64(length-1)); n != len(last) {
		return fmt.Errorf("%s final byte: %w", what, cmp.Or(err, io.ErrUnexpectedEOF))
	}
	return nil
}

func (f *File) parsePrebuiltLoaderSet(sr *io.SectionReader) (*PrebuiltLoaderSet, error) {
	header, err := readPrebuiltLoaderSetHeader(sr)
	if err != nil {
		if header.Magic == PrebuiltLoaderSetMagic {
			sr.Seek(int64(header.LoadersArrayOffset), io.SeekStart)
			if arrayErr := checkPrebuiltArray(sr, 4, uint64(header.LoadersArrayCount), "LoadersArrayCount"); arrayErr != nil {
				return nil, fmt.Errorf("%w: %v", arrayErr, err)
			}
		}
		return nil, err
	}
	pset := PrebuiltLoaderSet{prebuiltLoaderSetHeader: header}

	sr.Seek(int64(pset.LoadersArrayOffset), io.SeekStart)

	if err := checkPrebuiltArray(sr, 4, uint64(pset.LoadersArrayCount), "LoadersArrayCount"); err != nil {
		return nil, err
	}
	loaderOffsets := make([]uint32, pset.LoadersArrayCount)
	if err := binary.Read(sr, binary.LittleEndian, loaderOffsets); err != nil {
		return nil, err
	}

	for _, loaderOffset := range loaderOffsets {
		if loaderOffset >= pset.Length {
			return nil, fmt.Errorf("prebuilt loader offset %#x exceeds set size %#x", loaderOffset, pset.Length)
		}
		pbl, err := f.parsePrebuiltLoader(io.NewSectionReader(sr, int64(loaderOffset), 1<<63-1))
		if err != nil {
			return nil, err
		}
		pset.Loaders = append(pset.Loaders, *pbl)
	}

	if pset.CachePatchCount > 0 { // FIXME: this is in "/usr/bin/abmlite" but the values don't make sense (dyld_closure_util gets the same values)
		sr.Seek(int64(pset.CachePatchOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, uint64(binary.Size(CachePatch{})), uint64(pset.CachePatchCount), "CachePatchCount"); err != nil {
			return nil, err
		}
		pset.Patches = make([]CachePatch, pset.CachePatchCount)
		if err := binary.Read(sr, binary.LittleEndian, &pset.Patches); err != nil {
			return nil, err
		}
	}
	if pset.DyldCacheUuidOffset > 0 {
		sr.Seek(int64(pset.DyldCacheUuidOffset), io.SeekStart)
		var dcUUID types.UUID
		if err := binary.Read(sr, binary.LittleEndian, &dcUUID); err != nil {
			return nil, err
		}
	}
	if pset.MustBeMissingPathsCount > 0 {
		sr.Seek(int64(pset.MustBeMissingPathsOffset), io.SeekStart)
		// Each missing path occupies at least its terminating NUL byte.
		if err := checkPrebuiltArray(sr, 1, uint64(pset.MustBeMissingPathsCount), "MustBeMissingPathsCount"); err != nil {
			return nil, err
		}
		br := bufio.NewReader(sr)
		for range int(pset.MustBeMissingPathsCount) {
			s, err := br.ReadString('\x00')
			if err != nil {
				return nil, err
			}
			pset.MustBeMissingPaths = append(pset.MustBeMissingPaths, strings.TrimSuffix(s, "\x00"))
		}
	}
	if len(pset.Loaders) == 0 && (pset.ObjcSelectorHashTableOffset > 0 || pset.ObjcClassHashTableOffset > 0 || pset.ObjcProtocolHashTableOffset > 0) {
		err := fmt.Errorf("prebuilt objc table requires at least one loader (LoadersArrayCount=%d)", pset.LoadersArrayCount)
		if pset.ObjcSelectorHashTableOffset > 0 {
			// Preserve the existing selector diagnostic while adding offset context.
			err = fmt.Errorf("prebuilt objc selector table requires at least one loader (LoadersArrayCount=%d)", pset.LoadersArrayCount)
		}
		return nil, fmt.Errorf("%w: ObjcSelectorHashTableOffset=%#x, ObjcClassHashTableOffset=%#x, ObjcProtocolHashTableOffset=%#x",
			err, pset.ObjcSelectorHashTableOffset, pset.ObjcClassHashTableOffset, pset.ObjcProtocolHashTableOffset)
	}
	// FIXME: when dyld src is out for iOS 18.0/macOS 15.0
	if pset.ObjcSelectorHashTableOffset > 0 && !pset.Loaders[0].Loader.HasUUIDLoadCommand() {
		sr.Seek(int64(pset.ObjcSelectorHashTableOffset), io.SeekStart)
		var o ObjCSelectorOpt
		if err := binary.Read(sr, f.ByteOrder, &o.objCStringTable); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc selector optimization string table: %v", err)
		}
		tabAddr, _ := sr.Seek(0, io.SeekCurrent)
		if err := checkPrebuiltArray(sr, 1, uint64(o.objCStringTable.Mask)+1, "objc selector Mask+1"); err != nil {
			return nil, err
		}
		o.Tab = make([]byte, uint64(o.objCStringTable.Mask)+1)
		if _, err := io.ReadFull(sr, o.Tab); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc selector optimization tabs: %v", err)
		}
		if err := checkPrebuiltArray(sr, 1, uint64(o.objCStringTable.Capacity), "objc selector Capacity"); err != nil {
			return nil, err
		}
		o.Checkbytes = make([]byte, o.objCStringTable.Capacity)
		if _, err := io.ReadFull(sr, o.Checkbytes); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc selector optimization checkbytes: %v", err)
		}
		sr.Seek(int64(tabAddr)+int64(o.RoundedTabSize+o.RoundedCheckBytesSize), io.SeekStart)
		if err := checkPrebuiltArray(sr, 8, uint64(o.objCStringTable.Capacity), "objc selector Capacity"); err != nil {
			return nil, err
		}
		o.Offsets = make([]BindTargetRef, o.objCStringTable.Capacity)
		if err := binary.Read(sr, f.ByteOrder, &o.Offsets); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc selector optimization offsets: %v", err)
		}
		pset.SelectorTable = &o
	}
	// FIXME: when dyld src is out for iOS 18.0/macOS 15.0
	if pset.ObjcClassHashTableOffset > 0 && !pset.Loaders[0].Loader.HasUUIDLoadCommand() {
		sr.Seek(int64(pset.ObjcClassHashTableOffset), io.SeekStart)
		var o ObjCClassOpt
		if err := binary.Read(sr, f.ByteOrder, &o.objCStringTable); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization string table: %v", err)
		}
		tabAddr, _ := sr.Seek(0, io.SeekCurrent)
		if err := checkPrebuiltArray(sr, 1, uint64(o.objCStringTable.Mask)+1, "objc class Mask+1"); err != nil {
			return nil, err
		}
		o.Tab = make([]byte, uint64(o.objCStringTable.Mask)+1)
		if _, err := io.ReadFull(sr, o.Tab); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization tabs: %v", err)
		}
		if err := checkPrebuiltArray(sr, 1, uint64(o.objCStringTable.Capacity), "objc class Capacity"); err != nil {
			return nil, err
		}
		o.Checkbytes = make([]byte, o.objCStringTable.Capacity)
		if _, err := io.ReadFull(sr, o.Checkbytes); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization checkbytes: %v", err)
		}
		sr.Seek(int64(tabAddr)+int64(o.RoundedTabSize+o.RoundedCheckBytesSize), io.SeekStart)
		if err := checkPrebuiltArray(sr, 8, uint64(o.objCStringTable.Capacity), "objc class Capacity"); err != nil {
			return nil, err
		}
		o.Offsets = make([]BindTargetRef, o.objCStringTable.Capacity)
		if err := binary.Read(sr, f.ByteOrder, &o.Offsets); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization class name offsets: %v", err)
		}
		if err := checkPrebuiltArray(sr, 8, uint64(o.objCStringTable.Capacity), "objc class Capacity"); err != nil {
			return nil, err
		}
		o.Classes = make([]BindTargetRef, o.objCStringTable.Capacity)
		if err := binary.Read(sr, f.ByteOrder, &o.Classes); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization class impl offsets: %v", err)
		}
		var dupCount uint64
		if err := binary.Read(sr, f.ByteOrder, &dupCount); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization duplicate count: %v", err)
		}
		if err := checkPrebuiltArray(sr, 8, uint64(dupCount), "objc class dupCount"); err != nil {
			return nil, err
		}
		o.Duplicates = make([]BindTargetRef, dupCount)
		if err := binary.Read(sr, f.ByteOrder, &o.Duplicates); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc class optimization duplicate offsets: %v", err)
		}
		pset.ClassTable = &o
	}
	// FIXME: when dyld src is out for iOS 18.0/macOS 15.0
	if pset.ObjcProtocolHashTableOffset > 0 && !pset.Loaders[0].Loader.HasUUIDLoadCommand() {
		sr.Seek(int64(pset.ObjcProtocolHashTableOffset), io.SeekStart)
		var o ObjCClassOpt
		if err := binary.Read(sr, f.ByteOrder, &o.objCStringTable); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization string table: %v", err)
		}
		tabAddr, _ := sr.Seek(0, io.SeekCurrent)
		if err := checkPrebuiltArray(sr, 1, uint64(o.objCStringTable.Mask)+1, "objc protocol Mask+1"); err != nil {
			return nil, err
		}
		o.Tab = make([]byte, uint64(o.objCStringTable.Mask)+1)
		if _, err := io.ReadFull(sr, o.Tab); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization tabs: %v", err)
		}
		if err := checkPrebuiltArray(sr, 1, uint64(o.objCStringTable.Capacity), "objc protocol Capacity"); err != nil {
			return nil, err
		}
		o.Checkbytes = make([]byte, o.objCStringTable.Capacity)
		if _, err := io.ReadFull(sr, o.Checkbytes); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization checkbytes: %v", err)
		}
		sr.Seek(int64(tabAddr)+int64(o.RoundedTabSize+o.RoundedCheckBytesSize), io.SeekStart)
		if err := checkPrebuiltArray(sr, 8, uint64(o.objCStringTable.Capacity), "objc protocol Capacity"); err != nil {
			return nil, err
		}
		o.Offsets = make([]BindTargetRef, o.objCStringTable.Capacity)
		if err := binary.Read(sr, f.ByteOrder, &o.Offsets); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization protocol name offsets: %v", err)
		}
		if err := checkPrebuiltArray(sr, 8, uint64(o.objCStringTable.Capacity), "objc protocol Capacity"); err != nil {
			return nil, err
		}
		o.Classes = make([]BindTargetRef, o.objCStringTable.Capacity)
		if err := binary.Read(sr, f.ByteOrder, &o.Classes); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization protocol impl offsets: %v", err)
		}
		var dupCount uint64
		if err := binary.Read(sr, f.ByteOrder, &dupCount); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization duplicate count: %v", err)
		}
		if err := checkPrebuiltArray(sr, 8, uint64(dupCount), "objc protocol dupCount"); err != nil {
			return nil, err
		}
		o.Duplicates = make([]BindTargetRef, dupCount)
		if err := binary.Read(sr, f.ByteOrder, &o.Duplicates); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt objc protocol optimization duplicate offsets: %v", err)
		}
		pset.ProtocolTable = &o
	}
	if !pset.HasOptimizedObjC() && pset.ObjcProtocolClassCacheOffset > 0 { // FIXME: this is a hack (would have panic'ed while parsing macOS 12.6.1 DSC prebuilt for /bin/ls) possibly uninitialized data
		return &pset, nil
	}
	if pset.HasOptimizedSwift() {
		if pset.SwiftTypeConformanceTableOffset > 0 {
			sr.Seek(int64(pset.SwiftTypeConformanceTableOffset), io.SeekStart)
			var mmap SwiftConformanceMultiMap
			if err := binary.Read(sr, f.ByteOrder, &mmap); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift type conformance map: %v", err)
			}
			var hashBufferCount uint64
			if err := binary.Read(sr, f.ByteOrder, &hashBufferCount); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift type conformance hashBufferCount: %v", err)
			}
			if err := checkPrebuiltArray(sr, 8, uint64(hashBufferCount), "swift type hashBufferCount"); err != nil {
				return nil, err
			}
			hashBuffer := make([]uint64, hashBufferCount)
			if err := binary.Read(sr, f.ByteOrder, hashBuffer); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift type conformance hashBuffer: %v", err)
			}
			var nodeBufferCount uint64
			if err := binary.Read(sr, f.ByteOrder, &nodeBufferCount); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift type conformance nodeBufferCount: %v", err)
			}
			if err := checkPrebuiltArray(sr, uint64(binary.Size(SwiftTypeProtocolNodeEntryT{})), uint64(nodeBufferCount), "swift type nodeBufferCount"); err != nil {
				return nil, err
			}
			pset.SwiftTypeProtocolTable = make([]SwiftTypeProtocolNodeEntryT, nodeBufferCount)
			if err := binary.Read(sr, f.ByteOrder, &pset.SwiftTypeProtocolTable); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift type conformance nodeBuffer: %v", err)
			}
		}
		if pset.SwiftMetadataConformanceTableOffset > 0 {
			sr.Seek(int64(pset.SwiftMetadataConformanceTableOffset), io.SeekStart)
			var mmap SwiftConformanceMultiMap
			if err := binary.Read(sr, f.ByteOrder, &mmap); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift metadata conformance map: %v", err)
			}
			var hashBufferCount uint64
			if err := binary.Read(sr, f.ByteOrder, &hashBufferCount); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift metadata conformance hashBufferCount: %v", err)
			}
			if err := checkPrebuiltArray(sr, 8, uint64(hashBufferCount), "swift metadata hashBufferCount"); err != nil {
				return nil, err
			}
			hashBuffer := make([]uint64, hashBufferCount)
			if err := binary.Read(sr, f.ByteOrder, hashBuffer); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift metadata conformance hashBuffer: %v", err)
			}
			var nodeBufferCount uint64
			if err := binary.Read(sr, f.ByteOrder, &nodeBufferCount); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift metadata conformance nodeBufferCount: %v", err)
			}
			if err := checkPrebuiltArray(sr, uint64(binary.Size(SwiftMetadataConformanceNodeEntryT{})), uint64(nodeBufferCount), "swift metadata nodeBufferCount"); err != nil {
				return nil, err
			}
			pset.SwiftMetadataProtocolTable = make([]SwiftMetadataConformanceNodeEntryT, nodeBufferCount)
			if err := binary.Read(sr, f.ByteOrder, &pset.SwiftMetadataProtocolTable); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift metadata conformance nodeBuffer: %v", err)
			}
		}
		if pset.SwiftForeignTypeConformanceTableOffset > 0 {
			sr.Seek(int64(pset.SwiftForeignTypeConformanceTableOffset), io.SeekStart)
			var mmap SwiftConformanceMultiMap
			if err := binary.Read(sr, f.ByteOrder, &mmap); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift foreign type conformance map: %v", err)
			}
			var hashBufferCount uint64
			if err := binary.Read(sr, f.ByteOrder, &hashBufferCount); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift foreign type  conformance hashBufferCount: %v", err)
			}
			if err := checkPrebuiltArray(sr, 8, uint64(hashBufferCount), "swift foreign type hashBufferCount"); err != nil {
				return nil, err
			}
			hashBuffer := make([]uint64, hashBufferCount)
			if err := binary.Read(sr, f.ByteOrder, hashBuffer); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift foreign type  conformance hashBuffer: %v", err)
			}
			var nodeBufferCount uint64
			if err := binary.Read(sr, f.ByteOrder, &nodeBufferCount); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift foreign type  conformance nodeBufferCount: %v", err)
			}
			if err := checkPrebuiltArray(sr, uint64(binary.Size(SwiftForeignTypeConformanceNodeEntryT{})), uint64(nodeBufferCount), "swift foreign type nodeBufferCount"); err != nil {
				return nil, err
			}
			pset.SwiftForeignTypeProtocolTable = make([]SwiftForeignTypeConformanceNodeEntryT, nodeBufferCount)
			if err := binary.Read(sr, f.ByteOrder, &pset.SwiftForeignTypeProtocolTable); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt swift foreign type  conformance nodeBuffer: %v", err)
			}
		}
	}

	return &pset, nil
}

// parsePrebuiltLoader parses a prebuilt loader from a section reader.
func (f *File) parsePrebuiltLoader(sr *io.SectionReader) (*PrebuiltLoader, error) {
	var pbl PrebuiltLoader

	if err := binary.Read(sr, binary.LittleEndian, &pbl.Loader); err != nil {
		return nil, fmt.Errorf("failed to read prebuilt loader: %v", err)
	}

	if pbl.Loader.HasUUIDLoadCommand() {
		if err := binary.Read(sr, binary.LittleEndian, &pbl.UUID); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader uuid: %v", err)
		}
		if err := binary.Read(sr, binary.LittleEndian, &pbl.CpuSubtype); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader cpu subtype: %v", err)
		}
		if err := binary.Read(sr, binary.LittleEndian, &pbl.Unused); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader unused: %v", err)
		}
	}

	if err := binary.Read(sr, binary.LittleEndian, &pbl.Header); err != nil {
		return nil, fmt.Errorf("failed to read prebuilt loader header: %v", err)
	}

	if pbl.Loader.Magic != LoaderMagic {
		return nil, fmt.Errorf("invalid magic for prebuilt loader: expected %x got %x", LoaderMagic, pbl.Loader.Magic)
	}

	if pbl.Header.PathOffset > 0 {
		sr.Seek(int64(pbl.Header.PathOffset), io.SeekStart)
		path, err := bufio.NewReader(sr).ReadString('\x00')
		if err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader path: %v", err)
		}
		pbl.Path = strings.TrimSuffix(path, "\x00")
	}

	// fmt.Println("Loader Info:")
	// fmt.Println(pbl.Loader.String())
	// // fmt.Println(utils.Bits(uint64(pbl.Loader.Info)))
	// fmt.Println("Info:")
	// fmt.Println(pbl.Header.GetInfo())

	// if pbl.Loader.Unknown1() {
	// 	log.Debugf("Unknown1: %t", pbl.Loader.Unknown1())
	// }
	// if pbl.Loader.Unknown2() {
	// 	log.Debugf("Unknown2: %t", pbl.Loader.Unknown2())
	// }
	// if pbl.Loader.Unknown3() {
	// 	log.Debugf("Unknown3: %t", pbl.Loader.Unknown3())
	// }

	if pbl.Header.AltPathOffset > 0 {
		sr.Seek(int64(pbl.Header.AltPathOffset), io.SeekStart)
		path, err := bufio.NewReader(sr).ReadString('\x00')
		if err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader alt path: %v", err)
		}
		pbl.AltPath = strings.TrimSuffix(path, "\x00")
	}
	if pbl.Header.FileValidationOffset > 0 {
		sr.Seek(int64(pbl.Header.FileValidationOffset), io.SeekStart)
		var fv fileValidation
		if err := binary.Read(sr, binary.LittleEndian, &fv); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader file validation: %v", err)
		}
		pbl.FileValidation = &fv
	}
	if pbl.Header.RegionsCount() > 0 {
		sr.Seek(int64(pbl.Header.RegionsOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, uint64(binary.Size(Region{})), uint64(pbl.Header.RegionsCount()), "RegionsCount"); err != nil {
			return nil, err
		}
		pbl.Regions = make([]Region, pbl.Header.RegionsCount())
		if err := binary.Read(sr, binary.LittleEndian, &pbl.Regions); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader regions: %v", err)
		}
	}
	if pbl.Header.DependentLoaderRefsArrayOffset > 0 {
		sr.Seek(int64(pbl.Header.DependentLoaderRefsArrayOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, 2, uint64(pbl.Header.DepCount), "DepCount"); err != nil {
			return nil, err
		}
		depsArray := make([]LoaderRef, pbl.Header.DepCount)
		if err := binary.Read(sr, binary.LittleEndian, &depsArray); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader dependent loader refs: %v", err)
		}
		if pbl.Header.DependentKindArrayOffset > 0 {
			sr.Seek(int64(pbl.Header.DependentKindArrayOffset), io.SeekStart)
		} else {
			sr.Seek(int64(pbl.Header.DependentLoaderRefsArrayOffset), io.SeekStart)
		}
		if err := checkPrebuiltArray(sr, 1, uint64(pbl.Header.DepCount), "DepCount dependent kinds"); err != nil {
			return nil, err
		}
		kindsArray := make([]DependentKind, pbl.Header.DepCount)
		if pbl.Header.DependentKindArrayOffset > 0 {
			if err := binary.Read(sr, binary.LittleEndian, &kindsArray); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt loader dependent kinds: %v", err)
			}
		}
		for idx, dep := range depsArray {
			img := dep.String()
			if dep.Index() < uint16(len(f.Images)) {
				img = f.Images[dep.Index()].Name
			}
			pbl.Dependents = append(pbl.Dependents, dependent{
				Name: img,
				Kind: kindsArray[idx],
			})
		}
	}
	if pbl.Header.BindTargetRefsCount > 0 {
		sr.Seek(int64(pbl.Header.BindTargetRefsOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, 8, uint64(pbl.Header.BindTargetRefsCount), "BindTargetRefsCount"); err != nil {
			return nil, err
		}
		pbl.BindTargets = make([]BindTargetRef, pbl.Header.BindTargetRefsCount)
		if err := binary.Read(sr, binary.LittleEndian, &pbl.BindTargets); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader bind target refs: %v", err)
		}
	}
	if pbl.Header.OverrideBindTargetRefsCount > 0 {
		sr.Seek(int64(pbl.Header.OverrideBindTargetRefsOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, 8, uint64(pbl.Header.OverrideBindTargetRefsCount), "OverrideBindTargetRefsCount"); err != nil {
			return nil, err
		}
		pbl.OverrideBindTargets = make([]BindTargetRef, pbl.Header.OverrideBindTargetRefsCount)
		if err := binary.Read(sr, binary.LittleEndian, &pbl.OverrideBindTargets); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader override bind target refs: %v", err)
		}
	}
	if pbl.Header.ObjcBinaryInfoOffset > 0 {
		sr.Seek(int64(pbl.Header.ObjcBinaryInfoOffset), io.SeekStart)
		var ofi ObjCBinaryInfo
		if err := binary.Read(sr, binary.LittleEndian, &ofi); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader objc binary info: %v", err)
		}
		pbl.ObjcFixupInfo = &ofi
		sr.Seek(int64(pbl.Header.ObjcBinaryInfoOffset)+int64(pbl.ObjcFixupInfo.ProtocolFixupsOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, 1, uint64(pbl.ObjcFixupInfo.ProtocolListCount), "ProtocolListCount"); err != nil {
			return nil, err
		}
		pbl.ObjcCanonicalProtocolFixups = make([]bool, pbl.ObjcFixupInfo.ProtocolListCount)
		fixups := pbl.ObjcCanonicalProtocolFixups
		if err := binary.Read(sr, binary.LittleEndian, fixups); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader objc canonical protocol fixups: %v", err)
		}
		sr.Seek(int64(pbl.Header.ObjcBinaryInfoOffset)+int64(pbl.ObjcFixupInfo.SelectorReferencesFixupsOffset), io.SeekStart)
		if err := checkPrebuiltArray(sr, 8, uint64(pbl.ObjcFixupInfo.SelectorReferencesFixupsCount), "SelectorReferencesFixupsCount"); err != nil {
			return nil, err
		}
		pbl.ObjcSelectorFixups = make([]BindTargetRef, pbl.ObjcFixupInfo.SelectorReferencesFixupsCount)
		if err := binary.Read(sr, binary.LittleEndian, &pbl.ObjcSelectorFixups); err != nil {
			return nil, fmt.Errorf("failed to read prebuilt loader objc selector fixups: %v", err)
		}
	}
	if pbl.Header.IndexOfTwin != NoUnzipperedTwin {
		if int(pbl.Header.IndexOfTwin) >= len(f.Images) {
			return nil, fmt.Errorf("prebuilt loader IndexOfTwin %d out of range for %d images", pbl.Header.IndexOfTwin, len(f.Images))
		}
		pbl.Twin = f.Images[pbl.Header.IndexOfTwin].Name
	}
	if pbl.Header.PatchTableOffset > 0 {
		sr.Seek(int64(pbl.Header.PatchTableOffset), io.SeekStart)
		for {
			var patch DylibPatch
			if err := binary.Read(sr, binary.LittleEndian, &patch); err != nil {
				return nil, fmt.Errorf("failed to read prebuilt loader dylib patch: %v", err)
			}
			pbl.DylibPatches = append(pbl.DylibPatches, patch)
			if patch.Kind == endOfPatchTable {
				break
			}
		}
	}

	return &pbl, nil
}

// 110594112 [6978840h] SIZE = 0x222CA0; PADDING = 0x6B310;
