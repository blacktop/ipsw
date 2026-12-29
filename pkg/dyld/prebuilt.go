package dyld

import (
	"bufio"
	"bytes"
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

// checkArrayExtent reads the last byte of count elements at the reader's
// current position, so that a bad count fails before anything is allocated.
// Only the reader bounds the array: a payload nested in a prebuilt loader set
// may lie beyond the set's Length.
func checkArrayExtent(r io.ReadSeeker, elementSize, count uint64, what string) error {
	if count == 0 {
		return nil
	}
	maxBytes := uint64(^uint(0) >> 1)
	if elementSize == 0 || count > maxBytes/elementSize {
		return fmt.Errorf("%s byte length overflows: count %d, element size %d",
			what, count, elementSize)
	}
	length := count * elementSize
	offset, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("%s position: %w", what, err)
	}
	if offset < 0 || uint64(offset) > uint64(1<<63-1)-(length-1) {
		return fmt.Errorf("%s final offset overflows", what)
	}
	var last [1]byte
	_, probeErr := r.Seek(offset+int64(length-1), io.SeekStart)
	if probeErr == nil {
		_, probeErr = io.ReadFull(r, last[:])
	}
	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("%s position: %w", what, err)
	}
	if probeErr != nil {
		return fmt.Errorf("%s final byte: %w", what, probeErr)
	}
	return nil
}

// readArray reads count elements at the reader's current position, after
// checking that the reader holds them all.
func readArray[T any](
	r io.ReadSeeker, order binary.ByteOrder, count uint64, what string) ([]T, error) {
	var element T
	if err := checkArrayExtent(r, uint64(binary.Size(element)), count, what); err != nil {
		return nil, err
	}
	array := make([]T, count)
	var err error
	if data, ok := any(array).([]byte); ok {
		_, err = io.ReadFull(r, data) // binary.Read would copy through a second buffer
	} else {
		err = binary.Read(r, order, array)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", what, err)
	}
	return array, nil
}

// readCountedArray reads an array preceded by its 64-bit element count.
func readCountedArray[T any](
	r io.ReadSeeker, order binary.ByteOrder, what string) ([]T, error) {
	var count uint64
	if err := binary.Read(r, order, &count); err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", what, err)
	}
	return readArray[T](r, order, count, what)
}

// readPrebuiltSelectorOpt reads the table at offset. Class and protocol tables
// start the same way.
func (f *File) readPrebuiltSelectorOpt(
	sr *io.SectionReader, offset uint32, kind string) (*ObjCSelectorOpt, error) {
	sr.Seek(int64(offset), io.SeekStart)
	var o ObjCSelectorOpt
	if err := binary.Read(sr, f.ByteOrder, &o.objCStringTable); err != nil {
		return nil, fmt.Errorf("failed to read %s optimization string table: %v", kind, err)
	}
	tabAddr, err := sr.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}
	o.Tab, err = readArray[byte](sr, f.ByteOrder, uint64(o.Mask)+1, kind+" Mask+1")
	if err != nil {
		return nil, err
	}
	capacity := uint64(o.Capacity)
	o.Checkbytes, err = readArray[byte](sr, f.ByteOrder, capacity, kind+" Capacity")
	if err != nil {
		return nil, err
	}
	sr.Seek(tabAddr+int64(o.RoundedTabSize+o.RoundedCheckBytesSize), io.SeekStart)
	o.Offsets, err = readArray[BindTargetRef](sr, f.ByteOrder, capacity, kind+" Capacity")
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// readPrebuiltClassOpt reads the class or protocol table at offset.
func (f *File) readPrebuiltClassOpt(
	sr *io.SectionReader, offset uint32, kind string) (*ObjCClassOpt, error) {
	names, err := f.readPrebuiltSelectorOpt(sr, offset, kind)
	if err != nil {
		return nil, err
	}
	o := &ObjCClassOpt{
		objCStringTable: names.objCStringTable,
		Tab:             names.Tab,
		Checkbytes:      names.Checkbytes,
		Offsets:         names.Offsets,
	}
	o.Classes, err = readArray[BindTargetRef](
		sr, f.ByteOrder, uint64(o.Capacity), kind+" Capacity")
	if err != nil {
		return nil, err
	}
	o.Duplicates, err = readCountedArray[BindTargetRef](sr, f.ByteOrder, kind+" dupCount")
	if err != nil {
		return nil, err
	}
	return o, nil
}

// readPrebuiltSwiftTable reads the node buffer of the conformance map at offset.
func readPrebuiltSwiftTable[T any](
	sr *io.SectionReader, order binary.ByteOrder, offset uint32, kind string) ([]T, error) {
	sr.Seek(int64(offset), io.SeekStart)
	var mmap SwiftConformanceMultiMap
	if err := binary.Read(sr, order, &mmap); err != nil {
		return nil, fmt.Errorf("failed to read %s conformance map: %v", kind, err)
	}
	if _, err := readCountedArray[uint64](sr, order, kind+" hashBufferCount"); err != nil {
		return nil, err
	}
	return readCountedArray[T](sr, order, kind+" nodeBufferCount")
}

func (f *File) parsePrebuiltLoaderSet(sr *io.SectionReader) (*PrebuiltLoaderSet, error) {
	header, err := readPrebuiltLoaderSetHeader(sr)
	if err != nil {
		if header.Magic == PrebuiltLoaderSetMagic {
			sr.Seek(int64(header.LoadersArrayOffset), io.SeekStart)
			if arrayErr := checkArrayExtent(
				sr, 4, uint64(header.LoadersArrayCount), "prebuilt LoadersArrayCount"); arrayErr != nil {
				return nil, fmt.Errorf("%w: %v", arrayErr, err)
			}
		}
		return nil, err
	}
	pset := PrebuiltLoaderSet{prebuiltLoaderSetHeader: header}

	sr.Seek(int64(pset.LoadersArrayOffset), io.SeekStart)

	loaderOffsets, err := readArray[uint32](
		sr, binary.LittleEndian, uint64(pset.LoadersArrayCount), "prebuilt LoadersArrayCount")
	if err != nil {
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
		pset.Patches, err = readArray[CachePatch](
			sr, binary.LittleEndian, uint64(pset.CachePatchCount), "prebuilt CachePatchCount")
		if err != nil {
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
		if err := checkArrayExtent(sr, 1, uint64(pset.MustBeMissingPathsCount),
			"prebuilt MustBeMissingPathsCount"); err != nil {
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
	if len(pset.Loaders) > 0 && !pset.Loaders[0].Loader.HasUUIDLoadCommand() {
		if off := pset.ObjcSelectorHashTableOffset; off > 0 {
			if pset.SelectorTable, err = f.readPrebuiltSelectorOpt(
				sr, off, "prebuilt objc selector"); err != nil {
				return nil, err
			}
		}
		if off := pset.ObjcClassHashTableOffset; off > 0 {
			if pset.ClassTable, err = f.readPrebuiltClassOpt(
				sr, off, "prebuilt objc class"); err != nil {
				return nil, err
			}
		}
		if off := pset.ObjcProtocolHashTableOffset; off > 0 {
			if pset.ProtocolTable, err = f.readPrebuiltClassOpt(
				sr, off, "prebuilt objc protocol"); err != nil {
				return nil, err
			}
		}
	}
	if !pset.HasOptimizedObjC() && pset.ObjcProtocolClassCacheOffset > 0 { // FIXME: this is a hack (would have panic'ed while parsing macOS 12.6.1 DSC prebuilt for /bin/ls) possibly uninitialized data
		return &pset, nil
	}
	if pset.HasOptimizedSwift() {
		if off := pset.SwiftTypeConformanceTableOffset; off > 0 {
			pset.SwiftTypeProtocolTable, err = readPrebuiltSwiftTable[SwiftTypeProtocolNodeEntryT](
				sr, f.ByteOrder, off, "prebuilt swift type")
			if err != nil {
				return nil, err
			}
		}
		if off := pset.SwiftMetadataConformanceTableOffset; off > 0 {
			pset.SwiftMetadataProtocolTable, err =
				readPrebuiltSwiftTable[SwiftMetadataConformanceNodeEntryT](
					sr, f.ByteOrder, off, "prebuilt swift metadata")
			if err != nil {
				return nil, err
			}
		}
		if off := pset.SwiftForeignTypeConformanceTableOffset; off > 0 {
			pset.SwiftForeignTypeProtocolTable, err =
				readPrebuiltSwiftTable[SwiftForeignTypeConformanceNodeEntryT](
					sr, f.ByteOrder, off, "prebuilt swift foreign type")
			if err != nil {
				return nil, err
			}
		}
	}

	return &pset, nil
}

// parsePrebuiltLoader parses a prebuilt loader from a section reader.
func (f *File) parsePrebuiltLoader(sr *io.SectionReader) (*PrebuiltLoader, error) {
	var pbl PrebuiltLoader
	var err error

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
		pbl.Regions, err = readArray[Region](
			sr, binary.LittleEndian, uint64(pbl.Header.RegionsCount()), "prebuilt RegionsCount")
		if err != nil {
			return nil, err
		}
	}
	if pbl.Header.DependentLoaderRefsArrayOffset > 0 {
		sr.Seek(int64(pbl.Header.DependentLoaderRefsArrayOffset), io.SeekStart)
		depCount := uint64(pbl.Header.DepCount)
		depsArray, err := readArray[LoaderRef](
			sr, binary.LittleEndian, depCount, "prebuilt DepCount")
		if err != nil {
			return nil, err
		}
		kindsArray := make([]DependentKind, depCount)
		if pbl.Header.DependentKindArrayOffset > 0 {
			sr.Seek(int64(pbl.Header.DependentKindArrayOffset), io.SeekStart)
			kindsArray, err = readArray[DependentKind](
				sr, binary.LittleEndian, depCount, "prebuilt DepCount dependent kinds")
			if err != nil {
				return nil, err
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
		pbl.BindTargets, err = readArray[BindTargetRef](sr, binary.LittleEndian,
			uint64(pbl.Header.BindTargetRefsCount), "prebuilt BindTargetRefsCount")
		if err != nil {
			return nil, err
		}
	}
	if pbl.Header.OverrideBindTargetRefsCount > 0 {
		sr.Seek(int64(pbl.Header.OverrideBindTargetRefsOffset), io.SeekStart)
		pbl.OverrideBindTargets, err = readArray[BindTargetRef](sr, binary.LittleEndian,
			uint64(pbl.Header.OverrideBindTargetRefsCount), "prebuilt OverrideBindTargetRefsCount")
		if err != nil {
			return nil, err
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
		pbl.ObjcCanonicalProtocolFixups, err = readArray[bool](
			sr, binary.LittleEndian, uint64(ofi.ProtocolListCount), "prebuilt ProtocolListCount")
		if err != nil {
			return nil, err
		}
		sr.Seek(int64(pbl.Header.ObjcBinaryInfoOffset)+int64(pbl.ObjcFixupInfo.SelectorReferencesFixupsOffset), io.SeekStart)
		pbl.ObjcSelectorFixups, err = readArray[BindTargetRef](sr, binary.LittleEndian,
			uint64(ofi.SelectorReferencesFixupsCount), "prebuilt SelectorReferencesFixupsCount")
		if err != nil {
			return nil, err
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
