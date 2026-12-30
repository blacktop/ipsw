package dyld

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/apex/log"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/fatih/color"
	"github.com/pkg/errors"
	"golang.org/x/sync/errgroup"
)

// ErrNoLocals is the error for a shared cache that has no LocalSymbolsOffset
var ErrNoLocals = errors.New("dyld shared cache does NOT contain local symbols info")

// ErrNoExportTrieInCache is the error for a shared cache that has no LocalSymbolsOffset
var ErrNoExportTrieInCache = errors.New("dyld shared cache does NOT contain export trie info")

// ErrNoExportTrieInMachO is the error for a shared cache that has no LocalSymbolsOffset
var ErrNoExportTrieInMachO = errors.New("dylib does NOT contain export trie info")
var ErrSymbolNotInExportTrie = errors.New("dylib does NOT contain symbolin export trie info")
var ErrSymbolNotInImage = errors.New("dylib does NOT contain symbol")
var ErrNoPrebuiltLoadersInCache = errors.New("dyld shared cache does NOT contain prebuilt loader info")

type symKind uint8

const (
	LOCAL symKind = iota
	PUBLIC
	EXPORT
	SYMTAB
	BIND
)

func (k symKind) String() string {
	switch k {
	case LOCAL:
		return "local"
	case PUBLIC:
		return "public"
	case EXPORT:
		return "export"
	case SYMTAB:
		return "symtab"
	case BIND:
		return "bind"
	default:
		return "unknown"
	}
}

type Symbol struct {
	Name    string  `json:"name,omitempty"`
	Image   string  `json:"image,omitempty"`
	Type    string  `json:"type,omitempty"`
	Address uint64  `json:"address,omitempty"`
	Regex   string  `json:"regex,omitempty"`
	Kind    symKind `json:"-"`
}

var symDarkAddrColor = color.New(color.Bold, color.FgBlue).SprintfFunc()
var symAddrColor = color.New(color.Bold, color.FgMagenta).SprintfFunc()
var symTypeColor = color.New(color.FgGreen).SprintfFunc()
var symNameColor = color.New(color.Bold).SprintFunc()
var symImageColor = color.New(color.Faint, color.FgHiWhite).SprintfFunc()

func (s Symbol) String(color bool) string {
	if color {
		if s.Address > 0 {
			return fmt.Sprintf("%s:\t%s\t%s\t%s",
				symAddrColor("%#09x", s.Address),
				symTypeColor("(%s|%s)", s.Kind, s.Type),
				symNameColor(s.Name),
				symImageColor(filepath.Base(s.Image)))
		}
		return fmt.Sprintf("%s:\t%s\t%s\t%s",
			symImageColor("%#09x", s.Address),
			symTypeColor("(%s|%s)", s.Kind, s.Type),
			symNameColor(s.Name),
			symImageColor(filepath.Base(s.Image)))
	}
	return fmt.Sprintf("%#09x:\t(%s|%s)\t%s\t%s", s.Address, s.Kind, s.Type, s.Name, filepath.Base(s.Image))
}

// ParseLocalSyms parses dyld's private symbols
func (f *File) ParseLocalSyms(dump bool) error {
	for _, image := range f.Images {
		if err := image.ParseLocalSymbols(dump); err != nil {
			return err
		}
	}
	return nil
}

// FindLocalSymForAddress returns the local symbol at a given address
func (f *File) FindLocalSymForAddress(addr uint64) *CacheLocalSymbol64 {
	for _, image := range f.Images {
		for _, sym := range image.LocalSymbols {
			if sym.Value == addr {
				return sym
			}
		}
	}
	return nil
}

// FindLocalSymbol returns the local symbol that matches name
func (f *File) FindLocalSymbol(name string) *CacheLocalSymbol64 {
	for _, image := range f.Images {
		if lsym, err := image.GetLocalSymbol(name); err == nil {
			return lsym
		}
	}
	return nil
}

func (f *File) GetExportTrieSymbols(i *CacheImage) ([]trie.TrieExport, error) {
	var eTrieAddr, eTrieSize uint64

	if i.CacheImageInfoExtra.ExportsTrieAddr > 0 {
		eTrieAddr = i.CacheImageInfoExtra.ExportsTrieAddr
		eTrieSize = uint64(i.CacheImageInfoExtra.ExportsTrieSize)
	} else {
		m, err := i.GetMacho()
		if err != nil {
			return nil, fmt.Errorf("failed to parse MachO for image %s: %v", filepath.Base(i.Name), err)
		}
		if m.DyldExportsTrie() != nil {
			syms, err := m.DyldExports()
			if err != nil {
				return nil, fmt.Errorf("failed to get export trie symbols for image %s: %v", filepath.Base(i.Name), err)
			}
			return syms, nil
		} else if m.DyldInfo() != nil {
			eTrieAddr, err = i.GetVMAddress(uint64(m.DyldInfo().ExportOff))
			if err != nil {
				return nil, fmt.Errorf("failed to get VM address of export trie for %s: %w",
					filepath.Base(i.Name), err)
			}
			eTrieSize = uint64(m.DyldInfo().ExportSize)
		} else {
			return nil, fmt.Errorf("failed to get export trie data for image %s: %w", filepath.Base(i.Name), ErrNoExportTrieInMachO)
		}
	}

	uuid, eTrieOffset, err := f.GetOffset(eTrieAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to get offset of export trie addr")
	}

	sr := io.NewSectionReader(i.cache.r[uuid], 0, 1<<63-1)

	if _, err := sr.Seek(int64(eTrieOffset), io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to export trie offset in cache: %v", err)
	}

	exportTrie, err := readArray[byte](
		sr, f.ByteOrder, eTrieSize, fmt.Sprintf("export trie size %d", eTrieSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read export trie data: %w", err)
	}

	syms, err := parseTrieExports(exportTrie, i.LoadAddress)
	if err != nil {
		return nil, fmt.Errorf("failed to get export trie symbols for image %s: %v", filepath.Base(i.Name), err)
	}

	return syms, nil
}

type exportTrieNode struct {
	Offset uint64
	Name   []byte
}

func parseTrieExports(data []byte, loadAddress uint64) ([]trie.TrieExport, error) {
	r := bytes.NewReader(data)
	nodes, err := parseExportTrieNodes(r, uint64(len(data)), 0, nil, make(map[uint64]bool))
	if err != nil {
		return nil, err
	}

	exports := make([]trie.TrieExport, 0, len(nodes))
	for _, node := range nodes {
		if _, err := r.Seek(int64(node.Offset), io.SeekStart); err != nil {
			return nil, fmt.Errorf("could not seek to trie node: %v", err)
		}
		export, err := trie.ReadExport(r, string(node.Name), loadAddress)
		if err != nil {
			return nil, fmt.Errorf("could not read trie export metadata: %v", err)
		}
		exports = append(exports, *export)
	}

	return exports, nil
}

func parseExportTrieNodes(r *bytes.Reader, size, pos uint64, prefix []byte, visiting map[uint64]bool) ([]exportTrieNode, error) {
	if pos >= size {
		return nil, fmt.Errorf("trie node offset %#x exceeds trie size %#x", pos, size)
	}
	if visiting[pos] {
		return nil, fmt.Errorf("export trie contains a cycle at offset %#x", pos)
	}
	visiting[pos] = true
	defer delete(visiting, pos)

	if _, err := r.Seek(int64(pos), io.SeekStart); err != nil {
		return nil, fmt.Errorf("could not seek to trie node: %v", err)
	}

	terminalSize, err := trie.ReadUleb128(r)
	if err != nil {
		return nil, fmt.Errorf("could not parse ULEB128 terminalSize value: %v", err)
	}

	terminalStart, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, fmt.Errorf("could not get current offset: %v", err)
	}
	terminalStartOffset := uint64(terminalStart)
	if terminalStartOffset >= size || terminalSize > size-terminalStartOffset-1 {
		return nil, fmt.Errorf("export trie terminal at offset %#x exceeds trie size %#x", pos, size)
	}
	terminalEnd := terminalStartOffset + terminalSize

	var output []exportTrieNode
	if terminalSize != 0 {
		output = append(output, exportTrieNode{
			Offset: uint64(terminalStart),
			Name:   append([]byte{}, prefix...),
		})
	}

	if _, err := r.Seek(int64(terminalEnd), io.SeekStart); err != nil {
		return nil, fmt.Errorf("could not seek to trie children: %v", err)
	}

	childrenRemaining, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("could not read childrenRemaining value: %v", err)
	}

	for range childrenRemaining {
		edge, err := readTrieEdge(r)
		if err != nil {
			return nil, err
		}

		childNodeOffset, err := trie.ReadUleb128(r)
		if err != nil {
			return nil, fmt.Errorf("could not parse ULEB128 childNodeOffset value: %v", err)
		}

		curr, err := r.Seek(0, io.SeekCurrent)
		if err != nil {
			return nil, fmt.Errorf("could not get current offset: %v", err)
		}

		nextPrefix := append(append([]byte{}, prefix...), edge...)
		nodes, err := parseExportTrieNodes(r, size, childNodeOffset, nextPrefix, visiting)
		if err != nil {
			return nil, fmt.Errorf("could not parse trie child at offset %#x: %v", childNodeOffset, err)
		}
		output = append(output, nodes...)

		if _, err := r.Seek(curr, io.SeekStart); err != nil {
			return nil, fmt.Errorf("could not restore trie reader offset: %v", err)
		}
	}

	return output, nil
}

func readTrieEdge(r *bytes.Reader) ([]byte, error) {
	edge := make([]byte, 0, 32)
	for {
		c, err := r.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("could not read trie edge: %v", err)
		}
		if c == 0 {
			return edge, nil
		}
		edge = append(edge, c)
	}
}

// ParsePublicSymbols prints out all the exported symbols
func (f *File) ParsePublicSymbols(dump bool) error {
	for _, image := range f.Images {
		if err := image.ParsePublicSymbols(dump); err != nil {
			return err
		}
	}
	return nil
}

// FindPublicSymForAddress returns the public symbol at a given address, checking
// the image that contains the address first (and parsing it if needed) before
// falling back to already-parsed symbols in other images.
func (f *File) FindPublicSymForAddress(addr uint64) (*Symbol, error) {
	f.symParseMu.Lock()
	defer f.symParseMu.Unlock()
	if len(f.Mappings) > 0 {
		if image, err := f.GetImageContainingVMAddr(addr); err == nil {
			if sym := image.publicSymbolAt(addr); sym != nil {
				return sym, nil
			}
			if err := image.ParsePublicSymbols(false); err != nil {
				return nil, fmt.Errorf("failed to parse public symbols of %s: %w", image.Name, err)
			}
			if sym := image.publicSymbolAt(addr); sym != nil {
				return sym, nil
			}
		}
	}
	for _, image := range f.Images {
		if sym := image.publicSymbolAt(addr); sym != nil {
			return sym, nil
		}
	}
	return nil, fmt.Errorf("failed to find public symbol for address %#x in shared cache", addr)
}

// inImage returns a copy of s, which other lookups return too, with its Image set.
func (s Symbol) inImage(i *CacheImage) *Symbol {
	s.Image = i.Name
	return &s
}

func (s *Symbol) isIndirect() bool {
	return s.Kind == SYMTAB && slices.Contains(strings.Split(s.Type, "|"), "indirect")
}

// publicSymbolAt returns the parsed public symbol at addr, or nil if there is none.
func (i *CacheImage) publicSymbolAt(addr uint64) *Symbol {
	for _, sym := range i.PublicSymbols {
		if sym.Address == addr && !sym.isIndirect() {
			return sym.inImage(i)
		}
	}
	return nil
}

// findDefinedPublicSymbol returns the public symbol matching name that has an address.
// An image that only imports name lists it at address 0, and an indirect symtab entry,
// which can precede the export of the same name, has a string table offset instead.
func (i *CacheImage) findDefinedPublicSymbol(name string) *Symbol {
	defer i.lockSymbols()()
	if err := i.ParsePublicSymbols(false); err != nil {
		return nil
	}
	first := sort.Search(len(i.PublicSymbols), func(n int) bool {
		return i.PublicSymbols[n].Name >= name
	})
	for _, sym := range i.PublicSymbols[first:] {
		if sym.Name != name {
			break
		}
		if sym.Address != 0 && !sym.isIndirect() {
			return sym.inImage(i)
		}
	}
	return nil
}

// FindPublicSymbol returns the public symbol for a given name
func (f *File) FindPublicSymbol(name string) (*Symbol, error) {
	for _, image := range f.Images {
		if sym := image.findDefinedPublicSymbol(name); sym != nil {
			return sym, nil
		}
	}
	return nil, fmt.Errorf("failed to find public symbol %s in shared cache", name)
}

func (f *File) GetSymbolAddress(name string) (uint64, *CacheImage, error) {
	// search the addr to symbol map cache
	var foundAddr uint64
	var foundImage *CacheImage
	var foundErr error
	f.symParseMu.Lock()
	f.AddressToSymbol.Range(func(addr uint64, sym string) bool {
		if name == sym {
			foundAddr = addr
			foundImage, foundErr = f.GetImageContainingVMAddr(addr)
			return false
		}
		return true
	})
	f.symParseMu.Unlock()
	if foundErr != nil {
		return 0, nil, foundErr
	}
	if foundImage != nil {
		return foundAddr, foundImage, nil
	}
	// search each image
	for _, image := range f.Images {
		if lsym, err := image.GetLocalSymbol(name); err == nil {
			return lsym.Value, image, nil
		}
		if sym := image.findDefinedPublicSymbol(name); sym != nil {
			return sym.Address, image, nil
		}
	}

	return 0, nil, fmt.Errorf("failed to find symbol %s in shared cache", name)
}

func (f *File) GetSymbol(name string) (*Symbol, error) {
	// search each image
	for _, image := range f.Images {
		if sym, err := image.findLocalSymbol(name); sym != nil || err != nil {
			return sym, err
		}
		if sym := image.findDefinedPublicSymbol(name); sym != nil {
			return sym, nil
		}
	}

	return nil, fmt.Errorf("failed to find symbol %s in shared cache", name)
}

func (f *File) FindExportedSymbol(symbolName string) (*trie.TrieExport, error) {
	for _, image := range f.Images {
		if image.CacheImageInfoExtra.ExportsTrieSize > 0 {
			log.Debugf("Scanning Image: %s", image.Name)
			syms, err := f.GetExportTrieSymbols(image)
			if err != nil {
				return nil, err
			}
			for _, sym := range syms {
				if sym.Name == symbolName {
					sym.FoundInDylib = image.Name
					return &sym, nil
				}
			}
		}
	}
	return nil, fmt.Errorf("symbol was not found in exports")
}

func (f *File) GetExportedSymbols(ctx context.Context, symbolName string) (<-chan *Symbol, error) {
	errs, _ := errgroup.WithContext(ctx)
	syms := make(chan *Symbol, 1)

	if f.SupportsDylibPrebuiltLoader() {
		errs.Go(func() error {
			for _, image := range f.Images {
				pbl, err := f.GetDylibPrebuiltLoader(image.Name)
				if err != nil {
					return fmt.Errorf("failed to get prebuilt loader for %s: %s", image.Name, err)
				}
				uuid, off, err := f.GetOffset(image.LoadAddress + pbl.Header.ExportsTrieLoader.Offset)
				if err != nil {
					return fmt.Errorf("failed to get ExportsTrie offset for %s: %s", image.Name, err)
				}
				data, err := f.ReadBytesForUUID(uuid, int64(off), uint64(pbl.Header.ExportsTrieLoader.Size))
				if err != nil {
					return fmt.Errorf("failed to read ExportsTrie data for %s: %s", image.Name, err)
				}
				r := bytes.NewReader(data)
				if _, err := trie.WalkTrie(r, symbolName); err == nil {
					sym, err := trie.ReadExport(r, symbolName, image.LoadAddress)
					if err != nil {
						return fmt.Errorf("failed to read export for %s: %s", image.Name, err)
					}
					syms <- &Symbol{
						Name:    sym.Name,
						Address: sym.Address,
						Type:    sym.Type(),
						Image:   image.Name,
					}
				}
			}
			close(syms)
			return nil
		})
		return syms, errs.Wait()
	}

	return nil, ErrNoPrebuiltLoadersInCache
}

func (f *File) DumpStubIslands() error {
	if len(f.islandStubs) == 0 {
		if err := f.ParseStubIslands(); err != nil {
			return fmt.Errorf("failed to parse stub islands: %v", err)
		}
	}
	for stub, target := range f.islandStubs {
		if symName, ok := f.AddressToSymbol.Get(target); ok {
			fmt.Printf("%#x: %s\n", stub, symName)
		} else {
			fmt.Printf("%#x: %#x\n", stub, target)
		}
	}
	return nil
}

func (f *File) DumpPrewarmData() error {
	if err := f.ParsePrewarmData(); err != nil {
		return fmt.Errorf("failed to parse prewarming data: %v", err)
	}
	fmt.Printf("Prewarming data version: %d\n", f.prewarmData.Version)
	for _, entry := range f.prewarmData.Entries {
		_, addr, err := f.GetCacheVMAddress(entry.CacheVMOffset())
		if err != nil {
			return fmt.Errorf("failed to get cache VM address for entry %v: %v", entry, err)
		}
		target := addr + uint64(entry.NumPages()*DyldCachePrewarmingDataPageSize)
		addrName, aok := f.AddressToSymbol.Get(addr)
		targetName, tok := f.AddressToSymbol.Get(target)
		if aok || tok {
			if addrName == "" {
				addrName = "?"
			}
			if targetName == "" {
				targetName = "?"
			}
			fmt.Printf("%#x -> %#x (%s -> %s)\n", addr, target, addrName, targetName)
		} else {
			fmt.Printf("%#x -> %#x\n", addr, target)
		}
	}
	return nil
}

type namedStubCache struct {
	owner   *File
	changes uint64
	count   int
	skipped int
	names   map[uint64]string
}

func (f *File) GetStubIslands() (map[uint64]string, error) {
	table := f.AddressToSymbol
	table.stubMu.Lock()
	defer table.stubMu.Unlock()
	if len(f.islandStubs) == 0 {
		if err := f.ParseStubIslands(); err != nil {
			return nil, fmt.Errorf("failed to parse stub islands: %v", err)
		}
	}
	if cached := table.stubNames; cached != nil && cached.owner == f && cached.changes == table.changes && cached.count == len(f.islandStubs) {
		log.Debugf("Skipped %d stub islands with zero targets", cached.skipped)
		return maps.Clone(cached.names), nil
	}
	stubs := make(map[uint64]string)
	skipped := 0
	for stub, target := range f.islandStubs {
		if target == 0 {
			skipped++
			continue
		}
		if symName, ok := f.AddressToSymbol.Get(target); ok {
			stubs[stub] = symName
		}
	}
	log.Debugf("Skipped %d stub islands with zero targets", skipped)
	table.stubNames = &namedStubCache{owner: f, changes: table.changes, count: len(f.islandStubs), skipped: skipped, names: stubs}
	return maps.Clone(stubs), nil
}

// GetStubIslandTargets returns target function addresses keyed by stub-island
// entry point. Unlike GetStubIslands, this does not require an address-to-symbol
// cache to have been built first.
func (f *File) GetStubIslandTargets() (map[uint64]uint64, error) {
	stubs := make(map[uint64]uint64)
	if len(f.islandStubs) == 0 {
		if err := f.ParseStubIslands(); err != nil {
			return nil, fmt.Errorf("failed to parse stub islands: %v", err)
		}
	}
	for stub, target := range f.islandStubs {
		if _, _, err := f.GetOffset(target); err == nil {
			stubs[stub] = target
		} else {
			stubs[stub] = f.SlideInfo.SlidePointer(target)
		}
	}
	return stubs, nil
}

// createA2SCache names every address it can and saves the names to cacheFile. A later
// pass overrides the names of an earlier one, so the pass order fixes the file's
// contents. Only the names are kept; each image's parsed data is released as soon as
// no later step reads it.
func (f *File) createA2SCache(cacheFile string) error {
	f.a2sBuilt = false // each pass must be able to replace names
	log.Info("parsing public symbols...")
	if err := f.addPublicSymbols(); err != nil {
		utils.Indent(log.Warn, 2)(fmt.Sprintf("failed to parse all exported symbols: %v", err))
	}
	log.Info("parsing private symbols...")
	err := forEachImage(f.Images, func(image *CacheImage) error {
		return image.ParseLocalSymbols(false)
	}, (*CacheImage).releaseParsed)
	if errors.Is(err, ErrNoLocals) {
		utils.Indent(log.Warn, 2)("cache does NOT contain local symbols")
	} else if err != nil {
		return err
	}
	if f.Headers[f.UUID].CacheType == CacheTypeUniversal {
		log.Info("parsing stub islands...")
		if err := f.ParseStubIslands(); err != nil {
			return fmt.Errorf("failed to parse stub islands: %v", err)
		}
		for stub, target := range f.islandStubs {
			if symName, ok := f.AddressToSymbol.Get(target); ok {
				f.AddressToSymbol.Set(stub, symName+"_stub")
			}
		}
	}
	log.Info("parsing objc info...")
	if err := f.parseAllObjc((*CacheImage).releaseParsed); err != nil {
		utils.Indent(log.Error, 2)(fmt.Sprintf(
			"failed to parse objc info: %v: Continuing on without it...", err))
	}
	f.a2sBuilt = true
	return f.SaveAddrToSymMap(cacheFile)
}

// addPublicSymbols names the public symbols of every image. An image's full Mach-O is
// not needed once its own symbols are named. The symbol lists, which only a cache with
// LC_DYLD_INFO needs, are kept to the end of the pass: a re-export can look up a symbol
// in any image.
func (f *File) addPublicSymbols() error {
	defer func() {
		for _, image := range f.Images {
			image.releaseParsed()
		}
	}()
	parse := (*CacheImage).addPublicNames
	if f.hasDyldInfo() {
		parse = func(image *CacheImage) error { return image.ParsePublicSymbols(false) }
	}
	return forEachImage(f.Images, parse, func(image *CacheImage) { image.m = nil })
}

// hasDyldInfo reports whether any image may have LC_DYLD_INFO. Its binds and exports
// name addresses too, and it names a re-export at the address found in another image.
func (f *File) hasDyldInfo() bool {
	return slices.ContainsFunc(f.Images, func(image *CacheImage) bool {
		m, err := image.GetPartialMacho()
		return err != nil || m.DyldInfo() != nil || m.DyldInfoOnly() != nil
	})
}

// OpenOrCreateA2SCache returns an address to symbol map if the cache file exists otherwise it will create a NEW one
func (f *File) OpenOrCreateA2SCache(cacheFile string) error {
	if _, err := os.Stat(cacheFile); os.IsNotExist(err) {
		// check for temp cache file
		tempa2sfile := filepath.Join(os.TempDir(), f.UUID.String()+".a2s")
		if _, err := os.Stat(tempa2sfile); os.IsNotExist(err) {
			// neither cache file exists, so create a new one
			return f.createA2SCache(cacheFile)
		} else {
			log.Warnf("found symbol cache in %s", tempa2sfile)
			cacheFile = tempa2sfile
		}
	}
	// cache file exists, so load it
	a2sFile, err := os.Open(cacheFile)
	if err != nil {
		return err
	}
	defer a2sFile.Close()

	log.Infof("Loading symbol cache file...")
	fi, err := a2sFile.Stat()
	if err != nil {
		return fmt.Errorf("failed to stat symbol cache file: %v", err)
	}
	if err := f.AddressToSymbol.Load(a2sFile, fi.Size()); err != nil {
		a2sFile.Close()
		return fmt.Errorf("failed to load addr2sym cache: %v", err)
	}

	f.SymCacheLoaded = true

	return nil
}

// SaveAddrToSymMap saves the dyld address-to-symbol map to disk
func (f *File) SaveAddrToSymMap(dest string) (err error) {
	log.Infof("Saving symbol cache (%d symbols)...", f.AddressToSymbol.Len())
	of, err := os.Create(dest)
	if err != nil {
		// check for permission error (read-only location)
		if errors.Is(err, os.ErrPermission) {
			var e *os.PathError
			if errors.As(err, &e) {
				log.Errorf("failed to create symbol cache file %s (most likely a read-only location): %v", filepath.Base(e.Path), e.Err)
			}
			tmpcache := filepath.Join(os.TempDir(), f.UUID.String()+".a2s")
			of, err = os.Create(tmpcache)
			if err != nil {
				return fmt.Errorf("failed to create temp cache file: %v", err)
			}
			utils.Indent(log.Warn, 2)("creating in the tmp folder")
			utils.Indent(log.Warn, 3)(fmt.Sprintf("to use in the future supply the flag: --cache %s ", tmpcache))
			dest = tmpcache
		} else {
			return fmt.Errorf("failed to create symbol cache file %s: %v", dest, err)
		}
	}
	if err := f.AddressToSymbol.Save(of); err != nil {
		of.Close()
		// check for out of space error (mounted IPSW dmgs return this)
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && errors.Is(pathErr.Err, syscall.ENOSPC) {
			log.Errorf("failed to create symbol cache file %s (most likely a mounted IPSW dmg): %v", filepath.Base(pathErr.Path), pathErr.Err)
			tmpcache := filepath.Join(os.TempDir(), f.UUID.String()+".a2s")
			of2, err := os.Create(tmpcache)
			if err != nil {
				return fmt.Errorf("failed to create temp cache file: %v", err)
			}
			defer of2.Close()
			utils.Indent(log.Warn, 2)("creating in the tmp folder")
			utils.Indent(log.Warn, 3)(fmt.Sprintf("to use in the future supply the flag: --cache %s ", tmpcache))
			if err := f.AddressToSymbol.Save(of2); err != nil {
				return fmt.Errorf("failed to write addr2sym map to file: %v", err)
			}
			if err := os.Remove(dest); err != nil {
				return fmt.Errorf("failed to remove old cache file %s: %v", dest, err)
			}
			return nil
		}
		return fmt.Errorf("failed to write addr2sym map to file: %v", err)
	}

	return of.Close()
}

// mappedCString copies the NUL-terminated string at off out of an mmap'd cache
// file. It reports false when r is not mapped or no terminator follows off.
func mappedCString(r io.ReaderAt, off uint64) (string, bool) {
	data, ok := mappedBytes(r)
	if !ok || off >= uint64(len(data)) {
		return "", false
	}
	end := bytes.IndexByte(data[off:], 0)
	if end < 0 {
		return "", false
	}
	return string(data[off : off+uint64(end)]), true
}

// GetCString returns a c-string at a given virtual address
func (f *File) GetCString(strVMAdr uint64) (string, error) {

	uuid, strOffset, err := f.GetOffset(strVMAdr)
	if err != nil {
		return "", err
	}

	return f.GetCStringAtOffsetForUUID(uuid, strOffset)
}

// GetCStringAtOffsetForUUID returns a c-string at a given offset
func (f *File) GetCStringAtOffsetForUUID(uuid types.UUID, offset uint64) (string, error) {
	if s, ok := mappedCString(f.r[uuid], offset); ok {
		return s, nil
	}

	sr := io.NewSectionReader(f.r[uuid], int64(offset), 1<<63-1)

	s, err := bufio.NewReader(sr).ReadString('\x00')
	if err != nil {
		return "", fmt.Errorf("failed to ReadString as offset %#x, %v", offset, err)
	}

	if len(s) > 0 {
		return strings.Trim(s, "\x00"), nil
	}

	return "", fmt.Errorf("string not found at offset %#x", offset)
}
