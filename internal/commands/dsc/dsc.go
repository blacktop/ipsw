// Package dsc implements the `dsc` commands
package dsc

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/codesign"
	"github.com/blacktop/go-macho/types"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/plist"
	"github.com/blacktop/ipsw/pkg/symbols"
	"github.com/blacktop/ipsw/pkg/tbd"
)

// ImportedBy is a struct that contains information about which dyld_shared_cache dylibs import a given dylib
// swagger:model
type ImportedBy struct {
	DSC  []string `json:"dsc,omitempty"`
	Apps []string `json:"apps,omitempty"`
}

// Dylib is a struct that contains information about a dyld_shared_cache dylib
// swagger:model
type Dylib struct {
	Index       int    `json:"index,omitempty"`
	Name        string `json:"name,omitempty"`
	Version     string `json:"version,omitempty"`
	UUID        string `json:"uuid,omitempty"`
	LoadAddress uint64 `json:"load_address,omitempty"`
}

// CacheCPU is the Mach-O CPU type/subtype tuple from the dyld_shared_cache header
// (only present in macOS/iOS/etc 27.x+ caches)
// swagger:model
type CacheCPU struct {
	Type       uint32 `json:"type"`
	Subtype    uint32 `json:"subtype"`
	Reserved   uint64 `json:"reserved"`
	CPU        string `json:"cpu,omitempty"`
	SubCPU     string `json:"subcpu,omitempty"`
	SubCPUCaps string `json:"subcpu_caps,omitempty"`
}

// Info is a struct that contains information about a dyld_shared_cache file
// swagger:model
type Info struct {
	Magic              string                                      `json:"magic,omitempty"`
	UUID               string                                      `json:"uuid,omitempty"`
	Platform           string                                      `json:"platform,omitempty"`
	CacheCPU           *CacheCPU                                   `json:"cache_cpu,omitempty"`
	MaxSlide           int                                         `json:"max_slide,omitempty"`
	SubCacheArrayCount int                                         `json:"num_sub_caches,omitempty"`
	SubCacheGroupID    int                                         `json:"sub_cache_group_id,omitempty"`
	SymSubCacheUUID    string                                      `json:"sym_sub_cache_uuid,omitempty"`
	Mappings           map[string][]dyld.CacheMappingWithSlideInfo `json:"mappings,omitempty"`
	CodeSignature      map[string]codesign.CodeSignature           `json:"code_signature,omitempty"`
	Dylibs             []Dylib                                     `json:"dylibs,omitempty"`
}

// Symbol is a struct that contains information about a dyld_shared_cache symbol
// swagger:model
type Symbol struct {
	// The address of the symbol
	Address uint64 `json:"address,omitempty"`
	// The name of the symbol
	Name string `json:"name,omitempty"`
	// The type of the symbol
	Type string `json:"type,omitempty"`
	// The image that contains the symbol
	Image string `json:"image,omitempty"`
	// The lookup pattern used to find the symbol
	//
	// required: true
	Pattern string `json:"pattern,omitempty"`
}

// SymbolLookup is a struct that contains information about a dyld_shared_cache symbol lookup
type SymbolLookup struct {
	// The address of the symbol
	Address uint64 `json:"address,omitempty"`
	// The symbol name
	Symbol string `json:"symbol,omitempty"`
	// The demangled symbol name
	Demanged string `json:"demanged,omitempty"`
	// The DSC mapping name
	Mapping string `json:"mapping,omitempty"`
	// The DSC sub-cache UUID
	UUID string `json:"uuid,omitempty"`
	// Is the symbol in a DSC stub island
	StubIsland bool `json:"stub_island,omitempty"`
	// The DSC sub-cache file extension
	Extension string `json:"ext,omitempty"`
	// The containing image name
	Image string `json:"image,omitempty"`
	// The containing image section
	Section string `json:"section,omitempty"`
	// The containing image segment
	Segment string `json:"segment,omitempty"`
}

// String is a struct that contains information about a dyld_shared_cache string
// swagger:model
type String struct {
	Offset  uint64 `json:"offset,omitempty"`
	Address uint64 `json:"address,omitempty"`
	Mapping string `json:"mapping,omitempty"`
	Image   string `json:"image,omitempty"`
	String  string `json:"string,omitempty"`
}

// swagger:model
type subCache struct {
	// the DSC sub-cache UUID
	UUID string `json:"uuid"`
	// the DSC sub-cache file extension
	Extension string `json:"ext"`
	// the DSC sub-cache mapping name
	Mapping string `json:"mapping"`
}

// swagger:model
type offset struct {
	// the file offset in the DSC sub-cache
	Offset uint64 `json:"offset"`
	// the DSC sub-cache
	// swagger:allOf
	SubCache subCache `json:"sub_cache"`
}

// Offset is a struct that contains information about a dyld_shared_cache offset
// swagger:model
type Offset struct {
	// the file offset
	File *offset `json:"file,omitempty"`
	// the vmcache offset
	Cache *offset `json:"cache,omitempty"`
}

// swagger:model
type address struct {
	// the offset in the DSC sub-cache
	Address uint64 `json:"address"`
	// the DSC sub-cache
	// swagger:allOf
	SubCache subCache `json:"sub_cache"`
}

// Address is a struct that contains information about a dyld_shared_cache address
// swagger:model
type Address struct {
	// the virtual addresses
	// swagger:allOf
	Files []*address `json:"files,omitempty"`
	// the vmcache address
	// swagger:allOf
	Cache *address `json:"cache,omitempty"`
}

// ConvertAddressToOffset converts a dyld_shared_cache address to an offset
func ConvertAddressToOffset(f *dyld.File, addr uint64) (*Offset, error) {

	uuid, off, err := f.GetOffset(addr)
	if err != nil {
		return nil, err
	}

	o := &Offset{
		File: &offset{
			Offset: off,
			SubCache: subCache{
				UUID: uuid.String(),
			},
		},
	}

	m, err := f.GetMappingForOffsetForUUID(uuid, off)
	if err != nil {
		return nil, err
	}

	o.File.SubCache.Mapping = m.Name

	if f.IsDyld4 {
		o.File.SubCache.Extension, _ = f.GetSubCacheExtensionFromUUID(uuid)
	}

	if f.Headers[f.UUID].CacheType == dyld.CacheTypeUniversal {
		uuid, off, err := f.GetCacheOffsetFromAddress(addr)
		if err != nil {
			return nil, err
		}
		o.Cache = &offset{
			Offset: off,
			SubCache: subCache{
				UUID: uuid.String(),
			},
		}

		if m, err := f.GetMappingForOffsetForUUID(uuid, o.File.Offset); err == nil {
			o.Cache.SubCache.Mapping = m.Name
		} else {
			o.Cache.SubCache.Mapping = "?"
		}

		if f.IsDyld4 {
			o.Cache.SubCache.Extension, _ = f.GetSubCacheExtensionFromUUID(uuid)
		}
	}

	return o, nil
}

// ConvertOffsetToAddress converts a dyld_shared_cache offset to an address
func ConvertOffsetToAddress(f *dyld.File, offset uint64) (*Address, error) {
	a := &Address{}

	for uuid := range f.MappingsWithSlideInfo {
		addr, err := f.GetVMAddressForUUID(uuid, offset)
		if err != nil {
			continue
		}
		aa := &address{
			Address: addr,
			SubCache: subCache{
				UUID: uuid.String(),
			},
		}
		// break
		uuid, m, err := f.GetMappingForVMAddress(aa.Address)
		if err != nil {
			return nil, err
		}

		aa.SubCache.Mapping = m.Name

		if f.IsDyld4 {
			aa.SubCache.Extension, _ = f.GetSubCacheExtensionFromUUID(uuid)
		}
		a.Files = append(a.Files, aa)
	}

	if f.Headers[f.UUID].CacheType == dyld.CacheTypeUniversal {
		uuid, addr, err := f.GetCacheVMAddress(offset)
		if err != nil {
			return nil, err
		}
		a.Cache = &address{
			Address: addr,
			SubCache: subCache{
				UUID: uuid.String(),
			},
		}

		if _, m, err := f.GetMappingForVMAddress(addr); err == nil {
			a.Cache.SubCache.Mapping = m.Name
		} else {
			a.Cache.SubCache.Mapping = "?"
		}

		if f.IsDyld4 {
			a.Cache.SubCache.Extension, _ = f.GetSubCacheExtensionFromUUID(uuid)
		}
	}

	return a, nil
}

// LookupSymbol returns a dyld_shared_cache symbol for an address
func LookupSymbol(f *dyld.File, addr uint64) (*SymbolLookup, error) {
	var secondAttempt bool

	sym := &SymbolLookup{
		Address: addr,
	}
	setSymbol := func(name string) (*SymbolLookup, error) {
		sym.Symbol = name
		sym.Demanged = symbols.DemangleSymbolName(name)
		return sym, nil
	}

	uuid, mapping, err := f.GetMappingForVMAddress(addr)
	if err != nil {
		return nil, err
	}

	sym.UUID = uuid.String()
	sym.Mapping = mapping.Name

	sym.Extension, _ = f.GetSubCacheExtensionFromUUID(uuid)
	if f.Headers[uuid].ImagesCount == 0 && f.Headers[uuid].ImagesCountOld == 0 {
		sym.StubIsland = true
	}

	// Default segment from mapping (refined below if an image is found)
	sym.Segment = mapping.Name

retry:
	if image, err := f.GetImageContainingVMAddr(addr); err == nil {
		m, err := image.GetMacho()
		if err != nil {
			return nil, err
		}
		defer m.Close()

		// Only set image/segment/section on first attempt;
		// on retry (pointer deref) we want to keep the original address's location.
		if !secondAttempt {
			sym.Image = image.Name

			if s := m.FindSegmentForVMAddr(addr); s != nil {
				sym.Segment = s.Name
				if s.Nsect > 0 {
					if c := m.FindSectionForVMAddr(addr); c != nil {
						sym.Section = c.Name
					}
				}
			}
		}

		// Load all symbols (skip if cache already loaded)
		if !f.SymCacheLoaded {
			if err := image.Analyze(); err != nil {
				return nil, err
			}
		}

		if fn, err := m.GetFunctionForVMAddr(addr); err == nil {
			delta := ""
			if addr-fn.StartAddr != 0 {
				delta = fmt.Sprintf(" + %d", addr-fn.StartAddr)
			}
			if symName, ok := f.AddressToSymbol.Get(fn.StartAddr); ok {
				if secondAttempt {
					symName = symbols.PrefixPointer + symName
				}
				return setSymbol(fmt.Sprintf("%s%s", symName, delta))
			}
			if secondAttempt {
				return setSymbol(fmt.Sprintf("%sfunc_%x%s", symbols.PrefixPointer, fn.StartAddr, delta))
			}
			return setSymbol(fmt.Sprintf("func_%x%s", fn.StartAddr, delta))
		}

		if cstr, ok := m.IsCString(addr); ok {
			if secondAttempt {
				return setSymbol(fmt.Sprintf("%s%#v", symbols.PrefixPointer, cstr))
			}
			return setSymbol(fmt.Sprintf("%#v", cstr))
		}
	}

	if symName, ok := f.AddressToSymbol.Get(addr); ok {
		if secondAttempt {
			symName = symbols.PrefixPointer + symName
		}
		return setSymbol(symName)
	}

	if secondAttempt {
		return setSymbol("?")
	}

	ptr, err := f.ReadPointerAtAddress(addr)
	if err != nil {
		return nil, err
	}

	if f.SlideInfo.SlidePointer(ptr) == 0 {
		return setSymbol("?")
	}

	utils.Indent(log.Debug, 2)(fmt.Sprintf("no symbol found (trying again with %#x as a pointer to %#x)", addr, f.SlideInfo.SlidePointer(ptr)))

	addr = f.SlideInfo.SlidePointer(ptr)

	secondAttempt = true

	goto retry
}

// DirectLookupSymbol resolves a symbol for an address without needing the a2s cache.
// It uses binary search to find the image, then searches only that image's
// symtab, export trie, and DSC local symbols for the symbol name.
func DirectLookupSymbol(f *dyld.File, addr uint64) (*SymbolLookup, error) {
	var secondAttempt bool

	sym := &SymbolLookup{
		Address: addr,
	}
	setSymbol := func(name string) (*SymbolLookup, error) {
		sym.Symbol = name
		sym.Demanged = symbols.DemangleSymbolName(name)
		return sym, nil
	}

	uuid, mapping, err := f.GetMappingForVMAddress(addr)
	if err != nil {
		return nil, err
	}

	sym.UUID = uuid.String()
	sym.Mapping = mapping.Name

	sym.Extension, _ = f.GetSubCacheExtensionFromUUID(uuid)
	if f.Headers[uuid].ImagesCount == 0 && f.Headers[uuid].ImagesCountOld == 0 {
		sym.StubIsland = true
	}

	// Default segment from mapping (refined below if an image is found)
	sym.Segment = mapping.Name

retry:
	// Try fast __TEXT binary search first, fall back to full segment scan
	image, err := f.GetImageContainingTextAddr(addr)
	if err != nil {
		image, err = f.GetImageContainingVMAddr(addr)
	}
	if err == nil {
		m, err := image.GetMacho()
		if err != nil {
			return nil, err
		}
		defer m.Close()

		// Only set image/segment/section on first attempt;
		// on retry (pointer deref) we want to keep the original address's location.
		if !secondAttempt {
			sym.Image = image.Name

			if s := m.FindSegmentForVMAddr(addr); s != nil {
				sym.Segment = s.Name
				if s.Nsect > 0 {
					if c := m.FindSectionForVMAddr(addr); c != nil {
						sym.Section = c.Name
					}
				}
			}
		}

		// Find the function containing this address
		if fn, err := m.GetFunctionForVMAddr(addr); err == nil {
			delta := ""
			if addr-fn.StartAddr != 0 {
				delta = fmt.Sprintf(" + %d", addr-fn.StartAddr)
			}
			// Search symtab + export trie for the function start address
			if syms, err := m.FindAddressSymbols(fn.StartAddr); err == nil {
				for _, s := range syms {
					if s.Name != "<redacted>" && s.Name != "" {
						name := s.Name
						if secondAttempt {
							name = symbols.PrefixPointer + name
						}
						return setSymbol(fmt.Sprintf("%s%s", name, delta))
					}
				}
			}
			// Search DSC local symbols for this image
			if name, err := image.FindLocalSymbolAtAddr(fn.StartAddr); err == nil && name != "" {
				if secondAttempt {
					name = symbols.PrefixPointer + name
				}
				return setSymbol(fmt.Sprintf("%s%s", name, delta))
			}
			if secondAttempt {
				return setSymbol(fmt.Sprintf("%sfunc_%x%s", symbols.PrefixPointer, fn.StartAddr, delta))
			}
			return setSymbol(fmt.Sprintf("func_%x%s", fn.StartAddr, delta))
		}

		if cstr, ok := m.IsCString(addr); ok {
			if secondAttempt {
				return setSymbol(fmt.Sprintf("%s%#v", symbols.PrefixPointer, cstr))
			}
			return setSymbol(fmt.Sprintf("%#v", cstr))
		}

		// Try stub resolution (__stubs, __auth_stubs)
		if _, targetName, err := image.ResolveStubAtAddr(addr); err == nil && targetName != "" {
			name := fmt.Sprintf("%s%s", symbols.PrefixJump, targetName)
			if secondAttempt {
				name = symbols.PrefixPointer + name
			}
			return setSymbol(name)
		}
	}

	// Try exact address match in symtab/locals (for non-function addresses)
	if image != nil {
		m, _ := image.GetMacho()
		if m != nil {
			defer m.Close()
			if syms, err := m.FindAddressSymbols(addr); err == nil {
				for _, s := range syms {
					if s.Name != "<redacted>" && s.Name != "" {
						name := s.Name
						if secondAttempt {
							name = symbols.PrefixPointer + name
						}
						return setSymbol(name)
					}
				}
			}
		}
		if name, err := image.FindLocalSymbolAtAddr(addr); err == nil && name != "" {
			if secondAttempt {
				name = symbols.PrefixPointer + name
			}
			return setSymbol(name)
		}
	}

	if secondAttempt {
		return setSymbol("?")
	}

	ptr, err := f.ReadPointerAtAddress(addr)
	if err != nil {
		return nil, err
	}

	if f.SlideInfo.SlidePointer(ptr) == 0 {
		return setSymbol("?")
	}

	utils.Indent(log.Debug, 2)(fmt.Sprintf("no symbol found (trying again with %#x as a pointer to %#x)", addr, f.SlideInfo.SlidePointer(ptr)))

	addr = f.SlideInfo.SlidePointer(ptr)

	secondAttempt = true

	goto retry
}

// GetDylibsThatImport returns a list of dylibs that import the given dylib
func GetDylibsThatImport(f *dyld.File, name string) (*ImportedBy, error) {
	var importedBy ImportedBy

	image, err := f.Image(name)
	if err != nil {
		return nil, fmt.Errorf("dylib not in DSC: %v", err)
	}

	if f.SupportsDylibPrebuiltLoader() {
		for _, img := range f.Images {
			pbl, err := f.GetDylibPrebuiltLoader(img.Name)
			if err != nil {
				return nil, fmt.Errorf("failed to get prebuilt loader for %s: %v", filepath.Base(img.Name), err)
			}
			for _, dep := range pbl.Dependents {
				if strings.EqualFold(dep.Name, image.Name) {
					importedBy.DSC = append(importedBy.DSC, img.Name)
				}
			}
		}
	} else {
		for _, img := range f.Images {
			m, err := img.GetPartialMacho()
			if err != nil {
				return nil, fmt.Errorf("failed to create partial MachO for image %s: %v", filepath.Base(img.Name), err)
			}
			for _, imp := range m.ImportedLibraries() {
				if strings.EqualFold(imp, image.Name) {
					importedBy.DSC = append(importedBy.DSC, img.Name)
				}
			}
			m.Close()
		}
	}

	if f.SupportsProgramTrie() {
		if err := f.ForEachLaunchLoaderSet(func(execPath string, pset *dyld.PrebuiltLoaderSet) {
			for _, loader := range pset.Loaders {
				for _, dep := range loader.Dependents {
					if strings.EqualFold(dep.Name, image.Name) {
						if execPath != loader.Path {
							importedBy.Apps = append(importedBy.Apps, fmt.Sprintf("%s (%s)", execPath, loader.Path))
						} else {
							importedBy.Apps = append(importedBy.Apps, execPath)
						}
					}
				}
			}
		}); err != nil {
			return nil, fmt.Errorf("failed to get prebuilt loader set: %v", err)
		}
	}

	return &importedBy, nil
}

// GetInfo returns a Info struct for a given dyld_shared_cache file
func GetInfo(f *dyld.File) (*Info, error) {
	info := &Info{
		Magic:    f.Headers[f.UUID].Magic.String(),
		UUID:     f.UUID.String(),
		Platform: f.Headers[f.UUID].Platform.String(),
		MaxSlide: int(f.Headers[f.UUID].MaxSlide),
	}

	if hdr := f.Headers[f.UUID]; hdr.HasCacheCPUFields() {
		info.CacheCPU = &CacheCPU{
			Type:       uint32(hdr.CacheCPUType),
			Subtype:    uint32(hdr.CacheCPUSubtype),
			Reserved:   hdr.CacheCPUReserved,
			CPU:        hdr.CacheCPUType.String(),
			SubCPU:     hdr.CacheCPUSubtype.String(hdr.CacheCPUType),
			SubCPUCaps: hdr.CacheCPUSubtype.Capabilities(hdr.CacheCPUType),
		}
	}

	info.Mappings = make(map[string][]dyld.CacheMappingWithSlideInfo)

	for u, mp := range f.MappingsWithSlideInfo {
		for _, m := range mp {
			info.Mappings[u.String()] = append(info.Mappings[u.String()], *m)
		}
	}

	sigs, err := f.AllCodeSignatures()
	if err != nil {
		return nil, err
	}
	info.CodeSignature = make(map[string]codesign.CodeSignature, len(sigs))
	for u, cs := range sigs {
		info.CodeSignature[u.String()] = *cs
	}

	for idx, img := range f.Images {
		m, err := img.GetPartialMacho()
		if err != nil {
			continue
			// return fmt.Errorf("failed to create partial MachO for image %s: %v", img.Name, err)
		}
		var version, imgUUID string
		if sv := m.SourceVersion(); sv != nil {
			version = sv.Version.String()
		}
		if u := m.UUID(); u != nil {
			imgUUID = u.String()
		}
		info.Dylibs = append(info.Dylibs, Dylib{
			Index:       idx + 1,
			Name:        img.Name,
			Version:     version,
			UUID:        imgUUID,
			LoadAddress: img.Info.Address,
		})
		m.Close()
	}

	return info, nil
}

// GetSymbols returns a list of symbols from a dyld_shared_cache file for a given list of lookup symbol structs
func GetSymbols(f *dyld.File, lookups []Symbol) ([]Symbol, error) {
	var syms []Symbol

	// group syms by image
	sym2imgs := make(map[string][]Symbol)
	for _, lookup := range lookups {
		if len(lookup.Pattern) == 0 {
			return nil, fmt.Errorf("'pattern' cannot be empty ('pattern' field can just be the name of the symbol): %#v", lookup)
		}
		if len(lookup.Image) > 0 {
			image, err := f.Image(lookup.Image)
			if err != nil {
				return nil, fmt.Errorf("failed to get image %s: %v", lookup.Image, err)
			}
			sym2imgs[image.Name] = append(sym2imgs[image.Name], lookup)
		} else {
			sym2imgs["unknown"] = append(sym2imgs["unknown"], lookup)
		}
	}

	for imageName, lookups := range sym2imgs {
		if imageName == "unknown" {
			for _, lookup := range lookups {
				re, err := regexp.Compile(lookup.Pattern)
				if err != nil {
					return nil, fmt.Errorf("invalid regex for %v: %w", lookup, err)
				}
				for _, image := range f.Images {
					m, err := image.GetPartialMacho()
					if err != nil {
						return nil, err
					}
					if err := image.ParseLocalSymbols(false); err != nil {
						return nil, err
					}
					for _, lsym := range image.LocalSymbols {
						if re.MatchString(lsym.Name) {
							var sec string
							if lsym.Sect > 0 && int(lsym.Sect) <= len(m.Sections) {
								sec = fmt.Sprintf("%s.%s", m.Sections[lsym.Sect-1].Seg, m.Sections[lsym.Sect-1].Name)
							}
							syms = append(syms, Symbol{
								Name:    lsym.Name,
								Address: lsym.Value,
								Type:    lsym.Type.String(sec),
								Image:   filepath.Base(image.Name),
							})
						}
					}
					if err := image.ParsePublicSymbols(false); err != nil {
						return nil, err
					}
					for _, sym := range image.PublicSymbols {
						if re.MatchString(sym.Name) {
							syms = append(syms, Symbol{
								Name:    sym.Name,
								Address: sym.Address,
								Type:    sym.Type,
								Image:   filepath.Base(image.Name),
							})
						}
					}
				}
			}
		} else { // image is known
			image, err := f.Image(imageName)
			if err != nil {
				return nil, err
			}
			for _, lookup := range lookups {
				re, err := regexp.Compile(lookup.Pattern)
				if err != nil {
					return nil, fmt.Errorf("invalid regex for %v: %w", lookup, err)
				}
				m, err := image.GetPartialMacho()
				if err != nil {
					return nil, err
				}
				if err := image.ParseLocalSymbols(false); err != nil {
					return nil, err
				}
				for _, lsym := range image.LocalSymbols {
					if re.MatchString(lsym.Name) {
						var sec string
						if lsym.Sect > 0 && int(lsym.Sect) <= len(m.Sections) {
							sec = fmt.Sprintf("%s.%s", m.Sections[lsym.Sect-1].Seg, m.Sections[lsym.Sect-1].Name)
						}
						syms = append(syms, Symbol{
							Name:    lsym.Name,
							Address: lsym.Value,
							Type:    lsym.Type.String(sec),
							Image:   filepath.Base(image.Name),
						})
					}
				}
				if err := image.ParsePublicSymbols(false); err != nil {
					return nil, err
				}
				for _, sym := range image.PublicSymbols {
					if re.MatchString(sym.Name) {
						syms = append(syms, Symbol{
							Name:    sym.Name,
							Address: sym.Address,
							Type:    sym.Type,
							Image:   filepath.Base(image.Name),
						})
					}
				}
			}
		}
	}

	return syms, nil
}

// GetStrings returns the strings of a dyld_shared_cache that contain any of the given
// strings, grouped by search string, then by cache file and offset.
func GetStrings(f *dyld.File, in ...string) ([]String, error) {
	var strs []String

	if len(in) == 0 {
		return nil, fmt.Errorf("search strings cannot be empty")
	}

	searches := make([][]byte, len(in))
	for i, search := range in {
		searches[i] = []byte(search)
	}
	found, err := f.SearchMany(searches)
	if err != nil {
		return nil, fmt.Errorf("failed to search for pattern: %v", err)
	}

	uuids := cacheFileOrder(f, found)
	for i := range searches {
		for _, uuid := range uuids {
			for _, match := range found[uuid][i] {
				strs = append(strs, stringAtOffset(f, uuid, match))
			}
		}
	}

	return strs, nil
}

// cacheFileOrder orders the cache files of found: the main cache, the subcaches in
// header order, then any other file by UUID.
func cacheFileOrder(f *dyld.File, found map[types.UUID][][]uint64) []types.UUID {
	known := []types.UUID{f.UUID}
	for _, sc := range f.SubCacheInfo {
		known = append(known, sc.UUID)
	}
	rank := func(uuid types.UUID) int {
		if i := slices.Index(known, uuid); i >= 0 {
			return i
		}
		return len(known)
	}
	return slices.SortedFunc(maps.Keys(found), func(a, b types.UUID) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), bytes.Compare(a[:], b[:]))
	})
}

// stringAtOffset describes the string at a cache file offset.
func stringAtOffset(f *dyld.File, uuid types.UUID, offset uint64) String {
	s := String{Offset: offset}
	mapping, mappingErr := f.GetMappingForOffsetForUUID(uuid, offset)
	if mappingErr == nil {
		s.Mapping = mapping.Name
	}
	if sc := f.GetSubCacheInfo(uuid); sc != nil {
		if mappingErr == nil {
			s.Mapping += ", "
		}
		s.Mapping += fmt.Sprintf("sub_cache (%s)", sc.Extention)
	}
	if str, err := f.GetCStringAtOffsetForUUID(uuid, offset); err == nil {
		s.String = strings.TrimSuffix(strings.TrimSpace(str), "\n")
	}
	if addr, err := f.GetVMAddressForUUID(uuid, offset); err == nil {
		s.Address = addr
		if image, err := f.GetImageContainingVMAddr(addr); err == nil {
			s.Image = filepath.Base(image.Name)
		}
	}
	return s
}

// GetStringsRegex returns the C strings, CFStrings and Swift small string literals that match
// pattern. Matches are grouped by image in cache order. Each scanned image is freed.
func GetStringsRegex(f *dyld.File, pattern string) ([]String, error) {
	if len(pattern) == 0 {
		return nil, fmt.Errorf("'pattern' cannot be empty")
	}

	strRE, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex: %w", err)
	}

	if len(f.Images) > 0 {
		// Older caches parse the libobjc image to answer this. Do it before the workers start, so
		// none of them touches an image another one is scanning. GetMacho reports any failure.
		_, _ = f.GetOptimizations()
	}

	return scanImages(f.Images, func(img *dyld.CacheImage) ([]String, error) {
		return stringsInImage(f, img, strRE)
	})
}

// maxStringWorkers bounds how many parsed images are held in memory at once.
const maxStringWorkers = 8

// scanImages runs scan on every image concurrently and joins the results in image order.
func scanImages(
	images []*dyld.CacheImage, scan func(*dyld.CacheImage) ([]String, error),
) ([]String, error) {
	results, err := runWorkers(images, maxStringWorkers, scan)
	if err != nil {
		return nil, err
	}
	return slices.Concat(results...), nil
}

// stringsInImage returns the strings in img that match re and frees img.
func stringsInImage(f *dyld.File, img *dyld.CacheImage, re *regexp.Regexp) ([]String, error) {
	defer img.Free()

	m, err := img.GetMacho()
	if err != nil {
		return nil, fmt.Errorf("failed to create MachO for image %s: %v", img.Name, err)
	}

	strs, err := sectionStrings(f, m, re)
	if err != nil {
		return nil, err
	}
	if cfstrs, err := m.GetCFStrings(); err == nil {
		for _, cfstr := range cfstrs {
			if re.MatchString(cfstr.Name) {
				strs = append(strs, String{Address: cfstr.Address, String: cfstr.Name})
			}
		}
	}
	strs = append(strs, swiftStrings(m, re)...)

	name := filepath.Base(img.Name)
	for i := range strs {
		strs[i].Image = name
	}

	return strs, nil
}

// sectionStrings returns the matching strings in the C string and __TEXT.__const sections of m.
func sectionStrings(f *dyld.File, m *macho.File, re *regexp.Regexp) ([]String, error) {
	var strs []String

	for _, sec := range m.Sections {
		isTextConst := sec.Seg == "__TEXT" && sec.Name == "__const"
		if !sec.Flags.IsCstringLiterals() && !isTextConst {
			continue
		}
		uuid, off, err := f.GetOffset(sec.Addr)
		if err != nil {
			return nil, fmt.Errorf("failed to get offset for %s.%s: %v", sec.Seg, sec.Name, err)
		}
		dat, err := readExtent(f, uuid, off, sec.Size)
		if err != nil {
			return nil, fmt.Errorf("failed to read cstrings in %s.%s: %v", sec.Seg, sec.Name, err)
		}
		strs = append(strs, matchCStrings(dat, sec.Addr, isTextConst, re)...)
	}

	return strs, nil
}

// readExtent reads size bytes at offset in the cache file uuid. The size comes from an image
// header, so it reads the last byte first to prove that the file holds the extent before
// allocating it.
func readExtent(f *dyld.File, uuid types.UUID, offset, size uint64) ([]byte, error) {
	if offset > math.MaxInt64 || size > math.MaxInt64-offset {
		return nil, fmt.Errorf("size %#x at offset %#x exceeds the file offset range", size, offset)
	}
	if size > 0 {
		if _, err := f.ReadBytesForUUID(uuid, int64(offset+size-1), 1); err != nil {
			return nil, fmt.Errorf("size %#x at offset %#x exceeds the file: %w", size, offset, err)
		}
	}
	return f.ReadBytesForUUID(uuid, int64(offset), size)
}

// matchCStrings returns the non-empty NUL-terminated strings in data that match re, where data
// starts at address base. Trailing bytes without a terminator are ignored.
func matchCStrings(data []byte, base uint64, asciiOnly bool, re *regexp.Regexp) []String {
	var strs []String

	for start := 0; ; {
		n := bytes.IndexByte(data[start:], 0)
		if n < 0 {
			return strs
		}
		b := data[start : start+n]
		if n > 0 && (!asciiOnly || isASCII(b)) && re.Match(b) {
			strs = append(strs, String{Address: base + uint64(start), String: string(b)})
		}
		start += n + 1
	}
}

// isASCII is utils.IsASCII for bytes, so that callers need not allocate a string.
func isASCII(b []byte) bool {
	for _, c := range b {
		if (c < ' ' || c > '~') && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return true
}

// swiftStrings returns the matching Swift small string literals in m, ordered by address.
func swiftStrings(m *macho.File, re *regexp.Regexp) []String {
	info, err := m.GetObjCImageInfo()
	if err != nil || info == nil || !info.HasSwift() {
		return nil
	}
	found, err := mcmd.FindSwiftStrings(m)
	if err != nil {
		return nil
	}
	return matchSwiftStrings(found, re)
}

// matchSwiftStrings returns the entries of found that match re, ordered by address.
func matchSwiftStrings(found map[uint64]string, re *regexp.Regexp) []String {
	var strs []String

	for addr, s := range found {
		if re.MatchString(s) {
			strs = append(strs, String{Address: addr, String: s})
		}
	}
	slices.SortFunc(strs, func(a, b String) int {
		return cmp.Or(cmp.Compare(a.Address, b.Address), cmp.Compare(a.String, b.String))
	})

	return strs
}

// GetWebkitVersion returns the WebKit version from a dyld_shared_cache file
func GetWebkitVersion(f *dyld.File) (string, error) {
	image, err := f.Image("/System/Library/Frameworks/WebKit.framework/WebKit")
	if err != nil {
		return "", fmt.Errorf("image not in DSC: %w", err)
	}

	m, err := image.GetPartialMacho()
	if err != nil {
		return "", fmt.Errorf("failed to create MachO for image %s: %v", image.Name, err)
	}

	return m.SourceVersion().Version.String(), nil
}

func GetUserAgent(f *dyld.File, sysVer *plist.SystemVersion) (string, error) {
	// NOTES:
	// This calls WebCore::standardUserAgentWithApplicationName (which has iOS and Maco variants)
	//    - which reads the SystemVersion.plist to get the OS version and replaces `.` with `_`
	// Which is called by MobileSafari.app via
	//    -[WKWebViewConfiguration setApplicationNameForUserAgent:_SFApplicationNameForUserAgent()];
	//	      - `_SFApplicationNameForUserAgent` is in the MobileSafari framework
	//        - which reads the Safari version from it's SFClass bundle aka it's Info.plist `CFBundleShortVersion` string key
	//        - and uses that in the fmt string `"Version/%@ Mobile/15E148 Safari/604.1"` which gets used as the `applicationName` in the `standardUserAgentWithApplicationName` func
	// The last piece of the puzzle is it get's the device name from _isClassic or MGCopyAnswer("DeviceName")
	// It then uses all that info to build the string:
	// makeString("Mozilla/5.0 (", deviceNameForUserAgent(), "; CPU ", osNameForUserAgent(), " ", osVersion, " like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)", separator, applicationName);
	//
	// image, err := f.Image("WebKit")
	// if err != nil {
	// 	return "", fmt.Errorf("image not in DSC: %v", err)
	// }

	// m, err := image.GetPartialMacho()
	// if err != nil {
	// 	return "", fmt.Errorf("failed to create MachO for image %s: %v", image.Name, err)
	// }
	return "", nil
}

// OpenFromIPSWForDevice opens the caches from the selected product type or board's SystemOS image.
func OpenFromIPSWForDevice(
	ipswPath, pemDB, device string, driverKit, all bool,
) (*mount.Context, []*dyld.File, error) {
	ctx, err := mount.DmgInIPSW(ipswPath, "sys", &mount.Config{PemDB: pemDB, Device: device})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to mount IPSW: %w", err)
	}

	fs, err := openMountedDSCs(ctx.MountPoint, driverKit, all, dyld.Open,
		func() error { return releaseMount(ctx) })
	if err != nil {
		return nil, nil, err
	}
	return ctx, fs, nil
}

// releaseMount unmounts ctx, unless it was mounted before and is still in use.
func releaseMount(ctx *mount.Context) error {
	if ctx.AlreadyMounted {
		return nil
	}
	return ctx.Unmount()
}

// openMountedDSCs opens the caches under mountPoint. When it fails, it closes
// those it opened and then unmounts.
func openMountedDSCs(
	mountPoint string, driverKit, all bool,
	open func(string) (*dyld.File, error), unmount func() error,
) (fs []*dyld.File, err error) {
	defer func() {
		if err == nil {
			return
		}
		for _, f := range fs {
			err = errors.Join(err, f.Close())
		}
		fs, err = nil, errors.Join(err, unmount())
	}()

	dscs, err := dyld.GetDscPathsInMount(mountPoint, driverKit, all)
	if err != nil {
		return nil, fmt.Errorf("failed to get DSC paths in %s: %w", mountPoint, err)
	}
	if len(dscs) == 0 {
		return nil, fmt.Errorf("no DSCs found in IPSW mount %s", mountPoint)
	}
	for _, dsc := range dscs {
		if len(filepath.Ext(dsc)) == 0 {
			f, err := open(dsc)
			if err != nil {
				return fs, fmt.Errorf("failed to open DSC: %w", err)
			}
			fs = append(fs, f)
		}
	}
	return fs, nil
}

func GetTBD(f *dyld.File, dylib string, generic bool) (string, error) {
	image, err := f.Image(dylib)
	if err != nil {
		return "", fmt.Errorf("image not in DSC: %v", err)
	}

	m, err := image.GetMacho()
	if err != nil {
		return "", fmt.Errorf("failed to get macho from image: %v", err)
	}
	defer m.Close()

	var reexports []string
	if rexps := m.GetLoadsByName("LC_REEXPORT_DYLIB"); len(rexps) > 0 {
		for _, rexp := range rexps {
			reexports = append(reexports, rexp.(*macho.ReExportDylib).Name)
		}
	}

	t, err := tbd.NewTBD(image, reexports, generic)
	if err != nil {
		return "", fmt.Errorf("failed to create tbd file for %s: %v", dylib, err)
	}

	outTBD, err := t.Generate()
	if err != nil {
		return "", fmt.Errorf("failed to create tbd file for %s: %v", dylib, err)
	}

	if rexps := m.GetLoadsByName("LC_REEXPORT_DYLIB"); len(rexps) > 0 {
		for _, rexp := range rexps {
			image, err := f.Image(rexp.(*macho.ReExportDylib).Name)
			if err != nil {
				return "", fmt.Errorf("image not in DSC: %v", err)
			}
			t, err := tbd.NewTBD(image, nil, generic)
			if err != nil {
				return "", fmt.Errorf("failed to create tbd file for %s: %v", dylib, err)
			}

			rexpOut, err := t.Generate()
			if err != nil {
				return "", fmt.Errorf("failed to create tbd file for %s: %v", dylib, err)
			}
			outTBD += rexpOut
		}
	}

	outTBD += "...\n"

	return outTBD, nil
}
