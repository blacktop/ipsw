package syms

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/ent"
	"github.com/blacktop/ipsw/internal/commands/extract"
	"github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/internal/db"
	"github.com/blacktop/ipsw/internal/model"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/kernelcache"
	"github.com/blacktop/ipsw/pkg/signature"
)

const (
	// kernelSpaceBit is set on every kernel virtual address (0xfffffe... on
	// arm64, 0xffffff8... on x86_64) and never on a user-space one.
	kernelSpaceBit uint64 = 1 << 63
	highestBitMask uint64 = ^kernelSpaceBit
	isKernelMask   uint64 = 1 << 62
)

// scanConfig selects which sources of an IPSW a scan walks.
type scanConfig struct {
	Device     string
	Info       *info.Info // pre-parsed IPSW metadata; nil parses IPSW for DSC/filesystem scans, exact kernel extraction requires it
	IPSW       string
	PemDB      string
	SigsDir    string
	Kernel     bool
	DSC        bool
	FileSystem bool
	Facts      scanFactsVisitor
	Collection *factsCollection
}

// scanImage is a single Mach-O image surfaced while scanning an IPSW, paired
// with the extra metadata the streaming JSONL emitter needs but the persisted
// model does not carry (arch/cpu, parent DSC/kernelcache identity).
//
// Macho is normalized exactly as the daemon database stores it, so the symbol
// start/end values are byte-identical whether they are persisted or streamed.
type scanImage struct {
	Macho             *model.Macho                   // nil for a "dsc" container event
	Kind              string                         // "dsc", "dylib", "kext", "kernel", or "macho"
	CPU               string                         // lowercase arch slice, e.g. "arm64e"
	Arch              string                         // lowercase arch slice, e.g. "arm64e"
	DSCUUID           string                         // parent DSC UUID ("dsc" + "dylib")
	SharedRegionStart uint64                         // parent DSC shared region start ("dsc")
	IsFileset         bool                           // kernel image is a fileset container, not a loadable kernel Mach-O
	KernelUUID        string                         // parent kernelcache UUID ("kext")
	KernelVersion     string                         // kernelcache version ("kernel")
	KernelPath        string                         // canonical path of a file-system kernel ("macho"), see fileSystemKernelPath
	ComponentPath     string                         // BuildManifest path: v3 kernels, v4 every source
	VolumeLabel       string                         // exact source volume label for file-system Mach-Os
	SliceSelection    *comparisonFactsSliceSelection // filesystem facts occurrence selection; nil for other sources
}

// scanVisitor is invoked once per image (and once per DSC container) as an IPSW
// is walked. Returning an error aborts the scan.
type scanVisitor func(*scanImage) error

// scanFactsVisitor observes an image while its source Mach-O is still open and
// before the symbol stream's enrichment is assembled. Nil keeps the ordinary
// scan path free of comparison hashing and entitlement parsing.
type scanFactsVisitor func(*scanImage, *macho.File) error

// dbAccumulator is a scanVisitor that rebuilds the nested model graph the daemon
// database persists, preserving the exact structure the previous Scan produced.
type dbAccumulator struct {
	ipsw *model.Ipsw
	dscs map[string]*model.DyldSharedCache
	kcs  map[string]*model.Kernelcache
}

func newDBAccumulator(ipsw *model.Ipsw) *dbAccumulator {
	return &dbAccumulator{
		ipsw: ipsw,
		dscs: make(map[string]*model.DyldSharedCache),
		kcs:  make(map[string]*model.Kernelcache),
	}
}

func (a *dbAccumulator) visit(img *scanImage) error {
	switch img.Kind {
	case "dsc":
		if _, ok := a.dscs[img.DSCUUID]; !ok {
			cache := &model.DyldSharedCache{UUID: img.DSCUUID, SharedRegionStart: img.SharedRegionStart}
			a.dscs[img.DSCUUID] = cache
			a.ipsw.DSCs = append(a.ipsw.DSCs, cache)
		}
	case "dylib":
		cache, ok := a.dscs[img.DSCUUID]
		if !ok {
			return fmt.Errorf("dylib %s references unknown DSC %s", img.Macho.UUID, img.DSCUUID)
		}
		cache.Images = append(cache.Images, img.Macho)
	case "kernel":
		kc, ok := a.kcs[img.Macho.UUID]
		if !ok {
			kc = &model.Kernelcache{UUID: img.Macho.UUID, Version: img.KernelVersion}
			a.kcs[img.Macho.UUID] = kc
			a.ipsw.Kernels = append(a.ipsw.Kernels, kc)
		}
		// A non-fileset kernel is both the cache container and its only kext.
		if !img.IsFileset {
			kc.Kexts = append(kc.Kexts, img.Macho)
		}
	case "kext":
		kc, ok := a.kcs[img.KernelUUID]
		if !ok {
			return fmt.Errorf("kext %s references unknown kernelcache %s", img.Macho.UUID, img.KernelUUID)
		}
		kc.Kexts = append(kc.Kexts, img.Macho)
	case "macho":
		a.ipsw.FileSystem = append(a.ipsw.FileSystem, img.Macho)
	default:
		return fmt.Errorf("unknown scan image kind: %q", img.Kind)
	}
	return nil
}

func appendModelSymbol(dst *[]*model.Symbol, seen map[uint64]struct{}, addr, end uint64, name string) {
	if name == "" || addr == 0 {
		return
	}
	if _, ok := seen[addr]; ok {
		return
	}
	if end <= addr {
		// Keep data symbols as exact-address matches for the existing
		// start <= addr < end lookup contract used by the symbol DB.
		end = addr + 1
	}
	*dst = append(*dst, &model.Symbol{
		Name:  model.Name{Name: name},
		Start: addr & highestBitMask,
		End:   end & highestBitMask,
	})
	seen[addr] = struct{}{}
}

func appendExtraKernelSymbols(dst *[]*model.Symbol, m *macho.File, smap signature.SymbolMap, seen map[uint64]struct{}) {
	if m == nil || len(smap) == 0 {
		return
	}

	addrs := make([]uint64, 0, len(smap))
	for addr := range smap {
		if _, ok := seen[addr]; ok {
			continue
		}
		if m.FindSegmentForVMAddr(addr) == nil {
			continue
		}
		addrs = append(addrs, addr)
	}
	slices.Sort(addrs)

	for _, addr := range addrs {
		appendModelSymbol(dst, seen, addr, addr+1, smap[addr])
	}
}

func kernelFunctionSymbolName(m *macho.File, fn types.Function, smap signature.SymbolMap) string {
	if syms, err := m.FindAddressSymbols(fn.StartAddr); err == nil {
		// Preserve the historical behavior of keeping the last symbol
		// returned for a shared address.
		var name string
		for _, sym := range syms {
			name = sym.Name
		}
		if name != "" {
			return name
		}
	}
	if sym, ok := smap[fn.StartAddr]; ok {
		return sym
	}
	return fmt.Sprintf("func_%x", fn.StartAddr)
}

func kernelFunctionSymbol(m *macho.File, fn types.Function, smap signature.SymbolMap) *model.Symbol {
	return &model.Symbol{
		Name:  model.Name{Name: kernelFunctionSymbolName(m, fn, smap)},
		Start: fn.StartAddr & highestBitMask,
		End:   fn.EndAddr & highestBitMask,
	}
}

func collectKernelMachoSymbols(m *macho.File, smap signature.SymbolMap) []*model.Symbol {
	funcs := m.GetFunctions()
	symbols := make([]*model.Symbol, 0, len(funcs))
	seen := make(map[uint64]struct{}, len(funcs))

	for _, fn := range funcs {
		symbols = append(symbols, kernelFunctionSymbol(m, fn, smap))
		seen[fn.StartAddr] = struct{}{}
	}

	appendExtraKernelSymbols(&symbols, m, smap, seen)

	return symbols
}

// machoArch returns the lowercase architecture slice (e.g. "arm64e") for a
// Mach-O, matching the short form used elsewhere in the CLI.
func machoArch(m *macho.File) string {
	return strings.ToLower(m.SubCPU.String(m.CPU))
}

// kextTextSegment returns the segment carrying a fileset KEXT's emitted text
// range: fileset entries keep a stale pre-relocation address in their __TEXT
// header while the kernelcache relocates their code into __TEXT_EXEC.
func kextTextSegment(m *macho.File) *macho.Segment {
	if text := m.Segment("__TEXT_EXEC"); text != nil {
		return text
	}
	return m.Segment("__TEXT")
}

// parseKernelSignatures returns no symbolicators when sigDir is unset.
func parseKernelSignatures(sigDir string) ([]signature.Symbolicator, error) {
	if sigDir == "" {
		return nil, nil
	}
	sigs, err := signature.Parse(sigDir)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signatures: %v", err)
	}
	return sigs, nil
}

// scanKernels extracts every kernelcache from the IPSW and visits the cache
// container plus each of its KEXTs. Kernel and KEXT symbol addresses are
// bit-63-cleared (highestBitMask) exactly as the daemon database stores them.
func scanKernels(
	ipswPath string, sigs []signature.Symbolicator, device string, inf *info.Info,
	collection *factsCollection, visit scanVisitor, facts scanFactsVisitor,
) (retErr error) {
	scratch, err := os.MkdirTemp("", "ipsw_scan_kernels-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(scratch); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("failed to clean kernel scan: %w", err))
		}
	}()
	out, err := extractScanKernels(ipswPath, device, scratch, inf, collection)
	if err != nil {
		return fmt.Errorf("failed to extract kernelcache: %w", err)
	}
	// Walk kernelcaches in path order so the first emission of a kext shared
	// between them (e.g. release and research caches) is the same every run.
	for _, k := range slices.Sorted(maps.Keys(out)) {
		smap := signature.NewSymbolMap()
		if err := smap.Symbolicate(k, sigs, true); err != nil {
			return fmt.Errorf("failed to symbolicate kernelcache: %v", err)
		}

		m, err := macho.Open(k)
		if err != nil {
			return fmt.Errorf("failed to open kernel: %w", err)
		}
		defer func() { retErr = errors.Join(retErr, m.Close()) }()
		kv, err := kernelcache.GetVersion(m)
		if err != nil {
			return err
		}
		arch := machoArch(m)
		container := &model.Macho{
			UUID: m.UUID().String(),
			Path: model.Path{Path: filepath.Base(k)},
		}
		// Known limitation: an arm64 non-fileset kernel is also __TEXT/__TEXT_EXEC
		// split, so this container range excludes its __TEXT_EXEC symbols;
		// only the fileset-KEXT path uses kextTextSegment for now.
		if text := m.Segment("__TEXT"); text != nil {
			container.TextStart = text.Addr & highestBitMask
			container.TextEnd = (text.Addr + text.Filesz) & highestBitMask
		}
		if m.FileTOC.FileHeader.Type == types.MH_FILESET {
			kernelImage := &scanImage{
				Macho:         container,
				Kind:          "kernel",
				CPU:           arch,
				Arch:          arch,
				IsFileset:     true,
				KernelVersion: kv.String(),
				ComponentPath: out[k],
			}
			if facts != nil {
				if err := facts(kernelImage, m); err != nil {
					return err
				}
			}
			if err := visit(kernelImage); err != nil {
				return err
			}
			for idx, fe := range m.FileSets() {
				log.WithFields(log.Fields{
					"index": idx,
					"name":  fe.EntryID,
				}).Debug("Parsing Kernel Kext")
				mfe, err := m.GetFileSetFileByName(fe.EntryID)
				if err != nil {
					return fmt.Errorf("failed to parse entry %s: %v", fe.EntryID, err)
				}
				kext := &model.Macho{
					Path: model.Path{Path: fe.EntryID},
					UUID: mfe.UUID().String(),
				}
				if text := kextTextSegment(mfe); text != nil {
					kext.TextStart = text.Addr & highestBitMask
					kext.TextEnd = (text.Addr + text.Filesz) & highestBitMask
				}
				kextImage := &scanImage{
					Macho:         kext,
					Kind:          "kext",
					CPU:           machoArch(mfe),
					Arch:          machoArch(mfe),
					KernelUUID:    m.UUID().String(),
					ComponentPath: out[k],
				}
				if facts != nil {
					if err := facts(kextImage, mfe); err != nil {
						return err
					}
				}
				kext.Symbols = collectKernelMachoSymbols(mfe, smap)
				if err := visit(kextImage); err != nil {
					return err
				}
			}
		} else {
			kernelImage := &scanImage{
				Macho:         container,
				Kind:          "kernel",
				CPU:           arch,
				Arch:          arch,
				KernelVersion: kv.String(),
				ComponentPath: out[k],
			}
			if facts != nil {
				if err := facts(kernelImage, m); err != nil {
					return err
				}
			}
			container.Symbols = collectKernelMachoSymbols(m, smap)
			if err := visit(kernelImage); err != nil {
				return err
			}
		}
	}

	return nil
}

func extractScanKernels(ipswPath, device, output string, inf *info.Info, collection *factsCollection) (map[string]string, error) {
	result := make(map[string]string)
	if collection == nil {
		out, err := extract.Kernelcache(&extract.Config{IPSW: ipswPath, KernelDevice: device, Output: output})
		for file := range out {
			result[file] = ""
		}
		return result, err
	}
	if inf == nil {
		return nil, fmt.Errorf("missing IPSW metadata for exact kernel component extraction from %q", ipswPath)
	}
	// Extract one exact archive member at a time, retaining its manifest path.
	// An extracted filename is presentation metadata, not source provenance.
	for _, component := range componentPaths(collection.start.Selection, "KernelCache") {
		out, err := kernelcache.ExtractWithInfo(inf, ipswPath, output, component)
		if err != nil {
			return nil, err
		}
		if len(out) != 1 {
			return nil, fmt.Errorf("kernel component %q produced %d files", component, len(out))
		}
		for file := range out {
			if _, duplicate := result[file]; duplicate {
				return nil, fmt.Errorf("kernel components collide at extracted path %q", file)
			}
			result[file] = component
		}
	}
	return result, nil
}

// scanDSCsInMount finds every dyld_shared_cache in an already-mounted volume and
// visits a "dsc" container (carrying shared_region_start) followed by each of its
// dylib images. The mount is provided by the caller so the volume is mounted once
// and shared with the file-system Mach-O walk.
func scanDSCsInMount(mountPoint string, visit scanVisitor, facts scanFactsVisitor) error {
	return scanDSCsInMountMode(mountPoint, visit, facts, false)
}

func scanComponentDSCsInMount(mountPoint string, visit scanVisitor) error {
	return scanDSCsInMountMode(mountPoint, visit, nil, true)
}

func scanDSCsInMountMode(mountPoint string, visit scanVisitor, facts scanFactsVisitor, strict bool) error {
	find := dyld.GetDscPathsInMount
	if strict {
		find = dyld.GetDscPathsInMountStrict
	}
	dscPaths, err := find(mountPoint, false, true)
	if err != nil {
		return fmt.Errorf("failed to find DSCs in %s: %w", mountPoint, err)
	}
	if len(dscPaths) == 0 {
		// DSC scanning was requested but the volume has none; surface it rather
		// than silently emitting zero dylib symbols.
		log.Warnf("no dyld_shared_cache found in %s", mountPoint)
	}
	for _, dscPath := range dscPaths {
		if !strict && len(filepath.Ext(dscPath)) != 0 {
			continue // skip subcaches/.symbols; dyld.Open pulls them in
		}
		f, err := dyld.Open(dscPath)
		if err != nil {
			return fmt.Errorf("failed to open DSC %s: %w", dscPath, err)
		}
		if err := scanDSC(f, visit, facts, strict); err != nil {
			return errors.Join(err, f.Close())
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

func scanDSC(f *dyld.File, visit scanVisitor, facts scanFactsVisitor, strict bool) error {
	scan := dscScan{f: f, visit: visit, facts: facts, strict: strict}
	if err := scan.begin(); err != nil {
		return err
	}
	for idx, img := range dyld.FreeEach(f.Images) {
		if strict && (img == nil || img.Name == "") {
			return fmt.Errorf("DSC %s has no image identity at index %d", f.UUID, idx)
		}
		log.WithFields(log.Fields{
			"index": idx,
			"name":  img.Name,
		}).Debug("Parsing DSC Image")
		if err := scan.image(img); err != nil {
			return err
		}
	}
	return nil
}

// dscScan reports a dyld_shared_cache and its images to the visitors.
type dscScan struct {
	f      *dyld.File
	visit  scanVisitor
	facts  scanFactsVisitor
	strict bool
}

// begin reports the cache itself.
func (s dscScan) begin() error {
	if s.strict {
		if s.f == nil || s.f.UUID.IsNull() {
			return errors.New("DSC has no UUID")
		}
		if _, ok := s.f.Headers[s.f.UUID]; !ok {
			return fmt.Errorf("DSC %s has no matching header", s.f.UUID)
		}
	}
	return s.visit(&scanImage{
		Kind:              "dsc",
		DSCUUID:           s.f.UUID.String(),
		SharedRegionStart: s.f.Headers[s.f.UUID].SharedRegionStart,
	})
}

func (s dscScan) image(img *dyld.CacheImage) error {
	m, localSymbolsOK, err := s.parse(img)
	if err != nil {
		return err
	}
	dylib := &model.Macho{
		UUID: m.UUID().String(),
		Path: model.Path{Path: img.Name},
	}
	if text := m.Segment("__TEXT"); text != nil {
		dylib.TextStart = text.Addr
		dylib.TextEnd = text.Addr + text.Filesz
	}
	image := scanImage{
		Macho:   dylib,
		Kind:    "dylib",
		CPU:     machoArch(m),
		Arch:    machoArch(m),
		DSCUUID: s.f.UUID.String(),
	}
	if s.facts != nil {
		// Match the reference DSC diff extractor: local cache symbols are raw
		// input names and must be captured before output symbol enrichment.
		if localSymbolsOK && m.Symtab != nil {
			m.Symtab.Syms = append(m.Symtab.Syms, img.GetLocalSymbolsAsMachoSymbols()...)
		}
		factsImage := image
		if err := s.facts(&factsImage, m); err != nil {
			return err
		}
	}
	dylib.Symbols = s.functionSymbols(m)
	return s.visit(&image)
}

// parse reads the image and its symbols, and reports whether its local symbols
// could be read.
func (s dscScan) parse(img *dyld.CacheImage) (m *macho.File, localSymbolsOK bool, err error) {
	if err := img.ParsePublicSymbols(false); s.strict && err != nil {
		return nil, false, fmt.Errorf("failed to parse DSC image %s public symbols: %w",
			img.Name, err)
	}
	localErr := img.ParseLocalSymbols(false)
	if s.strict && localErr != nil && !errors.Is(localErr, dyld.ErrNoLocals) {
		return nil, false, fmt.Errorf("failed to parse DSC image %s local symbols: %w",
			img.Name, localErr)
	}
	m, err = img.GetMacho()
	if err != nil {
		return nil, false, fmt.Errorf("failed to parse dyld_shared_cache image: %w", err)
	}
	if s.strict {
		err = componentMachoIdentity(img.Name, m)
	}
	return m, localErr == nil, err
}

// functionSymbols names the image's functions from the cache's symbols.
func (s dscScan) functionSymbols(m *macho.File) []*model.Symbol {
	var syms []*model.Symbol
	for _, fn := range m.GetFunctions() {
		name, ok := s.f.AddressToSymbol.Get(fn.StartAddr)
		if !ok {
			name = fmt.Sprintf("func_%x", fn.StartAddr)
		}
		syms = append(syms, &model.Symbol{
			Name:  model.Name{Name: name},
			Start: fn.StartAddr,
			End:   fn.EndAddr,
		})
	}
	return syms
}

// fileSystemKernelPath classifies a file-system Mach-O as a member of the kernel
// image class and returns its canonical /System/Library/... path, or "" for any
// other image. It must sit at /System/Library/Kernels/kernel (or kernel.<variant>)
// or /System/Library/KernelCollections/<name>.kc and be linked into kernel space
// (kernelSpaceBit set on its __TEXT address). The mount-relative prefix the
// walker reports (e.g. /root) is dropped from the canonical path.
func fileSystemKernelPath(raw string, textStart uint64) string {
	if textStart&kernelSpaceBit == 0 {
		return ""
	}
	idx := strings.Index(raw, "/System/Library/")
	if idx < 0 {
		return ""
	}
	canonical := raw[idx:]
	dir, base := path.Split(canonical)
	switch dir {
	case "/System/Library/Kernels/":
		if base == "kernel" || strings.HasPrefix(base, "kernel.") {
			return canonical
		}
	case "/System/Library/KernelCollections/":
		if strings.HasSuffix(base, ".kc") {
			return canonical
		}
	}
	return ""
}

// scanMachosInMount walks every Mach-O in an already-mounted volume. Facts see
// every slice before enrichment; the ordinary visitor keeps the historical
// last-slice selection. The path is reported relative to the mount point so it
// matches the path the daemon database stores. Addresses are raw: file-system
// kernels keep kernelSpaceBit here, and are flagged via KernelPath so the JSONL
// stream can present them as kernel images.
func scanMachosInMount(mountPoint, volumeLabel string, visit scanVisitor, facts scanFactsVisitor) error {
	return search.ForEachMachoSlices(mountPoint, func(path string, slices []*macho.File) error {
		if _, rest, ok := strings.Cut(path, mountPoint); ok {
			path = rest
		}
		return scanMachoSlices(path, volumeLabel, slices, visit, facts)
	})
}

func scanComponentMachosInMount(mountPoint, volumeLabel string, visit scanVisitor) error {
	return search.ForEachMachoSlicesStrict(mountPoint, func(path string, slices []*macho.File) error {
		if _, rest, ok := strings.Cut(path, mountPoint); ok {
			path = rest
		}
		return scanComponentMachoSlices(path, volumeLabel, slices, visit)
	})
}

func componentMachoIdentity(path string, m *macho.File) error {
	if m == nil || m.CPU == 0 {
		return fmt.Errorf("component Mach-O %s has no architecture identity", path)
	}
	if uuid := m.UUID(); uuid == nil || uuid.UUID.IsNull() {
		return fmt.Errorf("component Mach-O %s has no UUID", path)
	}
	return nil
}

func scanComponentMachoSlices(path, volumeLabel string, slices []*macho.File, visit scanVisitor) error {
	if len(slices) == 0 {
		return fmt.Errorf("filesystem Mach-O %s has no legacy slice", path)
	}
	// Ordinary symbols select the last FAT slice. Validate that exact image
	// before reusing its existing enrichment and address normalization.
	if err := componentMachoIdentity(path, slices[len(slices)-1]); err != nil {
		return err
	}
	return scanMachoSlices(path, volumeLabel, slices, visit, nil)
}

type machoSliceIdentity struct {
	cpu    types.CPU
	subCPU types.CPUSubtype
}

func filesystemSliceSelections(path string, slices []*macho.File) ([]comparisonFactsSliceSelection, error) {
	if len(slices) == 0 {
		return nil, fmt.Errorf("filesystem Mach-O %s has no slices", path)
	}
	seen := make(map[machoSliceIdentity]struct{}, len(slices))
	for idx, m := range slices {
		if m == nil {
			return nil, fmt.Errorf("filesystem Mach-O %s has nil slice %d", path, idx)
		}
		identity := machoSliceIdentity{cpu: m.CPU, subCPU: m.SubCPU}
		if _, ok := seen[identity]; ok {
			return nil, fmt.Errorf("filesystem Mach-O %s has duplicate CPU/subtype %#x/%#x", path, uint32(m.CPU), uint32(m.SubCPU))
		}
		seen[identity] = struct{}{}
	}

	machoReference := slices[len(slices)-1]
	entitlementReference := ent.PreferredSlice(path, slices)
	selections := make([]comparisonFactsSliceSelection, len(slices))
	var machoMatches, entitlementMatches int
	for idx, m := range slices {
		selections[idx] = comparisonFactsSliceSelection{
			Version:              factsSliceSelectionVersion,
			MachoReference:       m == machoReference,
			EntitlementReference: m == entitlementReference,
		}
		if selections[idx].MachoReference {
			machoMatches++
		}
		if selections[idx].EntitlementReference {
			entitlementMatches++
		}
	}
	if machoMatches != 1 || entitlementMatches != 1 {
		return nil, fmt.Errorf("filesystem Mach-O %s has ambiguous slice selection (macho=%d entitlement=%d)", path, machoMatches, entitlementMatches)
	}
	return selections, nil
}

func filesystemScanImage(path, volumeLabel string, m *macho.File) *scanImage {
	mm := &model.Macho{Path: model.Path{Path: path}}
	if uuid := m.UUID(); uuid != nil {
		mm.UUID = uuid.String()
	}
	if text := m.Segment("__TEXT"); text != nil {
		mm.TextStart = text.Addr
		mm.TextEnd = text.Addr + text.Filesz
	}
	arch := machoArch(m)
	return &scanImage{
		Macho:       mm,
		Kind:        "macho",
		CPU:         arch,
		Arch:        arch,
		KernelPath:  fileSystemKernelPath(path, mm.TextStart),
		VolumeLabel: volumeLabel,
	}
}

func scanMachoSlices(path, volumeLabel string, slices []*macho.File, visit scanVisitor, facts scanFactsVisitor) error {
	if facts != nil {
		selections, err := filesystemSliceSelections(path, slices)
		if err != nil {
			return err
		}
		for idx, m := range slices {
			image := filesystemScanImage(path, volumeLabel, m)
			image.SliceSelection = &selections[idx]
			if err := facts(image, m); err != nil {
				return err
			}
		}
	}
	if len(slices) == 0 || slices[len(slices)-1] == nil {
		return fmt.Errorf("filesystem Mach-O %s has no legacy slice", path)
	}
	m := slices[len(slices)-1]
	image := filesystemScanImage(path, volumeLabel, m)
	if image.Macho.UUID == "" {
		return nil
	}
	for _, fn := range m.GetFunctions() {
		var msym *model.Symbol
		if syms, err := m.FindAddressSymbols(fn.StartAddr); err == nil {
			for _, sym := range syms {
				fn.Name = sym.Name
			}
			msym = &model.Symbol{
				Name:  model.Name{Name: fn.Name},
				Start: fn.StartAddr,
				End:   fn.EndAddr,
			}
		} else {
			msym = &model.Symbol{
				Name:  model.Name{Name: fmt.Sprintf("func_%x", fn.StartAddr)},
				Start: fn.StartAddr,
				End:   fn.EndAddr,
			}
		}
		image.Macho.Symbols = append(image.Macho.Symbols, msym)
	}
	return visit(image)
}

func factsVolumeLabel(typ string) string {
	switch typ {
	case "fs":
		return "filesystem"
	case "sys":
		return "SystemOS"
	case "app":
		return "AppOS"
	case "exc":
		return "ExclaveOS"
	default:
		return typ
	}
}

func optionalVolumePresent(inf *info.Info, typ string) (bool, error) {
	var err error
	switch typ {
	case "fs":
		_, err = inf.GetFileSystemOsDmg()
	case "app":
		_, err = inf.GetAppOsDmg()
	case "exc":
		_, err = inf.GetExclaveOSDmg()
	default:
		return false, fmt.Errorf("unknown optional volume type: %s", typ)
	}
	if err == nil {
		return true, nil
	}
	if errors.Is(err, info.ErrorCryptexNotFound) {
		return false, nil
	}
	return false, err
}

func rescanTarget(existing *model.Ipsw) *model.Ipsw {
	return &model.Ipsw{
		ID:        existing.ID,
		Name:      existing.Name,
		Version:   existing.Version,
		BuildID:   existing.BuildID,
		Platform:  existing.Platform,
		Devices:   slices.Clone(existing.Devices),
		CreatedAt: existing.CreatedAt,
		UpdatedAt: existing.UpdatedAt,
		DeletedAt: existing.DeletedAt,
	}
}

// scanIPSW walks the requested sources of an IPSW and emits each image to visit.
//
// The kernelcache comes from the IPSW zip (no mount). The DSC parse and the
// file-system Mach-O walk both live on the SystemOS volume, so it is mounted
// once via a mount.Session and reused; the remaining OS volumes are mounted once
// each. Each distinct volume is therefore extracted/decrypted/mounted a single
// time per scan.
func scanIPSW(cfg *scanConfig, visit scanVisitor) (err error) {
	inf := cfg.Info
	if cfg.DSC || cfg.FileSystem {
		if inf == nil {
			inf, err = info.Parse(cfg.IPSW)
			if err != nil {
				return fmt.Errorf("failed to parse IPSW info: %w", err)
			}
		}
		inf, err = inf.SelectDevice(cfg.Device)
		if err != nil {
			return err
		}
	}

	if cfg.Kernel {
		sigs, err := parseKernelSignatures(cfg.SigsDir)
		if err != nil {
			return fmt.Errorf("failed to scan kernels: %w", err)
		}
		err = scanKernels(cfg.IPSW, sigs, cfg.Device, inf, cfg.Collection, visit, cfg.Facts)
		if err != nil {
			return fmt.Errorf("failed to scan kernels: %w", err)
		}
		if cfg.Collection != nil {
			cfg.Collection.markSuccessful("kernel", "kernelcache")
			cfg.Collection.markSuccessful("kext", "kernelcache")
		}
	}
	if !cfg.DSC && !cfg.FileSystem {
		return nil
	}

	session := mount.NewSession(cfg.IPSW, &mount.Config{PemDB: cfg.PemDB, Device: cfg.Device, Info: inf})
	defer func() {
		if closeErr := session.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("failed to unmount IPSW DMGs: %w", closeErr))
		}
	}()

	walked := make(map[string]bool)
	walk := func(mountPoint, volumeLabel string) error {
		if cfg.Facts == nil && walked[mountPoint] {
			return nil // a volume aliased to one already walked (e.g. sys==fs)
		}
		walked[mountPoint] = true
		return scanMachosInMount(mountPoint, volumeLabel, visit, cfg.Facts)
	}

	// The SystemOS volume hosts both the DSC and most framework Mach-Os; mount
	// it once and run both passes against it.
	sysMount, err := session.Root("sys")
	if err != nil {
		return fmt.Errorf("failed to mount SystemOS: %w", err)
	}
	if cfg.DSC {
		if err := scanDSCsInMount(sysMount, visit, cfg.Facts); err != nil {
			return fmt.Errorf("failed to scan DSCs: %w", err)
		}
		if cfg.Collection != nil {
			cfg.Collection.markSuccessful("dsc", "SystemOS")
		}
	}
	if cfg.FileSystem {
		if err := walk(sysMount, factsVolumeLabel("sys")); err != nil {
			return fmt.Errorf("failed to scan SystemOS machos: %w", err)
		}
		if cfg.Collection != nil {
			cfg.Collection.markSuccessful("filesystem_macho", "SystemOS")
			cfg.Collection.markSuccessful("kernel", "SystemOS")
		}
		for _, typ := range []string{"fs", "app", "exc"} {
			present, err := optionalVolumePresent(inf, typ)
			if err != nil {
				return fmt.Errorf("failed to inspect %s volume: %w", typ, err)
			}
			if !present {
				log.Debugf("skipping absent %s volume", typ)
				continue
			}
			mountPoint, err := session.Root(typ)
			if err != nil {
				return fmt.Errorf("failed to mount %s volume: %w", typ, err)
			}
			if err := walk(mountPoint, factsVolumeLabel(typ)); err != nil {
				return fmt.Errorf("failed to scan %s machos: %w", typ, err)
			}
			if cfg.Collection != nil {
				cfg.Collection.markSuccessful("filesystem_macho", factsVolumeLabel(typ))
				cfg.Collection.markSuccessful("kernel", factsVolumeLabel(typ))
			}
		}
	}
	return nil
}

// ErrDeviceScopedDatabaseScan reports that the database cannot isolate device graphs.
var ErrDeviceScopedDatabaseScan = errors.New("device-scoped database ingestion is not supported; use device-scoped JSONL export instead")

// ScanForDevice preserves the scan entry point but rejects nonempty selectors
// until the database can store device-scoped graphs separately.
func ScanForDevice(ipswPath, pemDB, sigsDir, device string, db db.Database) (err error) {
	if device != "" {
		return ErrDeviceScopedDatabaseScan
	}
	/* IPSW */
	sha1, err := utils.Sha1(ipswPath)
	if err != nil {
		return fmt.Errorf("failed to calculate sha1: %w", err)
	}
	inf, err := info.Parse(ipswPath)
	if err != nil {
		return fmt.Errorf("failed to parse IPSW info: %w", err)
	}
	// Reject invalid or ambiguous selectors before creating a database record,
	// so a corrected request can retry the same IPSW without a duplicate error.
	inf, err = inf.SelectDevice(device)
	if err != nil {
		return err
	}
	ipsw := &model.Ipsw{
		ID:      sha1,
		Name:    filepath.Base(ipswPath),
		BuildID: inf.Plists.BuildManifest.ProductBuildVersion,
		Version: inf.Plists.BuildManifest.ProductVersion,
	}
	if err := db.Create(ipsw); err != nil {
		return fmt.Errorf("failed to create IPSW in database: %w", err)
	}
	for _, dev := range inf.Plists.BuildManifest.SupportedProductTypes {
		ipsw.Devices = append(ipsw.Devices, &model.Device{
			Name: dev,
		})
	}
	if err := db.Save(ipsw); err != nil {
		return fmt.Errorf("failed to save IPSW to database: %w", err)
	}

	acc := newDBAccumulator(ipsw)
	if err := scanIPSW(&scanConfig{
		IPSW:       ipswPath,
		Info:       inf,
		PemDB:      pemDB,
		SigsDir:    sigsDir,
		Device:     device,
		Kernel:     true,
		DSC:        true,
		FileSystem: true,
	}, acc.visit); err != nil {
		return err
	}

	log.Debug("Saving IPSW with FileSystem")
	return db.Save(ipsw)
}

// RescanForDevice rejects nonempty selectors to avoid replacing a firmware-wide
// graph with a single device's symbols.
func RescanForDevice(ipswPath, pemDB, sigsDir, device string, db db.Database) (err error) {
	if device != "" {
		return ErrDeviceScopedDatabaseScan
	}
	/* IPSW */
	sha1, err := utils.Sha1(ipswPath)
	if err != nil {
		return fmt.Errorf("failed to calculate sha1: %w", err)
	}
	ipsw, err := db.Get(sha1)
	if err != nil {
		return fmt.Errorf("failed to get IPSW from database: %w", err)
	}
	// The kernel, DSC, and file system graphs are rebuilt from scratch on
	// rescan. Build the replacement graph separately so an in-memory database
	// keeps the old graph intact if scanning fails before Save.
	ipsw = rescanTarget(ipsw)
	acc := newDBAccumulator(ipsw)
	if err := scanIPSW(&scanConfig{
		IPSW:       ipswPath,
		PemDB:      pemDB,
		SigsDir:    sigsDir,
		Device:     device,
		Kernel:     true,
		DSC:        true,
		FileSystem: true,
	}, acc.visit); err != nil {
		return err
	}

	log.Debug("Saving IPSW with FileSystem")
	return db.Save(ipsw)
}

func GetIPSW(version, build, device string, db db.Database) (*model.Ipsw, error) {
	return db.GetIPSW(version, build, device)
}

// GetMachO retrieves the Mach-O file with the given UUID from the database.
func GetMachO(uuid string, db db.Database) (*model.Macho, error) {
	return db.GetMachO(uuid)
}

// GetDSC retrieves the Dyld Shared Cache (DSC) with the given UUID from the database.
func GetDSC(uuid string, db db.Database) (*model.DyldSharedCache, error) {
	return db.GetDSC(uuid)
}

// GetDSCImage retrieves the Mach-O image with the given UUID and address from the
// Dyld Shared Cache (DSC) in the database.
func GetDSCImage(uuid string, addr uint64, db db.Database) (*model.Macho, error) {
	return db.GetDSCImage(uuid, addr)
}

// Get retrieves the symbols associated with the given UUID from the database.
func Get(uuid string, db db.Database) ([]*model.Symbol, error) {
	return db.GetSymbols(uuid)
}

// GetForAddr retrieves the symbol associated with the given UUID and address from the database.
// It returns the symbol and an error if any.
func GetForAddr(uuid string, addr uint64, db db.Database) (*model.Symbol, error) {
	return db.GetSymbol(uuid, addr)
}
