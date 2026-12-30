package crashlog

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AlecAivazis/survey/v2"
	"github.com/AlecAivazis/survey/v2/terminal"
	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/extract"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/signature"
)

// Symbolicate210 symbolicates a 210/288 panic crashlog. When ipswPath is set,
// it extracts the matching kernelcache and opens the IPSW's DSC for full
// kernel + userspace symbolication. When ipswPath is empty, only userspace
// frames are symbolicated (kernel frames are left raw) using, in order of
// preference: the dyld_shared_caches at dscPaths, or — when those are absent —
// the loose extracted dylibs under looseDir (a modern Xcode DeviceSupport
// "Symbols" dump, which no longer ships the cache itself).
func (i *Ips) Symbolicate210(ipswPath string, dscPaths []string, looseDir string) (err error) {
	i.Payload.panic210, err = parsePanicString210(i.Payload.PanicString)
	if err != nil {
		return fmt.Errorf("failed to parse panic string: %w", err)
	}

	s := newPanicSymbolicator(i, ipswPath)
	defer s.close()
	for _, step := range []func() error{
		s.loadKernelcaches,
		s.loadExtraMachos,
		s.loadFilesystemMachos,
		func() error { return s.openSharedCaches(dscPaths, looseDir) },
		s.symbolicateFrames,
	} {
		if err := step(); err != nil {
			return err
		}
	}
	s.peekPanickedThread()

	// Generate IDA Python scripts if requested
	if i.Config.IDAScript {
		if err := i.generateIDAScripts(); err != nil {
			return fmt.Errorf("failed to generate IDA scripts: %w", err)
		}
	}
	return nil
}

// panicSymbolicator holds what is opened and indexed to symbolicate one panic.
type panicSymbolicator struct {
	*Ips
	ipswPath string // an IPSW or, when bareKC is set, a kernelcache
	bareKC   bool
	device   string
	// unlocated counts the binary images whose Mach-O is still to be found.
	unlocated int

	kc     *macho.File
	byName map[string]*functionTable // by the name of the binary image
	// byUUID holds the functions of the process images. An image is named after
	// the last Mach-O with its UUID, which can be a dSYM that has no functions.
	byUUID map[string]*functionTable
	dscs   []*dyld.File
	loose  *looseCache

	cleanup []func()
}

func newPanicSymbolicator(i *Ips, ipswPath string) *panicSymbolicator {
	s := &panicSymbolicator{
		Ips:       i,
		ipswPath:  ipswPath,
		device:    i.Payload.Product,
		unlocated: i.nameSystemImages(),
		byName:    make(map[string]*functionTable),
		byUUID:    make(map[string]*functionTable),
	}
	// A bare kernelcache (Mach-O fileset) can be supplied instead of an IPSW;
	// detect it once so the IPSW-only filesystem/DSC paths are skipped below.
	if ipswPath != "" {
		s.bareKC, _ = magic.IsMachO(ipswPath)
	}
	return s
}

func (s *panicSymbolicator) close() {
	for _, release := range slices.Backward(s.cleanup) {
		release()
	}
}

// nameSystemImages gives the kernel and shared cache images a name and the slide
// that the panic string reports. It returns the number of other images.
func (i *Ips) nameSystemImages() (others int) {
	for idx := range i.Payload.BinaryImages {
		img := &i.Payload.BinaryImages[idx]
		name, slide := i.Payload.panic210.systemImage(img.Source)
		if name == "" {
			others++
			continue
		}
		img.Name = name
		if slide != nil {
			img.Slide = slide.Value.(uint64)
		}
	}
	return others
}

// systemImage returns the name and slide, if any, of images from source. The
// name is empty when source is not a part of the system.
func (p *Panic210) systemImage(source string) (name string, slide *Field) {
	if p == nil {
		p = &Panic210{}
	}
	switch source {
	case "Absolute":
		return "absolute", nil
	case "Kernel":
		return "kernel", p.KernelSlide
	case "KernelCache":
		return "kernelcache", cmp.Or(p.KernelCacheSlide, p.KernelSlide)
	case "KernelTextExec":
		return "kernelcache (__TEXT_EXEC)", p.KernelTextExecSlide
	case "SharedCache":
		return "dyld_shared_cache", nil
	case "SharedCacheLibrary":
		return "dyld_shared_cache (library)", nil
	}
	return "", nil
}

// loadKernelcaches indexes the functions of the panicked kernel.
func (s *panicSymbolicator) loadKernelcaches() error {
	if s.ipswPath == "" {
		return nil
	}
	paths, err := s.kernelcaches()
	if err != nil {
		return err
	}
	sigs, err := s.signatures()
	if err != nil {
		return err
	}
	functions := &functionTable{}
	for _, path := range paths {
		if err := s.loadKernelcache(path, sigs, functions); err != nil {
			return err
		}
	}
	if len(functions.runs) > 0 {
		// frames refer to the same kernel by the source of their image
		for _, name := range []string{"kernelcache", "kernel", "kernelcache (__TEXT_EXEC)"} {
			s.byName[name] = functions
		}
	}
	return nil
}

// signatures returns the symbolication signatures of the configured folder.
func (s *panicSymbolicator) signatures() ([]signature.Symbolicator, error) {
	if s.Config.SignaturesDir == "" {
		return nil, nil
	}
	sigs, err := signature.Parse(s.Config.SignaturesDir)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signatures: %v", err)
	}
	return sigs, nil
}

// kernelcaches returns the supplied kernelcache, or those extracted from the
// IPSW for the panicked device.
func (s *panicSymbolicator) kernelcaches() ([]string, error) {
	if s.bareKC {
		// A bare kernelcache (Mach-O fileset) was supplied directly: use it
		// as-is for kernel-frame symbolication; never extract from an IPSW or
		// delete the user's file.
		log.WithField("kernelcache", filepath.Base(s.ipswPath)).Info("Using supplied kernelcache")
		return []string{s.ipswPath}, nil
	}
	log.WithField("device", s.device).Debug("Looking for kernelcache matching crashlog device")
	if s.device == "" {
		device, err := selectPanicDevice(s.ipswPath)
		if err != nil {
			return nil, err
		}
		s.device = device
	}
	out, err := extract.Kernelcache(&extract.Config{
		IPSW:         s.ipswPath,
		KernelDevice: s.device,
		Output:       os.TempDir(),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to extract kernelcache: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no kernelcache found for device %s in IPSW "+
			"(multi-device IPSW may not contain this device)", s.device)
	}
	paths := slices.Collect(maps.Keys(out))
	for _, path := range paths {
		s.cleanup = append(s.cleanup, func() {
			if err := os.Remove(path); err != nil {
				log.WithError(err).Debug("failed to remove extracted kernelcache")
			}
		})
		log.WithFields(log.Fields{
			"device":      s.device,
			"kernelcache": filepath.Base(path),
		}).Debug("Found kernelcache for device")
	}
	return paths, nil
}

// selectPanicDevice picks one of the IPSW's devices for a crashlog that names
// none, asking the user when there are several.
func selectPanicDevice(ipswPath string) (string, error) {
	ipswInfo, err := info.Parse(ipswPath)
	if err != nil {
		return "", fmt.Errorf(
			"crashlog has no device identifier and failed to parse IPSW info: %w", err)
	}
	var devices []string
	for _, dtree := range ipswInfo.DeviceTrees {
		if dt, err := dtree.Summary(); err == nil {
			devices = append(devices, dt.ProductType)
		}
	}
	if len(devices) == 0 {
		return "", fmt.Errorf("crashlog has no device identifier and no devices found in IPSW")
	}
	slices.Sort(devices)
	if len(devices) == 1 {
		log.Warnf("crashlog has no device identifier; using only available device: %s", devices[0])
		return devices[0], nil
	}
	var choice string
	prompt := &survey.Select{
		Message:  "Crashlog has no device identifier. Select target device:",
		Options:  devices,
		PageSize: 15,
	}
	if err := survey.AskOne(prompt, &choice); err != nil {
		if err == terminal.InterruptErr {
			return "", fmt.Errorf("user cancelled device selection")
		}
		return "", fmt.Errorf("failed to select device: %w", err)
	}
	return choice, nil
}

// loadKernelcache opens and symbolicates a kernelcache and adds its functions to
// the table.
func (s *panicSymbolicator) loadKernelcache(
	path string, sigs []signature.Symbolicator, functions *functionTable,
) error {
	smap := signature.NewSymbolMap()
	log.WithField("kernelcache", filepath.Base(path)).Info("Symbolicating...")
	if err := smap.Symbolicate(path, sigs, !s.Config.Verbose); err != nil {
		return fmt.Errorf("failed to symbolicate kernelcache: %v", err)
	}
	// Store symbols for IDA script generation.
	s.KernelSymbols = smap

	kc, err := macho.Open(path)
	if err != nil {
		return fmt.Errorf("failed to open kernelcache: %v", err)
	}
	s.kc = kc
	s.cleanup = append(s.cleanup, func() { _ = kc.Close() })
	s.Payload.panic210.checkKernelUUID(kc)

	if kc.Type != types.MH_FILESET {
		addKernelFunctions(functions, kc, smap, false)
		return nil
	}
	for _, fe := range kc.FileSets() {
		mfe, err := kc.GetFileSetFileByName(fe.EntryID)
		if err != nil {
			return fmt.Errorf("failed to parse entry %s: %v", fe.EntryID, err)
		}
		addKernelFunctions(functions, mfe, smap, true)
	}
	return nil
}

// addKernelFunctions adds the functions of m to the table. A symbol with an empty
// name leaves its function unnamed, except in an entry of a fileset.
func addKernelFunctions(
	functions *functionTable, m *macho.File, smap signature.SymbolMap, inFileset bool,
) {
	for _, fn := range m.GetFunctions() {
		name, found := symbolAt(m, fn.StartAddr)
		if !found {
			name = smap[fn.StartAddr]
		}
		fn.Name = name
		if name == "" && (inFileset || !found) {
			fn.Name = fmt.Sprintf("func_%x", fn.StartAddr)
		}
		functions.add(fn)
	}
}

// symbolAt returns the name, which can be empty, of the last symbol at addr.
func symbolAt(m *macho.File, addr uint64) (name string, found bool) {
	syms, err := m.FindAddressSymbols(addr)
	if err != nil || len(syms) == 0 {
		return "", false
	}
	return syms[len(syms)-1].Name, true
}

type kernelUUID struct {
	field string
	uuid  string
}

// kernelUUIDs returns the UUIDs that the panic string gives for the kernel.
func (p *Panic210) kernelUUIDs() []kernelUUID {
	if p == nil {
		return nil
	}
	var uuids []kernelUUID
	for _, candidate := range []struct {
		name  string
		field *Field
	}{
		{"Debug Header KernelCache UUID", p.DebugHdrKernelCacheUUID},
		{"Fileset KernelCache UUID", p.FilesetKernelCacheUUID},
		{"KernelCache UUID", p.KernelCacheUUID},
		{"Kernel UUID", p.KernelUUID},
	} {
		if candidate.field != nil {
			uuids = append(uuids, kernelUUID{candidate.name, candidate.field.Value.(string)})
		}
	}
	return uuids
}

// checkKernelUUID logs whether the kernelcache's UUID, that of its container, is
// one of those in the panic string.
func (p *Panic210) checkKernelUUID(kc *macho.File) {
	expected := p.kernelUUIDs()
	if len(expected) == 0 {
		log.Debug("No kernelcache UUID in crashlog, skipping validation")
		return
	}
	if kc.UUID() == nil {
		return
	}
	actual := kc.UUID().UUID.String()
	log.WithField("uuid", actual).Info("IPSW kernelcache UUID")
	for _, e := range expected {
		log.WithFields(log.Fields{"field": e.field, "uuid": e.uuid}).Debug("Crashlog kernel UUID")
	}

	normalize := func(uuid string) string {
		return strings.ToUpper(strings.ReplaceAll(uuid, "-", ""))
	}
	var uuidList []string
	for _, e := range expected {
		if normalize(e.uuid) == normalize(actual) {
			log.WithFields(log.Fields{
				"field": e.field,
				"uuid":  actual,
			}).Info("Kernelcache UUID validated")
			return
		}
		uuidList = append(uuidList, fmt.Sprintf("%s=%s", e.field, e.uuid))
	}
	log.WithFields(log.Fields{
		"ipsw_uuid":      actual,
		"crashlog_uuids": strings.Join(uuidList, ", "),
	}).Warn("Kernelcache UUID mismatch: IPSW UUID doesn't match any crashlog kernel UUID")
}

// loadExtraMachos indexes the binary images found in the extras folder.
func (s *panicSymbolicator) loadExtraMachos() error {
	if s.Config.ExtrasDir == "" {
		return nil
	}
	err := search.ForEachMacho(s.Config.ExtrasDir, func(path string, m *macho.File) error {
		s.addMacho(path, m)
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to symbolicate: %w", err)
	}
	return nil
}

// loadFilesystemMachos indexes the binary images found in the IPSW's file systems.
func (s *panicSymbolicator) loadFilesystemMachos() error {
	if s.ipswPath == "" || s.bareKC {
		return nil
	}
	err := search.ForEachMachoInIPSWForDevice(s.ipswPath, s.Config.PemDB, s.device,
		func(path string, m *macho.File) error {
			if s.unlocated == 0 {
				return ErrDone // break
			}
			for _, idx := range s.addMacho(path, m) {
				s.peekProcessFrames(idx, m)
			}
			return nil
		})
	if err != nil && !errors.Is(err, ErrDone) {
		return fmt.Errorf("failed to symbolicate: %w", err)
	}
	return nil
}

// addMacho locates the binary images that are m, found at path, and indexes
// their functions. It returns the indexes of those images.
func (s *panicSymbolicator) addMacho(path string, m *macho.File) (images []int) {
	if m.UUID() == nil {
		return nil
	}
	uuid := m.UUID().UUID.String()
	for idx := range s.Payload.BinaryImages {
		img := &s.Payload.BinaryImages[idx]
		if !strings.EqualFold(img.UUID, uuid) {
			continue
		}
		if img.Path == "" {
			s.unlocated--
		}
		img.Path = path
		img.Name = path
		img.Slide = img.Base - m.GetBaseAddress()
		s.addProcessFunctions(img, m)
		images = append(images, idx)
	}
	return images
}

// addProcessFunctions indexes the functions of m at their addresses in the
// binary image.
func (s *panicSymbolicator) addProcessFunctions(img *BinaryImage, m *macho.File) {
	functions, ok := s.byName[img.Name]
	if !ok {
		functions = &functionTable{}
	}
	for _, fn := range m.GetFunctions() {
		name, found := symbolAt(m, fn.StartAddr)
		fn.Name = name
		fn.StartAddr += img.Slide
		fn.EndAddr += img.Slide
		if !found {
			fn.Name = fmt.Sprintf("func_%x", fn.StartAddr)
		}
		functions.add(fn)
	}
	if len(functions.runs) > 0 {
		s.byName[img.Name] = functions
		s.byUUID[strings.ToUpper(img.UUID)] = functions
	}
}

// openSharedCaches opens the shared caches that userspace frames are looked up
// in. When none is available, it falls back to the loose dylibs in looseDir.
func (s *panicSymbolicator) openSharedCaches(dscPaths []string, looseDir string) error {
	if !s.readsSharedCache() {
		return nil
	}
	dscIPSW := s.ipswPath
	if s.bareKC { // a bare kernelcache has no DSC
		dscIPSW = ""
	}
	dscs, closeDSCs, err := s.openDSCs(dscIPSW, dscPaths, s.device)
	if err != nil {
		return err
	}
	s.dscs = dscs
	s.cleanup = append(s.cleanup, closeDSCs)

	// Only build the (expensive) index if the crash actually has shared-cache frames.
	if len(dscs) > 0 || looseDir == "" || !s.hasSharedCacheImage() {
		return nil
	}
	loose, err := newLooseCache(looseDir)
	if err != nil {
		log.WithError(err).Warn("failed to index DeviceSupport dylibs")
		return nil
	}
	s.loose = loose
	s.cleanup = append(s.cleanup, loose.Close)
	return nil
}

// panicFrameRef is a frame and where it is in the crashlog.
type panicFrameRef struct {
	*PanicFrame
	proc   string
	pid    int
	thread int
	index  int
}

func (r panicFrameRef) logFields() log.Fields {
	return log.Fields{
		"proc":   fmt.Sprintf("%s [%d]", r.proc, r.pid),
		"thread": r.thread,
		"frame":  r.index,
		"img":    r.ImageName,
	}
}

func (r panicFrameRef) logNotFound() {
	log.WithFields(r.logFields()).Debugf(
		"failed to find function for process offset %#x", r.ImageOffset)
}

func (s *panicSymbolicator) symbolicateFrames() error {
	for pid, proc := range s.Payload.ProcessByPid {
		for tid, thread := range proc.ThreadByID {
			ref := panicFrameRef{proc: proc.Name, pid: pid, thread: tid}
			for ref.index = range thread.UserFrames {
				ref.PanicFrame = &thread.UserFrames[ref.index]
				if err := s.symbolicateUserFrame(ref); err != nil {
					return err
				}
			}
			if s.kc == nil {
				continue
			}
			for ref.index = range thread.KernelFrames {
				ref.PanicFrame = &thread.KernelFrames[ref.index]
				s.symbolicateKernelFrame(ref)
			}
		}
	}
	return nil
}

// imageAt returns the binary image at an index of the crashlog, or nil when a
// corrupt or truncated frame refers past the end of the table.
func (s *panicSymbolicator) imageAt(index uint64) *BinaryImage {
	if index >= uint64(len(s.Payload.BinaryImages)) {
		return nil
	}
	return &s.Payload.BinaryImages[index]
}

// placeFrame turns the frame's offset into an address and names its image, adding
// hint to the placeholder name of an unknown one. It returns that image, or nil.
func (s *panicSymbolicator) placeFrame(frame *PanicFrame, hint string) *BinaryImage {
	img := s.imageAt(frame.ImageIndex)
	if img == nil {
		return nil
	}
	frame.ImageOffset += img.Base
	if img.Slide != 0 {
		frame.Slide = img.Slide
	}
	if img.Name != "" {
		frame.ImageName = img.Name
	} else if strings.HasPrefix(frame.ImageName, "image_") {
		frame.ImageName += hint
	}
	return img
}

// setSymbol names the frame after the function that starts at start.
func (s *panicSymbolicator) setSymbol(frame *PanicFrame, name string, start uint64) {
	frame.Symbol = demangleSym(s.Config.Demangle, name)
	if frame.ImageOffset != start {
		frame.SymbolLocation = frame.ImageOffset - start
	}
}

func (s *panicSymbolicator) symbolicateUserFrame(ref panicFrameRef) error {
	img := s.placeFrame(ref.PanicFrame, " (probably "+ref.proc+")")
	if img == nil {
		return nil
	}
	switch ref.ImageName {
	case "absolute":
		return nil
	case "dyld_shared_cache":
		return s.symbolicateSharedCacheFrame(ref.PanicFrame, img)
	default:
		s.symbolicateProcessFrame(ref)
		return nil
	}
}

func (s *panicSymbolicator) symbolicateSharedCacheFrame(frame *PanicFrame, img *BinaryImage) error {
	for _, f := range s.dscs {
		if !strings.EqualFold(img.UUID, f.UUID.String()) {
			continue // skip to next DSC
		}
		frame.setCacheSlide(f.Headers[f.UUID].SharedRegionStart, img.Base)
		if err := s.symbolicateDylibFrame(frame, f); err != nil {
			return err
		}
	}
	if s.loose != nil {
		s.symbolicateLooseFrame(frame)
	}
	return nil
}

// symbolicateLooseFrame looks the frame up in the loose dylibs.
func (s *panicSymbolicator) symbolicateLooseFrame(frame *PanicFrame) {
	name, sym, symStart, ok := s.loose.symbolicate(frame.ImageOffset)
	if ok && name != "" {
		frame.ImageName = name
	}
	if ok && sym != "" {
		s.setSymbol(frame, sym, symStart)
	}
}

// setCacheSlide records how far the frame's shared cache, built to start at start,
// was moved to be at base. An old cache does not say where it starts, which leaves
// its slide unknown.
func (pf *PanicFrame) setCacheSlide(start, base uint64) {
	if start != 0 && start != base {
		pf.Slide = base - start
	}
}

// unslide returns addr without the slide, and the slide that was removed: zero
// when it cannot apply to addr.
func unslide(addr, slide uint64) (unslid, removed uint64) {
	if addr < slide {
		return addr, 0
	}
	return addr - slide, slide
}

// symbolicateDylibFrame looks the frame up in the dylib of f that contains it.
func (s *panicSymbolicator) symbolicateDylibFrame(frame *PanicFrame, f *dyld.File) error {
	addr, slide := unslide(frame.ImageOffset, frame.Slide)
	img, err := f.GetImageContainingVMAddr(addr)
	if err != nil {
		return nil // no dylib contains the frame
	}
	frame.ImageName = filepath.Base(img.Name)
	// a function whose symbols cannot be read is named after its address
	_ = img.ParsePublicSymbols(false)
	_ = img.ParseLocalSymbols(false)
	m, err := img.GetMacho()
	if err != nil {
		return fmt.Errorf("failed to get macho from image: %w", err)
	}
	fn, err := m.GetFunctionForVMAddr(addr)
	if err != nil {
		return nil // the frame stays raw
	}
	if sym, ok := f.AddressToSymbol.Get(fn.StartAddr); ok {
		s.setSymbol(frame, sym, fn.StartAddr+slide)
	} else {
		frame.Symbol = fmt.Sprintf("func_%x", fn.StartAddr)
	}
	return nil
}

// symbolicateProcessFrame looks the frame up in its Mach-O's functions.
func (s *panicSymbolicator) symbolicateProcessFrame(ref panicFrameRef) {
	functions, ok := s.byName[ref.ImageName]
	if img := s.imageAt(ref.ImageIndex); !ok && img != nil {
		functions, ok = s.byUUID[strings.ToUpper(img.UUID)]
	}
	if !ok {
		ref.logNotFound()
		return
	}
	if fn, ok := functions.find(ref.ImageOffset); ok {
		s.setSymbol(ref.PanicFrame, fn.Name, fn.StartAddr)
		return
	}
	// sometimes a frame will report using `dyld` but the offset is not in any function
	// or in the binary image (e.g. in memory macho)
	if ref.ImageName == "/usr/lib/dyld" {
		ref.ImageName += " (??? in memory macho)"
	}
	ref.logNotFound()
}

func (s *panicSymbolicator) symbolicateKernelFrame(ref panicFrameRef) {
	if s.placeFrame(ref.PanicFrame, " (maybe a kext)") == nil || ref.ImageName == "absolute" {
		return
	}
	functions, ok := s.byName[ref.ImageName]
	if !ok {
		fields := ref.logFields()
		fields["offset"] = fmt.Sprintf("%#x", ref.ImageOffset)
		log.WithFields(fields).Errorf("unexpected image")
		return
	}
	if fn, ok := functions.find(ref.ImageOffset); ok {
		s.setSymbol(ref.PanicFrame, fn.Name, fn.StartAddr)
		return
	}
	seg := s.kc.FindSegmentForVMAddr(ref.ImageOffset)
	if seg == nil {
		ref.Symbol = "???"
		ref.logNotFound()
		return
	}
	ref.Symbol = seg.Name
	if sec := s.kc.FindSectionForVMAddr(ref.ImageOffset); sec != nil {
		ref.Symbol += "." + sec.Name
	}
}

// panickedThread returns the thread whose instructions --peek shows.
func (s *panicSymbolicator) panickedThread() (thread Thread, ok bool) {
	if !s.Config.Peek || s.Payload.panic210 == nil {
		return Thread{}, false
	}
	// a missing process has no threads
	proc := s.Payload.ProcessByPid[s.Payload.panic210.PanickedTask.PID]
	thread, ok = proc.ThreadByID[s.Payload.panic210.PanickedThread.TID]
	return thread, ok
}

// peek stores the instructions around addr in m, to be shown at their slid
// addresses, and reports whether it could read them.
func (s *panicSymbolicator) peek(frame *PanicFrame, m *macho.File, addr, slide uint64) bool {
	// Get function boundaries for boundary checking
	var funcStart, funcEnd uint64
	if fn, err := m.GetFunctionForVMAddr(addr); err == nil {
		funcStart = fn.StartAddr
		funcEnd = fn.EndAddr
	}
	data, start, frameIdx := readPeekBytes(m, addr, s.Config.PeekCount, funcStart, funcEnd)
	if data == nil {
		return false
	}
	frame.PeekBytes = data
	frame.PeekAddr = start + slide
	frame.PeekFrameIdx = frameIdx
	// Extract symbols for branch targets in peek bytes
	// Use slid address so keys match what formatPeekDisassembly will look up
	frame.PeekSymbols = extractPeekSymbols(data, frame.PeekAddr, slide, m)
	return true
}

// peekProcessFrames reads the panicked thread's user frames in the binary image
// at idx from its Mach-O. The frames still hold offsets into the image.
func (s *panicSymbolicator) peekProcessFrames(idx int, m *macho.File) {
	thread, ok := s.panickedThread()
	if !ok {
		return
	}
	for i := range thread.UserFrames {
		frame := &thread.UserFrames[i]
		if frame.ImageIndex == uint64(idx) {
			s.peek(frame, m, m.GetBaseAddress()+frame.ImageOffset, s.Payload.BinaryImages[idx].Slide)
		}
	}
}

// peekPanickedThread reads the panicked thread's kernel frames, and the user
// frames that were not read from the IPSW's file systems.
func (s *panicSymbolicator) peekPanickedThread() {
	thread, ok := s.panickedThread()
	if !ok {
		return
	}
	if s.kc != nil {
		s.peekKernelFrames(thread.KernelFrames)
	}
	// cache already-opened machos so we don't reopen for each frame
	located := make(map[string]*macho.File)
	defer func() {
		for _, m := range located {
			_ = m.Close()
		}
	}()
	for i := range thread.UserFrames {
		frame := &thread.UserFrames[i]
		if frame.ImageName != "absolute" && len(frame.PeekBytes) == 0 && frame.ImageOffset > 0 {
			s.peekUserFrame(frame, located)
		}
	}
}

func (s *panicSymbolicator) peekKernelFrames(frames []PanicFrame) {
	for i := range frames {
		frame := &frames[i]
		if frame.ImageName != "absolute" && frame.ImageOffset > 0 {
			// kc segments are already in slid VM space
			s.peek(frame, s.kc, frame.ImageOffset, 0)
		}
	}
}

func (s *panicSymbolicator) peekUserFrame(frame *PanicFrame, located map[string]*macho.File) {
	img := s.imageAt(frame.ImageIndex)
	if img == nil {
		return
	}
	addr, slide := unslide(frame.ImageOffset, cmp.Or(frame.Slide, img.Slide))
	// 1) Try using a located MachO on disk (extras/IPSW/symbol server)
	if m := openLocated(img.Path, located); m != nil && s.peek(frame, m, addr, slide) {
		return
	}
	// 2) Try reading from DSC as a fallback
	dylib := s.dylibAt(img, addr)
	if dylib == nil {
		return
	}
	if m, err := dylib.GetMacho(); err == nil {
		s.peek(frame, m, addr, slide)
	}
}

// dylibAt returns the shared cache dylib that contains addr, or nil. The binary
// image that addr belongs to is either a whole cache or that dylib alone.
func (s *panicSymbolicator) dylibAt(img *BinaryImage, addr uint64) *dyld.CacheImage {
	for _, f := range s.dscs {
		dylib, err := f.GetImageContainingVMAddr(addr)
		if err != nil {
			continue
		}
		if strings.EqualFold(img.UUID, f.UUID.String()) ||
			strings.EqualFold(img.UUID, dylib.UUID.String()) {
			return dylib
		}
	}
	return nil
}

// openLocated opens the Mach-O at path once. It returns nil when there is none.
func openLocated(path string, located map[string]*macho.File) *macho.File {
	if path == "" {
		return nil
	}
	if m, ok := located[path]; ok {
		return m
	}
	m, err := macho.Open(path)
	if err != nil {
		log.WithError(err).Debugf("failed to open macho for peek: %s", path)
		return nil
	}
	located[path] = m
	return m
}
