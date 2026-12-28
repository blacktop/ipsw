/*
Copyright © 2018-2026 blacktop

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package dyld

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/MakeNowJust/heredoc/v2"
	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/profile"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/vbauerster/mpb/v8"
	"github.com/vbauerster/mpb/v8/decor"
)

var dyldExtractProfileFlags profile.ProfilingFlags

// Keep extract profiling off until these internal perf knobs are ready for the public CLI.
const enableDyldExtractProfiling = false

func rebaseMachO(dsc *dyld.File, image *dyld.CacheImage, machoPath string) error {
	f, err := os.OpenFile(machoPath, os.O_RDWR, 0755)
	if err != nil {
		return fmt.Errorf("failed to open exported MachO %s: %v", machoPath, err)
	}
	defer f.Close()

	exported, err := macho.NewFile(f)
	if err != nil {
		return err
	}
	// Export pads segments to page size and writes those sizes back into the image's
	// cached Mach-O, so reparse the cache image for the true extents
	cached, err := image.GetPartialMacho()
	if err != nil {
		return err
	}

	for _, seg := range cached.Segments() {
		rebases, err := image.SegmentRebases(seg)
		if err != nil {
			return err
		}
		if err := rebaseSegment(f, dsc, exported.Segment(seg.Name), seg, rebases); err != nil {
			return err
		}
	}

	return nil
}

// rebaseSegment writes the targets of a cached segment's rebases into out, its
// exported copy in f.
func rebaseSegment(
	f *os.File, dsc *dyld.File, out, cached *macho.Segment, rebases []dyld.Rebase,
) error {
	if len(rebases) == 0 {
		return nil
	}
	if out == nil || out.Addr != cached.Addr || out.Filesz < cached.Filesz {
		return fmt.Errorf("exported segment %s does not match the cache layout", cached.Name)
	}
	data := make([]byte, cached.Filesz)
	if _, err := f.ReadAt(data, int64(out.Offset)); err != nil {
		return fmt.Errorf("failed to read exported segment %s: %w", cached.Name, err)
	}
	applyRebases(data, cached.Addr, rebases, dsc.Is64bit(), dsc.ByteOrder)
	if _, err := f.WriteAt(data, int64(out.Offset)); err != nil {
		return fmt.Errorf("failed to write exported segment %s: %w", cached.Name, err)
	}
	return nil
}

// applyRebases stores each rebase's target in data, which is mapped at base and
// holds every rebased pointer.
func applyRebases(
	data []byte, base uint64, rebases []dyld.Rebase, is64bit bool, order binary.ByteOrder,
) {
	for _, rebase := range rebases {
		pointer := data[rebase.CacheVMAddress-base:]
		if is64bit {
			order.PutUint64(pointer, rebase.Target)
		} else {
			order.PutUint32(pointer, uint32(rebase.Target))
		}
	}
}

// extractOptions are the flags of the extract command.
type extractOptions struct {
	all      bool
	force    bool
	slide    bool
	objc     bool
	stubs    bool
	noLocals bool
	output   string
	a2sCache string
	// which cache to read when the first argument is an IPSW or a URL
	arch      string
	device    string
	driverKit bool
	pemDB     string
	proxy     string
	insecure  bool
}

// firmwareFlags only apply when the first argument is an IPSW or a URL.
var firmwareFlags = []string{"arch", "device", "driverkit", "pem-db", "proxy", "insecure"}

func init() {
	DyldCmd.AddCommand(dyldExtractCmd)
	dyldExtractCmd.Flags().BoolP("all", "a", false, "Extract all dylibs")
	dyldExtractCmd.Flags().Bool("force", false, "Overwrite existing extracted dylib(s)")
	dyldExtractCmd.Flags().Bool("slide", false, "Apply slide info to extracted dylib(s)")
	dyldExtractCmd.Flags().Bool("objc", false, "Add ObjC metadata to extracted dylib(s) symtab (implies --slide)")
	dyldExtractCmd.Flags().Bool("stubs", false, "Add stub islands to extracted dylib(s) symtab")
	dyldExtractCmd.Flags().Bool("no-locals", false, "Leave local symbols out of extracted dylib(s) symtab")
	dyldExtractCmd.Flags().StringP("cache", "c", "", "Path to .a2s addr to sym cache file (speeds up analysis)")
	dyldExtractCmd.Flags().StringP("output", "o", "", "Directory to extract the dylib(s)")
	dyldExtractCmd.MarkFlagDirname("output")
	dyldExtractCmd.Flags().String("arch", "", "IPSW/URL: dyld_shared_cache architecture to read (e.g. arm64e)")
	dyldExtractCmd.RegisterFlagCompletionFunc("arch", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return dyld.DscArches, cobra.ShellCompDirectiveDefault
	})
	dyldExtractCmd.Flags().String("device", "", "IPSW/URL: device to select the cache for (product type or DMG board, e.g. Mac18,5)")
	dyldExtractCmd.Flags().Bool("driverkit", false, "IPSW/URL: read the DriverKit dyld_shared_cache")
	dyldExtractCmd.Flags().String("pem-db", "", "IPSW/URL: AEA pem DB JSON file")
	dyldExtractCmd.Flags().String("proxy", "", "HTTP/HTTPS proxy")
	dyldExtractCmd.Flags().Bool("insecure", false, "do not verify ssl certs")
	if enableDyldExtractProfiling {
		profile.AddFlags(dyldExtractCmd, &dyldExtractProfileFlags)
	}
	for _, name := range append([]string{"all", "force", "slide", "objc", "stubs", "no-locals", "cache", "output"}, firmwareFlags...) {
		viper.BindPFlag("dyld.extract."+name, dyldExtractCmd.Flags().Lookup(name))
	}
}

// dyldExtractCmd represents the extractDyld command
var dyldExtractCmd = &cobra.Command{
	Use:     "extract <DSC|IPSW|URL> <DYLIB>",
	Aliases: []string{"e"},
	Short:   "Extract dylib(s) for reverse engineering",
	Example: heredoc.Doc(`
		# Extract a dylib from a dyld_shared_cache
		$ ipsw dyld extract dyld_shared_cache_arm64e libobjc.A.dylib

		# Extract a dylib straight from an IPSW
		$ ipsw dyld extract iPhone.ipsw /usr/lib/libobjc.A.dylib --objc

		# Extract a dylib from a remote IPSW, for one device of a multi-device IPSW
		$ ipsw dyld extract https://updates.cdn-apple.com/.../UniversalMac.ipsw Foundation --device Mac18,5`),
	Args: cobra.MinimumNArgs(1),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) == 1 {
			return getImages(args[0]), cobra.ShellCompDirectiveDefault
		}
		return getDSCs(toComplete), cobra.ShellCompDirectiveDefault
	},
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		o := extractOptions{
			all:       viper.GetBool("dyld.extract.all"),
			force:     viper.GetBool("dyld.extract.force"),
			slide:     viper.GetBool("dyld.extract.slide"),
			objc:      viper.GetBool("dyld.extract.objc"),
			stubs:     viper.GetBool("dyld.extract.stubs"),
			noLocals:  viper.GetBool("dyld.extract.no-locals"),
			output:    viper.GetString("dyld.extract.output"),
			a2sCache:  viper.GetString("dyld.extract.cache"),
			arch:      viper.GetString("dyld.extract.arch"),
			device:    viper.GetString("dyld.extract.device"),
			driverKit: viper.GetBool("dyld.extract.driverkit"),
			pemDB:     viper.GetString("dyld.extract.pem-db"),
			proxy:     viper.GetString("dyld.extract.proxy"),
			insecure:  viper.GetBool("dyld.extract.insecure"),
		}
		// --objc writes resolved ObjC symbol addresses, so the dylib's own
		// pointers must be rebased too; otherwise the extracted file holds raw
		// cache slide-info pointers and cannot be re-parsed (e.g. by class-dump).
		if o.objc {
			o.slide = true
		}
		if o.all && len(args) > 1 {
			return fmt.Errorf("cannot specify DYLIB(s) when using --all")
		} else if !o.all && len(args) < 2 {
			return fmt.Errorf("must specify at least one DYLIB to extract")
		}

		if enableDyldExtractProfiling {
			prof := profile.New(dyldExtractProfileFlags.ToConfig())
			if err := prof.Start(); err != nil {
				return fmt.Errorf("failed to start profiling: %v", err)
			}
			defer func() {
				if err := prof.Stop(); err != nil {
					log.Errorf("failed to stop profiling: %v", err)
				}
				if dyldExtractProfileFlags.IsEnabled() {
					prof.PrintStats()
				}
			}()
		}

		if isFirmware(args[0]) {
			return extractFromFirmware(args[0], args[1:], o)
		}
		for _, name := range firmwareFlags {
			if cmd.Flags().Changed(name) {
				return fmt.Errorf("--%s needs an IPSW or a URL, not a dyld_shared_cache", name)
			}
		}
		return extractFromCache(args[0], args[1:], o)
	},
}

// Explicitly selected images share a flat output folder. Check all names
// before writing, even when --force allows replacing existing files.
type dylibOutputs map[string]string

// add records the file an image writes. It reports false for an image that is
// already selected, and fails for two images that write the same file.
func (outputs dylibOutputs) add(installPath string) (bool, error) {
	name := filepath.Base(installPath)
	previous, ok := outputs[name]
	if !ok {
		outputs[name] = installPath
		return true, nil
	}
	if previous == installPath {
		return false, nil
	}
	return false, fmt.Errorf("%q and %q both write %q; extract them separately", previous, installPath, name)
}

// selectImages finds each named image once, in the order given.
func selectImages(names []string, find func(string) (*dyld.CacheImage, error)) ([]*dyld.CacheImage, error) {
	images := make([]*dyld.CacheImage, 0, len(names))
	outputs := make(dylibOutputs)
	for _, name := range names {
		image, err := find(name)
		if err != nil {
			return nil, err
		}
		fresh, err := outputs.add(image.Name)
		if err != nil {
			return nil, err
		}
		if fresh {
			images = append(images, image)
		}
	}
	return images, nil
}

// extractFromCache extracts dylibs from a dyld_shared_cache file. With no
// output folder set they go beside the cache.
func extractFromCache(dscPath string, dylibs []string, o extractOptions) error {
	dscPath = filepath.Clean(dscPath)

	folder := filepath.Dir(dscPath) // default to folder of shared cache
	if len(o.output) > 0 {
		folder = o.output
	}

	dscPath, err := filepath.EvalSymlinks(dscPath)
	if err != nil {
		return fmt.Errorf("failed to resolve path %s: %w", dscPath, err)
	}

	f, err := dyld.Open(dscPath)
	if err != nil {
		return err
	}
	defer f.Close()

	if o.stubs {
		if err := f.OpenOrCreateA2SCache(cmp.Or(o.a2sCache, dscPath+".a2s")); err != nil {
			return err
		}
	}

	extraction := newCacheExtraction(f, folder, o)
	if o.all {
		return extraction.extractAll(dscPath)
	}
	images, err := selectImages(dylibs, f.Image)
	if err != nil {
		return err
	}
	return extraction.extract(images, logExtraction)
}

func logExtraction(fname string, created bool) {
	if created {
		log.Infof("Created %s", fname)
	} else {
		log.Warnf("Dylib already exists: %s", fname)
	}
}

// cacheExtraction writes images of an open cache below folder.
type cacheExtraction struct {
	f      *dyld.File
	folder string
	o      extractOptions
	// stubs returns the stub islands, which are the same for each image. The
	// result is shared and must not be changed.
	stubs func() ([]macho.Symbol, error)
}

func newCacheExtraction(f *dyld.File, folder string, o extractOptions) cacheExtraction {
	return cacheExtraction{f: f, folder: folder, o: o, stubs: stubSymbols(f.GetStubIslands)}
}

// stubSymbols returns the stub islands in address order, which is a total order
// as each address maps to one name. They are loaded on the first call only.
func stubSymbols(load func() (map[uint64]string, error)) func() ([]macho.Symbol, error) {
	return sync.OnceValues(func() ([]macho.Symbol, error) {
		islands, err := load()
		if err != nil {
			return nil, err
		}
		stubs := make([]macho.Symbol, 0, len(islands))
		for _, addr := range slices.Sorted(maps.Keys(islands)) {
			stubs = append(stubs, macho.Symbol{Name: islands[addr], Value: addr})
		}
		return stubs, nil
	})
}

func (c cacheExtraction) extractAll(dscPath string) error {
	p := mpb.New(mpb.WithWidth(80))
	// adding a single bar, which will inherit container's width
	name := "      "
	bar := p.New(int64(len(c.f.Images)),
		// progress bar filler with customized style
		mpb.BarStyle().Lbound("[").Filler("=").Tip(">").Padding("-").Rbound("|"),
		mpb.PrependDecorators(
			decor.Name(name, decor.WC{W: len(name), C: decor.DindentRight | decor.DextraSpace}),
			// replace ETA decorator with "done" message, OnComplete event
			decor.OnComplete(
				decor.AverageETA(decor.ET_STYLE_GO, decor.WC{W: 4}), "✅ ",
			),
		),
		mpb.AppendDecorators(
			decor.CountersNoUnit("%d/%d"),
			decor.Name(" ] "),
		),
	)
	log.Infof("Extracting all dylibs from %s", dscPath)
	if err := c.extract(c.f.Images, func(string, bool) { bar.Increment() }); err != nil {
		return err
	}
	p.Wait()
	return nil
}

// extract writes each image that is not extracted yet and reports every one to
// done, with whether it was created.
func (c cacheExtraction) extract(
	images []*dyld.CacheImage, done func(fname string, created bool),
) (err error) {
	root, err := utils.OpenFolder(c.folder, os.ModePerm)
	if err != nil {
		return fmt.Errorf("failed to open output folder %s: %w", c.folder, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	for _, image := range dyld.FreeEach(images) {
		name, exists, err := findOutput(root, image.Name, c.o.all)
		if err != nil {
			return fmt.Errorf("failed to extract dylib %q: %w", image.Name, err)
		}
		m, err := image.GetMacho()
		if err != nil {
			return err
		}
		fname := filepath.Join(c.folder, name)
		create := !exists || c.o.force
		if create {
			if err := c.write(image, m, fname); err != nil {
				return err
			}
		}
		done(fname, create)
	}
	return nil
}

// findOutput returns the path below root that an image is written to, and whether
// it exists. Without fullPath that is only its file name. The cache is not trusted:
// it fails if the install path, or a link that is already in root, leads out of root.
func findOutput(root *os.Root, installPath string, fullPath bool) (string, bool, error) {
	name := installPath
	if !fullPath {
		name = filepath.Base(installPath)
	}
	name = filepath.Clean(strings.TrimLeft(filepath.FromSlash(name), string(filepath.Separator)))
	if name == "." || !filepath.IsLocal(name) || strings.ContainsRune(name, 0) {
		return "", false, fmt.Errorf("%q is not a path inside the output folder", name)
	}
	_, err := root.Stat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return name, false, nil
	}
	return name, err == nil, err
}

func (c cacheExtraction) write(image *dyld.CacheImage, m *macho.File, fname string) error {
	var dcf *fixupchains.DyldChainedFixups
	if m.HasDyldChainedFixups() {
		var err error
		if dcf, err = m.DyldChainedFixups(); err != nil {
			log.Errorf("failed to parse fixups from in memory MachO for %s: %v",
				filepath.Base(image.Name), err)
		}
	}
	syms, err := c.symbols(image, m)
	if err != nil {
		return err
	}
	if err := dyld.ExportMacho(m, fname, dcf, m.GetBaseAddress(), syms); err != nil {
		if _, ok := errors.AsType[*fs.PathError](err); ok {
			return fmt.Errorf("failed to extract dylib %s: %v (try again with the "+
				"'--output' flag to write dylib to a writable folder)", image.Name, err)
		}
		return fmt.Errorf("failed to extract dylib %s: %v", image.Name, err)
	}
	if c.o.slide {
		log.Info("Applying DSC slide-info")
		if err := rebaseMachO(c.f, image, fname); err != nil {
			return fmt.Errorf("failed to rebase dylib via cache slide info: %v", err)
		}
	}
	return nil
}

// symbols returns the symbols to add to the image's own symbol table.
func (c cacheExtraction) symbols(
	image *dyld.CacheImage, m *macho.File,
) (syms []macho.Symbol, err error) {
	if !c.o.noLocals {
		_ = image.ParseLocalSymbols(false) // many caches have no local symbols to add
		syms = image.GetLocalSymbolsAsMachoSymbols()
	}
	if c.o.objc && m.HasObjC() {
		log.Info("Adding ObjC symbols")
		syms = appendNewSymbols(syms, m, objcSymbols(m))
	}
	if c.o.stubs {
		log.Info("Adding Stub Islands symbols")
		stubs, err := c.stubs()
		if err != nil {
			return nil, err
		}
		syms = appendNewSymbols(syms, m, stubs)
	}
	return syms, nil
}

// appendNewSymbols adds the names in added that neither syms nor the image's
// own symbol table already give at the same address. Each one becomes a local
// symbol of the section that holds its address, or an absolute one when no
// section of the image does.
func appendNewSymbols(syms []macho.Symbol, m *macho.File, added []macho.Symbol) []macho.Symbol {
	type nameAt struct {
		name  string
		value uint64
	}
	seen := make(map[nameAt]struct{}, len(syms))
	for _, sym := range syms {
		seen[nameAt{sym.Name, sym.Value}] = struct{}{}
	}
	if m.Symtab != nil {
		for _, sym := range m.Symtab.Syms {
			seen[nameAt{sym.Name, sym.Value}] = struct{}{}
		}
	}
	sections := newSymbolSections(m.Sections)
	syms = slices.Grow(syms, len(added))
	for _, sym := range added {
		key := nameAt{sym.Name, sym.Value}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		sym.Type, sym.Sect, sym.Desc = types.N_ABS, 0, 0
		if sect := sections.find(sym.Value); sect != 0 {
			sym.Type, sym.Sect = types.N_SECT, sect
		}
		syms = append(syms, sym)
	}
	return syms
}

// symbolSections are the sections of an image that a symbol can refer to, and
// the first and last address in any of them.
type symbolSections struct {
	sections    []*types.Section
	first, last uint64
}

func newSymbolSections(sections []*types.Section) symbolSections {
	s := symbolSections{sections[:min(len(sections), math.MaxUint8)], math.MaxUint64, 0}
	for _, sec := range s.sections {
		if sec.Size == 0 {
			continue
		}
		last := sec.Addr + sec.Size - 1
		if last < sec.Addr {
			last = math.MaxUint64
		}
		s.first, s.last = min(s.first, sec.Addr), max(s.last, last)
	}
	return s
}

// find returns the number of the section that holds addr, or 0 if none does.
func (s symbolSections) find(addr uint64) uint8 {
	if addr < s.first || addr > s.last {
		return 0
	}
	for idx, sec := range s.sections {
		if sec.Addr <= addr && addr-sec.Addr < sec.Size {
			return uint8(idx + 1)
		}
	}
	return 0
}

// objcSymbols names a dylib's ObjC protocols, classes, categories and methods
// at their addresses.
func objcSymbols(m *macho.File) []macho.Symbol {
	var syms []macho.Symbol
	if protos, err := m.GetObjCProtocols(); err == nil {
		for _, proto := range protos {
			syms = append(syms, macho.Symbol{
				Name:  proto.Name,
				Value: proto.Ptr,
			})
		}
	} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
		log.Error(err.Error())
	}
	if classes, err := m.GetObjCClasses(); err == nil {
		for _, class := range classes {
			syms = append(syms, macho.Symbol{
				Name:  class.Name,
				Value: class.ClassPtr,
			})
			for _, cmeth := range class.ClassMethods {
				syms = append(syms, macho.Symbol{
					Name:  fmt.Sprintf("+[%s %s]", class.Name, cmeth.Name),
					Value: cmeth.ImpVMAddr,
				})
			}
			for _, imeth := range class.InstanceMethods {
				syms = append(syms, macho.Symbol{
					Name:  fmt.Sprintf("-[%s %s]", class.Name, imeth.Name),
					Value: imeth.ImpVMAddr,
				})
			}
		}
	} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
		log.Error(err.Error())
	}
	if cats, err := m.GetObjCCategories(); err == nil {
		for _, cat := range cats {
			syms = append(syms, macho.Symbol{
				Name:  cat.Name,
				Value: cat.VMAddr,
			})
			for _, imeth := range cat.InstanceMethods {
				syms = append(syms, macho.Symbol{
					Name:  fmt.Sprintf("-[%s %s]", cat.Name, imeth.Name),
					Value: imeth.ImpVMAddr,
				})
			}
		}
	} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
		log.Error(err.Error())
	}
	return syms
}
