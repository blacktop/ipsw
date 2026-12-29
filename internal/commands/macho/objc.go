// Package macho provides functionality for parsing Mach-O files.
package macho

import (
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/swift"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-macho/types/objc"
	"github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/tbd"
)

// ErrNoObjc is returned when a MachO does not contain objc info
var ErrNoObjc = errors.New("macho does not contain objc info")

var baseFrameworks = []string{"Foundation", "CoreFoundation", "libobjc.A.dylib"}

// ObjcConfig for MachO ObjC parser
type ObjcConfig struct {
	Name     string
	Verbose  bool
	Addrs    bool
	Headers  bool
	ObjcRefs bool
	Deps     bool
	Generic  bool
	Demangle bool

	IpswVersion string

	Color  bool
	Theme  string
	Output string
}

// Imports represents the imported symbols, local symbols, classes, and protocols for a ObjC header
type Imports struct {
	Imports []string
	Locals  []string
	Classes []string
	Protos  []string
}

func (i *Imports) uniq(foundation map[string][]string) {
	slices.Sort(i.Imports)
	slices.Sort(i.Locals)
	slices.Sort(i.Classes)
	slices.Sort(i.Protos)
	i.Imports = slices.Compact(i.Imports)
	i.Locals = slices.Compact(i.Locals)
	i.Classes = slices.Compact(i.Classes)
	i.Protos = slices.Compact(i.Protos)
	i.Imports = slices.DeleteFunc(i.Imports, func(l string) bool {
		l = strings.TrimSuffix(l, "-Protocol.h")
		l = strings.TrimSuffix(l, ".h")
		_, foundC := slices.BinarySearch(foundation["classes"], l)
		_, foundP := slices.BinarySearch(foundation["protocols"], l)
		return foundC || foundP
	})
	i.Locals = slices.DeleteFunc(i.Locals, func(l string) bool {
		l = strings.TrimSuffix(l, "-Protocol.h")
		l = strings.TrimSuffix(l, ".h")
		_, foundC := slices.BinarySearch(foundation["classes"], l)
		_, foundP := slices.BinarySearch(foundation["protocols"], l)
		return foundC || foundP
	})
	// remove Foundation classes
	i.Classes = slices.DeleteFunc(i.Classes, func(c string) bool {
		_, found := slices.BinarySearch(foundation["classes"], c)
		return found
	})
	// remove Foundation protocols
	i.Protos = slices.DeleteFunc(i.Protos, func(p string) bool {
		_, found := slices.BinarySearch(foundation["protocols"], p)
		return found
	})
}

// uniqueHeaders gives each header a file and include guard of its own. Two
// objects can want the same ones, such as categories that share a name on
// classes the image does not name. Every header keeps its own file and guard
// when free, so other headers' imports of it still resolve; a later header
// that wants a taken one gets a number that no other header wants for itself,
// so no header replaces another and all can be imported together.
func uniqueHeaders(hdrs []*headerInfo) {
	ownFiles, ownGuards := make(map[string]bool), make(map[string]bool)
	for _, hdr := range hdrs {
		ownFiles[hdr.FileName], ownGuards[hdr.Name] = true, true
	}
	files, guards := make(map[string]bool), make(map[string]bool)
	for _, hdr := range hdrs {
		fname, guard := hdr.FileName, hdr.Name
		ext := filepath.Ext(fname)
		stem := strings.TrimSuffix(fname, ext)
		hdr.FileName = claimName(files, ownFiles, fname, func(n int) string {
			return fmt.Sprintf("%s-%d%s", stem, n, ext)
		})
		hdr.Name = claimName(guards, ownGuards, guard, func(n int) string {
			return fmt.Sprintf("%s_%d", guard, n)
		})
	}
}

// claimName marks and returns name if it is not taken, or else the first
// numbered form of it that is neither taken nor wanted by another header.
func claimName(taken, wanted map[string]bool, name string, numbered func(int) string) string {
	for n := 2; taken[name]; n++ {
		if next := numbered(n); !wanted[next] {
			name = next
		}
	}
	taken[name] = true
	return name
}

type headerInfo struct {
	FileName      string
	IpswVersion   string
	BuildVersions []string
	SourceVersion string
	IsUmbrella    bool
	Name          string
	Imports       Imports
	Object        string
}

func (o *ObjC) maybeDemangle(text string) string {
	if !o.conf.Demangle {
		return text
	}
	return swift.DemangleBlob(text)
}

type objcDescriber interface {
	Verbose() string
	WithAddrs() string
}

func (o *ObjC) verboseOrAddrs(v objcDescriber) string {
	if o.conf.Addrs {
		return o.maybeDemangle(v.WithAddrs())
	}
	return o.maybeDemangle(v.Verbose())
}

// ObjC represents a MachO ObjC parser
type ObjC struct {
	conf  *ObjcConfig
	file  *macho.File
	cache *dyld.File
	deps  []*macho.File

	baseFWs map[string][]string
}

// NewObjC returns a new MachO ObjC parser instance
func NewObjC(file *macho.File, dsc *dyld.File, conf *ObjcConfig) (*ObjC, error) {
	if !file.HasObjC() {
		return nil, ErrNoObjc
	}

	o := &ObjC{
		conf:    conf,
		file:    file,
		cache:   dsc,
		baseFWs: make(map[string][]string),
	}

	if o.conf.Deps {
		if dsc == nil {
			return nil, fmt.Errorf("dyld shared cache is required to dump imported private frameworks")
		}
		deps, err := loadImportedMachODependencies(
			o.cache,
			o.conf.Name,
			file.ImportedLibraries(),
			o.conf.Headers,
		)
		if err != nil {
			return nil, err
		}
		o.deps = deps
	}

	return o, nil
}

// DumpClass returns a ObjC classes matching a given pattern from a MachO
func (o *ObjC) DumpClass(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile regex: %v", err)
	}
	ms := []*macho.File{o.file}
	if o.conf.Deps {
		ms = append(ms, o.deps...)
	}
	for _, m := range ms {
		classes, err := m.GetObjCClasses()
		if err != nil {
			if errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			return err
		}

		slices.SortStableFunc(classes, func(a, b objc.Class) int {
			return cmp.Compare(a.Name, b.Name)
		})

		for _, class := range classes {
			if re.MatchString(class.Name) {
				if o.conf.Color {
					quick.Highlight(os.Stdout, o.verboseOrAddrs(&class), "objc", "terminal256", o.conf.Theme)
					quick.Highlight(os.Stdout, "\n/****************************************/\n\n", "objc", "terminal256", o.conf.Theme)
				} else {
					fmt.Println(o.verboseOrAddrs(&class))
				}
			}
		}
	}
	return nil
}

// DumpProtocol returns a ObjC protocols matching a given pattern from a MachO
func (o *ObjC) DumpProtocol(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile regex: %v", err)
	}
	ms := []*macho.File{o.file}
	if o.conf.Deps {
		ms = append(ms, o.deps...)
	}
	for _, m := range ms {
		protos, err := m.GetObjCProtocols()
		if err != nil {
			if errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			return err
		}

		slices.SortStableFunc(protos, func(a, b objc.Protocol) int {
			return cmp.Compare(a.Name, b.Name)
		})
		seen := make(map[uint64]bool)

		for _, proto := range protos {
			if re.MatchString(proto.Name) {
				if _, ok := seen[proto.Ptr]; !ok { // prevent displaying duplicates
					if o.conf.Color {
						quick.Highlight(os.Stdout, o.verboseOrAddrs(&proto), "objc", "terminal256", o.conf.Theme)
						quick.Highlight(os.Stdout, "\n/****************************************/\n\n", "objc", "terminal256", o.conf.Theme)
					} else {
						fmt.Println(o.verboseOrAddrs(&proto))
					}
					seen[proto.Ptr] = true
				}
			}
		}
	}
	return nil
}

// DumpCategory returns a ObjC categories matching a given pattern from a MachO
func (o *ObjC) DumpCategory(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile regex: %v", err)
	}
	ms := []*macho.File{o.file}
	if o.conf.Deps {
		ms = append(ms, o.deps...)
	}
	for _, m := range ms {
		cats, err := m.GetObjCCategories()
		if err != nil {
			if errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			return err
		}

		slices.SortStableFunc(cats, func(a, b objc.Category) int {
			return cmp.Compare(a.Name, b.Name)
		})

		for _, cat := range cats {
			if re.MatchString(cat.Name) {
				if o.conf.Color {
					quick.Highlight(os.Stdout, o.verboseOrAddrs(&cat), "objc", "terminal256", o.conf.Theme)
					quick.Highlight(os.Stdout, "\n/****************************************/\n\n", "objc", "terminal256", o.conf.Theme)
				} else {
					fmt.Println(o.verboseOrAddrs(&cat))
				}
			}
		}
	}
	return nil
}

// Dump outputs ObjC info from a MachO
func (o *ObjC) Dump() error {
	ms := []*macho.File{o.file}
	if o.conf.Deps {
		ms = append(ms, o.deps...)
	}
	for _, m := range ms {
		if o.conf.Verbose {
			if info, err := m.GetObjCImageInfo(); err == nil {
				fmt.Println(info.Flags)
			} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			fmt.Println(m.GetObjCToc())
		}
		/* ObjC Protocols */
		if protos, err := m.GetObjCProtocols(); err == nil {
			slices.SortStableFunc(protos, func(a, b objc.Protocol) int {
				return cmp.Compare(a.Name, b.Name)
			})
			seen := make(map[uint64]bool)
			for _, proto := range protos {
				if _, ok := seen[proto.Ptr]; !ok { // prevent displaying duplicates
					if o.conf.Verbose {
						if o.conf.Color {
							quick.Highlight(os.Stdout, o.verboseOrAddrs(&proto), "objc", "terminal256", o.conf.Theme)
							quick.Highlight(os.Stdout, "\n/****************************************/\n\n", "objc", "terminal256", o.conf.Theme)
						} else {
							fmt.Println(o.verboseOrAddrs(&proto))
						}
					} else {
						if o.conf.Color {
							quick.Highlight(os.Stdout, proto.String()+"\n", "objc", "terminal256", o.conf.Theme)
						} else {
							fmt.Println(proto.String())
						}
					}
					seen[proto.Ptr] = true
				}
			}
		} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
			return err
		}
		/* ObjC Classes */
		if classes, err := m.GetObjCClasses(); err == nil {
			slices.SortStableFunc(classes, func(a, b objc.Class) int {
				return cmp.Compare(a.Name, b.Name)
			})
			for _, class := range classes {
				if o.conf.Verbose {
					if o.conf.Color {
						quick.Highlight(os.Stdout, o.verboseOrAddrs(&class), "objc", "terminal256", o.conf.Theme)
						quick.Highlight(os.Stdout, "\n/****************************************/\n\n", "objc", "terminal256", o.conf.Theme)
					} else {
						fmt.Println(o.verboseOrAddrs(&class))
					}
				} else {
					if o.conf.Color {
						quick.Highlight(os.Stdout, class.String()+"\n", "objc", "terminal256", o.conf.Theme)
					} else {
						fmt.Println(class.String())
					}
				}
			}
		} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
			return err
		}
		/* ObjC Categories */
		if cats, err := m.GetObjCCategories(); err == nil {
			slices.SortStableFunc(cats, func(a, b objc.Category) int {
				return cmp.Compare(a.Name, b.Name)
			})
			for _, cat := range cats {
				if o.conf.Verbose {
					if o.conf.Color {
						quick.Highlight(os.Stdout, o.verboseOrAddrs(&cat), "objc", "terminal256", o.conf.Theme)
						quick.Highlight(os.Stdout, "\n/****************************************/\n\n", "objc", "terminal256", o.conf.Theme)
					} else {
						fmt.Println(o.verboseOrAddrs(&cat))
					}
				} else {
					if o.conf.Color {
						quick.Highlight(os.Stdout, cat.String()+"\n", "objc", "terminal256", o.conf.Theme)
					} else {
						fmt.Println(cat.String())
					}
				}
			}
		} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
			return err
		}
		if o.conf.ObjcRefs {
			if protRefs, err := m.GetObjCProtoReferences(); err == nil {
				fmt.Printf("\n@protocol refs\n")
				for off, prot := range protRefs {
					fmt.Printf("0x%011x => 0x%011x: %s\n", off, prot.Ptr, prot.Name)
				}
			} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			if clsRefs, err := m.GetObjCClassReferences(); err == nil {
				fmt.Printf("\n@class refs\n")
				for off, cls := range clsRefs {
					fmt.Printf("0x%011x => 0x%011x: %s\n", off, cls.ClassPtr, cls.Name)
				}
			} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			if supRefs, err := m.GetObjCSuperReferences(); err == nil {
				fmt.Printf("\n@super refs\n")
				for off, sup := range supRefs {
					fmt.Printf("0x%011x => 0x%011x: %s\n", off, sup.ClassPtr, sup.Name)
				}
			} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			if selRefs, err := m.GetObjCSelectorReferences(); err == nil {
				fmt.Printf("\n@selectors refs\n")
				for off, sel := range selRefs {
					fmt.Printf("0x%011x => 0x%011x: %s\n", off, sel.VMAddr, sel.Name)
				}
			} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
				return err
			}
			if o.conf.Verbose {
				if classes, err := m.GetObjCClassNames(); err == nil {
					fmt.Printf("\n@objc_classname\n")
					for vmaddr, className := range classes {
						fmt.Printf("0x%011x: %s\n", vmaddr, className)
					}
				} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
					return err
				}
				if methods, err := m.GetObjCMethodNames(); err == nil {
					fmt.Printf("\n@objc_methname\n")
					for vmaddr, method := range methods {
						fmt.Printf("0x%011x: %s\n", vmaddr, method)
					}
				} else if !errors.Is(err, macho.ErrObjcSectionNotFound) {
					return err
				}
			}
		}
	}
	return nil
}

// Headers outputs ObjC class-dump headers from a MachO
func (o *ObjC) Headers() error {

	// scan DSC for Foundation/CoreFoundation classes and protocols
	if o.cache != nil {
		if err := o.scanBaseFrameworks(); err != nil {
			return err
		}
	}

	for _, m := range o.deps {
		if err := o.writeMachoHeaders(m); err != nil {
			return err
		}
	}

	return o.writeMachoHeaders(o.file)
}

func (o *ObjC) writeMachoHeaders(m *macho.File) error {
	if !m.HasObjC() {
		return nil
	}
	if id := m.DylibID(); id != nil {
		o.useDylibName(id.Name)
	}

	classes, err := sortedObjCClasses(m)
	if err != nil {
		return err
	}
	protos, err := sortedObjCProtocols(m)
	if err != nil {
		return err
	}
	// Collect the imports first: building the headers drops property accessors and ivars.
	imps := o.forwardDeclarations(classes, protos)
	hdrs := append(o.classHeaders(classes, imps), o.protocolHeaders(protos, imps)...)

	cats, err := m.GetObjCCategories()
	if err != nil && !errors.Is(err, macho.ErrObjcSectionNotFound) {
		return err
	}
	return o.writeHeaderSet(m, append(hdrs, o.categoryHeaders(cats, imps)...))
}

// useDylibName names the output folder after the dylib with install name id. It keeps the
// current name if the last element of id is not a folder name, such as "..".
func (o *ObjC) useDylibName(id string) {
	base := filepath.Base(id)
	if err := utils.ValidatePathComponent(base); err != nil {
		log.Warnf("dylib ID %q does not name a folder, writing headers to %q: %v",
			id, o.conf.Name, err)
		return
	}
	o.conf.Name = base
}

// headerFileSanitizer replaces the bytes that would turn a name into a path.
var headerFileSanitizer = strings.NewReplacer("/", "_", `\`, "_", "\x00", "_")

// newHeader describes the header file named file in the output folder of this Mach-O.
// file is built from names in the Mach-O, which is not trusted.
func (o *ObjC) newHeader(file, name string, imp Imports, object string) *headerInfo {
	return &headerInfo{
		FileName: filepath.Join(o.conf.Output, o.conf.Name,
			headerFileSanitizer.Replace(file)),
		IpswVersion: o.conf.IpswVersion,
		Name:        name,
		Imports:     imp,
		Object:      object,
	}
}

// dropAccessors removes the methods that get or set props.
func dropAccessors(methods []objc.Method, props []objc.Property) []objc.Method {
	accessors := make(map[string]bool, 2*len(props))
	for _, prop := range props {
		accessors[prop.Name] = true
		if prop.Name != "" {
			accessors["set"+strings.ToUpper(prop.Name[:1])+prop.Name[1:]+":"] = true
		}
	}
	return slices.DeleteFunc(methods, func(m objc.Method) bool { return accessors[m.Name] })
}

func (o *ObjC) classHeaders(classes []objc.Class, imps map[string]Imports) []*headerInfo {
	var hdrs []*headerInfo
	for _, class := range classes {
		// remove ivars that are properties
		class.Ivars = slices.DeleteFunc(class.Ivars, func(i objc.Ivar) bool {
			name := strings.TrimPrefix(i.Name, "_")
			return slices.ContainsFunc(class.Props, func(p objc.Property) bool {
				return p.Name == name
			})
		})
		class.InstanceMethods = dropAccessors(class.InstanceMethods, class.Props)
		hdrs = append(hdrs, o.newHeader(
			class.Name+".h", class.Name, imps[class.Name], o.verboseOrAddrs(&class)))
	}
	return hdrs
}

func (o *ObjC) protocolHeaders(protos []objc.Protocol, imps map[string]Imports) []*headerInfo {
	var hdrs []*headerInfo
	isBase := slices.Contains(baseFrameworks, o.conf.Name)
	seen := make(map[uint64]bool)
	for _, proto := range protos {
		_, inBase := slices.BinarySearch(o.baseFWs["protocols"], proto.Name)
		if seen[proto.Ptr] || inBase && !isBase {
			continue // skip duplicates and Foundation protocols
		}
		seen[proto.Ptr] = true
		proto.InstanceMethods = dropAccessors(proto.InstanceMethods, proto.InstanceProperties)
		proto.OptionalInstanceMethods = dropAccessors(
			proto.OptionalInstanceMethods, proto.InstanceProperties)
		hdrs = append(hdrs, o.newHeader(proto.Name+"-Protocol.h", proto.Name+"_Protocol",
			imps[proto.Name+"-Protocol"], o.verboseOrAddrs(&proto)))
	}
	return hdrs
}

func (o *ObjC) categoryHeaders(cats []objc.Category, imps map[string]Imports) []*headerInfo {
	slices.SortStableFunc(cats, func(a, b objc.Category) int {
		return cmp.Compare(a.Name, b.Name)
	})
	var hdrs []*headerInfo
	for _, cat := range cats {
		file, name := cat.Name, cat.Name
		if cat.Class != nil && cat.Class.Name != "" {
			file = cat.Class.Name + "+" + cat.Name
			name = cat.Class.Name + "_" + cat.Name
		}
		hdrs = append(hdrs, o.newHeader(file+".h", name, imps[cat.Name], o.verboseOrAddrs(&cat)))
	}
	return hdrs
}

// writeHeaderSet writes the headers of m and the umbrella header that imports them.
func (o *ObjC) writeHeaderSet(m *macho.File, hdrs []*headerInfo) error {
	if len(hdrs) == 0 {
		return nil
	}
	var buildVersions []string
	for _, bv := range m.GetLoadsByName("LC_BUILD_VERSION") {
		buildVersions = append(buildVersions, bv.String())
	}
	var sourceVersion string
	if svers := m.GetLoadsByName("LC_SOURCE_VERSION"); len(svers) > 0 {
		sourceVersion = svers[0].String()
	}

	uniqueHeaders(hdrs)
	var files []string
	var imports strings.Builder
	for _, hdr := range hdrs {
		hdr.BuildVersions, hdr.SourceVersion = buildVersions, sourceVersion
		if err := writeHeader(hdr); err != nil {
			return err
		}
		file := filepath.Base(hdr.FileName)
		files = append(files, file)
		fmt.Fprintf(&imports, "#import \"%s\"\n", file)
	}

	umbrella := o.conf.Name
	if slices.Contains(files, umbrella+".h") {
		umbrella += "-Umbrella"
	}
	hdr := o.newHeader(
		umbrella+".h", strings.ReplaceAll(umbrella, "-", "_"), Imports{}, imports.String())
	hdr.BuildVersions, hdr.SourceVersion = buildVersions, sourceVersion
	hdr.IsUmbrella = true
	return writeHeader(hdr)
}

type XCFrameworkAvailableLibrary struct {
	BinaryPath               string   `plist:"BinaryPath"`
	LibraryIdentifier        string   `plist:"LibraryIdentifier"`
	LibraryPath              string   `plist:"libraryPath"`
	SupportedArchitectures   []string `plist:"SupportedArchitectures"`
	SupportedPlatform        string   `plist:"SupportedPlatform"`
	SupportedPlatformVariant string   `plist:"SupportedPlatformVariant,omitempty"`
}

type XCFrameworkInfoPlist struct {
	AvailableLibraries       []XCFrameworkAvailableLibrary `plist:"AvailableLibraries"`
	CFBundlePackageType      string                        `plist:"CFBundlePackageType"`
	XCFrameworkFormatVersion string                        `plist:"XCFrameworkFormatVersion"`
}
type XCFrameworkLibraryInfoPlist struct {
	BuildMachineOSBuild           string   `plist:"BuildMachineOSBuild"`
	CFBundleDevelopmentRegion     string   `plist:"CFBundleDevelopmentRegion"`
	CFBundleExecutable            string   `plist:"CFBundleExecutable"`
	CFBundleIdentifier            string   `plist:"CFBundleIdentifier"`
	CFBundleInfoDictionaryVersion string   `plist:"CFBundleInfoDictionaryVersion"`
	CFBundleName                  string   `plist:"CFBundleName"`
	CFBundlePackageType           string   `plist:"CFBundlePackageType"`
	CFBundleShortVersionString    string   `plist:"CFBundleShortVersionString"`
	CFBundleSignature             string   `plist:"CFBundleSignature"`
	CFBundleSupportedPlatforms    []string `plist:"CFBundleSupportedPlatforms"`
	CFBundleVersion               string   `plist:"CFBundleVersion"`
	DTCompiler                    string   `plist:"DTCompiler"`
	DTPlatformBuild               string   `plist:"DTPlatformBuild"`
	DTPlatformName                string   `plist:"DTPlatformName"`
	DTPlatformVersion             string   `plist:"DTPlatformVersion"`
	DTSDKBuild                    string   `plist:"DTSDKBuild"`
	DTSDKName                     string   `plist:"DTSDKName"`
	DTXcode                       string   `plist:"DTXcode"`
	DTXcodeBuild                  string   `plist:"DTXcodeBuild"`
	LSMinimumSystemVersion        string   `plist:"LSMinimumSystemVersion,omitempty"`
	MinimumOSVersion              string   `plist:"MinimumOSVersion,omitempty"`
	UIDeviceFamily                []uint64 `plist:"UIDeviceFamily,omitempty"`
}

type XCFrameworkConfig struct {
	LibraryIdentifier        string
	SupportedArchitectures   []string
	SupportedPlatform        string
	SupportedPlatformVariant string
	CFBundleVersion          string
	DTPlatformVersion        string
	LSMinimumSystemVersion   string
}

// XCFramework outputs and XCFramework for a DSC dylib
func (o *ObjC) XCFramework() error {
	var xcfw XCFrameworkConfig

	xcfolder := filepath.Join(o.conf.Output, o.conf.Name+".xcframework")
	if err := os.MkdirAll(xcfolder, 0o750); err != nil {
		return fmt.Errorf("failed to create XCFramework folder: %w", err)
	}

	image, err := o.cache.Image(o.conf.Name)
	if err != nil {
		return fmt.Errorf("failed to get image %s: %w", o.conf.Name, err)
	}
	m, err := image.GetMacho()
	if err != nil {
		return fmt.Errorf("failed to get macho from image %s: %w", o.conf.Name, err)
	}

	if bvs := m.BuildVersions(); len(bvs) == 0 { // TODO: support universal MachOs (with multiple architectures)
		return fmt.Errorf("no build versions found in %s", o.conf.Name)
	} else {
		for _, bv := range bvs {
			switch bv.Platform {
			case types.Platform_iOsSimulator, types.Platform_tvOsSimulator, types.Platform_watchOsSimulator, types.Platform_visionOsSimulator:
				xcfw.LibraryIdentifier += "_simulator"
				xcfw.SupportedPlatformVariant = "simulator"
			default:
				xcfw.LibraryIdentifier += strings.ToLower(bv.Platform.String())
				xcfw.SupportedPlatform = strings.ToLower(bv.Platform.String())
				xcfw.DTPlatformVersion = bv.Sdk.String()
				xcfw.LSMinimumSystemVersion = bv.Minos.String()
				switch m.CPU {
				case types.CPUAmd64:
					xcfw.LibraryIdentifier += "_x86_64"
					xcfw.SupportedArchitectures = append(xcfw.SupportedArchitectures, "x86_64")
				case types.CPUArm64:
					if m.SubCPU.String(m.CPU) == "arm64e" {
						xcfw.LibraryIdentifier += "_arm64e"
					} else {
						xcfw.LibraryIdentifier += "_arm64"
					}
				}
			}
		}
	}

	if id := m.DylibID(); id != nil {
		xcfw.CFBundleVersion = id.CurrentVersion.String()
	}

	/* generate XCFramework Info.plist */
	f, err := os.Create(filepath.Join(xcfolder, "Info.plist"))
	if err != nil {
		return fmt.Errorf("failed to create %s: %w", filepath.Join(xcfolder, "Info.plist"), err)
	}
	defer f.Close()

	enc := plist.NewEncoder(f)
	enc.Indent("    ")
	if err := enc.Encode(XCFrameworkInfoPlist{
		AvailableLibraries: []XCFrameworkAvailableLibrary{
			{
				BinaryPath:               o.conf.Name + ".framework/" + o.conf.Name + ".tbd",
				LibraryIdentifier:        xcfw.LibraryIdentifier,
				LibraryPath:              o.conf.Name + ".framework",
				SupportedArchitectures:   xcfw.SupportedArchitectures,
				SupportedPlatform:        xcfw.SupportedPlatform,
				SupportedPlatformVariant: xcfw.SupportedPlatformVariant,
			},
		},
		CFBundlePackageType:      "XFWK",
		XCFrameworkFormatVersion: "1.0",
	}); err != nil {
		return fmt.Errorf("failed to create XCFramework Info.plist")
	}

	/* create folder structure */
	fwfolder := filepath.Join(xcfolder, xcfw.LibraryIdentifier, o.conf.Name+".framework")
	if err := os.MkdirAll(filepath.Join(fwfolder, "Headers"), 0o750); err != nil {
		return fmt.Errorf("failed to create Headers folder: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(fwfolder, "Modules"), 0o750); err != nil {
		return fmt.Errorf("failed to create Modules folder: %w", err)
	}

	/* generate framework tbd */
	var reexports []string
	if rexps := m.GetLoadsByName("LC_REEXPORT_DYLIB"); len(rexps) > 0 {
		for _, rexp := range rexps {
			reexports = append(reexports, rexp.(*macho.ReExportDylib).Name)
		}
	}
	t, err := tbd.NewTBD(image, reexports, false)
	if err != nil {
		return fmt.Errorf("failed to create tbd: %w", err)
	}
	outTBD, err := t.Generate()
	if err != nil {
		return fmt.Errorf("failed to generate tbd: %w", err)
	}
	outTBD += "...\n"
	tbdFile := filepath.Join(fwfolder, o.conf.Name+".tbd")
	if err = os.WriteFile(tbdFile, []byte(outTBD), 0o660); err != nil {
		return fmt.Errorf("failed to write tbd file %s: %v", tbdFile, err)
	}

	/* generate modulemap */
	if err := os.WriteFile(filepath.Join(fwfolder, "Modules", "module.modulemap"), fmt.Appendf(nil,
		"module %s [system] {\n"+
			"    header \"Headers/%s.h\"\n"+ // NOTE: this SHOULD be the umbrella header
			"    export *\n"+
			"}\n", o.conf.Name, o.conf.Name,
	), 0o660); err != nil {
		return fmt.Errorf("failed to write module.modulemap file: %v", err)
	}

	/* generate XCFramework Library Info.plist */
	f2, err := os.Create(filepath.Join(fwfolder, "Info.plist"))
	if err != nil {
		return fmt.Errorf("failed to create %s: %w", filepath.Join(fwfolder, "Info.plist"), err)
	}
	defer f2.Close()
	enc = plist.NewEncoder(f2)
	enc.Indent("    ")
	if err := enc.Encode(XCFrameworkLibraryInfoPlist{
		BuildMachineOSBuild:           "23E224",
		CFBundleDevelopmentRegion:     "en",
		CFBundleExecutable:            o.conf.Name + ".tbd",
		CFBundleIdentifier:            "com.apple." + strings.ToLower(o.conf.Name),
		CFBundleInfoDictionaryVersion: "6.0",
		CFBundleName:                  o.conf.Name,
		CFBundlePackageType:           "FMWK",
		CFBundleShortVersionString:    "1.0",
		CFBundleSignature:             "????",
		CFBundleVersion:               xcfw.CFBundleVersion,
		DTCompiler:                    "com.apple.compilers.llvm.clang.1_0",
		CFBundleSupportedPlatforms:    []string{xcfw.SupportedPlatform}, // TODO: add variants (or universal dylib/macho support)
		DTPlatformName:                xcfw.SupportedPlatform,
		DTPlatformVersion:             xcfw.DTPlatformVersion,
		DTPlatformBuild:               "",
		DTSDKBuild:                    "23E224",
		DTSDKName:                     fmt.Sprintf("%s%s.internal", xcfw.SupportedPlatform, xcfw.DTPlatformVersion),
		DTXcode:                       "1500",
		DTXcodeBuild:                  "15E6079e", // Xcode 15.3
		LSMinimumSystemVersion:        xcfw.LSMinimumSystemVersion,
	}); err != nil {
		return fmt.Errorf("failed to create XCFramework Info.plist")
	}

	/* generate Headers */
	o.conf.Headers = true
	o.conf.Output = filepath.Join(fwfolder, "Headers")
	return o.Headers()
}

func (o *ObjC) SwiftPackage() error {
	return fmt.Errorf("not implemented yet (coming soon)")
}

/* utils */

func writeHeader(hdr *headerInfo) error {
	var out strings.Builder
	out.WriteString(fmt.Sprintf(
		"//\n"+
			"//   Generated by https://github.com/blacktop/ipsw (%s)\n"+
			"//\n"+
			"//    - LC_BUILD_VERSION:  %s\n"+
			"//    - LC_SOURCE_VERSION: %s\n"+
			"//\n"+
			"#ifndef %s_h\n"+
			"#define %s_h\n",
		hdr.IpswVersion,
		strings.Join(hdr.BuildVersions, "\n//    - LC_BUILD_VERSION:  "),
		hdr.SourceVersion,
		hdr.Name,
		hdr.Name))
	if !hdr.IsUmbrella {
		out.WriteString("@import Foundation;\n")
	}
	out.WriteString("\n")
	if len(hdr.Imports.Imports) > 0 {
		for _, imp := range hdr.Imports.Imports {
			out.WriteString(fmt.Sprintf("#include \"%s\"\n", imp))
		}
	}
	if len(hdr.Imports.Locals) > 0 {
		for _, local := range hdr.Imports.Locals {
			out.WriteString(fmt.Sprintf("#include \"%s\"\n", local))
		}
	}
	if len(hdr.Imports.Imports) > 0 || len(hdr.Imports.Locals) > 0 {
		out.WriteString("\n")
	}
	if len(hdr.Imports.Classes) > 0 {
		out.WriteString(fmt.Sprintf("@class %s;\n", strings.Join(hdr.Imports.Classes, ", ")))
	}
	if len(hdr.Imports.Protos) > 0 {
		out.WriteString(fmt.Sprintf("@protocol %s;\n", strings.Join(hdr.Imports.Protos, ", ")))
	}
	if len(hdr.Imports.Classes) > 0 || len(hdr.Imports.Protos) > 0 {
		out.WriteString("\n")
	}
	out.WriteString(fmt.Sprintf("%s\n", hdr.Object))
	out.WriteString(fmt.Sprintf("#endif /* %s_h */\n", hdr.Name))

	if err := os.MkdirAll(filepath.Dir(hdr.FileName), 0o750); err != nil {
		return err
	}
	log.Infof("Creating %s", hdr.FileName)
	if err := os.WriteFile(hdr.FileName, []byte(out.String()), 0644); err != nil {
		if !errors.Is(err, syscall.ENAMETOOLONG) {
			return fmt.Errorf("failed to write header %s: %w", hdr.FileName, err)
		}
		// The hash of the full name keeps two long names with one prefix apart.
		stem := strings.TrimSuffix(filepath.Base(hdr.FileName), filepath.Ext(hdr.FileName))
		sum := fnv.New32a()
		_, _ = sum.Write([]byte(stem))
		prefix := strings.ToValidUTF8(stem[:min(len(stem), 50)], "")
		hdr.FileName = filepath.Join(filepath.Dir(hdr.FileName),
			fmt.Sprintf("%s-%08x.h", prefix, sum.Sum32()))
		log.Warnf("Filename too long; truncating to '%s'", hdr.FileName)
		if err := os.WriteFile(hdr.FileName, []byte(out.String()), 0644); err != nil {
			return fmt.Errorf("failed to write header %s: %w", hdr.FileName, err)
		}
	}

	return nil
}

func sortedObjCClasses(m *macho.File) ([]objc.Class, error) {
	classes, err := m.GetObjCClasses()
	if err != nil && !errors.Is(err, macho.ErrObjcSectionNotFound) {
		return nil, err
	}
	slices.SortStableFunc(classes, func(a, b objc.Class) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return classes, nil
}

func sortedObjCProtocols(m *macho.File) ([]objc.Protocol, error) {
	protos, err := m.GetObjCProtocols()
	if err != nil && !errors.Is(err, macho.ErrObjcSectionNotFound) {
		return nil, err
	}
	slices.SortStableFunc(protos, func(a, b objc.Protocol) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return protos, nil
}

// objcNames are the classes and protocols that the Mach-O being dumped declares.
type objcNames struct {
	classes map[string]bool
	protos  map[string]bool
}

// addClass imports the header of a class of this Mach-O, unless that is self, and forward
// declares any other class.
func (i *Imports) addClass(name, self string, names objcNames) {
	switch file := name + ".h"; {
	case name == "":
	case !names.classes[name]:
		i.Classes = append(i.Classes, name)
	case file != self:
		i.Locals = append(i.Locals, file)
	}
}

// addProtocol is addClass for a protocol.
func (i *Imports) addProtocol(name, self string, names objcNames) {
	switch file := name + "-Protocol.h"; {
	case !names.protos[name]:
		i.Protos = append(i.Protos, name)
	case file != self:
		i.Locals = append(i.Locals, file)
	}
}

// forwardDeclarations returns the imports of each header, by class name and by protocol
// name with the suffix "-Protocol".
func (o *ObjC) forwardDeclarations(
	classes []objc.Class, protos []objc.Protocol,
) map[string]Imports {
	names := objcNames{classes: make(map[string]bool), protos: make(map[string]bool)}
	for _, class := range classes {
		names.classes[class.Name] = true
	}
	for _, proto := range protos {
		names.protos[proto.Name] = true
	}

	imps := make(map[string]Imports)
	for _, class := range classes {
		types := slices.Concat(
			methodTypes("Instance method", class.Name, class.InstanceMethods),
			methodTypes("Class method", class.Name, class.ClassMethods))
		for _, ivar := range class.Ivars {
			typ, _ := strings.CutSuffix(ivar.Verbose(), ivar.Name+";")
			types = append(types, typ)
		}
		for _, prop := range class.Props {
			types = append(types, prop.Type())
		}
		imps[class.Name] = o.headerImports(
			class.Name+".h", class.SuperClass, class.Protocols, types, names)
	}
	for _, proto := range protos {
		types := slices.Concat(
			methodTypes("Protocol instance method", proto.Name, proto.InstanceMethods),
			methodTypes("Protocol class method", proto.Name, proto.ClassMethods),
			methodTypes("Protocol optional instance method", proto.Name,
				proto.OptionalInstanceMethods),
			methodTypes("Protocol optional class method", proto.Name, proto.OptionalClassMethods))
		for _, prop := range proto.InstanceProperties {
			types = append(types, prop.Type())
		}
		key := proto.Name + "-Protocol"
		imps[key] = o.headerImports(key+".h", "", proto.Prots, types, names)
	}
	return imps
}

// headerImports returns the imports of the header file self, whose object has the
// superclass super, adopts prots and uses types.
func (o *ObjC) headerImports(
	self, super string, prots []objc.Protocol, types []string, names objcNames,
) Imports {
	var imp Imports
	imp.addClass(super, "", names)
	for _, prot := range prots {
		imp.addProtocol(prot.Name, "", names)
	}
	for _, typ := range types {
		o.fillImportsForType(typ, self, names, &imp)
	}
	imp.uniq(o.baseFWs)
	return imp
}

// methodTypes returns the return types and the real argument types of methods, which
// warnings call kind. ArgumentType indexes the full method type encoding,
// so entry 0 is the return type and entries 1 and 2 are the implicit self/_cmd
// (which never need imports); the real arguments run from entry 3 through
// NumberOfArguments() inclusive.
func methodTypes(kind, owner string, methods []objc.Method) []string {
	var types []string
	for _, method := range methods {
		if method.Types == "" {
			log.Warnf("%s %s in %s has empty type encoding (TypesVMAddr=%#x)",
				kind, method.Name, owner, method.TypesVMAddr)
			continue
		}
		for i := 0; i <= method.NumberOfArguments(); i++ {
			typ := method.ArgumentType(i)
			// On a malformed/truncated encoding NumberOfArguments() (which counts via
			// a different parser) can exceed the decodable argument count, so
			// ArgumentType returns its out-of-range sentinel; stop before it is
			// mistaken for a real type (e.g. "<error>" looks like a protocol).
			if typ == "<error>" {
				break
			}
			types = append(types, typ)
			if i == 0 {
				i += 2 // skip self (@) and SEL (:)
			}
		}
	}
	return types
}

func (o *ObjC) scanBaseFrameworks() error {
	var classNames, protoNames []string
	for _, name := range baseFrameworks {
		img, err := o.cache.Image(name)
		if err != nil {
			return err
		}
		m, err := img.GetMacho()
		if err != nil {
			return err
		}
		classes, err := sortedObjCClasses(m)
		if err != nil {
			return err
		}
		for _, class := range classes {
			classNames = append(classNames, class.Name)
		}
		protos, err := sortedObjCProtocols(m)
		if err != nil {
			return err
		}
		for _, proto := range protos {
			protoNames = append(protoNames, proto.Name)
		}
	}
	slices.Sort(classNames)
	slices.Sort(protoNames)
	o.baseFWs["classes"], o.baseFWs["protocols"] = classNames, protoNames
	return nil
}

func (o *ObjC) fillImportsForType(typ, self string, names objcNames, imp *Imports) {
	typ = strings.Trim(typ, ` *`)
	// Check for outermost braces first
	if lTyp, mTyps, ok := splitOutermost(typ, '{', ';', '}'); ok {
		o.fillImportsForType(lTyp, self, names, imp)
		for _, mTyp := range mTyps {
			o.fillImportsForType(strings.ReplaceAll(mTyp, `&`, ``), self, names, imp)
		}
		return
	}
	// Check for outermost angle brackets
	if lTyp, mTyps, ok := splitOutermost(typ, '<', ',', '>'); ok {
		o.fillImportsForType(lTyp, self, names, imp)
		isTemplate := strings.HasPrefix(lTyp, "struct ") || strings.Contains(lTyp, "::")
		for _, mTyp := range mTyps {
			if isTemplate { // C++ Template
				o.fillImportsForType(mTyp, self, names, imp)
			} else if mTyp = strings.Trim(mTyp, ` *`); mTyp != "" { // Objective-C Qualifier
				imp.addProtocol(mTyp, self, names)
			}
		}
		return
	}
	imp.addClass(o.nonBuiltInType(typ), self, names)
}

func (o *ObjC) nonBuiltInType(typ string) string {
	if typ == "" {
		return ""
	}

	// A real type name never contains these — aggregates ({}, <>) are handled by
	// the callers above, so anything reaching here with structural punctuation
	// (including a stray '=' from a truncated struct encoding) is a decode
	// fragment, not an importable type.
	if strings.ContainsAny(typ, "()[]{}:;=") {
		return ""
	}

	switch before, after, _ := strings.Cut(typ, " "); before {
	case "_Bool", "_Complex", "_Imaginary", "BOOL", "Class", "IMP", "Ivar", "Method", "SEL", "bool", "char", "class", "double", "enum", "float", "id", "int", "long", "short", "signed", "struct", "union", "unsigned", "void":
		return ""

	case "_Atomic", "bycopy", "byref", "const", "in", "inout", "oneway", "out", "restrict", "volatile":
		return o.nonBuiltInType(after)
	}

	if idx := strings.Index(typ, "*"); idx != -1 {
		typ = typ[:idx]
	}
	return strings.TrimSpace(typ)
}

// splitOutermost splits typ at its outermost open and end brackets. It returns the text
// before them and the parts of the text between them that sep separates.
func splitOutermost(typ string, open, sep, end byte) (string, []string, bool) {
	start := outermostIndex(typ, open)
	if start < 0 {
		return "", nil, false
	}
	var parts []string
	level, from := 0, start+1
	for i := start; i < len(typ); i++ {
		level += nesting(typ[i])
		switch {
		case level == 1 && typ[i] == sep:
			parts = append(parts, strings.TrimSpace(typ[from:i]))
			from = i + 1
		case level == 0 && typ[i] == end:
			return typ[:start], append(parts, strings.TrimSpace(typ[from:i])), true
		}
	}
	return "", nil, false
}

// outermostIndex returns the index of the last open bracket in typ that is not nested in
// other brackets, or -1.
func outermostIndex(typ string, open byte) int {
	level := 0
	for i := len(typ) - 1; i >= 0; i-- {
		level -= nesting(typ[i])
		if level == 0 && typ[i] == open {
			return i
		}
	}
	return -1
}

// nesting is how much deeper the text after c is nested in brackets.
func nesting(c byte) int {
	switch c {
	case '<', '{', '(', '[':
		return 1
	case '>', '}', ')', ']':
		return -1
	default:
		return 0
	}
}
