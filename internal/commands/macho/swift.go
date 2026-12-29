// Package macho provides functionality for parsing Mach-O files.
package macho

import (
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/swift"
	stypes "github.com/blacktop/go-macho/types/swift"
	"github.com/blacktop/ipsw/pkg/dyld"
)

// ErrNoSwift is returned when a MachO does not contain swift info
var ErrNoSwift = errors.New("macho does not contain swift info")

// SwiftConfig for MachO Swift parser
type SwiftConfig struct {
	Name      string
	Verbose   bool
	Addrs     bool // TODO: implement in swift string formatters
	All       bool
	Interface bool
	Deps      bool
	Demangle  bool
	Headers   bool

	IpswVersion string

	Color  bool
	Theme  string
	Output string
}

// Swift represents a MachO Swift parser
type Swift struct {
	conf  *SwiftConfig
	file  *macho.File
	cache *dyld.File
	deps  []*macho.File
}

// NewSwift returns a new MachO Swift parser instance
func NewSwift(file *macho.File, dsc *dyld.File, conf *SwiftConfig) (*Swift, error) {
	if !file.HasSwift() {
		return nil, ErrNoSwift
	}

	s := &Swift{
		conf:  conf,
		file:  file,
		cache: dsc,
	}

	if s.conf.Deps {
		if dsc == nil {
			return nil, fmt.Errorf("dyld shared cache is required to dump imported private frameworks")
		}
		deps, err := loadImportedMachODependencies(
			s.cache,
			s.conf.Name,
			file.ImportedLibraries(),
			s.conf.Interface,
		)
		if err != nil {
			return nil, err
		}
		s.deps = deps
	}

	return s, nil
}

// swiftDecl is a Swift declaration that can be dumped.
type swiftDecl interface {
	fmt.Stringer
	Verbose() string
}

// describe renders decl as the config asks for.
func (s *Swift) describe(decl swiftDecl) string {
	if !s.conf.Verbose {
		return s.simple(decl)
	}
	if s.conf.Demangle {
		return swift.DemangleBlob(decl.Verbose())
	}
	return decl.Verbose()
}

func (s *Swift) simple(decl fmt.Stringer) string {
	if s.conf.Demangle {
		return swift.DemangleSimpleBlob(decl.String())
	}
	return decl.String()
}

// printDecl prints a rendered declaration, in color with a separator if more follow.
func (s *Swift) printDecl(decl string, more bool) {
	if !s.conf.Color {
		fmt.Println(decl + "\n")
		return
	}
	quick.Highlight(os.Stdout, decl+"\n", "swift", "terminal256", s.conf.Theme)
	if !more {
		fmt.Println()
		return
	}
	const separator = "\n/****************************************/\n\n"
	quick.Highlight(os.Stdout, separator, "swift", "terminal256", s.conf.Theme)
}

// dumpMatching prints the declarations that get returns and whose name matches pattern.
// total is how many of them the table of contents counts.
func dumpMatching[T swiftDecl](
	s *Swift, pattern string,
	get func(*macho.File) ([]T, error), name func(T) string, total func(stypes.TOC) int,
) error {
	restore := s.setAutoDemangle(s.conf.Demangle)
	defer restore()
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile regex: %v", err)
	}
	return s.forEachMachO(func(m *macho.File) error {
		toc := m.GetSwiftTOC()
		if err := m.PreCache(); err != nil { // cache fields and types
			return fmt.Errorf("failed to precache swift fields/types: %w", err)
		}

		decls, err := get(m)
		if err != nil {
			if errors.Is(err, macho.ErrSwiftSectionError) {
				return nil // skip to next MachO
			}
			return err
		}
		for i, decl := range decls {
			if re.MatchString(name(decl)) {
				s.printDecl(s.describe(decl), i < total(toc)-1)
			}
		}
		return nil
	})
}

// DumpType returns Swift types matching a given pattern from a MachO
func (s *Swift) DumpType(pattern string) error {
	return dumpMatching(s, pattern, (*macho.File).GetSwiftTypes,
		func(typ stypes.Type) string { return typ.Name },
		func(toc stypes.TOC) int { return toc.Types })
}

// DumpProtocol returns Swift protocols matching a given pattern from a MachO
func (s *Swift) DumpProtocol(pattern string) error {
	return dumpMatching(s, pattern, (*macho.File).GetSwiftProtocols,
		func(proto stypes.Protocol) string { return proto.Name },
		func(toc stypes.TOC) int { return toc.Protocols })
}

// DumpExtension returns Swift extensions matching a given pattern from a MachO
func (s *Swift) DumpExtension(pattern string) error {
	return dumpMatching(s, pattern, (*macho.File).GetSwiftProtocolConformances,
		func(ext stypes.ConformanceDescriptor) string { return ext.Protocol },
		func(toc stypes.TOC) int { return toc.ProtocolConformances })
}

// DumpAssociatedType returns Swift associated types matching a given pattern from a MachO
func (s *Swift) DumpAssociatedType(pattern string) error {
	return dumpMatching(s, pattern, (*macho.File).GetSwiftAssociatedTypes,
		// FIXME: is this the right field to match on?
		func(typ stypes.AssociatedType) string { return typ.ConformingTypeName },
		func(toc stypes.TOC) int { return toc.AssociatedTypes })
}

// Dump outputs Swift info from a MachO
func (s *Swift) Dump() error {
	restore := s.setAutoDemangle(s.conf.Demangle)
	defer restore()
	return s.forEachMachO(func(m *macho.File) error {
		if err := m.PreCache(); err != nil { // cache fields and types
			return fmt.Errorf("failed to precache swift fields/types: %w", err)
		}

		toc := m.GetSwiftTOC()
		if s.conf.Verbose {
			fmt.Println(toc)
		}

		/* Swift Types */
		if typs, err := m.GetSwiftTypes(); err == nil {
			if s.conf.Verbose {
				if s.conf.Color {
					quick.Highlight(os.Stdout, "/********\n* TYPES *\n********/\n\n", "swift", "terminal256", s.conf.Theme)
				} else {
					fmt.Println("TYPES")
					fmt.Print("-----\n\n")
				}
			}
			for i, typ := range typs {
				s.printDecl(s.describe(typ),
					i < (toc.Types-1) && (toc.Protocols > 0 || toc.ProtocolConformances > 0))
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift types: %w", err)
		}
		/* Swift Protocols */
		if protos, err := m.GetSwiftProtocols(); err == nil {
			if s.conf.Verbose {
				if s.conf.Color {
					quick.Highlight(os.Stdout, "/************\n* PROTOCOLS *\n************/\n\n", "swift", "terminal256", s.conf.Theme)
				} else {
					fmt.Println("PROTOCOLS")
					fmt.Print("---------\n\n")
				}
			}
			for i, proto := range protos {
				s.printDecl(s.describe(proto),
					i < (toc.Protocols-1) && toc.ProtocolConformances > 0)
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift protocols: %w", err)
		}
		/* Swift Extensions */
		if protos, err := m.GetSwiftProtocolConformances(); err == nil {
			if s.conf.Verbose {
				if s.conf.Color {
					quick.Highlight(os.Stdout, "/************************\n* PROTOCOL CONFORMANCES *\n************************/\n\n", "swift", "terminal256", s.conf.Theme)
				} else {
					fmt.Println("PROTOCOL CONFORMANCES")
					fmt.Print("---------------------\n\n")
				}
			}
			for i, proto := range protos {
				s.printDecl(s.describe(proto), i < (toc.ProtocolConformances-1))
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift protocol conformances: %w", err)
		}
		/* Swift Associated Types */
		if asstyps, err := m.GetSwiftAssociatedTypes(); err == nil {
			if s.conf.Verbose {
				if s.conf.Color {
					quick.Highlight(os.Stdout, "/*******************\n* ASSOCIATED TYPES *\n*******************/\n\n", "swift", "terminal256", s.conf.Theme)
				} else {
					fmt.Println("ASSOCIATED TYPES")
					fmt.Print("---------------------\n\n")
				}
			}
			for _, at := range asstyps {
				s.printDecl(s.describe(at), true)
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift associated types: %w", err)
		}
		if s.conf.All {
			fmt.Println("Swift (Other Sections)")
			fmt.Println("======================")
			fmt.Println()
			if entry, err := m.GetSwiftEntry(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_entry",
				}).Info("Swift Entry")
				fmt.Println()
				fmt.Printf("%#x: entry\n\n", entry)
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift entrypoint: %w", err)
			}
			if bins, err := m.GetSwiftBuiltinTypes(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_builtin",
				}).Info("Swift Builtin Types")
				fmt.Println()
				for _, bin := range bins {
					s.printDecl(s.describe(bin), true)
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift built-in types: %w", err)
			}
			if metadatas, err := m.GetSwiftColocateMetadata(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__textg_swiftm",
				}).Info("Swift Colocate Metadata")
				fmt.Println()
				for _, md := range metadatas {
					fmt.Println(md.Verbose())
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift colocate metadata: %w", err)
			}
			if mpenums, err := m.GetSwiftMultiPayloadEnums(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_mpenum",
				}).Info("Swift MultiPayload Enums")
				fmt.Println()
				for _, mpenum := range mpenums {
					s.printDecl(s.simple(mpenum), true)
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift multi-payload enums: %w", err)
			}
			if closures, err := m.GetSwiftClosures(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_capture",
				}).Info("Swift Closures")
				fmt.Println()
				for _, closure := range closures {
					s.printDecl(s.simple(closure), true)
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift closures: %w", err)
			}
			if rep, err := m.GetSwiftDynamicReplacementInfo(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_replace",
				}).Info("Swift Dynamic Replacement Info")
				fmt.Println()
				if rep != nil {
					fmt.Println(rep)
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift dynamic replacement info: %w", err)
			}
			if rep, err := m.GetSwiftDynamicReplacementInfoForOpaqueTypes(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_replac2",
				}).Info("Swift Dynamic Replacement Info For Opaque Types")
				fmt.Println()
				if rep != nil {
					fmt.Println(rep)
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift dynamic replacement info opaque types: %w", err)
			}
			if afuncs, err := m.GetSwiftAccessibleFunctions(); err == nil {
				log.WithFields(log.Fields{
					"segment": "__TEXT",
					"section": "__swift5_acfuncs",
				}).Info("Swift Accessible Functions")
				fmt.Println()
				for _, afunc := range afuncs {
					line := fmt.Sprintf("%s : %s (fn: %#x, env: %#x, flags: %#x)", afunc.Name, afunc.FunctionType, afunc.FunctionAddress, afunc.GenericEnvironment, uint32(afunc.Flags))
					if s.conf.Color {
						quick.Highlight(os.Stdout, line+"\n", "swift", "terminal256", s.conf.Theme)
					} else {
						fmt.Println(line)
					}
				}
			} else if !errors.Is(err, macho.ErrSwiftSectionError) {
				return fmt.Errorf("failed to parse swift accessible functions: %w", err)
			}
		}
		return nil
	})
}

// Interface outputs Swift swift-dump interface from a MachO
func (s *Swift) Interface() error {
	restore := s.setAutoDemangle(s.conf.Demangle)
	defer restore()
	if s.conf.Headers {
		return s.WriteHeaders()
	}

	// TODO: Implement single file interface generation
	return fmt.Errorf("single file interface generation not implemented yet")
}

func (s *Swift) WriteHeaders() error {
	restore := s.setAutoDemangle(s.conf.Demangle)
	defer restore()
	usedNames := map[string]bool{strings.ToLower(s.conf.Name): true}
	writeSwiftHeaders := func(m *macho.File) error {
		var headers []string

		if err := m.PreCache(); err != nil { // cache fields and types
			return fmt.Errorf("failed to precache swift fields/types: %w", err)
		}
		name := s.conf.Name
		if m != s.file {
			base := safeSwiftFileName(filepath.Base(machoName(m)), "")
			name = base
			for n := 2; usedNames[strings.ToLower(name)]; n++ {
				name = safeSwiftFileName(base, fmt.Sprintf("-%d", n))
			}
			usedNames[strings.ToLower(name)] = true
		}

		var buildVersions []string
		if bvers := m.GetLoadsByName("LC_BUILD_VERSION"); len(bvers) > 0 {
			for _, bv := range bvers {
				buildVersions = append(buildVersions, bv.String())
			}
		}
		var sourceVersion string
		if svers := m.GetLoadsByName("LC_SOURCE_VERSION"); len(svers) > 0 {
			sourceVersion = svers[0].String()
		}

		write := func(declName, suffix, object string) error {
			safeName := safeSwiftFileName(declName, suffix)
			headers = append(headers, safeName)
			return writeSwiftHeader(&headerInfo{
				FileName:      filepath.Join(s.conf.Output, name, safeName),
				IpswVersion:   s.conf.IpswVersion,
				BuildVersions: buildVersions,
				SourceVersion: sourceVersion,
				Name:          strings.TrimSuffix(safeName, ".swift"),
				Object:        object,
			})
		}

		/* generate Swift type headers */
		if types, err := m.GetSwiftTypes(); err == nil {
			for _, typ := range types {
				if err := write(typ.Name, ".swift", s.describe(typ)); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift types: %w", err)
		}

		/* generate Swift protocol headers */
		if protos, err := m.GetSwiftProtocols(); err == nil {
			for _, proto := range protos {
				if err := write(proto.Name, "-Protocol.swift", s.describe(proto)); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift protocols: %w", err)
		}

		/* generate Swift extension headers */
		if exts, err := m.GetSwiftProtocolConformances(); err == nil {
			for _, ext := range exts {
				if err := write(ext.Protocol, "-Extension.swift", s.describe(ext)); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift protocol conformances: %w", err)
		}

		/* generate Swift associated type headers */
		if asstyps, err := m.GetSwiftAssociatedTypes(); err == nil {
			for _, at := range asstyps {
				err := write(at.ConformingTypeName, "-AssociatedType.swift", s.describe(at))
				if err != nil {
					return err
				}
			}
		} else if !errors.Is(err, macho.ErrSwiftSectionError) {
			return fmt.Errorf("failed to parse swift associated types: %w", err)
		}

		/* generate umbrella header */
		if len(headers) > 0 {
			var umbrella string
			if slices.Contains(headers, name+".swift") {
				umbrella = name + "-Umbrella"
			} else {
				umbrella = name
			}

			for i, header := range headers {
				headers[i] = "import \"" + header + "\""
			}

			fname := filepath.Join(s.conf.Output, name, umbrella+".swift")
			if err := writeSwiftHeader(&headerInfo{
				FileName:      fname,
				IpswVersion:   s.conf.IpswVersion,
				BuildVersions: buildVersions,
				SourceVersion: sourceVersion,
				IsUmbrella:    true,
				Name:          strings.ReplaceAll(umbrella, "-", "_"),
				Object:        strings.Join(headers, "\n") + "\n",
			}); err != nil {
				return err
			}
		}

		return nil
	}

	return s.forEachMachO(writeSwiftHeaders)
}

// forEachMachO runs fn on the primary MachO and, with --deps, on each imported
// dependency that contains Swift. A primary failure aborts; dependency failures
// are collected so one broken framework does not hide the others' output.
func (s *Swift) forEachMachO(fn func(*macho.File) error) error {
	if err := fn(s.file); err != nil {
		return err
	}
	if !s.conf.Deps {
		return nil
	}
	var errs []error
	for _, dep := range s.deps {
		if !dep.HasSwift() {
			continue
		}
		if err := fn(dep); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", machoName(dep), err))
		}
	}
	return errors.Join(errs...)
}

func machoName(m *macho.File) string {
	if id := m.DylibID(); id != nil {
		return id.Name
	}
	return "dependency"
}

func (s *Swift) setAutoDemangle(enabled bool) func() {
	files := []*macho.File{s.file}
	if s.conf.Deps {
		files = append(files, s.deps...)
	}
	prev := make([]bool, len(files))
	for i, f := range files {
		prev[i] = f.SwiftAutoDemangle()
		f.SetSwiftAutoDemangle(enabled)
	}
	return func() {
		for i, f := range files {
			f.SetSwiftAutoDemangle(prev[i])
		}
	}
}

/* UTILS */

var filenameSanitizer = strings.NewReplacer(
	".", "_",
	"<", "_",
	">", "_",
	" ", "_",
	",", "_",
	"(", "_",
	")", "_",
	"/", "_",
	":", "_",
)

// safeSwiftFileName sanitizes a Swift type/protocol name for use as a
// filename and truncates to fit within the 255-byte filesystem limit.
// When truncation is required a short FNV-1a hash of the original name
// is embedded so that two long names sharing the same prefix produce
// distinct filenames.
func safeSwiftFileName(name, suffix string) string {
	safe := filenameSanitizer.Replace(name)
	full := safe + suffix
	// APFS/HFS+ filename limit is 255 bytes
	if len(full) > 255 {
		// Append an 8-char FNV-1a hash of the original (pre-sanitised) name so
		// that two long names with the same sanitised prefix remain distinct.
		h := fnv.New32a()
		h.Write([]byte(name))
		hashSuffix := fmt.Sprintf("_%08x", h.Sum32()) + suffix
		maxName := max(255-len(hashSuffix), 1)
		full = safe[:maxName] + hashSuffix
	}
	return full
}

func writeSwiftHeader(hdr *headerInfo) error {
	out := fmt.Sprintf(
		"//\n"+
			"//   Generated by https://github.com/blacktop/ipsw (%s)\n"+
			"//\n"+
			"//    - LC_BUILD_VERSION:  %s\n"+
			"//    - LC_SOURCE_VERSION: %s\n"+
			"//\n",
		hdr.IpswVersion,
		strings.Join(hdr.BuildVersions, "\n//    - LC_BUILD_VERSION:  "),
		hdr.SourceVersion)

	if !hdr.IsUmbrella {
		out += "import Foundation\n\n"
	}

	out += fmt.Sprintf("%s\n", hdr.Object)

	if err := os.MkdirAll(filepath.Dir(hdr.FileName), 0o750); err != nil {
		return err
	}
	log.Infof("Creating %s", hdr.FileName)
	if err := os.WriteFile(hdr.FileName, []byte(out), 0644); err != nil {
		return fmt.Errorf("failed to write Swift header %s: %v", hdr.FileName, err)
	}

	return nil
}
