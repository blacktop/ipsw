package tbd

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/template"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/dyld"
)

// tbdArch returns the TBD architecture string for a given CPU
// type and subtype (e.g. "arm64e", "x86_64h").
func tbdArch(cpu types.CPU, sub types.CPUSubtype) string {
	sub = sub & types.CpuSubtypeMask
	switch cpu {
	case types.CPUI386:
		return "i386"
	case types.CPUAmd64:
		if sub == types.CPUSubtypeX86_64H {
			return "x86_64h"
		}
		return "x86_64"
	case types.CPUArm:
		switch sub {
		case types.CPUSubtypeArmV7K:
			return "armv7k"
		case types.CPUSubtypeArmV7S:
			return "armv7s"
		default:
			return "armv7"
		}
	case types.CPUArm64:
		if sub == types.CPUSubtypeArm64E {
			return "arm64e"
		}
		return "arm64"
	case types.CPUArm6432:
		return "arm64_32"
	}
	return "unknown"
}

// tbdPlatform returns the TBD platform string for a given
// LC_BUILD_VERSION platform (e.g. "ios", "bridgeos").
// Returns ("", error) for platforms without a known TBD target triple.
func tbdPlatform(p types.Platform) (string, error) {
	switch p {
	case types.Platform_macOS:
		return "macos", nil
	case types.Platform_iOS:
		return "ios", nil
	case types.Platform_tvOS:
		return "tvos", nil
	case types.Platform_watchOS:
		return "watchos", nil
	case types.Platform_bridgeOS:
		return "bridgeos", nil
	case types.Platform_macCatalyst:
		return "maccatalyst", nil
	case types.Platform_iOsSimulator:
		return "ios-simulator", nil
	case types.Platform_tvOsSimulator:
		return "tvos-simulator", nil
	case types.Platform_watchOsSimulator:
		return "watchos-simulator", nil
	case types.Platform_Driverkit:
		return "driverkit", nil
	case types.Platform_visionOS:
		return "xros", nil
	case types.Platform_visionOsSimulator:
		return "xros-simulator", nil
	case types.Platform_Firmware:
		return "firmware", nil
	case types.Platform_sepOS:
		return "sepos", nil
	}
	return "", fmt.Errorf("unsupported TBD platform: %s", p)
}

// TBD object
type TBD struct {
	Targets        []string
	Path           string
	CurrentVersion string
	Umbrella       string
	ReExports      []string
	Symbols        []string
	ObjcClasses    []string
	ObjcIvars      []string
}

// NewTBD creates a new tbd object
func NewTBD(image *dyld.CacheImage, reexports []string, generic bool) (*TBD, error) {
	m, err := image.GetMacho()
	if err != nil {
		return nil, err
	}
	defer m.Close()

	var targets []string
	if generic {
		targets = genericTargets()
	} else if targets, err = imageTargets(image.Name, m); err != nil {
		return nil, err
	}

	// get current version
	var currentVersion string
	if id := m.DylibID(); id != nil {
		currentVersion = id.CurrentVersion.String()
	}

	classes, ivars, err := objcNames(m)
	if err != nil {
		return nil, err
	}

	return &TBD{
		Targets:        targets,
		Path:           image.Name,
		CurrentVersion: currentVersion,
		Umbrella:       umbrellaName(m),
		ReExports:      reexports,
		Symbols:        publicSymbols(m),
		ObjcClasses:    classes,
		ObjcIvars:      ivars,
	}, nil
}

// genericTargets lists all arch+platform combinations that could link against
// a dylib.
func genericTargets() []string {
	var targets []string
	for _, a := range []string{"i386", "x86_64", "x86_64h", "arm64", "arm64e"} {
		for _, p := range []string{"macos", "maccatalyst"} {
			targets = append(targets, a+"-"+p)
		}
	}
	for _, a := range []string{"armv7", "armv7s", "arm64", "arm64e"} {
		targets = append(targets, a+"-ios")
	}
	for _, a := range []string{"i386", "x86_64", "arm64"} {
		targets = append(targets, a+"-ios-simulator")
	}
	return targets
}

// imageTargets lists the targets the image was built for.
func imageTargets(name string, m *macho.File) ([]string, error) {
	arch := tbdArch(m.CPU, m.SubCPU)
	bvs := m.BuildVersions()
	if len(bvs) == 0 {
		return versionMinTargets(arch, m), nil
	}
	var targets []string
	for _, bv := range bvs {
		plat, err := tbdPlatform(bv.Platform)
		if err != nil {
			return nil, fmt.Errorf("TBD generation for %s: %w", name, err)
		}
		targets = append(targets, arch+"-"+plat)
	}
	return targets, nil
}

// versionMinTargets derives the platform of an image without
// LC_BUILD_VERSION from its LC_VERSION_MIN_* load commands.
func versionMinTargets(arch string, m *macho.File) []string {
	var targets []string
	for _, l := range m.Loads {
		switch l.(type) {
		case *macho.VersionMinMacOSX:
			targets = append(targets, arch+"-macos")
		case *macho.VersionMiniPhoneOS:
			targets = append(targets, arch+"-ios")
		case *macho.VersionMinTvOS:
			targets = append(targets, arch+"-tvos")
		case *macho.VersionMinWatchOS:
			targets = append(targets, arch+"-watchos")
		}
	}
	if len(targets) == 0 {
		targets = append(targets, arch+"-macos")
	}
	return targets
}

func umbrellaName(m *macho.File) string {
	for _, l := range m.Loads {
		if s, ok := l.(*macho.SubFramework); ok {
			return s.String()
		}
	}
	return ""
}

// publicSymbols returns the sorted, unique names of the image's external and
// exported symbols.
func publicSymbols(m *macho.File) []string {
	names := make(map[string]struct{})
	for _, name := range externalSymbols(m) {
		names[name] = struct{}{}
	}
	if exports, err := m.DyldExports(); err == nil {
		for _, export := range exports {
			names[export.Name] = struct{}{}
		}
	}
	if exports, err := m.GetExports(); err == nil {
		for _, export := range exports {
			names[export.Name] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// externalSymbols returns the names of the external symbols the image defines.
func externalSymbols(m *macho.File) []string {
	if m.Symtab == nil {
		return nil
	}
	var names []string
	for _, sym := range m.Symtab.Syms {
		if sym.Name != "<redacted>" && sym.Value != 0 && sym.Type.IsExternalSym() {
			names = append(names, sym.Name)
		}
	}
	return names
}

// objcNames returns the sorted names of the image's ObjC classes and ivars.
func objcNames(m *macho.File) (classNames, ivarNames []string, err error) {
	if !m.HasObjC() {
		return nil, nil, nil
	}
	classes, err := m.GetObjCClasses()
	if err != nil {
		return nil, nil, err
	}
	for _, class := range classes {
		classNames = append(classNames, class.Name)
		for _, ivar := range class.Ivars {
			ivarNames = append(ivarNames, fmt.Sprintf("%s.%s", class.Name, ivar.Name))
		}
	}
	slices.Sort(classNames)
	slices.Sort(ivarNames)
	return classNames, ivarNames, nil
}

// Generate generates a tbd file from a template
func (t *TBD) Generate() (string, error) {
	var tplOut bytes.Buffer

	tmpl := template.Must(template.New("tbd").Funcs(template.FuncMap{"StringsJoin": strings.Join}).Parse(tbdTemplate))

	if err := tmpl.Execute(&tplOut, t); err != nil {
		return "", fmt.Errorf("failed to execute template: %w", err)
	}

	return tplOut.String(), nil
}
