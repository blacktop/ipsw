package dyld

import (
	"archive/zip"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/AlecAivazis/survey/v2"
	"github.com/AlecAivazis/survey/v2/terminal"
	"github.com/apex/log"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/ota"
	"github.com/blacktop/ipsw/pkg/ota/ridiff"
	"github.com/vbauerster/mpb/v8"
	"github.com/vbauerster/mpb/v8/decor"
	"golang.org/x/term"
)

var ErrNoCryptex = errors.New("cryptex-system NOT found in remote zip")
var ErrNoDscFound = errors.New("failed to find dyld_shared_cache(s)")
var ErrNoDscForArch = errors.New("no dyld_shared_cache files found matching the specified archs")
var ErrDscSelectionNeeded = errors.New("more than one dyld_shared_cache to choose from")

var DscArches = []string{
	"arm64", "arm64e", "arm64e_x1", "arm64_32", "x86_64", "x86_64h", "aot",
}

// DscDMGKind identifies which IPSW DMG a dyld_shared_cache extraction step
// reads from.
type DscDMGKind string

const (
	SystemOSDscDMG  DscDMGKind = "SystemOS"
	RosettaOSDscDMG DscDMGKind = "RosettaOS"
)

// DscExtractionStep is one DMG to extract dyld_shared_cache(s) from, with the
// arches to pull out of it (nil means all). AllowEmpty lets multi-DMG callers
// continue past a DMG that has no matching caches and report a miss only if no
// planned DMG yields artifacts.
type DscExtractionStep struct {
	Kind       DscDMGKind
	Arches     []string
	AllowEmpty bool
}

// DscExtractionDMG is a prepared DMG used by one DSC extraction step.
type DscExtractionDMG struct {
	Path       string
	Kind       DscDMGKind
	Arches     []string
	AllowEmpty bool
	// Cleanup releases this input's temporary files after detach. A failed
	// detach or borrowed mount retains only this input, not its siblings.
	Cleanup func() `json:"-"`
}

type mountedDscDMG struct {
	DscExtractionDMG
	mount       utils.DMGMount
	mountedRoot string
	removePath  string
}

// dscCandidate is one cache file to extract, from a mounted image or, when
// image is set, from one read in place.
type dscCandidate struct {
	path        string
	mountedRoot string
	image       *dscImage
	id          uint64
	mode        fs.FileMode
	link        string
}

// label tells equal paths of different images apart in the picker.
func (c dscCandidate) label() string {
	if c.image == nil {
		return c.path
	}
	return fmt.Sprintf("%s: %s", c.image.Kind, c.path)
}

type dscCandidateSelector func([]dscCandidate) ([]dscCandidate, error)

func IsDscNotFound(err error) bool {
	return errors.Is(err, ErrNoDscFound) || errors.Is(err, ErrNoDscForArch)
}

func GetDscPathsInMount(mountPoint string, driverKit, all bool) ([]string, error) {
	return getDscPathsInMount(mountPoint, driverKit, all)
}

// GetDscPathsInMountStrict returns the main caches in a complete, validated
// cache-file inventory. Names and locations do not determine cache identity.
func GetDscPathsInMountStrict(mountPoint string, driverKit, all bool) ([]string, error) {
	const maxCacheFiles = 4096
	mountPoint = utils.MountedFilesystemRoot(mountPoint)
	headers := make(map[string]CacheHeader)
	uuids := make(map[types.UUID]string)
	var paths []string
	if err := filepath.Walk(mountPoint, func(name string, info fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		header, err := readStrictDscHeader(name)
		if err != nil {
			return fmt.Errorf("cache discovery %s: %w", strictDscPath(mountPoint, name), err)
		}
		if header == nil {
			return nil
		}
		if len(paths) == maxCacheFiles {
			return fmt.Errorf("cache inventory exceeds %d files at %s", maxCacheFiles, strictDscPath(mountPoint, name))
		}
		if prior, exists := uuids[header.UUID]; exists {
			return fmt.Errorf("cache %s duplicates UUID of %s", strictDscPath(mountPoint, name), strictDscPath(mountPoint, prior))
		}
		headers[name], uuids[header.UUID] = *header, name
		paths = append(paths, name)
		return nil
	}); err != nil {
		return nil, err
	}

	var mains []string
	referenced := make(map[string]bool)
	for _, name := range paths {
		header := headers[name]
		if !strictDscMainHeader(header) {
			continue
		}
		if uint64(header.SubCacheArrayCount) > uint64(len(paths)) {
			return nil, fmt.Errorf("cache %s declares more subcaches than the mounted inventory", strictDscPath(mountPoint, name))
		}
		refs, err := strictDscReferences(name)
		if err != nil {
			return nil, fmt.Errorf("cache %s: %w", strictDscPath(mountPoint, name), err)
		}
		seen := map[types.UUID]bool{header.UUID: true}
		for _, ref := range refs {
			if !strings.HasPrefix(ref.Extention, ".") || strings.ContainsAny(ref.Extention, "/\\\x00") {
				return nil, fmt.Errorf("cache %s has unsupported member suffix %q", strictDscPath(mountPoint, name), ref.Extention)
			}
			member := cacheMemberPath(name, header, ref.Extention)
			got, exists := headers[member]
			if !exists {
				return nil, fmt.Errorf("cache %s requires missing or non-regular member %s: %w", strictDscPath(mountPoint, name), strictDscPath(mountPoint, member), os.ErrNotExist)
			}
			if ref.UUID.IsNull() || got.UUID != ref.UUID || seen[ref.UUID] {
				return nil, fmt.Errorf("cache %s has a mismatched or duplicate member UUID at %s", strictDscPath(mountPoint, name), strictDscPath(mountPoint, member))
			}
			if got.SubCacheArrayCount != 0 || !got.SymbolFileUUID.IsNull() {
				return nil, fmt.Errorf("cache %s member %s declares primary-only cache family metadata", strictDscPath(mountPoint, name), strictDscPath(mountPoint, member))
			}
			if strictDscMainHeader(got) {
				return nil, fmt.Errorf("cache %s references another main cache %s", strictDscPath(mountPoint, name), strictDscPath(mountPoint, member))
			}
			seen[ref.UUID], referenced[member] = true, true
		}
		mains = append(mains, name)
	}
	for _, name := range paths {
		if !strictDscMainHeader(headers[name]) && !referenced[name] {
			return nil, fmt.Errorf("orphaned or unsupported dyld cache %s", strictDscPath(mountPoint, name))
		}
	}

	var matches []string
	systemCaches := 0
	for _, name := range mains {
		header := headers[name]
		isDriverKit := header.Platform == types.Platform_Driverkit
		switch header.Platform {
		case types.Platform_macOS, types.Platform_iOS, types.Platform_tvOS, types.Platform_watchOS, types.Platform_bridgeOS, types.Platform_visionOS:
			systemCaches++
		case types.Platform_Driverkit:
		default:
			return nil, fmt.Errorf("cache %s has unsupported platform %s", strictDscPath(mountPoint, name), header.Platform)
		}
		if header.FormatVersion.IsSimulator() {
			return nil, fmt.Errorf("cache %s is a simulator cache", strictDscPath(mountPoint, name))
		}
		if err := validateStrictDsc(name); err != nil {
			return nil, fmt.Errorf("cache %s: %w", strictDscPath(mountPoint, name), err)
		}
		if (driverKit && isDriverKit) || (!driverKit && (all || !isDriverKit)) {
			matches = append(matches, name)
		}
	}
	if !driverKit && systemCaches == 0 {
		return nil, fmt.Errorf("no system main dyld_shared_cache in %s: %w", mountPoint, ErrNoDscFound)
	}
	return matches, nil
}

// validateStrictDsc reuses Open's member parsing, UUID checks, and cleanup, and
// parses the code signature bodies, of which Open checks only the headers.
func validateStrictDsc(name string) error {
	f, err := Open(name)
	if err != nil {
		return err
	}
	_, err = f.AllCodeSignatures()
	if cerr := f.Close(); cerr != nil {
		err = errors.Join(err, fmt.Errorf("close cache: %w", cerr))
	}
	return err
}

func strictDscPath(root, name string) string {
	rel, err := filepath.Rel(root, name)
	if err != nil {
		return name
	}
	return "/" + filepath.ToSlash(rel)
}

func readStrictDscHeader(name string) (header *CacheHeader, retErr error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	var magic [16]byte
	n, err := io.ReadFull(f, magic[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if !strings.HasPrefix(string(magic[:n]), "dyld_v") {
		return nil, nil
	}
	if !slices.Contains(knownMagic, strings.Trim(string(magic[:]), "\x00")) {
		return nil, fmt.Errorf("unsupported dyld cache magic %q", magic[:n])
	}
	decoded, err := readCacheHeader(f)
	if err != nil {
		return nil, fmt.Errorf("read dyld cache header: %w", err)
	}
	header = &decoded
	if !header.HasUUIDField() || header.UUID.IsNull() || header.CacheType > CacheTypeUniversal {
		return nil, errors.New("invalid dyld cache UUID or cache type")
	}
	return header, nil
}

func strictDscMainHeader(header CacheHeader) bool {
	// Modern x86 subcaches can also have image tables. The trie, dyld address,
	// and family references are primary-only metadata; legacy caches use the
	// original image-table field. An ambiguous modern file remains an error.
	return header.ImagesOffsetOld != 0 || (header.ImagesOffset != 0 &&
		(header.DylibsTrieAddr != 0 || header.AccelerateInfoAddrUnusedOrDyldAddr != 0 ||
			header.SubCacheArrayCount != 0 || !header.SymbolFileUUID.IsNull()))
}

func strictDscReferences(name string) (refs []SubcacheEntry, retErr error) {
	r, closer, size, err := openCacheFile(name)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, closer.Close()) }()
	f, err := newFile(r, size)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	header := f.Headers[f.UUID]
	if !f.IsDyld4 && (len(f.SubCacheInfo) != 0 || !header.SymbolFileUUID.IsNull()) {
		return nil, errors.New("legacy cache declares unsupported backing resources")
	}
	for i, info := range f.SubCacheInfo {
		info.Extention = subCacheSuffix(info, i)
		refs = append(refs, info)
	}
	if !header.SymbolFileUUID.IsNull() {
		refs = append(refs, SubcacheEntry{UUID: header.SymbolFileUUID, Extention: ".symbols"})
	}
	return refs, nil
}

// getDscPathsInMount fails when it cannot read a place that may hold caches. A
// macOS system volume has other folders that only root can read.
func getDscPathsInMount(mountPoint string, driverKit, all bool) ([]string, error) {
	var matches []string

	mountPoint = utils.MountedFilesystemRoot(mountPoint)
	root := strings.TrimSuffix(filepath.ToSlash(mountPoint), "/")
	re := regexp.MustCompile(regexp.QuoteMeta(root) + "/" + dscPathRegex(driverKit, all))

	if err := filepath.Walk(mountPoint, func(path string, info fs.FileInfo, err error) error {
		if err != nil {
			err = fmt.Errorf("failed to walk %s: %w", path, err)
			if mayHoldDscs(strings.TrimPrefix(filepath.ToSlash(path), root)) {
				return err
			}
			utils.Indent(log.Warn, 3)(err.Error())
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if re.MatchString(filepath.ToSlash(path)) {
			matches = append(matches, path)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return matches, nil
}

// mayHoldDscs reports whether path, which is empty for the root of a mount and
// otherwise starts with a slash, is a folder that CacheUberRegex
// finds caches in or is above or below one.
func mayHoldDscs(path string) bool {
	for _, system := range []string{"", "/System/DriverKit", "/System/x86Support"} {
		for _, library := range []string{"dyld", "Caches/com.apple.dyld"} {
			folder := system + "/System/Library/" + library + "/"
			if strings.HasPrefix(folder, path+"/") || strings.HasPrefix(path, folder) {
				return true
			}
		}
	}
	return false
}

// DscExtractionPlan returns the DMG extraction steps needed to cover the
// requested arches for the given IPSW. A manifest-declared Cryptex1,RosettaOS
// carries the x86_64 cache family separately from SystemOS; macOS 27+ requires
// that split. driverKit affects whether empty secondary DMGs are fatal:
// DriverKit extraction with no explicit arch scans any available RosettaOS DMG
// opportunistically, but a RosettaOS image with no DriverKit caches should not
// fail a SystemOS result.
func DscExtractionPlan(i *info.Info, arches []string, driverKit bool) ([]DscExtractionStep, error) {
	if !isMacOS(i) {
		return dscExtractionPlan(arches, false, false, driverKit)
	}

	requiresRosetta := macOSX86DscRequiresRosetta(i)
	requiresRosettaMetadata := (len(arches) == 0 && !driverKit) || hasRosettaDscArch(arches)
	inspectRosettaMetadata := len(arches) == 0 || requiresRosettaMetadata
	if inspectRosettaMetadata {
		_, err := i.GetRosettaOsDmg()
		if err == nil {
			return dscExtractionPlan(arches, true, true, driverKit)
		}
		if !errors.Is(err, info.ErrorCryptexNotFound) {
			// a truly absent cryptex is handled below; anything else (e.g.
			// multiple RosettaOS DMGs) would otherwise masquerade as "absent"
			if requiresRosettaMetadata {
				return nil, fmt.Errorf("failed to determine RosettaOS DMG availability: %w", err)
			}
			log.Warnf("failed to determine optional RosettaOS DMG availability: %v; extracting SystemOS DriverKit caches only", err)
		}
	}
	if !requiresRosetta {
		return dscExtractionPlan(arches, false, false, driverKit)
	}
	if len(arches) == 0 && !driverKit {
		log.Warn("macOS 27+ moves x86_64 dyld_shared_cache(s) to the RosettaOS cryptex, but BuildManifest has no Cryptex1,RosettaOS; extracting SystemOS caches only")
	}
	return dscExtractionPlan(arches, false, true, driverKit)
}

func dscExtractionPlan(arches []string, hasRosettaOS, requiresRosetta, driverKit bool) ([]DscExtractionStep, error) {
	if !requiresRosetta {
		return []DscExtractionStep{{Kind: SystemOSDscDMG, Arches: arches, AllowEmpty: driverKit && len(arches) == 0}}, nil
	}

	if len(arches) == 0 { // all arches: cover every DMG that carries DSCs
		steps := []DscExtractionStep{{Kind: SystemOSDscDMG, AllowEmpty: driverKit}}
		if hasRosettaOS {
			steps = append(steps, DscExtractionStep{Kind: RosettaOSDscDMG, AllowEmpty: driverKit})
		}
		return steps, nil
	}

	var systemArches []string
	var rosettaArches []string
	for _, arch := range arches {
		if isRosettaDscArch(arch) {
			rosettaArches = append(rosettaArches, arch)
		} else {
			systemArches = append(systemArches, arch)
		}
	}

	if len(rosettaArches) > 0 && !hasRosettaOS {
		return nil, fmt.Errorf("macOS 27+ x86_64 dyld_shared_cache requires Cryptex1,RosettaOS in BuildManifest")
	}

	steps := make([]DscExtractionStep, 0, 2)
	if len(systemArches) > 0 {
		steps = append(steps, DscExtractionStep{Kind: SystemOSDscDMG, Arches: systemArches})
	}
	if len(rosettaArches) > 0 {
		steps = append(steps, DscExtractionStep{Kind: RosettaOSDscDMG, Arches: rosettaArches})
	}
	return steps, nil
}

func macOSX86DscRequiresRosetta(i *info.Info) bool {
	return isMacOS(i) && utils.Compare(i.Plists.BuildManifest.ProductVersion, "27.0") >= 0
}

func isMacOS(i *info.Info) bool {
	return i != nil && i.Plists != nil && i.Plists.BuildManifest != nil &&
		utils.StrSliceContains(i.Plists.BuildManifest.SupportedProductTypes, "mac")
}

func isRosettaDscArch(arch string) bool {
	switch arch {
	case "x86_64", "x86_64h", "aot":
		return true
	default:
		return false
	}
}

func hasRosettaDscArch(arches []string) bool {
	return slices.ContainsFunc(arches, isRosettaDscArch)
}

func dscArchRegexParts(arches []string) []string {
	parts := make([]string, 0, len(arches))
	for _, arch := range arches {
		switch arch {
		case "aot":
			parts = append(parts, "x86_64h?")
		default:
			parts = append(parts, regexp.QuoteMeta(arch))
		}
	}
	return parts
}

func dscPathRegex(driverkit, all bool) string {
	if driverkit {
		return DriverKitCacheRegex
	}
	if all {
		return CacheUberRegex
	}
	return CacheRegex
}

func dscArchRegex(arches []string, driverkit, all bool) *regexp.Regexp {
	archPatterns := dscArchRegexParts(arches)
	pattern := fmt.Sprintf("%s(%s)%s", dscPathRegex(driverkit, all), strings.Join(archPatterns, "|"), CacheRegexEnding)
	if !driverkit && slices.Contains(arches, "aot") {
		pattern += `|` + aotCacheRegex + `$`
	}
	return regexp.MustCompile(pattern)
}

func ensureDscDestination(destPath string) error {
	destination := destPath
	if runtime.GOOS != "darwin" {
		if _, ok := os.LookupEnv("IPSW_IN_DOCKER"); ok {
			destination = filepath.Join("/data", destPath)
		}
	}
	if err := os.MkdirAll(destination, 0750); err != nil {
		return fmt.Errorf("failed to create destination directory %s: %v", destPath, err)
	}
	return nil
}

func mountDscDMG(dmg DscExtractionDMG, pemDB string) (mountedDscDMG, error) {
	dmgPath := dmg.Path
	var removePath string

	// Reuse a decrypted AEA image when one already exists (for example, when a
	// prior mount command owns it) instead of overwriting its backing file.
	if filepath.Ext(dmgPath) == ".aea" {
		decryptedPath := strings.TrimSuffix(dmgPath, filepath.Ext(dmgPath))
		if _, err := os.Stat(decryptedPath); err == nil {
			dmgPath = decryptedPath
		} else {
			var err error
			dmgPath, err = aea.Decrypt(&aea.DecryptConfig{
				Input:    dmgPath,
				Output:   filepath.Dir(dmgPath),
				PemDB:    pemDB,
				Proxy:    "",    // TODO: make proxy configurable
				Insecure: false, // TODO: make insecure configurable
			})
			if err != nil {
				return mountedDscDMG{}, fmt.Errorf("failed to parse AEA encrypted DMG: %v", err)
			}
			removePath = dmgPath
		}
	}

	utils.Indent(log.Info, 2)(fmt.Sprintf("Mounting DMG %s", dmgPath))
	m, err := utils.MountDMG(dmgPath, "")
	if err != nil {
		if removePath != "" {
			_ = os.Remove(removePath)
		}
		return mountedDscDMG{}, fmt.Errorf("failed to IPSW FS dmg: %v", err)
	}
	if m.AlreadyMounted {
		utils.Indent(log.Debug, 3)(fmt.Sprintf("%s already mounted", dmgPath))
	}

	return mountedDscDMG{
		DscExtractionDMG: dmg,
		mount:            m,
		mountedRoot:      utils.MountedFilesystemRoot(m.MountPoint),
		removePath:       removePath,
	}, nil
}

func (dmg mountedDscDMG) close() error {
	if dmg.mount.AlreadyMounted {
		return nil
	}
	utils.Indent(log.Debug, 2)(fmt.Sprintf("Unmounting %s", dmg.Path))
	if err := utils.Retry(3, 2*time.Second, func() error {
		return dmg.mount.Unmount(true)
	}); err != nil {
		return fmt.Errorf("%w: failed to unmount DMG %s at %s: %v", utils.ErrMountCleanup, dmg.Path, dmg.mount.MountPoint, err)
	}
	if dmg.removePath != "" {
		_ = os.Remove(dmg.removePath)
	}
	return nil
}

func collectDscCandidates(i *info.Info, dmgs []mountedDscDMG, driverkit, all bool) ([]dscCandidate, error) {
	planned := make([]DscExtractionDMG, 0, len(dmgs))
	for _, dmg := range dmgs {
		planned = append(planned, dmg.DscExtractionDMG)
	}
	return gatherDscCandidates(i, planned, driverkit, all, func(n int) ([]dscCandidate, error) {
		matches, err := GetDscPathsInMount(dmgs[n].mount.MountPoint, driverkit, all)
		candidates := make([]dscCandidate, 0, len(matches))
		for _, match := range matches {
			candidates = append(candidates, dscCandidate{
				path: match, mountedRoot: dmgs[n].mountedRoot,
			})
		}
		return candidates, err
	})
}

// gatherDscCandidates asks find for the caches in each planned DMG and keeps
// those the plan wants. Only a DMG that must have caches fails for lack of them.
func gatherDscCandidates(
	i *info.Info, dmgs []DscExtractionDMG, driverkit, all bool,
	find func(int) ([]dscCandidate, error),
) ([]dscCandidate, error) {
	var candidates []dscCandidate
	var emptyErr error
	for n, dmg := range dmgs {
		matches, err := find(n)
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			err = fmt.Errorf("%w in DMG: %s", ErrNoDscFound, dmg.Path)
		} else if isMacOS(i) {
			matches, err = filterDscArches(matches, dmg.Arches, driverkit, all)
		}
		if err != nil {
			if !dmg.AllowEmpty {
				return nil, err
			}
			emptyErr = cmp.Or(emptyErr, err)
			utils.Indent(log.Debug, 2)(fmt.Sprintf(
				"No matching dyld_shared_cache(s) in optional %s DMG; continuing", dmg.Kind))
			continue
		}
		candidates = append(candidates, matches...)
	}
	if len(candidates) == 0 {
		return nil, cmp.Or(emptyErr, ErrNoDscFound)
	}
	return candidates, nil
}

func filterDscArches(
	matches []dscCandidate, arches []string, driverkit, all bool,
) ([]dscCandidate, error) {
	if len(arches) == 0 {
		return matches, nil
	}
	r := dscArchRegex(arches, driverkit, all)
	matches = slices.DeleteFunc(matches, func(match dscCandidate) bool {
		return !r.MatchString(filepath.ToSlash(match.path))
	})
	if len(matches) == 0 {
		return nil, fmt.Errorf("%w: %v", ErrNoDscForArch, arches)
	}
	return matches, nil
}

// dscCandidatesWithoutTerminal resolves the cache selection when nobody can
// answer a prompt: the files of one cache need no choice, several caches need
// an architecture.
func dscCandidatesWithoutTerminal(candidates []dscCandidate) ([]dscCandidate, error) {
	var caches []string
	for _, candidate := range candidates {
		name, _, _ := strings.Cut(filepath.Base(candidate.path), ".")
		if !slices.Contains(caches, name) {
			caches = append(caches, name)
		}
	}
	if len(caches) <= 1 {
		return candidates, nil
	}
	return nil, fmt.Errorf(
		"%w: found %s and there is no terminal to choose on; name the architecture(s) to extract (--dyld-arch)",
		ErrDscSelectionNeeded, strings.Join(caches, ", "),
	)
}

func promptForDscCandidates(candidates []dscCandidate) ([]dscCandidate, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return dscCandidatesWithoutTerminal(candidates)
	}

	options := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		options = append(options, candidate.label())
	}

	var selected []int
	prompt := &survey.MultiSelect{
		Message:  "Which files would you like to extract:",
		Options:  options,
		PageSize: 15,
	}
	if err := survey.AskOne(prompt, &selected); err != nil {
		if err == terminal.InterruptErr {
			log.Warn("Exiting...")
			return nil, nil
		}
		return nil, err
	}

	slices.Sort(selected)
	picked := make([]dscCandidate, 0, len(selected))
	for _, n := range selected {
		picked = append(picked, candidates[n])
	}
	return picked, nil
}

func extractFromMountedDscDMGs(i *info.Info, dmgs []mountedDscDMG, destPath string, requestedArches []string, driverkit, all bool, selectCandidates dscCandidateSelector) ([]string, error) {
	if err := ensureDscDestination(destPath); err != nil {
		return nil, err
	}

	candidates, err := collectDscCandidates(i, dmgs, driverkit, all)
	if err != nil {
		return nil, err
	}
	if isMacOS(i) && len(requestedArches) == 0 {
		candidates, err = selectCandidates(candidates)
		if err != nil || candidates == nil {
			return nil, err
		}
	}

	if len(candidates) == 0 {
		return nil, ErrNoDscFound
	}

	var artifacts []string
	for _, candidate := range candidates {
		dyldDest := filepath.Join(destPath, filepath.Base(candidate.path))
		if all {
			if rel, err := filepath.Rel(candidate.mountedRoot, candidate.path); err == nil && !strings.HasPrefix(rel, "..") {
				dyldDest = filepath.Join(destPath, rel)
			}
		}
		if err := utils.Copy(candidate.path, dyldDest); err != nil {
			return nil, fmt.Errorf("failed to copy %s to %s: %v", candidate.path, dyldDest, err)
		}
		artifacts = append(artifacts, dyldDest)
	}

	return artifacts, nil
}

// ExtractFromDMGs mounts all planned DSC-bearing DMGs, presents one combined
// macOS cache picker, and extracts the selected caches before unmounting them.
func ExtractFromDMGs(i *info.Info, dmgs []DscExtractionDMG, destPath, pemDB string, requestedArches []string, driverkit, all bool) (out []string, err error) {
	mounted := make([]mountedDscDMG, 0, len(dmgs))
	defer func() {
		for index, dmg := range slices.Backward(dmgs) {
			if index < len(mounted) {
				closeErr := mounted[index].close()
				err = errors.Join(err, closeErr)
				if closeErr != nil || mounted[index].mount.AlreadyMounted {
					continue
				}
			}
			if dmg.Cleanup != nil {
				dmg.Cleanup()
			}
		}
	}()

	for _, dmg := range dmgs {
		mnt, err := mountDscDMG(dmg, pemDB)
		if err != nil {
			return nil, err
		}
		mounted = append(mounted, mnt)
	}
	return extractFromMountedDscDMGs(i, mounted, destPath, requestedArches, driverkit, all, promptForDscCandidates)
}

// ExtractFromDMG extracts DSCs from one DMG.
func ExtractFromDMG(i *info.Info, dmgPath, destPath, pemDB string, arches []string, driverkit, all bool) ([]string, error) {
	return ExtractFromDMGs(i, []DscExtractionDMG{{Path: dmgPath, Arches: arches}}, destPath, pemDB, arches, driverkit, all)
}

// Extract extracts dyld_shared_cache(s) from an IPSW without a device selector.
func Extract(ipsw, destPath, pemDB string, arches []string, driverkit, all bool) ([]string, error) {
	return ExtractForDevice(ipsw, destPath, pemDB, arches, driverkit, all, "")
}

// ExtractForDevice extracts dyld_shared_cache(s) from an IPSW. device selects the
// SystemOS image by product type or board; empty means the IPSW must contain
// exactly one.
func ExtractForDevice(ipsw, destPath, pemDB string, arches []string, driverkit, all bool, device string) ([]string, error) {
	i, err := info.Parse(ipsw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse IPSW: %v", err)
	}
	return ExtractLocal(context.Background(), i, ipsw, LocalDscOptions{
		Output: destPath, PemDB: pemDB, Arches: arches, DriverKit: driverkit, All: all, Device: device,
	})
}

// DscDMGPath returns the path in the IPSW of the DMG that holds the
// dyld_shared_cache(s) of the given kind. Firmware without a SystemOS cryptex
// keeps them in the filesystem DMG.
func DscDMGPath(i *info.Info, kind DscDMGKind) (string, error) {
	switch kind {
	case RosettaOSDscDMG:
		dmgPath, err := i.GetRosettaOsDmg()
		if err != nil {
			return "", fmt.Errorf("failed to get RosettaOS DMG containing the x86_64 dyld_shared_cache(s): %v", err)
		}
		return dmgPath, nil
	case SystemOSDscDMG:
		dmgPath, err := i.GetSystemOsDmg()
		if errors.Is(err, info.ErrorCryptexNotFound) {
			dmgPath, err = i.GetFileSystemOsDmg()
			if err != nil {
				return "", fmt.Errorf("failed to get DMG containing the dyld_shared_caches: %w", err)
			}
		}
		return dmgPath, err
	default:
		return "", fmt.Errorf("unsupported dyld_shared_cache DMG kind: %s", kind)
	}
}

// RemoteCryptexPattern returns the ZIP member matcher used for remote OTA
// cryptex-system images.
func RemoteCryptexPattern(arches []string) *regexp.Regexp {
	if len(arches) == 0 {
		// arm64_32 must be here: `arm64e?` cannot match it, and a watchOS OTA
		// whose only system cryptex is cryptex-system-arm64_32 would otherwise
		// be skipped unless the caller named the arch explicitly.
		return regexp.MustCompile(`cryptex-system-(arm64(_32|e(\.x[0-9]+)?)?|x86_64h?)$`)
	}
	parts := remoteCryptexArchPatterns(arches)
	if len(parts) == 0 {
		return regexp.MustCompile(`a^`)
	}
	return regexp.MustCompile(fmt.Sprintf(`cryptex-system-(%s)$`, strings.Join(parts, "|")))
}

func remoteCryptexArchPatterns(arches []string) []string {
	parts := make([]string, 0, len(arches))
	for _, arch := range arches {
		switch arch {
		case "aot":
			parts = append(parts, "x86_64h?")
		default:
			name := ota.SystemCryptexBasename(arch)
			if arch != "rosetta" && ota.IsDscCryptexBasename(name) {
				parts = append(parts, regexp.QuoteMeta(strings.TrimPrefix(name, "cryptex-system-")))
			}
		}
	}
	return parts
}

// RemoteCryptexFiles returns remote OTA cryptex-system members matching arches.
func RemoteCryptexFiles(files []*zip.File, arches []string) []*zip.File {
	re := RemoteCryptexPattern(arches)
	matches := make([]*zip.File, 0)
	for _, file := range files {
		if file.FileInfo().IsDir() || !re.MatchString(file.Name) {
			continue
		}
		matches = append(matches, file)
	}
	slices.SortFunc(matches, func(a, b *zip.File) int { return strings.Compare(a.Name, b.Name) })
	return matches
}

// remoteCryptexCandidates orders the remote OTA's system cryptex members for
// extraction: members whose basename names a requested architecture first.
// When sweepAll is set the remaining system cryptexes follow, because cryptex
// basenames do not always describe every cache inside -- a macOS arm64e
// cryptex can carry the x86_64 caches.
func remoteCryptexCandidates(files []*zip.File, arches []string, sweepAll bool) []*zip.File {
	if len(arches) == 0 {
		return RemoteCryptexFiles(files, nil)
	}
	var likely, rest []*zip.File
	for _, f := range files {
		if f.FileInfo().IsDir() || !ota.IsDscCryptexBasename(path.Base(f.Name)) {
			continue
		}
		if ota.CryptexBasenameSuggestsArches(path.Base(f.Name), arches) {
			likely = append(likely, f)
		} else if sweepAll {
			rest = append(rest, f)
		}
	}
	return append(likely, rest...)
}

// ExtractFromRemoteCryptex extracts the dyld_shared_cache from the
// cryptex-system files in the given zip.Reader. Members whose basename names a
// requested architecture are downloaded first; on macOS OTAs requesting a
// rosetta-family cache the remaining system cryptexes are swept while a
// requested primary cache is still missing, because the basename is not
// authoritative for what a cryptex carries.
func ExtractFromRemoteCryptex(zr *zip.Reader, destPath, pemDB string, arches []string, driverkit, all bool) ([]string, error) {
	// Rosetta-family caches are the ones that live in cryptexes named after
	// other architectures; arm-only requests keep the basename authoritative.
	sweep := hasRosettaDscArch(arches)
	// The empty check runs before parsing info: a no-cryptex OTA must return
	// the sentinel with zero extra remote I/O so the caller's payload-file
	// fallback for older OTAs stays cheap.
	if len(remoteCryptexCandidates(zr.File, arches, sweep)) == 0 {
		return nil, ErrNoCryptex
	}
	i, err := info.ParseZipFiles(zr.File)
	if err != nil {
		return nil, fmt.Errorf("failed to parse info from remote OTA: %v", err)
	}
	candidates := remoteCryptexCandidates(zr.File, arches, sweep && isMacOS(i))
	if len(candidates) == 0 {
		return nil, ErrNoCryptex
	}

	e := remoteCryptexExtraction{
		files: zr.File, info: i, destPath: destPath, pemDB: pemDB,
		driverkit: driverkit, all: all,
	}
	missing := make(map[string]struct{}, len(arches))
	for _, arch := range arches {
		missing[arch] = struct{}{}
	}
	var artifacts []string
	var notFound error
	for _, zf := range candidates {
		// Ask each member only for the still-missing arches so a swept member
		// never re-copies multi-GB caches an earlier member already delivered.
		remaining := make([]string, 0, len(missing))
		for _, arch := range arches {
			if _, ok := missing[arch]; ok {
				remaining = append(remaining, arch)
			}
		}
		found, err := e.extractMember(zf, remaining)
		artifacts = append(artifacts, found...)
		if err != nil {
			// A member without matching caches is not fatal while other system
			// cryptexes remain: the requested caches can live in one of them.
			if !errors.Is(err, utils.ErrMountCleanup) && IsDscNotFound(err) && len(arches) > 0 {
				if notFound == nil {
					notFound = fmt.Errorf("failed to extract 'dyld_shared_cache' from %s: %w", zf.Name, err)
				}
				log.Debugf("no matching dyld_shared_cache in %s; trying remaining system cryptexes", zf.Name)
				continue
			}
			return artifacts, err
		}
		for _, artifact := range found {
			if arch, primary := ota.DSCFileArch(artifact); primary {
				delete(missing, arch)
			}
		}
		if len(arches) > 0 && len(missing) == 0 {
			return artifacts, nil
		}
	}
	if len(artifacts) == 0 && notFound != nil {
		return nil, notFound
	}
	return artifacts, nil
}

type remoteCryptexExtraction struct {
	files     []*zip.File
	info      *info.Info
	destPath  string
	pemDB     string
	driverkit bool
	all       bool
}

// extractMember downloads one cryptex member, patches it into a mountable DMG
// and extracts the caches matching arches from it. Its temp files live only
// for the duration of the call, so sweeping several members never accumulates
// multi-GB downloads on disk. A delta member (see [ota.CryptexDeltaBase]) also
// downloads and patches its base for the duration of the call.
func (e remoteCryptexExtraction) extractMember(zf *zip.File, arches []string) ([]string, error) {
	var base string
	if baseName, ok := ota.CryptexDeltaBase(path.Base(zf.Name)); ok {
		baseFile := e.member(path.Join(path.Dir(zf.Name), baseName))
		if baseFile == nil {
			return nil, fmt.Errorf("%s is a delta on %s, which the OTA does not contain",
				zf.Name, baseName)
		}
		dmg, err := downloadAndPatchCryptex(baseFile, "")
		if err != nil {
			return nil, err
		}
		defer os.Remove(dmg)
		base = dmg
	}

	dmg, err := downloadAndPatchCryptex(zf, base)
	if err != nil {
		return nil, err
	}
	retainBacking := false
	defer func() {
		if !retainBacking {
			os.Remove(dmg)
		}
	}()

	artifacts, err := ExtractFromDMG(e.info, dmg, e.destPath, e.pemDB,
		arches, e.driverkit, e.all)
	if err != nil {
		if errors.Is(err, utils.ErrMountCleanup) {
			retainBacking = true
			return artifacts, err
		}
		// No matching caches, or too many without an architecture to choose by,
		// needs no DMG preserved for debugging; return it unwrapped so the caller
		// can identify it with IsDscNotFound.
		if IsDscNotFound(err) || errors.Is(err, ErrDscSelectionNeeded) {
			return nil, err
		}
		retainBacking = true
		return nil, fmt.Errorf("failed to extract 'dyld_shared_cache' from %s (kept its DMG at %s): %w",
			zf.Name, dmg, err)
	}

	return artifacts, nil
}

func (e remoteCryptexExtraction) member(name string) *zip.File {
	for _, f := range e.files {
		if !f.FileInfo().IsDir() && f.Name == name {
			return f
		}
	}
	return nil
}

// downloadAndPatchCryptex downloads the remote cryptex member and RIDIFF-patches
// it, on top of base when base is non-empty, into a temp DMG the caller owns.
func downloadAndPatchCryptex(zf *zip.File, base string) (string, error) {
	rc, err := zf.Open()
	if err != nil {
		return "", fmt.Errorf("failed to open %s: %v", zf.Name, err)
	}
	defer rc.Close()
	// setup progress bar
	var total int64 = int64(zf.UncompressedSize64)
	p := mpb.New(
		mpb.WithWidth(60),
		mpb.WithRefreshRate(180*time.Millisecond),
	)
	bar := p.New(total,
		mpb.BarStyle().Lbound("[").Filler("=").Tip(">").Padding("-").Rbound("|"),
		mpb.PrependDecorators(
			decor.CountersKibiByte("\t% .2f / % .2f"),
		),
		mpb.AppendDecorators(
			decor.OnComplete(decor.AverageETA(decor.ET_STYLE_GO), "✅ "),
			decor.Name(" ] "),
			decor.AverageSpeed(decor.SizeB1024(0), "% .2f", decor.WCSyncWidth),
		),
	)
	// The member's checksum is verified only by a read that reaches its end.
	proxyReader, err := bar.ProxyReader(rc)
	if err != nil {
		return "", fmt.Errorf("failed to create progress reader for %s: %w", zf.Name, err)
	}

	in, err := os.CreateTemp("", "cryptex-system")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file for %s: %v", zf.Name, err)
	}
	defer os.Remove(in.Name())
	defer func() { _ = in.Close() }() // for failures; success checks its own Close

	log.Infof("Extracting %s from remote OTA", filepath.Base(zf.Name))
	if _, err := io.Copy(in, proxyReader); err != nil {
		return "", fmt.Errorf("failed to download %s: %w", zf.Name, err)
	}
	// wait for our bar to complete and flush and close remote zip and temp file
	p.Wait()
	if err := in.Close(); err != nil {
		return "", fmt.Errorf("failed to close %s: %w", in.Name(), err)
	}

	out, err := os.CreateTemp("", "cryptex-system.decrypted.*.dmg")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file for %s: %v", in.Name(), err)
	}
	out.Close()

	log.Infof("Patching %s to %s", zf.Name, out.Name())
	if err := ridiff.RawImagePatch(base, in.Name(), out.Name(), 0); err != nil {
		os.Remove(out.Name())
		return "", fmt.Errorf("failed to patch %s: %v", zf.Name, err)
	}
	return out.Name(), nil
}
