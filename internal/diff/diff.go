// Package diff provides a way to diff two ipsws
package diff

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	dcmd "github.com/blacktop/ipsw/internal/commands/dsc"
	"github.com/blacktop/ipsw/internal/commands/dwarf"
	"github.com/blacktop/ipsw/internal/commands/ent"
	kcmd "github.com/blacktop/ipsw/internal/commands/kernel"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	mountcmd "github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/internal/model"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/iboot"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/kernelcache"
	otapkg "github.com/blacktop/ipsw/pkg/ota"
	"github.com/blacktop/ipsw/pkg/signature"
	"golang.org/x/exp/maps"
)

type kernel struct {
	Path    string
	Version *kernelcache.Version
	Kexts   []string
}

type mount struct {
	DmgPath       string
	MountPath     string
	IsMounted     bool
	OwnsDirectory bool
	CleanupPaths  []string
}

type PlistDiff struct {
	New     map[string]string `json:"new,omitempty"`
	Removed []string          `json:"removed,omitempty"`
	Updated map[string]string `json:"changed,omitempty"`
}

type FileDiff struct {
	New     map[string][]string `json:"new,omitempty"`
	Removed map[string][]string `json:"removed,omitempty"`
	// Updated map[string]string `json:"changed,omitempty"`
}

type IBootDiff struct {
	Versions []string            `json:"versions,omitempty"`
	New      map[string][]string `json:"new,omitempty"`
	Removed  map[string][]string `json:"removed,omitempty"`
}

type Config struct {
	Device                string // Product type or board for IPSW build identity selection
	Title                 string
	IpswOld               string
	IpswNew               string
	KDKs                  []string
	LaunchD               bool
	Firmware              bool
	Features              bool
	Files                 bool
	Localizations         bool
	Sandbox               bool
	CStrings              bool
	IgnoreBuildTimestamps bool
	FuncStarts            bool
	Entitlements          bool
	AllowList             []string
	BlockList             []string
	PemDB                 string
	Signatures            string
	Output                string
	Verbose               bool
	AEAKeyDB              string
	AEAKeyVal             string
	AEAInsecure           bool
	// Cache holds the persistent-cache lifecycle options used in IPSW
	// mode. A zero value disables persistent caching and falls back to
	// the per-orchestrator MemoryStore that the directory/OTA paths use.
	Cache CacheConfig
}

// sandboxOnlyRequested reports whether sandbox is the only content analysis
// selected. Output, cache, verbosity, and OTA decryption options do not widen
// the requested diff surface; every option below does.
func (c *Config) sandboxOnlyRequested() bool {
	if c == nil || !c.Sandbox {
		return false
	}
	return len(c.KDKs) == 0 &&
		!c.LaunchD &&
		!c.Firmware &&
		!c.Features &&
		!c.Files &&
		!c.Localizations &&
		!c.CStrings &&
		!c.IgnoreBuildTimestamps &&
		!c.FuncStarts &&
		!c.Entitlements &&
		len(c.AllowList) == 0 &&
		len(c.BlockList) == 0 &&
		c.Signatures == ""
}

// CacheConfig mirrors the CLI flags that govern the SQLite-backed diff
// cache. It is consumed by [Diff.Diff] after parsing IPSW Info structs;
// non-IPSW input modes ignore it.
type CacheConfig struct {
	// Dir overrides the default cache directory. Empty means use
	// os.UserCacheDir() + "/ipsw/diffs/".
	Dir string
	// NoCache disables persistent storage; a temp SQLite DB is used and
	// removed on exit.
	NoCache bool
	// Clean deletes any existing cache DB for this pair before opening.
	Clean bool
	// MaxBytes is the LRU eviction threshold applied to the cache
	// directory after the run finishes. Zero disables eviction.
	MaxBytes int64
}

// Context is the context for the diff
type Context struct {
	IPSWPath        string
	InputMode       inputMode
	Info            *info.Info
	Version         string
	Build           string
	Folder          string
	Mount           map[string]mount
	SystemOsDmgPath string
	MountPath       string
	IsMounted       bool
	IsMacOS         bool
	Kernel          kernel
	DSC             string
	Webkit          string
	KDK             string
	PemDB           string

	// otaFile is the parsed OTA archive. Nil unless InputMode == inputModeOTA.
	otaFile *otapkg.AA
	// payloadRoot is the extracted OTA payload filesystem root.
	payloadRoot  string
	payloadReady bool

	mu *sync.Mutex
}

// Diff is the diff
type Diff struct {
	Title string `json:"title,omitempty"`

	Old Context `json:"-"`
	New Context `json:"-"`

	Kexts         *mcmd.MachoDiff            `json:"kexts,omitempty"`
	KDKs          string                     `json:"kdks,omitempty"`
	Ents          map[string]string          `json:"ents,omitempty"`
	Dylibs        *mcmd.MachoDiff            `json:"dylibs,omitempty"`
	Machos        map[string]*mcmd.MachoDiff `json:"machos,omitempty"`
	Firmwares     *mcmd.MachoDiff            `json:"firmwares,omitempty"`
	IBoot         *IBootDiff                 `json:"iboot,omitempty"`
	Launchd       string                     `json:"launchd,omitempty"`
	Sandbox       string                     `json:"sandbox,omitempty"`
	Features      map[string]*PlistDiff      `json:"features,omitempty"`
	Files         *FileDiff                  `json:"files,omitempty"`
	Localizations map[string]*PlistDiff      `json:"localizations,omitempty"`
	tmpDir        string                     `json:"-"`
	conf          *Config
	oldSession    *mountcmd.Session // IPSW mode only: mounts each OS volume once
	newSession    *mountcmd.Session // IPSW mode only: mounts each OS volume once
	sameKernel    bool              // IPSW mode only: BuildManifest digests match
	sameVolumes   map[string]bool   // IPSW mode only: dmg type -> BuildManifest digests match
	failed        []string          // sections whose result is missing or partial
	skipped       []SkippedSection  // sections that do not apply to these inputs
	// store is the cache backend used by orchestrators; nil means each
	// orchestrator allocates its own ephemeral MemoryStore. The CLI sets
	// this via SetStore so a single SQLiteStore spans every task in a run.
	store storage.Store
}

// SetStore installs a shared cache backend used by the volume-major and
// top-level orchestrators. Passing nil restores the default behavior of
// allocating a per-run MemoryStore for each orchestrator call.
func (d *Diff) SetStore(s storage.Store) { d.store = s }

// New news the diff
func New(conf *Config) *Diff {
	if len(conf.KDKs) == 0 {
		return &Diff{
			Title: conf.Title,
			Old: Context{
				IPSWPath: conf.IpswOld,
				Mount:    make(map[string]mount),
			},
			New: Context{
				IPSWPath: conf.IpswNew,
				Mount:    make(map[string]mount),
			},
			conf: conf,
		}
	}
	return &Diff{
		Title: conf.Title,
		Old: Context{
			IPSWPath: conf.IpswOld,
			Mount:    make(map[string]mount),
			KDK:      conf.KDKs[0],
		},
		New: Context{
			IPSWPath: conf.IpswNew,
			Mount:    make(map[string]mount),
			KDK:      conf.KDKs[1],
		},
		conf: conf,
	}
}

func (d *Diff) SetOutput(output string) {
	if d.conf == nil {
		d.conf = &Config{Output: output}
	} else {
		d.conf.Output = output
	}
}

// OSName returns the operating system the inputs belong to ("iOS", "macOS",
// "watchOS", "tvOS" or "visionOS") for the version-table headers. Every
// renderer reads it so a macOS report never labels its builds as iOS.
func (d *Diff) OSName() string {
	if d.Old.IsMacOS {
		return string(model.PlatformMacOS)
	}
	var inf *info.Info
	if d.Old.Info != nil && d.Old.Info.Plists != nil {
		inf = d.Old.Info
	}
	return string(ent.DetectPlatformFromIPSW(d.Old.IPSWPath, inf))
}

func (d *Diff) TitleToFilename() string {
	var out strings.Builder
	lastUnderscore := false
	writeUnderscore := func() {
		if lastUnderscore {
			return
		}
		out.WriteByte('_')
		lastUnderscore = true
	}

	for _, r := range d.Title {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == '_', r == '-', r == ',':
			out.WriteRune(r)
			lastUnderscore = false
		case unicode.IsSpace(r), r == '.', r == '(', r == ')', r == '/', r == '\\', r == ':':
			writeUnderscore()
		default:
			writeUnderscore()
		}
	}

	filename := strings.Trim(out.String(), "_")
	if filename == "" {
		return "diff"
	}

	return filename
}

func ipswSessionExtractDir(tmpDir, side string) string {
	return filepath.Join(tmpDir, "ipsw-session", side)
}

func (d *Diff) getInfo() (err error) {
	mode, err := detectInputMode(d.Old.IPSWPath, d.New.IPSWPath)
	if err != nil {
		return err
	}
	d.Old.PemDB = d.conf.PemDB
	d.New.PemDB = d.conf.PemDB

	if mode == inputModeDirectory {
		if d.conf.Device != "" {
			return fmt.Errorf("--device selects IPSW build identities and cannot be used with directories")
		}
		d.Old.InputMode = inputModeDirectory
		d.New.InputMode = inputModeDirectory
		configureDirectoryContext(&d.Old)
		configureDirectoryContext(&d.New)

		if d.Title == "" {
			d.Title = fmt.Sprintf("%s .vs %s", d.Old.Build, d.New.Build)
		}

		return nil
	}

	// Probe both sides for OTA before committing to IPSW mode.
	oldOTA, oldInfo, oldErr := tryOpenOTA(d.Old.IPSWPath, d.conf)
	newOTA, newInfo, newErr := tryOpenOTA(d.New.IPSWPath, d.conf)

	// Handle fatal errors — clean up any opened handle.
	if oldErr != nil {
		if newOTA != nil {
			newOTA.Close()
		}
		return fmt.Errorf("failed to probe 'Old' input: %w", oldErr)
	}
	if newErr != nil {
		if oldOTA != nil {
			oldOTA.Close()
		}
		return fmt.Errorf("failed to probe 'New' input: %w", newErr)
	}

	// Classify symmetrically.
	switch {
	case oldOTA != nil && newOTA != nil:
		closeBoth := func(err error) error {
			oldOTA.Close()
			newOTA.Close()
			return err
		}
		// Both are OTAs — validate scope (Phase 1: full OTAs only).
		if err := validateOTAScope(oldInfo); err != nil {
			return closeBoth(fmt.Errorf("'Old' OTA: %w", err))
		}
		if err := validateOTAScope(newInfo); err != nil {
			return closeBoth(fmt.Errorf("'New' OTA: %w", err))
		}
		// --device narrows each BuildManifest to one device's identities, so the
		// kernelcache pair comes from the same device IPSW mode would diff.
		if d.conf.Device != "" {
			var err error
			if oldInfo, err = oldInfo.ForDevice(d.conf.Device); err != nil {
				return closeBoth(fmt.Errorf("'Old' OTA: %w", err))
			}
			if newInfo, err = newInfo.ForDevice(d.conf.Device); err != nil {
				return closeBoth(fmt.Errorf("'New' OTA: %w", err))
			}
		}
		if err := configureOTAContext(&d.Old, oldInfo, d.tmpDir); err != nil {
			return closeBoth(fmt.Errorf("'Old' OTA: %w", err))
		}
		if err := configureOTAContext(&d.New, newInfo, d.tmpDir); err != nil {
			return closeBoth(fmt.Errorf("'New' OTA: %w", err))
		}
		d.Old.otaFile = oldOTA
		d.New.otaFile = newOTA

		if isMacOSOTA(oldInfo) || isMacOSOTA(newInfo) {
			d.Old.IsMacOS = true
			d.New.IsMacOS = true
		}

		if d.Title == "" {
			d.Title = fmt.Sprintf(
				"%s (%s) .vs %s (%s)",
				d.Old.Version, d.Old.Build,
				d.New.Version, d.New.Build,
			)
			if d.conf.Device != "" {
				d.Title += fmt.Sprintf(" (%s)", d.conf.Device)
			}
		}
		return nil

	case oldOTA == nil && newOTA == nil:
		// Neither is OTA — fall through to IPSW mode.

	default:
		// Mixed: one OTA, one not.
		if oldOTA != nil {
			oldOTA.Close()
		}
		if newOTA != nil {
			newOTA.Close()
		}
		return fmt.Errorf(
			"inputs must both be IPSW files, OTA files, " +
				"or directories of patched OTA DMGs",
		)
	}

	// IPSW mode.
	if err := d.openIPSW("Old", &d.Old); err != nil {
		return err
	}
	if err := d.openIPSW("New", &d.New); err != nil {
		return err
	}

	if d.Title == "" {
		d.Title = fmt.Sprintf("%s (%s) .vs %s (%s)", d.Old.Version, d.Old.Build, d.New.Version, d.New.Build)
		if d.conf.Device != "" {
			d.Title += fmt.Sprintf(" (%s)", d.conf.Device)
		}
	}

	if d.Old.Info.IsMacOS() || d.New.Info.IsMacOS() {
		d.Old.IsMacOS = true
		d.New.IsMacOS = true
	}

	return nil
}

// openIPSW parses one IPSW input, applies --device, and derives its version,
// build and output folder.
func (d *Diff) openIPSW(label string, ctx *Context) error {
	ctx.InputMode = inputModeIPSW
	inf, err := info.Parse(ctx.IPSWPath)
	if err != nil {
		return fmt.Errorf("failed to parse '%s' IPSW: %v", label, err)
	}
	if ctx.Info, err = selectDiffDevice(inf, d.conf.Device); err != nil {
		return fmt.Errorf("%s IPSW: %w", label, err)
	}
	if err := setManifestContext(ctx, d.tmpDir); err != nil {
		return fmt.Errorf("'%s' IPSW: %w", label, err)
	}
	return nil
}

// setManifestContext fills ctx's version, build and output folder from the
// BuildManifest of ctx.Info.
func setManifestContext(ctx *Context, tmpDir string) error {
	manifest := ctx.Info.Plists.BuildManifest
	ctx.Version = manifest.ProductVersion
	ctx.Build = manifest.ProductBuildVersion
	folder, err := ctx.Info.GetFolder()
	if err != nil {
		return fmt.Errorf("failed to get output folder from BuildManifest: %w", err)
	}
	ctx.Folder = filepath.Join(tmpDir, folder)
	return nil
}

// CompletedError means the diff ran to the end but a section or teardown
// failed. Callers can still publish the report, which may be missing the failed
// sections, before returning the error to the user.
type CompletedError struct{ Err error }

func (e *CompletedError) Error() string { return e.Err.Error() }
func (e *CompletedError) Unwrap() error { return e.Err }

// markFailed records sections the report is missing or only partly covers.
// Diff keeps going so the other sections are still reported, then fails.
func (d *Diff) markFailed(sections ...string) {
	d.failed = utils.UniqueConcat(d.failed, sections)
}

// fail logs a section failure and records it. The diff carries on so the other
// sections are still reported.
func (d *Diff) fail(section, msg string, err error) {
	log.WithError(err).Error(msg)
	d.markFailed(section)
}

// SkippedSection is a section left out of the report because it does not apply
// to the inputs. A skip is noted in the report and does not fail the diff.
type SkippedSection struct {
	Section string `json:"section"`
	Reason  string `json:"reason"`
}

func (d *Diff) markSkipped(section, reason string) {
	d.skipped = utils.UniqueAppend(d.skipped, SkippedSection{Section: section, Reason: reason})
}

// skippedError is returned by a task whose section does not apply to the
// inputs, such as a kernel its parser does not support.
type skippedError struct{ reason string }

func (e *skippedError) Error() string { return "skipped: " + e.reason }

func (d *Diff) failedSectionsError() error {
	if len(d.failed) == 0 {
		return nil
	}
	return fmt.Errorf("diff report is incomplete; failed sections: %s", strings.Join(d.failed, ", "))
}

// Diff diffs the diff
func (d *Diff) Diff() (err error) {
	completed := false
	defer func() {
		if completed && err != nil {
			err = &CompletedError{Err: err}
		}
	}()

	d.tmpDir, err = os.MkdirTemp(os.TempDir(), "ipsw-diff")
	if err != nil {
		return fmt.Errorf("failed to create temp dir: %v", err)
	}
	defer func() {
		// Directory inputs mount caller-owned images outside this temporary tree.
		if d.Old.InputMode == inputModeDirectory || !errors.Is(err, utils.ErrMountCleanup) {
			os.RemoveAll(d.tmpDir)
		} else {
			log.Warnf("Retaining temporary directory %s after failed unmount", d.tmpDir)
		}
	}()

	if err := d.getInfo(); err != nil {
		return err
	}
	d.indexIdenticalIPSWArtifacts()

	// Install the diff cache. Only IPSW mode has a persistent one.
	if cleanup := d.openCacheStore(); cleanup != nil {
		defer cleanup()
	}

	// Close OTA handles when done (after all extractions).
	if d.Old.otaFile != nil {
		defer d.Old.otaFile.Close()
	}
	if d.New.otaFile != nil {
		defer d.New.otaFile.Close()
	}

	directoryMode := d.Old.InputMode == inputModeDirectory
	otaMode := d.Old.InputMode == inputModeOTA

	// --sandbox by itself is a kernelcache-only workflow. Keep it ahead of
	// every volume mount and the default KEXT/DSC/Mach-O pipeline so OTA users
	// do not pay to materialize cryptexes or payload files they did not request.
	if d.conf.sandboxOnlyRequested() {
		if directoryMode {
			log.Warn("Directory inputs do not support --sandbox; skipping that section")
			return nil
		}
		if err := d.runSandboxDiff(); err != nil {
			return fmt.Errorf("failed to diff sandbox profiles: %w", err)
		}
		return nil
	}

	if directoryMode {
		if unsupported := unsupportedFlagsForDirectoryMode(d.conf); len(unsupported) > 0 {
			log.Warnf("Directory inputs do not support %s; skipping those sections", strings.Join(unsupported, ", "))
		}
		log.Info("Mounting patched OTA DMGs")
		if err := d.mountSystemOsDMGs(); err != nil {
			return fmt.Errorf("failed to mount DMGs: %w", err)
		}
		defer func() { err = errors.Join(err, d.unmountSystemOsDMGs()) }()
	}

	if otaMode {
		if unsupported := unsupportedFlagsForOTAMode(d.conf); len(unsupported) > 0 {
			log.Warnf("OTA mode does not support %s; skipping those sections", strings.Join(unsupported, ", "))
		}
	}

	// Top-level kernel-derived tasks run in source order before mount
	// sessions exist: parseKernelcache populates d.Kexts and Kernel.Path
	// (which the sandbox task consumes); parseKDKs runs against the
	// per-side KDK paths; parseSandboxProfiles is gated on sameKernel.
	{
		var pre []TopLevelTask
		if directoryMode {
			log.Debug("Skipping KERNELCACHES for directory inputs")
		} else if d.sameKernel {
			log.Info("Kernelcache unchanged (BuildManifest digest); parsing version only")
			pre = append(pre, newKextsTask(d))
		} else {
			log.Info("Diffing KERNELCACHES")
			pre = append(pre, newKextsTask(d))
		}
		if d.Old.KDK != "" && d.New.KDK != "" {
			log.Info("Diffing KDKS")
			pre = append(pre, newKDKsTask(d))
		}
		if err := d.runTopLevelTasks(context.Background(), pre); err != nil {
			log.WithError(err).Error("failed to run pre-mount top-level tasks")
		}
	}

	if d.conf.Sandbox && !directoryMode {
		if err := d.runSandboxDiff(); err != nil {
			log.WithError(err).Error("failed to diff sandbox profiles")
		}
	}

	if !directoryMode && !otaMode {
		// IPSW mode: mount each OS volume once per side via a session, shared by
		// the DSC parse and every later feature. defer Close() here so it
		// dominates every session.Root() call across the feature passes.
		// Keep old/new extracted DMGs isolated; IPSWs often reuse the same DMG
		// filenames across builds, and DmgInIPSW treats an existing extraction as
		// a cache hit.
		d.oldSession = mountcmd.NewSession(d.Old.IPSWPath, &mountcmd.Config{
			Info:       d.Old.Info,
			PemDB:      d.conf.PemDB,
			ExtractDir: ipswSessionExtractDir(d.tmpDir, "old"),
		})
		d.newSession = mountcmd.NewSession(d.New.IPSWPath, &mountcmd.Config{
			Info:       d.New.Info,
			PemDB:      d.conf.PemDB,
			ExtractDir: ipswSessionExtractDir(d.tmpDir, "new"),
		})
		defer func() { err = errors.Join(err, d.newSession.Close(), d.oldSession.Close()) }()
		// IPSW mode no longer pre-mounts "sys" here. The volume-major
		// orchestrator (runIPSWVolumeJobsForMode) lazily mounts each volume
		// when its phase runs and releases it before moving on.
	} else if otaMode {
		if err := d.mountSystemOsDMGs(); err != nil {
			return fmt.Errorf("failed to mount DMGs: %w", err)
		}
		defer func() { err = errors.Join(err, d.unmountSystemOsDMGs()) }()
	}

	if directoryMode || otaMode {
		// Legacy feature-major paths for non-IPSW input modes.
		if otaMode || !d.dscVolumeUnchanged() {
			log.Info("Diffing DYLD_SHARED_CACHES")
			if err := d.parseDSC(); err != nil {
				d.fail("dsc", "failed to parse DSCs", err)
			}
		}
		log.Info("Diffing MachOs")
		if err := d.parseMachos(); err != nil {
			d.fail("machos", "failed to parse MachOs", err)
		}
		if d.conf.LaunchD && otaMode {
			log.Info("Diffing launchd PLIST")
			if err := d.parseLaunchdPlists(); err != nil {
				d.fail("launchd", "failed to parse launchd plists", err)
			}
		}
	}
	// IPSW mode: DSC, MachOs, launchd, features, localizations, entitlements,
	// and files are all dispatched by the volume-major orchestrator below.

	if d.conf.Firmware {
		var fw []TopLevelTask
		log.Info("Diffing Firmware")
		fw = append(fw, newFirmwaresTask(d))
		if !directoryMode {
			log.Info("Diffing iBoot")
			fw = append(fw, newIBootTask(d))
		}
		if err := d.runTopLevelTasks(context.Background(), fw); err != nil {
			log.WithError(err).Error("failed to run firmware top-level tasks")
		}
	}

	// IPSW-mode Feature Flags is handled by featuresJob via the volume-major
	// orchestrator (see runIPSWVolumeJobsForMode). OTA and Directory modes
	// still run the legacy parseFeatureFlags here.
	if d.conf.Features && (directoryMode || otaMode) {
		log.Info("Diffing Feature Flags")
		if err := d.parseFeatureFlags(); err != nil {
			d.fail("features", "failed to parse feature flags", err)
		}
	}

	// IPSW-mode Localizations handled by locsJob via the orchestrator.
	if d.conf.Localizations && (directoryMode || otaMode) {
		log.Info("Diffing Localizations")
		if err := d.parseLocalizations(); err != nil {
			d.fail("localizations", "failed to parse localizations", err)
		}
	}

	// IPSW-mode Entitlements handled by entsJob via the orchestrator.
	if d.conf.Entitlements && (directoryMode || otaMode) {
		log.Info("Diffing ENTITLEMENTS")
		d.Ents, err = d.parseEntitlements()
		if err != nil {
			d.fail("entitlements", "failed to parse entitlements", err)
		}
	}

	if err := d.runIPSWVolumeJobsForMode(directoryMode, otaMode); err != nil {
		log.WithError(err).Error("failed to run volume-major jobs")
	}

	completed = true
	return d.failedSectionsError()
}

func (d *Diff) runSandboxDiff() error {
	if d.sameKernel {
		utils.Indent(log.Warn, 2)("Skipping Sandbox Profiles (kernelcache unchanged)")
		return nil
	}
	log.Info("Diffing Sandbox Profiles")
	return d.runTopLevelTasks(context.Background(), []TopLevelTask{newSandboxTask(d)})
}

// runIPSWVolumeJobsForMode dispatches the per-flag jobs that have been
// migrated to the volume-major orchestrator. OTA and Directory modes fall
// back to the legacy feature-major parser for Files; the other parsers
// (DSC, launchd) are handled outside this function for those modes.
//
// IPSW mode builds a job list from d.conf.* flags and runs the orchestrator.
// As more parsers are ported, additional entries get appended here.
func (d *Diff) runIPSWVolumeJobsForMode(directoryMode, otaMode bool) error {
	if directoryMode || otaMode {
		if d.conf.Files {
			log.Info("Diffing Files")
			if err := d.parseFiles(); err != nil {
				d.fail("files", "failed to parse files", err)
			}
		}
		return nil
	}

	var jobs []Task

	// DSC always runs when the general IPSW pipeline reaches this orchestrator;
	// the per-volume skip handles the "sys unchanged" case.
	if !d.dscVolumeUnchanged() {
		log.Info("Diffing DYLD_SHARED_CACHES")
		jobs = append(jobs, newDSCJob(d))
	} else {
		log.Info("Skipping DYLD_SHARED_CACHES (SystemOS DMG unchanged)")
	}

	if d.conf.LaunchD {
		if d.ipswVolumeUnchanged("fs") {
			log.Info("Skipping launchd PLIST (FileSystem DMG unchanged)")
		} else {
			log.Info("Diffing launchd PLIST")
			jobs = append(jobs, newLaunchdJob(d))
		}
	}

	if d.conf.Features {
		if d.allIPSWOSVolumesUnchanged() {
			log.Info("Skipping Feature Flags (OS DMGs unchanged)")
		} else {
			log.Info("Diffing Feature Flags")
			jobs = append(jobs, newFeaturesJob(d))
		}
	}

	if d.conf.Localizations {
		if d.allIPSWOSVolumesUnchanged() {
			log.Info("Skipping Localizations (OS DMGs unchanged)")
		} else {
			log.Info("Diffing Localizations")
			jobs = append(jobs, newLocalizationsJob(d))
		}
	}

	if d.conf.Entitlements {
		if d.allIPSWOSVolumesUnchanged() {
			log.Info("Skipping ENTITLEMENTS (OS DMGs unchanged)")
		} else {
			log.Info("Diffing ENTITLEMENTS")
			jobs = append(jobs, newEntitlementsJob(d))
		}
	}

	// MachOs always runs when the general IPSW pipeline reaches this orchestrator;
	// the per-volume skip handles the "all OS DMGs unchanged" case.
	if d.allIPSWOSVolumesUnchanged() {
		log.Info("Skipping MachOs (OS DMGs unchanged)")
	} else {
		log.Info("Diffing MachOs")
		jobs = append(jobs, newMachosJob(d))
	}

	if d.conf.Files {
		log.Info("Diffing Files")
		jobs = append(jobs, newFilesJob(d))
	}

	if len(jobs) == 0 {
		return nil
	}
	return d.runIPSWVolumePhases(jobs)
}

// mountSystemOsDMGs mounts the OS volumes for OTA and directory inputs. IPSW
// mode instead mounts each volume once via a per-side mount.Session in Diff().
func (d *Diff) mountSystemOsDMGs() (err error) {
	switch d.Old.InputMode {
	case inputModeDirectory:
		log.Info("Mounting 'Old' patched OTA DMGs")
		if err := mountDirectoryDMGs(&d.Old); err != nil {
			return err
		}
		log.Info("Mounting 'New' patched OTA DMGs")
		if err := mountDirectoryDMGs(&d.New); err != nil {
			return errors.Join(err, releaseDirectoryMounts("Old", d.Old.Mount))
		}
		return nil
	case inputModeOTA:
		log.Info("Extracting 'Old' OTA system cryptex")
		if err := mountOTACryptexes(&d.Old); err != nil {
			return err
		}
		log.Info("Extracting 'New' OTA system cryptex")
		if err := mountOTACryptexes(&d.New); err != nil {
			return errors.Join(err, unmountOTACryptexes("Old", &d.Old))
		}
		return nil
	default:
		return fmt.Errorf("mountSystemOsDMGs: IPSW mode mounts via mount.Session, not this path")
	}
}

func (d *Diff) unmountSystemOsDMGs() error {
	if d.Old.InputMode == inputModeDirectory {
		return errors.Join(releaseDirectoryMounts("Old", d.Old.Mount), releaseDirectoryMounts("New", d.New.Mount))
	}
	if d.Old.InputMode == inputModeOTA {
		return errors.Join(unmountOTACryptexes("Old", &d.Old), unmountOTACryptexes("New", &d.New))
	}
	// IPSW mode unmounts via mount.Session.Close.
	return nil
}

func (d *Diff) extractKernelcaches() error {
	if d.Old.InputMode == inputModeOTA {
		return d.extractOTAKernelcaches()
	}
	return d.extractIPSWKernelcaches()
}

func (d *Diff) extractOTAKernelcaches() error {
	oldMember, newMember, err := selectOTAKernelcachePair(&d.Old, &d.New)
	if err != nil {
		return fmt.Errorf("failed to select OTA kernelcache pair: %w", err)
	}
	if err := extractOTAKernelcache(&d.Old, oldMember, d.Old.Folder); err != nil {
		return fmt.Errorf("failed to extract 'Old' OTA kernelcache: %w", err)
	}
	if err := extractOTAKernelcache(&d.New, newMember, d.New.Folder); err != nil {
		return fmt.Errorf("failed to extract 'New' OTA kernelcache: %w", err)
	}
	return nil
}

// extractIPSWKernelcaches extracts both sides at once, unless they share an
// output folder and New has to be written after Old. New.Kernel.Path is set
// only when both sides succeed. Both explicit and implicit selection use
// manifest order, so map iteration cannot pick a different kernel.
func (d *Diff) extractIPSWKernelcaches() error {
	var wg sync.WaitGroup
	var newPath string
	var newErr error
	extractNew := func() {
		newPath, newErr = extractSelectedKernelcache(d.New.Info, d.New.IPSWPath, d.New.Folder)
		if newErr != nil {
			newErr = fmt.Errorf("New IPSW: %w", newErr)
		}
	}
	shared := d.Old.Folder == d.New.Folder
	if !shared {
		wg.Go(extractNew)
	}
	oldPath, oldErr := extractSelectedKernelcache(d.Old.Info, d.Old.IPSWPath, d.Old.Folder)
	wg.Wait()
	d.Old.Kernel.Path = oldPath
	if oldErr != nil {
		return errors.Join(fmt.Errorf("Old IPSW: %w", oldErr), newErr)
	}
	if shared {
		extractNew()
	}
	d.New.Kernel.Path = newPath
	return newErr
}

// ensureKernelcachePaths populates d.Old.Kernel.Path / d.New.Kernel.Path when
// they are empty. extractKernelcaches sets them as a side effect of the kexts
// task's Parse, but a warm cache hit on kexts SKIPS that Parse, so a sibling
// task that runs fresh (e.g. a partial-hit sandbox task) would otherwise find an
// empty path. The path check is the only guard: kernelcache.Extract re-does the
// full unzip+decompress every call (it does NOT skip an already-extracted file),
// so callers that just need the paths must go through here rather than calling
// extractKernelcaches directly.
func (d *Diff) ensureKernelcachePaths() error {
	if d.Old.Kernel.Path != "" && d.New.Kernel.Path != "" {
		return nil
	}
	return d.extractKernelcaches()
}

// parseKernelVersion parses only the kernelcache version (no KEXT diff) so the
// report's Kernel section still renders when the kernelcache is unchanged
// between builds and the full diff is skipped. Both builds share an identical
// kernelcache in that case, so one open supplies the version for both sides.
func (d *Diff) parseKernelVersion() error {
	path, err := d.extractOldKernelcache()
	if err != nil {
		return err
	}
	m, err := macho.Open(path)
	if err != nil {
		return fmt.Errorf("failed to open kernelcache: %v", err)
	}
	defer m.Close()
	version, err := kernelcache.GetVersion(m)
	if err != nil {
		return fmt.Errorf("failed to get kernelcache version: %v", err)
	}
	d.Old.Kernel.Version = version
	d.New.Kernel.Version = version
	return nil
}

// extractOldKernelcache resolves a single Old-side kernelcache on disk and
// returns its path, doing the least work that can produce one:
//
//   - a file extracted earlier in the current run is reused (kernelcache.Extract
//     has no such guard);
//   - only the Old IPSW is touched, and only one kernelcache member within it.
//
// Callers must therefore only use it when the New side is known to carry the
// same kernel (the sameKernel short-circuit); [Diff.extractKernelcaches] remains
// the path that populates both sides for the real KEXT diff.
func (d *Diff) extractOldKernelcache() (string, error) {
	if d.Old.Kernel.Path != "" {
		return d.Old.Kernel.Path, nil
	}
	member, ok := d.oldKernelcacheMember()
	if !ok {
		// No resolvable member: fall back to the both-sides extraction so the
		// version is still reported rather than silently dropped.
		if err := d.extractKernelcaches(); err != nil {
			return "", err
		}
		return d.Old.Kernel.Path, nil
	}
	fname := filepath.Join(d.Old.Folder, d.Old.Info.GetKernelCacheFileName(member))
	if _, err := os.Stat(fname); err == nil {
		d.Old.Kernel.Path = fname
		return fname, nil
	}
	out, err := kernelcache.ExtractWithInfo(d.Old.Info, d.Old.IPSWPath, d.Old.Folder, member)
	if err != nil {
		return "", fmt.Errorf("failed to extract 'Old' kernelcache %s: %w", member, err)
	}
	if len(out) == 0 {
		return "", fmt.Errorf("no kernelcache extracted for %s", member)
	}
	paths := maps.Keys(out)
	slices.Sort(paths)
	d.Old.Kernel.Path = paths[0]
	return d.Old.Kernel.Path, nil
}

// oldKernelcacheMember returns an Old-side BuildManifest path whose digest was
// compared successfully with the corresponding New-side path by the
// sameKernel fast-path predicate.
func (d *Diff) oldKernelcacheMember() (string, bool) {
	return matchingIPSWKernelcacheManifestMember(d.Old.Info, d.New.Info)
}

func (d *Diff) parseKernelcache() error {
	if err := d.extractKernelcaches(); err != nil {
		return err
	}

	m1, err := macho.Open(d.Old.Kernel.Path)
	if err != nil {
		return fmt.Errorf("failed to open kernelcache: %v", err)
	}
	d.Old.Kernel.Version, err = kernelcache.GetVersion(m1)
	if err != nil {
		return fmt.Errorf("failed to get kernelcache version: %v", err)
	}
	defer m1.Close()

	m2, err := macho.Open(d.New.Kernel.Path)
	if err != nil {
		return fmt.Errorf("failed to open kernelcache: %v", err)
	}
	d.New.Kernel.Version, err = kernelcache.GetVersion(m2)
	if err != nil {
		return fmt.Errorf("failed to get kernelcache version: %v", err)
	}
	defer m2.Close()

	sameKernel, err := filesSHA256Equal(d.Old.Kernel.Path, d.New.Kernel.Path)
	if err != nil {
		return fmt.Errorf("failed to compare extracted kernelcaches: %w", err)
	}
	if sameKernel {
		d.sameKernel = true
		utils.Indent(log.Warn, 2)("Skipping kernelcache symbolication and KEXT diff (extracted kernelcache unchanged)")
		return nil
	}

	// Wrapper bytes (UUID, build-root strings, embedded plist digests) often
	// differ across rebuilds of an otherwise-identical kernel. If every
	// functional segment (code, constants, mutable data, symbols) matches,
	// the kernel is functionally unchanged regardless of those differences.
	if kernelKeySegmentsEqual(m1, m2) {
		d.sameKernel = true
		utils.Indent(log.Warn, 2)("Skipping kernelcache symbolication and KEXT diff (functional segments unchanged; only UUID/build metadata differs)")
		return nil
	}

	var smap map[string]signature.SymbolMap
	var symbolicateErr error
	if d.conf.Signatures != "" {
		smap = make(map[string]signature.SymbolMap)
		log.Info("Parsing Kernel Signatures")
		sigs, err := signature.Parse(d.conf.Signatures)
		if err != nil {
			return fmt.Errorf("failed to parse signatures: %v", err)
		}

		smap[m1.UUID().String()] = signature.NewSymbolMap()
		log.WithField("kernelcache", d.Old.Kernel.Path).Info("Symbolicating...")
		if err := smap[m1.UUID().String()].Symbolicate(d.Old.Kernel.Path, sigs, true); err != nil {
			symbolicateErr = errors.Join(symbolicateErr, fmt.Errorf("failed to symbolicate 'Old' kernelcache: %w", err))
		}

		smap[m2.UUID().String()] = signature.NewSymbolMap()
		log.WithField("kernelcache", d.New.Kernel.Path).Info("Symbolicating...")
		if err := smap[m2.UUID().String()].Symbolicate(d.New.Kernel.Path, sigs, true); err != nil {
			symbolicateErr = errors.Join(symbolicateErr, fmt.Errorf("failed to symbolicate 'New' kernelcache: %w", err))
		}
	}

	conf := d.machoDiffConfig()
	conf.SymMap = smap
	d.Kexts, err = kcmd.Diff(m1, m2, conf)
	if err != nil {
		return err
	}
	if symbolicateErr != nil {
		// The KEXT diff above is still reported, without the missing symbols.
		// Returning the error fails the section and keeps it out of the cache.
		return symbolicateErr
	}

	// // diff kexts
	// d.Old.Kernel.Kexts, err = kernelcache.KextList(d.Old.Kernel.Path, true)
	// if err != nil {
	// 	return err
	// }
	// d.New.Kernel.Kexts, err = kernelcache.KextList(d.New.Kernel.Path, true)
	// if err != nil {
	// 	return err
	// }
	// out, err := utils.GitDiff(
	// 	strings.Join(d.Old.Kernel.Kexts, "\n")+"\n",
	// 	strings.Join(d.New.Kernel.Kexts, "\n")+"\n",
	// 	&utils.GitDiffConfig{Color: false, Tool: "git"})
	// if err != nil {
	// 	return err
	// }
	// if len(out) == 0 {
	// 	d.Kexts = "- No differences found"
	// } else {
	// 	d.Kexts = "```diff\n" + out + "\n```"
	// }

	return nil
}

func (d *Diff) parseKDKs() (err error) {
	d.Old.KDK = kdkDwarfPath(d.Old.KDK)
	d.New.KDK = kdkDwarfPath(d.New.KDK)
	d.KDKs, err = dwarf.DiffStructures(d.Old.KDK, d.New.KDK, &dwarf.Config{
		Markdown: true,
		Color:    false,
		DiffTool: "git",
	})
	d.Old.KDK = kdkDisplayPath(d.Old.KDK)
	d.New.KDK = kdkDisplayPath(d.New.KDK)
	return
}

func (d *Diff) parseDSC() error {
	return d.diffDSCBetweenRoots(d.Old.MountPath, d.New.MountPath)
}

// diffDSCBetweenRoots is the shared DSC diff implementation used by both
// the legacy parseDSC (OTA / Directory mode, which sets Context.MountPath
// via their own mount setup) and the volume-major dscJob (IPSW mode, which
// receives roots from the orchestrator's "sys" phase).
func (d *Diff) diffDSCBetweenRoots(oldRoot, newRoot string) error {
	dscOLD, err := openDSCFromMount(oldRoot, d.Old.IsMacOS, d.Old.InputMode, "Old")
	if err != nil {
		return err
	}
	defer dscOLD.Close()

	dscNEW, err := openDSCFromMount(newRoot, d.New.IsMacOS, d.New.InputMode, "New")
	if err != nil {
		return err
	}
	defer dscNEW.Close()

	/* DIFF WEBKIT */

	// A cache that does not ship WebKit has no version to report. A WebKit image
	// that cannot be read fails the section, after the dylib diff is built.
	var webkitErr error
	d.Old.Webkit, err = dcmd.GetWebkitVersion(dscOLD)
	if err != nil && !errors.Is(err, dyld.ErrImageNotFound) {
		webkitErr = errors.Join(webkitErr, fmt.Errorf("failed to get WebKit version from 'old' DSC: %w", err))
	}

	d.New.Webkit, err = dcmd.GetWebkitVersion(dscNEW)
	if err != nil && !errors.Is(err, dyld.ErrImageNotFound) {
		webkitErr = errors.Join(webkitErr, fmt.Errorf("failed to get WebKit version from 'new' DSC: %w", err))
	}

	d.Dylibs, err = dcmd.Diff(dscOLD, dscNEW, d.dscDiffConfig())
	if err != nil {
		return err
	}
	return webkitErr
}

// openDSCFromMount finds main dyld_shared_cache files under mountRoot (filtered
// to the arm64e family for macOS when applicable) and opens the preferred cache.
func openDSCFromMount(mountRoot string, isMacOS bool, mode inputMode, side string) (*dyld.File, error) {
	dscs, err := dyld.GetDscPathsInMount(mountRoot, false, false)
	if err != nil {
		return nil, fmt.Errorf("failed to get DSC paths in %s: %v", mountRoot, err)
	}
	if len(dscs) == 0 {
		return nil, fmt.Errorf("no DSCs found in '%s' IPSW mount %s", side, mountRoot)
	}
	// Discovery includes companion files for extraction. Main caches have no
	// suffix or exactly .development. Companion loading stays with dyld.Open.
	// Filter before architecture selection so orphan companions cannot prevent
	// the OTA fallback or be mistaken for an additional cache family.
	dscs = slices.DeleteFunc(dscs, func(path string) bool {
		arch, ok := strings.CutPrefix(filepath.Base(path), "dyld_shared_cache_")
		arch = strings.TrimSuffix(arch, ".development")
		return !ok || arch == "" || strings.Contains(arch, ".")
	})
	if len(dscs) == 0 {
		return nil, fmt.Errorf("no main dyld shared cache found in '%s' mount %s", side, mountRoot)
	}
	if isMacOS {
		var filtered []string
		r := regexp.MustCompile(dyld.CacheRegex + "(arm64e(_x[0-9]+)?)" + dyld.CacheRegexEnding)
		for _, match := range dscs {
			if r.MatchString(match) {
				filtered = append(filtered, match)
			}
		}
		if len(filtered) == 0 && mode != inputModeOTA {
			return nil, fmt.Errorf("no dyld_shared_cache files found matching arm64e or a numbered arm64e variant")
		}
		if len(filtered) > 0 {
			dscs = filtered
		}
	}
	// A device-specific SystemOS ships one cache (the 26A428 Mac18,5 image
	// carries only dyld_shared_cache_arm64e_x1), so a selected device resolves
	// unambiguously. A shared image may carry sibling variants; prefer the
	// generic cache explicitly rather than by walk order, and say so.
	chosen := preferGenericDSC(dscs)
	if len(dscs) > 1 {
		utils.Indent(log.Warn, 2)(fmt.Sprintf("multiple dyld_shared_caches in '%s' mount; using %s", side, chosen))
	}
	dsc, err := dyld.Open(chosen)
	if err != nil {
		return nil, fmt.Errorf("failed to open DSC: %v", err)
	}
	return dsc, nil
}

// preferGenericDSC picks dyld_shared_cache_arm64e (then arm64) over ISA
// variants such as arm64e_x1 when a mount carries several caches; otherwise
// the first candidate.
func preferGenericDSC(dscs []string) string {
	for _, name := range []string{"dyld_shared_cache_arm64e", "dyld_shared_cache_arm64"} {
		for _, p := range dscs {
			if filepath.Base(p) == name {
				return p
			}
		}
	}
	return dscs[0]
}

func (d *Diff) ensureOTAPayloadFilesystems() error {
	if err := ensureOTAPayloadFilesystem(&d.Old); err != nil {
		return fmt.Errorf("failed to extract old OTA payload filesystem: %w", err)
	}
	if err := ensureOTAPayloadFilesystem(&d.New); err != nil {
		return fmt.Errorf("failed to extract new OTA payload filesystem: %w", err)
	}
	return nil
}

// parseEntitlements handles OTA and Directory input modes. IPSW mode is
// handled by entsJob via the volume-major orchestrator. parseMachos collects
// the entitlements on its own walk, so another is needed only if that failed.
func (d *Diff) parseEntitlements() (map[string]string, error) {
	if d.Ents != nil {
		return d.Ents, nil
	}
	var oldMounts, newMounts map[string]mount
	switch d.Old.InputMode {
	case inputModeOTA:
		if err := d.ensureOTAPayloadFilesystems(); err != nil {
			return nil, err
		}
		oldMounts = otaDiffMounts(&d.Old)
		newMounts = otaDiffMounts(&d.New)
	case inputModeDirectory:
		oldMounts = d.Old.Mount
		newMounts = d.New.Mount
	default:
		return nil, fmt.Errorf("diff: parseEntitlements: IPSW mode uses entsJob via the volume-major orchestrator")
	}

	job := newEntitlementsJob(d)
	for _, name := range unionMountNames(oldMounts, newMounts) {
		roots := volumeRoots{old: oldMounts[name].MountPath, new: newMounts[name].MountPath}
		if errs := scanVolumeMachos(name, roots, []MachoVolumeTask{job}); len(errs) > 0 {
			return nil, fmt.Errorf("failed to scan entitlements in %s: %w",
				name, errors.Join(errs...))
		}
	}
	if err := job.Finalize(); err != nil {
		return nil, err
	}
	return d.Ents, nil
}

// entitlementsDiffHasContent reports whether the rendered diff string
// contains actual diff data (as opposed to the "no differences" marker).
func entitlementsDiffHasContent(s string) bool {
	return s != "" && s != "- No differences found\n"
}

// renderEntitlementsDiff renders the markdown diff between two
// path-keyed entitlement databases. Shared by parseEntitlements
// (OTA/Directory) and entsJob (IPSW).
func renderEntitlementsDiff(oldDB, newDB map[string]string) (string, error) {
	return ent.DiffDatabases(oldDB, newDB, &ent.Config{
		Markdown: true,
		Color:    false,
		DiffTool: "git",
	})
}

// parseMachos handles OTA and Directory input modes. IPSW mode is handled
// by machosJob via the volume-major orchestrator. It drops the entitlements of
// an earlier pass first: if this one fails, parseEntitlements must scan again.
func (d *Diff) parseMachos() error {
	d.Ents = nil
	switch d.Old.InputMode {
	case inputModeOTA:
		if err := d.ensureOTAPayloadFilesystems(); err != nil {
			return err
		}
		return d.diffMountedMachos(otaDiffMounts(&d.Old), otaDiffMounts(&d.New))
	case inputModeDirectory:
		return d.diffMountedMachos(d.Old.Mount, d.New.Mount)
	default:
		return errors.New("diff: parseMachos: IPSW mode uses machosJob " +
			"via the volume-major orchestrator")
	}
}

// diffMountedMachos sets d.Machos and, when entitlements are wanted, d.Ents
// from one walk. If the entitlements cannot be rendered, d.Ents stays nil and
// parseEntitlements reports that for its own section.
func (d *Diff) diffMountedMachos(oldMounts, newMounts map[string]mount) (err error) {
	if !d.conf.Entitlements {
		d.Machos, err = diffMachosInMounts(oldMounts, newMounts, d.machoDiffConfig())
		return err
	}
	job := newEntitlementsJob(d)
	d.Machos, err = diffMachosInMounts(oldMounts, newMounts, d.machoDiffConfig(), job)
	if err != nil {
		return err
	}
	if err := job.Finalize(); err != nil {
		log.WithError(err).Debug("entitlements need a scan of their own")
	}
	return nil
}

// machoDiffConfig builds the mcmd.DiffConfig used by all macho diff paths.
// Shared by parseMachos (OTA/Directory) and machosJob (IPSW).
func (d *Diff) machoDiffConfig() *mcmd.DiffConfig {
	return &mcmd.DiffConfig{
		Markdown:              true,
		Color:                 false,
		DiffTool:              "git",
		AllowList:             d.conf.AllowList,
		BlockList:             d.conf.BlockList,
		CStrings:              d.conf.CStrings,
		IgnoreBuildTimestamps: d.conf.IgnoreBuildTimestamps,
		FuncStarts:            d.conf.FuncStarts,
		Verbose:               d.conf.Verbose,
	}
}

// dscDiffConfig builds the mcmd.DiffConfig used for dyld_shared_cache image
// diffs. DSC suppresses only noisy cache-image load-command bytes; section
// names, sizes, content hashes, and semantic signals follow the same rules as
// every other Mach-O report.
func (d *Diff) dscDiffConfig() *mcmd.DiffConfig {
	conf := d.machoDiffConfig()
	conf.IgnoreLoadCommands = true
	return conf
}

// parseLaunchdPlists handles the OTA path (Directory mode is not supported
// for launchd). IPSW mode is handled by launchdJob via the volume-major
// orchestrator.
func (d *Diff) parseLaunchdPlists() error {
	if d.Old.InputMode == inputModeOTA {
		if err := d.ensureOTAPayloadFilesystems(); err != nil {
			return fmt.Errorf("diff: parseLaunchdPlists: %v", err)
		}
		oldConfig, err := launchdConfigFromRoots(otaLaunchdSearchRoots(&d.Old))
		if err != nil {
			return fmt.Errorf("diff: parseLaunchdPlists: failed to get 'Old' launchd config: %v", err)
		}
		newConfig, err := launchdConfigFromRoots(otaLaunchdSearchRoots(&d.New))
		if err != nil {
			return fmt.Errorf("diff: parseLaunchdPlists: failed to get 'New' launchd config: %v", err)
		}
		return d.applyLaunchdGitDiff(oldConfig, newConfig)
	}
	if d.Old.InputMode != inputModeIPSW {
		return fmt.Errorf("diff: parseLaunchdPlists: launchd diff is only supported for IPSW and OTA payload inputs")
	}
	return fmt.Errorf("diff: parseLaunchdPlists: IPSW mode uses launchdJob via the volume-major orchestrator")
}

// applyLaunchdGitDiff renders the git diff of the two extracted launchd
// __TEXT.__config strings into d.Launchd. Shared by parseLaunchdPlists
// (OTA) and launchdJob (IPSW).
func (d *Diff) applyLaunchdGitDiff(oldConfig, newConfig string) error {
	out, err := utils.GitDiff(
		oldConfig+"\n",
		newConfig+"\n",
		&utils.GitDiffConfig{Color: false, Tool: "git"})
	if err != nil {
		return err
	}
	if len(out) > 0 {
		d.Launchd = "```diff\n" + out + "\n```"
	}
	return nil
}

func (d *Diff) parseFirmwares() (err error) {
	conf := d.machoDiffConfig()
	if d.Old.InputMode == inputModeOTA {
		d.Firmwares, err = diffFirmwaresFromOTA(&d.Old, &d.New, conf)
		return
	}
	if d.Old.InputMode == inputModeDirectory {
		log.Warn("Firmware diff (--fw) not supported for directory inputs; skipping")
		return nil
	}
	d.Firmwares, err = mcmd.DiffFirmwares(d.Old.IPSWPath, d.New.IPSWPath, conf)
	return
}

// errEncryptedIBoot marks an iBoot image whose im4p payload carries keybags. It
// cannot be read without the device's keys.
var errEncryptedIBoot = errors.New("iBoot is encrypted")

// iBootInputError turns an encrypted iBoot into a skipped section. Any other
// failure to read an iBoot is a failed section.
func iBootInputError(side, input string, err error) error {
	if errors.Is(err, errEncryptedIBoot) {
		return &skippedError{reason: fmt.Sprintf("the '%s' iBoot is encrypted", side)}
	}
	return fmt.Errorf("failed to get iBoot from '%s' %s: %w", side, input, err)
}

func (d *Diff) parseIBoot() (err error) {
	d.IBoot = &IBootDiff{
		New:     make(map[string][]string),
		Removed: make(map[string][]string),
	}
	var oldIBoot, newIBoot *iboot.IBoot
	if d.Old.InputMode == inputModeOTA {
		oldIBoot, err = parseOTAIBoot(&d.Old)
		if err != nil {
			return iBootInputError("Old", "OTA", err)
		}
		newIBoot, err = parseOTAIBoot(&d.New)
		if err != nil {
			return iBootInputError("New", "OTA", err)
		}
	} else {
		tmpDIR, err := os.MkdirTemp("", "ipsw_extract_iboot")
		if err != nil {
			return fmt.Errorf("failed to create temporary directory to store im4ps: %v", err)
		}
		defer os.RemoveAll(tmpDIR)
		getIboot := func(ipswPath string) (*iboot.IBoot, error) {
			iBootIm4ps, err := utils.Unzip(ipswPath, tmpDIR, func(f *zip.File) bool {
				// return regexp.MustCompile(`iBSS.*\.im4p$`).MatchString(f.Name) || regexp.MustCompile(`iBoot\..*\.im4p$`).MatchString(f.Name)
				return regexp.MustCompile(`iBoot\..*\.im4p$`).MatchString(f.Name)
			})
			if err != nil {
				return nil, fmt.Errorf("failed to unzip iBoot im4p: %v", err)
			}
			im4p, err := img4.OpenPayload(iBootIm4ps[0])
			if err != nil {
				return nil, fmt.Errorf("failed to open im4p: %v", err)
			}
			if im4p.Encrypted {
				return nil, errEncryptedIBoot
			}
			return iboot.Parse(im4p.Data)
		}
		oldIBoot, err = getIboot(d.Old.IPSWPath)
		if err != nil {
			return iBootInputError("Old", "IPSW", err)
		}
		newIBoot, err = getIboot(d.New.IPSWPath)
		if err != nil {
			return iBootInputError("New", "IPSW", err)
		}
	}
	d.IBoot = diffIBootStrings(oldIBoot, newIBoot)
	return nil
}

// ibootMinDiffStringLen is the shortest string compared between two builds of
// the same iBoot payload; shorter ones are mostly noise.
const ibootMinDiffStringLen = 10

// diffIBootStrings lists, per iBoot payload, the strings only the new build
// has and the strings only the old build has. A payload that is new reports
// all of its strings; a payload that was removed reports none. Each list is
// sorted, so the same pair of inputs always renders the same report.
func diffIBootStrings(oldIBoot, newIBoot *iboot.IBoot) *IBootDiff {
	out := &IBootDiff{
		Versions: []string{oldIBoot.Version, newIBoot.Version},
		New:      make(map[string][]string),
		Removed:  make(map[string][]string),
	}
	only := func(strs, other map[int64]string, minLen int) []string {
		seen := make(map[string]struct{}, len(other))
		for _, str := range other {
			seen[str] = struct{}{}
		}
		var missing []string
		for _, str := range strs {
			if _, ok := seen[str]; !ok && len(str) >= minLen {
				missing = append(missing, str)
			}
		}
		slices.Sort(missing)
		return missing
	}
	for name, strs := range newIBoot.Strings {
		minLen := ibootMinDiffStringLen
		if _, ok := oldIBoot.Strings[name]; !ok {
			minLen = 0
		}
		if added := only(strs, oldIBoot.Strings[name], minLen); len(added) > 0 {
			out.New[name] = added
		}
	}
	for name, strs := range oldIBoot.Strings {
		newStrs, ok := newIBoot.Strings[name]
		if !ok {
			continue
		}
		if removed := only(strs, newStrs, ibootMinDiffStringLen); len(removed) > 0 {
			out.Removed[name] = removed
		}
	}
	return out
}

// parseFeatureFlags handles OTA and Directory input modes. IPSW mode is
// handled by featuresJob via the volume-major orchestrator.
func (d *Diff) parseFeatureFlags() error {
	var oldMounts, newMounts map[string]mount
	switch d.Old.InputMode {
	case inputModeOTA:
		if err := d.ensureOTAPayloadFilesystems(); err != nil {
			return err
		}
		oldMounts = otaDiffMounts(&d.Old)
		newMounts = otaDiffMounts(&d.New)
	case inputModeDirectory:
		oldMounts = d.Old.Mount
		newMounts = d.New.Mount
	default:
		return fmt.Errorf("diff: parseFeatureFlags: IPSW mode uses featuresJob via the volume-major orchestrator")
	}

	prevByVolume := make(map[string]map[string]string)
	nextByVolume := make(map[string]map[string]string)
	volumes, err := collectFeatureFlagsByVolume(oldMounts, prevByVolume, newMounts, nextByVolume)
	if err != nil {
		return err
	}
	out, err := buildPlistDiffByVolume(volumes, prevByVolume, nextByVolume)
	if err != nil {
		return err
	}
	d.Features = out
	return nil
}

// collectFeatureFlagsByVolume walks System/Library/FeatureFlags under every
// mount on both sides, populating per-volume plist maps. Returns the union
// of volume names in sorted order so callers can build a deterministic
// output.
func collectFeatureFlagsByVolume(oldMounts map[string]mount, prev map[string]map[string]string, newMounts map[string]mount, next map[string]map[string]string) ([]string, error) {
	names := unionMountNames(oldMounts, newMounts)
	for _, name := range names {
		if mnt, ok := oldMounts[name]; ok {
			prev[name] = make(map[string]string)
			if err := collectFeatureFlagsFromMount(mnt.MountPath, name, prev[name]); err != nil {
				return nil, err
			}
		}
		if mnt, ok := newMounts[name]; ok {
			next[name] = make(map[string]string)
			if err := collectFeatureFlagsFromMount(mnt.MountPath, name, next[name]); err != nil {
				return nil, err
			}
		}
	}
	return names, nil
}

// trackVolumeOnce appends label to volumes if not already present.
func trackVolumeOnce(volumes *[]string, label string) {
	if slices.Contains(*volumes, label) {
		return
	}
	*volumes = append(*volumes, label)
}

func removeVolume(volumes *[]string, label string) {
	out := (*volumes)[:0]
	for _, v := range *volumes {
		if v != label {
			out = append(out, v)
		}
	}
	*volumes = out
}

// buildPlistDiffByVolume builds the per-volume PlistDiff map. Empty
// per-volume diffs are omitted. Used for feature flags.
func buildPlistDiffByVolume(volumes []string, prev, next map[string]map[string]string) (map[string]*PlistDiff, error) {
	out := make(map[string]*PlistDiff, len(volumes))
	for _, vol := range volumes {
		diff, err := buildPlistDiff(prev[vol], next[vol])
		if err != nil {
			return nil, err
		}
		if plistDiffHasContent(diff) {
			out[vol] = diff
		}
	}
	return out, nil
}

func plistDiffHasContent(d *PlistDiff) bool {
	return d != nil && (len(d.New) > 0 || len(d.Removed) > 0 || len(d.Updated) > 0)
}

// buildPlistDiff computes a PlistDiff from path-keyed old/new plist content
// maps. Used for feature flags; localizations use diffLocalizedResources.
func buildPlistDiff(oldPlists, newPlists map[string]string) (*PlistDiff, error) {
	diff := &PlistDiff{
		New:     make(map[string]string),
		Updated: make(map[string]string),
	}

	prevFiles := make([]string, 0, len(oldPlists))
	for f := range oldPlists {
		prevFiles = append(prevFiles, f)
	}
	slices.Sort(prevFiles)

	nextFiles := make([]string, 0, len(newPlists))
	for f := range newPlists {
		nextFiles = append(nextFiles, f)
	}
	slices.Sort(nextFiles)

	newFiles := utils.Difference(nextFiles, prevFiles)
	diff.Removed = utils.Difference(prevFiles, nextFiles)

	for _, f2 := range nextFiles {
		dat2 := newPlists[f2]
		if slices.Contains(newFiles, f2) {
			diff.New[f2] = dat2
			continue
		}
		dat1, ok := oldPlists[f2]
		if !ok || dat2 == dat1 {
			continue
		}
		out, err := utils.GitDiff(dat1+"\n", dat2+"\n", &utils.GitDiffConfig{Color: false, Tool: "git"})
		if err != nil {
			return nil, err
		}
		if len(out) == 0 {
			continue
		}
		diff.Updated[f2] = "```diff\n" + out + "\n```\n"
	}

	return diff, nil
}

// parseFiles diffs file paths for OTA and Directory input modes. IPSW mode
// is handled by filesJob via the volume-major orchestrator.
func (d *Diff) parseFiles() error {
	if d.Old.InputMode == inputModeOTA {
		if err := d.ensureOTAPayloadFilesystems(); err != nil {
			return err
		}
		var err error
		d.Files, err = diffFilesInMounts(otaDiffMounts(&d.Old), otaDiffMounts(&d.New))
		return err
	}
	if d.Old.InputMode == inputModeDirectory {
		var err error
		d.Files, err = diffFilesInMounts(d.Old.Mount, d.New.Mount)
		return err
	}
	return fmt.Errorf("diff: parseFiles: IPSW mode uses filesJob via the volume-major orchestrator")
}

// openCacheStore initializes the persistent cache store for IPSW-mode runs
// and installs it on d via SetStore. Non-IPSW input modes, and failures to open
// the persistent store (which are logged), use an ephemeral store that nothing
// is written to.
func (d *Diff) openCacheStore() func() {
	if d.conf == nil {
		return nil
	}
	if d.Old.InputMode != inputModeIPSW || d.New.InputMode != inputModeIPSW {
		return d.useEphemeralStore()
	}
	opts := storage.CacheOptions{
		OldInfo:  d.Old.Info,
		NewInfo:  d.New.Info,
		Dir:      d.conf.Cache.Dir,
		NoCache:  d.conf.Cache.NoCache,
		Clean:    d.conf.Cache.Clean,
		MaxBytes: d.conf.Cache.MaxBytes,
	}
	store, cleanup, err := storage.OpenCacheStore(opts)
	if err != nil {
		log.WithError(err).Warn("failed to open diff cache; continuing without one")
		return d.useEphemeralStore()
	}
	if d.conf.Cache.NoCache {
		log.Debug("using temporary diff cache (--no-cache)")
	} else if path, ok := persistentCachePath(d.Old.Info, d.New.Info, d.conf.Cache.Dir); ok {
		log.Infof("using diff cache at %s", path)
	} else {
		log.Debug("using temporary diff cache (identity unavailable)")
	}
	d.SetStore(store)
	return func() {
		cleanup()
		d.SetStore(nil)
	}
}

// useEphemeralStore installs a store for this run only, unless the caller
// already installed one.
func (d *Diff) useEphemeralStore() func() {
	if d.store != nil {
		return nil
	}
	d.SetStore(storage.NewEphemeralStore())
	return func() { d.SetStore(nil) }
}

// persistentCachePath returns the path OpenCacheStore would resolve for the
// (old, new) pair given the override directory, so callers can log the
// concrete path. ok=false when either Info lacks a BuildManifest and the
// cache must therefore fall back to a temp-backed store.
func persistentCachePath(oldInfo, newInfo *info.Info, dir string) (string, bool) {
	oldID, err := storage.IPSWCacheIdentity(oldInfo)
	if err != nil {
		return "", false
	}
	newID, err := storage.IPSWCacheIdentity(newInfo)
	if err != nil {
		return "", false
	}
	path, err := storage.ResolveCachePath(oldID, newID, dir)
	if err != nil {
		return "", false
	}
	return path, true
}
