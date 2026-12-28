package diff

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/blacktop/go-macho"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/pkg/signature"
)

// machosJob diffs Mach-Os across all four IPSW OS volumes. The job
// participates in the shared per-volume Mach-O scan via [MachoPairTask],
// alongside other tasks (entsJob, future signatures/strings jobs).
//
// Both versions of a binary are parsed, compared and dropped together, so peak
// heap stays bounded regardless of how many binaries each volume contains. An
// earlier mode that held the DiffInfo of a whole side pushed peak heap into
// double-digit GB on a realistic IPSW pair, which prevented running the diff in
// CI.
type machosJob struct {
	d    *Diff
	conf *mcmd.DiffConfig

	// volumes captures volume labels in insertion order so Finalize iterates
	// deterministically.
	volumes []string

	// diffByVolume accumulates the rendered diff for each volume.
	diffByVolume map[string]*mcmd.MachoDiff

	// hydrated holds the per-volume MachoDiff result loaded from a cache hit.
	// Non-nil only on the hydrate path; Finalize publishes it directly to
	// j.d.Machos and skips the volume fold. The orchestrator excludes a
	// hydrated task from the volume walk.
	hydrated map[string]*mcmd.MachoDiff
}

var (
	_ CacheableTask = (*machosJob)(nil)
	_ MachoPairTask = (*machosJob)(nil)
)

func newMachosJob(d *Diff) *machosJob {
	return &machosJob{
		d:            d,
		conf:         d.machoDiffConfig(),
		diffByVolume: make(map[string]*mcmd.MachoDiff),
	}
}

func (j *machosJob) Name() string { return "machos" }

func (j *machosJob) Needs(typ string) bool {
	switch typ {
	case "fs", "sys", "app", "exc":
		return true
	}
	return false
}

// BeginVolume initializes the volume's result. Called by the orchestrator
// before the handler runs for the volume.
func (j *machosJob) BeginVolume(typ string) error {
	label := volumeLabel(typ)
	trackVolumeOnce(&j.volumes, label)
	if j.diffByVolume[label] == nil {
		j.diffByVolume[label] = &mcmd.MachoDiff{Updated: make(map[string]string)}
	}
	return nil
}

// PairHandler returns the per-binary closure, which folds New, Removed and
// Updated entries into the per-volume MachoDiff. Only the path of a new or
// removed binary is reported, so no DiffInfo is generated for it.
func (j *machosJob) PairHandler(typ string) MachoPairHandler {
	diff := j.diffByVolume[volumeLabel(typ)]
	return func(path string, before, after *macho.File) (func(), error) {
		if before == nil {
			return func() { diff.New = append(diff.New, path) }, nil
		}
		if after == nil {
			return func() { diff.Removed = append(diff.Removed, path) }, nil
		}
		updated, err := j.compare(before, after)
		if err != nil || updated == "" {
			return nil, err
		}
		return func() { diff.Updated[path] = updated }, nil
	}
}

// compare returns the rendered diff, or "" if there is nothing to report.
func (j *machosJob) compare(before, after *macho.File) (string, error) {
	oldInfo := mcmd.GenerateDiffInfo(before, j.conf)
	newInfo := mcmd.GenerateDiffInfo(after, j.conf)
	if newInfo.Equivalent(*oldInfo, j.conf) {
		return "", nil
	}
	return mcmd.FormatUpdatedDiff(oldInfo, newInfo, j.conf)
}

// EndVolume sorts the removed paths, which come after all others in the order
// of the scan. The new ones stay in the order of the new side's walk.
func (j *machosJob) EndVolume(typ string) error {
	slices.Sort(j.diffByVolume[volumeLabel(typ)].Removed)
	return nil
}

// AbortVolume discards state for typ after a shared-scan handler failure: an
// incomplete result must not be published.
func (j *machosJob) AbortVolume(typ string) {
	label := volumeLabel(typ)
	delete(j.diffByVolume, label)
	removeVolume(&j.volumes, label)
}

// Finalize assembles the per-volume MachoDiff map on the Diff. On the cache-hit
// path (j.hydrated non-nil) the orchestrator excluded the task from the volume
// walk, so there is no per-volume scan state to fold: publish the hydrated
// result directly.
func (j *machosJob) Finalize() error {
	if j.hydrated != nil {
		j.d.Machos = j.hydrated
		return nil
	}

	out := make(map[string]*mcmd.MachoDiff, len(j.volumes))
	for _, label := range j.volumes {
		if diff := j.diffByVolume[label]; machoDiffHasContent(diff) {
			out[label] = diff
		}
	}
	j.d.Machos = out
	j.diffByVolume = nil
	return nil
}

func machoDiffHasContent(d *mcmd.MachoDiff) bool {
	return d != nil && (len(d.New) > 0 || len(d.Removed) > 0 || len(d.Updated) > 0)
}

// machosCacheVersion is the cache payload / output-semantics version for
// machosJob. The diff cache shipped in v3.1.693, so bump this whenever the
// persisted row layout (per-volume MachoDiff), the InputHash composition, or
// the rendered MachO section semantics change in a way that invalidates rows
// written by a prior ipsw build. A change to the SHARED rendered-body semantics
// belongs on the marker string in hashMachoDiffConfig instead, which orphans
// stale rows for every task that folds it.
const machosCacheVersion = 2

// Version reports the cache payload / output-semantics version. See
// machosCacheVersion.
func (j *machosJob) Version() int { return machosCacheVersion }

// OptionsHash digests every output-affecting input to the MachO diff so a
// rerun with different options cannot silently serve a stale rendered result.
// It folds in the allow-list, the block-list, and every field of the
// mcmd.DiffConfig the task renders with (j.conf). Cosmetic fields that do not
// change diff content are still included because DiffConfig.Markdown,
// DiffConfig.Color, and DiffConfig.DiffTool all change the rendered bytes
// (FormatUpdatedDiff fences/colors and the git diff tool selection).
//
// Folded fields:
//   - AllowList (sorted)
//   - BlockList (sorted)
//   - Markdown
//   - Color
//   - DiffTool
//   - CStrings   (--strs / cstrings section content)
//   - FuncStarts (--starts / func-starts section content)
//   - IgnoreBuildTimestamps (only when enabled; false preserves legacy scope)
//   - IgnoreLoadCommands (only when enabled; false is the legacy/default scope)
//   - PemDB      (signature PEM database path)
//   - SymMap     (signature symbol maps; sorted by map key then address)
//   - Verbose
//
// Known limitation (cross-host cache sharing only): DiffTool is hardcoded to
// "git" by machoDiffConfig, so FormatUpdatedDiff shells out to the host git
// binary (utils.createGitDiffPatch). The git *version* — not just the tool
// name — affects the rendered hunk/context bytes, and it is not folded here.
// This never breaks single-host idempotency or the parity invariant because
// the default cache lives under os.UserCacheDir() and is host-local. It only
// matters if a .db built on host A (git X) is copied to host B (git Y) via
// --cache-dir; host B would then serve host A's bytes. Treat the cache as
// host-bound rather than folding `git --version` into every scope build
// (which would add a subprocess to every run).
func (j *machosJob) OptionsHash() string {
	h := sha256.New()
	_, _ = h.Write([]byte("macho-walk-confines-absolute-symlinks-to-mount-root"))
	_, _ = h.Write([]byte{0})
	hashMachoDiffConfig(h, j.conf)
	return hex.EncodeToString(h.Sum(nil))
}

// hashMachoDiffConfig folds every output-affecting field of a mcmd.DiffConfig
// into h, deterministically (allow/block lists sorted, SymMap key/address
// sorted). It is shared by machosJob and dscJob: both render their MachO/dylib
// diff through a DiffConfig built from the same output-affecting knobs, so their
// OptionsHash must fold the exact same fields. See machosJob.OptionsHash for
// the rationale behind folding the cosmetic Markdown/Color/DiffTool fields
// (they change the rendered bytes) and the known DiffTool git-version
// cross-host limitation.
func hashMachoDiffConfig(h io.Writer, conf *mcmd.DiffConfig) {
	if conf == nil {
		_, _ = h.Write([]byte{0x00}) // stable absent-config marker
		return
	}
	// The cache stores rendered diff bodies, not DiffInfo. Fold fixed renderer
	// semantics here so rows rendered by older local builds do not hydrate into
	// reports after the text format changes. The current marker also covers
	// dropping the per-section/per-function sha256 walls (sections render as
	// name+size only, same-size content edits render as a compact section list,
	// source versions are always rendered as context for reportable binaries,
	// and Version/UUID are inclusion signals only in Verbose mode). Update this
	// string on ANY rendered-body format change: it orphans stale rows for every
	// task that folds hashMachoDiffConfig (machos, dsc, kexts, firmwares).
	_, _ = h.Write([]byte("macho-report-markdown-section-lists+semantic-equivalence+container-provenance-section-hashes+hash-mode-transitions+allow-list-hash-override+ordered-cstrings+sha256-multiset-digests+hash-availability+source-version-context+filtered-segment-loadcmds+section-type-transitions+section-reserved1"))
	_, _ = h.Write([]byte{0})
	writeStringList := func(label string, items []string) {
		_, _ = h.Write([]byte(label))
		_, _ = h.Write([]byte{0})
		sorted := append([]string(nil), items...)
		slices.Sort(sorted)
		for _, s := range sorted {
			_, _ = h.Write([]byte(s))
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte{0xff})
	}
	writeBool := func(label string, v bool) {
		_, _ = h.Write([]byte(label))
		if v {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	writeString := func(label, v string) {
		_, _ = h.Write([]byte(label))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(v))
		_, _ = h.Write([]byte{0})
	}

	writeStringList("AllowList", conf.AllowList)
	writeStringList("BlockList", conf.BlockList)
	writeBool("Markdown", conf.Markdown)
	writeBool("Color", conf.Color)
	writeString("DiffTool", conf.DiffTool)
	writeBool("CStrings", conf.CStrings)
	writeBool("FuncStarts", conf.FuncStarts)
	if conf.IgnoreBuildTimestamps {
		writeBool("IgnoreBuildTimestamps", true)
	}
	if conf.IgnoreLoadCommands {
		writeBool("IgnoreLoadCommands", true)
	}
	writeString("PemDB", conf.PemDB)
	writeSymMaps(h, conf.SymMap)
	writeBool("Verbose", conf.Verbose)
}

// writeSymMaps folds the signature symbol maps into h deterministically:
// outer keys sorted, then each map's addresses sorted, so two runs with the
// same logical map produce the same digest regardless of Go map iteration
// order. machoDiffConfig never sets SymMap today, so this is empty in
// practice; folding it keeps the hash correct if a future build wires it up.
func writeSymMaps(h io.Writer, maps map[string]signature.SymbolMap) {
	_, _ = h.Write([]byte("SymMap"))
	_, _ = h.Write([]byte{0})
	outer := make([]string, 0, len(maps))
	for k := range maps {
		outer = append(outer, k)
	}
	slices.Sort(outer)
	for _, name := range outer {
		_, _ = h.Write([]byte(name))
		_, _ = h.Write([]byte{0})
		sm := maps[name]
		addrs := make([]uint64, 0, len(sm))
		for addr := range sm {
			addrs = append(addrs, addr)
		}
		slices.Sort(addrs)
		for _, addr := range addrs {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], addr)
			_, _ = h.Write(b[:])
			_, _ = h.Write([]byte(sm[addr]))
			_, _ = h.Write([]byte{0})
		}
		_, _ = h.Write([]byte{0xff})
	}
}

// InputHash digests the task-scope inputs: the old and new BuildManifest DMG
// digests for every volume machosJob reads (fs/sys/app/exc). It delegates to
// volumeDMGInputHash, the shared per-volume fingerprint that entsJob also uses,
// because both jobs walk the identical four volumes.
func (j *machosJob) InputHash() string {
	return volumeDMGInputHash(j.d.Old.Info, j.d.New.Info)
}

// machosCacheRowKey is the row key for a volume's cached MachoDiff. The key is
// the volume label so a hydrate can rebuild the per-volume map directly.
func machosCacheRowKey(label string) string { return label }

// Hydrate rebuilds the per-volume MachoDiff result from a cache hit. Each row
// is keyed by volume label and holds a gob-encoded *mcmd.MachoDiff. The
// decoded map is stashed in j.hydrated for Finalize to publish; the volume
// walk is skipped entirely by the orchestrator. Rows of earlier builds have the
// removed paths in random order, so these are sorted as in EndVolume.
func (j *machosJob) Hydrate(scope storage.Scope, store storage.Store) error {
	out := make(map[string]*mcmd.MachoDiff)
	err := store.Iter(scope, func(key string, decode func(v any) error) error {
		var diff mcmd.MachoDiff
		if err := decode(&diff); err != nil {
			return fmt.Errorf("machos: hydrate %s: %w", key, err)
		}
		slices.Sort(diff.Removed)
		out[key] = &diff
		return nil
	})
	if err != nil {
		return err
	}
	j.hydrated = out
	return nil
}

// persistTo writes one row per volume label from the freshly-computed result.
// It runs only after a successful fresh walk + Finalize, so it reads from
// j.d.Machos (the published result) rather than j.diffByVolume, which Finalize
// has already cleared.
func (j *machosJob) persistTo(scope storage.Scope, store storage.Store) error {
	for label, diff := range j.d.Machos {
		if err := store.Put(scope, machosCacheRowKey(label), diff); err != nil {
			return fmt.Errorf("machos: persist %s: %w", label, err)
		}
	}
	return nil
}

// machosRenderer owns the per-task Markdown/HTML/JSON emission for the
// `## MachO` section. The render-time state is the per-volume MachoDiff
// map produced by [machosJob.Finalize]; the renderer is constructed by
// [Diff.Markdown] from d.Machos because the job itself is destroyed
// after Finalize.
type machosRenderer struct {
	volumes map[string]*mcmd.MachoDiff
}

func newMachosRenderer(volumes map[string]*mcmd.MachoDiff) *machosRenderer {
	return &machosRenderer{volumes: volumes}
}

// JSONKey returns the stable JSON key that machos payloads embed under in
// the top-level report DTO.
func (r *machosRenderer) JSONKey() string { return "machos" }

// Empty reports whether the section has no rendered content and the
// orchestrator should skip the heading entirely.
func (r *machosRenderer) Empty() bool { return !hasMachoDiffVolumeContent(r.volumes) }

// Markdown emits the `## MachO` section body, including the section
// heading and the per-volume `### {volume}` sub-headings. Empty volumes
// are skipped. The byte sequence must remain identical to the prior
// inlined body in md.go.
func (r *machosRenderer) Markdown(out *strings.Builder, outputDir string) error {
	if r.Empty() {
		return nil
	}
	out.WriteString("## MachO\n\n")
	for _, vol := range sortedVolumeKeys(r.volumes) {
		diff := r.volumes[vol]
		if !machoDiffHasContent(diff) {
			continue
		}
		fmt.Fprintf(out, "### %s\n\n", vol)
		if err := renderMachoDiff(out, listSection{headingPrefix: "####", subDir: "MACHOS", label: vol, groupDir: vol}, diff, outputDir); err != nil {
			return err
		}
	}
	return nil
}

// machosHTMLTemplate renders the per-volume MachOs body. It must produce
// bytes identical to the slice of diffHTMLPageTemplate it replaces.
const machosHTMLTemplate = `
{{- range . }}
          <h3 id="machos-{{ .Name | slug }}">{{ .Name }}</h3>
          {{- template "machoDiffSection" dict "Prefix" (printf "machos-%s" (.Name | slug)) "Diff" .Diff }}
{{- end }}`

// HTML returns the per-task HTML fragment for the `MachOs` section. The
// fragment Body excludes the section's <h2> heading; renderHTML wraps the
// returned body with the section anchor and heading.
func (r *machosRenderer) HTML() (HTMLFragment, error) {
	volumes := convertMachoVolumeDiff(r.volumes)
	if len(volumes) == 0 {
		return HTMLFragment{Heading: "MachOs"}, nil
	}
	body, err := executeHTMLTaskTemplate("machos-html", machosHTMLTemplate, volumes)
	if err != nil {
		return HTMLFragment{}, err
	}
	return HTMLFragment{Heading: "MachOs", Body: body}, nil
}

// JSON returns the per-task report payload: the per-volume MachoDiff map
// embedded under [machosRenderer.JSONKey] in the top-level report DTO.
// Returns the underlying map as-is so buildReport's omitempty handling
// matches the legacy `Diff.Machos` field encoding (nil/empty maps drop the
// key entirely).
func (r *machosRenderer) JSON() any {
	return r.volumes
}
