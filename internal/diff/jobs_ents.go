package diff

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	cstypes "github.com/blacktop/go-macho/pkg/codesign/types"
	ents "github.com/blacktop/ipsw/internal/codesign/entitlements"
	"github.com/blacktop/ipsw/internal/commands/ent"
	"github.com/blacktop/ipsw/internal/diff/storage"
	"github.com/blacktop/ipsw/internal/search"
)

// entsJob diffs entitlement databases per IPSW OS volume. It participates
// in the shared per-volume Mach-O scan via [MachoPairTask] so the
// code-signature blob extraction piggybacks on the same scan that feeds
// machosJob — one filesystem traversal, one Mach-O open per binary.
//
// Per-volume entitlement maps are partitioned by side. EndVolume renders them
// with [renderEntitlementsDiff] and releases them; Finalize publishes the
// renderings as d.Ents.
type entsJob struct {
	d *Diff

	volumes      []string
	prevByVolume map[string]map[string]string
	nextByVolume map[string]map[string]string
	rendered     map[string]string // by volume label
	renderErr    error             // the first one, which Finalize returns

	// hydrated holds the per-volume rendered entitlement-diff strings loaded
	// from a cache hit (key=volume label, value=rendered diff). Non-nil only on
	// the hydrate path; Finalize publishes it directly to j.d.Ents in place of
	// j.rendered. The orchestrator excludes a hydrated task from the volume
	// walk, so the per-side buckets stay empty.
	hydrated map[string]string
}

var (
	_ CacheableTask = (*entsJob)(nil)
	_ MachoPairTask = (*entsJob)(nil)
)

func newEntitlementsJob(d *Diff) *entsJob {
	return &entsJob{
		d:            d,
		prevByVolume: make(map[string]map[string]string),
		nextByVolume: make(map[string]map[string]string),
		rendered:     make(map[string]string),
	}
}

func (j *entsJob) Name() string { return "entitlements" }

func (j *entsJob) MachoSelector() search.MachoSliceSelector { return ent.PreferredSlice }

func (j *entsJob) Needs(typ string) bool {
	switch typ {
	case "fs", "sys", "app", "exc":
		return true
	}
	return false
}

// BeginVolume initializes the per-volume entitlement buckets so the
// pair handler can write into stable map references.
func (j *entsJob) BeginVolume(typ string) error {
	label := volumeLabel(typ)
	trackVolumeOnce(&j.volumes, label)
	if j.prevByVolume[label] == nil {
		j.prevByVolume[label] = make(map[string]string)
	}
	if j.nextByVolume[label] == nil {
		j.nextByVolume[label] = make(map[string]string)
	}
	return nil
}

// PairHandler returns the per-binary closure. It inlines the per-binary
// code-signature blob extraction from ent.GetDatabase: plain entitlements with
// DER fallback, plus launch constraints (self/parent/responsible) when present.
// A binary whose entitlements are the same on both sides is in neither bucket:
// the rendered diff has only differences.
func (j *entsJob) PairHandler(typ string) MachoPairHandler {
	label := volumeLabel(typ)
	prev, next := j.prevByVolume[label], j.nextByVolume[label]
	return func(path string, before, after *macho.File) (func(), error) {
		// The commit may wait for its turn, so it must not hold on to the files.
		inOld, inNew := before != nil, after != nil
		var oldEnts, newEnts string
		if inOld {
			oldEnts = extractMachoEntitlements(path, before)
		}
		if inNew {
			newEnts = extractMachoEntitlements(path, after)
		}
		if inOld && inNew && oldEnts == newEnts {
			return func() {}, nil
		}
		return func() {
			if inOld {
				prev[path] = oldEnts
			}
			if inNew {
				next[path] = newEnts
			}
		}, nil
	}
}

// EndVolume renders the volume's diff and releases its buckets. A rendering
// error is kept for Finalize, so that it does not end the shared scan.
func (j *entsJob) EndVolume(typ string) error {
	j.renderVolume(volumeLabel(typ))
	return nil
}

// renderVolume does nothing for a volume without buckets.
func (j *entsJob) renderVolume(label string) {
	prev, scanned := j.prevByVolume[label]
	if !scanned {
		return
	}
	next := j.nextByVolume[label]
	delete(j.prevByVolume, label)
	delete(j.nextByVolume, label)
	rendered, err := renderEntitlementsDiff(prev, next)
	if err != nil {
		j.renderErr = cmp.Or(j.renderErr, err)
		return
	}
	if entitlementsDiffHasContent(rendered) {
		j.rendered[label] = rendered
	}
}

// AbortVolume discards any partial entitlement buckets for typ after a
// shared-walk failure. Entitlement extraction normally cannot fail per binary,
// but keeping this hook makes the task safe if future handlers add errors.
func (j *entsJob) AbortVolume(typ string) {
	label := volumeLabel(typ)
	delete(j.prevByVolume, label)
	delete(j.nextByVolume, label)
	delete(j.rendered, label)
	removeVolume(&j.volumes, label)
}

// Finalize publishes the rendered diff of each volume on the Diff. On the
// cache-hit path (j.hydrated non-nil) the orchestrator excluded the task from
// the volume walk, so it publishes the hydrated result instead.
func (j *entsJob) Finalize() error {
	if j.hydrated != nil {
		j.d.Ents = j.hydrated
		return nil
	}
	for _, label := range j.volumes {
		j.renderVolume(label)
	}
	if j.renderErr != nil {
		return j.renderErr
	}
	j.d.Ents = j.rendered
	return nil
}

// extractMachoEntitlements returns the entitlements payload for one
// Mach-O binary, mirroring the per-file extraction in ent.GetDatabase:
// plain XML entitlements with DER fallback, optionally followed by
// launch-constraint sections (self/parent/responsible) when present.
// path is only used for diagnostic logging on the DER fallback.
func extractMachoEntitlements(path string, m *macho.File) string {
	cs := m.CodeSignature()
	if cs == nil {
		return ""
	}
	var out strings.Builder
	switch {
	case len(cs.Entitlements) > 0:
		out.WriteString(cs.Entitlements)
	case len(cs.EntitlementsDER) > 0:
		if decoded, err := ents.DerDecode(cs.EntitlementsDER); err == nil {
			out.WriteString(decoded)
			log.Warnf("using DER entitlements for %s", path)
		}
	}
	appendLaunchConstraint(&out, "Self", cs.LaunchConstraintsSelf)
	appendLaunchConstraint(&out, "Parent", cs.LaunchConstraintsParent)
	appendLaunchConstraint(&out, "Responsible", cs.LaunchConstraintsResponsible)
	return out.String()
}

// entsCacheVersion is the cache payload / output-semantics version for
// entsJob. Bump it whenever the persisted row layout (per-volume rendered
// entitlement-diff string), the entitlement extraction (XML / DER fallback /
// launch constraints), or the rendered Entitlements section semantics change in
// a way that invalidates rows written by a prior ipsw build.
const entsCacheVersion = 2

// Version reports the cache payload / output-semantics version. See
// entsCacheVersion.
func (j *entsJob) Version() int { return entsCacheVersion }

// OptionsHash digests every output-affecting option for entsJob. The job has
// no output-affecting flags: it always extracts plain XML entitlements with a
// DER fallback plus the self/parent/responsible launch constraints, and renders
// them with the fixed renderEntitlementsDiff path. There are no allow/block
// lists, no verbosity, and no diff-tool selection. The tag also names the mount
// symlink policy because that changes the scanned Mach-O set without changing
// the IPSW volume digests.
func (j *entsJob) OptionsHash() string {
	return constOptionsHash("entitlements-options-v-mount-root-symlinks", entsCacheVersion)
}

// InputHash digests the task-scope inputs: the old and new BuildManifest DMG
// digests for every volume entsJob reads (fs/sys/app/exc). It delegates to
// volumeDMGInputHash, the shared per-volume fingerprint that machosJob also
// uses, because both jobs walk the identical four volumes.
func (j *entsJob) InputHash() string {
	return volumeDMGInputHash(j.d.Old.Info, j.d.New.Info)
}

// entsCacheRowKey is the row key for a volume's cached entitlement-diff string.
// The key is the volume label so a hydrate can rebuild the per-volume map
// directly.
func entsCacheRowKey(label string) string { return label }

// Hydrate rebuilds the per-volume rendered entitlement-diff result from a cache
// hit. Each row is keyed by volume label and holds a gob-encoded string. The
// decoded map is stashed in j.hydrated for Finalize to publish; the volume walk
// is skipped entirely by the orchestrator.
func (j *entsJob) Hydrate(scope storage.Scope, store storage.Store) error {
	out := make(map[string]string)
	err := store.Iter(scope, func(key string, decode func(v any) error) error {
		var rendered string
		if err := decode(&rendered); err != nil {
			return fmt.Errorf("entitlements: hydrate %s: %w", key, err)
		}
		out[key] = rendered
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
// j.d.Ents (the published result); the per-side buckets are already released.
func (j *entsJob) persistTo(scope storage.Scope, store storage.Store) error {
	for label, rendered := range j.d.Ents {
		if err := store.Put(scope, entsCacheRowKey(label), rendered); err != nil {
			return fmt.Errorf("entitlements: persist %s: %w", label, err)
		}
	}
	return nil
}

// entsRenderer owns the per-task Markdown/HTML/JSON emission for the
// `### 🔑 Entitlements` section. Render-time state is the per-volume
// rendered-diff map produced by [entsJob.Finalize].
type entsRenderer struct {
	volumes map[string]string
}

func newEntsRenderer(volumes map[string]string) *entsRenderer {
	return &entsRenderer{volumes: volumes}
}

// JSONKey returns the stable JSON key that entitlements payloads embed
// under in the top-level report DTO.
func (r *entsRenderer) JSONKey() string { return "ents" }

// Empty reports whether the section has no rendered content.
func (r *entsRenderer) Empty() bool { return !hasEntitlementsContent(r.volumes) }

// Markdown emits the `### 🔑 Entitlements` README stub and writes the
// Entitlements.md side-effect file containing the per-volume rendered
// diffs. The byte sequence must remain identical to the prior inlined
// body in md.go.
func (r *entsRenderer) Markdown(out *strings.Builder, outputDir string) error {
	if r.Empty() {
		return nil
	}
	out.WriteString("### 🔑 Entitlements\n\n")
	fname := filepath.Join(outputDir, "Entitlements.md")
	log.Debugf("Creating diff Entitlements Markdown: %s", fname)
	f, err := os.Create(fname)
	if err != nil {
		return fmt.Errorf("failed to create diff Entitlements Markdown: %w", err)
	}
	fmt.Fprintf(f, "## 🔑 Entitlements\n\n")
	for _, vol := range sortedVolumeKeys(r.volumes) {
		rendered := r.volumes[vol]
		if !entitlementsDiffHasContent(rendered) {
			continue
		}
		fmt.Fprintf(f, "### %s\n\n%s\n\n", vol, rendered)
	}
	f.Close()
	fmt.Fprintf(out, "- [%s](%s)\n\n", "Entitlements DIFF", "Entitlements.md")
	return nil
}

// entsHTMLTemplate renders the per-volume Entitlements body. It must
// produce bytes identical to the slice of diffHTMLPageTemplate it replaces.
const entsHTMLTemplate = `
{{- range . }}
          <h3 id="entitlements-{{ .Name | slug }}">{{ .Name }}</h3>
          <details>
            <summary>View Entitlements</summary>
            {{ .Content }}
          </details>
{{- end }}`

// HTML returns the per-task HTML fragment for the `Entitlements` section.
// The fragment Body excludes the section's <h2> heading.
func (r *entsRenderer) HTML() (HTMLFragment, error) {
	volumes := convertEntitlementsDiff(r.volumes)
	if len(volumes) == 0 {
		return HTMLFragment{Heading: "Entitlements"}, nil
	}
	body, err := executeHTMLTaskTemplate("entitlements-html", entsHTMLTemplate, volumes)
	if err != nil {
		return HTMLFragment{}, err
	}
	return HTMLFragment{Heading: "Entitlements", Body: body}, nil
}

// JSON returns the per-task report payload: the per-volume rendered
// entitlements-diff map embedded under [entsRenderer.JSONKey] in the
// top-level report DTO. Returns the underlying map as-is so buildReport's
// omitempty handling matches the legacy `Diff.Ents` field encoding.
func (r *entsRenderer) JSON() any {
	return r.volumes
}

// appendLaunchConstraint renders one optional launch-constraint blob with
// the same formatting used by ent.GetDatabase: an HTML comment header and
// a 2-space-indented JSON object, prefixed with a blank line when the
// builder already contains content.
func appendLaunchConstraint(out *strings.Builder, label string, blob []byte) {
	if len(blob) == 0 {
		return
	}
	lc, err := cstypes.ParseLaunchContraints(blob)
	if err != nil {
		return
	}
	if out.Len() > 0 {
		out.WriteString("\n")
	}
	out.WriteString("<!-- Launch Constraints (")
	out.WriteString(label)
	out.WriteString(") -->\n")
	data, err := json.MarshalIndent(lc, "", "  ")
	if err == nil {
		out.Write(data)
	}
	out.WriteString("\n")
}
