package diff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-plist"
	"github.com/blacktop/ipsw/internal/utils"
)

var localizationOwnerExtensions = [...]string{
	".assistantbundle",
	".syncbundle",
	".axuiservice",
	".axbundle",
	".framework",
	".migrator",
	".imservice",
	".appex",
	".bundle",
	".driver",
	".plugin",
	".dext",
	".kext",
	".app",
	".xpc",
	".fs",
}

// parseLocalizations handles OTA and Directory input modes. IPSW mode is
// handled by locsJob via the volume-major orchestrator.
func (d *Diff) parseLocalizations() error {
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
		return fmt.Errorf("diff: parseLocalizations: IPSW mode uses locsJob via the volume-major orchestrator")
	}

	prevByVolume := make(map[string]map[string]string)
	nextByVolume := make(map[string]map[string]string)
	names := unionMountNames(oldMounts, newMounts)
	for _, name := range names {
		prev, next, err := collectLocalizationPair(name,
			volumeTree{root: oldMounts[name].MountPath},
			volumeTree{root: newMounts[name].MountPath},
			d.localizationDevice())
		if err != nil {
			return err
		}
		prevByVolume[name], nextByVolume[name] = prev, next
	}

	out, err := assembleLocalizationDiffByVolume(names, prevByVolume, nextByVolume)
	if err != nil {
		return err
	}
	d.Localizations = out
	return nil
}

// assembleLocalizationDiffByVolume produces the per-volume PlistDiff map
// for localizations. Empty per-volume diffs are omitted. Shared by
// parseLocalizations (OTA/Directory) and locsJob (IPSW).
func assembleLocalizationDiffByVolume(volumes []string, prev, next map[string]map[string]string) (map[string]*PlistDiff, error) {
	out := make(map[string]*PlistDiff)
	for _, vol := range volumes {
		diff, err := diffLocalizationVolume(prev[vol], next[vol])
		if err != nil {
			return nil, err
		}
		if diff != nil {
			out[vol] = diff
		}
	}
	return out, nil
}

// diffLocalizationVolume returns nil if the volume has no differences.
func diffLocalizationVolume(prev, next map[string]string) (*PlistDiff, error) {
	diff := &PlistDiff{
		New:     make(map[string]string),
		Updated: make(map[string]string),
	}
	if err := diffLocalizedResources(diff, prev, next); err != nil {
		return nil, err
	}
	if !plistDiffHasContent(diff) {
		return nil, nil
	}
	return diff, nil
}

func (d *Diff) localizationDevice() string {
	if d.conf == nil || d.conf.Device == "" {
		return ""
	}
	product := strings.ToLower(d.New.Info.ProductType(d.conf.Device))
	family, _, _ := strings.Cut(product, ",")
	family = strings.TrimRight(family, "0123456789")
	switch family {
	case "watch":
		return "applewatch"
	case "macbook", "macbookair", "macbookpro", "imac", "macmini", "macpro":
		return "mac"
	}
	return family
}

// Pair paths while both roots are mounted. Only one decoded table pair needs
// to be resident at a time, even when a volume contains many English variants.
// A resource whose text is the same on both sides is in neither result.
func collectLocalizationPair(label string, before, after volumeTree, device string) (
	map[string]string, map[string]string, error,
) {
	oldPaths, err := localizedResourcePaths(label, before)
	if err != nil {
		return nil, nil, err
	}
	newPaths, err := localizedResourcePaths(label, after)
	if err != nil {
		return nil, nil, err
	}
	texts := localizationTexts{
		prev: make(map[string]string), next: make(map[string]string), device: device,
	}
	for key, path := range oldPaths {
		if newPath, paired := newPaths[key]; paired {
			texts.addPair(key, path, newPath)
		} else {
			readLocalizedVariants(path).selectInto(texts.prev, key, nil, device)
		}
	}
	for key, path := range newPaths {
		if _, paired := oldPaths[key]; !paired {
			readLocalizedVariants(path).selectInto(texts.next, key, nil, device)
		}
	}
	return texts.prev, texts.next, nil
}

// localizationTexts holds the selected text of each resource on both sides.
type localizationTexts struct {
	prev, next map[string]string
	device     string
}

// addPair decodes a resource that both sides have, unless the files are equal.
func (t localizationTexts) addPair(key, oldPath, newPath string) {
	oldData, oldRead := readLocalizedData(oldPath)
	newData, newRead := readLocalizedData(newPath)
	if oldRead && newRead && bytes.Equal(oldData, newData) {
		return
	}
	var old, newer localizedVariants
	if oldRead {
		old = decodeLocalizedVariants(oldPath, oldData)
	}
	if newRead {
		newer = decodeLocalizedVariants(newPath, newData)
	}
	old.selectInto(t.prev, key, newer, t.device)
	newer.selectInto(t.next, key, old, t.device)
	t.dropEqual(key)
}

// dropEqual removes a resource whose selected text is the same on both sides.
func (t localizationTexts) dropEqual(key string) {
	oldText, inOld := t.prev[key]
	newText, inNew := t.next[key]
	if inOld && inNew && oldText == newText {
		delete(t.prev, key)
		delete(t.next, key)
	}
}

// localizedResourcePaths maps the report key of each US English resource in
// tree to its path.
func localizedResourcePaths(label string, tree volumeTree) (map[string]string, error) {
	paths := make(map[string]string)
	err := tree.walk(func(path string) error {
		if isLocalizedResourcePath(path) && isUSEnglishLocalizedResourcePath(path) {
			paths[filepath.ToSlash(filepath.Join(label, relativeToRoot(tree.root, path)))] = path
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan %s localizations: %w", label, err)
	}
	return paths, nil
}

func isLocalizedResourcePath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".loctable", ".strings", ".stringsdict":
		return true
	default:
		return false
	}
}

// The empty key holds a .strings or .stringsdict resource. Table keys
// retain their normalized locale and optional device qualifier until paired.
type localizedVariants map[string]any

func readLocalizedVariants(path string) localizedVariants {
	data, read := readLocalizedData(path)
	if !read {
		return nil
	}
	return decodeLocalizedVariants(path, data)
}

func readLocalizedData(path string) ([]byte, bool) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		log.Debugf("skipping localization resource %s: %v", path, err)
		return nil, false
	}
	return data, true
}

// decodeLocalizedVariants returns nil for data that is not a property list.
func decodeLocalizedVariants(path string, data []byte) localizedVariants {
	var decoded map[string]any
	if _, err := plist.Unmarshal(data, &decoded); err != nil {
		log.Debugf("skipping localization resource %s: %v", path, err)
		return nil
	}
	if !strings.EqualFold(filepath.Ext(path), ".loctable") {
		return localizedVariants{"": decoded}
	}
	variants := make(localizedVariants)
	for _, key := range slices.Sorted(maps.Keys(decoded)) {
		locale := normalizeLocale(key)
		base, _, _ := strings.Cut(locale, "~")
		if base == "en" || strings.HasPrefix(base, "en_") {
			variants[locale] = decoded[key]
		}
	}
	return variants
}

func (v localizedVariants) selectInto(out map[string]string, path string,
	peer localizedVariants, device string,
) {
	if plain, ok := v[""]; ok {
		out[path] = localizedText("", plain)
		return
	}
	locale := v.preferredEnglishLocale(peer, device)
	if locale == "" && peer != nil {
		// Neither side can substitute a different variant for the missing one.
		// Identify the variant in New/Removed, keeping whole-file paths intact.
		locale = v.preferredEnglishLocale(nil, device)
		path += " [" + locale + "]"
	}
	if locale != "" {
		out[path] = localizedText("en", v[locale])
	}
}

func localizedText(prefix string, value any) string {
	var lines []string
	flattenLocalizedValue(prefix, value, &lines)
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func isUSEnglishLocalizedResourcePath(path string) bool {
	locale, ok := lprojLocale(path)
	if !ok {
		return true
	}
	return isUSEnglishLproj(locale)
}

func lprojLocale(path string) (string, bool) {
	for part := range strings.SplitSeq(filepath.ToSlash(path), "/") {
		lower := strings.ToLower(part)
		if strings.HasSuffix(lower, ".lproj") {
			return part[:len(part)-len(".lproj")], true
		}
	}
	return "", false
}

func isUSEnglishLproj(locale string) bool {
	if strings.EqualFold(locale, "base") {
		return true
	}
	return isUSEnglishLocale(locale)
}

func isUSEnglishLocale(locale string) bool {
	switch normalizeLocale(locale) {
	case "en", "en_us":
		return true
	default:
		return false
	}
}

func (v localizedVariants) preferredEnglishLocale(peer localizedVariants, device string) string {
	best, bestRank := "", math.MaxInt
	for _, locale := range slices.Sorted(maps.Keys(v)) {
		if _, shared := peer[locale]; peer != nil && !shared {
			continue
		}
		base, qualifier, _ := strings.Cut(locale, "~")
		if device != "" && qualifier != "" && qualifier != device {
			continue
		}
		if rank := localeRank(base, qualifier == device); rank < bestRank {
			best, bestRank = locale, rank
		}
	}
	return best
}

// Within each device tier prefer US, then generic, then sorted regional English.
func localeRank(base string, exact bool) int {
	offset := 0
	if !exact {
		offset = 3
	}
	switch base {
	case "en_us":
		return offset
	case "en":
		return offset + 1
	}
	return offset + 2
}

func normalizeLocale(locale string) string {
	return strings.ToLower(strings.ReplaceAll(locale, "-", "_"))
}

func flattenLocalizedValue(prefix string, value any, lines *[]string) {
	switch typed := value.(type) {
	case nil:
		appendLocalizedLine(prefix, nil, lines)
	case map[string]any:
		flattenLocalizedMap(prefix, typed, lines)
	case []any:
		flattenLocalizedList(prefix, typed, lines)
	default:
		appendLocalizedLine(prefix, value, lines)
	}
}

func flattenLocalizedMap(prefix string, values map[string]any, lines *[]string) {
	if len(values) == 0 {
		appendLocalizedLine(prefix, map[string]any{}, lines)
		return
	}

	for _, key := range slices.Sorted(maps.Keys(values)) {
		flattenLocalizedValue(joinLocalizedPath(prefix, key), values[key], lines)
	}
}

func flattenLocalizedList(prefix string, values []any, lines *[]string) {
	if len(values) == 0 {
		appendLocalizedLine(prefix, []any{}, lines)
		return
	}

	for idx, value := range values {
		flattenLocalizedValue(fmt.Sprintf("%s[%d]", prefix, idx), value, lines)
	}
}

func joinLocalizedPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func appendLocalizedLine(prefix string, value any, lines *[]string) {
	if prefix == "" {
		prefix = "$"
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		encoded = fmt.Appendf(nil, "%q", fmt.Sprint(value))
	}
	*lines = append(*lines, fmt.Sprintf("%s = %s", prefix, encoded))
}

func localizationDisplayName(path string) string {
	if owner := localizationOwnerName(path); owner != "" {
		return owner
	}

	base := filepath.Base(path)
	ext := filepath.Ext(base)
	if ext != "" {
		base = strings.TrimSuffix(base, ext)
	}
	if base == "" || base == "." {
		return "localization"
	}
	return base
}

func localizationOwnerName(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for idx := len(parts) - 2; idx >= 0; idx-- {
		part := parts[idx]
		if strings.HasSuffix(strings.ToLower(part), ".lproj") {
			continue
		}
		if owner, ok := trimLocalizationOwnerExtension(part); ok {
			return owner
		}
	}
	return ""
}

func trimLocalizationOwnerExtension(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, ext := range localizationOwnerExtensions {
		if strings.HasSuffix(lower, ext) {
			trimmed := name[:len(name)-len(ext)]
			if trimmed == "" {
				break
			}
			return trimmed, true
		}
	}
	return "", false
}

func diffLocalizedResources(out *PlistDiff, oldResources, newResources map[string]string) error {
	prevFiles := sortedLocalizationPaths(oldResources)
	nextFiles := sortedLocalizationPaths(newResources)

	newFiles := utils.Difference(nextFiles, prevFiles)
	out.Removed = utils.Difference(prevFiles, nextFiles)
	slices.Sort(out.Removed)

	newFileSet := make(map[string]struct{}, len(newFiles))
	for _, path := range newFiles {
		newFileSet[path] = struct{}{}
	}

	for _, path := range nextFiles {
		nextContent := newResources[path]
		if _, ok := newFileSet[path]; ok {
			out.New[path] = nextContent
			continue
		}

		prevContent, ok := oldResources[path]
		if !ok || nextContent == prevContent {
			continue
		}

		diff, err := utils.GitDiff(prevContent+"\n", nextContent+"\n", &utils.GitDiffConfig{Color: false, Tool: "git"})
		if err != nil {
			return err
		}
		if diff == "" {
			continue
		}
		out.Updated[path] = "```diff\n" + diff + "\n```\n"
	}

	return nil
}

func sortedLocalizationPaths(resources map[string]string) []string {
	return slices.Sorted(maps.Keys(resources))
}
