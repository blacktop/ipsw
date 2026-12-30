package dyld

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/info"
)

// LocalDscOptions selects the caches ExtractLocal takes out of a local IPSW
// and where it puts them.
type LocalDscOptions struct {
	// Output is the folder the caller chose. Nothing is written outside it.
	Output string
	// Folder is a subfolder of Output, named after the firmware; may be empty.
	Folder string
	PemDB  string
	Arches []string
	// DriverKit takes the DriverKit caches, All every kind of cache. All keeps
	// each file's folders below Folder; otherwise files land there directly.
	DriverKit bool
	All       bool
	// Device selects the SystemOS image by product type or board; empty means
	// the IPSW must contain exactly one.
	Device string
}

// dscImage is a planned DMG that is read in place or from its mount.
type dscImage struct {
	DscExtractionDMG
	open    func() (explore.Image, error) // one more handle
	first   explore.Image                 // the handle the caches were found with
	root    uint64
	release func() error // detaches the mount; nil without one
}

type dscExtractor struct {
	plan  func(*info.Info, LocalDscOptions) ([]DscExtractionDMG, error) // nil: localDscPlan
	pick  dscCandidateSelector                                          // asks the user
	keep  dscCandidateSelector                                          // if set, replaces pick
	mount dscMounter
}

// ExtractLocal extracts dyld_shared_cache(s) from the local IPSW that i
// describes. It reads the disk images in place and mounts only those that are
// in a format that needs it. After an error the returned paths, in order, are
// the files that were finished; no other file was changed.
func ExtractLocal(
	ctx context.Context, i *info.Info, ipsw string, opts LocalDscOptions,
) ([]string, error) {
	x := dscExtractor{pick: promptForDscCandidates, mount: mountLocalDMG}
	return x.extract(ctx, i, ipsw, opts)
}

func (x dscExtractor) extract(
	ctx context.Context, i *info.Info, ipsw string, opts LocalDscOptions,
) (out []string, err error) {
	if !filepath.IsLocal(cmp.Or(opts.Folder, ".")) {
		return nil, fmt.Errorf("output folder %q is not inside %s", opts.Folder, opts.Output)
	}
	i, err = i.ForDevice(opts.Device)
	if err != nil {
		return nil, err
	}
	plan := x.plan
	if plan == nil {
		plan = localDscPlan
	}
	dmgs, err := plan(i, opts)
	if err != nil {
		return nil, err
	}
	archive, err := explore.OpenLocalIPSW(ctx, ipsw, opts.PemDB)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, archive.Close()) }()
	images, err := x.openImages(archive, dmgs)
	defer func() {
		for _, image := range images {
			err = errors.Join(err, image.close())
		}
	}()
	if err != nil {
		return nil, err
	}
	return x.extractFrom(ctx, i, images, opts)
}

func (x dscExtractor) extractFrom(
	ctx context.Context, i *info.Info, images []*dscImage, opts LocalDscOptions,
) ([]string, error) {
	candidates, err := x.selectDscs(ctx, i, images, opts)
	if err != nil || candidates == nil {
		return nil, err
	}
	files, err := planDscFiles(withoutDanglingLinks(candidates), opts, runtime.GOOS)
	if err != nil {
		return nil, err
	}
	return publishDscFiles(ctx, files, opts.Output)
}

// localDscPlan plans every DMG that can hold the requested caches.
func localDscPlan(i *info.Info, opts LocalDscOptions) ([]DscExtractionDMG, error) {
	steps, err := DscExtractionPlan(i, opts.Arches, opts.DriverKit)
	if err != nil {
		return nil, err
	}
	return locateDscDMGs(i, opts, steps)
}

// systemDscPlan plans the SystemOS image alone.
func systemDscPlan(i *info.Info, opts LocalDscOptions) ([]DscExtractionDMG, error) {
	return locateDscDMGs(i, opts, []DscExtractionStep{{Kind: SystemOSDscDMG}})
}

// locateDscDMGs returns the planned DMGs with their paths in the IPSW.
func locateDscDMGs(
	i *info.Info, opts LocalDscOptions, steps []DscExtractionStep,
) ([]DscExtractionDMG, error) {
	kinds := make([]string, 0, len(steps))
	dmgs := make([]DscExtractionDMG, 0, len(steps))
	for _, step := range steps {
		name, err := DscDMGPath(i, step.Kind)
		if err != nil {
			return nil, err
		}
		kinds = append(kinds, string(step.Kind))
		dmgs = append(dmgs, DscExtractionDMG{
			Path: name, Kind: step.Kind, Arches: step.Arches, AllowEmpty: step.AllowEmpty,
		})
	}
	preparing := "Preparing caches"
	if opts.Device != "" {
		preparing += " for " + opts.Device
	}
	utils.Indent(log.Info, 2)(preparing + ": " + strings.Join(kinds, " + "))
	return dmgs, nil
}

// selectDscs returns nil without an error when the picker was interrupted.
func (x dscExtractor) selectDscs(
	ctx context.Context, i *info.Info, images []*dscImage, opts LocalDscOptions,
) ([]dscCandidate, error) {
	dmgs := make([]DscExtractionDMG, 0, len(images))
	for _, image := range images {
		dmgs = append(dmgs, image.DscExtractionDMG)
	}
	find := func(n int) ([]dscCandidate, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return findInImage(images[n], opts)
	}
	candidates, err := gatherDscCandidates(i, dmgs, opts.DriverKit, opts.All, find)
	if err := cmp.Or(ctx.Err(), x.describeMiss(err)); err != nil {
		return nil, err
	}
	switch {
	case x.keep != nil:
		candidates, err = x.keep(candidates)
	case isMacOS(i) && len(opts.Arches) == 0:
		candidates, err = x.pick(candidates)
	}
	return candidates, cmp.Or(ctx.Err(), err)
}

// openImages opens every planned image, so that one which cannot be opened is
// known before any of them is used. On error it returns those it opened.
func (x dscExtractor) openImages(
	archive *explore.LocalIPSW, dmgs []DscExtractionDMG,
) ([]*dscImage, error) {
	images := make([]*dscImage, 0, len(dmgs))
	for _, dmg := range dmgs {
		utils.Indent(log.Info, 2)(fmt.Sprintf("Reading %s image %s", dmg.Kind, dmg.Path))
		source, err := archive.Image(dmg.Path)
		if err != nil {
			return images, err
		}
		image, err := x.openImage(source, dmg)
		if err != nil {
			return images, err
		}
		images = append(images, image)
	}
	return images, nil
}

// openImage is the only place that turns to a mount: once an image is open, no
// failure is answered with another way to read it.
func (x dscExtractor) openImage(
	source *explore.LocalImage, dmg DscExtractionDMG,
) (*dscImage, error) {
	first, root, mounted, err := source.OpenShared(dscImageOptions, x.mounter(dmg))
	if err != nil {
		return nil, err
	}
	if mounted != nil {
		return mountedImage(dmg, mounted)
	}
	open := func() (explore.Image, error) {
		image, _, err := source.Open(dscImageOptions)
		return image, err
	}
	return &dscImage{DscExtractionDMG: dmg, open: open, first: first, root: root}, nil
}

func (m *dscImage) close() error {
	if m.first == nil {
		return nil
	}
	err := m.first.Close()
	m.first = nil
	if m.release != nil {
		err = errors.Join(err, m.release())
	}
	return err
}

// dscFolders are the folders the cache patterns can match in, from the root of
// an image. The search stays on the way to them and below them.
var dscFolders = func() []string {
	var folders []string
	for _, prefix := range []string{"/", "/System/DriverKit/", "/System/x86Support/"} {
		folders = append(folders, prefix+MacOSCacheFolder, prefix+IPhoneCacheFolder)
	}
	return folders
}()

func mayHoldDsc(folder string) bool {
	folder += "/"
	return slices.ContainsFunc(dscFolders, func(known string) bool {
		return strings.HasPrefix(known, folder) || strings.HasPrefix(folder, known)
	})
}

type dscSearch struct {
	image   *dscImage
	pattern *regexp.Regexp
	flat    bool
	found   []dscCandidate
}

// findInImage lists the caches in lexical path order, as a walk of the mounted
// image does.
func findInImage(image *dscImage, opts LocalDscOptions) ([]dscCandidate, error) {
	s := dscSearch{
		image:   image,
		pattern: regexp.MustCompile("^/" + dscPathRegex(opts.DriverKit, opts.All)),
		flat:    !opts.All,
	}
	if err := s.walk("", []uint64{image.root}); err != nil {
		return nil, fmt.Errorf("failed to search disk image %s: %w", image.Path, err)
	}
	return s.found, nil
}

// walk visits the folder whose ids from the root down are in trail.
func (s *dscSearch) walk(folder string, trail []uint64) error {
	entries, err := s.image.first.ReadDir(trail[len(trail)-1])
	if err != nil {
		return fmt.Errorf("failed to list %s/: %w", folder, err)
	}
	slices.SortFunc(entries, func(a, b explore.ImageEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	for _, entry := range entries {
		if err := s.visit(folder, entry, trail); err != nil {
			return err
		}
	}
	return nil
}

func (s *dscSearch) visit(folder string, entry explore.ImageEntry, trail []uint64) error {
	if strings.Contains(entry.Name, "/") || checkHostName(entry.Name, "") != nil {
		return fmt.Errorf("invalid entry %q in %s/", entry.Name, folder)
	}
	name := folder + "/" + entry.Name
	if entry.Kind != explore.Folder {
		return s.match(entry, name)
	}
	if !mayHoldDsc(name) {
		return nil
	}
	if slices.Contains(trail, entry.ID) {
		return fmt.Errorf("folder %s contains itself", name)
	}
	return s.walk(name, append(slices.Clip(trail), entry.ID))
}

func (s *dscSearch) match(entry explore.ImageEntry, name string) error {
	if !s.pattern.MatchString(name) {
		return nil
	}
	candidate := dscCandidate{path: name, image: s.image, id: entry.ID}
	if entry.Kind == explore.Link {
		target, err := s.image.first.Readlink(entry.ID)
		if err != nil {
			return fmt.Errorf("failed to read link %s: %w", name, err)
		}
		if !s.keepsLink(name, target) {
			log.Warnf("skipping %s: it links to %s, which is not extracted beside it", name, target)
			return nil
		}
		candidate.link = target
		s.found = append(s.found, candidate)
		return nil
	}
	stat, err := s.image.first.Stat(entry.ID)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", name, err)
	}
	if !stat.Mode.IsRegular() {
		return nil
	}
	candidate.mode = stat.Mode.Perm()
	s.found = append(s.found, candidate)
	return nil
}

// keepsLink reports whether a cache that is a link can be published as one. It
// must lead to another matching file by a relative path that means the same in
// the output, so that it never points at anything else on this computer.
func (s *dscSearch) keepsLink(name, target string) bool {
	if target == "" || path.IsAbs(target) || strings.ContainsAny(target, "\\\x00") {
		return false
	}
	if s.flat {
		return target != "." && target != ".." && !strings.Contains(target, "/") &&
			s.pattern.MatchString(path.Dir(name)+"/"+target)
	}
	// Without the leading slash, a target above the root keeps its "..".
	return s.pattern.MatchString("/" + path.Join(path.Dir(name)[1:], target))
}

// dscPlace identifies a file of an image.
type dscPlace struct {
	image *dscImage
	path  string
}

// target is where the link leads.
func (c dscCandidate) target() dscPlace {
	return dscPlace{c.image, path.Join(path.Dir(c.path), c.link)}
}

// withoutDanglingLinks drops the links that do not end at a selected file: the
// architectures or the picker can leave it out, and an image can lack it.
func withoutDanglingLinks(candidates []dscCandidate) []dscCandidate {
	selected := make(map[dscPlace]dscCandidate, len(candidates))
	for _, c := range candidates {
		selected[dscPlace{c.image, c.path}] = c
	}
	endsAtFile := func(c dscCandidate) bool {
		for range len(selected) { // links in a circle never end
			if c.link == "" {
				return true
			}
			next, ok := selected[c.target()]
			if !ok {
				return false
			}
			c = next
		}
		return false
	}
	return slices.DeleteFunc(candidates, func(c dscCandidate) bool {
		if endsAtFile(c) {
			return false
		}
		log.Warnf("skipping %s: it links to %s, which is not extracted with it", c.label(), c.link)
		return true
	})
}
