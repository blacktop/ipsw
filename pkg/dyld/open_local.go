package dyld

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/info"
)

// OpenLocalOptions selects the caches OpenLocal opens. Without UUIDs and All it
// is the main system cache.
type OpenLocalOptions struct {
	PemDB string
	// Device selects the SystemOS image by product type or board; empty means
	// the IPSW must contain exactly one.
	Device string
	// UUIDs selects the caches with one of these UUIDs. It overrides All.
	UUIDs []types.UUID
	// All selects every cache of the image, those of DriverKit included.
	All bool
}

// OpenLocal opens dyld_shared_cache(s) from the SystemOS image of the local IPSW
// that i describes. It copies only the selected caches to a temporary folder,
// which is gone before it returns unless the system keeps open files, as Windows
// does. The caller must call release, which closes the caches and removes what is
// left. It fails with ErrNoDscFound when the image has no such cache.
func OpenLocal(
	ctx context.Context, i *info.Info, ipsw string, opts OpenLocalOptions,
) (files []*File, release func() error, err error) {
	x := dscExtractor{plan: systemDscPlan, keep: opts.keep, mount: mountLocalDMG}
	return x.openLocal(ctx, i, ipsw, opts)
}

func (x dscExtractor) openLocal(
	ctx context.Context, i *info.Info, ipsw string, opts OpenLocalOptions,
) (files []*File, release func() error, err error) {
	dir, err := os.MkdirTemp("", "ipsw-dsc-")
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create temporary directory: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(dir))
		}
	}()
	paths, err := x.extract(ctx, i, ipsw, LocalDscOptions{
		Output: dir, PemDB: opts.PemDB, Device: opts.Device,
		// Without it the search leaves out the caches of DriverKit and x86Support.
		All: opts.All || len(opts.UUIDs) > 0,
	})
	if err != nil {
		return nil, nil, err
	}
	caches, err := openMainCaches(ctx, paths, Open)
	if err != nil {
		return nil, nil, err
	}
	if runtime.GOOS != "windows" { // the mappings outlive the names of the files
		if err := os.RemoveAll(dir); err != nil { // a network folder keeps mapped files
			log.WithError(err).Debug("leaving the copied caches until they are released")
		}
	}
	return caches, func() error {
		return errors.Join(closeCaches(caches), os.RemoveAll(dir))
	}, nil
}

// openMainCaches opens the main file of each cache in paths; open finds the
// other files beside it. On error it closes those it opened.
func openMainCaches(
	ctx context.Context, paths []string, open func(string) (*File, error),
) ([]*File, error) {
	var files []*File
	for _, name := range paths {
		if filepath.Ext(name) != "" {
			continue
		}
		err := ctx.Err()
		if err != nil {
			return nil, errors.Join(err, closeCaches(files))
		}
		f, err := open(name)
		if err != nil {
			err = fmt.Errorf("failed to open %s: %w", filepath.Base(name), err)
			return nil, errors.Join(err, closeCaches(files))
		}
		files = append(files, f)
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, closeCaches(files))
	}
	return files, nil
}

func closeCaches(files []*File) error {
	var err error
	for _, f := range files {
		err = errors.Join(err, f.Close())
	}
	return err
}

// describeMiss adds what keep looks for to the error of an image without caches.
func (x dscExtractor) describeMiss(err error) error {
	if x.keep == nil || !errors.Is(err, ErrNoDscFound) {
		return err
	}
	if _, miss := x.keep(nil); miss != nil {
		return fmt.Errorf("%w: %w", err, miss)
	}
	return err
}

// keep drops the files of the caches that are not selected.
func (o OpenLocalOptions) keep(candidates []dscCandidate) ([]dscCandidate, error) {
	var mains []dscCandidate
	for _, c := range candidates {
		if c.link == "" && path.Ext(c.path) == "" {
			mains = append(mains, c)
		}
	}
	var err error
	switch {
	case len(o.UUIDs) > 0:
		mains, err = mainsWithUUIDs(mains, o.UUIDs)
	case !o.All:
		mains = systemMain(mains)
	}
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(candidates, func(c dscCandidate) bool {
		return !slices.ContainsFunc(mains, func(main dscCandidate) bool {
			return dscFamily(c.path) == main.path
		})
	}), nil
}

// dscFamily is the path of the main file of the cache that name belongs to.
func dscFamily(name string) string {
	folder, base := path.Split(name)
	base, _, _ = strings.Cut(base, ".")
	return folder + base
}

// systemMain returns the generic one of the system caches alone.
func systemMain(mains []dscCandidate) []dscCandidate {
	var paths []string
	for _, main := range mains {
		paths = append(paths, main.path)
	}
	chosen := PreferGenericDSC(paths)
	return slices.DeleteFunc(mains, func(main dscCandidate) bool { return main.path != chosen })
}

// mainsWithUUIDs reads only the headers, from the image.
func mainsWithUUIDs(mains []dscCandidate, wanted []types.UUID) ([]dscCandidate, error) {
	var kept []dscCandidate
	var found []types.UUID
	for _, main := range mains {
		uuid, err := main.uuid()
		if err != nil {
			return nil, fmt.Errorf("failed to read the UUID of %s: %w", main.label(), err)
		}
		found = append(found, uuid)
		if slices.Contains(wanted, uuid) {
			kept = append(kept, main)
		}
	}
	missing := slices.DeleteFunc(slices.Clone(wanted), func(uuid types.UUID) bool {
		return slices.Contains(found, uuid)
	})
	if len(kept) == 0 {
		return nil, fmt.Errorf("%w with UUID %v: the IPSW has %v", ErrNoDscFound, missing, found)
	}
	if len(missing) > 0 {
		log.Warnf("no dyld_shared_cache with UUID %v: the IPSW has %v", missing, found)
	}
	return kept, nil
}

func (c dscCandidate) uuid() (types.UUID, error) {
	r, _, err := c.image.first.Open(c.id)
	if err != nil {
		return types.UUID{}, err
	}
	return getUUID(r)
}

// PreferGenericDSC picks dyld_shared_cache_arm64e (then arm64) over ISA
// variants such as arm64e_x1 when there are several caches; otherwise the first
// one. It returns "" when dscs is empty.
func PreferGenericDSC(dscs []string) string {
	for _, name := range []string{"dyld_shared_cache_arm64e", "dyld_shared_cache_arm64"} {
		for _, p := range dscs {
			if filepath.Base(p) == name {
				return p
			}
		}
	}
	if len(dscs) == 0 {
		return ""
	}
	return dscs[0]
}
