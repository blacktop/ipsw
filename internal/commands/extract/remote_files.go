package extract

import (
	"archive/zip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/types"
	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/download"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/info"
)

type dmgSearch struct {
	config  *Config
	archive *zip.Reader
	local   *io.SectionReader
	dest    string
	pattern *regexp.Regexp
}

func (s dmgSearch) all(i *info.Info) ([]string, error) {
	var artifacts []string
	for _, image := range []struct {
		label  string
		member func() (string, error)
	}{
		{"AppOS", i.GetAppOsDmg},
		{"SystemOS", i.GetSystemOsDmg},
		{"filesystem", i.GetFileSystemOsDmg},
		{"ExclaveOS", i.GetExclaveOSDmg},
	} {
		name, err := image.member()
		if err != nil {
			continue
		}
		out, err := s.extract(name)
		artifacts = append(artifacts, out...)
		if err != nil {
			return artifacts, fmt.Errorf("failed to extract files from %s %s: %w", image.label, name, err)
		}
	}
	return artifacts, nil
}

// fallback searches a mounted copy of the image after err kept it from being
// read in place. Explicit ranged requests must never download or mount the
// whole image.
func (s dmgSearch) fallback(name string, err error) ([]string, error) {
	c := s.config
	if c.Ranged {
		return nil, err
	}
	log.WithError(err).Debugf("Cannot read %s in place, trying a mount", name)
	if s.local == nil {
		return extractRemoteDMG(c, s.archive, name, s.dest, c.PemDB, s.pattern)
	}
	opts := dmgExtractOptions{pattern: s.pattern, pemDB: c.PemDB, keys: c.wikiKeys}
	return extractFromDMG(c.IPSW, name, s.dest, opts)
}

func storedMember(zr *zip.Reader, name string) (*zip.File, error) {
	members := matchingZipFileName(zr.File, name)
	if len(members) != 1 {
		return nil, fmt.Errorf("expected exactly one ZIP member %s, found %d", name, len(members))
	}
	member := members[0]
	if member.Method != zip.Store {
		return nil, fmt.Errorf("--ranged cannot read %s: it is compressed inside the IPSW; "+
			"run without --ranged or --ranged-dmg to download it "+
			"(add --lookup for an older, encrypted image)", name)
	}
	if member.CompressedSize64 != member.UncompressedSize64 {
		return nil, fmt.Errorf("ZIP member %s is stored uncompressed but lists %d stored "+
			"and %d uncompressed bytes", name, member.CompressedSize64, member.UncompressedSize64)
	}
	return member, nil
}

type sizedReader interface {
	io.ReaderAt
	Size() int64
}

func imageSection(source sizedReader, member *zip.File) (*io.SectionReader, error) {
	offset, err := member.DataOffset()
	if err != nil {
		return nil, err
	}
	if offset < 0 || offset > source.Size() || member.CompressedSize64 > uint64(source.Size()-offset) {
		return nil, fmt.Errorf("ZIP member outside archive")
	}
	return io.NewSectionReader(source, offset, int64(member.UncompressedSize64)), nil
}

func (s dmgSearch) extract(name string) ([]string, error) {
	member, err := storedMember(s.archive, name)
	if err != nil {
		return s.fallback(name, err)
	}
	var archive sizedReader = s.local
	if s.local == nil {
		c := s.config
		client := &download.RemoteConfig{Client: c.remoteHTTPClient()}
		remote, err := download.NewRangeReader(c.URL, client)
		if err != nil {
			return s.fallback(name, err)
		}
		defer func() {
			requests, bytes := remote.Stats()
			log.Infof("Ranged %s: %d requests, %d bytes downloaded (IPSW: %d bytes)",
				name, requests, bytes, remote.Size())
		}()
		archive = remote
	}
	source, err := imageSection(archive, member)
	if err != nil {
		return s.fallback(name, err)
	}
	image, root, err := s.open(name, source)
	if err != nil {
		return s.fallback(name, err)
	}
	out, err := s.copyFiles(image, root)
	err = errors.Join(err, image.Close())
	if s.mountable() && isSourceError(err) {
		return s.fallback(name, err)
	}
	return out, err
}

// mountable reports whether an image that turns out to be unreadable during
// the search may still be mounted.
func (s dmgSearch) mountable() bool {
	return !s.config.Ranged && explore.RegisteredImageReader() == nil
}

// sourceError is a failure to read the image, as opposed to one to write the
// output, which a mount would not avoid.
type sourceError struct{ error }

func (e sourceError) Unwrap() error { return e.error }

func fromSource(err error) error {
	if err == nil {
		return nil
	}
	return sourceError{err}
}

func isSourceError(err error) bool {
	_, ok := errors.AsType[sourceError](err)
	return ok
}

// sourceReader marks the errors of its reads, one of which is an end that comes
// before all of left was read.
type sourceReader struct {
	io.Reader
	left int64
}

func (r *sourceReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.left -= int64(n)
	if err == io.EOF {
		if r.left <= 0 {
			return n, err
		}
		err = io.ErrUnexpectedEOF
	}
	return n, fromSource(err)
}

func (s dmgSearch) open(name string, source *io.SectionReader) (explore.Image, uint64, error) {
	key, err := imageKey(s.config, source)
	if err != nil {
		return nil, 0, err
	}
	if reader := explore.RegisteredImageReader(); reader != nil {
		image, root, err := reader.OpenImage(source, source.Size(), key)
		if err == nil || !s.config.Ranged {
			return image, root, err
		}
	}
	image, err := openRangedImage(source, key, name)
	return image, types.ROOT_DIR_INO_NUM, err
}

func imageKey(c *Config, source *io.SectionReader) ([]byte, error) {
	var magic [4]byte
	if _, err := source.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}
	if string(magic[:]) != aea.Magic {
		return nil, nil
	}
	var key []byte
	var err error
	if c.AEAKey != "" {
		key, err = base64.StdEncoding.DecodeString(strings.TrimPrefix(c.AEAKey, "base64:"))
	} else {
		metadata, e := aea.ReadMetadata(source, source.Size())
		if e != nil {
			return nil, e
		}
		key, err = metadata.SymmetricKey(nil, c.PemDB, c.Proxy, c.Insecure)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve AEA key: %w", err)
	}
	return key, nil
}

func openRangedImage(section *io.SectionReader, key []byte, name string) (explore.Image, error) {
	var source io.ReaderAt = section
	size := section.Size()
	if key != nil {
		reader, err := aea.NewReader(source, size, key)
		if err != nil {
			return nil, err
		}
		source = reader
		size = reader.Size()
	}
	if size >= 512 {
		footer := make([]byte, 4)
		if _, err := source.ReadAt(footer, size-512); err != nil {
			return nil, err
		}
		if string(footer) == "koly" {
			var err error
			source, size, err = loadUDIF(io.NewSectionReader(source, 0, size))
			if err != nil {
				return nil, err
			}
		}
	}
	image, err := explore.OpenAPFS(source, size)
	if err != nil {
		return nil, fmt.Errorf("ranged APFS %s: %w", name, err)
	}
	return image, nil
}

// udifCacheBytes is the memory for decoded chunks of one image. It matches what
// explore gives the only handle on an image. Larger chunks are read uncached.
const udifCacheBytes = 64 << 20

// loadUDIF opens the APFS partition of a UDIF image for random access. The size
// is that of the whole image, an upper bound that the APFS reader clamps to the
// block count. The cache budget has to be set before Load.
func loadUDIF(source *io.SectionReader) (io.ReaderAt, int64, error) {
	image, err := dmg.NewDMG(source)
	if err != nil {
		return nil, 0, err
	}
	for i := range image.Partitions {
		image.Partitions[i].CacheBytes = udifCacheBytes
	}
	if err := image.Load(); err != nil {
		return nil, 0, err
	}
	size := int64(image.GetSize())
	// Without a GPT, as in cryptex images, a DMG reads its first partition but
	// caches nothing. The partition itself does.
	if _, err := image.Partition("Primary GPT Header"); err != nil && len(image.Partitions) > 0 {
		return &image.Partitions[0], size, nil
	}
	return image, size, nil
}

// maxRangedDepth bounds walk recursion. macOS limits a path to 1024 bytes, so
// no reachable directory is nested deeper than this.
const maxRangedDepth = 512

type imageWalk struct {
	image     explore.Image
	dest      string
	pattern   *regexp.Regexp
	matcher   *prefixMatcher
	ranged    bool
	mountable bool // give up on the first sourceError, for a mount
	created   []string
	visited   visitedPaths
	root      *os.Root
	artifacts []string
}

func (s dmgSearch) copyFiles(image explore.Image, id uint64) ([]string, error) {
	w := imageWalk{
		image: image, dest: s.dest, pattern: s.pattern,
		matcher: newPrefixMatcher(s.pattern.String()), ranged: s.config.Ranged,
		mountable: s.mountable(),
	}
	// A mounted search only creates the destination on its first match.
	if w.ranged {
		if err := w.openRoot(); err != nil {
			return nil, err
		}
	} else {
		w.visited = make(visitedPaths)
	}
	err := w.walk(&imageNode{entry: explore.ImageEntry{ID: id, Kind: explore.Folder}}, false)
	if w.needsMount(err) {
		err = errors.Join(err, w.discard())
	}
	if w.root != nil {
		err = errors.Join(err, w.root.Close())
	}
	return w.artifacts, err
}

// needsMount reports whether err ends the search in favor of a mount.
func (w *imageWalk) needsMount(err error) bool { return w.mountable && isSourceError(err) }

// recordNew notes a file about to be written that does not exist yet.
func (w *imageWalk) recordNew(name string) {
	if _, err := w.root.Lstat(name); w.mountable && errors.Is(err, os.ErrNotExist) {
		w.created = append(w.created, name)
	}
}

// discard removes the files this search created. A copy from the mount could not
// replace the ones that are read-only.
func (w *imageWalk) discard() error {
	var errs []error
	for _, name := range w.created {
		if err := w.root.Remove(name); !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	w.artifacts = nil
	return errors.Join(errs...)
}

func (w *imageWalk) openRoot() error {
	if err := os.MkdirAll(w.dest, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(w.dest)
	w.root = root
	return err
}

// Image nodes retain their physical parent for relative link resolution.
// No target is looked up on the host.
type imageNode struct {
	parent  *imageNode
	name    string
	entry   explore.ImageEntry
	entries []explore.ImageEntry
}

func (d *imageNode) child(entry explore.ImageEntry) (*imageNode, error) {
	if entry.Kind == explore.Folder {
		depth := 0
		for p := d; p != nil; p = p.parent {
			depth++
			if depth > maxRangedDepth || p.entry.ID == entry.ID {
				return nil, fromSource(errors.New("disk image directory cycle or depth limit"))
			}
		}
	}
	return &imageNode{parent: d, name: path.Join(d.name, entry.Name), entry: entry}, nil
}

func (w *imageWalk) list(dir *imageNode) error {
	if dir.entries != nil {
		return nil
	}
	entries, err := w.image.ReadDir(dir.entry.ID)
	if err != nil {
		return fromSource(err)
	}
	if !w.ranged {
		// Match filepath.Walk's lexical order, including the first visit via a link.
		slices.SortFunc(entries, func(a, b explore.ImageEntry) int {
			return strings.Compare(a.Name, b.Name)
		})
	}
	dir.entries = entries
	return nil
}

func validImageName(name string) bool {
	return name != "." && filepath.IsLocal(name) && filepath.Base(name) == name
}

func (w *imageWalk) walk(dir *imageNode, linked bool) error {
	if err := w.list(dir); err != nil {
		return err
	}
	for _, entry := range dir.entries {
		if !validImageName(entry.Name) {
			return fromSource(fmt.Errorf("invalid image entry %q in %q", entry.Name, dir.name))
		}
		if err := w.visit(dir, entry, linked); err != nil {
			return err
		}
	}
	return nil
}

func (w *imageWalk) visit(dir *imageNode, entry explore.ImageEntry, linked bool) error {
	name := path.Join(dir.name, entry.Name)
	switch entry.Kind {
	case explore.Folder:
		if !w.matcher.directory(name) {
			return nil
		}
		child, err := dir.child(entry)
		if err != nil {
			return err
		}
		return w.walk(child, linked)
	case explore.Link:
		if w.ranged {
			return nil
		}
		if !linked {
			return w.follow(&imageNode{parent: dir, entry: entry, name: name})
		}
	case explore.File:
	default:
		return nil
	}
	return w.match(entry, name)
}

// File aliases share the physical target's visit. A linked directory walk
// copies nested links themselves, once per path.
func (w *imageWalk) follow(link *imageNode) error {
	target, err := w.resolve(link)
	if w.needsMount(err) {
		return err
	}
	if err != nil {
		log.WithError(err).Debugf("skipping link %s", link.name)
		return nil
	}
	if target.entry.Kind == explore.File {
		return w.match(target.entry, target.name)
	}
	if !w.visited.first(target.name) || (target.name != "" && !w.matcher.directory(target.name)) {
		return nil
	}
	return w.walk(target, true)
}

func (w *imageWalk) resolve(node *imageNode) (*imageNode, error) {
	var rest string
	for hops := 1; node.entry.Kind == explore.Link; hops++ {
		// Match filepath.EvalSymlinks (path/filepath/symlink.go, walkSymlinks).
		if hops > 255 {
			return nil, fmt.Errorf("image link count %d exceeds 255", hops)
		}
		target, err := w.image.Readlink(node.entry.ID)
		if err != nil {
			return nil, fromSource(err)
		}
		if target == "" || path.IsAbs(target) {
			return nil, fmt.Errorf("invalid relative image link %q", target)
		}
		node, rest, err = w.resolvePath(node.parent, target+rest)
		if err != nil {
			return nil, err
		}
	}
	return node, nil
}

// Resolve each component before processing "..". A link in the middle
// of the path must be expanded before we can continue with the suffix.
func (w *imageWalk) resolvePath(node *imageNode, name string) (*imageNode, string, error) {
	for name != "" {
		part, tail, more := strings.Cut(name, "/")
		next, err := w.lookup(node, part)
		if err != nil {
			return nil, "", err
		}
		if next.entry.Kind == explore.Link {
			return next, name[len(part):], nil
		}
		if more && next.entry.Kind != explore.Folder {
			return nil, "", os.ErrInvalid
		}
		node, name = next, tail
	}
	return node, "", nil
}

func (w *imageWalk) lookup(dir *imageNode, name string) (*imageNode, error) {
	switch name {
	case ".", "":
		return dir, nil
	case "..":
		if dir.parent == nil {
			return nil, os.ErrInvalid
		}
		return dir.parent, nil
	}
	if !validImageName(name) {
		return nil, os.ErrInvalid
	}
	if err := w.list(dir); err != nil {
		return nil, err
	}
	i, ok := slices.BinarySearchFunc(dir.entries, name, func(e explore.ImageEntry, s string) int {
		return strings.Compare(e.Name, s)
	})
	if !ok {
		return nil, os.ErrNotExist
	}
	return dir.child(dir.entries[i])
}

func (w *imageWalk) match(entry explore.ImageEntry, name string) error {
	if !w.ranged && !w.visited.first(name) {
		return nil
	}
	if !matchesImagePath(w.pattern, name) {
		return nil
	}
	return w.copyMatch(entry, name)
}

func (w *imageWalk) copyMatch(entry explore.ImageEntry, name string) error {
	if entry.Kind == explore.Link {
		return w.copyOrdinary(entry, name, 0)
	}
	stat, err := w.image.Stat(entry.ID)
	if err != nil {
		return fromSource(fmt.Errorf("stat %s: %w", name, err))
	}
	if !stat.Mode.IsRegular() {
		return nil
	}
	if !w.ranged {
		return w.copyOrdinary(entry, name, stat.Mode)
	}
	if err := w.copyFile(entry.ID, name, stat.Mode); err != nil {
		return err
	}
	w.artifacts = append(w.artifacts, filepath.Join(w.dest, filepath.FromSlash(name)))
	return nil
}

func (w *imageWalk) copyOrdinary(entry explore.ImageEntry, name string, mode os.FileMode) error {
	if w.root == nil {
		if err := w.openRoot(); err != nil {
			return err
		}
	}
	dst := filepath.Join(w.dest, filepath.FromSlash(name))
	if err := w.root.MkdirAll(filepath.Dir(filepath.FromSlash(name)), 0755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", filepath.Dir(dst), err)
	}
	var err error
	if entry.Kind == explore.Link {
		err = w.copyLink(entry.ID, name)
	} else {
		err = w.copyFile(entry.ID, name, mode)
	}
	if w.needsMount(err) {
		return fmt.Errorf("copy %s: %w", name, err)
	}
	w.artifacts = recordCopy(w.artifacts, name, dst, err)
	return nil
}

func (w *imageWalk) copyFile(id uint64, name string, mode os.FileMode) error {
	file, size, err := w.image.Open(id)
	if err != nil {
		return fromSource(fmt.Errorf("open %s: %w", name, err))
	}
	in := &sourceReader{Reader: io.NewSectionReader(file, 0, size), left: size}
	if w.ranged {
		if err := explore.WriteFile(w.root, name, mode, size, in); err != nil {
			return fmt.Errorf("copy %s: %w", name, err)
		}
		return nil
	}
	return w.replaceFile(filepath.FromSlash(name), mode.Perm(), in)
}

// replaceFile publishes in as name once it was read to its end, so that a
// failed read leaves an earlier output as it was. Like a write in place, it
// keeps the permissions of an existing file, refuses one that is read-only and
// follows a link that stays below the destination.
func (w *imageWalk) replaceFile(name string, mode os.FileMode, in io.Reader) error {
	existing, err := w.root.OpenFile(name, os.O_WRONLY, 0)
	if err == nil {
		stat, err := existing.Stat()
		if err == nil && !stat.Mode().IsRegular() {
			_, err = io.Copy(existing, in) // a device or pipe has no bytes to keep
			return errors.Join(err, existing.Close())
		}
		if err := errors.Join(err, existing.Close()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	target, err := w.followOutput(name)
	if err != nil {
		return err
	}
	w.recordNew(target)
	return atomicfile.PublishRoot(w.root, target, mode, func(out *os.File) error {
		_, err := io.Copy(out, in)
		return err
	})
}

// followOutput returns the name below the root that an output link leads to, or
// name itself when it is not a link.
func (w *imageWalk) followOutput(name string) (string, error) {
	stat, err := w.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return name, nil
	}
	if err != nil || stat.Mode()&os.ModeSymlink == 0 {
		return name, err
	}
	dest, err := filepath.EvalSymlinks(w.dest)
	if err != nil {
		return "", err
	}
	target, err := atomicfile.Resolve(filepath.Join(dest, name))
	if err != nil {
		return "", err
	}
	return filepath.Rel(dest, target)
}

func (w *imageWalk) copyLink(id uint64, name string) error {
	target, err := w.image.Readlink(id)
	if err != nil {
		return fromSource(err)
	}
	if leavesImage(name, target) {
		return fmt.Errorf("link target %q outside image", target)
	}
	name = filepath.FromSlash(name)
	w.recordNew(name)
	return w.root.Symlink(target, name)
}

// leavesImage reports whether a copy of the link name would lead out of the
// destination. On Windows "/usr/lib" is not an absolute path, but a link to it
// leads to the root of the drive.
func leavesImage(name, target string) bool {
	return path.IsAbs(target) || filepath.IsAbs(target) ||
		!filepath.IsLocal(filepath.Join(filepath.Dir(name), target))
}
