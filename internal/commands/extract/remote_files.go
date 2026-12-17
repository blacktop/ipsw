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
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/types"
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

// Only retry before walking. Explicit ranged requests must never download
// or mount the whole image.
func (s dmgSearch) fallback(name string, err error) ([]string, error) {
	c := s.config
	if c.Ranged {
		return nil, err
	}
	if err != nil {
		log.Debugf("Cannot open %s in place, trying a mount", name)
	}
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
	reader := explore.RegisteredImageReader()
	if reader == nil && !s.config.Ranged {
		return s.fallback(name, nil)
	}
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
	image, root, err := s.open(name, source, reader)
	if err != nil {
		return s.fallback(name, err)
	}
	out, err := s.copyFiles(image, root)
	return out, errors.Join(err, image.Close())
}

func (s dmgSearch) open(
	name string, source *io.SectionReader, reader explore.ImageReader,
) (explore.Image, uint64, error) {
	key, err := imageKey(s.config, source)
	if err != nil {
		return nil, 0, err
	}
	if reader != nil {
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
	// UDIF images remain random-access through go-apfs's bounded chunk cache.
	if size >= 512 {
		footer := make([]byte, 4)
		if _, err := source.ReadAt(footer, size-512); err != nil {
			return nil, err
		}
		if string(footer) == "koly" {
			image, err := dmg.NewDMG(io.NewSectionReader(source, 0, size))
			if err != nil {
				return nil, err
			}
			if err := image.Load(); err != nil {
				return nil, err
			}
			source = image
			// DMG reads are relative to its APFS partition; the whole-image size
			// is an upper bound that the APFS reader clamps to the block count.
			size = int64(image.GetSize())
		}
	}
	image, err := explore.OpenAPFS(source, size)
	if err != nil {
		return nil, fmt.Errorf("ranged APFS %s: %w", name, err)
	}
	return image, nil
}

// maxRangedDepth bounds walk recursion. macOS limits a path to 1024 bytes, so
// no reachable directory is nested deeper than this.
const maxRangedDepth = 512

type imageWalk struct {
	image     explore.Image
	dest      string
	pattern   *regexp.Regexp
	matcher   *prefixMatcher
	ancestors map[uint64]bool
	root      *os.Root
	artifacts []string
}

func (s dmgSearch) copyFiles(image explore.Image, id uint64) ([]string, error) {
	w := imageWalk{
		image: image, dest: s.dest, pattern: s.pattern,
		matcher: newPrefixMatcher(s.pattern.String()), ancestors: make(map[uint64]bool),
	}
	// A mounted search only creates the destination on its first match.
	if s.config.Ranged {
		if err := w.openRoot(); err != nil {
			return nil, err
		}
	}
	err := w.walk(id, "")
	if w.root != nil {
		err = errors.Join(err, w.root.Close())
	}
	return w.artifacts, err
}

func (w *imageWalk) openRoot() error {
	if err := os.MkdirAll(w.dest, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(w.dest)
	w.root = root
	return err
}

func (w *imageWalk) walk(id uint64, dir string) error {
	if len(w.ancestors) > maxRangedDepth || w.ancestors[id] {
		return fmt.Errorf("APFS directory cycle or depth limit")
	}
	w.ancestors[id] = true
	defer delete(w.ancestors, id)
	entries, err := w.image.ReadDir(id)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name == "." || !filepath.IsLocal(entry.Name) || filepath.Base(entry.Name) != entry.Name {
			return fmt.Errorf("invalid image entry %q in %q", entry.Name, dir)
		}
		if err := w.visit(entry, path.Join(dir, entry.Name)); err != nil {
			return err
		}
	}
	return nil
}

func (w *imageWalk) visit(entry explore.ImageEntry, name string) error {
	switch entry.Kind {
	case explore.Folder:
		if w.matcher.directory(name) {
			return w.walk(entry.ID, name)
		}
	case explore.File:
		if w.pattern.MatchString(name) || w.pattern.MatchString("/"+name) {
			return w.copyFile(entry.ID, name)
		}
	case explore.Link:
		// Mounted searches match the resolved path, which the walk visits
		// directly. Ranged searches also omit the alias.
	}
	return nil
}

func (w *imageWalk) copyFile(id uint64, name string) error {
	stat, err := w.image.Stat(id)
	if err != nil {
		return fmt.Errorf("stat %s: %w", name, err)
	}
	if !stat.Mode.IsRegular() {
		return nil
	}
	file, size, err := w.image.Open(id)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	if w.root == nil {
		if err := w.openRoot(); err != nil {
			return err
		}
	}
	in := io.NewSectionReader(file, 0, size)
	if err := explore.WriteFile(w.root, name, stat.Mode, size, in); err != nil {
		return fmt.Errorf("copy %s: %w", name, err)
	}
	w.artifacts = append(w.artifacts, filepath.Join(w.dest, filepath.FromSlash(name)))
	return nil
}
