/*
Copyright © 2018-2026 blacktop

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package dyld

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/go-macho/pkg/trie"
	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/plist"
	"github.com/dustin/go-humanize"
	"github.com/vbauerster/mpb/v8"
	"github.com/vbauerster/mpb/v8/decor"
	"golang.org/x/term"
)

const (
	buildManifestName = "BuildManifest.plist"
	// A cache's main file is this and an architecture; its other files add
	// a dot and a suffix.
	mainCachePrefix = "dyld_shared_cache_"
	// How many near misses an unknown dylib name lists.
	shownSuggestions = 10
)

// Where a disk image keeps its dyld shared caches.
var (
	cacheFolders          = []string{"System/Library/Caches/com.apple.dyld", "System/Library/dyld"}
	driverKitCacheFolders = []string{"System/DriverKit/System/Library/dyld"}
)

// isFirmware reports whether target is a URL or a ZIP archive, as an IPSW
// is, and not a dyld_shared_cache file.
func isFirmware(target string) bool {
	if u, err := url.Parse(target); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		return true
	}
	zipped, err := magic.IsZip(target)
	return err == nil && zipped
}

// extractFromFirmware extracts dylibs from the dyld_shared_cache of an IPSW
// or a URL of one. With no output folder set they go in the current folder.
func extractFromFirmware(target string, dylibs []string, o extractOptions) error {
	switch {
	case o.all:
		return errors.New("--all needs a dyld_shared_cache: get one with 'ipsw extract --dyld'")
	case o.stubs:
		return errors.New("--stubs needs a dyld_shared_cache: get one with 'ipsw extract --dyld'")
	}
	if o.output == "" {
		o.output = "."
	}
	ctx := DyldCmd.Root().Context()
	if ctx == nil {
		ctx = context.Background()
	}
	opts := explore.Options{Proxy: o.proxy, Insecure: o.insecure, PemDB: o.pemDB}
	s, err := explore.OpenContext(ctx, target, opts)
	if err != nil {
		return err
	}
	defer s.Close()

	dmg, err := cacheDMG(s, o)
	if err != nil {
		return err
	}
	image, err := enter(s, s.Root, dmg)
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", dmg, err)
	}
	folder, main, err := findMainCache(s, image, o)
	if err != nil {
		return fmt.Errorf("%s: %w", dmg, err)
	}
	paths, err := s.CacheImages(folder, main)
	if errors.Is(err, explore.ErrNoCacheReader) {
		return extractFromWholeCache(s, folder, main, dylibs, o)
	} else if err != nil {
		return fmt.Errorf("failed to list the dylibs in %s: %w", main, err)
	}
	// Find every name before extracting any, so a wrong one costs nothing.
	selected := make([]string, 0, len(dylibs))
	outputs := make(dylibOutputs)
	for _, name := range dylibs {
		installPath, err := resolveDylib(paths, name)
		if err != nil {
			return err
		}
		fresh, err := outputs.add(installPath)
		if err != nil {
			return err
		}
		if fresh {
			selected = append(selected, installPath)
		}
	}

	if err := os.MkdirAll(o.output, 0o755); err != nil {
		return err
	}
	how := explore.CacheExtract{NoLocalSymbols: o.noLocals, Slide: o.slide, ObjC: o.objc}
	for _, installPath := range selected {
		fname := filepath.Join(o.output, path.Base(installPath))
		if _, err := os.Stat(fname); err == nil && !o.force {
			log.Warnf("Dylib already exists: %s", fname)
			continue
		}
		if err := atomicfile.Write(fname, 0o755, func(f *os.File) error {
			return s.ExtractCacheImage(folder, main, installPath, how, f)
		}); err != nil {
			return fmt.Errorf("failed to extract dylib %s: %w", installPath, err)
		}
		log.Infof("Created %s", fname)
	}
	return nil
}

// mappedTrie reads only a complete trie within both the mapping and its file.
func mappedTrie(file *explore.Content, m dyld.CacheMappingInfo, h *dyld.CacheHeader) []byte {
	if h.DylibsTrieAddr < m.Address || file.Size < 0 || m.FileOffset > uint64(file.Size) {
		return nil
	}
	available := min(m.Size, uint64(file.Size)-m.FileOffset)
	delta := h.DylibsTrieAddr - m.Address
	if delta > available || h.DylibsTrieSize > available-delta {
		return nil
	}
	data := make([]byte, int(h.DylibsTrieSize))
	if n, err := file.ReadAt(data, int64(m.FileOffset+delta)); err != nil || n != len(data) {
		return nil
	}
	return data
}

// Open only the last subcache starting at or before the trie.
func subcacheTrie(
	folder explore.Dir, files []explore.Entry, main string, cache *dyld.File, offset uint64,
) []byte {
	var member dyld.SubcacheEntry
	for _, sub := range cache.SubCacheInfo {
		if sub.CacheVMOffset <= offset && sub.CacheVMOffset >= member.CacheVMOffset {
			member = sub
		}
	}
	suffix, err := cache.GetSubCacheExtensionFromUUID(member.UUID)
	if err != nil {
		return nil
	}
	idx := slices.IndexFunc(files, func(e explore.Entry) bool { return e.Name == main+suffix })
	if idx < 0 {
		return nil
	}
	file, err := folder.Open(files[idx])
	if err != nil {
		return nil
	}
	return readMemberTrie(file, cache, member)
}

// The member's own mappings translate the main header's address to a file offset.
func readMemberTrie(file *explore.Content, cache *dyld.File, member dyld.SubcacheEntry) []byte {
	r := io.NewSectionReader(file, 0, file.Size)
	var header dyld.CacheHeader
	if binary.Read(r, cache.ByteOrder, &header) != nil || header.UUID != member.UUID {
		return nil
	}
	if _, err := r.Seek(int64(header.MappingOffset), io.SeekStart); err != nil {
		return nil
	}
	h := cache.Headers[cache.UUID]
	for range header.MappingCount {
		var m dyld.CacheMappingInfo
		if binary.Read(r, cache.ByteOrder, &m) != nil {
			return nil
		}
		if data := mappedTrie(file, m, &h); data != nil {
			return data
		}
	}
	return nil
}

// preflightTrie looks in the main cache first. A failed lookup or read
// leaves full paths that might be aliases for selection after the copy.
func preflightTrie(
	folder explore.Dir, files []explore.Entry, main string, content *explore.Content, cache *dyld.File,
) []byte {
	h := cache.Headers[cache.UUID]
	if h.DylibsTrieAddr == 0 || h.DylibsTrieSize == 0 || h.DylibsTrieSize > math.MaxInt {
		return nil
	}
	for _, m := range cache.Mappings[cache.UUID] {
		if data := mappedTrie(content, m.CacheMappingInfo, &h); data != nil {
			return data
		}
	}
	if h.DylibsTrieAddr < h.SharedRegionStart {
		return nil
	}
	return subcacheTrie(folder, files, main, cache, h.DylibsTrieAddr-h.SharedRegionStart)
}

// A nil image means only the copied cache can settle a malformed trie entry.
func trieImage(index *dyld.File, data []byte, name string) (*dyld.CacheImage, error) {
	node, err := trie.WalkTrie(bytes.NewReader(data), name)
	if err != nil {
		// WalkTrie has no sentinel for a miss. Defer decoding errors.
		if err.Error() == "symbol not in trie" {
			return index.Image(name)
		}
		return nil, nil
	}
	if node >= uint64(len(data)) {
		return nil, nil
	}
	idx, n := binary.Uvarint(data[node:])
	if n <= 0 || idx >= uint64(len(index.Images)) {
		return nil, nil
	}
	return index.Images[idx], nil
}

func preflightImage(index *dyld.File, data []byte, name string) (*dyld.CacheImage, error) {
	if data != nil && path.IsAbs(name) {
		return trieImage(index, data, name)
	}
	image, err := index.Image(name)
	if path.IsAbs(name) && errors.Is(err, dyld.ErrImageNotFound) {
		return nil, nil
	}
	return image, err
}

// Resolve known names before skipping outputs so colliding requests still fail.
func pendingDylibs(
	folder explore.Dir, files []explore.Entry, entry explore.Entry, names []string, o extractOptions,
) ([]string, error) {
	content, err := folder.Open(entry)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", entry.Name, err)
	}
	cache, err := dyld.NewFile(io.NewSectionReader(content, 0, content.Size))
	if err != nil {
		return nil, fmt.Errorf("failed to list the dylibs in %s: %w", entry.Name, err)
	}
	defer cache.Close()
	var data []byte
	if slices.ContainsFunc(names, path.IsAbs) {
		data = preflightTrie(folder, files, entry.Name, content, cache)
	}
	// Use Image's canonical and basename search without rereading the main
	// file's trie or treating an unavailable alias as a confirmed miss.
	index := &dyld.File{Images: cache.Images}
	selected, deferred, err := preflightNames(index, data, names)
	// A deferred alias could collide even with an existing output.
	if err != nil || deferred || o.force {
		return selected, err
	}
	return missingOutputs(o.output, selected)
}

func preflightNames(index *dyld.File, data []byte, names []string) ([]string, bool, error) {
	outputs := make(dylibOutputs)
	var selected []string
	deferred := false
	for _, name := range names {
		image, err := preflightImage(index, data, name)
		if err != nil {
			return nil, false, err
		}
		if image == nil {
			deferred = true
			selected = append(selected, name)
			continue
		}
		fresh, err := outputs.add(image.Name)
		if err != nil {
			return nil, false, err
		}
		if fresh {
			selected = append(selected, image.Name)
		}
	}
	return selected, deferred, nil
}

func missingOutputs(output string, selected []string) ([]string, error) {
	var pending []string
	for _, installPath := range selected {
		name := filepath.Join(output, filepath.Base(installPath))
		if _, err := os.Stat(name); err == nil {
			log.Warnf("Dylib already exists: %s", name)
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("failed to check output %s: %w", name, err)
		}
		pending = append(pending, installPath)
	}
	return pending, nil
}

// extractFromWholeCache copies the cache's files out of the image to a
// temporary folder and takes the dylibs out of that copy.
func extractFromWholeCache(
	s *explore.Session, folder explore.Dir, main string, dylibs []string, o extractOptions,
) error {
	entries, err := s.List(folder)
	if err != nil {
		return err
	}
	files := cacheFiles(entries, main)
	idx := slices.IndexFunc(files, func(e explore.Entry) bool { return e.Name == main })
	if idx < 0 {
		return fmt.Errorf("%s: %w", main, fs.ErrNotExist)
	}
	pending, err := pendingDylibs(folder, files, files[idx], dylibs, o)
	if err != nil || len(pending) == 0 {
		return err
	}
	tmp, err := os.MkdirTemp("", "ipsw_dyld_extract")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	total := copySize(s, folder, files)
	if total < 0 {
		log.Infof("Copying the whole %s (%d files) out of the image", main, len(files))
	} else {
		log.Infof("Copying the whole %s (%d files, %s) out of the image",
			main, len(files), humanize.IBytes(uint64(total)))
	}
	progress, done := copyProgress(total)
	for _, e := range files {
		if _, err := s.Extract(folder, e, tmp, progress); err != nil {
			done(false)
			return fmt.Errorf("failed to extract %s: %w", e.Name, err)
		}
	}
	done(true)
	return extractFromCache(filepath.Join(tmp, main), pending, o)
}

// cacheFiles returns the files of the cache whose main file is main.
func cacheFiles(entries []explore.Entry, main string) []explore.Entry {
	var files []explore.Entry
	for _, e := range entries {
		// The cache's other files are its main file's name, a dot and a suffix.
		if e.Kind == explore.File && (e.Name == main || strings.HasPrefix(e.Name, main+".")) {
			files = append(files, e)
		}
	}
	return files
}

// copySize returns the total size of files, opening each file whose size the
// listing left out, or -1 when one cannot be opened: the copy that follows
// reports that error.
func copySize(s *explore.Session, folder explore.Dir, files []explore.Entry) int64 {
	var total int64
	for _, e := range files {
		size := e.Size
		if size < 0 {
			var err error
			if _, size, err = s.Head(folder, e, 0); err != nil {
				return -1
			}
		}
		total += size
	}
	return total
}

// copyProgress draws a bar for a copy of total bytes when stderr is a
// terminal and total is known. done stops the bar; ok says the copy finished.
func copyProgress(total int64) (progress func(int64), done func(ok bool)) {
	if total <= 0 || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil, func(bool) {}
	}
	p := mpb.New(
		mpb.WithWidth(60),
		mpb.WithOutput(os.Stderr),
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
	return func(n int64) { bar.IncrInt64(n) }, func(ok bool) {
		if ok {
			bar.SetTotal(-1, true) // the listed sizes may differ from the bytes read
		} else {
			bar.Abort(false)
		}
		p.Wait()
	}
}

// cacheDMG returns the path in the IPSW of the disk image that holds the
// dyld shared cache the options select.
func cacheDMG(s *explore.Session, o extractOptions) (string, error) {
	manifest, err := find(s, s.Root, buildManifestName)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s is not an IPSW: it has no %s", s.Name, buildManifestName)
	} else if err != nil {
		return "", err
	}
	data, err := s.ReadFile(s.Root, manifest)
	if err != nil {
		return "", fmt.Errorf("failed to read %s: %w", buildManifestName, err)
	}
	parsed, err := plist.ParseBuildManifest(data)
	if err != nil {
		return "", fmt.Errorf("failed to parse %s: %w", buildManifestName, err)
	}
	i, err := (&info.Info{Plists: &plist.Plists{BuildManifest: parsed}}).ForDevice(o.device)
	if err != nil {
		return "", err
	}
	kind := dyld.SystemOSDscDMG
	if o.arch != "" {
		steps, err := dyld.DscExtractionPlan(i, []string{o.arch}, o.driverKit)
		if err != nil {
			return "", err
		}
		for _, step := range steps { // one architecture is in one image
			kind = step.Kind
		}
	}
	return dyld.DscDMGPath(i, kind)
}

// findMainCache returns the folder of the image that holds the cache the
// options select, and the name of the cache's main file.
func findMainCache(s *explore.Session, image explore.Dir, o extractOptions) (explore.Dir, string, error) {
	folders := cacheFolders
	if o.driverKit {
		folders = driverKitCacheFolders
	}
	var names []string
	dirs := make(map[string]explore.Dir)
	for _, folder := range folders {
		dir, err := enter(s, image, folder)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, "", fmt.Errorf("failed to open %s: %w", folder, err)
		}
		entries, err := s.List(dir)
		if err != nil {
			return nil, "", fmt.Errorf("failed to list %s: %w", folder, err)
		}
		for _, e := range entries {
			if e.Kind == explore.File {
				names = append(names, e.Name)
				dirs[e.Name] = dir
			}
		}
	}
	main, err := mainCache(names, o.arch)
	return dirs[main], main, err
}

// mainCache picks the main file of a dyld shared cache among the file names
// of a cache folder: the one for arch, or the only one when arch is empty.
func mainCache(names []string, arch string) (string, error) {
	var arches []string
	for _, name := range names {
		if found, ok := strings.CutPrefix(name, mainCachePrefix); ok && !strings.Contains(found, ".") {
			arches = append(arches, found)
		}
	}
	slices.Sort(arches)
	switch {
	case len(arches) == 0:
		return "", errors.New("no dyld_shared_cache found")
	case arch != "" && slices.Contains(arches, arch):
		return mainCachePrefix + arch, nil
	case arch != "":
		return "", fmt.Errorf("no dyld_shared_cache for --arch %s (found: %s)", arch, strings.Join(arches, ", "))
	case len(arches) == 1:
		return mainCachePrefix + arches[0], nil
	}
	return "", fmt.Errorf("multiple dyld_shared_caches found; select one with --arch: %s", strings.Join(arches, ", "))
}

// resolveDylib returns the install path that name selects among a cache's
// install paths: the path itself, or the one path whose whole or file name
// equals name without regard to case.
func resolveDylib(paths []string, name string) (string, error) {
	if slices.Contains(paths, name) {
		return name, nil
	}
	var matches []string
	for _, installPath := range paths {
		if strings.EqualFold(installPath, name) || strings.EqualFold(path.Base(installPath), name) {
			matches = append(matches, installPath)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return "", notFound(paths, name)
	}
	slices.Sort(matches)
	return "", fmt.Errorf("multiple images found for %q; supply a full image path:\n\t- %s", name, strings.Join(matches, "\n\t- "))
}

// notFound reports a name no install path matches, with the paths whose file
// name contains it.
func notFound(paths []string, name string) error {
	err := &dyld.ImageNotFoundError{Name: name}
	wanted := strings.ToLower(path.Base(name))
	var near []string
	for _, installPath := range paths {
		if strings.Contains(strings.ToLower(path.Base(installPath)), wanted) {
			near = append(near, installPath)
		}
	}
	if len(near) == 0 {
		return err
	}
	slices.Sort(near)
	more := ""
	if len(near) > shownSuggestions {
		more = fmt.Sprintf("\n\t  and %d more", len(near)-shownSuggestions)
		near = near[:shownSuggestions]
	}
	return fmt.Errorf("%w; did you mean:\n\t- %s%s", err, strings.Join(near, "\n\t- "), more)
}

// enter follows a slash-separated path from d through folders and through
// files that hold an archive or a disk image. A part that is missing gives an
// error that wraps fs.ErrNotExist.
func enter(s *explore.Session, d explore.Dir, slashPath string) (explore.Dir, error) {
	for part := range strings.SplitSeq(strings.Trim(slashPath, "/"), "/") {
		e, err := find(s, d, part)
		if err != nil {
			return nil, err
		}
		entered, err := s.Enter(d, e)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", part, err)
		}
		if entered.Dir == nil {
			return nil, fmt.Errorf("%s is not a folder or a disk image", part)
		}
		d = entered.Dir
	}
	return d, nil
}

// find returns the entry called name in the folder d.
func find(s *explore.Session, d explore.Dir, name string) (explore.Entry, error) {
	entries, err := s.List(d)
	if err != nil {
		return explore.Entry{}, err
	}
	for _, e := range entries {
		if e.Name == name {
			return e, nil
		}
	}
	return explore.Entry{}, fmt.Errorf("%s: %w", name, fs.ErrNotExist)
}
