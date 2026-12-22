package explore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/pkg/disk/gpt"
	"github.com/blacktop/go-apfs/types"
)

// Image is the file system of a disk image, read in place. Its files and
// folders are named by the ids its listings return.
type Image interface {
	// ReadDir lists a folder from its own records alone.
	ReadDir(id uint64) ([]ImageEntry, error)
	Stat(id uint64) (ImageInfo, error)
	Readlink(id uint64) (string, error)
	// Open returns a regular file's bytes and their size.
	Open(id uint64) (io.ReaderAt, int64, error)
	io.Closer
}

// CacheReader is an Image that reads single dylibs out of a dyld shared cache
// it holds, without reading the cache whole.
type CacheReader interface {
	// CacheImages lists the install paths in the cache whose main file is
	// name in the folder dir, in the cache's order.
	CacheImages(dir uint64, name string) ([]string, error)
	// ExtractCacheImage writes the dylib at the install path to w. After an
	// error what w received is not a Mach-O. A path the cache does not hold
	// gives an error that wraps fs.ErrNotExist.
	ExtractCacheImage(dir uint64, name, path string, how CacheExtract, w io.Writer) error
}

// ErrNoCacheReader means a folder is not in a disk image whose reader takes
// single dylibs out of a dyld shared cache.
var ErrNoCacheReader = errors.New("no reader for single dylibs of a dyld shared cache")

// CacheImages lists the install paths in the dyld shared cache whose main file
// is name in the folder d, in the cache's order.
func (s *Session) CacheImages(d Dir, name string) ([]string, error) {
	reader, dir, err := cacheReader(d)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return reader.CacheImages(dir, name)
}

// ExtractCacheImage writes the dylib at an install path of that cache to w.
// After an error what w received is not a Mach-O. A path the cache does not
// hold gives an error that wraps fs.ErrNotExist.
func (s *Session) ExtractCacheImage(d Dir, name, path string, how CacheExtract, w io.Writer) error {
	reader, dir, err := cacheReader(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return reader.ExtractCacheImage(dir, name, path, how, w)
}

func cacheReader(d Dir) (CacheReader, uint64, error) {
	dir, ok := d.(*imageDir)
	if !ok {
		return nil, 0, ErrNoCacheReader
	}
	reader, ok := dir.image.(CacheReader)
	if !ok {
		return nil, 0, ErrNoCacheReader
	}
	return reader, dir.id, nil
}

// CacheExtract says how a dylib is taken out of a dyld shared cache.
type CacheExtract struct {
	NoLocalSymbols bool // leave the cache's local symbols out of the symbol table
	Slide          bool // rebase pointers
	ObjC           bool // name Objective-C classes and methods in the symbol table; implies Slide
}

// ImageEntry is one row of a folder in an image.
type ImageEntry struct {
	ID   uint64
	Name string
	Kind Kind
}

// ImageInfo is what an image records about one file or folder.
type ImageInfo struct {
	Size    int64 // -1 when not known
	Mode    fs.FileMode
	ModTime time.Time // zero when not known
}

// ImageReader opens a file system in a raw image, partition table or DMG.
// With a key, source is the AEA archive of such an image.
type ImageReader interface {
	OpenImage(source io.ReaderAt, size int64, key []byte) (image Image, root uint64, err error)
}

// ImageOpenOptions bounds what one open image may use. A zero field leaves
// that choice to the reader.
type ImageOpenOptions struct {
	CacheBytes int64 // memory kept between reads
	Threads    int   // most reads and decoders at once
}

// ImageReaderWithOptions is an ImageReader that can open many handles on one
// image without each of them taking the resources of a lone one. A handle is
// used by one goroutine at a time; different handles may run at once.
type ImageReaderWithOptions interface {
	ImageReader
	OpenImageWithOptions(
		source io.ReaderAt, size int64, key []byte, opts ImageOpenOptions,
	) (image Image, root uint64, err error)
}

// ErrUnsupportedImage means an image is in a format its reader recognizes but
// does not read. A damaged image or a wrong key is never reported this way.
var ErrUnsupportedImage = errors.New("unsupported disk image format")

var imageReader ImageReader

// RegisterImageReader makes r the reader for disk images.
func RegisterImageReader(r ImageReader) { imageReader = r }

// RegisteredImageReader returns the configured disk image reader, or nil.
func RegisteredImageReader() ImageReader { return imageReader }

// FileMode converts a Unix mode, file type and permission bits, to Go's.
func FileMode(unix uint32) fs.FileMode {
	mode := fs.FileMode(unix & 0o777)
	if unix&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if unix&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if unix&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	switch unix & 0o170000 {
	case 0o100000:
	case 0o040000:
		mode |= fs.ModeDir
	case 0o120000:
		mode |= fs.ModeSymlink
	case 0o010000:
		mode |= fs.ModeNamedPipe
	case 0o140000:
		mode |= fs.ModeSocket
	case 0o020000:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case 0o060000:
		mode |= fs.ModeDevice
	default:
		mode |= fs.ModeIrregular
	}
	return mode
}

// image opens the file system of content, unwrapping AEA when key is set.
func (s *Session) image(format string, content *Content, key []byte) (Dir, string, error) {
	var (
		image Image
		root  uint64 = types.ROOT_DIR_INO_NUM
		err   error
	)
	switch {
	case imageReader != nil:
		image, root, err = imageReader.OpenImage(content, content.Size, key)
	case format == formatDMG:
		image, err = openDMG(content)
		format += " › " + formatAPFS
	default:
		image, err = OpenAPFS(content, content.Size)
	}
	if err != nil {
		return nil, "", err
	}
	s.closers = append(s.closers, image)
	return &imageDir{image: image, id: root}, format, nil
}

type apfsImage struct{ fs *apfs.Reader }

func openDMG(content *Content) (Image, error) {
	image, err := dmg.NewDMG(io.NewSectionReader(content, 0, content.Size))
	if err != nil {
		return nil, err
	}
	if err := image.Load(); err != nil {
		return nil, err
	}
	// Reads are relative to the image's APFS partition; the whole-image
	// size is an upper bound that the APFS reader clamps.
	return OpenAPFS(image, int64(image.GetSize()))
}

// OpenAPFS opens an APFS container, optionally inside a partition table.
func OpenAPFS(source io.ReaderAt, size int64) (Image, error) {
	source, size, err := APFSPartition(source, size)
	if err != nil {
		return nil, err
	}
	filesystem, err := apfs.OpenReader(source, size)
	if err != nil {
		return nil, err
	}
	return apfsImage{filesystem}, nil
}

func (a apfsImage) ReadDir(id uint64) ([]ImageEntry, error) {
	items, err := a.fs.ReadDirID(id)
	if err != nil {
		return nil, err
	}
	entries := make([]ImageEntry, 0, len(items))
	for _, item := range items {
		entry := ImageEntry{ID: item.ID, Name: item.Name}
		switch item.Type {
		case uint16(types.DT_DIR):
			entry.Kind = Folder
		case uint16(types.DT_LNK):
			entry.Kind = Link
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func (a apfsImage) Stat(id uint64) (ImageInfo, error) {
	info, err := a.fs.StatID(id)
	return ImageInfo{Size: -1, Mode: info.Mode}, err
}

func (a apfsImage) Readlink(id uint64) (string, error) { return a.fs.Readlink(id) }

func (a apfsImage) Open(id uint64) (io.ReaderAt, int64, error) {
	file, err := a.fs.OpenFileID(id)
	if err != nil {
		return nil, 0, err
	}
	return file, file.Size, nil
}

func (apfsImage) Close() error { return nil }

var errNoAPFSPartition = errors.New("no APFS partition in GPT")

// APFSPartition narrows a GPT image to its APFS partition; a naked APFS
// container is returned unchanged.
func APFSPartition(source io.ReaderAt, size int64) (io.ReaderAt, int64, error) {
	var header gpt.Header
	sector := io.NewSectionReader(source, gpt.SectorSize, gpt.SectorSize)
	if err := binary.Read(sector, binary.LittleEndian, &header); err != nil {
		return nil, 0, err
	}
	if string(header.Signature[:]) != gpt.Signature {
		return source, size, nil
	}
	sectors := uint64(size / gpt.SectorSize)
	tableSize := uint64(header.EntriesCount) * uint64(header.EntriesSize)
	if header.EntriesStart > sectors || header.EntriesCount > 4096 ||
		header.EntriesSize < 128 || header.EntriesSize > 4096 ||
		tableSize > uint64(size)-header.EntriesStart*gpt.SectorSize {
		return nil, 0, fmt.Errorf("unsupported GPT table")
	}
	table := make([]byte, tableSize)
	if _, err := source.ReadAt(table, int64(header.EntriesStart*gpt.SectorSize)); err != nil {
		return nil, 0, err
	}
	for ; len(table) > 0; table = table[header.EntriesSize:] {
		var partition gpt.Partition
		if err := binary.Read(bytes.NewReader(table), binary.LittleEndian, &partition); err != nil {
			return nil, 0, err
		}
		if partition.Type.String() != gpt.Apple_APFS {
			continue
		}
		if partition.StartingLBA > partition.EndingLBA || partition.EndingLBA >= sectors {
			return nil, 0, fmt.Errorf("invalid APFS GPT partition")
		}
		size = int64((partition.EndingLBA - partition.StartingLBA + 1) * gpt.SectorSize)
		return io.NewSectionReader(source, int64(partition.StartingLBA*gpt.SectorSize), size), size, nil
	}
	return nil, 0, errNoAPFSPartition
}
