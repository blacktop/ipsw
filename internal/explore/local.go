package explore

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/types"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/klauspost/compress/flate"
)

// ErrEncryptedImage means a disk image needs a passphrase or a firmware key.
// Such images predate AEA, whose keys LocalIPSW finds by itself.
var ErrEncryptedImage = errors.New("disk image is encrypted and needs its firmware key")

// LocalIPSW reads the disk images inside a local IPSW without mounting them.
type LocalIPSW struct {
	session *Session
	source  *Content
	members []*zip.File
}

// OpenLocalIPSW opens the IPSW at name. pemDB is the AEA private-key database,
// or empty. Unpacking an image stops when ctx is canceled.
func OpenLocalIPSW(ctx context.Context, name, pemDB string) (*LocalIPSW, error) {
	return openLocalIPSW(ctx, name, Options{PemDB: pemDB})
}

func openLocalIPSW(ctx context.Context, name string, opts Options) (*LocalIPSW, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	s := &Session{ctx: ctx, opts: opts}
	s.closers = append(s.closers, f)
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, errors.Join(fmt.Errorf("failed to read %s: %w", name, err), s.Close())
	}
	// The largest compressed image measured, 6.6 GB in a macOS 27.3 IPSW,
	// unpacks 2.5 times as fast as with compress/flate. The zip package still
	// verifies size and checksum.
	zr.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser {
		return flate.NewReader(r)
	})
	source := &Content{ReaderAt: f, Size: info.Size()}
	return &LocalIPSW{session: s, source: source, members: zr.File}, nil
}

// Close closes the IPSW and removes what was unpacked from it. Close every
// Image opened from it first.
func (a *LocalIPSW) Close() error { return a.session.Close() }

// LocalImage is one disk image of a LocalIPSW. Open may be called from several
// goroutines at once.
type LocalImage struct {
	Name     string
	source   io.ReaderAt
	size     int64
	key      []byte
	ctx      context.Context
	checksum uint32
	unpacked string // the temporary file of a compressed image
}

// Image finds the disk image a manifest calls name and resolves its key.
//
// An image stored in the archive is read where it is. That skips the ZIP
// checksum, which only a read of the whole member can verify. A compressed
// image is unpacked once to a temporary file, which takes its full size on
// disk until Close, and its checksum is verified.
func (a *LocalIPSW) Image(name string) (*LocalImage, error) {
	if err := a.session.ctx.Err(); err != nil {
		return nil, err
	}
	member, err := a.member(name)
	if err != nil {
		return nil, err
	}
	if err := refuseEncrypted(member); err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", name, err)
	}
	source, unpacked, err := a.backing(member)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", name, err)
	}
	image := &LocalImage{
		Name: member.Name, source: source, size: int64(member.UncompressedSize64),
		ctx: a.session.ctx, unpacked: unpacked, checksum: member.CRC32,
	}
	magic, err := probe(source, 0, int64(len(aea.Magic)))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", name, err)
	}
	if string(magic) != aea.Magic {
		return image, nil
	}
	image.key, err = aeaMetadataKey(&Content{ReaderAt: source, Size: image.size}, a.session.opts)
	if err != nil {
		return nil, fmt.Errorf("failed to get the AEA key of %s: %w", name, err)
	}
	return image, nil
}

// member prefers the exact name. Some manifests and archives differ in case
// or leave out the folder, so a single match on those terms is also taken.
func (a *LocalIPSW) member(name string) (*zip.File, error) {
	for _, same := range []func(string) bool{
		func(got string) bool { return got == name },
		func(got string) bool {
			return strings.EqualFold(got, name) || strings.EqualFold(path.Base(got), name)
		},
	} {
		matches := slices.DeleteFunc(slices.Clone(a.members), func(f *zip.File) bool {
			return f.FileInfo().IsDir() || !same(f.Name)
		})
		switch len(matches) {
		case 0:
		case 1:
			return matches[0], nil
		default:
			return nil, fmt.Errorf("the IPSW has %d members named %s", len(matches), name)
		}
	}
	return nil, fmt.Errorf("DMG %s NOT found in IPSW", name)
}

// refuseEncrypted looks at the first bytes alone, so that a compressed member
// is not unpacked in vain.
func refuseEncrypted(member *zip.File) error {
	in, err := member.Open()
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	var magic [len(dmg.EncryptedMagic)]byte
	if _, err := io.ReadFull(in, magic[:]); err != nil {
		return fmt.Errorf("failed to read the image header: %w", err)
	}
	if string(magic[:]) == dmg.EncryptedMagic {
		return ErrEncryptedImage
	}
	return nil
}

func (a *LocalIPSW) backing(member *zip.File) (io.ReaderAt, string, error) {
	if member.UncompressedSize64 > uint64(1<<63-1) {
		return nil, "", fmt.Errorf("invalid ZIP member size %d", member.UncompressedSize64)
	}
	if member.Method == zip.Store {
		source, err := a.section(member)
		return source, "", err
	}
	unpacked := &spool{
		session: a.session, size: int64(member.UncompressedSize64),
		open: func() (io.ReadCloser, error) { return openVerified(member) },
	}
	file, err := unpacked.fill(unpacked.size)
	if err != nil {
		return nil, "", errors.Join(fmt.Errorf("failed to unpack: %w", err), unpacked.Close())
	}
	a.session.closers = append(a.session.closers, unpacked)
	return file, file.Name(), nil
}

// openVerified opens a member whose checksum is verified at its end. The zip
// package takes a recorded checksum of zero for a missing one and skips it.
func openVerified(member *zip.File) (io.ReadCloser, error) {
	in, err := member.Open()
	if err != nil || member.CRC32 != 0 {
		return in, err
	}
	return struct {
		io.Reader
		io.Closer
	}{&checksumReader{in: in, hash: crc32.NewIEEE()}, in}, nil
}

// checksumReader ends with zip.ErrChecksum unless what it read has the
// checksum want.
type checksumReader struct {
	in   io.Reader
	hash hash.Hash32
	want uint32
}

func (r *checksumReader) Read(p []byte) (int, error) {
	n, err := r.in.Read(p)
	r.hash.Write(p[:n])
	if err == io.EOF && r.hash.Sum32() != r.want {
		err = zip.ErrChecksum
	}
	return n, err
}

func (a *LocalIPSW) section(member *zip.File) (io.ReaderAt, error) {
	if member.CompressedSize64 != member.UncompressedSize64 {
		return nil, fmt.Errorf("ZIP member is stored uncompressed but lists %d stored "+
			"and %d uncompressed bytes", member.CompressedSize64, member.UncompressedSize64)
	}
	offset, err := member.DataOffset()
	if err != nil {
		return nil, err
	}
	size := member.UncompressedSize64
	if offset < 0 || offset > a.source.Size || size > uint64(a.source.Size-offset) {
		return nil, fmt.Errorf("ZIP member of %d bytes at offset %d passes the archive's %d bytes",
			size, offset, a.source.Size)
	}
	return io.NewSectionReader(a.source, offset, int64(size)), nil
}

// Unpack writes the image to a new file in the folder dir and returns its
// path. The file has no AEA encryption and is named after the image. It is made
// from what Image found: neither the name nor the key is looked up again, and
// an image that is already unpacked is linked, not copied, where that works.
func (m *LocalImage) Unpack(dir string) (string, error) {
	name := filepath.Join(dir, strings.TrimSuffix(path.Base(m.Name), ".aea"))
	if err := m.unpackTo(name); err != nil {
		return "", m.failure("unpack", err)
	}
	return name, nil
}

// failure leaves out what the reader of the image or of its encryption said.
func (m *LocalImage) failure(step string, err error) error {
	return &imageError{step: step, name: m.Name, keyed: m.key != nil, cause: err}
}

func (m *LocalImage) unpackTo(name string) error {
	if err := m.ctx.Err(); err != nil {
		return err
	}
	if m.key == nil && m.unpacked != "" && os.Link(m.unpacked, name) == nil {
		return nil
	}
	in, err := m.plain()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, copyReader{ctx: m.ctx, Reader: in})
	return errors.Join(err, out.Close())
}

// plain reads the whole image and verifies it: AEA authenticates its content,
// any other image has the checksum of the archive.
func (m *LocalImage) plain() (io.Reader, error) {
	if m.key == nil {
		in := io.NewSectionReader(m.source, 0, m.size)
		return &checksumReader{in: in, hash: crc32.NewIEEE(), want: m.checksum}, nil
	}
	reader, err := aea.NewReader(m.source, m.size, m.key)
	if err != nil {
		return nil, err
	}
	return io.NewSectionReader(reader, 0, reader.Size()), nil
}

// Open opens a handle of its own on the image's file system. The error wraps
// ErrUnsupportedImage when no reader takes the image's format.
func (m *LocalImage) Open(opts ImageOpenOptions) (Image, uint64, error) {
	image, root, err := m.open(opts)
	if err != nil && !errors.Is(err, ErrUnsupportedImage) && m.hasPartitionMap() {
		err = fmt.Errorf("%w: Apple partition map: %w", ErrUnsupportedImage, err)
	}
	if err != nil {
		return nil, 0, m.failure("open", err)
	}
	return reportedImage{Image: image, name: m.Name}, root, nil
}

func (m *LocalImage) open(opts ImageOpenOptions) (Image, uint64, error) {
	switch reader := imageReader.(type) {
	case nil:
		image, err := m.openAPFS(opts)
		return image, types.ROOT_DIR_INO_NUM, err
	case ImageReaderWithOptions:
		return reader.OpenImageWithOptions(m.source, m.size, m.key, opts)
	default:
		return reader.OpenImage(m.source, m.size, m.key)
	}
}

// hasPartitionMap recognizes the one bare layout that predates GPT. A reader
// that does not know it finds no file system and calls the image damaged.
func (m *LocalImage) hasPartitionMap() bool {
	head, err := probe(m.source, 0, 1024)
	return err == nil && len(head) == 1024 &&
		string(head[:2]) == "ER" && string(head[512:514]) == "PM"
}

func (m *LocalImage) openAPFS(opts ImageOpenOptions) (Image, error) {
	source, size := m.source, m.size
	if m.key != nil {
		reader, err := aea.NewReader(source, size, m.key)
		if err != nil {
			return nil, err
		}
		source, size = reader, reader.Size()
	}
	source, size, err := udifVolume(source, size, opts.CacheBytes)
	if err != nil {
		return nil, err
	}
	source, size, err = APFSPartition(source, size)
	if errors.Is(err, errNoAPFSPartition) {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedImage, err)
	}
	if err != nil {
		return nil, err
	}
	if err := supportedVolume(source); err != nil {
		return nil, err
	}
	return OpenAPFS(source, size)
}

// udifVolume returns the file system partition of a UDIF image, whose decoded
// chunks it caches in cacheBytes. Any other image is returned unchanged.
func udifVolume(source io.ReaderAt, size, cacheBytes int64) (io.ReaderAt, int64, error) {
	if size < 512 {
		return nil, 0, io.ErrUnexpectedEOF
	}
	trailer, err := probe(source, size-512, 4)
	if err != nil {
		return nil, 0, err
	}
	if string(trailer) != "koly" {
		return source, size, nil
	}
	image, err := dmg.NewDMG(io.NewSectionReader(source, 0, size))
	if err != nil {
		return nil, 0, err
	}
	part, err := udifPartition(image)
	if err != nil {
		return nil, 0, err
	}
	// The image asks for this many buffers, which for 1 MiB chunks can come to
	// gigabytes for each handle.
	if cacheBytes > 0 {
		largest := uint64(1)
		for _, chunk := range part.Chunks {
			largest = max(largest, chunk.DiskLength)
		}
		part.BuffersNeeded = uint32(max(1, uint64(cacheBytes)/largest))
	}
	return part, int64(part.SectorCount) * 512, nil
}

func udifPartition(image *dmg.DMG) (*dmg.Partition, error) {
	for _, kind := range []string{"Apple_APFS", "Apple_HFS"} {
		if part, err := image.Partition(kind); err == nil {
			return part, nil
		}
	}
	if len(image.Partitions) != 1 {
		return nil, fmt.Errorf("%w: no file system among %d DMG partitions",
			ErrUnsupportedImage, len(image.Partitions))
	}
	return &image.Partitions[0], nil
}

// supportedVolume names the volumes OpenAPFS does not read, so that a caller
// can tell them from damaged ones.
func supportedVolume(source io.ReaderAt) error {
	head, err := probe(source, 0, types.NX_DEFAULT_BLOCK_SIZE)
	if err != nil {
		return err
	}
	if len(head) < types.NX_DEFAULT_BLOCK_SIZE {
		return io.ErrUnexpectedEOF
	}
	if string(head[32:36]) != types.NX_MAGIC {
		return foreignVolume(head)
	}
	if size := binary.LittleEndian.Uint32(head[36:]); size != types.NX_DEFAULT_BLOCK_SIZE {
		return otherBlockSize(source, size)
	}
	if n := volumeCount(head); n > 1 && types.VerifyChecksum(head) {
		return fmt.Errorf("%w: APFS with %d volumes", ErrUnsupportedImage, n)
	}
	return nil
}

// otherBlockSize tells a container with larger blocks from one whose block size
// is damaged: APFS allows powers of two in a fixed range, and the checksum of
// the superblock covers one whole block.
func otherBlockSize(source io.ReaderAt, size uint32) error {
	if size < types.NX_MINIMUM_BLOCK_SIZE || size > types.NX_MAXIMUM_BLOCK_SIZE ||
		size&(size-1) != 0 {
		return fmt.Errorf("invalid APFS block size %d", size)
	}
	block, err := probe(source, 0, int64(size))
	if err != nil {
		return err
	}
	if len(block) < int(size) {
		return io.ErrUnexpectedEOF
	}
	if !types.VerifyChecksum(block) {
		return errors.New("APFS superblock does not match its checksum")
	}
	return fmt.Errorf("%w: APFS with %d-byte blocks", ErrUnsupportedImage, size)
}

// foreignVolume leaves an unknown header to OpenAPFS, which reports it as
// damaged.
func foreignVolume(head []byte) error {
	if signature := string(head[1024:1026]); signature == "H+" || signature == "HX" {
		return fmt.Errorf("%w: HFS+", ErrUnsupportedImage)
	}
	return nil
}

func volumeCount(superblock []byte) int {
	count := 0
	for i := range types.NX_MAX_FILE_SYSTEMS {
		if binary.LittleEndian.Uint64(superblock[184+8*i:]) != 0 {
			count++
		}
	}
	return count
}

// maxImageHandles is where more handles stopped helping: whole caches copied
// on an 18-core Mac took 1.79 s with 4 handles and 1.48 s with 12 (iOS), and
// 3.67 s and 1.82 s (macOS).
const maxImageHandles = 12

// ImageHandles is how many handles to open for that many pieces of work.
func ImageHandles(work int) int {
	return max(1, min(work, runtime.GOMAXPROCS(0), maxImageHandles))
}
