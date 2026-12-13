package explore

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/blacktop/go-macho/pkg/xar"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/ota"
)

// Format labels, as shown to the user.
const (
	formatZIP     = "ZIP"
	formatAEA     = "AEA"
	formatDMG     = "DMG"
	formatAPFS    = "APFS"
	formatPKG     = "PKG"
	formatOTA     = "OTA"
	formatPayload = "PAYLOAD"
	formatIM4P    = "IM4P"
	formatMachO   = "Mach-O"
)

var payloadName = regexp.MustCompile(`^payload\.\d+`)

// FormatHint guesses from a file's name which format entering it will open.
// It is a label for a listing; Enter decides by content.
func FormatHint(name string) string {
	base := strings.ToLower(path.Base(name))
	switch {
	case payloadName.MatchString(base):
		return formatPayload
	case strings.HasSuffix(base, ".aea"):
		return formatAEA
	case strings.HasSuffix(base, ".dmg"):
		return formatDMG
	case strings.HasSuffix(base, ".ipsw"), strings.HasSuffix(base, ".zip"), strings.HasSuffix(base, ".ipa"):
		return formatZIP
	case strings.HasSuffix(base, ".pkg"), strings.HasSuffix(base, ".xar"):
		return formatPKG
	}
	return ""
}

// sniff names a file's format from its content, or returns "" when it is not
// one this package opens.
func sniff(content *Content, name string) string {
	head := make([]byte, 1024)
	n, _ := content.ReadAt(head, 0)
	head = head[:n]
	at := func(off int, magic string) bool {
		return len(head) >= off+len(magic) && string(head[off:off+len(magic)]) == magic
	}
	switch {
	case at(0, "PK\x03\x04"), at(0, "PK\x05\x06"):
		return formatZIP
	case at(0, aea.Magic):
		return formatAEA
	case at(0, "xar!"):
		return formatPKG
	case at(0, "pbz"):
		return formatPayload
	case at(0, "YAA1"), at(0, "AA01"):
		if payloadName.MatchString(path.Base(name)) {
			return formatPayload
		}
		return formatOTA
	case at(32, "NXSB"), at(512, "EFI PART"):
		return formatAPFS
	}
	if _, _, ok := im4pHeader(head, content.Size); ok {
		return formatIM4P
	}
	// A UDIF image is known by its trailer. Looking there on a sequential
	// source reads the whole file, so do it only where the name asks for it.
	if content.Size >= 512 && (content.Stream == nil || FormatHint(name) == formatDMG) {
		footer := make([]byte, 4)
		if _, err := content.ReadAt(footer, content.Size-512); err == nil && string(footer) == "koly" {
			return formatDMG
		}
	}
	return ""
}

// open opens content as what it holds: the root folder of an archive, or a
// Mach-O file's header and load commands. It looks inside an encrypted
// archive and an Image4 payload file for either. Anything else returns
// ErrNotArchive.
func (s *Session) open(name string, content *Content) (Entered, error) {
	format := sniff(content, name)
	inner, innerName := content, name
	switch format {
	case formatAEA:
		key, err := s.aeaKey(name, content)
		if err != nil {
			return Entered{}, fmt.Errorf("failed to get the AEA key: %w", err)
		}
		reader, err := aea.NewReader(content, content.Size, key)
		if err != nil {
			return Entered{}, err
		}
		inner, innerName = &Content{ReaderAt: reader, Size: reader.Size()}, strings.TrimSuffix(name, ".aea")
		if imageReader != nil {
			// An image reader takes the archive itself, with its key.
			if imageFormat := sniff(inner, innerName); imageFormat == formatDMG || imageFormat == formatAPFS {
				dir, innerFormat, err := s.image(imageFormat, content, key)
				return Entered{Dir: dir, Format: format + " › " + innerFormat}, err
			}
		}
	case formatIM4P:
		var err error
		if inner, err = im4pContent(content); err != nil {
			return Entered{}, err
		}
	case "":
		if !isMachO(content) {
			return Entered{}, ErrNotArchive
		}
		arches, err := readMachO(content)
		return Entered{Format: formatMachO, MachO: arches}, err
	default:
		dir, format, err := s.archive(format, content)
		return Entered{Dir: dir, Format: format}, err
	}
	entered, err := s.open(innerName, inner)
	entered.Format = format + " › " + entered.Format
	return entered, err
}

// archive opens content as the root folder of an archive of the given
// format. It returns the format with what a disk image holds added to it.
func (s *Session) archive(format string, content *Content) (dir Dir, _ string, err error) {
	switch format {
	case formatZIP:
		zr, err := zip.NewReader(content, content.Size)
		if err != nil {
			return nil, "", err
		}
		return newZipDir(s, zr, content), format, nil
	case formatDMG, formatAPFS:
		return s.image(format, content, nil)
	case formatPKG:
		dir, err = newPkgDir(s, content)
	case formatOTA:
		dir, err = newOTADir(s, content)
	case formatPayload:
		dir, err = newPayloadDir(s, content)
	default:
		return nil, "", ErrNotArchive
	}
	return dir, format, err
}

// im4pHeader reads the start of an Image4 payload file: a DER sequence of the
// string "IM4P", a type, a description and the payload as one octet string.
// It returns where the payload's bytes start and how many there are. A payload
// that reaches past the file's total bytes is not one.
func im4pHeader(head []byte, total int64) (offset, size int64, ok bool) {
	rest, _, ok := derValue(head, 0x30)
	if !ok {
		return 0, 0, false
	}
	rest, tag, ok := derString(rest)
	if !ok || tag != "IM4P" {
		return 0, 0, false
	}
	for range 2 { // the type and the description
		if rest, _, ok = derString(rest); !ok {
			return 0, 0, false
		}
	}
	payload, size, ok := derValue(rest, 0x04)
	offset = int64(len(head) - len(payload))
	return offset, size, ok && size <= total-offset
}

// im4pContent returns what an Image4 payload file holds as a content of its
// own. A payload stored as it is, such as a restore ramdisk, is read in
// place. A compressed one is read whole and decompressed in memory.
func im4pContent(content *Content) (*Content, error) {
	head := make([]byte, 1024)
	n, _ := content.ReadAt(head, 0)
	offset, size, ok := im4pHeader(head[:n], content.Size)
	if !ok {
		return nil, ErrNotArchive
	}
	start := make([]byte, 16)
	n, _ = content.ReadAt(start, offset)
	lzss, _ := magic.IsLZSS(start[:n])
	lzfse, _ := magic.IsLZFSE(start[:n])
	if !lzss && !lzfse {
		inner := &Content{ReaderAt: io.NewSectionReader(content, offset, size), Size: size}
		if content.Stream != nil {
			// Still a sequential source: reading its end reads all of it.
			inner.Stream = func() (io.ReadCloser, error) {
				return io.NopCloser(io.NewSectionReader(content, offset, size)), nil
			}
		}
		return inner, nil
	}
	stream, err := content.stream()
	if err != nil {
		return nil, err
	}
	file := make([]byte, content.Size)
	_, err = io.ReadFull(stream, file)
	if err = errors.Join(err, stream.Close()); err != nil {
		return nil, fmt.Errorf("failed to read the Image4 payload: %w", err)
	}
	payload, err := img4.ParsePayload(file)
	if err != nil {
		return nil, err
	}
	data, err := payload.GetData()
	if err != nil {
		return nil, fmt.Errorf("failed to decompress the Image4 payload: %w", err)
	}
	return &Content{ReaderAt: bytes.NewReader(data), Size: int64(len(data))}, nil
}

// derValue reads the header of the DER value at the start of b, which must
// have the given tag. It returns what follows the header and the length the
// header declares, which may reach past b.
func derValue(b []byte, tag byte) (rest []byte, length int64, ok bool) {
	if len(b) < 2 || b[0] != tag {
		return nil, 0, false
	}
	if b[1] < 0x80 {
		return b[2:], int64(b[1]), true
	}
	count := int(b[1] & 0x7f)
	// A length of more than 7 bytes does not fit a file offset.
	if count == 0 || count > 7 || len(b) < 2+count {
		return nil, 0, false
	}
	for _, digit := range b[2 : 2+count] {
		length = length<<8 | int64(digit)
	}
	return b[2+count:], length, true
}

// derString reads the IA5 string at the start of b and returns what follows.
func derString(b []byte) (rest []byte, value string, ok bool) {
	rest, length, ok := derValue(b, 0x16)
	if !ok || length > int64(len(rest)) {
		return nil, "", false
	}
	return rest[length:], string(rest[:length]), true
}

func aeaMetadataKey(content *Content, opts Options) ([]byte, error) {
	metadata, err := aea.ReadMetadata(content, content.Size)
	if err != nil {
		return nil, err
	}
	return metadata.SymmetricKey(nil, opts.PemDB, opts.Proxy, opts.Insecure)
}

// newZipDir lists a ZIP archive. source is the archive's own bytes, which
// stored members are read from directly.
func newZipDir(s *Session, zr *zip.Reader, source io.ReaderAt) Dir {
	root := newNode()
	for _, f := range zr.File {
		entry := Entry{Size: int64(f.UncompressedSize64), Mode: f.Mode(), ModTime: f.Modified, ref: f}
		if f.FileInfo().IsDir() {
			entry.Kind = Folder
		}
		root.add(f.Name, entry)
	}
	return &treeDir{node: root, open: func(e Entry) (*Content, error) {
		f := e.ref.(*zip.File)
		size := int64(f.UncompressedSize64)
		if f.Method == zip.Store {
			offset, err := f.DataOffset()
			if err != nil {
				return nil, err
			}
			return &Content{ReaderAt: io.NewSectionReader(source, offset, size), Size: size}, nil
		}
		return s.sequential(size, f.Open), nil
	}}
}

// imageDir is one folder of a disk image's file system.
type imageDir struct {
	image Image
	id    uint64
}

// List reads the directory's own records, which hold names, ids and types.
// Sizes and modes are in each entry's inode; Stat reads one.
func (d *imageDir) List() ([]Entry, error) {
	items, err := d.image.ReadDir(d.id)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(items))
	for _, item := range items {
		entries = append(entries, Entry{Name: item.Name, Kind: item.Kind, Size: -1, ref: item.ID})
	}
	return entries, nil
}

func (d *imageDir) Enter(e Entry) (Dir, error) {
	return &imageDir{image: d.image, id: e.ref.(uint64)}, nil
}

func (d *imageDir) Open(e Entry) (*Content, error) {
	if e.Kind != File {
		return nil, fmt.Errorf("%s is not a regular file", e.Name)
	}
	file, size, err := d.image.Open(e.ref.(uint64))
	if err != nil {
		return nil, err
	}
	return &Content{ReaderAt: file, Size: size}, nil
}

func (d *imageDir) Stat(e Entry) (Entry, error) {
	id := e.ref.(uint64)
	info, err := d.image.Stat(id)
	if err != nil {
		return e, err
	}
	e.Mode, e.ModTime = info.Mode, info.ModTime
	if e.Kind == File {
		e.Size = info.Size
	}
	if e.Kind == Link {
		e.Link, err = d.image.Readlink(id)
	}
	return e, err
}

func newPkgDir(s *Session, content *Content) (Dir, error) {
	reader, err := xar.NewReader(content, content.Size)
	if err != nil {
		return nil, err
	}
	root := newNode()
	for _, f := range reader.Files {
		entry := Entry{Size: f.Size, Mode: fs.FileMode(f.Info.Mode).Perm(), ModTime: time.Unix(f.Info.Mtime, 0), ref: f}
		if f.Type == xar.FileTypeDirectory {
			entry.Kind = Folder
		}
		root.add(f.Name, entry)
	}
	return &treeDir{node: root, open: func(e Entry) (*Content, error) {
		f := e.ref.(*xar.File)
		return s.sequential(f.Size, f.Open), nil
	}}, nil
}

func newOTADir(s *Session, content *Content) (Dir, error) {
	archive, err := ota.NewOTA(content, content.Size)
	if err != nil {
		return nil, err
	}
	root := newNode()
	for _, f := range archive.Files() {
		entry := Entry{Size: f.Size(), Mode: f.Mode(), ModTime: f.ModTime(), ref: f}
		if f.IsDir() {
			entry.Kind = Folder
		}
		root.add(f.Name(), entry)
	}
	return &treeDir{node: root, open: func(e Entry) (*Content, error) {
		f := e.ref.(*ota.File)
		if section, ok := f.Section(); ok {
			return &Content{ReaderAt: section, Size: section.Size()}, nil
		}
		return s.sequential(f.Size(), func() (io.ReadCloser, error) { return f.Open(false) }), nil
	}}, nil
}

// newPayloadDir lists one payloadv2 member. A file in it is read by unpacking
// that one file into the session's temp folder.
func newPayloadDir(s *Session, member *Content) (Dir, error) {
	in, err := member.stream()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	root := newNode()
	err = ota.ListPayload(in, member.Size, func(p ota.PayloadEntry) error {
		entry := Entry{Size: int64(p.Size), Mode: fs.FileMode(p.Mode).Perm(), ModTime: p.ModTime, Link: p.Link, ref: p.Path}
		switch p.Type {
		case 'D':
			entry.Kind = Folder
		case 'L':
			entry.Kind = Link
		case 'F':
		default:
			return nil // device nodes, sockets and metadata have no place in the tree
		}
		root.add(p.Path, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &treeDir{
		node: root, slow: true,
		open: func(e Entry) (*Content, error) { return s.payloadFile(member, e.ref.(string)) },
		bulk: func(folder *node, dst string) (int, error) { return payloadFolder(member, folder, dst) },
	}, nil
}

// payloadFolder stages one payload folder inside dst so a new folder can
// be moved into place with one rename after links have been removed.
func payloadFolder(member *Content, folder *node, dst string) (files int, err error) {
	if folder == nil {
		return 0, errors.New("no such folder in this payload")
	}
	stage, err := os.MkdirTemp(dst, ".ipsw_explore")
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(stage)) }()
	in, err := member.stream()
	if err != nil {
		return 0, err
	}
	defer in.Close()
	if err := ota.ExtractPayload(in, member.Size, stage, folder.path); err != nil {
		return 0, err
	}
	target := filepath.Join(dst, folder.entry.Name)
	info, err := os.Lstat(target)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return movePayloadFolder(filepath.Join(stage, filepath.FromSlash(folder.path)), target)
	case err != nil:
		return 0, err
	case !info.IsDir():
		return 0, fmt.Errorf("cannot extract folder into %s: not a directory", target)
	}
	return mergePayloadFolder(dst, path.Join(filepath.Base(stage), folder.path))
}

func movePayloadFolder(staged, target string) (int, error) {
	files := 0
	err := filepath.WalkDir(staged, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return os.Remove(name)
		}
		files++
		return nil
	})
	if err != nil {
		return 0, err
	}
	if err := os.Rename(staged, target); err != nil {
		return 0, err
	}
	return files, nil
}

// mergePayloadFolder replaces only the staged files, leaving unrelated files
// in the existing destination intact. Both paths stay below the output root.
func mergePayloadFolder(dst, staged string) (files int, err error) {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	prefix := path.Dir(staged) + "/"
	err = fs.WalkDir(root.FS(), staged, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.FromSlash(strings.TrimPrefix(name, prefix))
		if d.IsDir() {
			return root.MkdirAll(to, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := root.Rename(filepath.FromSlash(name), to); err != nil {
			return err
		}
		files++
		return nil
	})
	return files, err
}

func (s *Session) payloadFile(member *Content, name string) (*Content, error) {
	tmp, err := s.tempDir()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(tmp, "payload")
	if err != nil {
		return nil, err
	}
	in, err := member.stream()
	if err != nil {
		return nil, err
	}
	defer in.Close()
	if err := ota.ExtractPayload(in, member.Size, dir, name); err != nil {
		return nil, err
	}
	// Opened through a root, so an entry unpacked as a link cannot lead
	// outside dir.
	f, err := os.OpenInRoot(dir, filepath.FromSlash(name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s is stored as a link to another file in this payload", path.Base(name))
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	done := closeFunc(func() error { return errors.Join(f.Close(), os.RemoveAll(dir)) })
	return &Content{ReaderAt: f, Size: info.Size(), closer: done}, nil
}
