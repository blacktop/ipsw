package explore

import (
	"archive/zip"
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

	apfs "github.com/blacktop/go-apfs"
	"github.com/blacktop/go-apfs/pkg/disk/dmg"
	"github.com/blacktop/go-apfs/types"
	"github.com/blacktop/go-macho/pkg/xar"
	"github.com/blacktop/ipsw/internal/commands/extract"
	"github.com/blacktop/ipsw/pkg/aea"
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

// archive opens content as the root folder of the archive it holds.
func (s *Session) archive(name string, content *Content) (Dir, string, error) {
	switch format := sniff(content, name); format {
	case formatZIP:
		zr, err := zip.NewReader(content, content.Size)
		if err != nil {
			return nil, "", err
		}
		return newZipDir(s, zr, content), format, nil
	case formatAEA:
		key, err := s.aeaKey(name, content)
		if err != nil {
			return nil, "", fmt.Errorf("failed to get the AEA key: %w", err)
		}
		reader, err := aea.NewReader(content, content.Size, key)
		if err != nil {
			return nil, "", err
		}
		inner := &Content{ReaderAt: reader, Size: reader.Size()}
		dir, innerFormat, err := s.archive(strings.TrimSuffix(name, ".aea"), inner)
		return dir, format + " › " + innerFormat, err
	case formatDMG:
		image, err := dmg.NewDMG(io.NewSectionReader(content, 0, content.Size))
		if err != nil {
			return nil, "", err
		}
		if err := image.Load(); err != nil {
			return nil, "", err
		}
		// Reads are relative to the image's APFS partition; the whole-image
		// size is an upper bound that the APFS reader clamps.
		dir, err := newAPFSDir(image, int64(image.GetSize()))
		return dir, format + " › " + formatAPFS, err
	case formatAPFS:
		dir, err := newAPFSDir(content, content.Size)
		return dir, format, err
	case formatPKG:
		dir, err := newPkgDir(s, content)
		return dir, format, err
	case formatOTA:
		dir, err := newOTADir(s, content)
		return dir, format, err
	case formatPayload:
		dir, err := newPayloadDir(s, content)
		return dir, format, err
	}
	return nil, "", ErrNotArchive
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

type apfsDir struct {
	fs *apfs.Reader
	id uint64
}

func newAPFSDir(source io.ReaderAt, size int64) (Dir, error) {
	source, size, err := extract.APFSPartition(source, size)
	if err != nil {
		return nil, err
	}
	filesystem, err := apfs.OpenReader(source, size)
	if err != nil {
		return nil, err
	}
	return &apfsDir{fs: filesystem, id: types.ROOT_DIR_INO_NUM}, nil
}

// List reads the directory's own records, which hold names, ids and types.
// Sizes and modes are in each entry's inode; Stat reads one.
func (d *apfsDir) List() ([]Entry, error) {
	items, err := d.fs.ReadDirID(d.id)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(items))
	for _, item := range items {
		entry := Entry{Name: item.Name, Size: -1, ref: item.ID}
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

func (d *apfsDir) Enter(e Entry) (Dir, error) {
	return &apfsDir{fs: d.fs, id: e.ref.(uint64)}, nil
}

func (d *apfsDir) Open(e Entry) (*Content, error) {
	if e.Kind != File {
		return nil, fmt.Errorf("%s is not a regular file", e.Name)
	}
	file, err := d.fs.OpenFileID(e.ref.(uint64))
	if err != nil {
		return nil, err
	}
	return &Content{ReaderAt: file, Size: file.Size}, nil
}

func (d *apfsDir) Stat(e Entry) (Entry, error) {
	id := e.ref.(uint64)
	info, err := d.fs.StatID(id)
	if err != nil {
		return e, err
	}
	e.Mode = info.Mode
	if e.Kind == Link {
		e.Link, err = d.fs.Readlink(id)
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

// payloadFolder unpacks one folder of a payload below dst. It is staged
// inside dst, so putting it in place is a rename on one file system.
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
	staged := filepath.Join(stage, filepath.FromSlash(folder.path))
	err = filepath.WalkDir(staged, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files++
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return files, os.Rename(staged, filepath.Join(dst, folder.entry.Name))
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
