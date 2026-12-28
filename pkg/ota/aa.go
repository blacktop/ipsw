package ota

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/spawn"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/bom"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/ota/lzraven"
	"github.com/blacktop/ipsw/pkg/ota/pbzx"
	"github.com/blacktop/ipsw/pkg/ota/ridiff"
	"github.com/blacktop/ipsw/pkg/ota/yaa"
	"github.com/dustin/go-humanize"
	"golang.org/x/exp/maps"
	"golang.org/x/sys/execabs"
)

// ErrCryptexNotFound is returned by ExtractCryptex when the OTA
// does not contain a matching cryptex member.
var ErrCryptexNotFound = errors.New("cryptex not found")

var (
	reOTADeviceTreeIm4p = regexp.MustCompile(`.*DeviceTree.*im4p$`)
	reOTAInfoPlist      = regexp.MustCompile(`^Info\.plist$`)
	reOTAAssetDataInfo  = regexp.MustCompile(`^AssetData/Info\.plist$`)
	reOTARestorePlist   = regexp.MustCompile(`Restore\.plist$`)
	reOTABuildManifest  = regexp.MustCompile(`BuildManifest\.plist$`)
	reOTASystemVersion  = regexp.MustCompile(`SystemVersion\.plist$`)
	// Numbered arm64e variants ship as delta cryptexes named after their base,
	// e.g. cryptex-system-arm64e.x1 (see CryptexDeltaBase).
	reOTADscCryptex = regexp.MustCompile(`^cryptex-system-(arm64(_32|e(\.x[0-9]+)?)?|x86_64h?|rosetta)$`)
	// reAnySystemCryptex selects a system cryptex when the caller named no
	// architecture. arm64_32 must be present: `arm64e?` cannot match it, so a
	// watchOS OTA carrying only cryptex-system-arm64_32 would otherwise report
	// "cryptex not found" unless the arch was passed explicitly.
	reAnySystemCryptex = regexp.MustCompile(`cryptex-system-(arm64(_32|e(\.x[0-9]+)?)?|x86_64h?)$`)
)

type File struct {
	name  string
	isDir bool
	isDup bool

	entry *yaa.Entry
	zfile *zip.File
}

// A Reader serves content from a Apple Archive.
type Reader struct {
	r  io.ReaderAt
	zr *zip.Reader

	zfiles []*zip.File
	yaa    *yaa.YAA

	isZip bool

	// fileList is a list of files sorted by ename,
	// for use by the Open method.
	fileListOnce sync.Once
	fileList     []*File
	bomFiles     []fs.FileInfo

	payloadMapOnce sync.Once
	payloadMap     map[string]string
}

type AA struct {
	f *os.File
	Reader
}

// Config holds optional configuration for opening OTA files
type Config struct {
	// SymmetricKey is the base64-encoded AEA symmetric encryption key
	SymmetricKey string
	// Proxy to use when fetching AEA keys
	Proxy string
	// Insecure allows insecure connections when fetching AEA keys
	Insecure bool
}

func getKeyFromName(name string) (string, error) {
	_, rest, ok := strings.Cut(name, "[")
	if !ok {
		return "", fmt.Errorf("begining of KEY '[' not found in '%s'", name)
	}
	key, _, ok := strings.Cut(rest, "]")
	if !ok {
		return "", fmt.Errorf("end of KEY ']' not found in '%s'", name)
	}
	key = strings.ReplaceAll(key, "-", "+")
	key = strings.ReplaceAll(key, "_", "/")
	return key, nil
}

func NewOTA(r io.ReaderAt, size int64) (*AA, error) {
	var err error
	f := new(AA)
	if f.isZip, err = magic.IsZipData(io.NewSectionReader(r, 0, 4)); err != nil {
		return nil, err
	} else if f.isZip { // check if file is a zip
		f.isZip = true
		if err := f.initZip(r, size); err != nil {
			return nil, err
		}
	} else {
		if err := f.init(r, size); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Open opens an OTA file with optional configuration
// If conf is nil, default configuration is used (automatic key lookup)
//
// An AEA-encrypted OTA is read in place: only the parts that are used are
// decrypted, and damage in the rest is not detected.
func Open(name string, conf *Config) (*AA, error) {
	if conf == nil {
		conf = &Config{}
	}
	isAEA, err := magic.IsAEA(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, wrapPhase(PhaseOTAOpen, "", err)
	}
	a, err := openFile(f, isAEA, conf)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	a.f = f
	return a, nil
}

func openFile(f *os.File, isAEA bool, conf *Config) (*AA, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, wrapPhase(PhaseOTAOpen, "", err)
	}
	var archive io.ReaderAt = f
	size := fi.Size()
	if isAEA {
		plain, err := openAEA(f, size, conf)
		if err != nil {
			return nil, wrapPhase(PhaseAEADecrypt, "", fmt.Errorf(
				"failed to decrypt AEA: %w (try providing --key-val, --key-db, "+
					"or ensure you're online for automatic key lookup)", err))
		}
		archive, size = plain, plain.Size()
	}
	a, err := NewOTA(archive, size)
	if err != nil {
		return nil, wrapPhase(PhaseOTAOpen, "", err)
	}
	return a, nil
}

func openAEA(f *os.File, size int64, conf *Config) (*aea.Reader, error) {
	key, err := symmetricKey(f, size, conf)
	if err != nil {
		return nil, err
	}
	return aea.NewReader(f, size, key)
}

// symmetricKey takes the key from conf, else from the file name, else looks it
// up from the archive's metadata.
func symmetricKey(f *os.File, size int64, conf *Config) ([]byte, error) {
	encoded := conf.SymmetricKey
	if encoded == "" {
		// An error means that the name holds no key.
		encoded, _ = getKeyFromName(f.Name())
	}
	if encoded != "" {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("failed to decode base64 sym key: %w", err)
		}
		return key, nil
	}
	log.Debug("No key in filename, will attempt automatic key lookup from AEA metadata")
	metadata, err := aea.ReadMetadata(f, size)
	if err != nil {
		return nil, fmt.Errorf("failed to read AEA metadata: %w", err)
	}
	return metadata.SymmetricKey(nil, "", conf.Proxy, conf.Insecure)
}

func (a *AA) Info() (*info.Info, error) {
	var pfiles []fs.File
	for _, file := range a.Files() {
		switch {
		case reOTADeviceTreeIm4p.MatchString(file.Name()):
			fallthrough
		case reOTAInfoPlist.MatchString(file.Name()):
			fallthrough
		case reOTAAssetDataInfo.MatchString(file.Name()):
			fallthrough
		case reOTARestorePlist.MatchString(file.Name()):
			fallthrough
		case reOTABuildManifest.MatchString(file.Name()):
			fallthrough
		case reOTASystemVersion.MatchString(file.Name()):
			f, err := a.Open(file.Name(), true)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			pfiles = append(pfiles, f)
		}
	}
	if len(pfiles) == 0 {
		return nil, fmt.Errorf("no plist files found")
	}
	return info.ParseOTAFiles(pfiles)
}

// Close closes the AA file, rendering it unusable for I/O.
func (a *AA) Close() error {
	return a.f.Close()
}

func (r *Reader) initZip(rdr io.ReaderAt, size int64) (err error) {
	r.zr, err = zip.NewReader(rdr, size)
	if err != nil {
		return err
	}
	r.zfiles = r.zr.File
	return nil
}

func (r *Reader) init(rdr io.ReaderAt, size int64) (err error) {
	r.r = rdr
	r.yaa = &yaa.YAA{}
	rs := io.NewSectionReader(rdr, 0, size)
	err = r.yaa.Parse(rs)
	// An OTA that was cut short still lists the file the cut is in, and opening
	// that file fails. A cut in ECC data or attributes is refused, and so is one
	// inside a nested archive, which comes wrapped.
	if cut, ok := err.(*yaa.ExtentError); ok && cut.Entry.Err() != nil &&
		cut.Entry.Type == yaa.RegularFile && cut.Entry.Size <= math.MaxInt64 {
		r.yaa.Entries = append(r.yaa.Entries, cut.Entry)
		return nil
	}
	return err
}

// toValidName coerces name to be a valid name for fs.FS.Open.
func toValidName(name string) string {
	name = strings.ReplaceAll(name, `\`, `/`)
	p := path.Clean(name)
	p = strings.TrimPrefix(p, "/")
	for strings.HasPrefix(p, "../") {
		p = p[len("../"):]
	}
	return p
}

func (r *Reader) initFileList() (ferr error) {
	r.fileListOnce.Do(func() {
		// files and knownDirs map from a file/directory name
		// to an index into the r.fileList entry that we are
		// building. They are used to mark duplicate entries.
		files := make(map[string]int)
		knownDirs := make(map[string]int)

		// dirs[name] is true if name is known to be a directory,
		// because it appears as a prefix in a path.
		dirs := make(map[string]bool)

		for _, file := range r.zfiles {
			isDir := len(file.Name) > 0 && file.Name[len(file.Name)-1] == '/'
			name := toValidName(file.Name)
			if name == "" {
				continue
			}

			if idx, ok := files[name]; ok {
				r.fileList[idx].isDup = true
				continue
			}
			if idx, ok := knownDirs[name]; ok {
				r.fileList[idx].isDup = true
				continue
			}

			for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
				dirs[dir] = true
			}

			idx := len(r.fileList)
			entry := &File{
				name:  name,
				zfile: file,
				isDir: isDir,
			}
			r.fileList = append(r.fileList, entry)
			if isDir {
				knownDirs[name] = idx
			} else {
				files[name] = idx
			}
			if strings.EqualFold(filepath.Base(file.Name), "post.bom") {
				zr, err := file.Open()
				if err != nil {
					ferr = err
					return
				}
				bdata, err := io.ReadAll(zr)
				if err != nil {
					ferr = err
					return
				}
				bom, err := bom.New(bytes.NewReader(bdata))
				if err != nil {
					ferr = err
					return
				}
				bfiles, err := bom.GetPaths()
				if err != nil {
					ferr = err
					return
				}
				r.bomFiles = bfiles
			}
		}
		for dir := range dirs {
			if _, ok := knownDirs[dir]; !ok {
				if idx, ok := files[dir]; ok {
					r.fileList[idx].isDup = true
				} else {
					entry := &File{
						name:  dir,
						zfile: nil,
						isDir: true,
					}
					r.fileList = append(r.fileList, entry)
				}
			}
		}
		if r.yaa != nil {
			for _, entry := range r.yaa.Entries {
				if entry.Type != yaa.RegularFile && entry.Type != yaa.Directory {
					continue
				}
				name := toValidName(entry.Path)
				if name == "" {
					continue
				}
				if idx, ok := files[name]; ok {
					r.fileList[idx].isDup = true
					continue
				}
				if idx, ok := knownDirs[name]; ok {
					r.fileList[idx].isDup = true
					continue
				}
				for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
					dirs[dir] = true
				}
				idx := len(r.fileList)
				entry := &File{
					name:  name,
					entry: entry,
					isDir: entry.IsDir(),
				}
				r.fileList = append(r.fileList, entry)
				if entry.IsDir() {
					knownDirs[name] = idx
				} else {
					files[name] = idx
				}
			}
			// add BOM files
			bomFiles, err := r.yaa.PostBOM()
			if err != nil {
				if !errors.Is(err, yaa.ErrPostBomNotFound) {
					ferr = err
					return
				}
			} else {
				r.bomFiles = bomFiles
			}
		}

		sort.Slice(r.fileList, func(i, j int) bool { return fileEntryLess(r.fileList[i].name, r.fileList[j].name) })
	})

	return ferr
}

func (r *Reader) initPayloadMap() (perr error) {
	r.payloadMapOnce.Do(func() {
		pre := regexp.MustCompile(`^payload.\d+$`)
		r.payloadMap = make(map[string]string)
		for _, file := range r.Files() {
			if file.isDir || !pre.MatchString(file.Base()) {
				continue
			}
			first, err := r.firstPayloadPath(file)
			if err != nil {
				perr = err
				return
			}
			if first != "" {
				r.payloadMap[file.Name()] = first
			}
		}
	})

	return
}

// firstPayloadPath decodes the first block of a payload, and returns the path of
// the first file that starts in it, or "" when there is none.
func (r *Reader) firstPayloadPath(file *File) (string, error) {
	f, err := r.Open(file.Name(), false)
	if err != nil {
		return "", err
	}
	defer f.Close()
	block, err := decodeFirstBlock(f)
	if err != nil {
		return "", err
	}
	aa := &yaa.YAA{}
	err = aa.Parse(bytes.NewReader(block))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("failed to parse payload: %v", err)
	}
	if cut, ok := errors.AsType[*yaa.ExtentError](err); ok { // it goes on in the next block
		aa.Entries = append(aa.Entries, cut.Entry)
	}
	for _, entry := range aa.Entries {
		if hasData(entry) {
			return entry.Path, nil
		}
	}
	return "", nil
}

func hasData(entry *yaa.Entry) bool {
	return entry.Type == yaa.RegularFile && entry.Path != "" && entry.Size > 0
}

// decodeFirstBlock decodes the first block of a pbzx stream.
func decodeFirstBlock(r io.Reader) ([]byte, error) {
	var header pbzx.Header
	if err := binary.Read(r, binary.BigEndian, &header); err != nil {
		return nil, fmt.Errorf("failed to read pbzx header: %v", err)
	}
	if header.DeflateSize > math.MaxInt64 {
		return nil, fmt.Errorf("invalid pbzx block size: %d", header.DeflateSize)
	}
	var block, decoded bytes.Buffer
	if err := binary.Write(&block, binary.BigEndian, &header); err != nil {
		return nil, fmt.Errorf("failed to write pbzx header: %v", err)
	}
	if _, err := io.CopyN(&block, r, int64(header.DeflateSize)); err != nil {
		return nil, fmt.Errorf("failed to read pbzx block: %v", err)
	}
	err := pbzx.Extract(context.Background(), &block, &decoded, runtime.NumCPU())
	return decoded.Bytes(), err
}

func fileEntryLess(x, y string) bool {
	xdir, xelem, _ := split(x)
	ydir, yelem, _ := split(y)
	return xdir < ydir || xdir == ydir && xelem < yelem
}

func (r *Reader) Files() []*File {
	r.initFileList()
	return r.fileList
}

func (r *Reader) PostFiles() []fs.FileInfo {
	r.initFileList()
	return r.bomFiles
}

// GetPayloadFiles extracts every file matching pattern from the OTA's
// payloadv2 members into output.
//
// It exists to keep the pre-callback signature compiling for downstream Go
// consumers. New callers that need the destination path of each materialized
// file should use [Reader.GetPayloadFilesWithCallback] instead.
func (r *Reader) GetPayloadFiles(pattern, payloadRange, output string) error {
	return r.GetPayloadFilesWithCallback(pattern, payloadRange, output, nil)
}

// GetPayloadFilesWithCallback extracts every file matching pattern from the
// OTA's payloadv2 members into output, then recreates the hardlink names
// payloadv2/links.txt lists for them (see [linkPayloadNames]). onFile, when
// non-nil, is called with the destination path of each materialized file;
// callers extracting the entire filesystem pass nil to avoid accumulating one
// string per OTA member.
func (r *Reader) GetPayloadFilesWithCallback(pattern, payloadRange, output string, onFile func(dst string)) error {
	r.initFileList()
	// The reported paths are clean, and "link/.." is not the link's parent.
	output = filepath.Clean(output)
	payloads, err := r.payloadsInRange(payloadRange)
	if err != nil {
		return wrapPhase(PhasePayloadExtract, "", err)
	}
	if len(payloads) > 0 {
		if err := r.checkPayloadCodec(payloads[0]); err != nil {
			return wrapPhase(PhasePayloadExtract, payloads[0].Base(), err)
		}
	}
	var errs []error
	for _, file := range payloads {
		if err := r.getPayloadFile(file, pattern, output, onFile); err != nil {
			errs = append(errs, wrapPhase(PhasePayloadExtract, file.Base(), err))
		}
	}
	if err := r.linkPayloadNames(pattern, output, onFile); err != nil {
		errs = append(errs, wrapPhase(PhasePayloadExtract, payloadLinksName, err))
	}
	return errors.Join(errs...)
}

// payloadsInRange returns the members whose base name matches the regex
// payloadRange, or every payload when it is empty.
func (r *Reader) payloadsInRange(payloadRange string) ([]*File, error) {
	// payloadRange comes straight from --range, so it must never panic.
	pre, err := regexp.Compile(cmp.Or(payloadRange, `^payload.\d+$`))
	if err != nil {
		return nil, fmt.Errorf("failed to compile payload range regex '%s': %w", payloadRange, err)
	}
	var payloads []*File
	for _, file := range r.Files() {
		if !file.isDir && pre.MatchString(file.Base()) {
			payloads = append(payloads, file)
		}
	}
	return payloads, nil
}

// payloadLinksName is the payloadv2 manifest of hardlink groups. Each "=path"
// line names a file the payload members carry; the "+path" lines after it are
// that file's other names on the installed system. The members never carry
// those names (an OTA may pick a different carrier for the same group than the
// build before it), so without this manifest an extracted payload filesystem
// is missing them.
const payloadLinksName = "payloadv2/links.txt"

// linkPayloadNames recreates the hardlink names the OTA's links.txt lists, for
// every name matching pattern whose carrier is present under output. An OTA
// without the manifest has nothing to link.
func (r *Reader) linkPayloadNames(pattern, output string, onFile func(dst string)) error {
	var member *File
	for _, file := range r.Files() {
		if !file.isDir && strings.HasSuffix(file.Name(), payloadLinksName) {
			member = file
			break
		}
	}
	if member == nil {
		return nil
	}
	match, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("failed to compile pattern '%s': %w", pattern, err)
	}
	f, err := r.Open(member.Name(), false)
	if err != nil {
		return err
	}
	defer f.Close()
	linked, skipped, err := linkPayloadNames(f, match, output, onFile)
	if skipped > 0 {
		utils.Indent(log.Warn, 2)(fmt.Sprintf(
			"%d hardlink names skipped because their carrier file was not extracted (widen the pattern to include it)", skipped))
	}
	utils.Indent(log.Debug, 2)(fmt.Sprintf("Linked %d hardlink names from %s", linked, payloadLinksName))
	return err
}

// linkPayloadNames applies a links.txt manifest to the tree under output and
// returns how many names it linked and how many it skipped for lack of an
// extracted carrier. A name the tree already holds is left as extracted.
func linkPayloadNames(links io.Reader, match *regexp.Regexp, output string, onFile func(dst string)) (linked, skipped int, err error) {
	out, err := openOutput(output)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil // Nothing was extracted, so there is nothing to link.
	}
	if err != nil {
		return 0, 0, err
	}
	defer func() { err = errors.Join(err, out.Close()) }()

	linker := payloadLinker{match: match, onFile: onFile}
	linker.carrier = payloadCarrier{out: out, output: output}
	sc := bufio.NewScanner(links)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		if err := linker.line(sc.Text()); err != nil {
			return linker.linked, linker.skipped, fmt.Errorf("line %d: %w", n, err)
		}
	}
	return linker.linked, linker.skipped, sc.Err()
}

// payloadLinker applies the lines of links.txt in order.
type payloadLinker struct {
	match           *regexp.Regexp
	onFile          func(dst string)
	carrier         payloadCarrier
	linked, skipped int
}

func (l *payloadLinker) line(line string) error {
	switch {
	case line == "":
		return nil
	case line[0] == '=':
		l.carrier = payloadCarrier{out: l.carrier.out, output: l.carrier.output, name: line[1:]}
		return nil
	case line[0] != '+':
		return fmt.Errorf("unexpected prefix in %q", line)
	case l.carrier.name == "":
		return fmt.Errorf("%q has no preceding \"=\" carrier", line)
	case l.match.MatchString(line[1:]):
		return l.link(line[1:])
	}
	return nil
}

func (l *payloadLinker) link(name string) error {
	dst, missing, err := l.carrier.link(name)
	if err != nil {
		return err
	}
	if missing {
		l.skipped++
	}
	if dst == "" {
		return nil
	}
	l.linked++
	if l.onFile != nil {
		l.onFile(dst)
	}
	return nil
}

// payloadCarrier is one "=" file of links.txt, below the folder output.
type payloadCarrier struct {
	out          *outputFolder
	output, name string
	source       string      // the file's name in out, once check accepted it
	info         fs.FileInfo // the regular file that source named then
}

// link gives the carrier the name below output and returns its path, or "" when
// nothing was linked: the carrier is missing, or the name is already taken.
func (c *payloadCarrier) link(name string) (dst string, missing bool, err error) {
	dst, err = utils.SanitizeArchivePath(c.output, name)
	if err != nil {
		return "", false, err
	}
	src, info, err := c.find()
	if info == nil {
		return "", err == nil, err
	}
	target, err := c.locate(dst)
	if err != nil {
		return "", false, err
	}
	if _, err := c.out.root.Lstat(target); err == nil {
		return "", false, nil // A taken name needs no usable carrier.
	}
	if err := c.check(src, info); err != nil {
		return "", false, err
	}
	if err := c.out.mkdirParent(target, dst); err != nil {
		return "", false, err
	}
	if err := c.publish(target); err != nil {
		return "", false, fmt.Errorf("failed to link %s to %s: %w", name, c.name, err)
	}
	return dst, false, nil
}

// publish gives the file that check accepted the free name target. Link does not
// follow a symlink that has replaced the file since, but links the symlink
// itself, so the link is made under a private name and looked at first.
func (c *payloadCarrier) publish(target string) (err error) {
	root := c.out.root
	staged := filepath.Join(filepath.Dir(target), ".ota_payload_link"+rand.Text())
	if err := root.Link(c.source, staged); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Remove(staged)) }()
	if err := c.verify(staged); err != nil {
		return err
	}
	if err := root.Link(staged, target); err != nil {
		return err
	}
	return c.verify(target)
}

// verify refuses name unless it is a link to the file that check accepted.
func (c *payloadCarrier) verify(name string) error {
	info, err := c.out.root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, c.info) {
		return fmt.Errorf("refusing to use %s, which was replaced (mode %v)",
			c.source, info.Mode())
	}
	return nil
}

// locate is outputFolder.locate for a path that was joined to output. Joining to
// "" keeps an absolute path.
func (c *payloadCarrier) locate(path string) (string, error) {
	folder := c.out.path
	if filepath.IsAbs(path) && !filepath.IsAbs(folder) {
		var err error
		if folder, err = filepath.Abs(folder); err != nil {
			return "", err
		}
	}
	rel, err := filepath.Rel(folder, path)
	if err != nil {
		return "", err
	}
	return c.out.locate(rel)
}

// find returns the path of the carrier and its info, which is nil when the
// carrier is missing or err is set.
func (c *payloadCarrier) find() (src string, info fs.FileInfo, err error) {
	src, err = utils.SanitizeArchivePath(c.output, c.name)
	if err != nil {
		return "", nil, err
	}
	info, err = os.Lstat(src)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, nil
	}
	return src, info, err
}

// check refuses a carrier that is not in output, or is a link to such a file.
// A link is replaced by the file it leads to: link(2) follows it on macOS only.
// The first call settles which file the carrier is, and publish holds to it.
func (c *payloadCarrier) check(src string, info fs.FileInfo) error {
	if c.source != "" {
		return nil
	}
	source, err := c.locate(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if err := utils.CheckLinkTarget(c.output, src); err != nil {
			return err
		}
		if source, err = c.out.resolve(source); err != nil {
			return err
		}
	}
	if info, err = c.out.root.Lstat(source); err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to use %s, which is not a regular file (mode %v)",
			src, info.Mode())
	}
	c.source, c.info = source, info
	return nil
}

// stagedAppsDir is where an installed system keeps the system apps an OTA
// ships as payloadv2/app_patches members, relative to the filesystem root.
const stagedAppsDir = "private/var/staged_system_apps"

// appPatchMagic starts every payloadv2/app_patches member: a directory diff
// holding two archives, the app's directory tree and then its files.
const appPatchMagic = "DIDIFF10"

var reAppPatch = regexp.MustCompile(`(^|/)payloadv2/app_patches/[^/]+$`)

// ExtractStagedApps materializes the system apps a full OTA ships outside its
// payload members into root, at the path an installed system keeps them
// (private/var/staged_system_apps/<name>.app). An OTA without such members
// extracts nothing.
func (r *Reader) ExtractStagedApps(root string) error {
	var errs []error
	for _, file := range r.Files() {
		if file.isDir || !reAppPatch.MatchString(file.Name()) {
			continue
		}
		if err := r.extractStagedApp(file, root); err != nil {
			errs = append(errs, wrapPhase(PhasePayloadExtract, file.Base(), err))
		}
	}
	return errors.Join(errs...)
}

func (r *Reader) extractStagedApp(file *File, root string) (err error) {
	root = cmp.Or(root, ".") // Stat refuses "", which joins as the current folder.
	appDir, err := utils.SanitizeArchivePath(filepath.Join(root, stagedAppsDir), file.Base())
	if err != nil {
		return err
	}
	f, err := r.Open(file.Name(), false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	files, size, err := appPatchFiles(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o750); err != nil {
		return fmt.Errorf("failed to create dir %s: %w", root, err)
	}
	// An earlier member may have published a link at appDir or above it. Below
	// it, the archive readers refuse links themselves. The final "." makes
	// appDir one of the parents checked.
	rel := filepath.Join(stagedAppsDir, file.Base())
	if err := utils.CheckParent(root, rel+string(filepath.Separator)+"."); err != nil {
		return err
	}
	if err := os.MkdirAll(appDir, 0o750); err != nil {
		return fmt.Errorf("failed to create dir %s: %w", appDir, err)
	}
	return extractMember(files, size, ".*", appDir)
}

// appPatchFiles returns the archive of file entries inside an app_patches
// member and its length. The header is the magic, a zero word, and the byte
// lengths of the directory archive and the file archive that follow it.
func appPatchFiles(member io.Reader) (io.Reader, int64, error) {
	var header struct {
		Magic    [len(appPatchMagic)]byte
		Reserved uint32
		DirSize  uint64
		FileSize uint64
	}
	if err := binary.Read(member, binary.LittleEndian, &header); err != nil {
		return nil, 0, fmt.Errorf("failed to read app patch header: %w", err)
	}
	if string(header.Magic[:]) != appPatchMagic {
		return nil, 0, fmt.Errorf("unsupported app patch format %q", header.Magic[:])
	}
	if header.DirSize > math.MaxInt64 || header.FileSize > math.MaxInt64 {
		return nil, 0, fmt.Errorf("app patch section sizes out of range: %d, %d", header.DirSize, header.FileSize)
	}
	if _, err := io.CopyN(io.Discard, member, int64(header.DirSize)); err != nil {
		return nil, 0, fmt.Errorf("failed to skip app patch directory archive: %w", err)
	}
	return io.LimitReader(member, int64(header.FileSize)), int64(header.FileSize), nil
}

// checkPayloadCodec fails fast when payloadv2 members need LZRaven support the
// host lacks. Every member of an OTA shares one codec, so callers check the
// first instead of letting aa fail once per member.
func (r *Reader) checkPayloadCodec(file *File) error {
	if payloadReader != nil {
		return nil
	}
	f, err := r.Open(file.Name(), false)
	if err != nil {
		return err
	}
	defer f.Close()
	header := make([]byte, len(lzraven.Magic))
	n, err := io.ReadFull(f, header)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("failed to read %s header: %w", file.Base(), err)
	}
	return lzraven.CheckStream(header[:n])
}

func (r *Reader) getPayloadFile(file *File, pattern, output string, onFile func(dst string)) (err error) {
	tmpdir, err := r.extractPayloadToTemp(file, pattern, output)
	if err != nil {
		return err
	}
	defer func() { err = joinRemoveTempDir(err, file.Base(), tmpdir) }()

	// The debug line costs a stat per file, so skip it when nobody sees it.
	logger, ok := log.Log.(*log.Logger)
	debug := !ok || logger.Level <= log.DebugLevel
	out, err := openOutput(output)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	staged := filepath.Base(tmpdir)
	if err := movePayloadTree(out.root, staged, ".", func(name string) {
		fname := filepath.Join(output, name)
		if debug {
			if fi, err := os.Lstat(fname); err == nil {
				utils.Indent(log.Debug, 2)(fmt.Sprintf("Extracting from '%s' -> %s\t%s", file.Base(), humanize.Bytes(uint64(fi.Size())), fname))
			}
		}
		if onFile != nil {
			onFile(fname)
		}
	}); err != nil {
		return fmt.Errorf("failed to read files in tmp folder: %w", err)
	}
	return nil
}

// movePayloadTree moves everything staged in src into dst, both folders in root,
// and calls moved for each file and link in name order. A folder dst lacks is
// moved whole, with one rename; a folder both hold is merged entry by entry. A
// folder moved in keeps no more than the mode bits a folder made here has.
func movePayloadTree(root *os.Root, src, dst string, moved func(name string)) error {
	entries, err := readDir(root, src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		from, to := filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())
		if e.IsDir() {
			err = movePayloadDir(root, from, to, moved)
		} else if err = root.Rename(from, to); err == nil {
			moved(to)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// readDir returns the entries of the folder name in root, sorted by name.
func readDir(root *os.Root, name string) ([]fs.DirEntry, error) {
	dir, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	return entries, errors.Join(err, dir.Close())
}

// movePayloadDir moves a staged folder into place with one rename, or merges
// it into a folder already there.
func movePayloadDir(root *os.Root, from, to string, moved func(name string)) error {
	err := root.Rename(from, to)
	if errors.Is(err, fs.ErrExist) {
		return movePayloadTree(root, from, to, moved)
	}
	if err != nil {
		return err
	}
	return finishPayloadDir(root, to, moved)
}

// finishPayloadDir reports the files of a folder that was moved whole, and
// limits the modes of the folders in it.
func finishPayloadDir(root *os.Root, dir string, moved func(name string)) error {
	info, err := root.Lstat(dir)
	if err != nil {
		return err
	}
	if err := root.Chmod(dir, info.Mode().Perm()&0o750); err != nil {
		return err
	}
	entries, err := readDir(root, dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := filepath.Join(dir, e.Name())
		if !e.IsDir() {
			moved(name)
		} else if err := finishPayloadDir(root, name, moved); err != nil {
			return err
		}
	}
	return nil
}

// extractPayloadToTemp unpacks the parts of a payloadv2 member matching
// pattern into a new temp dir the caller owns. The dir is made inside output,
// so moving files out of it is a rename on one file system.
func (r *Reader) extractPayloadToTemp(file *File, pattern, output string) (string, error) {
	if err := os.MkdirAll(output, 0o750); err != nil {
		return "", fmt.Errorf("failed to create dir %s: %w", output, err)
	}
	f, err := r.Open(file.Name(), false)
	if err != nil {
		return "", err
	}
	tmpdir, err := os.MkdirTemp(output, ".ota_payload_extract")
	if err != nil {
		_ = f.Close()
		return "", err
	}
	// On these paths the staging dir is abandoned, so a failed removal leaks it.
	// Cleanup is part of the report contract, so keep both failures.
	if err := extractMember(f, file.Size(), pattern, tmpdir); err != nil {
		_ = f.Close()
		return "", joinRemoveTempDir(err, file.Base(), tmpdir)
	}
	if err := f.Close(); err != nil {
		return "", joinRemoveTempDir(err, file.Base(), tmpdir)
	}
	return tmpdir, nil
}

func (r *Reader) PayloadFiles(pattern string, json bool) error {
	r.initFileList()
	pre := regexp.MustCompile(`^payload.\d+$`)
	checked := false
	for _, file := range r.Files() {
		if file.isDir {
			continue
		}
		if pre.MatchString(file.Base()) {
			if !checked {
				checked = true
				if err := r.checkPayloadCodec(file); err != nil {
					return err
				}
			}
			f, err := r.Open(file.Name(), false)
			if err != nil {
				return err
			}
			err = listMember(f, file.Size(), pattern, json)
			if closeErr := f.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func aaList(in io.Reader, pattern string, json bool) (string, error) {
	aaPath, err := execabs.LookPath("aa")
	if err != nil {
		return "", err
	}

	args := []string{"list", "-exclude-field", "all", "-include-field", "attr"}

	if len(pattern) > 0 {
		args = append(args, []string{"-include-regex", pattern}...)
	}
	if json {
		args = append(args, []string{"-list-format", "json"}...)
	}
	if len(pattern) == 0 && !json {
		args = append(args, "-v")
	}

	cmd := spawn.Command(aaPath, args...)
	cmd.Stdin = in
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	if diagnostic := strings.TrimSpace(stderr.String()); diagnostic != "" {
		log.Warn(diagnostic)
	}

	return strings.TrimSpace(string(out)), nil
}

func aaExtractPattern(in io.Reader, pattern, output string) error {
	aaPath, err := execabs.LookPath("aa")
	if err != nil {
		return err
	}
	// Directory entries are not materialized into the destination: the caller
	// walks files and creates their parents itself. Excluding them here also
	// prevents archived directory modes without a search bit (for example 0600)
	// from making the staging tree impossible to walk or remove.
	cmd := spawn.Command(aaPath, "extract", "-d", output, "-include-regex", pattern, "-exclude-type", "d")
	cmd.Stdin = in
	// aa exits 0 when the regex simply matches nothing, so any non-zero status
	// is a real failure. Suppressing it would let a failed payload member
	// vanish from the report and leave `complete` claiming otherwise.
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("aa extract failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ExtractCryptex patches the named cryptex member into a mountable DMG under
// output and returns its path. A failure to remove the staging directory is
// joined onto the result, matching the dyld_shared_cache sources: a leaked
// temp dir means the operation did not finish cleanly.
func (r *Reader) ExtractCryptex(cryptex, output string) (dmg string, err error) {
	var re *regexp.Regexp
	switch {
	case cryptex == "system":
		re = reAnySystemCryptex
	case cryptex == "app" || reOTADscCryptex.MatchString("cryptex-"+cryptex):
		re = regexp.MustCompile("^" + regexp.QuoteMeta("cryptex-"+cryptex) + "$")
	default:
		return "", fmt.Errorf("unknown cryptex type '%s'", cryptex)
	}

	tmpdir, err := os.MkdirTemp("", "ota_extract_cryptexes")
	if err != nil {
		return "", wrapPhase(PhaseOutputSetup, "", fmt.Errorf("failed to create temp dir: %w", err))
	}
	defer func() { err = joinRemoveTempDir(err, "", tmpdir) }()

	for _, file := range r.Files() {
		if file.isDir || !re.MatchString(file.Base()) {
			continue
		}
		dmg := filepath.Join(output, file.Base()+".dmg")
		if err := r.patchCryptex(file, tmpdir, dmg); err != nil {
			return "", err
		}
		return dmg, nil
	}

	return "", fmt.Errorf("%w: '%s'", ErrCryptexNotFound, cryptex)
}

// ExtractFromCryptexes extracts every file matching pattern from the OTA's
// dyld_shared_cache cryptex members and returns their destination paths.
//
// It exists to keep the pre-attribution signature compiling for downstream Go
// consumers. New callers that need to know which cryptex each file came from
// should use [Reader.ExtractFromCryptexesWithSources] instead.
func (r *Reader) ExtractFromCryptexes(pattern, output string) ([]string, error) {
	return extractedPaths(r.ExtractFromCryptexesWithSources(pattern, output))
}

// extractedPaths flattens an extraction result to its destination paths.
//
// It converts before inspecting err because a non-empty result alongside a
// non-nil error is load-bearing: a cryptex can fail to mount, unmount or walk
// after another already wrote caches to disk, so `if err != nil { return nil,
// err }` would discard files that exist and are valid. nil is returned for an
// empty result so callers comparing against nil behave as they always have.
func extractedPaths(files []ExtractedFile, err error) ([]string, error) {
	if len(files) == 0 {
		return nil, err
	}
	paths := make([]string, 0, len(files))
	for _, f := range files {
		paths = append(paths, f.Path)
	}
	return paths, err
}

// ExtractFromCryptexesWithSources extracts every file matching pattern from the
// OTA's dyld_shared_cache cryptex members, pairing each destination path with
// the cryptex member it came from. It returns ErrNoDscInCryptexes when the OTA
// carries no matching cryptex content, which means the source does not apply
// rather than that it failed.
func (r *Reader) ExtractFromCryptexesWithSources(pattern, output string) (files []ExtractedFile, err error) {
	return r.ExtractFromCryptexesWithSourcesForArches(pattern, output, nil)
}

// ExtractFromCryptexesWithSourcesForArches bounds the cryptex search by the
// requested architectures. pattern alone decides which files are copied, so a
// caller that wants only the requested architectures must narrow it to them.
// arches decides where to look and when to stop (see
// [orderDscCryptexesForArches]): the search ends as soon as every requested
// cache family has its primary cache on disk. An empty arches slice checks
// every system cryptex.
func (r *Reader) ExtractFromCryptexesWithSourcesForArches(pattern, output string, arches []string) (files []ExtractedFile, err error) {
	match, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("failed to compile extract regex pattern '%s': %v", pattern, err)
	}

	tmpdir, err := os.MkdirTemp("", "ota_extract_cryptexes")
	if err != nil {
		return nil, wrapPhase(PhaseOutputSetup, "", fmt.Errorf("failed to create temp dir: %w", err))
	}
	defer func() {
		if !errors.Is(err, utils.ErrMountCleanup) {
			err = joinRemoveTempDir(err, "", tmpdir)
		}
	}()

	out, err := extractFromDscCryptexFilesForArches(r.Files(), arches, func(file *File) ([]string, error) {
		return r.extractFromCryptexFile(file, match, tmpdir, output)
	})
	if err != nil {
		return out, err
	}
	if len(out) == 0 {
		return nil, ErrNoDscInCryptexes
	}
	return out, nil
}

func extractFromDscCryptexFiles(files []*File, extract func(*File) ([]string, error)) ([]ExtractedFile, error) {
	return extractFromDscCryptexFilesForArches(files, nil, extract)
}

func extractFromDscCryptexFilesForArches(files []*File, arches []string, extract func(*File) ([]string, error)) ([]ExtractedFile, error) {
	var out []ExtractedFile
	var extractErrs []error
	missing := make(map[string]struct{}, len(arches))
	for _, arch := range arches {
		missing[arch] = struct{}{}
	}

	for _, file := range orderDscCryptexesForArches(files, arches) {
		if len(arches) > 0 && len(missing) == 0 {
			break
		}
		extracted, err := extract(file)
		for _, path := range extracted {
			out = append(out, ExtractedFile{Path: path, Source: file.Base()})
		}
		if err != nil {
			extractErrs = append(extractErrs, wrapPhase(PhaseCryptexDiscovery, file.Base(), err))
		}
		// Paths are only reported after a successful copy, so credit them even
		// when the cryptex also errored -- re-staging further cryptexes would
		// only overwrite files already on disk.
		for _, path := range extracted {
			if arch, primary := DSCFileArch(path); primary {
				delete(missing, arch)
			}
		}
	}

	return out, errors.Join(extractErrs...)
}

// orderDscCryptexesForArches returns the DSC-bearing system cryptexes with the
// ones whose basename names a requested architecture first. The basename is an
// ordering heuristic, not a filter: caches for one architecture can live in
// another architecture's cryptex, so every candidate stays in the list and the
// caller sweeps the rest while an architecture is still missing. Ordering
// makes the common case cheap -- when the expected cryptex delivers, the
// search stops before staging and mounting the others.
func orderDscCryptexesForArches(files []*File, arches []string) []*File {
	var likely, rest []*File
	for _, file := range files {
		if !reOTADscCryptex.MatchString(file.Base()) {
			continue
		}
		if CryptexBasenameSuggestsArches(file.Base(), arches) {
			likely = append(likely, file)
		} else {
			rest = append(rest, file)
		}
	}
	return append(likely, rest...)
}

// IsDscCryptexBasename reports whether base names a DSC-bearing system
// cryptex OTA member.
func IsDscCryptexBasename(base string) bool {
	return reOTADscCryptex.MatchString(base)
}

// CryptexBasenameSuggestsArches reports whether a cryptex member's basename
// names at least one requested cache family. Rosetta cryptexes carry x86_64,
// x86_64h and AOT caches; older OTAs can name the x86 cryptex directly.
func CryptexBasenameSuggestsArches(source string, arches []string) bool {
	if len(arches) == 0 {
		return true
	}
	sourceArch := SystemCryptexArch(source)
	for _, arch := range arches {
		if sourceArch == arch {
			return true
		}
		switch arch {
		case "aot":
			if sourceArch == "rosetta" || sourceArch == "x86_64" || sourceArch == "x86_64h" {
				return true
			}
		case "x86_64", "x86_64h":
			if sourceArch == "rosetta" {
				return true
			}
		}
	}
	return false
}

// SystemCryptexArch returns the cache family a system cryptex member basename
// names: "cryptex-system-arm64e.x1" names "arm64e_x1", matching the
// dyld_shared_cache_arm64e_x1 caches inside it.
func SystemCryptexArch(base string) string {
	return strings.ReplaceAll(strings.TrimPrefix(base, "cryptex-system-"), ".", "_")
}

// SystemCryptexBasename is the inverse of [SystemCryptexArch]: it returns the
// basename of the system cryptex member named after arch.
func SystemCryptexBasename(arch string) string {
	if variant, ok := strings.CutPrefix(arch, "arm64e_x"); ok {
		return "cryptex-system-arm64e.x" + variant
	}
	return "cryptex-system-" + arch
}

// CryptexDeltaBase reports whether the cryptex member basename names a delta
// cryptex and, if so, the basename of the member it patches. A delta such as
// cryptex-system-arm64e.x1 is a RIDIFF against the patched
// cryptex-system-arm64e image rather than a standalone image.
func CryptexDeltaBase(base string) (string, bool) {
	parent, _, ok := strings.Cut(base, ".")
	return parent, ok
}

// DSCFileArch classifies a shared-cache file by its basename, which identifies
// cache contents authoritatively (the enclosing cryptex basename does not).
// It returns the architecture the file belongs to -- "aot" for AOT caches, ""
// when the name is not a shared-cache family member -- and whether the file is
// the primary cache: the one dyld actually loads, as opposed to a subcache
// (.01), .symbols, .map or .dylddata sidecar that is useless without it.
func DSCFileArch(path string) (arch string, primary bool) {
	base := filepath.Base(path)
	if rest, ok := strings.CutPrefix(base, "aot_shared_cache."); ok {
		nonDigit := func(r rune) bool { return r < '0' || r > '9' }
		return "aot", rest != "" && !strings.ContainsFunc(rest, nonDigit)
	}
	rest, ok := strings.CutPrefix(base, "dyld_shared_cache_")
	if !ok {
		return "", false
	}
	arch, _, hasSuffix := strings.Cut(rest, ".")
	if arch == "" {
		return "", false
	}
	return arch, !hasSuffix
}

func (r *Reader) extractFromCryptexFile(file *File, match *regexp.Regexp, tmpdir, output string) (out []string, err error) {
	dmg, err := r.stageCryptexDMG(file, tmpdir)
	if err != nil {
		return nil, err
	}

	utils.Indent(log.Info, 2)(fmt.Sprintf("Mounting DMG %s", dmg))
	m, err := utils.MountDMG(dmg, "")
	if err != nil {
		return nil, wrapPhase(PhaseMount, file.Base(), fmt.Errorf("failed to mount cryptex DMG %s: %w", dmg, err))
	}
	mountPoint := m.MountPoint
	// Detach only what this invocation attached, not borrowed mounts.
	if m.AlreadyMounted {
		utils.Indent(log.Warn, 2)(fmt.Sprintf(
			"%s was already mounted at %s; leaving it attached", dmg, mountPoint))
	} else {
		defer func() {
			utils.Indent(log.Debug, 2)(fmt.Sprintf("Unmounting %s", dmg))
			if uerr := utils.Retry(3, 2*time.Second, func() error {
				return m.Unmount(true)
			}); uerr != nil {
				err = errors.Join(err, wrapPhase(PhaseCleanup, file.Base(),
					fmt.Errorf("%w: failed to unmount DMG %s at %s: %v", utils.ErrMountCleanup, dmg, mountPoint, uerr)))
			}
		}()
	}

	return copyMatchesFromMount(file, match, mountPoint, output)
}

// copyMatchesFromMount copies every file under mountPoint matching match into
// output, preserving the mount-relative directory structure. It keeps walking
// past an unreadable entry so one bad subtree cannot discard the files already
// copied, but it reports every such entry: an untraversed subtree is not proof
// that it held no caches.
func copyMatchesFromMount(file *File, match *regexp.Regexp, mountPoint, output string) ([]string, error) {
	var out []string
	var walkErrs []error
	if err := filepath.Walk(mountPoint, func(path string, info fs.FileInfo, werr error) error {
		if werr != nil {
			utils.Indent(log.Warn, 3)(fmt.Sprintf("failed to walk %s: %v", path, werr))
			walkErrs = append(walkErrs, wrapPhase(PhaseDSCDiscovery, file.Base(),
				fmt.Errorf("failed to walk %s: %w", path, werr)))
			return nil
		}
		if info.IsDir() || !match.MatchString(path) {
			return nil
		}
		fname := filepath.Join(output, strings.TrimPrefix(path, mountPoint))
		if cerr := copyMounted(path, info, output, fname); cerr != nil {
			return wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to copy %s to %s: %v", path, fname, cerr))
		}
		out = append(out, fname)
		return nil
	}); err != nil {
		// %w, not %v: the walk closure already classifies its own failures
		// (PhaseCopy), and flattening the chain here would silently relabel
		// them with the PhaseDSCDiscovery default.
		return out, wrapPhase(PhaseDSCDiscovery, file.Base(),
			fmt.Errorf("failed to read files in cryptex folder: %w", err))
	}
	return out, errors.Join(walkErrs...)
}

// copyMounted copies path to dst, below the folder output. A complete copy
// replaces a link at dst, which may lead outside output; nothing is written
// through the link.
func copyMounted(path string, info fs.FileInfo, output, dst string) error {
	if err := os.MkdirAll(cmp.Or(output, "."), 0o750); err != nil {
		return err
	}
	if err := utils.CheckPathParent(output, dst); err != nil {
		return err
	}
	old, err := os.Lstat(dst)
	if err != nil || old.Mode()&os.ModeSymlink == 0 || info.Mode()&os.ModeSymlink != 0 {
		return utils.MkdirAndCopy(path, dst)
	}
	src, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()
	return atomicfile.Write(dst, info.Mode(), func(f *os.File) error {
		_, err := io.Copy(f, src)
		return err
	})
}

// stageCryptexDMG RIDIFF-patches the OTA cryptex member into a mountable DMG
// in tmpdir and returns its path.
func (r *Reader) stageCryptexDMG(file *File, tmpdir string) (string, error) {
	dmg := filepath.Join(tmpdir, file.Base()+".dmg")
	if err := r.patchCryptex(file, tmpdir, dmg); err != nil {
		return "", err
	}
	return dmg, nil
}

// patchCryptex RIDIFF-patches the OTA cryptex member into the DMG at dst. A
// delta member is applied on top of a freshly patched copy of its base, which
// is removed afterwards. dst is removed on failure so a partial image is never
// left behind.
func (r *Reader) patchCryptex(file *File, tmpdir, dst string) (err error) {
	base, err := r.stageCryptexBase(file, tmpdir)
	if err != nil {
		return err
	}
	if base != "" {
		defer func() {
			if rerr := os.Remove(base); rerr != nil {
				err = errors.Join(err, wrapPhase(PhaseCleanup, file.Base(),
					fmt.Errorf("failed to remove base image %s: %w", base, rerr)))
			}
		}()
	}
	patch, err := r.copyMemberToDir(file, tmpdir)
	if err != nil {
		return err
	}
	// Create and the patcher write through a link at dst, which may lead anywhere.
	if fi, err := os.Lstat(dst); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(dst); err != nil {
			return wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to replace link: %w", err))
		}
	}
	dcf, err := os.Create(dst)
	if err != nil {
		return wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to create file: %v", err))
	}
	if err := dcf.Close(); err != nil {
		return wrapPhase(PhaseCopy, file.Base(),
			fmt.Errorf("failed to close patched cryptex file: %v", err))
	}
	if err := ridiff.RawImagePatch(base, patch, dst, 0); err != nil {
		perr := fmt.Errorf("failed to patch %s: %w", file.Base(), err)
		if rerr := os.Remove(dst); rerr != nil {
			perr = errors.Join(perr, fmt.Errorf("failed to remove partial image %s: %w", dst, rerr))
		}
		return wrapPhase(PhaseCryptexPatch, file.Base(), perr)
	}
	return nil
}

// stageCryptexBase patches the base image a delta cryptex member applies to
// and returns its path, or "" when the member is a standalone image. The base
// is always patched afresh rather than reusing a staged DMG: MountDMG attaches
// images read-write, and a mounted base no longer matches what the delta
// expects.
func (r *Reader) stageCryptexBase(file *File, tmpdir string) (string, error) {
	baseName, ok := CryptexDeltaBase(file.Base())
	if !ok {
		return "", nil
	}
	basePath := path.Join(path.Dir(file.Name()), baseName)
	for _, f := range r.Files() {
		if f.isDir || f.Name() != basePath {
			continue
		}
		dmg := filepath.Join(tmpdir, file.Base()+".base.dmg")
		if err := r.patchCryptex(f, tmpdir, dmg); err != nil {
			// Attribute the failure to the delta being staged, not to the
			// base member, which reports its own failures when extracted.
			if pe, ok := err.(*PhaseError); ok {
				err = pe.Err
			}
			return "", &PhaseError{Phase: PhaseCryptexPatch, Source: file.Base(),
				Err: fmt.Errorf("base %s: %w", baseName, err)}
		}
		return dmg, nil
	}
	return "", wrapPhase(PhaseCryptexPatch, file.Base(),
		fmt.Errorf("%s is a delta on %s, which the OTA does not contain", file.Base(), baseName))
}

// copyMemberToDir copies the OTA member into dir and returns the copy's path.
func (r *Reader) copyMemberToDir(file *File, dir string) (string, error) {
	src, err := r.Open(file.Name(), false)
	if err != nil {
		return "", wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to open cryptex file: %v", err))
	}
	defer src.Close()

	dst, err := os.Create(filepath.Join(dir, file.Base()))
	if err != nil {
		return "", wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to create file: %v", err))
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return "", wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to write file: %v", err))
	}
	if err := dst.Close(); err != nil {
		return "", wrapPhase(PhaseCopy, file.Base(), fmt.Errorf("failed to close cryptex file: %v", err))
	}
	return dst.Name(), nil
}

// Open opens the named file in the ZIP archive,
// using the semantics of fs.FS.Open:
// paths are always slash separated, with no
// leading / or ../ elements.
func (r *Reader) Open(name string, decomp bool) (fs.File, error) {
	r.initFileList()

	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	e := r.openLookup(name)
	if e == nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	rc, err := e.Open(decomp)
	if err != nil {
		return nil, err
	}
	return rc.(fs.File), nil
}

func (r *Reader) OpenInPayload(name string) (fs.File, error) {
	if err := r.initPayloadMap(); err != nil {
		return nil, err
	}
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	payload := r.payloadLookuo(name)
	if payload == "" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	rc, err := r.Open(payload, true)
	if err != nil {
		return nil, err
	}
	return rc, nil
}

func split(name string) (dir, elem string, isDir bool) {
	if len(name) > 0 && name[len(name)-1] == '/' {
		isDir = true
		name = name[:len(name)-1]
	}
	i := len(name) - 1
	for i >= 0 && name[i] != '/' {
		i--
	}
	if i < 0 {
		return ".", name, isDir
	}
	return name[:i], name[i+1:], isDir
}

var dotFile = &File{name: "./", isDir: true}

func (r *Reader) openLookup(name string) *File {
	if name == "." {
		return dotFile
	}
	dir, elem, _ := split(name)
	files := r.fileList
	i := sort.Search(len(files), func(i int) bool {
		idir, ielem, _ := split(files[i].name)
		return idir > dir || idir == dir && ielem >= elem
	})
	if i < len(files) {
		fname := files[i].name
		if fname == name || len(fname) == len(name)+1 && fname[len(name)] == '/' && fname[:len(name)] == name {
			return files[i]
		}
	}
	return nil
}

func (r *Reader) payloadLookuo(name string) string {
	dir, elem, _ := split(name)
	startFiles := maps.Values(r.payloadMap)
	sort.Strings(startFiles)
	i := sort.Search(len(startFiles), func(i int) bool {
		idir, ielem, _ := split(startFiles[i])
		return idir > dir || idir == dir && ielem >= elem
	})
	if i < len(startFiles) {
		for k, v := range r.payloadMap {
			if k == startFiles[i] {
				return v
			}
		}
	}
	return ""
}

func (f *File) Base() string { _, elem, _ := split(f.name); return elem }
func (f *File) Name() string { return f.name }
func (f *File) Size() int64 {
	if f.zfile != nil {
		return int64(f.zfile.UncompressedSize64)
	} else {
		return int64(f.entry.Size)
	}
}
func (f *File) Mode() fs.FileMode {
	if f.zfile != nil {
		return f.zfile.Mode()
	} else {
		return f.entry.Mod
	}
}
func (f *File) ModTime() time.Time {
	if f.zfile != nil {
		return f.zfile.Modified
	} else {
		return f.entry.Mtm
	}
}
func (f *File) Type() fs.FileMode          { return fs.ModeDir }
func (f *File) IsDir() bool                { return f.isDir }
func (f *File) Sys() any                   { return nil }
func (f *File) Stat() (fs.FileInfo, error) { return f, nil }

type otaReader struct {
	rc io.ReadCloser
	f  *File
}

func (r *otaReader) Stat() (fs.FileInfo, error) {
	return r.f, nil
}

func (r *otaReader) Read(b []byte) (n int, err error) {
	return r.rc.Read(b)
}

func (r *otaReader) Close() error { return r.rc.Close() }

// Section returns the member's stored bytes for random access, without
// loading them. ok is false for a member that has to be read from the start,
// as in a ZIP OTA, and for one that the OTA was cut short in.
func (f *File) Section() (section *io.SectionReader, ok bool) {
	if f.entry == nil {
		return nil, false
	}
	return f.entry.Section()
}

// Plist selection needs the archive path. DeviceTrees JSON keys use ZIP's base name.
func (f *File) openZipMember() (io.ReadCloser, error) {
	rc, err := f.zfile.Open()
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(f.name, ".plist") {
		return &otaReader{rc: rc, f: f}, nil
	}
	return rc, nil
}

// Open opens the member for reading and, when decomp is set, decodes a PBZX
// member as it is read. The reader must be closed before the OTA is.
func (f *File) Open(decomp bool) (io.ReadCloser, error) {
	if f.zfile != nil {
		return f.openZip(decomp)
	}
	section, err := f.data()
	if err != nil {
		return nil, err
	}
	var head [4]byte
	if _, err := section.ReadAt(head[:], 0); err != nil && err != io.EOF {
		return nil, err
	}
	if decomp && isPBZX(head) {
		return &otaReader{rc: decodePBZX(section, func() error { return nil }), f: f}, nil
	}
	return &otaReader{rc: io.NopCloser(section), f: f}, nil
}

// data returns the Section of a member that is not in a ZIP OTA. It fails when
// the OTA was cut short inside the member.
func (f *File) data() (*io.SectionReader, error) {
	section, ok := f.Section()
	if !ok {
		if f.entry != nil && f.entry.Err() != nil {
			return nil, fmt.Errorf("failed to read %s: %w", f.name, f.entry.Err())
		}
		return nil, fmt.Errorf("no data for %s", f.name)
	}
	if err := checkExtent(section); err != nil {
		return nil, fmt.Errorf("failed to read the end of %s: %w", f.name, err)
	}
	return section, nil
}

// checkExtent fails with io.ErrUnexpectedEOF when the archive ends before the
// section does. Reading the section would only end early, without an error.
func checkExtent(section *io.SectionReader) error {
	if section.Size() == 0 {
		return nil
	}
	var last [1]byte
	n, err := section.ReadAt(last[:], section.Size()-1)
	if n == len(last) {
		return nil
	}
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (f *File) openZip(decomp bool) (io.ReadCloser, error) {
	if !decomp {
		return f.openZipMember()
	}
	zf, err := f.zfile.Open()
	if err != nil {
		return nil, err
	}
	var head [4]byte
	_, err = io.ReadFull(zf, head[:])
	_ = zf.Close()
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if !isPBZX(head) {
		return f.openZipMember()
	}
	if zf, err = f.zfile.Open(); err != nil {
		return nil, err
	}
	return &otaReader{rc: decodePBZX(zf, zf.Close), f: f}, nil
}

func isPBZX(head [4]byte) bool {
	return magic.Magic(binary.BigEndian.Uint32(head[:])) == magic.MagicPBZX
}

// pbzxReader reads the decoded contents of a PBZX stream.
type pbzxReader struct {
	*io.PipeReader
	cancel context.CancelFunc
	done   chan struct{}
}

// decodePBZX decodes src as the result is read, so neither side is held in
// memory. A damaged stream fails the read that reaches the damage. closeSrc is
// apart from src because a registered decoder declines a source that a wrapper
// keeps it from seeking.
func decodePBZX(src io.Reader, closeSrc func() error) io.ReadCloser {
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	r := pbzxReader{PipeReader: pr, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		err := pbzx.Extract(ctx, src, pw, runtime.NumCPU())
		_ = pw.CloseWithError(errors.Join(err, closeSrc()))
	}()
	return r
}

// Close stops the decoder and waits for it, because it reads from the OTA.
func (r pbzxReader) Close() error {
	r.cancel()
	err := r.PipeReader.Close()
	<-r.done
	return err
}
