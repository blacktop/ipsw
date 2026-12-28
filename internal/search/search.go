package search

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	fwcmd "github.com/blacktop/ipsw/internal/commands/fw"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/ftab"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
)

var (
	reArmFwIm4p         = regexp.MustCompile(`armfw_.*.im4p$`)
	reExclaveBundleIm4p = regexp.MustCompile(`.*exclavecore_bundle.*im4p$`)
	reDmgAeaFile        = regexp.MustCompile(`[0-9]{3}-[0-9]{5}-[0-9]{3}\.dmg(\.aea|\.trustcache)?(\.root_hash|\.trustcache|\.integrity_catalog|\.mtree)?$`)
)

// DmgInfo provides a name/path pair for a DMG contained in an IPSW.
type DmgInfo struct {
	Name string
	Path string
}

// ListDMGsForDevice selects the product type or board before scanning IPSW volumes.
func ListDMGsForDevice(ipswPath, device string) ([]DmgInfo, error) {
	i, err := info.Parse(ipswPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse IPSW: %v", err)
	}
	i, err = i.SelectDevice(device)
	if err != nil {
		return nil, err
	}
	return listDMGs(i), nil
}

func listDMGs(i *info.Info) []DmgInfo {
	var dmgs []DmgInfo
	for _, volume := range []struct {
		name string
		path func() (string, error)
	}{
		{"FileSystem", i.GetFileSystemOsDmg},
		{"SystemOS", i.GetSystemOsDmg},
		{"AppOS", i.GetAppOsDmg},
		{"ExclaveOS", i.GetExclaveOSDmg},
	} {
		if path, err := volume.path(); err == nil {
			dmgs = append(dmgs, DmgInfo{volume.name, path})
		}
	}
	return dmgs
}

// ScanAllDMGsForDevice selects a product type or board before scanning volumes.
func ScanAllDMGsForDevice(ipswPath, pemDB, device string, betweenHandlers func(int), handlers ...func(string, string) error) error {
	dmgs, err := ListDMGsForDevice(ipswPath, device)
	if err != nil {
		return err
	}
	for _, d := range dmgs {
		if betweenHandlers != nil {
			if err := ScanDmgWithMultipleHandlersAndCallback(ipswPath, d.Path, d.Name, pemDB, betweenHandlers, handlers...); err != nil {
				return fmt.Errorf("failed to scan %s: %w", d.Name, err)
			}
		} else {
			if err := ScanDmgWithMultipleHandlers(ipswPath, d.Path, d.Name, pemDB, handlers...); err != nil {
				return fmt.Errorf("failed to scan %s: %w", d.Name, err)
			}
		}
	}
	return nil
}

// ScanDmgWithMultipleHandlers mounts once and runs multiple handlers per file.
// Why: multi-pass scans without repeated mounts.
func ScanDmgWithMultipleHandlers(ipswPath, dmgPath, dmgType, pemDB string, handlers ...func(string, string) error) error {
	return scanDmgMulti(ipswPath, dmgPath, dmgType, pemDB, handlers, nil)
}

// ScanDmgWithMultipleHandlersAndCallback also runs a callback after each pass.
// Why: TUIs can publish totals/state between passes.
func ScanDmgWithMultipleHandlersAndCallback(ipswPath, dmgPath, dmgType, pemDB string, betweenHandlers func(int), handlers ...func(string, string) error) error {
	return scanDmgMulti(ipswPath, dmgPath, dmgType, pemDB, handlers, betweenHandlers)
}

// scanDmgMulti is the shared engine behind the helpers above.
func scanDmgMulti(ipswPath, dmgPath, dmgType, pemDB string, handlers []func(string, string) error, betweenHandlers func(int)) error {
	skipCleanup := false

	// For AEA-encrypted DMGs, check if the decrypted version already exists
	// (e.g. already extracted + mounted by a prior step like mountSystemOsDMGs).
	// Reuse it to avoid overwriting a mounted DMG's backing file.
	if filepath.Ext(dmgPath) == ".aea" {
		decryptedPath := strings.TrimSuffix(dmgPath, filepath.Ext(dmgPath))
		if _, err := os.Stat(decryptedPath); err == nil {
			dmgPath = decryptedPath
			skipCleanup = true
		}
	}

	if !skipCleanup {
		// check if filesystem DMG already exists (due to previous mount command)
		if _, err := os.Stat(dmgPath); os.IsNotExist(err) {
			dmgs, err := utils.Unzip(ipswPath, "", func(f *zip.File) bool {
				return strings.EqualFold(filepath.Base(f.Name), dmgPath)
			})
			if err != nil {
				return fmt.Errorf("failed to extract %s from IPSW: %v", dmgPath, err)
			}
			if len(dmgs) == 0 {
				return fmt.Errorf("failed to find %s in IPSW", dmgPath)
			}
			defer func(path string) {
				if !skipCleanup {
					os.Remove(path)
				}
			}(dmgs[0])
		} else {
			utils.Indent(log.Debug, 2)(fmt.Sprintf("Found extracted %s", dmgPath))
		}
		if filepath.Ext(dmgPath) == ".aea" {
			var err error
			dmgPath, err = aea.Decrypt(&aea.DecryptConfig{
				Input:    dmgPath,
				Output:   filepath.Dir(dmgPath),
				PemDB:    pemDB,
				Proxy:    "",    // TODO: make proxy configurable
				Insecure: false, // TODO: make insecure configurable
			})
			if err != nil {
				return fmt.Errorf("failed to parse AEA encrypted DMG: %v", err)
			}
			defer func(path string) {
				if !skipCleanup {
					os.Remove(path)
				}
			}(dmgPath)
		}
	}
	utils.Indent(log.Debug, 2)(fmt.Sprintf("Mounting %s %s", dmgType, dmgPath))
	m, err := utils.MountDMG(dmgPath, "")
	if err != nil {
		return fmt.Errorf("failed to mount DMG: %v", err)
	}
	mountPoint := m.MountPoint
	if m.AlreadyMounted {
		skipCleanup = true
		utils.Indent(log.Debug, 3)(fmt.Sprintf("%s already mounted", dmgPath))
	} else {
		defer func() {
			utils.Indent(log.Debug, 2)(fmt.Sprintf("Unmounting %s", dmgPath))
			if err := utils.Retry(3, 2*time.Second, func() error {
				return m.Unmount(true)
			}); err != nil {
				skipCleanup = true
				log.Errorf("failed to unmount %s at %s: %v", dmgPath, mountPoint, err)
			}
		}()
	}

	// Run handlers with a re-walk per handler (avoids huge in-memory file list)
	for i, handler := range handlers {
		if err := walkFilesInMount(mountPoint, func(file string) error {
			return handler(mountPoint, file)
		}); err != nil {
			return fmt.Errorf("failed to walk files in dir %s: %w", mountPoint, err)
		}
		if betweenHandlers != nil {
			betweenHandlers(i)
		}
	}

	return nil
}

// WalkFilesInRoot streams every file under root to handle, except symlinks.
// Symlinked directories are followed and deduped by resolved path. Absolute
// symlink targets are resolved inside root, never against the host filesystem.
func WalkFilesInRoot(root string, handle func(path string) error) error {
	return WalkFilesInRootFrom(root, root, handle)
}

// WalkFilesInRootFrom is like WalkFilesInRoot, but starts walking at start while
// still resolving absolute symlinks relative to root.
func WalkFilesInRootFrom(root, start string, handle func(path string) error) error {
	return walkFilesInRootFrom(root, start, false, handle)
}

func walkFilesInRootFrom(root, start string, strict bool, handle func(path string) error) error {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	startAbs, err := filepath.Abs(start)
	if err != nil {
		return err
	}
	if !pathInRoot(rootAbs, startAbs) {
		return fmt.Errorf("walk start %s escapes root %s", startAbs, rootAbs)
	}
	w := rootWalker{
		root:    root,
		strict:  strict,
		handle:  handle,
		visited: make(map[string]bool),
	}
	return w.walk(start)
}

// rootWalker is one walk of a root. A strict walk ends at the first path it
// cannot read and leaves out symlinks and special files. A lenient one skips
// what it cannot read (see skipUnreadable).
type rootWalker struct {
	root   string
	strict bool
	handle func(path string) error
	// visited holds the absolute path of each folder entered, so a folder that
	// links also lead to is listed once, and so is every file in it.
	visited map[string]bool
}

// walk reads each entry with Lstat when it gets to it. The types that a folder
// listing has (filepath.WalkDir) are not enough: a handler can replace a later
// entry, and an entry can have a name but a path that nothing can open.
//
// A folder can have a path in the root and still be outside: the system follows
// a link on the way to it. Such a folder is left out. The root itself never is,
// as inImage is also false for a path that it cannot resolve.
func (w *rootWalker) walk(dir string) error {
	image := mountWalker{root: absOrSelf(w.root)}
	info, err := os.Lstat(dir)
	if err == nil && info.IsDir() && dir != w.root && !image.inImage(absOrSelf(dir)) {
		log.Debugf("skipping folder that links lead out of the root to: %s", dir)
		return nil
	}
	return filepath.Walk(dir, w.entry)
}

func (w *rootWalker) entry(path string, info fs.FileInfo, err error) error {
	if err != nil {
		return w.unreadable(path, info, err)
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return w.link(path)
	case info.IsDir():
		return w.folder(path)
	case w.strict && !info.Mode().IsRegular():
		return nil
	default:
		return w.handle(path)
	}
}

// unreadable gets a nil info if path itself, not its listing, cannot be read.
func (w *rootWalker) unreadable(path string, info fs.FileInfo, err error) error {
	if w.strict {
		return err
	}
	if err := skipUnreadable(path, err); err != nil {
		return err
	}
	if info != nil && info.IsDir() {
		return fs.SkipDir
	}
	return nil
}

// link follows a link to a folder. A strict walk covers the complete root, so
// it gets to every target in the root at its real path.
func (w *rootWalker) link(path string) error {
	if w.strict {
		return nil
	}
	target, err := resolveSymlinkInRoot(w.root, path)
	if err != nil {
		return nil
	}
	info, err := os.Stat(target)
	if err != nil || !info.IsDir() || w.visited[absOrSelf(target)] {
		return nil
	}
	return w.walk(target)
}

// folder enters a folder once.
func (w *rootWalker) folder(path string) error {
	key := absOrSelf(path)
	if w.visited[key] {
		return fs.SkipDir
	}
	w.visited[key] = true
	return nil
}

func absOrSelf(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return abs
}

// FirmwareMemberKey scopes a firmware Mach-O key by its containing IM4P member
// so duplicate payload names from different firmware bundles do not collide.
func FirmwareMemberKey(member, name string) string {
	if name == "" {
		return filepath.ToSlash(filepath.Clean(member))
	}
	return filepath.ToSlash(filepath.Join(member, name))
}

// walkFilesInMount is the shared mounted-root walker behind
// scanDmgMulti and the ForEach*InMount helpers.
func walkFilesInMount(mountPoint string, handle func(path string) error) error {
	return WalkFilesInRoot(mountPoint, handle)
}

func resolveSymlinkInRoot(root, path string) (string, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	current := path
	for range 32 {
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if !pathInRoot(rootAbs, current) {
				return "", fmt.Errorf("symlink target %s escapes root %s", current, rootAbs)
			}
			return current, nil
		}
		target, err := os.Readlink(current)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			current = filepath.Join(rootAbs, strings.TrimPrefix(filepath.Clean(target), string(filepath.Separator)))
		} else {
			current = filepath.Join(filepath.Dir(current), target)
		}
		current = filepath.Clean(current)
		if !pathInRoot(rootAbs, current) {
			return "", fmt.Errorf("symlink target %s escapes root %s", current, rootAbs)
		}
	}
	return "", fmt.Errorf("symlink chain too deep at %s", path)
}

func pathInRoot(root, path string) bool {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, absPath)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// MountKey returns path without the mount point it starts with, so the same file
// has the same key in every mount.
func MountKey(mountPoint, path string) string {
	if _, rest, ok := strings.Cut(path, mountPoint); ok {
		return rest
	}
	return path
}

// handleMachoInMount opens every Mach-O slice in machoPath, trims the
// mount-point prefix off the key, and calls handler. Shared by the *InIPSW and
// *InMount macho walkers so they produce identical keys.
func handleMachoInMount(mountPoint, machoPath string, handler func(string, []*macho.File) error) error {
	return withMachoSlices(machoPath, func(slices []*macho.File) error {
		machoPath := MountKey(mountPoint, machoPath)
		if err := handler(machoPath, slices); err != nil {
			return fmt.Errorf("failed to handle macho %s: %w", machoPath, err)
		}
		return nil
	})
}

// skipUnreadable decides what a lenient scan does when it cannot read path.
// Running out of file descriptors stops the scan, because every later path
// would fail the same way and be missing from the result. Any other failure
// belongs to the path, which is skipped.
func skipUnreadable(path string, err error) error {
	if utils.IsFDExhaustion(err) {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}
	if errors.Is(err, fs.ErrPermission) {
		log.Debugf("skipping path due to permission denied: %s", path)
		return nil
	}
	log.Warnf("skipping unreadable path %s: %v", path, err)
	return nil
}

// withMachoSlices keeps every slice open until handler returns. It skips files
// that are not Mach-Os, including recognized but malformed ones.
func withMachoSlices(machoPath string, handler func([]*macho.File) error) error {
	f, err := openMacho(machoPath)
	if err != nil || f == nil {
		return err
	}
	defer f.Close()
	slices := readableSlices(f)
	if slices == nil {
		return nil
	}
	return handler(slices)
}

// readableSlices returns nil for no file and for a malformed Mach-O.
func readableSlices(f *os.File) []*macho.File {
	if f == nil {
		return nil
	}
	slices, _ := parseMachoSlices(f) // fails only for a malformed Mach-O
	return slices
}

// openMacho returns nil for a file that cannot be read or does not have the
// magic of a Mach-O. It fails only when the scan has to stop (skipUnreadable).
func openMacho(path string) (*os.File, error) {
	f, err := os.Open(path)
	return keepMacho(path, f, err)
}

// openMachoInRoot is openMacho for a path that a walk of the root gave earlier.
// No link that replaced a part of it since can lead out of the root. The file
// itself may not be a link at all, as a walk leaves these out.
func openMachoInRoot(root *os.Root, path string) (*os.File, error) {
	name, err := filepath.Rel(absOrSelf(root.Name()), absOrSelf(path))
	if err != nil {
		return nil, skipUnreadable(path, err)
	}
	f, err := root.Open(name)
	f, err = keepMacho(path, f, err)
	if f == nil {
		return nil, err
	}
	if err := checkNotLink(root, name, f); err != nil {
		f.Close()
		return nil, skipUnreadable(path, err)
	}
	return f, nil
}

// checkNotLink fails unless f, which was opened by name, is what has that name.
// An [os.Root] follows a link in the last part of a name even with O_NOFOLLOW.
func checkNotLink(root *os.Root, name string, f *os.File) error {
	entry, err := root.Lstat(name)
	if err != nil {
		return err
	}
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(entry, opened) {
		return errors.New("replaced during the scan")
	}
	return nil
}

// keepMacho returns the result of opening path if it is a Mach-O (see openMacho).
func keepMacho(path string, f *os.File, err error) (*os.File, error) {
	if err != nil {
		return nil, skipUnreadable(path, err)
	}
	ok, err := hasMachoMagic(f)
	if ok {
		return f, nil
	}
	f.Close()
	if err != nil {
		return nil, skipUnreadable(path, err)
	}
	return nil, nil
}

// hasMachoMagic is false for a file shorter than the magic.
func hasMachoMagic(r io.ReaderAt) (bool, error) {
	var header [4]byte
	if n, err := r.ReadAt(header[:], 0); n < len(header) {
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return false, err
	}
	ok, _ := magic.IsMachOData(header[:]) // fails only for another magic
	return ok, nil
}

// parseMachoSlices returns every slice of the file in r, which has the magic of
// a Mach-O. The error is that of a malformed thin Mach-O. A malformed universal
// one returns nothing, as it can also be a Java class, whose magic is the same.
func parseMachoSlices(r io.ReaderAt) ([]*macho.File, error) {
	fat, err := macho.NewFatFileWithConfig(r, macho.FatConfig{LargeImages: true})
	if err == nil {
		var slices []*macho.File
		for _, arch := range fat.Arches {
			slices = append(slices, arch.File)
		}
		return slices, nil
	}
	if !errors.Is(err, macho.ErrNotFat) {
		return nil, nil
	}
	m, err := macho.NewFile(r)
	if err != nil {
		return nil, err
	}
	return []*macho.File{m}, nil
}

// withMachoSlicesInRoot is the strict withMachoSlices: it reports unreadable
// files and recognized but malformed Mach-Os. It opens machoPath, a path below
// root.Name(), inside root, so a link that replaced any part of it cannot lead
// out. The file closes before return.
func withMachoSlicesInRoot(
	root *os.Root, machoPath string, handler func([]*macho.File) error,
) (retErr error) {
	name, err := filepath.Rel(root.Name(), machoPath)
	if err != nil {
		return err
	}
	f, err := root.Open(name)
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", machoPath, err)
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()
	slices, err := parseMachoSlicesStrict(f, machoPath)
	if err != nil || slices == nil {
		return err
	}
	return handler(slices)
}

// parseMachoSlicesStrict returns nil for a file that is not a Mach-O.
func parseMachoSlicesStrict(f *os.File, machoPath string) ([]*macho.File, error) {
	ok, err := hasMachoMagic(f)
	if err != nil {
		return nil, fmt.Errorf("failed to read Mach-O magic from %s: %w", machoPath, err)
	}
	if !ok {
		return nil, nil
	}
	fat, err := macho.NewFatFileWithConfig(f, macho.FatConfig{LargeImages: true})
	if err == nil {
		slices := make([]*macho.File, 0, len(fat.Arches))
		for _, arch := range fat.Arches {
			slices = append(slices, arch.File)
		}
		return slices, nil
	}
	if !errors.Is(err, macho.ErrNotFat) {
		return nil, malformedUniversal(f, machoPath, err)
	}
	m, err := macho.NewFile(f)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Mach-O %s: %w", machoPath, err)
	}
	return []*macho.File{m}, nil
}

// malformedUniversal returns nil if f, which failed to parse with parseErr, is a
// Metal library and not a Mach-O.
func malformedUniversal(f *os.File, machoPath string, parseErr error) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	metal, err := isMetalUniversal(f, info.Size())
	if err != nil {
		return fmt.Errorf("failed to classify Mach-O %s: %w", machoPath, err)
	}
	if metal {
		return nil
	}
	return fmt.Errorf("failed to parse Mach-O %s: %w", machoPath, parseErr)
}

// isMetalUniversal recognizes the AIR64/Apple-GPU wrappers used by Metal
// libraries. FAT alone is not evidence: every bounded member must be either an
// MTLB archive or a valid MH_GPU_EXECUTE image with a matching architecture.
func isMetalUniversal(r io.ReaderAt, size int64) (bool, error) {
	const (
		cpuAppleGPU = types.CPU(0x01000013)
		cpuAIR64    = types.CPU(0x01000017)
		maxSlices   = 64
	)
	var header [8]byte
	if size < int64(len(header)) {
		return false, nil
	}
	if _, err := r.ReadAt(header[:], 0); err != nil {
		return false, err
	}
	count := binary.BigEndian.Uint32(header[4:])
	if binary.BigEndian.Uint32(header[:4]) != types.MagicFat.Int() || count < 2 || count > maxSlices {
		return false, nil
	}
	tableEnd := uint64(8 + count*20)
	if tableEnd > uint64(size) {
		return false, nil
	}
	arches := make([]macho.FatArchHeader, count)
	if err := binary.Read(io.NewSectionReader(r, 8, int64(count)*20), binary.BigEndian, arches); err != nil {
		return false, err
	}
	metal := false
	for idx, arch := range arches {
		offset, length := uint64(arch.Offset), uint64(arch.Size)
		if offset < tableEnd || offset > uint64(size) || length > uint64(size)-offset ||
			arch.Align >= 32 || offset%(uint64(1)<<arch.Align) != 0 {
			return false, nil
		}
		for _, prior := range arches[:idx] {
			if (arch.CPU == prior.CPU && arch.SubCPU == prior.SubCPU) ||
				(offset < uint64(prior.Offset)+uint64(prior.Size) && uint64(prior.Offset) < offset+length) {
				return false, nil
			}
		}
		switch arch.CPU {
		case cpuAIR64:
			var mtlb [88]byte
			if length < uint64(len(mtlb)) {
				return false, nil
			}
			if _, err := r.ReadAt(mtlb[:], int64(offset)); err != nil {
				return false, err
			}
			if string(mtlb[:4]) != "MTLB" || binary.LittleEndian.Uint64(mtlb[16:24]) != length {
				return false, nil
			}
			for pos := 24; pos < len(mtlb); pos += 16 {
				start := binary.LittleEndian.Uint64(mtlb[pos : pos+8])
				sectionSize := binary.LittleEndian.Uint64(mtlb[pos+8 : pos+16])
				if start > length || sectionSize > length-start || (sectionSize != 0 && start < uint64(len(mtlb))) {
					return false, nil
				}
			}
			metal = true
		case cpuAppleGPU:
			m, err := macho.NewFile(io.NewSectionReader(r, int64(offset), int64(length)))
			if err != nil {
				return false, err
			}
			if m.Magic != types.Magic64 || m.CPU != arch.CPU || m.SubCPU != arch.SubCPU || m.Type != types.MH_GPU_EXECUTE {
				return false, nil
			}
			if uint64(len(m.Loads)) != uint64(m.NCommands) {
				return false, nil
			}
			commandBytes, declaredBytes := uint64(0), uint64(m.SizeCommands)
			for _, load := range m.Loads {
				size := uint64(len(load.Raw()))
				if size > declaredBytes-commandBytes {
					return false, nil
				}
				commandBytes += size
			}
			if commandBytes != declaredBytes {
				return false, nil
			}
		default:
			return false, nil
		}
	}
	return metal, nil
}

// HandlePlistInMount calls handler with the content of the file at plistPath if
// it is a .plist under directory, keyed relative to directory. It is
// ForEachPlistInMount for one file of a mount that was already listed.
func HandlePlistInMount(
	mountPoint, directory, plistPath string, handler func(string, string) error,
) error {
	if !isPlistIn(directory, plistPath) {
		return nil
	}
	data, err := os.ReadFile(plistPath)
	if err != nil {
		return fmt.Errorf("failed to read plist %s: %v", plistPath, err)
	}
	return handlePlist(directory, MountKey(mountPoint, plistPath), data, handler)
}

// handlePlistInImage is HandlePlistInMount for a file of an open disk image.
func handlePlistInImage(
	image explore.Image, directory string, file imageFile, handler func(string, string) error,
) error {
	if !isPlistIn(directory, file.path) {
		return nil
	}
	data, err := explore.ReadImageFile(image, file.id)
	if err != nil {
		return fmt.Errorf("failed to read plist %s: %w", file.path, err)
	}
	return handlePlist(directory, file.path, data, handler)
}

func isPlistIn(directory, path string) bool {
	return strings.Contains(path, directory) && strings.HasSuffix(path, ".plist")
}

func handlePlist(directory, path string, data []byte, handler func(string, string) error) error {
	key, err := filepath.Rel(directory, path)
	if err != nil {
		return fmt.Errorf("failed to get relative path for %s: %v", path, err)
	}
	key = filepath.ToSlash(key)
	if err := handler(key, string(data)); err != nil {
		return fmt.Errorf("failed to handle plist %s: %v", key, err)
	}
	return nil
}

// handleFileInMount emits (dmg, mount-relative path) for a file under directory.
// Shared by ForEachFileInIPSW and ForEachFileInMount.
func handleFileInMount(mountPoint, directory, dmg, filePath string, handler func(string, string) error) error {
	if directory != "" && !strings.Contains(filePath, directory) {
		return nil
	}
	filePath = MountKey(mountPoint, filePath)
	if err := handler(dmg, filePath); err != nil {
		return fmt.Errorf("failed to handle file %s: %w", filePath, err)
	}
	return nil
}

// ForEachMachoInMount walks an already-mounted root and calls handler for each
// Mach-O. The IPSW-key-preserving twin of the per-volume ForEachMachoInIPSW pass.
// An optional selector chooses the FAT slice; by default the last slice is used.
func ForEachMachoInMount(mountPoint string, handler func(string, *macho.File) error, selector ...MachoSliceSelector) error {
	return walkFilesInMount(mountPoint, func(path string) error {
		return handleMachoInMount(mountPoint, path, func(path string, slices []*macho.File) error {
			return handler(path, selectMachoSlice(path, slices, selector...))
		})
	})
}

// ForEachPlistInMount walks an already-mounted root for .plists under directory.
func ForEachPlistInMount(mountPoint, directory string, handler func(string, string) error) error {
	return walkFilesInMount(mountPoint, func(path string) error {
		return HandlePlistInMount(mountPoint, directory, path, handler)
	})
}

// ForEachFileInMount walks an already-mounted root, emitting (dmgLabel, path).
func ForEachFileInMount(mountPoint, dmgLabel, directory string, handler func(string, string) error) error {
	return walkFilesInMount(mountPoint, func(path string) error {
		return handleFileInMount(mountPoint, directory, dmgLabel, path, handler)
	})
}

// ForEachFileInZip walks the IPSW zip itself (not its mounted DMGs), emitting
// (dmgLabel, f.Name) for each non-directory file that isn't a DMG/cryptex.
// It matches the whole-zip pass in ForEachFileInIPSW.
func ForEachFileInZip(ipswPath, dmgLabel, directory string, handler func(string, string) error) error {
	zr, err := zip.OpenReader(ipswPath)
	if err != nil {
		return fmt.Errorf("failed to open IPSW: %v", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		// skip DMGs/cryptexes (always a different name, e.g. 090-43228-337.dmg.aea)
		if reDmgAeaFile.MatchString(f.Name) {
			continue
		}
		if err := handleFileInMount("", directory, dmgLabel, f.Name, handler); err != nil {
			return err
		}
	}
	return nil
}

// ForEachMachoInIPSWForDevice selects the product type or board before scanning IPSW volumes.
// An optional selector chooses the FAT slice; by default the last slice is used.
func ForEachMachoInIPSWForDevice(ipswPath, pemDbPath, device string, handler func(string, *macho.File) error, selector ...MachoSliceSelector) error {
	i, err := info.Parse(ipswPath)
	if err != nil {
		return fmt.Errorf("failed to parse IPSW: %v", err)
	}
	i, err = i.SelectDevice(device)
	if err != nil {
		return err
	}
	return ForEachMachoInIPSWWithInfo(i, ipswPath, pemDbPath, handler, selector...)
}

// ForEachMachoInIPSWWithInfo scans the volumes of an IPSW whose metadata the
// caller already parsed and narrowed with SelectDevice, so a command that
// validated its selection up front does not decode the IPSW a second time.
// An optional selector chooses the FAT slice; by default the last slice is used.
//
// The volumes are read in place, or mounted if their format needs it. Files are
// parsed in parallel, but selector and handler are called one at a time, in the
// order of a walk of each volume. A volume that cannot be read ends the scan.
func ForEachMachoInIPSWWithInfo(
	i *info.Info, ipswPath, pemDbPath string,
	handler func(string, *macho.File) error, selector ...MachoSliceSelector,
) (err error) {
	volumes, err := OpenVolumes(ipswPath, pemDbPath)
	if err != nil {
		return err
	}
	defer func() { err = withCleanup(err, volumes.Close()) }()
	visit := MachoVisitor{Slices: func(path string, slices []*macho.File) error {
		return handler(path, selectMachoSlice(path, slices, selector...))
	}}
	for _, dmg := range listDMGs(i) {
		log.Info("Scanning " + dmg.Name)
		if err := volumes.ForEachMacho(dmg.Path, visit); err != nil {
			return fmt.Errorf("failed to scan files in %s %s: %w", dmg.Name, dmg.Path, err)
		}
	}
	return nil
}

// ForEachMacho walks the folder and calls the handler for each macho file found
// An optional selector chooses the FAT slice; by default the last slice is used.
func ForEachMacho(folder string, handler func(string, *macho.File) error, selector ...MachoSliceSelector) error {
	return WalkFilesInRoot(folder, func(file string) error {
		return withMachoSlices(file, func(slices []*macho.File) error {
			return handler(file, selectMachoSlice(file, slices, selector...))
		})
	})
}

// ForEachMachoSlices walks the folder and calls handler once with every open
// slice of each Mach-O file. Slices remain open only for the handler call.
func ForEachMachoSlices(folder string, handler func(string, []*macho.File) error) error {
	return WalkFilesInRoot(folder, func(file string) error {
		return withMachoSlices(file, func(slices []*macho.File) error {
			return handler(file, slices)
		})
	})
}

// ForEachMachoSlicesStrict scans regular files throughout folder, propagating
// walk, read, recognized-format parse, handler, and owned-close errors. Symlink
// aliases are skipped; their in-root targets are already part of the full walk.
// No file outside folder is opened, even if handler or another process replaces
// entries with links during the scan.
func ForEachMachoSlicesStrict(folder string, handler func(string, []*macho.File) error) error {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	return walkFilesInRootFrom(folder, folder, true, func(file string) error {
		return withMachoSlicesInRoot(root, file, func(slices []*macho.File) error {
			return handler(file, slices)
		})
	})
}

// Im4pPair is an im4p member of two IPSWs. The side of an IPSW without it is nil.
type Im4pPair struct {
	Name     string
	Old, New *zip.File
}

// PairIm4ps matches the im4p members of two IPSWs by name, in name order.
func PairIm4ps(oldFiles, newFiles []*zip.File) []Im4pPair {
	pairs := make(map[string]Im4pPair)
	for _, member := range listIm4ps(oldFiles) {
		pairs[member.name] = Im4pPair{Name: member.name, Old: member.file}
	}
	for _, member := range listIm4ps(newFiles) {
		pair := pairs[member.name]
		pair.Name, pair.New = member.name, member.file
		pairs[member.name] = pair
	}
	return slices.SortedFunc(maps.Values(pairs), func(a, b Im4pPair) int {
		return strings.Compare(a.Name, b.Name)
	})
}

// Unchanged reports whether both IPSWs have the member with the same bytes.
func (p Im4pPair) Unchanged() (bool, error) {
	if p.Old == nil || p.New == nil || p.Old.CRC32 != p.New.CRC32 ||
		p.Old.UncompressedSize64 != p.New.UncompressedSize64 {
		return false, nil
	}
	// Different bytes can have the same checksum.
	same, err := equalMembers(p.Old, p.New)
	if err != nil {
		return false, fmt.Errorf("failed to compare im4p file %s: %w", p.Name, err)
	}
	return same, nil
}

var errDifferent = errors.New("different content")

// equalMembers compares two members of the same declared size.
func equalMembers(a, b *zip.File) (bool, error) {
	ra, err := a.Open()
	if err != nil {
		return false, err
	}
	defer ra.Close()
	rb, err := b.Open()
	if err != nil {
		return false, err
	}
	defer rb.Close()
	_, err = io.Copy(&matchWriter{want: rb}, ra)
	if errors.Is(err, errDifferent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Reads up to the end, which is where the checksum is verified.
	rest, err := io.Copy(io.Discard, rb)
	return rest == 0 && err == nil, err
}

// matchWriter fails with errDifferent unless it is given the bytes of want.
type matchWriter struct {
	want io.Reader
	buf  []byte
}

func (w *matchWriter) Write(p []byte) (int, error) {
	w.buf = slices.Grow(w.buf[:0], len(p))[:len(p)]
	if _, err := io.ReadFull(w.want, w.buf); err != nil {
		return 0, err
	}
	if !bytes.Equal(p, w.buf) {
		return 0, errDifferent
	}
	return len(p), nil
}

type im4pMember struct {
	name string
	file *zip.File
}

// listIm4ps returns the im4p members in archive order. Of members with the same
// name the last one counts, as if they were extracted over each other.
func listIm4ps(files []*zip.File) []im4pMember {
	var members []im4pMember
	index := make(map[string]int)
	for _, f := range files {
		if filepath.Ext(f.Name) != ".im4p" || f.FileInfo().IsDir() {
			continue
		}
		name := filepath.ToSlash(filepath.Clean(f.Name))
		if at, ok := index[name]; ok {
			members[at].file = f
			continue
		}
		index[name] = len(members)
		members = append(members, im4pMember{name, f})
	}
	return members
}

// ForEachIm4pInIPSW walks the IPSW and calls the handler for each im4p
// firmware Mach-O file found. skippedUnsupportedExclave is called for Exclave
// app bundles that parse as a known but unsupported bundle type.
func ForEachIm4pInIPSW(
	ipswPath string,
	handler func(string, *macho.File) error,
	skippedUnsupportedExclave func(string),
) error {
	r, err := zip.OpenReader(ipswPath)
	if err != nil {
		return fmt.Errorf("failed to open IPSW: %w", err)
	}
	defer r.Close()
	for _, member := range listIm4ps(r.File) {
		err := ForEachMachoInIm4p(member.name, member.file, handler, skippedUnsupportedExclave)
		if err != nil {
			return err
		}
	}
	return nil
}

// ForEachMachoInIm4p calls handler for each Mach-O in one im4p member of an
// IPSW, with a key that starts with the member's name. See ForEachIm4pInIPSW
// for skippedUnsupportedExclave. Different members can be read concurrently.
func ForEachMachoInIm4p(
	name string, f *zip.File,
	handler func(string, *macho.File) error,
	skippedUnsupportedExclave func(string),
) error {
	data, err := readIm4p(f)
	if err != nil {
		return fmt.Errorf("failed to read im4p file %s: %w", name, err)
	}
	switch {
	case reArmFwIm4p.MatchString(name):
		return forEachFtabMacho(name, data, handler)
	case reExclaveBundleIm4p.MatchString(name):
		err := forEachExclaveMacho(name, data, handler)
		if !errors.Is(err, fwcmd.ErrUnsupportedExclaveAppBundleType) {
			return err
		}
		if skippedUnsupportedExclave != nil {
			skippedUnsupportedExclave(name)
		}
		log.WithError(err).Warnf("skipping unsupported exclave apps FW %s", name)
		return nil
	}
	m, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		log.Debugf("failed to parse %s data as macho: %v", name, err)
		return nil
	}
	return handleFirmwareMacho(FirmwareMemberKey(name, ""), m, handler)
}

// readIm4p returns the decompressed payload of an im4p member.
func readIm4p(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	im4p, err := img4.ParsePayload(data)
	if err != nil {
		return nil, err
	}
	return im4p.GetData()
}

func forEachFtabMacho(name string, data []byte, handler func(string, *macho.File) error) error {
	table, err := ftab.Parse(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("failed to parse ftab %s: %w", name, err)
	}
	defer table.Close()
	for _, entry := range table.Entries {
		data, err := io.ReadAll(entry)
		if err != nil {
			return fmt.Errorf("failed to read ftab entry of %s: %w", name, err)
		}
		m, err := macho.NewFile(bytes.NewReader(data))
		if err != nil {
			continue // not every entry is a Mach-O
		}
		key := FirmwareMemberKey(name, "agx_"+filepath.Base(string(entry.Tag[:])))
		if err := handleFirmwareMacho(key, m, handler); err != nil {
			return err
		}
	}
	return nil
}

// forEachExclaveMacho splits the bundle into a temporary folder of its own.
func forEachExclaveMacho(
	name string, data []byte, handler func(string, *macho.File) error,
) (err error) {
	dir, err := os.MkdirTemp("", "ipsw_extract_im4p")
	if err != nil {
		return fmt.Errorf("failed to create temporary directory for %s: %w", name, err)
	}
	defer func() { err = withCleanup(err, os.RemoveAll(dir)) }()
	files, err := fwcmd.ExtractExclaveCores(data, dir)
	if err != nil {
		return fmt.Errorf("failed to split exclave apps FW %s: %w", name, err)
	}
	for _, file := range files {
		m, err := macho.Open(file)
		if err != nil {
			continue // not every file is a Mach-O
		}
		key := FirmwareMemberKey(name, "exclave_"+filepath.Base(file))
		if err := handleFirmwareMacho(key, m, handler); err != nil {
			return err
		}
	}
	return nil
}

// handleFirmwareMacho closes m after the call.
func handleFirmwareMacho(
	key string, m *macho.File, handler func(string, *macho.File) error,
) error {
	defer m.Close()
	if err := handler(key, m); err != nil {
		return fmt.Errorf("failed to handle macho %s: %w", key, err)
	}
	return nil
}

// ForEachPlistInIPSWForDevice selects the product type or board before scanning IPSW volumes.
func ForEachPlistInIPSWForDevice(ipswPath, directory, pemDB, device string, handler func(string, string) error) error {
	dmgs, err := ListDMGsForDevice(ipswPath, device)
	if err != nil {
		return err
	}
	return forEachVolumeFile(ipswPath, pemDB, dmgs,
		func(_ DmgInfo, image explore.Image, file imageFile) error {
			return handlePlistInImage(image, directory, file, handler)
		})
}

// ForEachFileInIPSWForDevice selects the product type or board before scanning IPSW volumes.
func ForEachFileInIPSWForDevice(ipswPath, directory, pemDB, device string, handler func(string, string) error) error {
	dmgs, err := ListDMGsForDevice(ipswPath, device)
	if err != nil {
		return err
	}
	if err := ForEachFileInZip(ipswPath, "IPSW", directory, handler); err != nil {
		return err
	}
	return forEachVolumeFile(ipswPath, pemDB, dmgs,
		func(dmg DmgInfo, _ explore.Image, file imageFile) error {
			label := dmg.Name
			if label == "FileSystem" {
				label = "filesystem"
			}
			return handleFileInMount("", directory, label, file.path, handler)
		})
}

// forEachVolumeFile visits the files of each volume, one volume at a time. What
// was unpacked for a volume is removed before the next. The first error ends
// the scan.
func forEachVolumeFile(
	ipswPath, pemDB string, dmgs []DmgInfo,
	visit func(dmg DmgInfo, image explore.Image, file imageFile) error,
) error {
	for _, dmg := range dmgs {
		log.Info("Scanning " + dmg.Name)
		volumes, err := OpenVolumes(ipswPath, pemDB)
		if err != nil {
			return err
		}
		err = volumes.forEachFile(dmg.Path, func(image explore.Image, file imageFile) error {
			return visit(dmg, image, file)
		})
		err = withCleanup(err, volumes.Close())
		if err != nil {
			return fmt.Errorf("failed to scan files in %s %s: %w", dmg.Name, dmg.Path, err)
		}
	}
	return nil
}
