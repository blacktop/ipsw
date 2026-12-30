package kernelcache

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/comp"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/lzss"
	"github.com/pkg/errors"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"
)

// A CompressedCache represents an open compressed kernelcache file.
type CompressedCache struct {
	Magic  []byte
	Header any
	Size   int
	Data   []byte
}

var ErrEncryptedKernelCache = errors.New("encrypted kernelcache")

// KernelVersion represents the kernel version.
// swagger:model
type KernelVersion struct {
	// The darwin version
	Darwin string `json:"darwin,omitempty"`
	// The build date
	Date time.Time `json:"date"`
	// The xnu version
	XNU string `json:"xnu,omitempty"`
	// The kernel type
	Type string `json:"type,omitempty"`
	// The kernel architecture
	Arch string `json:"arch,omitempty"`
	// The kernel CPU
	CPU string `json:"cpu,omitempty"`
}

// LLVMVersion represents the LLVM version used to compile the kernel.
// swagger:model
type LLVMVersion struct {
	// The LLVM version
	Version string `json:"version,omitempty"`
	// The LLVM compiler
	Clang string `json:"clang,omitempty"`
	// The LLVM compiler flags
	Flags []string `json:"flags,omitempty"`
}

// Version represents the kernel version and LLVM version.
// swagger:response kernelcacheVersion
type Version struct {
	// swagger:model
	KernelVersion `json:"kernel"`
	// swagger:allOf
	LLVMVersion `json:"llvm"`
	rawKernel   string
	rawLLVM     string
}

var (
	reKernelVersion = regexp.MustCompile(`^Darwin Kernel Version (?P<darwin>.+): (?P<date>.+); root:xnu.*-(?P<xnu>.+)/(?P<type>.+)_(?P<arch>.+)_(?P<cpu>.+)$`)
	reLLVMVersion   = regexp.MustCompile(`^Apple LLVM (?P<version>.+) \(clang-(?P<clang>.+)\) \[(?P<flags>.+)\]$`)
	versionCache    sync.Map
)

func versionCacheKey(m *macho.File) string {
	if m == nil {
		return ""
	}
	if uuid := m.UUID(); uuid != nil {
		return uuid.String()
	}
	return ""
}

func cloneVersion(v *Version) *Version {
	if v == nil {
		return nil
	}
	cp := *v
	cp.LLVMVersion.Flags = slices.Clone(v.LLVMVersion.Flags)
	return &cp
}

func (v *Version) String() string {
	var llvm string
	if len(v.rawLLVM) > 0 {
		llvm = fmt.Sprintf("\n%s", v.rawLLVM)
	}
	return fmt.Sprintf("%s%s", v.rawKernel, llvm)
}

// ParseImg4Data parses a img4 data containing a compressed kernelcache.
func ParseImg4Data(data []byte) (*CompressedCache, error) {
	utils.Indent(log.Debug, 2)("Parsing Kernelcache IMG4")

	// NOTE: openssl asn1parse -i -inform DER -in kernelcache.iphone10 | less (to get offset)
	//       openssl asn1parse -i -inform DER -in kernelcache.iphone10 -strparse OFFSET -noout -out lzfse.bin

	i, err := img4.ParsePayload(data)
	if err != nil {
		return nil, errors.Wrap(err, "failed to ASN.1 parse kernelcache")
	}
	if i.Encrypted {
		return nil, ErrEncryptedKernelCache
	}
	if len(i.Data) < 4 {
		return nil, fmt.Errorf("kernelcache payload too short: %d bytes", len(i.Data))
	}

	cc := CompressedCache{
		Magic: make([]byte, 4),
		Size:  len(i.Data),
		Data:  i.Data,
	}

	// Read file header magic.
	if err := binary.Read(bytes.NewBuffer(i.Data[:4]), binary.BigEndian, &cc.Magic); err != nil {
		return nil, err
	}

	return &cc, nil
}

// Parse parses the compressed kernelcache Img4 data
func Parse(r io.ReadCloser) ([]byte, error) {
	var buf bytes.Buffer

	if _, err := r.Read(buf.Bytes()); err != nil {
		return nil, errors.Wrap(err, "failed to read data")
	}

	kcomp, err := ParseImg4Data(buf.Bytes())
	if err != nil {
		return nil, errors.Wrap(err, "failed parse kernelcache img4")
	}

	dec, err := DecompressData(kcomp)
	if err != nil {
		return nil, errors.Wrap(err, "failed to decompress kernelcache")
	}
	r.Close()

	return dec, nil
}

// Decompress decompresses a compressed kernelcache
func Decompress(kcache, outputDir string) error {
	content, err := os.ReadFile(kcache)
	if err != nil {
		return errors.Wrap(err, "failed to read Kernelcache")
	}

	kc, err := ParseImg4Data(content)
	if err != nil {
		return errors.Wrap(err, "failed parse compressed kernelcache Img4")
	}

	utils.Indent(log.Debug, 2)("Decompressing Kernelcache")
	dec, err := DecompressData(kc)
	if err != nil {
		return fmt.Errorf("failed to decompress kernelcache %s: %v", kcache, err)
	}

	outputName := filepath.Base(kcache) + ".decompressed"
	outputPath := filepath.Join(filepath.Dir(kcache), outputName)
	if outputDir != "" {
		outputPath = filepath.Join(outputDir, outputName)
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return errors.Wrap(err, "failed to create output directory")
	}

	if err := os.WriteFile(outputPath, dec, 0660); err != nil {
		return errors.Wrap(err, "failed to write kernelcache")
	}
	utils.Indent(log.Info, 2)("Created " + outputPath)
	return nil
}

// DecompressKernelManagement decompresses a compressed KernelManagement_host kernelcache
func DecompressKernelManagement(kcache, outputDir string) error {
	km, err := img4.Open(kcache)
	if err != nil {
		return fmt.Errorf("failed to parse kernelmanagement img4: %v", err)
	}

	data, err := km.Payload.GetData()
	if err != nil {
		return fmt.Errorf("failed to get kernelmanagement data: %v", err)
	}

	outputName := filepath.Base(kcache) + ".decompressed"
	outputPath := filepath.Join(filepath.Dir(kcache), outputName)
	if outputDir != "" {
		outputPath = filepath.Join(outputDir, outputName)
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("failed to create output directory for %s: %v", outputPath, err)
	}

	if err = os.WriteFile(outputPath, data, 0660); err != nil {
		return fmt.Errorf("failed to write kernelcache %s: %v", outputPath, err)
	}

	utils.Indent(log.Info, 2)("Created " + outputPath)
	return nil
}

// DecompressKernelManagementData decompresses a compressed KernelManagement_host kernelcache's data
func DecompressKernelManagementData(kcache string) ([]byte, error) {
	km, err := img4.Open(kcache)
	if err != nil {
		return nil, fmt.Errorf("failed to parse kernelmanagement img4: %v", err)
	}

	if km.Payload == nil {
		return nil, fmt.Errorf("kernelmanagement img4 payload is nil")
	}

	data, err := km.Payload.GetData()
	if err != nil {
		return nil, fmt.Errorf("failed to get kernelmanagement data: %v", err)
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("kernelmanagement img4 payload data is empty")
	}

	return data, nil
}

// thinSingleSlice returns data itself when it is a thin Mach-O, or the one
// slice of a universal kernelcache: exactly its declared offset and size, so
// padding after the slice is dropped. Essentially: lipo -thin arm64e.
func thinSingleSlice(data []byte) ([]byte, error) {
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if errors.Is(err, macho.ErrNotFat) {
		return data, nil
	}
	if err != nil {
		return nil, errors.Wrap(err, "failed to parse fat mach-o")
	}
	if len(fat.Arches) > 1 {
		return nil, errors.New("found more than 1 mach-o fat file")
	}
	// NewFatFile has checked that the slice lies inside data.
	arch := fat.Arches[0]
	utils.Indent(log.Debug, 3)(fmt.Sprintf("Extracting arch '%s, %s' from single slice fat MachO file",
		arch.CPU, arch.SubCPU.String(arch.CPU)))
	return data[arch.Offset64 : arch.Offset64+arch.Size64], nil
}

// DecompressData decompresses compressed kernelcache []byte data
func DecompressData(cc *CompressedCache) ([]byte, error) {
	utils.Indent(log.Debug, 2)("Decompressing Kernelcache")

	if isLZFSE, err := magic.IsLZFSE(cc.Data); err != nil {
		return nil, fmt.Errorf("failed to check if kernelcache is lzfse compressed: %v", err)
	} else if isLZFSE {
		utils.Indent(log.Debug, 2)("Detected LZFSE compression")
		decompressed, err := comp.Decompress(cc.Data, comp.LZFSE)
		if err != nil {
			return nil, fmt.Errorf("failed to decompress kernelcache: %v", err)
		}
		if len(decompressed) == 0 {
			return nil, fmt.Errorf("failed to LZFSE decompress kernelcache")
		}
		return thinSingleSlice(decompressed)
	} else if bytes.Contains(cc.Magic, []byte("comp")) { // LZSS
		utils.Indent(log.Debug, 3)("kernelcache is LZSS compressed")
		return decompressLZSS(cc)
	} else if len(cc.Data) >= 8 &&
		types.Magic(binary.LittleEndian.Uint64(cc.Data[0:8])) == types.Magic64 { // uncompressed
		return cc.Data, nil
	}

	return []byte{}, errors.New("unsupported compression (possibly encrypted)")
}

// decompressLZSS decompresses an LZSS kernelcache. It sets cc.Header to the LZSS
// header and cc.Data to the compressed data after it.
func decompressLZSS(cc *CompressedCache) ([]byte, error) {
	buffer := bytes.NewBuffer(cc.Data)
	lzssHeader := lzss.Header{}
	// Read entire file header.
	if err := binary.Read(buffer, binary.BigEndian, &lzssHeader); err != nil {
		return nil, fmt.Errorf("failed to read LZSS header: %w", err)
	}

	msg := fmt.Sprintf("compressed size: %d, uncompressed: %d, checkSum: 0x%x",
		lzssHeader.CompressedSize,
		lzssHeader.UncompressedSize,
		lzssHeader.CheckSum,
	)
	utils.Indent(log.Debug, 3)(msg)

	cc.Header = lzssHeader

	if uint64(lzssHeader.CompressedSize) > uint64(buffer.Len()) {
		return nil, fmt.Errorf("compressed_size: %d is greater than remaining_size: %d",
			lzssHeader.CompressedSize, buffer.Len())
	}
	// 17 bytes of LZSS hold at most eight matches of 18 bytes.
	maxSize := uint64(lzssHeader.CompressedSize)*144/17 + 18
	if uint64(lzssHeader.UncompressedSize) > maxSize {
		return nil, fmt.Errorf("uncompressed_size: %d is greater than %d, "+
			"the most that compressed_size: %d can hold",
			lzssHeader.UncompressedSize, maxSize, lzssHeader.CompressedSize)
	}

	// Read compressed file data.
	cc.Data = buffer.Next(int(lzssHeader.CompressedSize))
	dec := lzss.Decompress(cc.Data)
	if uint64(len(dec)) != uint64(lzssHeader.UncompressedSize) {
		return nil, fmt.Errorf("decompressed size mismatch: expected %d bytes, got %d",
			lzssHeader.UncompressedSize, len(dec))
	}
	return dec, nil
}

// Extract extracts and decompresses a kernelcache from ipsw
func Extract(ipsw, destPath, device string) (map[string][]string, error) {
	// Parse IPSW info first to determine which kernelcache(s) to extract
	i, err := info.Parse(ipsw)
	if err != nil {
		return nil, fmt.Errorf("failed to parse ipsw info: %v", err)
	}

	// Determine which kernelcache files to extract
	var targetKCs []string
	if len(device) > 0 {
		// Only extract kernelcache(s) for the specified device
		targetKCs = i.GetKernelCacheForDevice(device)
		if len(targetKCs) == 0 {
			return nil, fmt.Errorf("no kernelcache found for device %s in IPSW", device)
		}
	}

	return extractKernelcaches(i, ipsw, destPath, targetKCs)
}

// ExtractWithInfo extracts only the named kernelcache(s) from ipsw, reusing
// already-parsed IPSW metadata instead of re-running info.Parse. Each target is
// a BuildManifest kernelcache path (as returned by
// BuildManifest.GetKernelCaches or Info.GetKernelCacheForDevice); passing none
// extracts every kernelcache in the IPSW, matching [Extract].
//
// Prefer this over Extract when the caller already holds an *info.Info and
// knows which kernelcache it needs: Extract with an empty device inflates and
// decompresses every kernelcache in the archive, which on a multi-device IPSW is
// many ~100MB writes the caller may not want.
func ExtractWithInfo(i *info.Info, ipsw, destPath string, targets ...string) (map[string][]string, error) {
	if i == nil {
		return nil, fmt.Errorf("missing IPSW metadata")
	}
	return extractKernelcaches(i, ipsw, destPath, targets)
}

// extractKernelcaches decompresses the kernelcache entries selected by
// targetKCs (all of them when targetKCs is empty) and writes the results under
// destPath. It returns each written path mapped to the devices that kernelcache
// supports.
func extractKernelcaches(i *info.Info, ipsw, destPath string, targetKCs []string) (map[string][]string, error) {
	return extractKernelcachesWithCleanup(i, ipsw, destPath, targetKCs, os.RemoveAll)
}

// Outputs are decoded into a staging directory and renamed into place only when
// every member decoded, so a decoding failure publishes nothing; a rename that
// fails leaves the outputs renamed before it. removeAll removes the staging
// directory.
func extractKernelcachesWithCleanup(i *info.Info, ipsw, destPath string, targetKCs []string,
	removeAll func(string) error) (_ map[string][]string, retErr error) {
	zr, err := zip.OpenReader(ipsw)
	if err != nil {
		return nil, fmt.Errorf("failed to unzip kernelcache: %w", err)
	}
	defer func() { retErr = stderrors.Join(retErr, zr.Close()) }()

	jobs := planKernelcacheJobs(i, zr.File, destPath, targetKCs)
	if len(jobs) == 0 {
		return map[string][]string{}, nil // leave destPath untouched
	}
	destPath = filepath.Clean(destPath)
	if err := os.MkdirAll(destPath, 0750); err != nil {
		return nil, fmt.Errorf("failed to create output directory: %w", err)
	}
	// Beside the outputs, so that publishing is a rename.
	stage, err := os.MkdirTemp(destPath, ".ipsw-kcache-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory to store kernelcache: %w", err)
	}
	defer func() {
		if err := removeAll(stage); err != nil {
			retErr = stderrors.Join(retErr, fmt.Errorf("failed to clean kernel extraction: %w", err))
		}
	}()

	if err := stageKernelcaches(jobs, stage, kernelcacheBudget); err != nil {
		return nil, err
	}
	return publishKernelcaches(jobs)
}

type kernelcacheJob struct {
	member  *zip.File
	staged  string // set once the staging directory exists
	output  string
	devices []string
}

// planKernelcacheJobs resolves every output name before any work starts. When
// two members map to one output, only the last one is kept.
func planKernelcacheJobs(i *info.Info, files []*zip.File, destPath string,
	targetKCs []string) []kernelcacheJob {
	var jobs []kernelcacheJob
	slots := make(map[string]int)
	for _, f := range files {
		if !strings.Contains(f.Name, "kernelcache") || f.FileInfo().IsDir() ||
			len(targetKCs) > 0 && !slices.Contains(targetKCs, f.Name) {
			continue
		}
		base := filepath.Base(filepath.Clean(f.Name))
		job := kernelcacheJob{
			member:  f,
			output:  filepath.Join(destPath, i.GetKernelCacheFileName(base)),
			devices: i.GetDevicesForKernelCache(base),
		}
		if at, ok := slots[job.output]; ok {
			jobs[at] = job
			continue
		}
		slots[job.output] = len(jobs)
		jobs = append(jobs, job)
	}
	return jobs
}

const (
	// kernelcacheBudget bounds the estimated bytes of kernelcache work in
	// flight. It only delays work: a member larger than the budget runs alone.
	// The largest member in 19 IPSWs (iOS 6 to macOS 27) is 34.1 MB, which
	// weighs 205 MB, so about five such members run at once.
	kernelcacheBudget = 1 << 30
	// kernelcacheWeight covers the member, its image of about four times the
	// size, and one more copy of the member made while decoding.
	kernelcacheWeight = 6
)

// stageKernelcaches decodes the jobs in parallel, within budget bytes. It returns
// the error of the first failing job in job order and starts no new work after a
// failure.
func stageKernelcaches(jobs []kernelcacheJob, stage string, budget int64) error {
	admission := semaphore.NewWeighted(budget)
	errs := make([]error, len(jobs))
	group, ctx := errgroup.WithContext(context.Background())
	group.SetLimit(runtime.GOMAXPROCS(0))
	for n := range jobs {
		job := &jobs[n]
		job.staged = filepath.Join(stage, strconv.Itoa(n))
		size := min(job.member.UncompressedSize64, uint64(budget/kernelcacheWeight))
		weight := int64(size) * kernelcacheWeight
		if admission.Acquire(ctx, weight) != nil {
			break // a job failed
		}
		group.Go(func() error {
			defer admission.Release(weight)
			errs[n] = stageKernelcache(job.member, job.staged)
			return errs[n]
		})
	}
	_ = group.Wait() // the first failure in time, not in job order
	return cmp.Or(errs...)
}

func stageKernelcache(f *zip.File, path string) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			retErr = fmt.Errorf("failed to decompress kernelcache data %s: %v", f.Name, r)
		}
	}()
	content, err := readZipFileExact(f)
	if err != nil {
		return fmt.Errorf("failed to unzip kernelcache: %w", err)
	}
	kc, err := ParseImg4Data(content)
	if err != nil {
		return fmt.Errorf("failed to parse im4p kernelcache data: %w", err)
	}
	dec, err := DecompressData(kc)
	if err != nil {
		return fmt.Errorf("failed to decompress kernelcache data: %w", err)
	}
	if err := os.WriteFile(path, dec, 0660); err != nil {
		return fmt.Errorf("failed to write decompressed kernelcache: %w", err)
	}
	return nil
}

// publishKernelcaches renames every staged file over its output, keeping the
// permissions of a file it replaces.
func publishKernelcaches(jobs []kernelcacheJob) (map[string][]string, error) {
	artifacts := make(map[string][]string, len(jobs))
	for _, job := range jobs {
		var err error
		if fi, statErr := os.Stat(job.output); statErr == nil && fi.Mode().IsRegular() {
			err = os.Chmod(job.staged, fi.Mode().Perm())
		}
		if err == nil {
			err = os.Rename(job.staged, job.output)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to write decompressed kernelcache: %w", err)
		}
		artifacts[job.output] = job.devices
	}
	return artifacts, nil
}

// RemoteParse parses plist files in a remote ipsw file
func RemoteParse(zr *zip.Reader, destPath, device string) (map[string][]string, error) {
	i, err := info.ParseZipFiles(zr.File)
	if err != nil {
		return nil, err
	}
	return RemoteParseWithInfo(i, zr, destPath, device)
}

// RemoteParseWithInfo extracts remote kernelcaches using already-parsed IPSW
// metadata.
func RemoteParseWithInfo(i *info.Info, zr *zip.Reader, destPath, device string) (map[string][]string, error) {
	if i == nil {
		return nil, fmt.Errorf("missing remote IPSW metadata")
	}

	artifacts := make(map[string][]string)

	for _, f := range zr.File {
		if strings.Contains(f.Name, "kernelcache.") {
			fname := filepath.Join(destPath, filepath.Clean(i.GetKernelCacheFileName(f.Name)))
			if len(device) > 0 && !slices.Contains(i.GetDevicesForKernelCache(f.Name), device) {
				continue // skip if kernel not for given device
			}
			if _, err := os.Stat(fname); os.IsNotExist(err) {
				kdata, err := readZipFileExact(f)
				if err != nil {
					return nil, err
				}

				kcomp, err := ParseImg4Data(kdata)
				if err != nil {
					return nil, fmt.Errorf("failed to parse kernelcache im4p %s: %w", f.Name, err)
				}

				dec, err := DecompressData(kcomp)
				if err != nil {
					return nil, fmt.Errorf("failed to decompress kernelcache %s: %v", f.Name, err)
				}

				if err := os.MkdirAll(filepath.Dir(fname), 0750); err != nil {
					return nil, fmt.Errorf("failed to create destination directory: %v", err)
				}
				if err := os.WriteFile(fname, dec, 0660); err != nil {
					return nil, fmt.Errorf("failed to write kernelcache %s: %v", fname, err)
				}
				artifacts[fname] = i.GetDevicesForKernelCache(f.Name)
			} else {
				log.Warnf("kernelcache already exists: %s", fname)
			}
		}
	}

	return artifacts, nil
}

// zipReadHint caps the buffer reserved from a member's declared size. A larger
// member still reads in full: the buffer grows as its bytes arrive.
const zipReadHint = 64 << 20

// readZipFileExact reads a member to its end, which also verifies its declared
// size and checksum.
func readZipFileExact(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open kernelcache %s in zip: %v", f.Name, err)
	}
	defer rc.Close()
	hint := min(f.UncompressedSize64, zipReadHint) + bytes.MinRead
	buf := bytes.NewBuffer(make([]byte, 0, hint))
	if _, err := buf.ReadFrom(rc); err != nil {
		return nil, fmt.Errorf("failed to read kernelcache %s: %w", f.Name, err)
	}
	return buf.Bytes(), nil
}

func GetVersion(m *macho.File) (*Version, error) {
	var kv Version

	kc := m

	if kc.FileTOC.FileHeader.Type == types.MH_FILESET {
		var err error
		kc, err = m.GetFileSetFileByName("kernel")
		if err != nil {
			return nil, fmt.Errorf("failed to parse fileset entry 'kernel': %v", err)
		}
	}

	if key := versionCacheKey(kc); key != "" {
		if cached, ok := versionCache.Load(key); ok {
			if v, ok := cached.(*Version); ok {
				return cloneVersion(v), nil
			}
		}
	}

	if sec := kc.Section("__TEXT", "__const"); sec != nil {
		dat, err := sec.Data()
		if err != nil {
			return nil, fmt.Errorf("failed to read cstrings in %s.%s: %v", sec.Seg, sec.Name, err)
		}

		csr := bytes.NewBuffer(dat[:])

		foundKV := false
		foundLLVM := false

		for {
			s, err := csr.ReadString('\x00')

			if err == io.EOF {
				break
			}

			if err != nil {
				return nil, fmt.Errorf("failed to read string: %v", err)
			}

			s = strings.Trim(s, "\x00")

			if len(s) > 0 {
				if utils.IsASCII(s) {
					if reKernelVersion.MatchString(s) {
						foundKV = true
						kv.rawKernel = s
						matches := reKernelVersion.FindStringSubmatch(s)
						kv.KernelVersion.Darwin = matches[reKernelVersion.SubexpIndex("darwin")]
						// TODO: confirm that day is not in form 02 for day
						kv.KernelVersion.Date, err = time.Parse("Mon Jan 2 15:04:05 MST 2006", matches[reKernelVersion.SubexpIndex("date")])
						if err != nil {
							return nil, fmt.Errorf("failed to parse date %s: %v", matches[reKernelVersion.SubexpIndex("date")], err)
						}
						kv.KernelVersion.XNU = matches[reKernelVersion.SubexpIndex("xnu")]
						kv.KernelVersion.Type = matches[reKernelVersion.SubexpIndex("type")]
						kv.KernelVersion.Arch = matches[reKernelVersion.SubexpIndex("arch")]
						kv.KernelVersion.CPU = matches[reKernelVersion.SubexpIndex("cpu")]
					}

					if reLLVMVersion.MatchString(s) {
						foundLLVM = true
						kv.rawLLVM = s
						matches := reLLVMVersion.FindStringSubmatch(s)
						kv.LLVMVersion.Version = matches[reLLVMVersion.SubexpIndex("version")]
						kv.LLVMVersion.Clang = matches[reLLVMVersion.SubexpIndex("clang")]
						kv.LLVMVersion.Flags = strings.Split(matches[reLLVMVersion.SubexpIndex("flags")], ", ")
					}

					if foundKV && foundLLVM {
						break
					}
				}
			}
		}
	} else {
		return nil, fmt.Errorf("section __TEXT.__const not found in kernelcache (if this is a macOS kernel you might need to first extract the fileset entry)")
	}

	if key := versionCacheKey(kc); key != "" {
		versionCache.Store(key, cloneVersion(&kv))
	}

	return &kv, nil
}
