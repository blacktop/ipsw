// Package extract contains the extract commands.
package extract

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/AlecAivazis/survey/v2"
	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/atomicfile"
	fwcmd "github.com/blacktop/ipsw/internal/commands/fw"
	"github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/internal/download"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/img3"
	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/info"
	"github.com/blacktop/ipsw/pkg/kernelcache"
	"github.com/blacktop/ipsw/pkg/ota"
	"github.com/blacktop/ipsw/pkg/plist"
	"golang.org/x/term"
)

var ErrNoDecryptionKey = errors.New("no decryption key found")

type remoteKernelcacheMember struct {
	file    *zip.File
	devices []string
	output  string
	// iv/key are populated when a wiki key matches the member; payload is populated
	// when the member was peeked and found unencrypted (already decompressed).
	iv      []byte
	key     []byte
	payload []byte
}

type remoteReaderCache struct {
	client       *http.Client
	readers      map[int]*zip.Reader
	url          string
	proxy        string
	insecure     bool
	folder       string
	folderDevice string
	folderSet    bool
}

// Config is the extract command configuration.
type Config struct {
	// path to the IPSW
	IPSW string `json:"ipsw,omitempty"`
	// url to the remote IPSW
	URL string `json:"url,omitempty"`
	// regex pattern to search for in the IPSW
	Pattern string `json:"pattern,omitempty"`
	// arches of the DSCs to extract
	Arches []string `json:"arches,omitempty"`
	// extract the DriverKit DSCs
	DriverKit bool `json:"driver_kit,omitempty"`
	// extract the DriverKit DSCs
	AllDSCs bool `json:"all_dscs,omitempty"`
	// extract a single device's kernelcache
	KernelDevice string `json:"kernel_device,omitempty"`
	// http proxy to use
	Proxy string `json:"proxy,omitempty"`
	// don't verify the certificate chain
	Insecure bool `json:"insecure,omitempty"`
	// search the DMGs for files
	DMGs bool `json:"dmgs,omitempty"`
	// Ranged reads matching files without downloading or mounting a disk image.
	Ranged    bool   `json:"ranged,omitempty"`
	RangedDMG string `json:"ranged_dmg,omitempty"`
	// type of DMG to extract
	// pattern: (app|sys|fs|exc|rdisk|rosetta)
	DmgType string `json:"dmg_type,omitempty"`
	// flatten the extracted files paths (remove the folders)
	Flatten bool `json:"flatten,omitempty"`
	// show the progress bar (when using the CLI)
	Progress bool `json:"progress,omitempty"`
	// Is AEA private key encrypted
	Encrypted bool `json:"encrypted,omitempty"`
	// AEA private key PEM DB JSON file
	PemDB string `json:"pem_db,omitempty"`
	// AEA private key in base64 format
	AEAKey string `json:"aea_key,omitempty"`
	// output directory to write extracted files to
	Output string `json:"output,omitempty"`
	// output as JSON
	JSON bool `json:"json,omitempty"`
	// show info
	Info bool `json:"info,omitempty"`
	// interactively prompt the user to pick which matching files to extract
	Prompt bool `json:"-"`
	// Lookup decryption keys from theapplewiki.com
	Lookup bool `json:"lookup,omitempty"`
	// FirmwareKeys are caller-provided decryption keys from theapplewiki.com
	FirmwareKeys download.WikiFWKeys `json:"-"`
	// BuildManifest identity selector (used for rdisk)
	Ident string `json:"ident,omitempty"`
	// Context stops the reading of local disk images; nil never does
	Context context.Context `json:"-"`

	info     *info.Info
	wikiKeys download.WikiFWKeys

	remote remoteReaderCache
}

func (c *Config) context() context.Context {
	if c.Context == nil {
		return context.Background()
	}
	return c.Context
}

func isURL(str string) bool {
	u, err := url.Parse(str)
	return err == nil && u.Scheme != "" && u.Host != ""
}

// decryptExtractedIM4P decrypts an extracted IM4P file using wiki keys if available
// Returns the new path to the decrypted file (with original extension removed)
func decryptExtractedIM4P(extractedPath string, wikiKeys download.WikiFWKeys) (string, error) {
	if wikiKeys == nil {
		return extractedPath, nil
	}

	// Create decrypted output file without the .im4p/.img3 extension
	// e.g., DeviceTree.n51ap.im4p -> DeviceTree.n51ap
	decryptedPath := strings.TrimSuffix(extractedPath, filepath.Ext(extractedPath))

	decrypted, err := DecryptPayloadWithKeys(extractedPath, decryptedPath, wikiKeys)
	if err != nil {
		return extractedPath, fmt.Errorf("failed to decrypt %s: %v", filepath.Base(extractedPath), err)
	}
	if !decrypted {
		log.Debugf("no key found for %s", filepath.Base(extractedPath))
		return extractedPath, nil
	}
	log.Infof("Decrypting %s", filepath.Base(extractedPath))

	// Remove original encrypted file
	if err := os.Remove(extractedPath); err != nil {
		log.Warnf("failed to remove encrypted file: %v", err)
	}

	return decryptedPath, nil
}

// DecryptPayloadWithKeys decrypts an extracted IM4P/IMG3 payload if a matching wiki key exists.
func DecryptPayloadWithKeys(inputPath, outputPath string, wikiKeys download.WikiFWKeys) (bool, error) {
	iv, key, ok, err := firmwareKeyForFile(wikiKeys, inputPath)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(outputPath), 0750); err != nil {
		return false, fmt.Errorf("failed to create output directory: %v", err)
	}
	isImg3, err := magic.IsImg3(inputPath)
	if err != nil {
		return false, err
	}
	if isImg3 {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return false, err
		}
		data, err = img3.Decrypt(data, iv, key)
		if err != nil {
			return false, err
		}
		target, err := atomicfile.Resolve(outputPath)
		if err != nil {
			return false, err
		}
		if err := atomicfile.Write(target, 0o644, func(out *os.File) error {
			_, err := out.Write(data)
			return err
		}); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := img4.DecryptPayload(inputPath, outputPath, iv, key); err != nil {
		return false, err
	}
	return true, nil
}

func firmwareKeyForFile(wikiKeys download.WikiFWKeys, filename string) ([]byte, []byte, bool, error) {
	if wikiKeys == nil {
		return nil, nil, false, nil
	}
	for _, fwKey := range wikiKeys {
		for idx, keyFilename := range fwKey.Filename {
			if !firmwareKeyFilenameMatches(filename, keyFilename) {
				continue
			}
			iv, key, ok, err := decodeFirmwareKeyMaterial(fwKey, idx)
			if err != nil || ok {
				return iv, key, ok, err
			}
		}
	}
	return nil, nil, false, nil
}

func firmwareKeyFilenameMatches(path, keyFilename string) bool {
	if len(keyFilename) == 0 {
		return false
	}
	normalizedPath := strings.ToLower(strings.ReplaceAll(path, " ", "_"))
	normalizedKeyFilename := strings.ToLower(strings.ReplaceAll(keyFilename, " ", "_"))
	return strings.HasSuffix(normalizedPath, normalizedKeyFilename)
}

func decodeFirmwareKeyMaterial(fwKey download.WikiFWKey, idx int) ([]byte, []byte, bool, error) {
	if idx < len(fwKey.Iv) && idx < len(fwKey.Key) && isKnownKeyPart(fwKey.Iv[idx]) && isKnownKeyPart(fwKey.Key[idx]) {
		iv, err := hex.DecodeString(fwKey.Iv[idx])
		if err != nil {
			return nil, nil, false, fmt.Errorf("failed to decode iv: %v", err)
		}
		key, err := hex.DecodeString(fwKey.Key[idx])
		if err != nil {
			return nil, nil, false, fmt.Errorf("failed to decode key: %v", err)
		}
		return iv, key, true, nil
	}
	if idx < len(fwKey.Kbag) && isKnownKeyPart(fwKey.Kbag[idx]) {
		kbag, err := hex.DecodeString(fwKey.Kbag[idx])
		if err != nil {
			return nil, nil, false, fmt.Errorf("failed to decode kbag: %v", err)
		}
		if len(kbag) <= aes.BlockSize {
			return nil, nil, false, fmt.Errorf("kbag is too short: %d bytes", len(kbag))
		}
		return kbag[:aes.BlockSize], kbag[aes.BlockSize:], true, nil
	}
	return nil, nil, false, nil
}

func isKnownKeyPart(value string) bool {
	return len(value) > 0 && !strings.EqualFold(value, "Unknown")
}

// loadInfo parses the IPSW metadata once. With Lookup enabled it fetches the
// legacy firmware keys first so an encrypted DeviceTree can be read.
func loadInfo(c *Config) (*info.Info, error) {
	if c.info != nil {
		return c.info, nil
	}
	fPath := filepath.Clean(c.IPSW)
	if c.Lookup && c.wikiKeys == nil {
		log.Debugf("Lookup enabled, parsing IPSW path: %s", fPath)
		log.Info("Looking up decryption keys...")
		wkeys, lookupErr := download.LookupKeysFromPath(fPath, "", false)
		if lookupErr != nil {
			log.Warnf("failed to lookup keys from theapplewiki.com: %v", lookupErr)
		} else {
			c.wikiKeys = wkeys // Store keys for later use in extraction
			dtkey, keyErr := wkeys.GetKeyByRegex(`.*DeviceTree.*(img3|im4p)$`)
			if keyErr != nil {
				log.Warnf("failed to get DeviceTree key: %v", keyErr)
			} else {
				log.Debugf("Found DeviceTree key: %s", dtkey)
				i, err := info.Parse(fPath, dtkey)
				if err != nil {
					return nil, fmt.Errorf("failed to parse plists in IPSW: %v", err)
				}
				c.info = i
			}
		}
	}
	if c.info == nil {
		i, err := info.Parse(fPath)
		if err != nil {
			return nil, fmt.Errorf("failed to parse plists in IPSW: %v", err)
		}
		c.info = i
	}
	return c.info, nil
}

func getFolder(c *Config) (*info.Info, string, error) {
	i, err := loadInfo(c)
	if err != nil {
		return nil, "", err
	}
	folder, err := extractionFolder(i, c.KernelDevice)
	if err != nil {
		return i, folder, fmt.Errorf("failed to get folder from IPSW metadata: %v", err)
	}
	return i, folder, nil
}

func getRemoteFolder(c *Config) (*info.Info, *zip.Reader, string, error) {
	return getRemoteFolderWithBlockSize(c, 0)
}

func getRemoteFolderWithBlockSize(c *Config, blockSize int) (*info.Info, *zip.Reader, string, error) {
	zr, err := c.remoteZipReader(blockSize)
	if err != nil {
		return nil, nil, "", fmt.Errorf("unable to download remote zip: %w", err)
	}
	if c.info == nil {
		if c.Lookup {
			log.Info("Looking up decryption keys...")
			wkeys, lookupErr := download.LookupKeysFromPath(c.URL, c.Proxy, c.Insecure)
			if lookupErr != nil {
				log.Warnf("failed to lookup keys from theapplewiki.com: %v", lookupErr)
			} else {
				c.wikiKeys = wkeys // Store keys for later use in extraction
				dtkey, keyErr := wkeys.GetKeyByRegex(`.*DeviceTree.*(img3|im4p)$`)
				if keyErr != nil {
					log.Warnf("failed to get DeviceTree key: %v", keyErr)
				} else {
					c.info, err = info.ParseZipFiles(zr.File, dtkey)
					if err != nil {
						return nil, nil, "", fmt.Errorf("failed to parse plists in remote zip: %v", err)
					}
				}
			}
		}
		if c.info == nil {
			c.info, err = info.ParseZipFiles(zr.File)
			if err != nil {
				return nil, nil, "", fmt.Errorf("failed to parse plists in remote zip: %v", err)
			}
		}
	}
	if !c.remote.folderSet || c.remote.folderDevice != c.KernelDevice {
		folder, err := extractionFolder(c.info, c.KernelDevice)
		if err != nil {
			return nil, nil, "", fmt.Errorf("failed to get folder from remote zip metadata: %v", err)
		}
		c.remote.folder = folder
		c.remote.folderDevice = c.KernelDevice
		c.remote.folderSet = true
	}
	return c.info, zr, c.remote.folder, nil
}

func (c *Config) remoteZipReader(blockSize int) (*zip.Reader, error) {
	c.resetRemoteReaderCacheIfNeeded()
	blockSize = download.NormalizeRemoteZipBlockSize(blockSize)
	if c.remote.readers == nil {
		c.remote.readers = make(map[int]*zip.Reader)
	}
	if zr := c.remote.readers[blockSize]; zr != nil {
		return zr, nil
	}
	zr, err := download.NewRemoteZipReader(c.URL, &download.RemoteConfig{
		Proxy:     c.Proxy,
		Insecure:  c.Insecure,
		Client:    c.remoteHTTPClient(),
		BlockSize: blockSize,
	})
	if err != nil {
		return nil, err
	}
	c.remote.readers[blockSize] = zr
	return zr, nil
}

func (c *Config) resetRemoteReaderCacheIfNeeded() {
	if c.remote.url == c.URL && c.remote.proxy == c.Proxy && c.remote.insecure == c.Insecure {
		return
	}
	c.Close()
	c.remote = remoteReaderCache{
		url:      c.URL,
		proxy:    c.Proxy,
		insecure: c.Insecure,
	}
	c.info = nil
	c.wikiKeys = nil
}

// Close closes idle remote HTTP connections held by the config.
func (c *Config) Close() {
	if c == nil || c.remote.client == nil {
		return
	}
	c.remote.client.CloseIdleConnections()
}

func (c *Config) remoteHTTPClient() *http.Client {
	if c.remote.client == nil {
		c.remote.client = download.NewRemoteHTTPClient(c.Proxy, c.Insecure)
	}
	return c.remote.client
}

func tuneRemoteZipReader(c *Config, zr *zip.Reader, files []*zip.File) (*zip.Reader, error) {
	blockSize := download.RemoteZipBlockSizeForFiles(files)
	if blockSize <= download.DefaultRemoteZipBlockSize {
		return zr, nil
	}
	_, tuned, _, err := getRemoteFolderWithBlockSize(c, blockSize)
	if err != nil {
		return nil, err
	}
	return tuned, nil
}

func exactZipNamePattern(name string) *regexp.Regexp {
	return regexp.MustCompile("^" + regexp.QuoteMeta(name) + "$")
}

func keybagZipFiles(files []*zip.File, pattern string) ([]*zip.File, error) {
	if len(pattern) == 0 {
		pattern = `.*im4p$`
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("failed to compile --pattern regexp: %v", err)
	}
	return matchingZipFiles(files, re), nil
}

func matchingZipFiles(files []*zip.File, pattern *regexp.Regexp) []*zip.File {
	matches := make([]*zip.File, 0)
	for _, file := range files {
		if file.FileInfo().IsDir() || !pattern.MatchString(file.Name) {
			continue
		}
		matches = append(matches, file)
	}
	return matches
}

// dmgPathForType returns the IPSW member for a DMG type; ident selects the
// RestoreRamDisk variant.
func dmgPathForType(i *info.Info, dmgType, ident string) (string, error) {
	get := map[string]func() (string, error){
		"app":     i.GetAppOsDmg,
		"sys":     i.GetSystemOsDmg,
		"fs":      i.GetFileSystemOsDmg,
		"exc":     i.GetExclaveOSDmg,
		"rdisk":   func() (string, error) { return i.GetRestoreRamDiskDmg(ident) },
		"rosetta": i.GetRosettaOsDmg,
	}[dmgType]
	if get == nil {
		return "", fmt.Errorf("unknown DMG type %q", dmgType)
	}
	dmgPath, err := get()
	if err != nil {
		return "", fmt.Errorf("failed to find %s DMG in IPSW: %w", dmgType, err)
	}
	return dmgPath, nil
}

func matchingZipFileName(files []*zip.File, name string) []*zip.File {
	matches := make([]*zip.File, 0)
	for _, file := range files {
		if file.FileInfo().IsDir() || file.Name != name {
			continue
		}
		matches = append(matches, file)
	}
	return matches
}

// dmgExtractOptions selects files inside a DMG and supplies what is needed to
// open it: the AEA PEM database and legacy firmware keys.
type dmgExtractOptions struct {
	pattern *regexp.Regexp
	pemDB   string
	keys    download.WikiFWKeys
}

// cleanupDMGFile reads retain after the later unmount defer has run.
func cleanupDMGFile(path string, retain *bool) {
	if !*retain {
		_ = os.Remove(path)
	}
}

func extractFromDMG(ipswPath, dmgPath, destPath string, opts dmgExtractOptions) (out []string, retErr error) {
	skipCleanup := false
	reusedAEA := false
	tmpExtractDir := ""

	// For AEA-encrypted DMGs, check if the decrypted version already exists
	// (e.g. already extracted + mounted by a prior step like mountSystemOsDMGs).
	// Reuse it to avoid overwriting a mounted DMG's backing file.
	if filepath.Ext(dmgPath) == ".aea" {
		decryptedPath := strings.TrimSuffix(dmgPath, filepath.Ext(dmgPath))
		// Only reuse if this is a real path (not a bare IPSW-internal filename).
		if filepath.IsAbs(decryptedPath) || filepath.Dir(decryptedPath) != "." {
			if _, err := os.Stat(decryptedPath); err == nil {
				dmgPath = decryptedPath
				reusedAEA = true
			}
		}
	}

	if !reusedAEA {
		// If dmgPath is a bare filename (e.g. 043-....dmg.aea), treat it as an IPSW-internal
		// identifier and always extract it into a fresh temp dir. This avoids collisions with
		// same-named files left in the current working directory from prior runs.
		dmgNameOnly := !filepath.IsAbs(dmgPath) && filepath.Dir(dmgPath) == "."
		if dmgNameOnly || func() bool {
			_, err := os.Stat(dmgPath)
			return os.IsNotExist(err)
		}() {
			tmpDIR, err := os.MkdirTemp("", "ipsw_extract_dmg")
			if err != nil {
				return nil, fmt.Errorf("failed to create temp dir: %v", err)
			}
			tmpExtractDir = tmpDIR
			defer func(path string) {
				if !skipCleanup {
					os.RemoveAll(path)
				}
			}(tmpExtractDir)

			dmgs, err := utils.Unzip(ipswPath, tmpExtractDir, func(f *zip.File) bool {
				return strings.EqualFold(filepath.Base(f.Name), filepath.Base(dmgPath))
			})
			if err != nil {
				return nil, fmt.Errorf("failed to extract %s from IPSW: %v", dmgPath, err)
			}
			if len(dmgs) == 0 {
				return nil, fmt.Errorf("failed to find %s in IPSW", dmgPath)
			}
			dmgPath = dmgs[0] // update dmgPath to the actual extracted file path
		}

		if filepath.Ext(dmgPath) == ".aea" {
			var err error
			dmgPath, err = aea.Decrypt(&aea.DecryptConfig{
				Input:    dmgPath,
				Output:   filepath.Dir(dmgPath),
				PemDB:    opts.pemDB,
				Proxy:    "",    // TODO: make proxy configurable
				Insecure: false, // TODO: make insecure configurable
			})
			if err != nil {
				return nil, fmt.Errorf("failed to parse AEA encrypted DMG: %v", err)
			}
			defer cleanupDMGFile(dmgPath, &skipCleanup)
		}
	}

	if opts.keys != nil {
		// Decrypt into a copy so a caller-owned encrypted DMG is never replaced.
		decrypted, err := mount.DecryptDMGCopy(dmgPath, opts.keys)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt DMG %s: %w", dmgPath, err)
		}
		if decrypted != "" {
			defer cleanupDMGFile(decrypted, &skipCleanup)
			dmgPath = decrypted
		}
	}

	utils.Indent(log.Info, 2)(fmt.Sprintf("Mounting DMG %s", dmgPath))
	m, err := utils.MountDMG(dmgPath, "")
	if err != nil {
		return nil, fmt.Errorf("failed to IPSW FS dmg: %v", err)
	}
	mountPoint := m.MountPoint
	if m.AlreadyMounted {
		skipCleanup = true
		utils.Indent(log.Debug, 3)(fmt.Sprintf("%s already mounted", dmgPath))
	} else {
		defer func() {
			utils.Indent(log.Debug, 2)(fmt.Sprintf("Unmounting %s", dmgPath))
			if err := utils.Retry(3, 2*time.Second, func() error {
				return m.Unmount(false)
			}); err != nil {
				skipCleanup = true
				log.Errorf("failed to unmount DMG %s at %s: %v", dmgPath, mountPoint, err)
				// Preserve the cleanup failure for callers owning an outer temp dir.
				retErr = errors.Join(retErr, fmt.Errorf("%w: failed to unmount %s at %s: %v", utils.ErrMountCleanup, dmgPath, mountPoint, err))
			}
		}()
	}

	return extractMountedFiles(mountPoint, destPath, opts.pattern)
}

func recordCopy(paths []string, src, dst string, err error) []string {
	if err != nil {
		// The message already names the destination. Report the same cause
		// whether it was opened by absolute path or relative to an os.Root.
		if e, ok := errors.AsType[*os.PathError](err); ok && (e.Op == "open" || e.Op == "openat") {
			if e.Path == dst || e.Path == filepath.FromSlash(src) {
				err = e.Err
			}
		}
		log.WithError(err).Errorf("failed to copy %s to %s", src, dst)
		return paths
	}
	return append(paths, dst)
}

func matchesImagePath(pattern *regexp.Regexp, name string) bool {
	return pattern.MatchString(name) || pattern.MatchString("/"+name)
}

func extractMountedFiles(mountPoint, destPath string, pattern *regexp.Regexp) ([]string, error) {
	// Walk and resolved links must use the same spelling of the mount root.
	root, err := filepath.EvalSymlinks(mountPoint)
	if err != nil {
		return nil, fmt.Errorf("resolve mount point %s: %w", mountPoint, err)
	}
	var artifacts []string
	err = walkMountedFiles(root, func(path string) error {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if !matchesImagePath(pattern, name) {
			return nil
		}
		fname := filepath.Join(destPath, rel)
		if err := os.MkdirAll(filepath.Dir(fname), 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", filepath.Dir(fname), err)
		}
		utils.Indent(log.Debug, 3)(fmt.Sprintf("Extracting to %s", fname))
		artifacts = recordCopy(artifacts, name, fname, utils.Copy(path, fname))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to extract File System files from IPSW: %v", err)
	}
	return artifacts, nil
}

type visitedPaths map[string]bool

func (v visitedPaths) first(name string) bool {
	if v[name] {
		return false
	}
	v[name] = true
	return true
}

func walkMountedFiles(mountPoint string, match func(string) error) error {
	visited := make(visitedPaths)
	return filepath.Walk(mountPoint, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsPermission(err) {
				log.Debugf("skipping path due to permission denied: %s", path)
				return nil
			}
			log.WithError(err).Debugf("failed to walk %s", mountPoint)
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return followMountedLink(mountPoint, path, visited, match)
		}
		if !info.IsDir() && visited.first(path) {
			return match(path)
		}
		return nil
	})
}

func resolveMountedLink(root, path string) (string, bool) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(root, target)
	return target, err == nil && filepath.IsLocal(rel)
}

func followMountedLink(root, path string, visited visitedPaths, match func(string) error) error {
	target, ok := resolveMountedLink(root, path)
	if !ok || !visited.first(target) {
		return nil
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		return match(target)
	}
	return filepath.Walk(target, func(name string, info os.FileInfo, err error) error {
		if err != nil {
			log.WithError(err).Debug("failed to walk symlinked path")
			return nil
		}
		if !info.IsDir() && visited.first(name) {
			return match(name)
		}
		return nil
	})
}

// FirmwareType returns the type of the firmware: IPSW or OTA
func FirmwareType(c *Config) (string, error) {
	var err error
	if len(c.IPSW) > 0 {
		// Metadata selection must also work for Restore.plist-only IPSWs.
		_, err = loadInfo(c)
		if err != nil {
			return "", err
		}
		return c.info.Plists.Type, nil
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return "", fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		c.info, _, _, err = getRemoteFolder(c)
		if err != nil {
			return "", err
		}
		return c.info.Plists.Type, nil
	}
	return "", fmt.Errorf("no IPSW or URL provided")
}

func IsAEA(c *Config) (bool, error) {
	if len(c.IPSW) > 0 {
		return magic.IsAEA(filepath.Clean(c.IPSW))
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return false, fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		req, err := http.NewRequest("GET", c.URL, nil)
		if err != nil {
			return false, fmt.Errorf("failed to create HTTP request: %v", err)
		}
		req.Header.Set("Range", "bytes=0-4")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false, fmt.Errorf("client failed to perform request: %v", err)
		}
		defer resp.Body.Close()
		// A server may ignore the range and send the whole file.
		mdata, err := io.ReadAll(io.LimitReader(resp.Body, 4))
		if err != nil {
			return false, fmt.Errorf("failed to read remote data: %v", err)
		}
		return magic.IsAEAData(bytes.NewReader(mdata))
	}
	return false, fmt.Errorf("no IPSW or URL provided")
}

// Kernelcache extracts the kernelcache from an IPSW
func Kernelcache(c *Config) (map[string][]string, error) {
	if len(c.IPSW) > 0 {
		i, folder, err := getFolder(c)
		if err != nil {
			return nil, err
		}
		targets, err := selectedKernelcachePaths(i, c.KernelDevice)
		if err != nil {
			return nil, err
		}
		return kernelcache.ExtractWithInfo(i, c.IPSW, filepath.Join(filepath.Clean(c.Output), folder), targets...)
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return nil, fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		i, zr, folder, err := getRemoteFolder(c)
		if err != nil {
			return nil, err
		}
		targets, err := selectedKernelcachePaths(i, c.KernelDevice)
		if err != nil {
			return nil, err
		}
		destPath := filepath.Join(filepath.Clean(c.Output), folder)
		zr, err = tuneRemoteZipReader(c, zr, remoteKernelcacheCandidates(i, kernelcacheFilesForPaths(zr.File, targets), destPath, ""))
		if err != nil {
			return nil, err
		}
		// Tuning may reopen the archive. Filter the resulting reader without
		// mutating the cached reader reused by other extraction modes.
		selectedReader := &zip.Reader{File: kernelcacheFilesForPaths(zr.File, targets)}
		keys := c.FirmwareKeys
		if len(keys) == 0 {
			keys = c.wikiKeys
		}
		if len(keys) > 0 {
			return remoteKernelcacheWithKeys(i, selectedReader, destPath, "", keys, c.Progress)
		}
		return kernelcache.RemoteParseWithInfo(i, selectedReader, destPath, "")
	}
	return nil, fmt.Errorf("no IPSW or URL provided")
}

// selectedKernelcachePaths keeps board selection in manifest space, rather than
// broadening it back to a product type shared by several boards.
func selectedKernelcachePaths(i *info.Info, device string) ([]string, error) {
	if device == "" {
		return nil, nil
	}
	selected, err := i.ForDevice(device)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, identity := range selected.Plists.BuildIdentities {
		if component, ok := identity.Manifest["KernelCache"]; ok {
			path, ok := component.Info["Path"].(string)
			if !ok || path == "" {
				return nil, fmt.Errorf("invalid kernelcache path for device %s", device)
			}
			if !slices.Contains(paths, path) {
				paths = append(paths, path)
			}
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no kernelcache found for device %s in IPSW", device)
	}
	return paths, nil
}

func kernelcacheFilesForPaths(files []*zip.File, paths []string) []*zip.File {
	if len(paths) == 0 {
		return files
	}
	var selected []*zip.File
	for _, file := range files {
		if slices.Contains(paths, file.Name) {
			selected = append(selected, file)
		}
	}
	return selected
}

func remoteKernelcacheWithKeys(i *info.Info, zr *zip.Reader, destPath, device string, wikiKeys download.WikiFWKeys, progress bool) (map[string][]string, error) {
	tmpDIR, err := os.MkdirTemp("", "ipsw_extract_kcache")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory to store kernelcache: %v", err)
	}
	defer os.RemoveAll(tmpDIR)

	artifacts := make(map[string][]string)
	selected, err := selectRemoteKernelcacheMembers(i, zr.File, destPath, device, wikiKeys)
	if err != nil {
		return nil, err
	}

	for _, kc := range selected {
		if err := os.MkdirAll(filepath.Dir(kc.output), 0750); err != nil {
			return artifacts, fmt.Errorf("failed to create output directory: %v", err)
		}

		if kc.payload != nil {
			if err := os.WriteFile(kc.output, kc.payload, 0660); err != nil {
				return artifacts, fmt.Errorf("failed to write kernelcache %s: %v", kc.file.Name, err)
			}
			artifacts[kc.output] = kc.devices
			continue
		}

		extracted, err := utils.SearchZip([]*zip.File{kc.file}, regexp.MustCompile("^"+regexp.QuoteMeta(kc.file.Name)+"$"), tmpDIR, true, progress)
		if err != nil {
			return artifacts, fmt.Errorf("failed to extract kernelcache %s: %v", kc.file.Name, err)
		}
		if len(extracted) == 0 {
			return artifacts, fmt.Errorf("failed to extract kernelcache %s", kc.file.Name)
		}
		if err := img4.DecryptPayload(extracted[0], kc.output, kc.iv, kc.key); err != nil {
			return artifacts, fmt.Errorf("failed to decrypt kernelcache %s: %v", kc.file.Name, err)
		}
		artifacts[kc.output] = kc.devices
	}

	return artifacts, nil
}

func readZipMember(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open zip member %s: %v", f.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("failed to read zip member %s: %v", f.Name, err)
	}
	return data, nil
}

func remoteKernelcacheCandidates(i *info.Info, files []*zip.File, destPath, device string) []*zip.File {
	matches := make([]*zip.File, 0)
	for _, file := range files {
		if file.FileInfo().IsDir() || !strings.Contains(file.Name, "kernelcache.") {
			continue
		}
		devices := i.GetDevicesForKernelCache(file.Name)
		if len(device) > 0 && !slices.Contains(devices, device) {
			continue
		}
		fname := filepath.Join(destPath, filepath.Clean(i.GetKernelCacheFileName(file.Name)))
		if _, err := os.Stat(fname); err == nil {
			continue
		}
		matches = append(matches, file)
	}
	return matches
}

func selectRemoteKernelcacheMembers(i *info.Info, files []*zip.File, destPath, device string, wikiKeys download.WikiFWKeys) ([]remoteKernelcacheMember, error) {
	var selected []remoteKernelcacheMember
	var missingKeys []string
	var foundKernelcache bool

	for _, f := range files {
		if !strings.Contains(f.Name, "kernelcache.") {
			continue
		}
		devices := i.GetDevicesForKernelCache(f.Name)
		if len(device) > 0 && !slices.Contains(devices, device) {
			continue
		}
		foundKernelcache = true

		fname := filepath.Join(destPath, filepath.Clean(i.GetKernelCacheFileName(f.Name)))
		if _, err := os.Stat(fname); err == nil {
			log.Warnf("kernelcache already exists: %s", fname)
			continue
		}

		iv, key, ok, err := firmwareKeyForFile(wikiKeys, f.Name)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve key for kernelcache %s: %w", f.Name, err)
		}

		var payload []byte
		if !ok {
			data, err := readZipMember(f)
			if err != nil {
				return nil, err
			}
			cc, err := kernelcache.ParseImg4Data(data)
			if errors.Is(err, kernelcache.ErrEncryptedKernelCache) {
				missingKeys = append(missingKeys, f.Name)
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("failed to parse kernelcache %s: %v", f.Name, err)
			}
			payload, err = kernelcache.DecompressData(cc)
			if err != nil {
				return nil, fmt.Errorf("failed to decompress kernelcache %s: %v", f.Name, err)
			}
		}

		selected = append(selected, remoteKernelcacheMember{
			file:    f,
			devices: devices,
			output:  fname,
			iv:      iv,
			key:     key,
			payload: payload,
		})
	}

	if !foundKernelcache {
		if len(device) > 0 {
			return nil, fmt.Errorf("no kernelcache found for device %s in IPSW", device)
		}
		return nil, fmt.Errorf("no kernelcache found in IPSW")
	}
	if len(missingKeys) > 0 {
		return nil, fmt.Errorf("%w for %s", ErrNoDecryptionKey, strings.Join(missingKeys, ", "))
	}

	return selected, nil
}

// SPTM extracts the SPTM firmware from an IPSW
func SPTM(c *Config) ([]string, error) {
	var tmpOut []string
	var outfiles []string

	origOutput := c.Output

	tmpDIR, err := os.MkdirTemp("", "ipsw_extract_sptm")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory to store SPTM im4p: %v", err)
	}
	defer os.RemoveAll(tmpDIR)
	c.Output = tmpDIR

	c.Pattern = `.*sptm.*im4p$`
	out, err := Search(c)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no SPTM firmware found")
	}

	tmpOut = append(tmpOut, out...)

	c.Pattern = `.*txm.*im4p$`
	out, err = Search(c)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no TXM firmware found")
	}

	tmpOut = append(tmpOut, out...)

	c.Output = origOutput

	for _, f := range tmpOut {
		dat, err := os.ReadFile(f)
		if err != nil {
			return outfiles, fmt.Errorf("failed to open '%s': %v", f, err)
		}

		im4p, err := img4.ParsePayload(dat)
		if err != nil {
			return outfiles, fmt.Errorf("failed to parse '%s': %v", f, err)
		}

		folder := filepath.Join(filepath.Clean(c.Output), strings.TrimPrefix(filepath.Dir(f), tmpDIR))
		if err := os.MkdirAll(folder, 0o750); err != nil {
			return outfiles, fmt.Errorf("failed to create output directory '%s': %v", folder, err)
		}
		fname := filepath.Join(folder, strings.TrimSuffix(filepath.Base(f), ".im4p"))

		data, err := im4p.GetData()
		if err != nil {
			return outfiles, fmt.Errorf("failed to get data from '%s': %v", f, err)
		}

		if err = os.WriteFile(fname, data, 0o644); err != nil {
			return outfiles, fmt.Errorf("failed to write '%s': %v", fname, err)
		}

		outfiles = append(outfiles, fname)
	}

	return outfiles, nil
}

// selectExclaveBundles chooses archive members before their payloads are read.
func selectExclaveBundles(files []*zip.File, prompt bool) ([]string, error) {
	var names []string
	for _, f := range files {
		if !f.FileInfo().IsDir() && strings.Contains(f.Name, "exclavecore_bundle") && strings.HasSuffix(f.Name, "im4p") {
			names = append(names, f.Name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no Exclave bundles found")
	}

	var selected []int
	for i, name := range names {
		if !strings.Contains(name, ".restore.") {
			selected = append(selected, i)
		}
	}
	if prompt && len(names) > 1 && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
		choices := make([]string, len(names))
		for i, name := range names {
			choices[i] = filepath.Base(name)
		}
		prompt := &survey.MultiSelect{
			Message: "Select which Exclave bundle(s) to extract:",
			Options: choices,
			Default: selected,
		}
		selected = nil
		if err := survey.AskOne(prompt, &selected); err != nil {
			return nil, fmt.Errorf("failed to prompt for Exclave bundle selection: %w", err)
		}
		if len(selected) == 0 {
			return nil, fmt.Errorf("no Exclave bundles selected")
		}
	} else if len(selected) == 0 {
		return nil, fmt.Errorf("no Exclave bundles to extract (all %d matches are restore bundles)", len(names))
	}
	bundles := make([]string, 0, len(selected))
	for _, idx := range selected {
		bundles = append(bundles, names[idx])
	}
	return bundles, nil
}

// saveExclaveBundle writes data to name, a file in outDir or in a folder below it,
// and returns its path. A name that leaves outDir, also by a symlink, is an error.
func saveExclaveBundle(outDir, name string, data []byte) (_ string, err error) {
	root, err := utils.OpenFolder(outDir, 0o750)
	if err != nil {
		return "", fmt.Errorf("failed to open output directory '%s': %w", outDir, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	excFile := filepath.Join(outDir, name)
	if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return "", fmt.Errorf("failed to create output directory for '%s': %w", excFile, err)
	}
	if err := root.WriteFile(name, data, 0o644); err != nil {
		return "", fmt.Errorf("failed to write '%s': %w", excFile, err)
	}
	return excFile, nil
}

func Exclave(c *Config) (outfiles []string, retErr error) {
	var files []*zip.File
	if c.IPSW != "" {
		zr, err := zip.OpenReader(c.IPSW)
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %w", err)
		}
		files = zr.File
		if err := zr.Close(); err != nil {
			return nil, fmt.Errorf("failed to close IPSW: %w", err)
		}
	} else if isURL(c.URL) {
		zr, err := c.remoteZipReader(0)
		if err != nil {
			return nil, fmt.Errorf("unable to download remote zip: %w", err)
		}
		files = zr.File
	} else {
		return nil, fmt.Errorf("an IPSW path or valid URL is required")
	}
	selected, err := selectExclaveBundles(files, c.Prompt)
	if err != nil {
		return nil, err
	}
	patterns := make([]string, len(selected))
	for i, name := range selected {
		patterns[i] = regexp.QuoteMeta(name)
	}
	c.Pattern = "^(?:" + strings.Join(patterns, "|") + ")$"

	tmpDIR, err := os.MkdirTemp("", "ipsw_extract_exclave")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory to store Exclave im4p: %w", err)
	}
	defer utils.RemoveTempDir(tmpDIR, &retErr)
	bundles, err := Search(c, tmpDIR)
	if err != nil {
		return nil, err
	}

	outDir := filepath.Clean(c.Output)

	for _, f := range bundles {
		im4p, err := img4.OpenPayload(f)
		if err != nil {
			return outfiles, fmt.Errorf("failed to parse '%s': %v", f, err)
		}
		excData, err := im4p.GetData()
		if err != nil {
			return outfiles, fmt.Errorf("failed to get data from '%s': %v", f, err)
		}
		if c.Info {
			fwcmd.ShowExclaveCores(excData)
			continue
		}
		baseName := strings.TrimSuffix(filepath.Base(f), filepath.Ext(f))
		if err := utils.ValidatePathComponent(baseName); err != nil {
			return outfiles, fmt.Errorf("unsafe exclave bundle name: %w", err)
		}
		folder, name := outDir, baseName
		if len(bundles) > 1 {
			// bundles contain identically named files (e.g. SYSTEM/kernel); keep them separate
			folder = filepath.Join(outDir, baseName)
			name = filepath.Join(baseName, baseName)
		}
		excFile, err := saveExclaveBundle(outDir, name, excData)
		if err != nil {
			return outfiles, err
		}
		outfiles = append(outfiles, excFile)
		cores, err := fwcmd.ExtractExclaveCores(excData, folder)
		if err != nil {
			return outfiles, fmt.Errorf("failed to extract files from exclave bundle: %v", err)
		}
		outfiles = append(outfiles, cores...)
	}

	if c.Info {
		return nil, nil
	}

	return outfiles, nil
}

// DSC extracts the DSC file from an IPSW
func DSC(c *Config) ([]string, error) {
	if len(c.IPSW) > 0 {
		i, folder, err := getFolder(c)
		if err != nil {
			return nil, err
		}
		return dyld.ExtractLocal(c.context(), i, filepath.Clean(c.IPSW), dyld.LocalDscOptions{
			Output:    filepath.Clean(c.Output),
			Folder:    folder,
			PemDB:     c.PemDB,
			Arches:    c.Arches,
			DriverKit: c.DriverKit,
			All:       c.AllDSCs,
			Device:    c.KernelDevice,
		})
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return nil, fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		i, zr, folder, err := getRemoteFolder(c)
		if err != nil {
			return nil, err
		}
		if i.Plists.Type == "OTA" {
			if c.KernelDevice != "" {
				return nil, fmt.Errorf("device selection is not supported for dyld_shared_cache extraction from remote OTA; omit the device selector and use --dyld-arch to filter architectures")
			}
			if runtime.GOOS == "darwin" {
				zr, err = tuneRemoteZipReader(c, zr, dyld.RemoteCryptexFiles(zr.File, c.Arches))
				if err != nil {
					return nil, err
				}
				out, err := dyld.ExtractFromRemoteCryptex(zr, filepath.Join(filepath.Clean(c.Output), folder), c.PemDB, c.Arches, c.DriverKit, c.AllDSCs)
				if err != nil {
					if errors.Is(err, dyld.ErrNoCryptex) {
						if len(c.Arches) == 0 {
							log.Warnf("%v; trying to extract dyld_shared_cache from payload files", err)
						} else {
							log.Warnf("%v for the specified arch(es): %s; trying to extract dyld_shared_cache from payload files (older OTAs didn't use cryptexes)", err, strings.Join(c.Arches, ", "))
						}
						c.Pattern = `^` + dyld.CacheRegex
						rfiles, err := ota.RemoteList(zr)
						if err != nil {
							return nil, fmt.Errorf("failed to list files in remote OTA: %v", err)
						}
						var dcaches []string
						for _, f := range rfiles {
							if regexp.MustCompile(c.Pattern).MatchString(f.Name()) {
								dcaches = append(dcaches, f.Name())
							}
						}
						zr, err = tuneRemoteZipReader(c, zr, matchingZipFiles(zr.File, regexp.MustCompile(`payload\.0\d+$`)))
						if err != nil {
							return nil, err
						}
						out, err = ota.RemoteExtract(zr, c.Pattern, filepath.Join(filepath.Clean(c.Output), folder), func(s string) bool {
							s = strings.TrimPrefix(s, folder+string(os.PathSeparator))
							if slices.Contains(dcaches, s) {
								dcaches = utils.RemoveStrFromSlice(dcaches, s)
								if len(dcaches) == 0 {
									return true
								}
							}
							return false
						})
						if err != nil {
							return out, fmt.Errorf("failed to extract OTA: %w", err)
						}
					} else {
						return out, fmt.Errorf("failed to extract dyld_shared_cache from remote OTA: %w", err)
					}
				}
				return out, nil
			}
			return nil, fmt.Errorf("extracting dyld_shared_cache from remote OTA is only supported on macOS")
		}
		i, err = i.ForDevice(c.KernelDevice)
		if err != nil {
			return nil, err
		}
		steps, err := dyld.DscExtractionPlan(i, c.Arches, c.DriverKit)
		if err != nil {
			return nil, err
		}
		dmgs := make([]dyld.DscExtractionDMG, 0, len(steps))
		var cleanups []func()
		defer func() {
			for _, cleanup := range slices.Backward(cleanups) {
				cleanup()
			}
		}()

		for _, step := range steps {
			dmgPath, err := remoteDmgPathForDscStep(i, step.Kind)
			if err != nil {
				return nil, err
			}
			localDMGPath, cleanup, err := extractRemoteDscDMG(c, zr, dmgPath)
			if err != nil {
				return nil, err
			}
			cleanups = append(cleanups, cleanup)
			dmgs = append(dmgs, dyld.DscExtractionDMG{
				Path:       localDMGPath,
				Kind:       step.Kind,
				Arches:     step.Arches,
				AllowEmpty: step.AllowEmpty,
				Cleanup:    cleanup,
			})
		}
		cleanups = nil // ExtractFromDMGs now owns the per-image cleanup callbacks.
		return dyld.ExtractFromDMGs(i, dmgs, filepath.Join(filepath.Clean(c.Output), folder), c.PemDB, c.Arches, c.DriverKit, c.AllDSCs)
	}
	return nil, fmt.Errorf("no IPSW or URL provided")
}

func remoteDmgPathForDscStep(i *info.Info, kind dyld.DscDMGKind) (string, error) {
	switch kind {
	case dyld.RosettaOSDscDMG:
		dmgPath, err := i.GetRosettaOsDmg()
		if err != nil {
			return "", fmt.Errorf("failed to get RosettaOS DMG containing the x86_64 dyld_shared_cache(s) from remote zip metadata: %v", err)
		}
		return dmgPath, nil
	case dyld.SystemOSDscDMG:
		return remoteSystemDscDMG(i)
	default:
		return "", fmt.Errorf("unsupported dyld_shared_cache DMG kind: %s", kind)
	}
}

func remoteSystemDscDMG(i *info.Info) (string, error) {
	sysDMG, err := i.GetSystemOsDmg()
	if err != nil {
		return "", fmt.Errorf("only iOS16.x/macOS13.x+ supported: failed to get SystemOS DMG from remote zip metadata: %w", err)
	}
	if len(sysDMG) == 0 {
		return "", fmt.Errorf("only iOS16.x/macOS13.x+ supported: no SystemOS DMG found in remote zip metadata")
	}
	return sysDMG, nil
}

func extractRemoteDscDMG(c *Config, zr *zip.Reader, dmgPath string) (string, func(), error) {
	stepZr, err := tuneRemoteZipReader(c, zr, matchingZipFileName(zr.File, dmgPath))
	if err != nil {
		return "", nil, err
	}
	tmpDIR, err := os.MkdirTemp("", "ipsw_extract_remote_dyld")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create temporary directory to store %s: %v", dmgPath, err)
	}
	cleanup := func() { os.RemoveAll(tmpDIR) }
	dmgRegex := exactZipNamePattern(dmgPath)
	extracted, err := utils.SearchZip(stepZr.File, dmgRegex, tmpDIR, c.Flatten, true)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to extract %s from remote IPSW: %v", dmgPath, err)
	}
	if len(extracted) == 0 {
		cleanup()
		return "", nil, fmt.Errorf("failed to extract DMG %s from remote IPSW", dmgPath)
	}
	return extracted[0], cleanup, nil
}

// DMG extracts the DMG from an IPSW
func DMG(c *Config) ([]string, error) {
	if len(c.IPSW) == 0 && len(c.URL) == 0 {
		return nil, fmt.Errorf("no IPSW or URL provided")
	}

	var err error
	var i *info.Info
	var folder string
	var zr *zip.Reader

	if len(c.IPSW) > 0 {
		i, folder, err = getFolder(c)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(filepath.Clean(c.IPSW))
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %v", err)
		}
		defer f.Close()
		finfo, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("failed to stat IPSW: %v", err)
		}
		zr, err = zip.NewReader(f, finfo.Size())
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %v", err)
		}
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return nil, fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		i, zr, folder, err = getRemoteFolder(c)
		if err != nil {
			return nil, err
		}
	}

	i, err = i.ForDevice(c.KernelDevice)
	if err != nil {
		return nil, err
	}

	dmgPath, err := dmgPathForType(i, c.DmgType, c.Ident)
	if err != nil {
		return nil, err
	}

	dmgRegex := exactZipNamePattern(dmgPath)
	if len(c.URL) > 0 {
		zr, err = tuneRemoteZipReader(c, zr, matchingZipFileName(zr.File, dmgPath))
		if err != nil {
			return nil, err
		}
	}
	return utils.SearchZip(zr.File, dmgRegex, filepath.Join(filepath.Clean(c.Output), folder), c.Flatten, c.Progress)
}

func extractRemoteDMG(c *Config, zr *zip.Reader, dmgPath, destPath, pemDB string, pattern *regexp.Regexp) (out []string, retErr error) {
	if dmgPath == "" {
		return nil, nil
	}

	tmpDIR, err := os.MkdirTemp("", "ipsw_extract_remote_dmg")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory to store %s: %v", dmgPath, err)
	}
	defer func() {
		if !errors.Is(retErr, utils.ErrMountCleanup) {
			os.RemoveAll(tmpDIR)
		}
	}()

	dmgRegex := exactZipNamePattern(dmgPath)
	tuned, err := tuneRemoteZipReader(c, zr, matchingZipFileName(zr.File, dmgPath))
	if err != nil {
		return nil, err
	}
	extracted, err := utils.SearchZip(tuned.File, dmgRegex, tmpDIR, false, true)
	if err != nil {
		return nil, err
	}

	var artifacts []string
	for _, dmg := range extracted {
		out, err := extractFromDMG(dmg, dmg, destPath, dmgExtractOptions{pattern: pattern, pemDB: pemDB, keys: c.wikiKeys})
		artifacts = append(artifacts, out...)
		if err != nil {
			return artifacts, err
		}
	}

	return artifacts, nil
}

// Keybags extracts the keybags from an IPSW
func Keybags(c *Config) (fname string, err error) {
	if len(c.IPSW) == 0 && len(c.URL) == 0 {
		return "", fmt.Errorf("no IPSW or URL provided")
	}

	var i *info.Info
	var folder string
	var kbags *img4.KeyBags

	if len(c.IPSW) > 0 {
		i, folder, err = getFolder(c)
		if err != nil {
			return "", err
		}
		zr, err := zip.OpenReader(filepath.Clean(c.IPSW))
		if err != nil {
			return "", fmt.Errorf("failed to open IPSW: %v", err)
		}
		defer zr.Close()
		kbags, err = img4.GetKeybagsFromIPSW(zr.File, img4.KeybagMetaData{
			Type:    i.Plists.Type,
			Version: i.Plists.BuildManifest.ProductVersion,
			Build:   i.Plists.BuildManifest.ProductBuildVersion,
			Devices: i.Plists.Restore.SupportedProductTypes,
		}, c.Pattern)
		if err != nil {
			return "", fmt.Errorf("failed to parse im4p kbags: %v", err)
		}
	} else if len(c.URL) > 0 {
		var zr *zip.Reader
		if !isURL(c.URL) {
			return "", fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		i, zr, folder, err = getRemoteFolder(c)
		if err != nil {
			return "", err
		}
		matches, err := keybagZipFiles(zr.File, c.Pattern)
		if err != nil {
			return "", fmt.Errorf("failed to parse im4p kbags: %v", err)
		}
		// STORE members seek over payload bytes, so only compressed members
		// benefit from larger blocks for a sequential read.
		matches = slices.DeleteFunc(matches, func(f *zip.File) bool { return f.Method == zip.Store })
		zr, err = tuneRemoteZipReader(c, zr, matches)
		if err != nil {
			return "", err
		}
		kbags, err = img4.GetKeybagsFromIPSW(zr.File, img4.KeybagMetaData{
			Type:    i.Plists.Type,
			Version: i.Plists.BuildManifest.ProductVersion,
			Build:   i.Plists.BuildManifest.ProductBuildVersion,
			Devices: i.Plists.Restore.SupportedProductTypes,
		}, c.Pattern)
		if err != nil {
			return "", fmt.Errorf("failed to parse im4p kbags: %v", err)
		}
	}

	out, err := json.Marshal(kbags)
	if err != nil {
		return "", fmt.Errorf("failed to marshal im4p kbags: %v", err)
	}

	if c.JSON {
		return string(out), nil
	}

	fname = filepath.Join(filepath.Join(filepath.Clean(c.Output), folder), "kbags.json")
	if err := os.MkdirAll(filepath.Dir(fname), 0o750); err != nil {
		return "", fmt.Errorf("failed to create directory %s: %v", filepath.Dir(fname), err)
	}
	if err := os.WriteFile(fname, out, 0o666); err != nil {
		return "", fmt.Errorf("failed to write %s: %v", filepath.Join(filepath.Join(filepath.Clean(c.Output), folder), "kbags.json"), err)
	}

	return
}

// FcsKeys extracts keys from every distinct SystemOS AEA1 DMG in an IPSW,
// restricted to the selected device when one is specified.
func FcsKeys(c *Config) ([]string, error) {
	if len(c.IPSW) == 0 && len(c.URL) == 0 {
		return nil, fmt.Errorf("no IPSW or URL provided")
	}

	var artifacts []string

	var err error
	var i *info.Info
	var folder string
	var zr *zip.Reader

	if len(c.IPSW) > 0 {
		i, folder, err = getFolder(c)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(filepath.Clean(c.IPSW))
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %v", err)
		}
		defer f.Close()
		finfo, err := f.Stat()
		if err != nil {
			return nil, fmt.Errorf("failed to stat IPSW: %v", err)
		}
		zr, err = zip.NewReader(f, finfo.Size())
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %v", err)
		}
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return nil, fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		i, zr, folder, err = getRemoteFolder(c)
		if err != nil {
			return nil, err
		}
	}

	i, err = i.ForDevice(c.KernelDevice)
	if err != nil {
		return nil, err
	}

	dmgs, err := i.GetSystemOsDmgs()
	if err != nil {
		if !errors.Is(err, info.ErrorCryptexNotFound) {
			return nil, fmt.Errorf("failed to get SystemOS DMG: %w", err)
		}
		log.Warn("could not find SystemOS DMG; trying filesystem DMG (older IPSWs don't have cryptexes)")
		dmgPath, err := i.GetFileSystemOsDmg()
		if err != nil {
			return nil, fmt.Errorf("failed to get filesystem DMG: %v", err)
		}
		dmgs = []info.SystemOSDMG{{Path: dmgPath}}
	}

	jsonKeys := make(map[string]aea.PrivateKey)
	if c.JSON {
		// Load once so later images cannot overwrite freshly fetched keys with old values.
		existingPath := filepath.Join(filepath.Clean(c.Output), "fcs-keys.json")
		if _, err := os.Stat(existingPath); !os.IsNotExist(err) {
			data, err := os.ReadFile(existingPath)
			if err != nil {
				return nil, fmt.Errorf("failed to read fcs-keys.json: %v", err)
			}
			existingKeys := make(map[string]aea.PrivateKey)
			if err := json.Unmarshal(data, &existingKeys); err != nil {
				log.WithError(err).Warnf("failed to parse existing fcs-keys JSON '%s'; rebuilding file", existingPath)
			} else {
				maps.Copy(jsonKeys, existingKeys)
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "ipsw-fcs-keys-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	pemKeys := make(map[string]aea.PrivateKey)
	for _, dmg := range dmgs {
		if filepath.Ext(dmg.Path) != ".aea" {
			return nil, fmt.Errorf("fcs-keys are only found in AEA1 DMGs: found '%s'", filepath.Base(dmg.Path))
		}
		out, err := utils.SearchPartialZip(zr.File, exactZipNamePattern(dmg.Path), tmpDir, 0x1000, false, false)
		if err != nil {
			return nil, fmt.Errorf("failed to extract fcs-keys from DMG %s: %w", dmg.Path, err)
		}
		for _, f := range out {
			metadata, err := aea.Info(filepath.Clean(f))
			if err != nil {
				return nil, fmt.Errorf("failed to parse AEA1 metadata from %s: %w", dmg.Path, err)
			}
			keys, err := metadata.GetPrivateKey(nil, c.PemDB, true, c.Proxy, c.Insecure)
			if err != nil {
				return nil, fmt.Errorf("failed to get fcs-key for %s: %w", dmg.Path, err)
			}
			if c.JSON {
				maps.Copy(jsonKeys, keys)
				continue
			}
			for _, pk := range keys {
				fname := filepath.Join(filepath.Clean(c.Output), folder, filepath.Base(dmg.Path)+".pem")
				if _, exists := pemKeys[fname]; exists {
					return nil, fmt.Errorf("multiple DMGs map to PEM filename %s; select a device or use JSON output", fname)
				}
				pemKeys[fname] = pk
				artifacts = append(artifacts, fname)
			}
		}
	}

	// Resolve every key before writing PEMs so a later input failure leaves no partial output.
	for _, fname := range artifacts {
		if err := os.MkdirAll(filepath.Dir(fname), 0o750); err != nil {
			return nil, fmt.Errorf("failed to create directory %s: %v", filepath.Dir(fname), err)
		}
		if err := os.WriteFile(fname, pemKeys[fname], 0o644); err != nil {
			return nil, fmt.Errorf("failed to write fcs-key.pem: %v", err)
		}
	}

	if c.JSON {
		out, err := json.Marshal(jsonKeys)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal fcs-keys: %v", err)
		}
		fname := filepath.Join(filepath.Clean(c.Output), "fcs-keys.json")
		if err := os.WriteFile(fname, out, 0o644); err != nil {
			return nil, fmt.Errorf("failed to write fcs-keys.json: %v", err)
		}
		artifacts = append(artifacts, fname)
	}

	return artifacts, nil
}

// Search searches for files matching a pattern in an IPSW
func Search(c *Config, tempDirectory ...string) ([]string, error) {
	if c.Ranged {
		if c.URL == "" || !c.DMGs {
			return nil, fmt.Errorf("ranged filesystem extraction requires a remote URL and file search")
		}
		if c.Flatten {
			return nil, fmt.Errorf("ranged filesystem extraction cannot flatten output paths")
		}
		if !slices.Contains([]string{"", "fs", "sys", "app", "exc"}, c.RangedDMG) {
			return nil, fmt.Errorf("ranged DMG type must be fs, sys, app or exc: %q", c.RangedDMG)
		}
	}

	if len(c.Pattern) == 0 {
		return nil, fmt.Errorf("no pattern provided")
	}
	re, err := regexp.Compile(c.Pattern)
	if err != nil {
		return nil, fmt.Errorf("failed to compile regexp '%s': %v", c.Pattern, err)
	}
	if len(c.IPSW) > 0 {
		i, folder, err := getFolder(c)
		if err != nil {
			return nil, err
		}
		i, err = selectDmgInfo(i, c.KernelDevice, c.DMGs)
		if err != nil {
			return nil, err
		}
		destPath := filepath.Join(filepath.Clean(c.Output), folder)
		if len(tempDirectory) > 0 {
			destPath = tempDirectory[0]
		}
		archive, err := os.Open(c.IPSW)
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %v", err)
		}
		defer archive.Close()
		stat, err := archive.Stat()
		if err != nil {
			return nil, err
		}
		local := io.NewSectionReader(archive, 0, stat.Size())
		zr, err := zip.NewReader(local, local.Size())
		if err != nil {
			return nil, fmt.Errorf("failed to open IPSW: %v", err)
		}
		search := dmgSearch{config: c, archive: zr, local: local, dest: destPath, pattern: re}
		return search.searchArchive(i)
	} else if len(c.URL) > 0 {
		if !isURL(c.URL) {
			return nil, fmt.Errorf("invalid URL provided: %s", c.URL)
		}
		i, zr, folder, err := getRemoteFolder(c)
		if err != nil {
			return nil, err
		}
		i, err = selectDmgInfo(i, c.KernelDevice, c.DMGs)
		if err != nil {
			return nil, err
		}
		destPath := filepath.Join(filepath.Clean(c.Output), folder)
		if c.Output == "" {
			destPath = folder
		}
		if len(tempDirectory) > 0 {
			destPath = tempDirectory[0]
		}
		if c.Ranged {
			name, err := dmgPathForType(i, cmp.Or(c.RangedDMG, "fs"), "")
			if err != nil {
				return nil, err
			}
			search := dmgSearch{config: c, archive: zr, dest: destPath, pattern: re}
			return search.extract(name)
		}
		zr, err = tuneRemoteZipReader(c, zr, matchingZipFiles(zr.File, re))
		if err != nil {
			return nil, err
		}
		search := dmgSearch{config: c, archive: zr, dest: destPath, pattern: re}
		return search.searchArchive(i)
	}
	return nil, fmt.Errorf("no IPSW or URL provided")
}

func (s dmgSearch) searchArchive(i *info.Info) ([]string, error) {
	c := s.config
	remote := s.local == nil
	artifacts, err := utils.SearchZip(s.archive.File, s.pattern, s.dest, c.Flatten, remote)
	if err != nil && (!c.DMGs || !errors.Is(err, utils.ErrZipNoMatch)) {
		if remote {
			return artifacts, fmt.Errorf(
				"failed to extract files matching pattern '%s' in remote IPSW: %w", c.Pattern, err,
			)
		}
		return artifacts, fmt.Errorf("failed to extract files matching pattern from ZIP: %w", err)
	}
	if c.DMGs {
		out, err := s.all(i)
		artifacts = append(artifacts, out...)
		if err != nil {
			return artifacts, err
		}
	}
	if c.wikiKeys != nil {
		decryptSearchArtifacts(artifacts, c.wikiKeys)
	}
	return artifacts, nil
}

func decryptSearchArtifacts(artifacts []string, keys download.WikiFWKeys) {
	for i, artifact := range artifacts {
		lower := strings.ToLower(artifact)
		if !strings.HasSuffix(lower, ".im4p") && !strings.HasSuffix(lower, ".img3") {
			continue
		}
		newPath, err := decryptExtractedIM4P(artifact, keys)
		if err != nil {
			log.Warnf("failed to decrypt %s: %v", filepath.Base(artifact), err)
			continue
		}
		artifacts[i] = newPath
	}
}

func filesystemDMG(c *Config) (string, error) {
	if len(c.FirmwareKeys) > 0 {
		c.wikiKeys = c.FirmwareKeys
	}
	i, err := loadInfo(c)
	if err != nil {
		return "", err
	}
	path, err := i.GetFileSystemOsDmg()
	if err != nil {
		return "", fmt.Errorf("failed to get filesystem DMG path: %w", err)
	}
	return path, nil
}

// LaunchdConfig reads the launchd config from the IPSW's filesystem DMG,
// decrypting legacy firmware with the configured or looked-up keys.
func LaunchdConfig(c *Config) (string, error) {
	data, err := readFilesystemFile(c, "sbin/launchd")
	if err != nil {
		return "", err
	}
	m, err := lastMachoSlice(data)
	if err != nil {
		return "", err
	}
	section := m.Section("__TEXT", "__config")
	if section == nil {
		return "", fmt.Errorf("launchd has no __TEXT.__config section")
	}
	config, err := section.Data()
	if err != nil {
		return "", fmt.Errorf("failed to get launchd config: %v", err)
	}
	return string(config), nil
}

// lastMachoSlice parses a Mach-O. Of a universal one it returns the last
// architecture (probably arm64e).
func lastMachoSlice(data []byte) (*macho.File, error) {
	fat, err := macho.NewFatFile(bytes.NewReader(data))
	if errors.Is(err, macho.ErrNotFat) {
		m, err := macho.NewFile(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("failed to open macho file: %v", err)
		}
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to open universal macho file: %v", err)
	}
	if len(fat.Arches) == 0 {
		return nil, fmt.Errorf("launchd universal binary has no architectures")
	}
	return fat.Arches[len(fat.Arches)-1].File, nil
}

// SystemVersion reads SystemVersion.plist from the IPSW's filesystem DMG,
// decrypting legacy firmware with the configured or looked-up keys.
func SystemVersion(c *Config) (*plist.SystemVersion, error) {
	data, err := readFilesystemFile(c, "System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		return nil, err
	}
	return plist.ParseSystemVersion(data)
}

// readFilesystemFile returns the file at name, from the root of the IPSW's
// filesystem DMG. The DMG is read in place, or mounted if its format or its
// legacy encryption needs that.
func readFilesystemFile(c *Config, name string) ([]byte, error) {
	fsDMG, err := filesystemDMG(c)
	if err != nil {
		return nil, err
	}
	data, err := readInPlace(c, fsDMG, name)
	if errors.Is(err, explore.ErrEncryptedImage) && c.wikiKeys != nil {
		data, err = readEncrypted(c, fsDMG, name)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to extract %s from %s: %w", path.Base(name), fsDMG, err)
	}
	return data, nil
}

func readInPlace(c *Config, dmg, name string) (_ []byte, err error) {
	files, err := explore.OpenVolume(
		c.context(), filepath.Clean(c.IPSW), dmg, explore.Options{PemDB: c.PemDB})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, files.Close()) }()
	return files.ReadFile(name)
}

// readEncrypted decrypts and mounts a DMG that predates AEA.
func readEncrypted(c *Config, dmg, name string) (_ []byte, err error) {
	dir, err := os.MkdirTemp("", "ipsw_extract_file")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp dir: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	extracted, err := extractFromDMG(filepath.Clean(c.IPSW), dmg, dir, dmgExtractOptions{
		pemDB: c.PemDB, keys: c.wikiKeys, pattern: regexp.MustCompile("/" + regexp.QuoteMeta(name) + "$"),
	})
	if err != nil {
		return nil, err
	}
	if len(extracted) != 1 {
		return nil, fmt.Errorf("expected one file, found %d", len(extracted))
	}
	return os.ReadFile(extracted[0])
}

// selectDmgInfo validates SystemOS selection before file-search outputs are written.
func selectDmgInfo(i *info.Info, device string, scanDMGs bool) (*info.Info, error) {
	if !scanDMGs {
		return i, nil
	}
	return i.SelectDevice(device)
}

// extractionFolder resolves a board selector to its product type so the output
// folder keeps the existing product-type naming. An unknown selector is passed
// through: --kernel resolves devices via DeviceTrees on IPSWs whose identities
// lack Ap,ProductType, and the DMG/DSC paths run ForDevice and report the
// error themselves.
func extractionFolder(i *info.Info, device string) (string, error) {
	return i.GetFolder(i.ProductType(device))
}
