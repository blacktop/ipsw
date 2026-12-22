package ota

import (
	"archive/zip"
	"bufio"
	"bytes"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/bom"
	"github.com/blacktop/ipsw/pkg/ota/lzraven"
	"github.com/dustin/go-humanize"
	"github.com/pkg/errors"
	"github.com/ulikunitz/xz"
	"golang.org/x/sys/execabs"
	// "github.com/blacktop/xz"
	// "github.com/therootcompany/xz"
)

const MagicYaa1Header = 0x31414159 // "YAA1"

// HeaderLen provides the length of the xz file header.
const HeaderLen = 12

// RemoteList lists the files in a remote ota payloads
func RemoteList(zr *zip.Reader) ([]os.FileInfo, error) {
	return parseBOMFromZip(zr, `post.bom$`)
}

// NewXZReader uses the xz command to extract the Apple Archives (xz streams) or falls back to the pure Golang xz decompression lib
func NewXZReader(r io.Reader) (io.ReadCloser, error) {
	if _, err := execabs.LookPath("xz"); err != nil {
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(xr), nil
	}

	rpipe, wpipe := io.Pipe()
	var errb bytes.Buffer
	cmd := execabs.Command("xz", "--decompress", "--stdout")
	cmd.Stdin = r
	cmd.Stdout = wpipe
	cmd.Stderr = &errb
	go func() {
		err := cmd.Run()
		if err != nil && errb.Len() != 0 {
			err = errors.New(strings.TrimRight(errb.String(), "\r\n"))
		}
		wpipe.CloseWithError(err)
	}()
	return rpipe, nil
}

func parseBOMFromZip(zr *zip.Reader, bomPathPattern string) ([]os.FileInfo, error) {
	var validPostBOM = regexp.MustCompile(bomPathPattern)

	for _, f := range zr.File {
		if validPostBOM.MatchString(f.Name) {
			r, err := f.Open()
			if err != nil {
				return nil, errors.Wrapf(err, "failed to open file in zip: %s", f.Name)
			}
			bomData := make([]byte, f.UncompressedSize64)
			io.ReadFull(r, bomData)
			r.Close()
			bm, err := bom.New(bytes.NewReader(bomData))
			if err != nil {
				return nil, fmt.Errorf("failed to parse bom: %v", err)
			}
			return bm.GetPaths()
		}
	}

	return nil, fmt.Errorf("post.bom not found in zip")
}

// RemoteExtract calls shouldStop after publishing each matching file and stops
// when it returns true. Successful paths are returned even if a member failed.
func RemoteExtract(
	zr *zip.Reader, extractPattern, destPath string, shouldStop func(string) bool,
) ([]string, error) {
	var outfiles []string
	var failures []error
	var stop bool
	published := func(path string) bool {
		outfiles = append(outfiles, path)
		stop = shouldStop(path)
		return stop
	}
	validPayload := regexp.MustCompile(`payload.0\d+$`)
	aaPath := findAA()
	for _, f := range zr.File {
		if !validPayload.MatchString(f.Name) {
			continue
		}
		utils.Indent(log.WithFields(log.Fields{
			"filename": f.Name,
			"size":     humanize.Bytes(f.UncompressedSize64),
		}).Debug, 2)("Processing OTA payload")
		if err := extractStagedMember(f, destPath, extractPattern, aaPath, published); err != nil {
			failures = append(failures, err)
			// Every payload shares one codec, so an unsupported host fails them all.
			if errors.Is(err, lzraven.ErrUnsupported) {
				break
			}
		}
		if stop {
			break
		}
	}
	if len(outfiles) == 0 && len(failures) == 0 {
		return nil, fmt.Errorf("%s not found", extractPattern)
	}
	return outfiles, stderrors.Join(failures...)
}

// findAA returns the path of Apple's aa tool, or "" when the host has none.
func findAA() string {
	path, err := execabs.LookPath("aa")
	if err != nil {
		return ""
	}
	return path
}

// aaParseExtract runs aa extract on a payload member into dir.
func aaParseExtract(rc io.Reader, name, aaPath, extractPattern, dir string) error {
	br := bufio.NewReader(rc)
	header, err := br.Peek(len(lzraven.Magic))
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("failed to read %s header: %v", name, err)
	}
	if err := lzraven.CheckStream(header); err != nil {
		return fmt.Errorf("failed to extract from %s: %w", name, err)
	}

	var errb bytes.Buffer
	cmd := execabs.Command(aaPath, "extract", "-d", dir, "-include-regex", extractPattern)
	cmd.Stdin = br
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil && errb.Len() != 0 {
		return errors.New(strings.TrimRight(errb.String(), "\r\n"))
	}
	return nil
}

func extractStagedMember(
	payload *zip.File, folder, pattern, aaPath string, published func(string) bool,
) (err error) {
	// Stage under the destination so publication stays on one filesystem.
	if err := os.MkdirAll(folder, 0o750); err != nil {
		return fmt.Errorf("failed to create dir %s: %w", folder, err)
	}
	dir, err := os.MkdirTemp(folder, ".ota_"+filepath.Base(payload.Name))
	if err != nil {
		return fmt.Errorf("failed to create tmp folder: %w", err)
	}
	defer func() { err = joinRemoveTempDir(err, payload.Name, dir) }()

	rc, err := payload.Open()
	if err != nil {
		return fmt.Errorf("failed to open file in zip %s: %w", payload.Name, err)
	}
	defer func() { err = stderrors.Join(err, rc.Close()) }()

	if err := stageMember(rc, payload, pattern, aaPath, dir); err != nil {
		return err
	}

	if err := publishStagedFiles(dir, folder, published); err != nil {
		return fmt.Errorf("failed to publish files from %s: %w", payload.Name, err)
	}
	return nil
}

// stageMember writes a member's matching files below dir with the registered
// payload reader, else aa, else the Go decoder.
func stageMember(rc io.Reader, payload *zip.File, pattern, aaPath, dir string) error {
	var err error
	switch {
	case payloadReader != nil:
		err = extractMember(rc, int64(payload.UncompressedSize64), pattern, dir)
	case aaPath != "":
		return aaParseExtract(rc, payload.Name, aaPath, pattern, dir)
	default:
		err = goExtract(rc, pattern, dir)
	}
	if err != nil {
		return fmt.Errorf("failed to extract from %s: %w", payload.Name, err)
	}
	return nil
}

func publishStagedFiles(dir, folder string, published func(string) bool) error {
	return filepath.Walk(dir, func(path string, f os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if f.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return fmt.Errorf("failed to locate %s under %s: %w", path, dir, err)
		}
		dest := filepath.Join(folder, rel)
		if err := checkParent(folder, rel); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return fmt.Errorf("failed to create dir %s: %w", filepath.Dir(dest), err)
		}
		utils.Indent(log.Info, 2)(fmt.Sprintf("Extracting %s\t%s\t%s",
			f.Mode(), humanize.Bytes(uint64(f.Size())), dest))
		if err := os.Rename(path, dest); err != nil {
			return fmt.Errorf("failed to mv file %s to %s: %w", rel, dest, err)
		}
		if published(dest) {
			return filepath.SkipAll
		}
		return nil
	})
}

// checkParent refuses rel, a path below folder, when links place its parent
// directory outside folder. An earlier member may have published such a link.
func checkParent(folder, rel string) error {
	dest := filepath.Join(folder, rel)
	root, err := statFolder(folder)
	if err != nil {
		return fmt.Errorf("refusing to write %s: %w", dest, err)
	}
	dir, err := lastLink(root, filepath.Clean(folder), rel)
	if err != nil {
		return fmt.Errorf("failed to locate parent of %s: %w", dest, err)
	}
	inside, err := isWithin(root, dir)
	if err != nil {
		return fmt.Errorf("failed to compare parent of %s with %s: %w", dest, folder, err)
	}
	if inside {
		return nil
	}
	if target, err := filepath.EvalSymlinks(dir); err == nil {
		dir = target // Only the message needs it, and it may be too long to resolve.
	}
	return fmt.Errorf("refusing to write %s below %s, outside the output folder %s",
		dest, dir, folder)
}

// statFolder refuses folder when its cleaned name, which publication uses, is
// another directory. A link followed by ".." does that.
func statFolder(folder string) (os.FileInfo, error) {
	given, err := os.Stat(folder)
	if err != nil {
		return nil, err
	}
	cleaned, err := os.Stat(filepath.Clean(folder))
	if err != nil {
		return nil, err
	}
	if !os.SameFile(given, cleaned) {
		return nil, fmt.Errorf("%s is not the output folder %s", filepath.Clean(folder), folder)
	}
	return given, nil
}

// lastLink returns the deepest link among the parents of rel below folder, or
// folder itself when no link follows it. Only plain directories other than folder
// follow, so the parent of rel is inside folder exactly when the result is.
func lastLink(root os.FileInfo, folder, rel string) (string, error) {
	dir, link := folder, folder
	names := strings.Split(rel, string(filepath.Separator))
	for _, name := range names[:len(names)-1] {
		dir = filepath.Join(dir, name)
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			break // Directories still to be created hold no links.
		}
		if err != nil {
			return "", err
		}
		switch {
		case os.SameFile(root, info):
			link = folder // An earlier link led above folder, and names led back.
		case info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0: // Irregular: a junction.
			link = dir
		}
	}
	if runtime.GOOS == "windows" && link != folder {
		// Windows removes "link\.." by name, so isWithin needs a path without links.
		return filepath.EvalSymlinks(link)
	}
	return link, nil
}

// isWithin reports whether dir is root or below it. The operating system finds
// each parent, because a resolved path can be too long to open. It compares
// directories, not names, which may differ in letter case.
func isWithin(root os.FileInfo, dir string) (bool, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	for !os.SameFile(root, info) {
		dir += string(filepath.Separator) + ".." // filepath.Join would remove a name.
		parent, err := os.Stat(dir)
		if err != nil {
			return false, err
		}
		if os.SameFile(parent, info) {
			return false, nil
		}
		info = parent
	}
	return true, nil
}

// Parse extracts matching files from a ZIP payload and reports the last path.
func Parse(payload *zip.File, folder, extractPattern string) (bool, string, error) {
	var last string
	err := extractStagedMember(payload, folder, extractPattern, findAA(), func(path string) bool {
		last = path
		return false
	})
	if err != nil {
		return false, "", err
	}
	return last != "", last, nil
}
