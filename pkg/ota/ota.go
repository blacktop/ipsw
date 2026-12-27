package ota

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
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

// publishStagedFiles moves the files of dir, a folder inside folder, to the same
// names below folder.
func publishStagedFiles(dir, folder string, published func(string) bool) (err error) {
	out, err := openOutput(folder)
	if err != nil {
		return err
	}
	defer func() { err = stderrors.Join(err, out.Close()) }()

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
		if err := out.publish(path, rel, dest, f); err != nil {
			return err
		}
		if published(dest) {
			return filepath.SkipAll
		}
		return nil
	})
}

// outputFolder is an open output folder. Names are looked up by path first, which
// gives clear errors and follows links that stay inside the folder. All changes
// then go through root, so a link put there in between cannot lead them outside.
type outputFolder struct {
	path string
	root *os.Root
}

func openOutput(folder string) (*outputFolder, error) {
	folder = cmp.Or(folder, ".")
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, fmt.Errorf("failed to open output folder: %w", err)
	}
	return &outputFolder{path: folder, root: root}, nil
}

func (o *outputFolder) Close() error { return o.root.Close() }

// locate returns the name to use in root for rel, a path below the folder. It
// refuses rel when links place its parent outside the folder.
func (o *outputFolder) locate(rel string) (string, error) {
	if err := utils.CheckParent(o.path, rel); err != nil {
		return "", err
	}
	dir := filepath.Dir(rel)
	if _, err := o.root.Stat(dir); err == nil || errors.Is(err, os.ErrNotExist) {
		return rel, nil
	}
	// The root refuses every absolute link, and one that leaves the folder on its
	// way back into it.
	dir, err := o.resolve(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(rel)), nil
}

// publish moves the staged file at path to rel. Messages use the path dest instead.
func (o *outputFolder) publish(path, rel, dest string, info os.FileInfo) error {
	name, err := o.locate(rel)
	if err != nil {
		return err
	}
	if err := o.mkdirParent(name, dest); err != nil {
		return err
	}
	utils.Indent(log.Info, 2)(fmt.Sprintf("Extracting %s\t%s\t%s",
		info.Mode(), humanize.Bytes(uint64(info.Size())), dest))
	if err := o.rename(path, name, dest); err != nil {
		return fmt.Errorf("failed to mv file %s to %s: %w", rel, dest, err)
	}
	return nil
}

// resolve returns the name in root, without links, of a path below the folder
// whose last components may be missing.
func (o *outputFolder) resolve(rel string) (string, error) {
	target, err := filepath.EvalSymlinks(filepath.Join(o.path, rel))
	if errors.Is(err, os.ErrNotExist) && rel != "." {
		dir, err := o.resolve(filepath.Dir(rel))
		return filepath.Join(dir, filepath.Base(rel)), err
	}
	if err != nil {
		return "", err
	}
	return o.nameOf(target)
}

// nameOf returns the name in root of target, an existing path without links.
func (o *outputFolder) nameOf(target string) (string, error) {
	folder, err := o.root.Stat(".")
	if err != nil {
		return "", err
	}
	// A link can spell the folder in another letter case, so names do not tell.
	name := "."
	for dir := target; ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil {
			return "", err
		}
		if os.SameFile(folder, info) {
			return name, nil
		}
		if dir == filepath.Dir(dir) {
			return "", fmt.Errorf("refusing to use %s, outside the output folder %s",
				target, o.path)
		}
		name = filepath.Join(filepath.Base(dir), name)
	}
}

// mkdirParent makes the folders above name. Errors use the path dest instead.
func (o *outputFolder) mkdirParent(name, dest string) error {
	err := o.root.MkdirAll(filepath.Dir(name), 0o750)
	if err == nil {
		return nil
	}
	dir := filepath.Dir(dest)
	if pathErr, ok := stderrors.AsType[*os.PathError](err); ok {
		err = &os.PathError{Op: "mkdir", Path: dir, Err: pathErr.Err}
	}
	return fmt.Errorf("failed to create dir %s: %w", dir, err)
}

// rename moves path, which is inside the folder, to name. Errors use the path
// dest instead of name.
func (o *outputFolder) rename(path, name, dest string) error {
	from, err := filepath.Rel(o.path, path)
	if err != nil {
		return err
	}
	err = o.root.Rename(from, name)
	if linkErr, ok := stderrors.AsType[*os.LinkError](err); ok {
		return &os.LinkError{Op: "rename", Old: path, New: dest, Err: linkErr.Err}
	}
	return err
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
