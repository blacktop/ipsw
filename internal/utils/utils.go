package utils

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	cryptorand "crypto/rand"
	"crypto/sha1"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/apex/log"
	"github.com/apex/log/handlers/cli"
	"github.com/vbauerster/mpb/v8"
	"github.com/vbauerster/mpb/v8/decor"
)

var normalPadding = cli.Default.Padding

// IsFDExhaustion reports whether err means the process or the system ran out
// of file descriptors. It describes the process, not the path that failed, so
// scans must stop on it instead of skipping the file.
func IsFDExhaustion(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)
}

// Retry will retry a function f a number of attempts with a sleep duration in between
func Retry(attempts int, sleep time.Duration, f func() error) error {
	_, err := RetryWithResult(attempts, sleep, func() (struct{}, error) {
		return struct{}{}, f()
	})
	return err
}

type StopRetryingError struct {
	Err error
}

func (e *StopRetryingError) Error() string {
	return e.Err.Error()
}

// RetryWithResult will retry a function f a number of attempts with a sleep duration in between, returning the result if successful
func RetryWithResult[T any](attempts int, sleep time.Duration, f func() (T, error)) (result T, err error) {
	for i := range attempts {
		if i > 0 {
			Indent(log.Debug, 2)(fmt.Sprintf("retrying after error: %s", err))
			time.Sleep(sleep)
			sleep *= 2
		}
		result, err = f()
		if err == nil {
			return result, nil
		}
		// If StopRetryingError is returned, unwrap and return immediately
		if stopErr, ok := errors.AsType[*StopRetryingError](err); ok {
			return result, stopErr.Err
		}
	}
	return result, fmt.Errorf("after %d attempts, last error: %s", attempts, err)
}

func RandomAgent() string {
	var userAgents = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/61.0.3163.100 Safari/537.36",
		"Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/61.0.3163.100 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/61.0.3163.100 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_6) AppleWebKit/604.1.38 (KHTML, like Gecko) Version/11.0 Safari/604.1.38",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:56.0) Gecko/20100101 Firefox/56.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13) AppleWebKit/604.1.38 (KHTML, like Gecko) Version/11.0 Safari/604.1.38",
	}
	return userAgents[rand.Int()%len(userAgents)]
}

// indentMu keeps one Indent call's padding from reaching another's line.
var indentMu sync.Mutex

// Indent indents apex log line to supplied level
func Indent(f func(s string), level int) func(string) {
	return func(s string) {
		indentMu.Lock()
		defer indentMu.Unlock()
		cli.Default.Padding = normalPadding * level
		f(s)
		cli.Default.Padding = normalPadding
	}
}

// Uint64SliceContains returns true if uint64 slice contains given uint64
func Uint64SliceContains(slice []uint64, item uint64) bool {
	return slices.Contains(slice, item)
}

// Unique returns a slice with only unique elements
func Unique[T comparable](s []T) []T {
	inResult := make(map[T]bool)
	var result []T
	for _, str := range s {
		if _, ok := inResult[str]; !ok {
			inResult[str] = true
			result = append(result, str)
		}
	}
	return result
}

func UniqueAppend[T comparable](slice []T, i T) []T {
	if slices.Contains(slice, i) {
		return slice
	}
	return append(slice, i)
}

func UniqueConcat[T comparable](slice []T, in []T) []T {
	for _, i := range in {
		if slices.Contains(slice, i) {
			continue
		}
		slice = append(slice, i)
	}
	return slice
}

type Pair[T, U any] struct {
	First  T
	Second U
}

func Zip[T, U any](ts []T, us []U) ([]Pair[T, U], error) {
	if len(ts) != len(us) {
		return nil, fmt.Errorf("slices have different lengths")
	}
	pairs := make([]Pair[T, U], len(ts))
	for i := range ts {
		pairs[i] = Pair[T, U]{ts[i], us[i]}
	}
	return pairs, nil
}

func Reverse[T any](input []T) {
	for i, j := 0, len(input)-1; i < j; i, j = i+1, j-1 {
		input[i], input[j] = input[j], input[i]
	}
}

func Difference[T comparable](a []T, b []T) []T {
	amap := make(map[T]bool)
	for _, item := range a {
		amap[item] = true
	}
	for _, item := range b {
		delete(amap, item)
	}
	return slices.Collect(maps.Keys(amap))
}

// ReverseBytes reverse byte array order
func ReverseBytes(a []byte) []byte {
	for i := len(a)/2 - 1; i >= 0; i-- {
		opp := len(a) - 1 - i
		a[i], a[opp] = a[opp], a[i]
	}
	return a
}

// ValidatePathComponent rejects names that are not exactly one local path
// component. Names derived from untrusted input must pass before being joined
// onto an output directory, or a "../" sequence escapes it. filepath.IsLocal
// alone accepts ".", "a/b", "a\b" and embedded NULs, so every clause is needed.
func ValidatePathComponent(name string) error {
	if name == "." || !filepath.IsLocal(name) || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%q is not a single path component", name)
	}
	return nil
}

// SanitizeArchivePath joins an untrusted archive entry name to a destination
// directory and verifies the result stays within that directory. Returns an
// error if the entry name would escape via path traversal (zip-slip / tar-slip).
//
// This must be used instead of filepath.Join(dest, filepath.Clean(name)) when
// name comes from an archive — filepath.Clean does NOT strip leading "../".
//
// Lexical check only: does NOT resolve symlinks. If dest already contains a
// symlink pointing outside, writes through it will escape. Callers must not
// create symlinks from untrusted archive entries (SearchZip writes them as
// regular files; UnTarGz rejects tar.TypeSymlink via the default case).
func SanitizeArchivePath(dest, name string) (string, error) {
	target := filepath.Join(dest, name)
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return "", fmt.Errorf("failed to resolve destination: %w", err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("failed to resolve target: %w", err)
	}
	rel, err := filepath.Rel(absDest, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("archive entry %q escapes destination directory", name)
	}
	return target, nil
}

// ErrZipNoMatch indicates that no regular output was selected from the archive.
var ErrZipNoMatch = errors.New("no files found matching")

// SearchZip extracts matching files and returns completed paths even on a later error.
func SearchZip(
	files []*zip.File, pattern *regexp.Regexp, folder string, flat, progress bool,
) ([]string, error) {
	search := zipSearch{folder: folder, flat: flat, progress: progress}
	return search.extract(files, pattern)
}

// SearchPartialZip extracts exactly size bytes from the start of each matching file.
func SearchPartialZip(
	files []*zip.File, pattern *regexp.Regexp, folder string, size int64, flat, progress bool,
) ([]string, error) {
	if size < 0 {
		return nil, fmt.Errorf("negative ZIP prefix size %d", size)
	}
	search := zipSearch{folder: folder, flat: flat, progress: progress, prefix: &size}
	return search.extract(files, pattern)
}

type zipSearch struct {
	folder         string
	flat, progress bool
	prefix         *int64
}

func (s zipSearch) destination(name string) (string, error) {
	if s.flat {
		name = filepath.Base(name)
	}
	return SanitizeArchivePath(s.folder, name)
}

func (s zipSearch) extract(files []*zip.File, pattern *regexp.Regexp) ([]string, error) {
	var artifacts []string
	owners := make(map[string]string)
	for _, f := range files {
		if !pattern.MatchString(f.Name) || f.FileInfo().IsDir() {
			continue
		}
		dst, err := s.destination(f.Name)
		if err != nil {
			return artifacts, err
		}
		if first, ok := owners[dst]; ok {
			return artifacts, fmt.Errorf(
				"ZIP destination collision at %q between %q and %q", dst, first, f.Name,
			)
		}
		if err := s.extractMember(f, dst); err != nil {
			return artifacts, fmt.Errorf("extract ZIP member %q to %q: %w", f.Name, dst, err)
		}
		owners[dst] = f.Name
		artifacts = append(artifacts, dst)
	}
	if len(artifacts) == 0 {
		return nil, fmt.Errorf("%w %s", ErrZipNoMatch, pattern)
	}
	return artifacts, nil
}

func (s zipSearch) extractMember(f *zip.File, dst string) (err error) {
	size := int64(f.UncompressedSize64)
	if s.prefix != nil {
		size = *s.prefix
	} else if size < 0 {
		return fmt.Errorf("ZIP size %d exceeds int64", f.UncompressedSize64)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	Indent(log.Debug, 2)(fmt.Sprintf("Extracting %d bytes to %s", size, dst))
	var bar *mpb.Bar
	if s.progress {
		p := mpb.New(mpb.WithWidth(60), mpb.WithRefreshRate(180*time.Millisecond))
		bar = zipProgressBar(p, size)
		defer func() {
			if err != nil {
				bar.Abort(true)
			} else {
				bar.SetTotal(size, true)
			}
			p.Wait()
		}()
	}
	info, err := os.Lstat(dst)
	if errors.Is(err, os.ErrNotExist) {
		return writeZipMember(f, dst, size, bar, os.Link)
	}
	if err != nil {
		return err
	}
	return verifyZipMember(f, dst, info, size, bar)
}

func verifyZipMember(
	f *zip.File, dst string, info os.FileInfo, size int64, bar *mpb.Bar,
) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("destination collision: expected a regular file, found %s", info.Mode())
	}
	if info.Size() != size {
		return fmt.Errorf("destination collision: found %d bytes, expected %d", info.Size(), size)
	}
	existing, err := os.Open(dst)
	if err != nil {
		return err
	}
	got := crc32.NewIEEE()
	_, err = io.Copy(got, existing)
	if err := errors.Join(err, existing.Close()); err != nil {
		return err
	}
	// The recorded checksum covers a whole member, so a repeat run need not download it again.
	want := f.CRC32
	if want == 0 || uint64(size) != f.UncompressedSize64 {
		h := crc32.NewIEEE()
		if err := copyZipMember(f, h, size, bar); err != nil {
			return err
		}
		want = h.Sum32()
	}
	if got.Sum32() != want {
		return errors.New("destination collision: contents differ")
	}
	return nil
}

func zipProgressBar(p *mpb.Progress, size int64) *mpb.Bar {
	// Reading the last byte can still be followed by a checksum or close error.
	bar := p.New(0,
		mpb.BarStyle().Lbound("[").Filler("=").Tip(">").Padding("-").Rbound("|"),
		mpb.PrependDecorators(decor.CountersKibiByte("\t% .2f / % .2f")),
		mpb.AppendDecorators(
			decor.OnComplete(decor.AverageETA(decor.ET_STYLE_GO), "✅ "),
			decor.Name(" ] "),
			decor.AverageSpeed(decor.SizeB1024(0), "% .2f", decor.WCSyncWidth),
		),
	)
	bar.SetTotal(size, false)
	return bar
}

func writeZipMember(
	f *zip.File, dst string, size int64, bar *mpb.Bar, link func(string, string) error,
) error {
	tmp := filepath.Join(filepath.Dir(dst), ".ipsw-"+cryptorand.Text()+".tmp")
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(tmp); err != nil {
			log.WithError(err).Warn("failed to remove ZIP staging file")
		}
	}()
	err = copyZipMember(f, out, size, bar)
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	// Link publishes the closed file without replacing a destination created mid-copy.
	err = link(tmp, dst)
	// Some volumes forbid hard links even when ordinary file creation is allowed.
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, os.ErrPermission) ||
		errors.Is(err, syscall.EXDEV) {
		err = copyZipStage(tmp, dst, size)
	}
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("destination collision: %w", err)
	}
	return err
}

func copyZipStage(tmp, dst string, size int64) error {
	src, err := os.Open(tmp)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return errors.Join(err, src.Close())
	}
	return finishZipCopy(src, out, size)
}

func finishZipCopy(src io.ReadCloser, out *os.File, size int64) error {
	created, err := out.Stat()
	if err != nil {
		return errors.Join(err, src.Close(), out.Close())
	}
	n, err := io.Copy(out, src)
	if err == nil && n != size {
		err = fmt.Errorf("published %d of %d bytes: %w", n, size, io.ErrUnexpectedEOF)
	}
	if err = errors.Join(err, src.Close(), out.Close()); err == nil {
		return nil
	}

	// The name may have been removed or replaced while the output was open.
	current, statErr := os.Lstat(out.Name())
	if errors.Is(statErr, os.ErrNotExist) {
		return err
	}
	if statErr != nil {
		return errors.Join(err, statErr)
	}
	if !os.SameFile(created, current) {
		return err
	}
	return errors.Join(err, os.Remove(out.Name()))
}

func copyZipMember(f *zip.File, dst io.Writer, size int64, bar *mpb.Bar) (err error) {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rc.Close()) }()

	// Read whole members through EOF so archive/zip checks the size and CRC.
	var src io.Reader = rc
	if uint64(size) < f.UncompressedSize64 {
		src = io.LimitReader(src, size)
	}
	if bar != nil {
		src, err = bar.ProxyReader(src)
		if err != nil {
			return err
		}
	}
	n, err := io.Copy(dst, src)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("copied %d of %d bytes: %w", n, size, io.ErrUnexpectedEOF)
	}
	return nil
}

// Unzip - https://stackoverflow.com/a/24792688
func Unzip(src, dest string, filter func(f *zip.File) bool) ([]string, error) {

	var fNames []string

	r, err := zip.OpenReader(src)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := r.Close(); err != nil {
			panic(err)
		}
	}()

	os.MkdirAll(dest, 0750)

	// Closure to address file descriptors issue with all the deferred .Close() methods
	extractAndWriteFile := func(f *zip.File) error {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		defer func() {
			if err := rc.Close(); err != nil {
				panic(err)
			}
		}()

		path := filepath.Join(dest, filepath.Base(filepath.Clean(f.Name)))

		if f.FileInfo().IsDir() {
			os.MkdirAll(path, 0750)
		} else {
			// TODO: add the ability to preserve folder structure if user wants
			// os.MkdirAll(filepath.Dir(path), 0750)
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
			if err != nil {
				return err
			}
			defer func() {
				if err := f.Close(); err != nil {
					panic(err)
				}
			}()
			Indent(log.Debug, 2)(fmt.Sprintf("Extracted %s from %s", path, filepath.Base(src)))
			_, err = io.Copy(f, rc)
			if err != nil {
				return err
			}
		}
		return nil
	}

	for _, f := range r.File {
		if filter(f) {
			fNames = append(fNames, filepath.Join(dest, filepath.Base(filepath.Clean(f.Name))))
			err := extractAndWriteFile(f)
			if err != nil {
				return nil, err
			}
		}
	}

	return fNames, nil
}

// UnTarGz - https://stackoverflow.com/a/57640231
func UnTarGz(tarfile, destPath string) error {

	r, err := os.Open(tarfile)
	if err != nil {
		return err
	}
	uncompressedStream, err := gzip.NewReader(r)
	if err != nil {
		return err
	}

	tarReader := tar.NewReader(uncompressedStream)

	for {
		header, err := tarReader.Next()

		if err == io.EOF {
			break
		}

		if err != nil {
			return fmt.Errorf("tarReader.Next() failed: %v", err)
		}

		target, err := SanitizeArchivePath(destPath, header.Name)
		if err != nil {
			return err
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return fmt.Errorf("os.MkdirAll failed: %v", err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return fmt.Errorf("os.MkdirAll failed: %v", err)
			}
			outFile, err := os.Create(target)
			if err != nil {
				return fmt.Errorf("os.Create failed: %v", err)
			}
			defer outFile.Close()
			if _, err := io.Copy(outFile, tarReader); err != nil {
				return fmt.Errorf("io.Copy failed: %v", err)
			}

		default:
			return fmt.Errorf("uknown type: %v in %s",
				header.Typeflag,
				header.Name)
		}
	}
	return nil
}

func Sha1(in string) (string, error) {
	f, err := os.Open(in)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha1.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
