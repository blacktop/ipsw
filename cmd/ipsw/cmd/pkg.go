/*
Copyright © 2026 blacktop

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package cmd

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/apex/log"
	"github.com/blacktop/go-macho/pkg/cpio"
	"github.com/blacktop/go-macho/pkg/xar"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/bom"
	"github.com/blacktop/ipsw/pkg/ota/pbzx"
	"github.com/blacktop/ipsw/pkg/pkg/distrib"
	"github.com/dustin/go-humanize"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	rootCmd.AddCommand(pkgCmd)

	// pkgCmd.Flags().BoolP("scripts", "s", false, "Show scripts")
	pkgCmd.Flags().BoolP("bom", "b", false, "Show BOM")
	pkgCmd.Flags().BoolP("pay", "l", false, "Show Payload")
	pkgCmd.Flags().BoolP("dist", "d", false, "Show distribution")
	pkgCmd.Flags().BoolP("scripts", "s", false, "Show scripts")
	pkgCmd.Flags().BoolP("all", "a", false, "Show all contents")
	pkgCmd.Flags().StringP("pattern", "p", "", "Extract files that match regex")
	pkgCmd.Flags().BoolP("flat", "f", false, "Do NOT preserve directory structure when extracting with --pattern")
	pkgCmd.Flags().StringP("output", "o", "", "Output folder")
	pkgCmd.MarkFlagDirname("output")
	// viper.BindPFlag("pkg.scripts", pkgCmd.Flags().Lookup("scripts"))
	viper.BindPFlag("pkg.bom", pkgCmd.Flags().Lookup("bom"))
	viper.BindPFlag("pkg.pay", pkgCmd.Flags().Lookup("pay"))
	viper.BindPFlag("pkg.dist", pkgCmd.Flags().Lookup("dist"))
	viper.BindPFlag("pkg.scripts", pkgCmd.Flags().Lookup("scripts"))
	viper.BindPFlag("pkg.all", pkgCmd.Flags().Lookup("all"))
	viper.BindPFlag("pkg.pattern", pkgCmd.Flags().Lookup("pattern"))
	viper.BindPFlag("pkg.flat", pkgCmd.Flags().Lookup("flat"))
	viper.BindPFlag("pkg.output", pkgCmd.Flags().Lookup("output"))
}

// pkgCmd represents the pkg command
var pkgCmd = &cobra.Command{
	Use:           "pkg PKG",
	Short:         "🚧 List contents of a DMG/PKG file",
	Args:          cobra.ExactArgs(1),
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		if Verbose {
			log.SetLevel(log.DebugLevel)
		}

		infile := filepath.Clean(args[0])

		if isXar, err := magic.IsXar(infile); err != nil {
			return fmt.Errorf("failed to check if file is a xar/pkg file: %w", err)
		} else if !isXar {
			return fmt.Errorf("file is not a dmg OR pkg file")
		}

		pkg, err := xar.Open(infile)
		if err != nil {
			return err
		}
		defer closePkgReader(pkg, &err)
		reportPkgSignature(&pkg.Reader)

		files := slices.Collect(maps.Values(pkg.Files))
		slices.SortFunc(files, func(a, b *xar.File) int {
			return cmp.Or(strings.Compare(a.Name, b.Name), cmp.Compare(a.Id, b.Id))
		})
		if pattern := viper.GetString("pkg.pattern"); pattern != "" {
			return extractPkg(files, pattern, viper.GetString("pkg.output"), viper.GetBool("pkg.flat"))
		}
		return listPkg(files)
	},
}

// reportPkgSignature logs what the signature says about the package. The signer's
// certificate comes from the package and is not checked against a trusted root.
func reportPkgSignature(pkg *xar.Reader) {
	switch {
	case pkg.SignatureError != nil:
		log.WithError(pkg.SignatureError).
			Warn("PKG/XAR file signature is invalid, this may be a corrupted file")
	case !pkg.HasSignature():
		log.Warn("PKG/XAR file is not signed")
	default:
		log.Infof("PKG/XAR file signature is valid, signer trust not checked: %q",
			pkg.Certificates[0].Subject)
	}
}

// openPkgFile opens a file of the package. The signature covers the file's checksum
// but not its content, so a mismatch is reported here.
func openPkgFile(file *xar.File) (io.ReadCloser, error) {
	if !file.VerifyChecksum() {
		log.Warnf("PKG/XAR file %q does not match its checksum, it is corrupted or modified",
			file.Name)
	}
	return file.Open()
}

// openPkgMember is openPkgFile for a file that is extracted as it is, where a cut
// off content would otherwise look like a short file.
func openPkgMember(file *xar.File) (io.ReadCloser, error) {
	in, err := openPkgFile(file)
	if err != nil {
		return nil, err
	}
	return &pkgMemberReader{ReadCloser: in, name: file.Name, size: file.Size}, nil
}

// pkgMemberReader fails at the end of a content that is shorter than size.
type pkgMemberReader struct {
	io.ReadCloser
	name       string
	size, read int64
}

func (r *pkgMemberReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.read += int64(n)
	if err == io.EOF && r.read < r.size {
		err = fmt.Errorf("PKG/XAR file %q is truncated: got %d bytes, expected %d",
			r.name, r.read, r.size)
	}
	return n, err
}

func listPkg(files []*xar.File) error {
	all := viper.GetBool("pkg.all")
	if all || (!viper.GetBool("pkg.bom") && !viper.GetBool("pkg.dist")) {
		log.Info("Package contents")
		for _, file := range files {
			fmt.Println(file.Name)
		}
	}
	return listPkgSections(files, all)
}

func listPkgSections(files []*xar.File, all bool) error {
	sections := pkgSections(files)
	for _, section := range []struct {
		flag string
		list func(*xar.File) error
	}{
		{"pay", listPkgPayload}, {"bom", listPkgBom},
		{"dist", listPkgDistribution}, {"scripts", listPkgScripts},
	} {
		if !all && !viper.GetBool("pkg."+section.flag) {
			continue
		}
		for _, file := range sections[section.flag] {
			if err := section.list(file); err != nil {
				return fmt.Errorf("list %s: %w", file.Name, err)
			}
		}
	}
	return nil
}

func pkgSections(files []*xar.File) map[string][]*xar.File {
	sections := make(map[string][]*xar.File)
	for _, file := range files {
		switch {
		case strings.HasSuffix(file.Name, "Payload"):
			sections["pay"] = append(sections["pay"], file)
		case strings.Contains(filepath.Base(file.Name), "Bom"):
			sections["bom"] = append(sections["bom"], file)
		case strings.Contains(file.Name, "Distribution"):
			sections["dist"] = []*xar.File{file}
		case strings.Contains(file.Name, "Scripts"):
			sections["scripts"] = []*xar.File{file}
		}
	}
	return sections
}

func closePkgReader(r io.Closer, err *error) {
	*err = errors.Join(*err, r.Close())
}

func readPkgPayload(payload *xar.File) (reader *cpio.Reader, err error) {
	f, err := openPkgFile(payload)
	if err != nil {
		return nil, err
	}
	defer closePkgReader(f, &err)
	in := bufio.NewReader(f)
	header, err := in.Peek(4)
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(header) == magic.MagicPBZX {
		var buf bytes.Buffer
		if err := pbzx.Extract(context.Background(), in, &buf, runtime.GOMAXPROCS(0)); err != nil {
			return nil, err
		}
		return cpio.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	}
	return readPkgGzip(in)
}

func readPkgGzip(in io.Reader) (reader *cpio.Reader, err error) {
	gzr, err := gzip.NewReader(in)
	if err != nil {
		return nil, err
	}
	defer closePkgReader(gzr, &err)
	data, err := io.ReadAll(gzr)
	if err != nil {
		return nil, err
	}
	return cpio.NewReader(bytes.NewReader(data), int64(len(data)))
}

func listPkgPayload(payload *xar.File) error {
	log.Infof("Parsing %s...", payload.Name)
	cr, err := readPkgPayload(payload)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 1, ' ', tabwriter.DiscardEmptyColumns)
	for _, key := range slices.Sorted(maps.Keys(cr.Files)) {
		f := cr.Files[key]
		if !f.Info.Mode.IsDir() {
			if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", f.Info.Mode, f.Info.Mtime.Format(time.RFC3339),
				humanize.Bytes(uint64(f.Size)), f.Name); err != nil {
				return err
			}
		}
	}
	return w.Flush()
}

func listPkgBom(file *xar.File) (err error) {
	log.Infof("Parsing %s...", file.Name)
	in, err := openPkgFile(file)
	if err != nil {
		return err
	}
	defer closePkgReader(in, &err)
	data, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	bm, err := bom.New(bytes.NewReader(data))
	if err != nil {
		return err
	}
	files, err := bm.GetPaths()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 1, ' ', tabwriter.DiscardEmptyColumns)
	for _, f := range files {
		if !f.IsDir() {
			if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", f.Mode(), f.ModTime().Format(time.RFC3339),
				humanize.Bytes(uint64(f.Size())), f.Name()); err != nil {
				return err
			}
		}
	}
	return w.Flush()
}

func listPkgDistribution(distribution *xar.File) (err error) {
	log.Infof("Parsing %s...", distribution.Name)
	f, err := openPkgFile(distribution)
	if err != nil {
		return err
	}
	defer closePkgReader(f, &err)
	dist, err := distrib.Read(f)
	if err != nil {
		return err
	}
	utils.Indent(log.Info, 2)("Distribution Scripts")
	for _, script := range dist.GetScripts()["main"] {
		if utils.ColorAllowed() {
			if err := quick.Highlight(os.Stdout, script, "js", "terminal256", "nord"); err != nil {
				return err
			}
		} else {
			fmt.Print(script)
		}
	}
	return nil
}

func listPkgScripts(scripts *xar.File) (err error) {
	log.Infof("Checking for scripts in %s...", scripts.Name)
	sf, err := openPkgFile(scripts)
	if err != nil {
		return err
	}
	defer closePkgReader(sf, &err)
	cr, err := readPkgGzip(sf)
	if err != nil {
		return err
	}
	for _, file := range cr.Files {
		if err := showPkgScript(file); err != nil {
			return err
		}
	}
	return nil
}

func showPkgScript(file *cpio.File) (err error) {
	utils.Indent(log.Info, 2)(file.Name)
	openedFile, err := file.Open()
	if err != nil {
		return fmt.Errorf("failed to open file %s: %v", file.Name, err)
	}
	defer closePkgReader(openedFile, &err)
	data, err := io.ReadAll(openedFile)
	if err != nil {
		return fmt.Errorf("failed to read file %s: %v", file.Name, err)
	}

	if utils.ColorAllowed() {
		return quick.Highlight(os.Stdout, string(data), pkgScriptLexer(data), "terminal256", "nord")
	}
	_, err = os.Stdout.Write(data)
	return err
}

func pkgScriptLexer(data []byte) string {
	line, _, _ := strings.Cut(string(data), "\n")
	lexers := []string{"perl", "python", "bash", "sh", "zsh", "fish", "ruby", "php", "lua"}
	for _, name := range lexers {
		if strings.Contains(line, name) {
			return name
		}
	}
	return "sh"
}

func extractPkg(files []*xar.File, pattern, output string, flat bool) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid regex pattern %q: %w", pattern, err)
	}
	if output == "" {
		output, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	found := false
	match := func(name string, open func() (io.ReadCloser, error)) error {
		if !re.MatchString(name) {
			return nil
		}
		found = true
		if flat {
			name = filepath.Base(name)
		}
		return writePkgFile(output, strings.TrimLeft(name, "/"), open)
	}
	if err := matchPkgFiles(files, match); err != nil {
		return err
	}
	if !found {
		log.Warnf("No files found that match pattern '%s'", pattern)
	}
	return nil
}

type pkgMatch func(name string, open func() (io.ReadCloser, error)) error

func matchPkgFiles(files []*xar.File, match pkgMatch) error {
	for _, file := range files {
		open := func() (io.ReadCloser, error) { return openPkgMember(file) }
		if err := match(file.Name, open); err != nil {
			return err
		}
		if strings.HasSuffix(file.Name, "Payload") {
			if err := extractPkgPayload(file, match); err != nil {
				return fmt.Errorf("extract %s: %w", file.Name, err)
			}
		}
	}
	return nil
}

func extractPkgPayload(file *xar.File, match pkgMatch) error {
	log.Infof("Checking for files in %s...", file.Name)
	cr, err := readPkgPayload(file)
	if err != nil {
		return err
	}
	for _, key := range slices.Sorted(maps.Keys(cr.Files)) {
		f := cr.Files[key]
		if err := match(f.Name, f.Open); err != nil {
			return err
		}
	}
	return nil
}

func writePkgFile(output, name string, open func() (io.ReadCloser, error)) (err error) {
	in, err := open()
	if err != nil {
		return err
	}
	defer closePkgReader(in, &err)
	if err := os.MkdirAll(output, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(output)
	if err != nil {
		return err
	}
	defer closePkgReader(root, &err)
	if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return err
	}
	dest := filepath.Join(output, name)
	out, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666)
	if errors.Is(err, os.ErrExist) {
		return comparePkgFile(root, name, in)
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", dest, err)
	}
	utils.Indent(log.Info, 2)("Extracting " + dest)
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Close()); err != nil {
		// A partial file would make the next run fail as a conflict.
		return errors.Join(err, root.Remove(name))
	}
	return nil
}

func comparePkgFile(root *os.Root, name string, in io.Reader) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("conflicting destination %s: %w", filepath.Join(root.Name(), name), err)
		}
	}()
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("existing path is not a regular file")
	}
	prev, err := root.Open(name)
	if err != nil {
		return err
	}
	defer closePkgReader(prev, &err)
	return comparePkgContents(prev, in)
}

func comparePkgContents(prev, in io.Reader) error {
	var a, b [32 * 1024]byte
	for {
		n, err := io.ReadFull(prev, a[:])
		m, nextErr := io.ReadFull(in, b[:])
		if !bytes.Equal(a[:n], b[:m]) {
			return errors.New("contents differ")
		}
		if err == nextErr && (err == io.EOF || err == io.ErrUnexpectedEOF) {
			return nil
		}
		if readErr := errors.Join(err, nextErr); readErr != nil {
			return readErr
		}
	}
}
