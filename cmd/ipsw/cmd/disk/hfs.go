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
package disk

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/go-apfs/pkg/disk/hfsplus"
	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	DiskCmd.AddCommand(diskHfsCmd)

	diskHfsCmd.Flags().StringP("pattern", "p", "", "Extract files that match regex")
	diskHfsCmd.Flags().BoolP("flat", "f", false, "Do NOT preserve directory structure when extracting with --pattern")
	diskHfsCmd.Flags().StringP("output", "o", "", "Output folder")
	diskHfsCmd.MarkFlagDirname("output")
	viper.BindPFlag("disk.hfs.pattern", diskHfsCmd.Flags().Lookup("pattern"))
	viper.BindPFlag("disk.hfs.flat", diskHfsCmd.Flags().Lookup("flat"))
	viper.BindPFlag("disk.hfs.output", diskHfsCmd.Flags().Lookup("output"))
}

// diskHfsCmd represents the hfs command
var diskHfsCmd = &cobra.Command{
	Use:           "hfs",
	Short:         "🚧 List/Extract HFS+ files",
	Args:          cobra.ExactArgs(1),
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		// flags
		pattern := viper.GetString("disk.hfs.pattern")
		flat := viper.GetBool("disk.hfs.flat")
		output := viper.GetString("disk.hfs.output")

		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("failed to compile regex: %w", err)
		}

		files, closeImage, err := openHFS(filepath.Clean(args[0]))
		if err != nil {
			return err
		}
		defer closeImage()

		if len(pattern) == 0 {
			for _, hf := range files {
				fmt.Println(hf.Path())
			}
			return nil
		}
		matches := slices.DeleteFunc(files, func(hf *hfsplus.FileRecord) bool {
			return !re.MatchString(hf.Path())
		})
		return extractHFS(matches, output, flat)
	},
}

func openHFS(infile string) (files []*hfsplus.FileRecord, closeImage func() error, err error) {
	if isHFS, err := magic.IsHFSPlus(infile); err != nil {
		return nil, nil, fmt.Errorf("failed to read HFS+ magic: %w", err)
	} else if !isHFS {
		return nil, nil, fmt.Errorf("file is not a HFS+ file")
	}
	hfs, err := hfsplus.Open(infile)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open HFS+: %w", err)
	}
	files, err = hfs.Files()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("failed to get files: %w", err), hfs.Close())
	}
	return files, hfs.Close, nil
}

// extractHFS writes files below output, or directly in it when flat is set. An
// empty output is the current folder. A file that fails does not stop the others.
func extractHFS(files []*hfsplus.FileRecord, output string, flat bool) (err error) {
	if len(files) == 0 {
		return nil
	}
	root, err := utils.OpenFolder(output, 0o755)
	if err != nil {
		return fmt.Errorf("failed to open output folder: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	var failures []error
	for _, hf := range files {
		name, err := hfsOutputName(hf.Path(), hf.Key.NodeName.String(), flat)
		if err == nil {
			err = writeHFSFile(root, name, hf)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("failed to extract %q: %w", hf.Path(), err))
			continue
		}
		log.Infof("Extracted %s", filepath.Join(output, name))
	}
	return errors.Join(failures...)
}

// hfsOutputName turns the path of a catalog file into a name below the output
// folder. node is the file's own name in the catalog, where HFS+ stores the ':'
// of a POSIX name as '/'. The library joins names into a path of the host
// without checking them, so such a name adds components, which are replaced.
func hfsOutputName(path, node string, flat bool) (string, error) {
	isSlash := func(r rune) bool { return r == '/' }
	parts := strings.FieldsFunc(filepath.ToSlash(path), isSlash)
	own := strings.FieldsFunc(node, isSlash)
	name := strings.ReplaceAll(node, "/", ":")
	for _, part := range slices.Concat(parts, own, []string{name}) {
		if part == "." || strings.ContainsRune(part, 0) ||
			!filepath.IsLocal(part) || filepath.Base(part) != part {
			return "", fmt.Errorf("invalid name %q in HFS+ path %q", part, path)
		}
	}
	if flat {
		return name, nil
	}
	folder := parts[:max(0, len(parts)-len(own))]
	return filepath.Join(append(folder, name)...), nil
}

// writeHFSFile puts the file in place once all of its data is written.
func writeHFSFile(root *os.Root, name string, hf *hfsplus.FileRecord) error {
	if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	return atomicfile.PublishRoot(root, name, 0o666, func(out *os.File) error {
		n, err := io.Copy(out, hf.Reader())
		if size := hf.FileInfo.DataFork.LogicalSize; err == nil && uint64(n) != size {
			err = fmt.Errorf("read %d of %d bytes: %w", n, size, io.ErrUnexpectedEOF)
		}
		return err
	})
}
