//go:build darwin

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
package idev

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	ImgCmd.AddCommand(ddiCmd)

	ddiCmd.Flags().BoolP("info", "i", false, "Show DDI info")
	ddiCmd.Flags().BoolP("xcode", "x", false, "Update DDI from Xcode")
	ddiCmd.Flags().StringP("source", "s", "", "Update DDI from source directory")
	ddiCmd.Flags().BoolP("clean", "c", false, "Clean DDI")
	ddiCmd.Flags().BoolP("backup", "b", false, "Backup DDI")
	ddiCmd.Flags().StringP("output", "o", "", "Output directory")
	ddiCmd.MarkFlagDirname("output")
	viper.BindPFlag("idev.img.ddi.info", ddiCmd.Flags().Lookup("info"))
	viper.BindPFlag("idev.img.ddi.xcode", ddiCmd.Flags().Lookup("xcode"))
	viper.BindPFlag("idev.img.ddi.source", ddiCmd.Flags().Lookup("source"))
	viper.BindPFlag("idev.img.ddi.clean", ddiCmd.Flags().Lookup("clean"))
	viper.BindPFlag("idev.img.ddi.backup", ddiCmd.Flags().Lookup("backup"))
	viper.BindPFlag("idev.img.ddi.output", ddiCmd.Flags().Lookup("output"))
}

// ddiCmd represents the ddi command
var ddiCmd = &cobra.Command{
	Use:           "ddi",
	Short:         "DDI commands",
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		if !viper.GetBool("idev.img.ddi.info") &&
			!viper.GetBool("idev.img.ddi.xcode") &&
			viper.GetString("idev.img.ddi.source") == "" &&
			!viper.GetBool("idev.img.ddi.clean") &&
			!viper.GetBool("idev.img.ddi.backup") {
			return fmt.Errorf("no subcommand provided, must provide one of: --info, --xcode, --source, --clean, --backup")
		}
		if (viper.GetString("idev.img.ddi.source") != "" || viper.GetBool("idev.img.ddi.clean")) && viper.GetBool("idev.img.ddi.backup") {
			return fmt.Errorf("cannot specify both --backup AND [--source or --clean]")
		}

		if viper.GetBool("idev.img.ddi.info") {
			ddi, err := utils.PreferredDDI()
			if err != nil {
				return fmt.Errorf("failed to get preferred DDI: %v", err)
			}
			if ddi.Empty() {
				log.Warn("no DDIs found")
			}
			for _, platform := range ddi.Result.Platforms.IOS {
				fmt.Println(platform.String())
			}
			for _, platform := range ddi.Result.Platforms.MacOS {
				fmt.Println(platform.String())
			}
			for _, platform := range ddi.Result.Platforms.TvOS {
				fmt.Println(platform.String())
			}
			for _, platform := range ddi.Result.Platforms.WatchOS {
				fmt.Println(platform.String())
			}
			for _, platform := range ddi.Result.Platforms.XrOS {
				fmt.Println(platform.String())
			}
		} else if viper.GetBool("idev.img.ddi.xcode") {
			out, err := utils.UpdateDDIsFromXCode()
			if err != nil {
				return fmt.Errorf("failed to update DDIs from Xcode: %v", err)
			}
			fmt.Println(out)
		} else if viper.GetString("idev.img.ddi.source") != "" {
			if isZip, _ := magic.IsZip(viper.GetString("idev.img.ddi.source")); isZip {
				tmpdir, err := os.MkdirTemp("", "ddi-")
				if err != nil {
					return fmt.Errorf("failed to create temporary directory: %v", err)
				}
				defer os.RemoveAll(tmpdir)

				log.Infof("Extracting %s to %s", viper.GetString("idev.img.ddi.source"), tmpdir)
				if err := extractDDIZip(viper.GetString("idev.img.ddi.source"), tmpdir); err != nil {
					return err
				}
				// Update source to use the extracted path
				viper.Set("idev.img.ddi.source", tmpdir)
			}
			out, err := utils.UpdateDDIs(viper.GetString("idev.img.ddi.source"))
			if err != nil {
				return fmt.Errorf("failed to update DDIs from source directory: %v", err)
			}
			fmt.Println(out)
		} else if viper.GetBool("idev.img.ddi.clean") {
			out, err := utils.CleanDDIs()
			if err != nil {
				return fmt.Errorf("failed to clean DDIs: %v", err)
			}
			fmt.Println(out)
		}

		if viper.GetBool("idev.img.ddi.backup") {
			out, err := utils.BackupDDIs(viper.GetString("idev.img.ddi.output"))
			if err != nil {
				return fmt.Errorf("failed to backup DDIs: %v", err)
			}
			log.Infof("DDI backup created at: %s", out)
		}

		return nil
	},
}

func extractDDIZip(src, dest string) (err error) {
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return fmt.Errorf("failed to resolve destination directory: %w", err)
	}
	zipReader, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("failed to open zip file: %w", err)
	}
	defer func() { err = errors.Join(err, zipReader.Close()) }()

	root, err := os.OpenRoot(absDest)
	if err != nil {
		return fmt.Errorf("failed to open destination directory: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	for _, file := range zipReader.File {
		if err := extractDDIZipEntry(root, absDest, file); err != nil {
			return err
		}
	}
	return nil
}

func ddiZipRelPath(absDest, name string) (string, error) {
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("zip entry %q must be relative", name)
	}
	target, err := utils.SanitizeArchivePath(absDest, name)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absDest, target)
	if err != nil {
		return "", fmt.Errorf("failed to resolve zip entry %q: %w", name, err)
	}
	return rel, nil
}

func extractDDIZipEntry(root *os.Root, absDest string, file *zip.File) error {
	rel, err := ddiZipRelPath(absDest, file.Name)
	if err != nil {
		return err
	}
	if file.FileInfo().IsDir() {
		if rel == "." {
			return nil
		}
		if err := root.MkdirAll(rel, 0o755); err != nil {
			return fmt.Errorf("failed to create directory: %w", err)
		}
		return nil
	}
	if rel == "." {
		return fmt.Errorf("zip entry %q resolves to destination root", file.Name)
	}
	if !file.Mode().IsRegular() {
		return fmt.Errorf("unsupported zip entry %q (%s)", file.Name, file.Mode().Type())
	}
	return copyDDIZipFile(root, rel, file)
}

func copyDDIZipFile(root *os.Root, rel string, file *zip.File) error {
	if parent := filepath.Dir(rel); parent != "." {
		if err := root.MkdirAll(parent, 0o755); err != nil {
			return fmt.Errorf("failed to create parent directory: %w", err)
		}
	}
	srcFile, err := file.Open()
	if err != nil {
		return fmt.Errorf("failed to open file in zip: %w", err)
	}
	dstFile, err := root.Create(rel)
	if err != nil {
		_ = srcFile.Close()
		return fmt.Errorf("failed to create destination file: %w", err)
	}
	_, copyErr := io.Copy(dstFile, srcFile)
	closeErr := errors.Join(dstFile.Close(), srcFile.Close())
	if copyErr != nil {
		return fmt.Errorf("failed to copy file contents: %w", errors.Join(copyErr, closeErr))
	}
	if closeErr != nil {
		return fmt.Errorf("failed to finalize extracted file: %w", closeErr)
	}
	return nil
}
