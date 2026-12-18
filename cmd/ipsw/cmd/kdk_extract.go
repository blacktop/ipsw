package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/pkg"
	"github.com/spf13/cobra"
)

func init() {
	kdk := &cobra.Command{Use: "kdk", Short: "Work with Kernel Debug Kits"}
	kdk.AddCommand(newKDKExtractCmd())
	rootCmd.AddCommand(kdk)
}

type kdkExtractOptions struct {
	list    bool
	pattern string
	output  string
}

func newKDKExtractCmd() *cobra.Command {
	var opts kdkExtractOptions
	cmd := &cobra.Command{
		Use:           "extract <KDK.dmg|KDK.pkg>",
		Short:         "List or extract files from a Kernel Debug Kit",
		Args:          cobra.ExactArgs(1),
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.run(args[0], cmd.OutOrStdout())
		},
	}
	flags := cmd.Flags()
	flags.BoolVarP(&opts.list, "list", "l", false, "List package paths without extracting")
	flags.StringVarP(&opts.pattern, "pattern", "p", "", "Select package paths matching a regex")
	flags.StringVarP(&opts.output, "output", "o", ".", "Output directory")
	cmd.MarkFlagDirname("output")
	return cmd
}

func (opts kdkExtractOptions) run(path string, out io.Writer) error {
	reader := pkg.RegisteredReader()
	if reader == nil {
		return errors.New("this build cannot read KDK packages directly. " +
			"Mount the image and use ipsw pkg --pattern REGEX on the .pkg file")
	}
	pattern, err := regexp.Compile(opts.pattern)
	if err != nil {
		return fmt.Errorf("invalid --pattern %q: %w", opts.pattern, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected a KDK image or package file at %q", path)
	}
	src := pkg.Source{Reader: f, Size: info.Size()}
	if opts.list {
		err := reader.List(src, func(name string) error {
			if !pattern.MatchString(name) {
				return nil
			}
			_, err := fmt.Fprintln(out, name)
			return err
		})
		if err != nil {
			return fmt.Errorf("list %q: %w", path, err)
		}
		return nil
	}
	return opts.extract(reader, src, path, pattern)
}

func (opts kdkExtractOptions) extract(reader pkg.Reader, src pkg.Source, path string,
	pattern *regexp.Regexp) error {
	var selected []string
	err := reader.Extract(src, opts.output, func(name string) bool {
		if !pattern.MatchString(name) {
			return false
		}
		selected = append(selected, name)
		return true
	})
	if err != nil {
		return fmt.Errorf("extract %q to %q: %w", path, opts.output, err)
	}
	for _, name := range selected {
		utils.Indent(log.Info, 2)("Created " + filepath.Join(opts.output, name))
	}
	return nil
}
