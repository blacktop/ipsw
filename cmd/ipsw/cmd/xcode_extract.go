package cmd

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/pkg/aea"
	"github.com/blacktop/ipsw/pkg/ota"
	"github.com/spf13/cobra"
)

func init() {
	xcode := &cobra.Command{Use: "xcode", Short: "Work with Xcode archives"}
	xcode.AddCommand(newXcodeExtractCmd())
	rootCmd.AddCommand(xcode)
}

type xcodeExtractOptions struct {
	list    bool
	pattern string
	output  string
}

func newXcodeExtractCmd() *cobra.Command {
	var opts xcodeExtractOptions
	cmd := &cobra.Command{
		Use:           "extract <Xcode.aea>",
		Short:         "Verify and extract a signed Xcode archive",
		Args:          cobra.ExactArgs(1),
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return opts.run(args[0], cmd.OutOrStdout())
		},
	}
	flags := cmd.Flags()
	flags.BoolVarP(&opts.list, "list", "l", false, "List archive paths without extracting")
	flags.StringVarP(&opts.pattern, "pattern", "p", "", "Select archive paths matching a regex")
	flags.StringVarP(&opts.output, "output", "o", ".", "Output directory")
	cmd.MarkFlagDirname("output")
	return cmd
}

func (opts xcodeExtractOptions) run(path string, out io.Writer) error {
	reader := ota.RegisteredPayloadReader()
	if reader == nil {
		return errors.New("this build cannot read Xcode .aea archives")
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
	in, size, err := signedXcodeArchive(f)
	if err != nil {
		return fmt.Errorf("open %q: %w", path, err)
	}
	if opts.list {
		err = listXcodeArchive(reader, in, size, pattern, out)
	} else {
		err = opts.extract(reader, in, size, pattern)
	}
	if errors.Is(err, ota.ErrInvalidPayload) {
		return fmt.Errorf("%q failed Apple signature or integrity checks. Nothing was written", path)
	}
	if err != nil {
		return fmt.Errorf("read Xcode archive %q: %w", path, err)
	}
	return nil
}

func signedXcodeArchive(f *os.File) (io.Reader, int64, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, errors.New("expected an Xcode .aea file")
	}
	// Replay the checked header so an unsigned archive cannot be substituted after the check.
	var prefix bytes.Buffer
	var hdr aea.Header
	if err := binary.Read(io.TeeReader(f, &prefix), binary.LittleEndian, &hdr); err != nil {
		return nil, 0, fmt.Errorf("read Xcode .aea header: %w", err)
	}
	if string(hdr.Magic[:]) != aea.Magic || hdr.ProfileID() != aea.Signed {
		return nil, 0, errors.New("expected a signed, unencrypted Xcode .aea archive")
	}
	return io.MultiReader(&prefix, f), info.Size(), nil
}

func (opts xcodeExtractOptions) extract(reader ota.PayloadReader, in io.Reader, size int64,
	pattern *regexp.Regexp) error {
	var selected uint64
	err := reader.Extract(in, size, opts.output, func(entry ota.PayloadEntry) bool {
		if !pattern.MatchString(entry.Path) {
			return false
		}
		selected++
		return true
	})
	if err != nil {
		return fmt.Errorf("extract to %q: %w", opts.output, err)
	}
	log.WithField("entries", selected).Infof("Extracted to %s", opts.output)
	return nil
}

func listXcodeArchive(reader ota.PayloadReader, in io.Reader, size int64,
	pattern *regexp.Regexp, out io.Writer) error {
	// A late integrity failure invalidates even the first path.
	tmp, err := os.CreateTemp("", "ipsw-xcode-list-*")
	if err != nil {
		return err
	}
	// SIGPIPE can terminate the final copy without running deferred cleanup.
	if runtime.GOOS == "windows" {
		// CreateTemp opens Windows files without delete sharing.
		defer os.Remove(tmp.Name())
	} else if err := os.Remove(tmp.Name()); err != nil {
		return errors.Join(fmt.Errorf("unlink temporary Xcode listing: %w", err), tmp.Close())
	}
	defer tmp.Close()
	w := bufio.NewWriter(tmp)
	err = reader.List(in, size, func(entry ota.PayloadEntry) error {
		if !pattern.MatchString(entry.Path) {
			return nil
		}
		_, err := fmt.Fprintln(w, entry.Path)
		return err
	})
	if err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = io.Copy(out, tmp)
	return err
}
