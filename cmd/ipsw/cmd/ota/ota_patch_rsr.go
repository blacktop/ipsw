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
package ota

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/atomicfile"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/info"
	otapkg "github.com/blacktop/ipsw/pkg/ota"
	"github.com/blacktop/ipsw/pkg/ota/ridiff"
	semver "github.com/hashicorp/go-version"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var rsrAppCryptexRE = regexp.MustCompile(`cryptex-app$`)

func validateOTAPatchRSRArgs(cmd *cobra.Command, args []string, cryptex, input, output string, dyldArches []string) error {
	if cryptex != "" {
		if len(args) > 0 {
			return fmt.Errorf("cannot use OTA path argument with cryptex mode")
		}
		if input != "" {
			return fmt.Errorf("--input cannot be used with --cryptex")
		}
		if output != "" {
			return fmt.Errorf("--output cannot be used with --cryptex")
		}
		if len(dyldArches) > 0 {
			return fmt.Errorf("--dyld-arch cannot be used with --cryptex")
		}
		return nil
	}

	return cobra.ExactArgs(1)(nil, args)
}

func rsrSystemCryptexRE(dyldArches []string) *regexp.Regexp {
	if len(dyldArches) == 0 {
		// arm64_32 must be here: `arm64e?` cannot match it, so an unfiltered RSR
		// patch would skip a watchOS system cryptex it was asked to handle.
		return regexp.MustCompile(`cryptex-system-(arm64(_32|e(\.x[0-9]+)?)?|x86_64h?)$`)
	}

	patterns := make([]string, 0, len(dyldArches))
	for _, arch := range dyldArches {
		name := strings.TrimPrefix(otapkg.SystemCryptexBasename(arch), "cryptex-system-")
		patterns = append(patterns, regexp.QuoteMeta(name))
	}

	return regexp.MustCompile(fmt.Sprintf(`cryptex-system-(%s)$`, strings.Join(patterns, "|")))
}

// rsrCryptexType returns ("app", "") for app cryptexes, ("system", arch) for
// system cryptexes (where arch is e.g. "arm64e", "arm64e_x1" or "x86_64h"), or
// ("", "").
func rsrCryptexType(name string, systemCryptexRE *regexp.Regexp) (string, string) {
	base := filepath.Base(name)

	if rsrAppCryptexRE.MatchString(base) {
		return "app", ""
	}
	if m := systemCryptexRE.FindStringSubmatch(base); m != nil {
		return "system", otapkg.SystemCryptexArch("cryptex-system-" + m[1])
	}
	return "", ""
}

func rsrInputDMG(inFolder, subdir string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(inFolder, subdir, "*.dmg"))
	if err != nil {
		return "", fmt.Errorf("failed to find %s dmg in input folder: %w", subdir, err)
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("failed to find %s dmg (expected 1) in input folder %s", subdir, inFolder)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("found too many %s DMGs (expected 1) in input folder %s", subdir, inFolder)
	}

	return matches[0], nil
}

// checkRSRManifestPath returns an error unless dmg names a file below the folder
// it is joined to.
func checkRSRManifestPath(dmg string) error {
	if !filepath.IsLocal(dmg) || filepath.Clean(dmg) == "." || strings.ContainsRune(dmg, 0) {
		return fmt.Errorf("manifest path %q is not inside the output folder", dmg)
	}
	return nil
}

// publishRSRImage has patch build the image the OTA manifest names dmg in a
// private temp folder, publishes it below outFolder/subdir and returns its path.
// patch gets that path, for messages, and the temp path to write. It is an error
// for dmg to leave that folder, for a symlink on the way to leave outFolder, or
// for the image itself to already be a symlink.
func publishRSRImage(
	outFolder, subdir, dmg string, patch func(out, tmpOut string) error,
) (string, error) {
	if err := checkRSRManifestPath(dmg); err != nil {
		return "", err
	}
	root, err := utils.OpenFolder(outFolder, 0o750)
	if err != nil {
		return "", fmt.Errorf("failed to open output folder: %w", err)
	}
	defer root.Close()

	name := filepath.Join(subdir, dmg)
	out := filepath.Join(outFolder, name)
	if err := prepareRSROutput(root, name, out); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "rsr-patch-*")
	if err != nil {
		return "", fmt.Errorf("failed to create temp dir for %s: %w", out, err)
	}
	defer func() {
		if err := os.RemoveAll(tmp); err != nil {
			log.Warnf("failed to remove temp dir %s: %v", tmp, err)
		}
	}()
	tmpOut := filepath.Join(tmp, filepath.Base(name))
	if err := patch(out, tmpOut); err != nil {
		return "", err
	}
	if err := atomicfile.PublishRoot(root, name, 0o644, copyFrom(tmpOut)); err != nil {
		return "", fmt.Errorf("failed to publish %s: %w", out, err)
	}
	return out, nil
}

// prepareRSROutput creates the parent folder of name below root and refuses a
// symlink or folder already at name. out is the path of name for messages.
func prepareRSROutput(root *os.Root, name, out string) error {
	if err := root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return fmt.Errorf("failed to create output folder for %s: %w", name, err)
	}
	switch fi, err := root.Lstat(name); {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("failed to check output %s: %w", out, err)
	case err == nil && fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("output %s is a symlink; remove it and retry", out)
	case err == nil && fi.IsDir():
		return fmt.Errorf("output %s is a folder; remove it and retry", out)
	}
	return nil
}

// copyFrom returns a writer of the contents of the file at src.
func copyFrom(src string) func(*os.File) error {
	return func(dst *os.File) error {
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }() // read only
		_, err = io.Copy(dst, f)
		return err
	}
}

// rsrDeltaBase returns the base image the delta cryptex member name patches,
// and a cleanup func for any temp image it created. It reuses the base image
// this invocation already wrote; otherwise it patches the base member into a
// temp DMG, against the base's own image under inFolder when one is given. An
// image left in the output folder by an earlier run is never reused, since it
// may have been mounted read-write since.
func rsrDeltaBase(
	o *otapkg.AA, name, inFolder string, patched map[string]string, patchVerbose uint32,
) (string, func(), error) {
	baseName, _ := otapkg.CryptexDeltaBase(filepath.Base(name))
	if out, ok := patched[baseName]; ok {
		return out, func() {}, nil
	}
	basePath := path.Join(path.Dir(name), baseName)
	for _, f := range o.Files() {
		if f.IsDir() || f.Name() != basePath {
			continue
		}
		var baseInput string
		if len(inFolder) > 0 {
			var err error
			baseDir := filepath.Join("SystemOS", otapkg.SystemCryptexArch(baseName))
			baseInput, err = rsrInputDMG(inFolder, baseDir)
			if err != nil {
				return "", nil, fmt.Errorf("failed to find input for base %s of %s: %w",
					baseName, filepath.Base(name), err)
			}
		}
		tmp, err := os.MkdirTemp("", "rsr-delta-base")
		if err != nil {
			return "", nil, fmt.Errorf("failed to create temp dir for %s: %w", baseName, err)
		}
		cleanup := func() {
			if err := os.RemoveAll(tmp); err != nil {
				log.Warnf("failed to remove temp dir %s: %v", tmp, err)
			}
		}
		out := filepath.Join(tmp, baseName+".dmg")
		log.Infof("Patching %s as the base of %s", baseName, filepath.Base(name))
		if err := patchRSRCryptex(o, f.Name(), out, baseInput, patchVerbose); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("failed to patch base %s of %s: %w",
				baseName, filepath.Base(name), err)
		}
		return out, cleanup, nil
	}
	return "", nil, fmt.Errorf("%s is a delta on %s, which the OTA does not contain",
		filepath.Base(name), baseName)
}

func patchRSRCryptex(o *otapkg.AA, name, out, inDMG string, patchVerbose uint32) error {
	pat, err := os.CreateTemp("", filepath.Base(name)+"-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file for %s: %w", filepath.Base(name), err)
	}
	defer os.Remove(pat.Name())

	src, err := o.Open(name, false)
	if err != nil {
		_ = pat.Close()
		return fmt.Errorf("failed to open %s: %w", filepath.Base(name), err)
	}
	defer src.Close()

	if _, err := io.Copy(pat, src); err != nil {
		_ = pat.Close()
		return fmt.Errorf("failed to copy %s to temp file: %w", filepath.Base(name), err)
	}
	if err := pat.Close(); err != nil {
		return fmt.Errorf("failed to close temp file for %s: %w", filepath.Base(name), err)
	}

	if err := ridiff.RawImagePatch(inDMG, pat.Name(), out, patchVerbose); err != nil {
		return fmt.Errorf("failed to patch %s: %w", filepath.Base(name), err)
	}

	return nil
}

func init() {
	otaPatchCmd.AddCommand(otaPatchRsrCmd)
	otaPatchRsrCmd.Flags().String("device", "", "Device product type or board for manifest DMG selection")
	viper.BindPFlag("ota.patch.device", otaPatchRsrCmd.Flags().Lookup("device"))

	otaPatchRsrCmd.Flags().StringP("cryptex", "c", "", "Patch a local cryptex RIDIFF file directly (no OTA argument)")
	otaPatchRsrCmd.Flags().StringP("input", "i", "", "Input folder containing base DMGs to patch against")
	otaPatchRsrCmd.Flags().StringP("output", "o", "", "Output folder for patched DMGs")
	otaPatchRsrCmd.Flags().StringArrayP("dyld-arch", "a", []string{}, "Limit OTA system cryptex patching to these dyld_shared_cache architectures")
	otaPatchRsrCmd.RegisterFlagCompletionFunc("dyld-arch", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return dyld.DscArches, cobra.ShellCompDirectiveDefault
	})
	otaPatchRsrCmd.MarkFlagsMutuallyExclusive("device", "cryptex")
	otaPatchRsrCmd.MarkFlagDirname("input")
	otaPatchRsrCmd.MarkFlagDirname("output")
	viper.BindPFlag("ota.patch.cryptex", otaPatchRsrCmd.Flags().Lookup("cryptex"))
	viper.BindPFlag("ota.patch.input", otaPatchRsrCmd.Flags().Lookup("input"))
	viper.BindPFlag("ota.patch.output", otaPatchRsrCmd.Flags().Lookup("output"))
	viper.BindPFlag("ota.patch.dyld-arch", otaPatchRsrCmd.Flags().Lookup("dyld-arch"))
}

// otaPatchRsrCmd represents the rsr command
var otaPatchRsrCmd = &cobra.Command{
	Use:     "rsr <OTA> | --cryptex <PATCH>",
	Aliases: []string{"r"},
	Short:   "Patch RSR OTAs",
	Args: func(cmd *cobra.Command, args []string) error {
		return validateOTAPatchRSRArgs(
			cmd,
			args,
			viper.GetString("ota.patch.cryptex"),
			viper.GetString("ota.patch.input"),
			viper.GetString("ota.patch.output"),
			viper.GetStringSlice("ota.patch.dyld-arch"),
		)
	},
	SilenceErrors: true,
	RunE:          runOTAPatchRSR,
}

func runOTAPatchRSR(_ *cobra.Command, args []string) error {
	dyldArches := viper.GetStringSlice("ota.patch.dyld-arch")
	for _, arch := range dyldArches {
		if !utils.StrSliceHas(dyld.DscArches, arch) {
			return fmt.Errorf("invalid --dyld-arch: '%s' (must be one of %s)",
				arch, strings.Join(dyld.DscArches, ", "))
		}
	}
	if err := checkRSRHost(); err != nil {
		return err
	}

	if cryptex := viper.GetString("ota.patch.cryptex"); len(cryptex) > 0 {
		log.Infof("Patching cryptex to %s", cryptex+".dmg")
		if err := ridiff.RawImagePatch("", cryptex, cryptex+".dmg", 0); err != nil {
			return fmt.Errorf("failed to patch %s: %w", cryptex, err)
		}
		return nil
	}

	otaPath := filepath.Clean(args[0])
	o, err := otapkg.Open(otaPath, ResolveAEAKeyFromFlags(otaPath))
	if err != nil {
		return fmt.Errorf("failed to open OTA: %w", err)
	}
	defer o.Close()

	return patchRSRCryptexes(o, rsrSystemCryptexRE(dyldArches))
}

// checkRSRHost returns an error when the host is a macOS too old to patch OTAs.
func checkRSRHost() error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	host, err := utils.GetBuildInfo()
	if err != nil {
		return fmt.Errorf("failed to get host build info: %w", err)
	}
	version, err := semver.NewVersion(host.ProductVersion)
	if err != nil {
		return fmt.Errorf("failed to parse host version %q: %w", host.ProductVersion, err)
	}
	if version.Segments()[0] < 13 {
		return fmt.Errorf("patching OTAs on macOS requires macOS 13 or newer (this is %s)", version)
	}
	return nil
}

// rsrPatcher patches the cryptexes of one OTA.
type rsrPatcher struct {
	ota       *otapkg.AA
	info      *info.Info
	inFolder  string
	outFolder string
	// patched maps each system cryptex member basename to the image this
	// invocation wrote for it, so delta cryptexes can reuse their base.
	patched map[string]string
}

func patchRSRCryptexes(o *otapkg.AA, systemCryptexRE *regexp.Regexp) error {
	i, err := o.Info()
	if err != nil {
		return fmt.Errorf("failed to get OTA info: %w", err)
	}
	i, err = i.SelectDevice(viper.GetString("ota.patch.device"))
	if err != nil {
		return err
	}
	infoFolder, err := i.GetFolder()
	if err != nil {
		return fmt.Errorf("failed to get OTA folder: %w", err)
	}

	p := &rsrPatcher{
		ota:       o,
		info:      i,
		inFolder:  viper.GetString("ota.patch.input"),
		outFolder: filepath.Join(viper.GetString("ota.patch.output"), infoFolder),
		patched:   make(map[string]string),
	}
	for _, file := range o.Files() {
		if file.IsDir() {
			continue
		}
		if err := p.patch(file.Name(), systemCryptexRE); err != nil {
			return err
		}
	}
	return nil
}

// patch does nothing when the member name is not a cryptex selected for patching.
func (p *rsrPatcher) patch(name string, systemCryptexRE *regexp.Regexp) error {
	switch ctype, arch := rsrCryptexType(name, systemCryptexRE); ctype {
	case "app":
		return p.patchApp(name)
	case "system":
		return p.patchSystem(name, arch)
	default:
		return nil
	}
}

func (p *rsrPatcher) patchApp(name string) error {
	appDMG, err := p.info.GetAppOsDmg()
	if err != nil {
		return fmt.Errorf("failed to get App DMG: %w", err)
	}

	var inDMG string
	if len(p.inFolder) > 0 {
		inDMG, err = rsrInputDMG(p.inFolder, "AppOS")
		if err != nil {
			return err
		}
	}

	_, err = publishRSRImage(p.outFolder, "AppOS", appDMG, func(out, tmpOut string) error {
		log.Infof("Patching cryptex-app to %s", out)
		return patchRSRCryptex(p.ota, name, tmpOut, inDMG, 0)
	})
	return err
}

func (p *rsrPatcher) patchSystem(name, arch string) error {
	systemDMG, err := p.info.GetSystemOsDmg()
	if err != nil {
		return fmt.Errorf("failed to get system DMG: %w", err)
	}

	// Use arch-specific subdirectory so that arm64e and x86_64h
	// cryptexes don't overwrite each other.
	subdir := filepath.Join("SystemOS", arch)
	base := filepath.Base(name)

	var inDMG string
	if _, ok := otapkg.CryptexDeltaBase(base); ok {
		// A delta always applies to its freshly patched base, never
		// to an --input image of its own.
		var cleanup func()
		inDMG, cleanup, err = rsrDeltaBase(p.ota, name, p.inFolder, p.patched, 0)
		if err != nil {
			return err
		}
		defer cleanup()
	} else if len(p.inFolder) > 0 {
		inDMG, err = rsrInputDMG(p.inFolder, subdir)
		if err != nil {
			return err
		}
	}

	out, err := publishRSRImage(p.outFolder, subdir, systemDMG, func(out, tmpOut string) error {
		log.Infof("Patching %s (%s) to %s", base, arch, out)
		return patchRSRCryptex(p.ota, name, tmpOut, inDMG, 0)
	})
	if err != nil {
		return err
	}
	p.patched[base] = out
	return nil
}
