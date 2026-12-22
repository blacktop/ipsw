/*
Copyright © 2018-2026 blacktop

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
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/MakeNowJust/heredoc/v2"
	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/commands/extract"
	"github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	rootCmd.AddCommand(extractCmd)

	extractCmd.Flags().BoolP("remote", "r", false, "Extract from URL")
	extractCmd.Flags().String("proxy", "", "HTTP/HTTPS proxy")
	extractCmd.Flags().Bool("insecure", false, "do not verify ssl certs")
	extractCmd.Flags().BoolP("lookup", "l", false, "Lookup decryption keys on theapplewiki.com")
	extractCmd.Flags().BoolP("kernel", "k", false, "Extract kernelcache")
	extractCmd.Flags().BoolP("dyld", "d", false, "Extract dyld_shared_cache")
	extractCmd.Flags().Bool("dtree", false, "Extract DeviceTree")
	extractCmd.Flags().String("dmg", "", fmt.Sprintf("Extract DMG file (%s)", strings.Join(mount.DmgTypes, ", ")))
	extractCmd.Flags().Bool("iboot", false, "Extract iBoot")
	extractCmd.Flags().Bool("sep", false, "Extract sep-firmware")
	extractCmd.Flags().Bool("sptm", false, "Extract SPTM and TXM Firmwares")
	extractCmd.Flags().BoolP("exclave", "x", false, "Extract Exclave Bundle")
	extractCmd.Flags().Bool("kbag", false, "Extract Im4p Keybags")
	extractCmd.Flags().Bool("fcs-key", false, "Extract AEA1 keys for SystemOS DMGs (legacy filesystem fallback)")
	extractCmd.Flags().Bool("sys-ver", false, "Extract SystemVersion")
	extractCmd.Flags().BoolP("files", "f", false, "Extract File System files")
	extractCmd.Flags().String("ranged-dmg", "fs", "Disk image for --ranged: fs, sys, app, exc")
	extractCmd.Flags().Bool("ranged", false,
		"Read remote APFS files by byte range without downloading or mounting the whole DMG. "+
			"Some builds also support HFS+ and HFSX")
	extractCmd.Flags().String("pem-db", "", "AEA pem DB JSON file")
	extractCmd.Flags().StringP("pattern", "p", "", "Extract files that match regex")
	extractCmd.Flags().StringP("output", "o", "", "Folder to extract files to")
	extractCmd.MarkFlagDirname("output")
	extractCmd.Flags().Bool("flat", false, "Do NOT preserve directory structure when extracting")
	extractCmd.Flags().BoolP("json", "j", false, "Output extracted paths as JSON")
	extractCmd.Flags().String("json-format", "legacy", "JSON format: legacy (per component) or artifacts (one versioned report; requires --json)")
	extractCmd.Flags().StringArrayP("dyld-arch", "a", []string{}, "dyld_shared_cache architecture to extract")
	extractCmd.RegisterFlagCompletionFunc("dyld-arch", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return dyld.DscArches, cobra.ShellCompDirectiveDefault
	})
	extractCmd.Flags().Bool("driverkit", false, "Extract DriverKit dyld_shared_cache")
	extractCmd.Flags().String("device", "", "Device to select kernel/DMGs/caches for (product type or DMG board, e.g. Mac18,5)")
	extractCmd.Flags().String("ident", "", "Identity Variant to select specific RestoreRamDisk (e.g. 'Erase', 'Upgrade', 'Recovery')")
	extractCmd.RegisterFlagCompletionFunc("dmg", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"app\tAppOS",
			"sys\tSystemOS",
			"fs\tFileSystem",
			"exc\tExclave",
			"rdisk\tRestoreRamDisk",
			"rosetta\tRosettaOS",
		}, cobra.ShellCompDirectiveDefault
	})

	viper.BindPFlag("extract.proxy", extractCmd.Flags().Lookup("proxy"))
	viper.BindPFlag("extract.insecure", extractCmd.Flags().Lookup("insecure"))
	viper.BindPFlag("extract.remote", extractCmd.Flags().Lookup("remote"))
	viper.BindPFlag("extract.lookup", extractCmd.Flags().Lookup("lookup"))
	viper.BindPFlag("extract.kernel", extractCmd.Flags().Lookup("kernel"))
	viper.BindPFlag("extract.dyld", extractCmd.Flags().Lookup("dyld"))
	viper.BindPFlag("extract.dtree", extractCmd.Flags().Lookup("dtree"))
	viper.BindPFlag("extract.dmg", extractCmd.Flags().Lookup("dmg"))
	viper.BindPFlag("extract.iboot", extractCmd.Flags().Lookup("iboot"))
	viper.BindPFlag("extract.sep", extractCmd.Flags().Lookup("sep"))
	viper.BindPFlag("extract.sptm", extractCmd.Flags().Lookup("sptm"))
	viper.BindPFlag("extract.exclave", extractCmd.Flags().Lookup("exclave"))
	viper.BindPFlag("extract.kbag", extractCmd.Flags().Lookup("kbag"))
	viper.BindPFlag("extract.fcs-key", extractCmd.Flags().Lookup("fcs-key"))
	viper.BindPFlag("extract.sys-ver", extractCmd.Flags().Lookup("sys-ver"))
	viper.BindPFlag("extract.files", extractCmd.Flags().Lookup("files"))
	viper.BindPFlag("extract.ranged-dmg", extractCmd.Flags().Lookup("ranged-dmg"))
	viper.BindPFlag("extract.ranged", extractCmd.Flags().Lookup("ranged"))
	viper.BindPFlag("extract.pem-db", extractCmd.Flags().Lookup("pem-db"))
	viper.BindPFlag("extract.pattern", extractCmd.Flags().Lookup("pattern"))
	viper.BindPFlag("extract.output", extractCmd.Flags().Lookup("output"))
	viper.BindPFlag("extract.flat", extractCmd.Flags().Lookup("flat"))
	viper.BindPFlag("extract.json", extractCmd.Flags().Lookup("json"))
	viper.BindPFlag("extract.json-format", extractCmd.Flags().Lookup("json-format"))
	viper.BindPFlag("extract.dyld-arch", extractCmd.Flags().Lookup("dyld-arch"))
	viper.BindPFlag("extract.driverkit", extractCmd.Flags().Lookup("driverkit"))
	viper.BindPFlag("extract.device", extractCmd.Flags().Lookup("device"))
	viper.BindPFlag("extract.ident", extractCmd.Flags().Lookup("ident"))
}

// extractCmd represents the extract command
var extractCmd = &cobra.Command{
	Use:     "extract <IPSW/OTA | URL>",
	Aliases: []string{"e", "ex"},
	Short:   "Extract kernelcache, dyld_shared_cache or DeviceTree from IPSW/OTA",
	Long: `Extract components from an IPSW or OTA. --json keeps the legacy per-component
output. Add --json-format artifacts for one schema-versioned document containing
an artifacts array (kind, path, and optional devices), optional keybags and
system_version metadata, and a complete flag. An extraction failure retains
completed artifacts, sets complete to false, includes an error, and exits nonzero.`,
	Args:          cobra.MinimumNArgs(1),
	SilenceErrors: true,
	Example: heredoc.Doc(`
		# Extract kernelcache from IPSW
		$ ipsw extract --kernel iPhone15,2_16.5_20F66_Restore.ipsw

		# Extract dyld_shared_cache for specific architecture
		$ ipsw extract --dyld --dyld-arch arm64e iPhone.ipsw

		# Extract all files matching a pattern (from the IPSW zip contents)
		$ ipsw extract --pattern '.*\.ttf$' iOS.ipsw

		# Extract multiple components with custom output directory
		$ ipsw extract --kernel --sep --dyld -o /tmp/extracted iPhone.ipsw

		# Emit one versioned JSON document for all extracted components
		$ ipsw extract --kernel --sep --json --json-format artifacts iPhone.ipsw

		# Extract from remote URL
		$ ipsw extract --kernel --remote https://updates.cdn-apple.com/iPhone.ipsw

		# Extract system version info as JSON
		$ ipsw extract --sys-ver iPhone.ipsw

		# Extract files from filesystem DMG matching pattern
		$ ipsw extract --files --pattern '.*LaunchDaemons.*\.plist$' iPhone.ipsw

		# Extract filesystem files from a remote IPSW with HTTP ranges (no DMG download)
		$ ipsw extract --remote --files --ranged --pattern '^/System/Library/CoreServices/SystemVersion\.plist$' https://updates.cdn-apple.com/iPhone.ipsw

		# Extract DriverKit dyld_shared_cache
		$ ipsw extract --dyld --driverkit macOS.ipsw
	`),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{"ipsw", "zip"}, cobra.ShellCompDirectiveFilterFileExt
	},
	RunE: func(cmd *cobra.Command, args []string) (err error) {

		if Verbose {
			log.SetLevel(log.DebugLevel)
		}

		format := viper.GetString("extract.json-format")
		if format != "legacy" && format != "artifacts" {
			return fmt.Errorf("invalid --json-format %q (must be legacy or artifacts)", format)
		}
		unified := format == "artifacts"
		if unified && !viper.GetBool("extract.json") {
			return fmt.Errorf("--json-format artifacts requires --json")
		}

		// validate args
		if viper.GetBool("extract.ranged") {
			for _, flag := range []string{"kernel", "dyld", "dtree", "iboot", "sep", "sptm", "exclave", "kbag", "fcs-key", "sys-ver", "driverkit", "flat", "lookup"} {
				if viper.GetBool("extract." + flag) {
					return fmt.Errorf("--ranged cannot be combined with --%s", flag)
				}
			}
			if viper.GetString("extract.dmg") != "" {
				return fmt.Errorf("use --ranged-dmg instead of --dmg with --ranged")
			}
			switch viper.GetString("extract.ranged-dmg") {
			case "", "fs", "sys", "app", "exc":
			default:
				return fmt.Errorf("--ranged-dmg must be fs, sys, app or exc")
			}
			if !viper.GetBool("extract.remote") || !viper.GetBool("extract.files") {
				return fmt.Errorf("--ranged requires --remote and --files")
			}
		} else if cmd.Flags().Changed("ranged-dmg") {
			return fmt.Errorf("--ranged-dmg requires --ranged")
		}

		if viper.GetString("extract.device") != "" {
			supported := viper.GetBool("extract.kernel") || viper.GetBool("extract.dyld") ||
				viper.GetString("extract.dmg") != "" || viper.GetBool("extract.files") || viper.GetBool("extract.fcs-key")
			unfiltered := viper.GetBool("extract.dtree") || viper.GetBool("extract.iboot") ||
				viper.GetBool("extract.sep") || viper.GetBool("extract.sptm") || viper.GetBool("extract.kbag") ||
				viper.GetBool("extract.sys-ver") || viper.GetBool("extract.exclave") ||
				(viper.GetString("extract.pattern") != "" && !viper.GetBool("extract.files"))
			if !supported || unfiltered {
				return fmt.Errorf("--device can only be used with --kernel, --dyld, --dmg, --files, or --fcs-key")
			}
		}
		if !viper.GetBool("extract.kernel") && !viper.GetBool("extract.dyld") && viper.GetString("extract.dmg") == "" &&
			!viper.GetBool("extract.dtree") && !viper.GetBool("extract.iboot") && !viper.GetBool("extract.sep") &&
			!viper.GetBool("extract.sptm") && !viper.GetBool("extract.kbag") && !viper.GetBool("extract.sys-ver") &&
			!viper.GetBool("extract.exclave") && len(viper.GetString("extract.pattern")) == 0 && !viper.GetBool("extract.fcs-key") {
			return fmt.Errorf("must specify at least one flag to specify what to extract")
		} else if len(viper.GetStringSlice("extract.dyld-arch")) > 0 && !viper.GetBool("extract.dyld") {
			return fmt.Errorf("--dyld-arch or -a can only be used with --dyld or -d")
		} else if len(viper.GetStringSlice("extract.dyld-arch")) > 0 {
			for _, arch := range viper.GetStringSlice("extract.dyld-arch") {
				if !utils.StrSliceHas(dyld.DscArches, arch) {
					return fmt.Errorf("invalid --dyld-arch: '%s' (must be one of %s)",
						arch,
						strings.Join(dyld.DscArches, ", "))
				}
			}
		} else if viper.GetString("extract.dmg") != "" {
			if !utils.StrSliceHas(mount.DmgTypes, viper.GetString("extract.dmg")) {
				return fmt.Errorf("invalid DMG type '%s' (must one of: %s)", viper.GetString("extract.dmg"), strings.Join(mount.DmgTypes, ", "))
			}
		} else if viper.GetBool("extract.files") && len(viper.GetString("extract.pattern")) == 0 {
			return fmt.Errorf("--pattern or -p must be used with --files or -f")
		} else if viper.GetBool("extract.driverkit") && !viper.GetBool("extract.dyld") {
			return fmt.Errorf("--driverkit can only be used with --dyld or -d")
		} else if viper.GetBool("extract.sys-ver") && viper.GetBool("extract.remote") {
			return fmt.Errorf("--sys-ver can NOT be used with a --remote IPSW/OTA")
		}

		report := extractionReport{SchemaVersion: 1, Artifacts: []extractionArtifact{}}
		if unified {
			defer func() { err = errors.Join(err, writeExtractionReport(cmd.OutOrStdout(), &report, err)) }()
		}
		reportPaths := func(kind string, paths []string) error {
			if unified {
				for _, path := range paths {
					report.Artifacts = append(report.Artifacts, extractionArtifact{Kind: kind, Path: path})
				}
			} else if viper.GetBool("extract.json") {
				dat, err := json.Marshal(paths)
				if err != nil {
					return fmt.Errorf("failed to marshal output paths as JSON: %s", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(dat))
			} else {
				for _, path := range paths {
					utils.Indent(log.Info, 2)("Created " + path)
				}
			}
			return nil
		}

		config := &extract.Config{
			Ranged:       viper.GetBool("extract.ranged"),
			RangedDMG:    viper.GetString("extract.ranged-dmg"),
			IPSW:         "",
			URL:          "",
			Pattern:      viper.GetString("extract.pattern"),
			Arches:       viper.GetStringSlice("extract.dyld-arch"),
			DriverKit:    viper.GetBool("extract.driverkit"),
			KernelDevice: viper.GetString("extract.device"),
			Proxy:        viper.GetString("extract.proxy"),
			Insecure:     viper.GetBool("extract.insecure"),
			DMGs:         false,
			DmgType:      viper.GetString("extract.dmg"),
			PemDB:        viper.GetString("extract.pem-db"),
			Flatten:      viper.GetBool("extract.flat"),
			Progress:     true,
			Output:       viper.GetString("extract.output"),
			JSON:         viper.GetBool("extract.json"),
			Lookup:       viper.GetBool("extract.lookup"),
			Ident:        viper.GetString("extract.ident"),
			Context:      cmd.Context(),
		}

		if viper.GetBool("extract.remote") {
			config.URL = args[0]
		} else {
			config.IPSW = args[0]
		}
		defer config.Close()

		if typ, err := extract.FirmwareType(config); err == nil {
			if typ == "OTA" {
				log.Warn("Extracting from OTA may not work (you should try the `ipsw ota extract` command)")
			}
		} else {
			return err
		}

		if viper.GetBool("extract.kernel") {
			log.Info("Extracting kernelcache")
			out, err := extract.Kernelcache(config)
			if err != nil && len(out) == 0 {
				return fmt.Errorf("failed to extract kernelcache: %v", err)
			}
			if unified {
				for path, devices := range out {
					report.Artifacts = append(report.Artifacts, extractionArtifact{Kind: "kernel", Path: path, Devices: devices})
				}
			} else if viper.GetBool("extract.json") {
				dat, err := json.Marshal(out)
				if err != nil {
					return fmt.Errorf("failed to marshal output paths as JSON: %s", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(dat))
			} else {
				for fn := range out {
					utils.Indent(log.Info, 2)("Created " + fn)
				}
			}
			if err != nil {
				return fmt.Errorf("failed to extract kernelcache: %v", err)
			}
		}

		if viper.GetBool("extract.dyld") {
			log.Info("Extracting dyld_shared_cache")
			out, err := extract.DSC(config)
			if err != nil && len(out) == 0 {
				return err
			}
			if err := reportPaths("dyld", out); err != nil {
				return err
			}
			if err != nil {
				return err
			}
		}

		if viper.GetString("extract.dmg") != "" {
			log.Info("Extracting DMG")
			out, err := extract.DMG(config)
			if err != nil {
				return err
			}
			if err := reportPaths("dmg", out); err != nil {
				return err
			}
		}

		if viper.GetBool("extract.dtree") {
			log.Info("Extracting DeviceTree")
			config.Pattern = `.*DeviceTree.*(img3|im4p)$`
			out, err := extract.Search(config)
			if err != nil {
				return err
			}
			if err := reportPaths("dtree", out); err != nil {
				return err
			}
		}

		if viper.GetBool("extract.iboot") {
			log.Info("Extracting iBoot")
			config.Pattern = `.*iBoot.*im4p$`
			out, err := extract.Search(config)
			if err != nil {
				return err
			}
			if err := reportPaths("iboot", out); err != nil {
				return err
			}
		}

		if viper.GetBool("extract.sep") {
			log.Info("Extracting sep-firmware")
			config.Pattern = `.*sep-firmware.*im4p$`
			out, err := extract.Search(config)
			if err != nil {
				return err
			}
			if err := reportPaths("sep", out); err != nil {
				return err
			}
		}

		if viper.GetBool("extract.sptm") {
			log.Info("Extracting SPTM firmware")
			out, err := extract.SPTM(config)
			if err != nil && len(out) == 0 {
				return err
			}
			if err := reportPaths("sptm", out); err != nil {
				return err
			}
			if err != nil {
				return err
			}
		}

		if viper.GetBool("extract.exclave") {
			log.Info("Extracting Exclave Bundle")
			out, err := extract.Exclave(config)
			if err != nil && len(out) == 0 {
				return err
			}
			if err := reportPaths("exclave", out); err != nil {
				return err
			}
			if err != nil {
				return err
			}
		}

		if viper.GetBool("extract.kbag") {
			log.Info("Extracting im4p key bags")
			config.Pattern = viper.GetString("extract.pattern")
			out, err := extract.Keybags(config)
			if err != nil {
				return err
			}
			if unified {
				report.Keybags = json.RawMessage(out)
			} else if viper.GetBool("extract.json") {
				fmt.Fprintln(cmd.OutOrStdout(), out)
			} else {
				if len(out) > 0 {
					utils.Indent(log.Info, 2)("Created " + out)
				}
			}
		}

		if viper.GetBool("extract.fcs-key") {
			log.Info("Extracting AEA1 DMG fcs-keys")
			out, err := extract.FcsKeys(config)
			if err != nil {
				return err
			}
			if unified {
				for _, path := range out {
					report.Artifacts = append(report.Artifacts, extractionArtifact{Kind: "fcs-key", Path: path})
				}
			} else if viper.GetBool("extract.json") {
				if err := json.NewEncoder(cmd.OutOrStdout()).Encode(out); err != nil {
					return err
				}
			} else {
				for _, f := range out {
					utils.Indent(log.Info, 2)("Created " + f)
				}
			}
		}

		if viper.GetBool("extract.sys-ver") {
			log.Info("Extracting SystemVersion")
			out, err := extract.SystemVersion(config)
			if err != nil {
				return err
			}
			if unified {
				report.SystemVersion = out
			} else {
				dat, err := json.MarshalIndent(out, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(dat))
			}
		}

		if len(viper.GetString("extract.pattern")) > 0 {
			log.Infof("Extracting files matching pattern %#v", viper.GetString("extract.pattern"))
			config.Pattern = viper.GetString("extract.pattern")
			config.DMGs = viper.GetBool("extract.files")
			out, err := extract.Search(config)
			if err != nil && len(out) == 0 {
				return err
			}
			if err := reportPaths("pattern", out); err != nil {
				return err
			}
			if err != nil {
				return err
			}
		}

		return nil
	},
}

// extractionReport is the opt-in, single-document --json-format artifacts output.
// Completed artifacts remain available when a later component fails.
type extractionReport struct {
	SchemaVersion int                  `json:"schema_version"`
	Complete      bool                 `json:"complete"`
	Artifacts     []extractionArtifact `json:"artifacts"`
	Keybags       json.RawMessage      `json:"keybags,omitempty"`
	SystemVersion any                  `json:"system_version,omitempty"`
	Error         string               `json:"error,omitempty"`
}

type extractionArtifact struct {
	Kind    string   `json:"kind"`
	Path    string   `json:"path"`
	Devices []string `json:"devices,omitempty"`
}

func writeExtractionReport(w io.Writer, report *extractionReport, extractErr error) error {
	report.Complete = extractErr == nil
	if extractErr != nil {
		report.Error = extractErr.Error()
	}
	for i := range report.Artifacts {
		slices.Sort(report.Artifacts[i].Devices)
	}
	slices.SortFunc(report.Artifacts, func(a, b extractionArtifact) int {
		if order := cmp.Compare(a.Kind, b.Kind); order != 0 {
			return order
		}
		return cmp.Compare(a.Path, b.Path)
	})
	return json.NewEncoder(w).Encode(report)
}
