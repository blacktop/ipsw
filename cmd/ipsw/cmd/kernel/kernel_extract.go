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
package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/MakeNowJust/heredoc/v2"
	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/fixupchains"
	"github.com/blacktop/go-macho/types"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/internal/magic"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/kernelcache/kdk"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// resolveImports resolves a KEXT's undefined symbols against the parent
// kernelcache's symbol table, returning them as defined symbols suitable
// for injection into the KEXT's own symbol table during export.
func resolveImports(kext *macho.File, kcSymMap map[string]macho.Symbol) []macho.Symbol {
	if kext.Symtab == nil || kcSymMap == nil {
		return nil
	}
	var resolved []macho.Symbol
	for _, sym := range kext.Symtab.Syms {
		if sym.Type.IsUndefinedSym() && sym.Name != "" {
			if kcSym, ok := kcSymMap[sym.Name]; ok {
				resolved = append(resolved, macho.Symbol{
					Name:  sym.Name,
					Type:  types.N_ABS | types.N_EXT,
					Sect:  0,
					Desc:  sym.Desc,
					Value: kcSym.Value,
				})
			}
		}
	}
	return resolved
}

func resolveKext(entries []*macho.FilesetEntry, name string) (*macho.FilesetEntry, error) {
	for _, entry := range entries {
		if strings.EqualFold(entry.EntryID, name) {
			return entry, nil
		}
	}
	var matches []*macho.FilesetEntry
	if name != "" {
		for _, entry := range entries {
			if strings.HasSuffix(strings.ToLower(entry.EntryID), "."+strings.ToLower(name)) {
				matches = append(matches, entry)
			}
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("KEXT %q not found; use a full bundle ID from 'ipsw kernel kexts'", name)
	}
	names := make([]string, len(matches))
	for i, entry := range matches {
		names[i] = entry.EntryID
	}
	slices.Sort(names)
	return nil, fmt.Errorf("multiple KEXTs match %q; supply a full bundle ID:\n\t- %s", name, strings.Join(names, "\n\t- "))
}

func openKext(m *macho.File, entry *macho.FilesetEntry) (*macho.File, error) {
	first, selected := -1, -1
	for i, load := range m.Loads {
		if _, ok := load.(*macho.FilesetEntry); ok && first == -1 {
			first = i
		}
		if load == entry {
			selected = i
		}
	}
	if selected == -1 {
		return nil, fmt.Errorf("KEXT %q is not in this kernelcache", entry.EntryID)
	}
	// The pinned go-macho opener returns the first suffix match. This command
	// owns m; put the selected entry first while opening it, then restore order.
	m.Loads[first], m.Loads[selected] = m.Loads[selected], m.Loads[first]
	defer func() { m.Loads[first], m.Loads[selected] = m.Loads[selected], m.Loads[first] }()
	return m.GetFileSetFileByName(entry.EntryID)
}

func init() {
	KernelcacheCmd.AddCommand(kerExtractCmd)

	kerExtractCmd.Flags().BoolP("all", "a", false, "Extract all KEXTs")
	kerExtractCmd.Flags().Bool("force", false, "Overwrite existing extracted KEXT(s)")
	kerExtractCmd.Flags().Bool("imports", false, "Resolve imported symbol names from kernelcache")
	kerExtractCmd.Flags().StringP("output", "o", "", "Directory to extract KEXTs to")
	kerExtractCmd.MarkFlagDirname("output")
	kerExtractCmd.Flags().StringP("arch", "e", "", "Which architecture to use for fat/universal MachO")
	kerExtractCmd.Flags().Bool("kdk", false, "Recreate a KDK: the kernel and all KEXTs as standalone Mach-Os that kmutil can link, with their Info.plists")
	kerExtractCmd.Flags().String("symbols", "", "With --kdk: symbol map of the kernelcache ('ipsw kernel symbolicate --json') used to name the links of a stripped kernelcache")
	kerExtractCmd.MarkFlagFilename("symbols")

	viper.BindPFlag("kernel.extract.all", kerExtractCmd.Flags().Lookup("all"))
	viper.BindPFlag("kernel.extract.force", kerExtractCmd.Flags().Lookup("force"))
	viper.BindPFlag("kernel.extract.imports", kerExtractCmd.Flags().Lookup("imports"))
	viper.BindPFlag("kernel.extract.output", kerExtractCmd.Flags().Lookup("output"))
	viper.BindPFlag("kernel.extract.arch", kerExtractCmd.Flags().Lookup("arch"))
	viper.BindPFlag("kernel.extract.kdk", kerExtractCmd.Flags().Lookup("kdk"))
	viper.BindPFlag("kernel.extract.symbols", kerExtractCmd.Flags().Lookup("symbols"))
}

// kerExtractCmd represents the kerExtract command
var kerExtractCmd = &cobra.Command{
	Use:     "extract <KERNELCACHE> <KEXT>",
	Aliases: []string{"e"},
	Short:   "Extract KEXT(s) from kernelcache",
	Example: heredoc.Doc(`
		# Extract a single KEXT
		❯ ipsw kernel extract kernelcache.release.iPhone18,1 com.apple.iokit.IOSurface
		# Extract all KEXTs and resolve their imported symbols
		❯ ipsw kernel extract --all --imports kernelcache.release.iPhone18,1
		# Recreate a KDK whose KEXTs kmutil can link into a new kernelcache
		❯ ipsw kernel extract --kdk kernelcache.release.iPhone18,1 -o /tmp/kdk
		# Same for a stripped kernelcache, naming its links from a symbol map
		❯ ipsw kernel extract --kdk --symbols kernelcache.release.iPhone18,1.symbols.json kernelcache.release.iPhone18,1`),
	Args:          cobra.MinimumNArgs(1),
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		dumpAll := viper.GetBool("kernel.extract.all")
		forceExtract := viper.GetBool("kernel.extract.force")
		addImports := viper.GetBool("kernel.extract.imports")
		extractPath := viper.GetString("kernel.extract.output")
		selectedArch := viper.GetString("kernel.extract.arch")
		makeKDK := viper.GetBool("kernel.extract.kdk")
		symbolsPath := viper.GetString("kernel.extract.symbols")

		if len(args) == 1 && !dumpAll && !makeKDK {
			return fmt.Errorf("you must specify a KEXT to extract OR use the --all or --kdk flag")
		}
		if symbolsPath != "" && !makeKDK {
			return fmt.Errorf("--symbols requires --kdk")
		}

		kernPath := filepath.Clean(args[0])

		if ok, err := magic.IsMachoOrImg4(kernPath); !ok {
			return fmt.Errorf("invalid file format: %v", err)
		}

		folder := filepath.Dir(kernPath)
		if len(extractPath) > 0 {
			folder = extractPath
		}

		m, err := mcmd.OpenMachO(kernPath, selectedArch)
		if err != nil {
			return fmt.Errorf("failed to open kernelcache: %v", err)
		}
		defer m.Close()

		if m.File.FileTOC.FileHeader.Type != types.MH_FILESET {
			return fmt.Errorf("kernelcache type is not MH_FILESET (KEXT extraction not supported yet)")
		}
		if makeKDK {
			symbols, err := kdk.LoadSymbolMap(symbolsPath)
			if err != nil {
				return err
			}
			return kdk.Extract(m.File, kdk.Config{Output: folder, Force: forceExtract, Symbols: symbols})
		}

		var selected *macho.FilesetEntry
		if !dumpAll {
			selected, err = resolveKext(m.File.FileSets(), args[1])
			if err != nil {
				return err
			}
		}

		var dcf *fixupchains.DyldChainedFixups
		if m.File.HasDyldChainedFixups() {
			dcf, err = m.File.DyldChainedFixups()
			if err != nil {
				return fmt.Errorf("failed to parse fixups from in memory MachO: %v", err)
			}
		}

		baseAddress := m.File.GetBaseAddress()

		// build a name→symbol map of all defined symbols across all fileset
		// entries for resolving imported symbols in extracted KEXTs
		var kcSymMap map[string]macho.Symbol
		if addImports {
			kcSymMap = make(map[string]macho.Symbol)
			log.Info("Building kernelcache symbol map...")
			for _, fse := range m.File.FileSets() {
				mfse, err := openKext(m.File, fse)
				if err != nil {
					continue
				}
				if mfse.Symtab != nil {
					for _, sym := range mfse.Symtab.Syms {
						if sym.Type.IsExternalSym() && !sym.Type.IsUndefinedSym() && sym.Value != 0 {
							kcSymMap[sym.Name] = sym
						}
					}
				}
			}
			log.Infof("Built kernelcache symbol map (%d defined symbols)", len(kcSymMap))
		}

		if dumpAll {
			log.Info("Extracting all KEXTs...")
			for _, fse := range m.File.FileSets() {
				fname := filepath.Join(folder, fse.EntryID)
				if _, err := os.Stat(fname); err == nil && !forceExtract {
					utils.Indent(log.Warn, 2)(fmt.Sprintf("KEXT already exists: %s (use --force to overwrite)", fname))
					continue
				} else if err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("failed to stat %s: %w", fname, err)
				}
				mfse, err := openKext(m.File, fse)
				if err != nil {
					return fmt.Errorf("failed to parse KEXT %s: %v", fse.EntryID, err)
				}
				syms := resolveImports(mfse, kcSymMap)
				if err := mfse.Export(fname, dcf, baseAddress, syms); err != nil {
					return fmt.Errorf("failed to export KEXT %s: %v", fse.EntryID, err)
				}
				utils.Indent(log.Info, 2)(fmt.Sprintf("Created %s", fname))
			}
		} else {
			fname, err := utils.SanitizeArchivePath(folder, selected.EntryID)
			if err != nil {
				return fmt.Errorf("invalid KEXT output path: %w", err)
			}
			if _, err := os.Stat(fname); err == nil && !forceExtract {
				log.Warnf("KEXT already exists: %s (use --force to overwrite)", fname)
				return nil
			} else if err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("failed to stat %s: %w", fname, err)
			}
			mfse, err := openKext(m.File, selected)
			if err != nil {
				return fmt.Errorf("failed to parse KEXT %s: %v", selected.EntryID, err)
			}
			syms := resolveImports(mfse, kcSymMap)
			if err := mfse.Export(fname, dcf, baseAddress, syms); err != nil {
				return fmt.Errorf("failed to export KEXT %s: %v", selected.EntryID, err)
			}
			log.Infof("Created %s", fname)
		}

		return nil
	},
}
