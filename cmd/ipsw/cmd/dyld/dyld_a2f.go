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
package dyld

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	DyldCmd.AddCommand(AddrToFuncCmd)
	AddrToFuncCmd.Flags().Uint64P("slide", "s", 0, "dyld_shared_cache slide to apply")
	AddrToFuncCmd.Flags().StringP("in", "i", "", "Path to file containing list of addresses to lookup")
	AddrToFuncCmd.Flags().StringP("output", "o", "", "Path to output JSON file")
	AddrToFuncCmd.Flags().BoolP("json", "j", false, "Output as JSON")
	AddrToFuncCmd.Flags().StringP("cache", "c", "", "Path to .a2s addr to sym cache file (speeds up analysis)")

	viper.BindPFlag("dyld.a2f.slide", AddrToFuncCmd.Flags().Lookup("slide"))
	viper.BindPFlag("dyld.a2f.in", AddrToFuncCmd.Flags().Lookup("in"))
	viper.BindPFlag("dyld.a2f.output", AddrToFuncCmd.Flags().Lookup("output"))
	viper.BindPFlag("dyld.a2f.json", AddrToFuncCmd.Flags().Lookup("json"))
	viper.BindPFlag("dyld.a2f.cache", AddrToFuncCmd.Flags().Lookup("cache"))
}

// stdinHasData checks if stdin is a pipe with data
func stdinHasData() bool {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) == 0
}

// lookupFunction resolves boundaries before optional symbol enrichment. Naming must
// not require recursive image analysis or make a valid function lookup fail.
func lookupFunction(m *macho.File, addr uint64, nameAt func(uint64) string) (types.Function, error) {
	fn, err := m.GetFunctionForVMAddr(addr)
	if err != nil {
		return types.Function{}, err
	}
	return withName(fn, nameAt), nil
}

// withName replaces the function's name when nameAt knows one for its start.
func withName(fn types.Function, nameAt func(uint64) string) types.Function {
	if name := nameAt(fn.StartAddr); name != "" {
		fn.Name = name
	}
	return fn
}

// functionContaining binary searches funcs, sorted by start address, for addr.
func functionContaining(funcs []types.Function, addr uint64) (types.Function, bool) {
	i, found := slices.BinarySearchFunc(funcs, addr, func(fn types.Function, addr uint64) int {
		return cmp.Compare(fn.StartAddr, addr)
	})
	if !found {
		i--
	}
	if i < 0 || addr >= funcs[i].EndAddr {
		return types.Function{}, false
	}
	return funcs[i], true
}

// sortedFunctions returns the image's functions ordered by start address.
func sortedFunctions(m *macho.File) []types.Function {
	byStart := func(a, b types.Function) int { return cmp.Compare(a.StartAddr, b.StartAddr) }
	funcs := m.GetFunctions()
	if !slices.IsSortedFunc(funcs, byStart) {
		funcs = slices.Clone(funcs)
		slices.SortStableFunc(funcs, byStart)
	}
	return funcs
}

// imageResolver resolves the pointers that fall inside one image.
type imageResolver func(img *dyld.CacheImage, ptrs []uint64) ([]dscFunc, error)

// resolveByImage resolves each image's pointers, visiting images in cache order.
func resolveByImage(
	images []*dyld.CacheImage, ptrs map[*dyld.CacheImage][]uint64, resolve imageResolver,
) ([]dscFunc, error) {
	var fs []dscFunc
	for _, img := range images {
		if len(ptrs[img]) == 0 {
			continue
		}
		found, err := resolve(img, ptrs[img])
		if err != nil {
			return nil, err
		}
		fs = append(fs, found...)
	}
	return fs, nil
}

// functionResolver looks pointers up in an image's functions and releases the image
// before returning.
func functionResolver(f *dyld.File) imageResolver {
	return func(img *dyld.CacheImage, ptrs []uint64) ([]dscFunc, error) {
		m, err := img.GetMacho()
		if err != nil {
			return nil, err
		}
		defer img.Free()
		defer func() {
			if err := m.Close(); err != nil {
				log.WithError(err).Debugf("failed to close %s", filepath.Base(img.Name))
			}
		}()
		primeSymbolNames(img, false)

		funcs := sortedFunctions(m)
		nameAt := func(addr uint64) string { return functionNameAt(f, m, addr) }
		var fs []dscFunc
		for _, ptr := range ptrs {
			fn, ok := functionContaining(funcs, ptr)
			if !ok {
				continue
			}
			fn = withName(fn, nameAt)
			fs = append(fs, dscFunc{
				Addr:  ptr,
				Start: fn.StartAddr,
				End:   fn.EndAddr,
				Size:  fn.EndAddr - fn.StartAddr,
				Name:  fn.Name,
				Image: img.Name,
			})
		}
		return fs, nil
	}
}

// primeSymbolNames loads the cached per-image name sources that functionNameAt
// reads through f.AddressToSymbol: the export trie and symtab (the only source
// for stripped images whose names live in the cache exports), the local
// symbols, and optionally ObjC method names. Every parser memoizes on the
// image's analysis state, so this runs once per image. Failures only degrade
// naming.
func primeSymbolNames(img *dyld.CacheImage, objc bool) {
	if err := img.ParsePublicSymbols(false); err != nil {
		log.WithError(err).Debugf("public symbol names unavailable for %s", filepath.Base(img.Name))
	}
	if err := img.ParseLocalSymbols(false); err != nil {
		log.WithError(err).Debugf("local symbol names unavailable for %s", filepath.Base(img.Name))
	}
	if !objc {
		return
	}
	if err := img.ParseObjC(); err != nil {
		log.WithError(err).Debugf("ObjC method names unavailable for %s", filepath.Base(img.Name))
	}
}

func functionNameAt(f *dyld.File, m *macho.File, addr uint64) string {
	if name, ok := f.AddressToSymbol.Get(addr); ok && name != "<redacted>" {
		return name
	}
	if syms, err := m.FindAddressSymbols(addr); err == nil {
		for _, sym := range syms {
			if sym.Name != "" && sym.Name != "<redacted>" {
				return sym.Name
			}
		}
	}
	return ""
}

// AddrToFuncCmd represents the a2f command
var AddrToFuncCmd = &cobra.Command{
	Use:   "a2f <DSC> [ADDR]",
	Short: "Lookup function containing unslid address",
	Args:  cobra.RangeArgs(1, 2),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) != 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return getDSCs(toComplete), cobra.ShellCompDirectiveDefault
	},
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		slide := viper.GetUint64("dyld.a2f.slide")
		ptrFile := viper.GetString("dyld.a2f.in")
		jsonFile := viper.GetString("dyld.a2f.output")
		asJSON := viper.GetBool("dyld.a2f.json")
		cacheFile := viper.GetString("dyld.a2f.cache")

		dscPath := filepath.Clean(args[0])

		fileInfo, err := os.Lstat(dscPath)
		if err != nil {
			return fmt.Errorf("file %s does not exist", dscPath)
		}

		// Check if file is a symlink
		if fileInfo.Mode()&os.ModeSymlink != 0 {
			symlinkPath, err := os.Readlink(dscPath)
			if err != nil {
				return errors.Wrapf(err, "failed to read symlink %s", dscPath)
			}
			// TODO: this seems like it would break
			linkParent := filepath.Dir(dscPath)
			linkRoot := filepath.Dir(linkParent)

			dscPath = filepath.Join(linkRoot, symlinkPath)
		}

		f, err := dyld.Open(dscPath)
		if err != nil {
			return err
		}
		defer f.Close()

		if len(ptrFile) > 0 || (len(args) < 2 && stdinHasData()) {
			var enc *json.Encoder
			var scanner *bufio.Scanner

			imap := make(map[*dyld.CacheImage][]uint64)

			if len(ptrFile) > 0 {
				pfile, err := os.Open(ptrFile)
				if err != nil {
					return err
				}
				defer pfile.Close()
				scanner = bufio.NewScanner(pfile)
				log.Infof("Parsing functions for pointers in %s", ptrFile)
			} else {
				scanner = bufio.NewScanner(os.Stdin)
				log.Info("Parsing functions for pointers from stdin")
			}
			for scanner.Scan() {
				addr, err := utils.ConvertStrToInt(scanner.Text())
				if err != nil {
					return err
				}

				var unslidAddr uint64 = addr
				if slide > 0 {
					unslidAddr = addr - slide
				}

				image, err := f.GetImageContainingVMAddr(unslidAddr)
				if err != nil {
					return err
				}

				imap[image] = append(imap[image], unslidAddr)
			}

			if err := scanner.Err(); err != nil {
				return err
			}

			if len(jsonFile) > 0 {
				jFile, err := os.Create(jsonFile)
				if err != nil {
					return err
				}
				defer jFile.Close()
				enc = json.NewEncoder(jFile)
			} else {
				enc = json.NewEncoder(os.Stdout)
			}

			if len(cacheFile) == 0 {
				cacheFile = dscPath + ".a2s"
			}
			if err := f.OpenOrCreateA2SCache(cacheFile); err != nil {
				return err
			}

			fs, err := resolveByImage(f.Images, imap, functionResolver(f))
			if err != nil {
				return err
			}

			if err := enc.Encode(fs); err != nil {
				return err
			}
		} else {
			if len(args) < 2 {
				return fmt.Errorf("you must supply an virtual address")
			}
			addr, err := utils.ConvertStrToInt(args[1])
			if err != nil {
				return err
			}

			var unslidAddr uint64 = addr
			if slide > 0 {
				unslidAddr = addr - slide
			}

			image, err := f.GetImageContainingVMAddr(unslidAddr)
			if err != nil {
				return err
			}

			m, err := image.GetMacho()
			if err != nil {
				return err
			}
			defer m.Close()
			primeSymbolNames(image, true)

			if fn, err := lookupFunction(m, unslidAddr, func(addr uint64) string {
				return functionNameAt(f, m, addr)
			}); err == nil {
				if asJSON {
					if err := json.NewEncoder(os.Stdout).Encode(dscFunc{
						Addr:  addr,
						Start: fn.StartAddr,
						End:   fn.EndAddr,
						Size:  fn.EndAddr - fn.StartAddr,
						Name:  fn.Name,
						Image: image.Name,
					}); err != nil {
						return err
					}
				} else {
					if fn.Name != "" {
						if unslidAddr-fn.StartAddr == 0 {
							fmt.Printf("\n%#x: %s (start: %#x, end: %#x)\n", addr, fn.Name, fn.StartAddr, fn.EndAddr)
						} else {
							fmt.Printf("\n%#x: %s + %d (start: %#x, end: %#x)\n", addr, fn.Name, unslidAddr-fn.StartAddr, fn.StartAddr, fn.EndAddr)
						}
						return nil
					}
					fmt.Printf("\n%#x: func_%x (start: %#x, end: %#x)\n", addr, addr, fn.StartAddr, fn.EndAddr)
				}
			} else {
				return fmt.Errorf("failed to resolve function at %#x: %w", unslidAddr, err)
			}
		}

		return nil
	},
}
