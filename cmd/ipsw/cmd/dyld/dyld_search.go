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
package dyld

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"charm.land/bubbles/v2/progress"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// mteResult holds MTE scan results
type mteResult struct {
	Image string
	Addr  uint64
}

// scanWorkerResult holds the result from a worker with its original index
type scanWorkerResult struct {
	index  int
	result *mteResult
}

// mteScanModel is the Bubble Tea model for MTE scanning with progress
type mteScanModel struct {
	progress progress.Model
	results  []mteResult
	current  int
	total    int
	done     bool
	err      error
}

type scanProgressMsg struct {
	current int
	result  *mteResult
}

type scanCompleteMsg struct{}

func (m mteScanModel) Init() tea.Cmd {
	return nil
}

func (m mteScanModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
		if m.done && msg.String() == "q" {
			return m, tea.Quit
		}

	case scanProgressMsg:
		m.current = msg.current
		if msg.result != nil {
			m.results = append(m.results, *msg.result)
		}
		if m.current >= m.total {
			m.done = true
			return m, tea.Quit
		}
		return m, nil

	case scanCompleteMsg:
		m.done = true
		return m, tea.Quit

	case progress.FrameMsg:
		progressModel, cmd := m.progress.Update(msg)
		m.progress = progressModel
		return m, cmd
	}

	return m, nil
}

func (m mteScanModel) View() tea.View {
	if m.err != nil {
		return tea.NewView(fmt.Sprintf("Error: %v\n", m.err))
	}

	var s strings.Builder

	// Add consistent left padding to all content
	contentStyle := lipgloss.NewStyle().PaddingLeft(2)

	// Title
	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("#7D56F4")).
		MarginBottom(1)
	s.WriteString(contentStyle.Render(titleStyle.Render("🔍 Scanning dyld_shared_cache for MTE Instructions")))
	s.WriteString("\n\n")

	// Progress bar
	percent := float64(m.current) / float64(m.total)
	s.WriteString(contentStyle.Render(m.progress.ViewAs(percent)))
	s.WriteString("\n\n")

	// Status text
	statusStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	s.WriteString(contentStyle.Render(statusStyle.Render(fmt.Sprintf("Scanned: %d/%d images • Found: %d MTE-enabled", m.current, m.total, len(m.results)))))
	s.WriteString("\n\n")

	if m.done {
		// Statistics
		statsStyle := lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#F25D94")).
			MarginTop(1).
			MarginBottom(1)
		percentage := float64(len(m.results)) / float64(m.total) * 100
		s.WriteString(contentStyle.Render(statsStyle.Render(fmt.Sprintf("✨ STATISTICS: %d/%d = %.2f%% MTE-enabled", len(m.results), m.total, percentage))))
		s.WriteString("\n\n")

		// Results table - use simple ASCII table
		if len(m.results) > 0 {
			var tableStr strings.Builder
			tableStr.WriteString(fmt.Sprintf("%-60s %s\n", "IMAGE", "ADDRESS"))
			tableStr.WriteString(strings.Repeat("-", 80) + "\n")
			for _, r := range m.results {
				tableStr.WriteString(fmt.Sprintf("%-60s %#x\n", r.Image, r.Addr))
			}
			s.WriteString(contentStyle.Render(tableStr.String()))
			s.WriteString("\n\n")
		} else {
			noResultsStyle := lipgloss.NewStyle().
				Foreground(lipgloss.Color("241")).
				Italic(true)
			s.WriteString(contentStyle.Render(noResultsStyle.Render("No MTE-enabled images found")))
			s.WriteString("\n\n")
		}

		helpStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
		s.WriteString(contentStyle.Render(helpStyle.Render("Press q to quit")))
	}

	return tea.NewView(s.String())
}

// scanImageMTE reports the first MTE instruction of an image, or nil when it has
// none, and frees the image.
func scanImageMTE(image *dyld.CacheImage) (*mteResult, error) {
	defer image.Free()
	m, err := image.GetMacho()
	if err != nil {
		return nil, err
	}
	found, addr := utils.HasMTEInstructions(m)
	if !found {
		return nil, nil
	}
	return &mteResult{Image: filepath.Base(image.Name), Addr: addr}, nil
}

// scanImagesMTE scans the images with the given number of workers and calls
// scanned from them as each image is done.
func scanImagesMTE(
	images []*dyld.CacheImage, workers int, scanned func(scanWorkerResult, error),
) {
	jobs := make(chan int, len(images))
	for idx := range images {
		jobs <- idx
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for idx := range jobs {
				result, err := scanImageMTE(images[idx])
				scanned(scanWorkerResult{index: idx, result: result}, err)
			}
		})
	}
	wg.Wait()
}

// runMTEScan performs MTE scanning with a progress bar and displays results in a table
func runMTEScan(f *dyld.File) error {
	// Check if we have a TTY - if not, use simple output
	_, err := os.OpenFile("/dev/tty", os.O_RDONLY, 0)
	if err == nil && os.Getenv("CI") == "" {
		return runMTEScanTUI(f.Images)
	}
	printMTEScan(f.Images)
	return nil
}

// printMTEScan scans the images and prints the results as plain text.
func printMTEScan(images []*dyld.CacheImage) {
	fmt.Println("🔍 Scanning dyld_shared_cache for MTE Instructions (IRG, STG, ST2G)")
	fmt.Println()

	found := make([]*mteResult, len(images))
	var completed atomic.Int32
	scanImagesMTE(images, runtime.NumCPU(), func(r scanWorkerResult, err error) {
		found[r.index] = r.result
		if count := completed.Add(1); err == nil && count%100 == 0 {
			fmt.Printf("Scanned: %d/%d images\n", count, len(images))
		}
	})
	results := slices.DeleteFunc(found, func(r *mteResult) bool { return r == nil })

	fmt.Println()
	percentage := float64(len(results)) / float64(len(images)) * 100
	fmt.Printf("✨ STATISTICS: %d/%d = %.2f%% MTE-enabled\n\n",
		len(results), len(images), percentage)

	if len(results) == 0 {
		fmt.Println("No MTE-enabled images found")
		return
	}
	fmt.Printf("%-60s %s\n", "IMAGE", "ADDRESS")
	fmt.Println(strings.Repeat("-", 80))
	for _, r := range results {
		fmt.Printf("%-60s %#x\n", r.Image, r.Addr)
	}
}

// runMTEScanTUI scans the images behind a progress bar.
func runMTEScanTUI(images []*dyld.CacheImage) error {
	p := tea.NewProgram(mteScanModel{
		progress: progress.New(
			progress.WithDefaultBlend(),
			progress.WithWidth(60),
		),
		total:   len(images),
		results: []mteResult{},
	})

	go func() {
		// Use fewer workers to leave CPU for UI rendering
		workers := max(1, runtime.NumCPU()/2)
		results := make(chan scanWorkerResult, workers*2)
		go sendMTEProgress(p, results)
		scanImagesMTE(images, workers, func(r scanWorkerResult, _ error) { results <- r })
		close(results)
	}()

	if _, err := p.Run(); err != nil {
		return fmt.Errorf("error running MTE scanner: %w", err)
	}
	return nil
}

// sendMTEProgress passes results on to the UI in image order.
func sendMTEProgress(p *tea.Program, results <-chan scanWorkerResult) {
	pending := make(map[int]*mteResult) // results of images after next
	next := 0
	for r := range results {
		pending[r.index] = r.result
		for result, ok := pending[next]; ok; result, ok = pending[next] {
			delete(pending, next)
			next++
			p.Send(scanProgressMsg{current: next, result: result})
		}
	}
	p.Send(scanCompleteMsg{})
}

func init() {
	DyldCmd.AddCommand(dyldSearchCmd)

	dyldSearchCmd.Flags().StringP("load-command", "l", "", "Search for specific load command regex")
	dyldSearchCmd.Flags().StringP("import", "i", "", "Search for specific import regex")
	dyldSearchCmd.Flags().StringP("section", "x", "", "Search for specific section regex")
	dyldSearchCmd.Flags().StringP("uuid", "u", "", "Search for dylib by UUID")
	dyldSearchCmd.Flags().Bool("mte", false, "Search for dylibs with MTE (Memory Tagging Extension) instructions")
	viper.BindPFlag("dyld.search.load-command", dyldSearchCmd.Flags().Lookup("load-command"))
	viper.BindPFlag("dyld.search.import", dyldSearchCmd.Flags().Lookup("import"))
	viper.BindPFlag("dyld.search.section", dyldSearchCmd.Flags().Lookup("section"))
	viper.BindPFlag("dyld.search.uuid", dyldSearchCmd.Flags().Lookup("uuid"))
	viper.BindPFlag("dyld.search.mte", dyldSearchCmd.Flags().Lookup("mte"))
}

// dyldSearchCmd represents the search command
var dyldSearchCmd = &cobra.Command{
	Use:     "search <DSC>",
	Aliases: []string{"sr"},
	Short:   "Find Dylib files for given search criteria",
	Args:    cobra.ExactArgs(1),
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return getDSCs(toComplete), cobra.ShellCompDirectiveDefault
	},
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		// flags
		loadCmdReStr := viper.GetString("dyld.search.load-command")
		importReStr := viper.GetString("dyld.search.import")
		sectionReStr := viper.GetString("dyld.search.section")
		uuidStr := viper.GetString("dyld.search.uuid")
		searchMTE := viper.GetBool("dyld.search.mte")
		// verify flags
		if loadCmdReStr == "" && importReStr == "" && sectionReStr == "" && uuidStr == "" && !searchMTE {
			return fmt.Errorf("must specify a search criteria via one of the flags")
		}

		dscPath := filepath.Clean(args[0])

		fileInfo, err := os.Lstat(dscPath)
		if err != nil {
			return fmt.Errorf("file %s does not exist", dscPath)
		}

		// Check if file is a symlink
		if fileInfo.Mode()&os.ModeSymlink != 0 {
			symlinkPath, err := os.Readlink(dscPath)
			if err != nil {
				return fmt.Errorf("failed to read symlink %s: %v", dscPath, err)
			}
			// TODO: this seems like it would break
			linkParent := filepath.Dir(dscPath)
			linkRoot := filepath.Dir(linkParent)

			dscPath = filepath.Join(linkRoot, symlinkPath)
		}

		f, err := dyld.Open(dscPath)
		if err != nil {
			return fmt.Errorf("failed to open dyld shared cache %s: %w", dscPath, err)
		}

		// Special handling for MTE search with progress bar and table
		if searchMTE {
			return runMTEScan(f)
		}

		// Standard search for other criteria
		var m *macho.File

		for _, img := range dyld.FreeEach(f.Images) {
			if loadCmdReStr != "" {
				// Need full macho for load commands
				m, err = img.GetMacho()
				if err != nil {
					return err
				}
			} else {
				// use partial macho for speed
				m, err = img.GetPartialMacho()
				if err != nil {
					return err
				}
			}

			if uuidStr != "" {
				if strings.EqualFold(img.UUID.String(), uuidStr) {
					fmt.Printf("%s\t%s=%s\n", colorImage(filepath.Base(img.Name)), colorField("uuid"), img.UUID)
				}
			}
			if loadCmdReStr != "" {
				re, err := regexp.Compile(loadCmdReStr)
				if err != nil {
					return fmt.Errorf("invalid regex '%s': %w", loadCmdReStr, err)
				}
				for _, lc := range m.Loads {
					if re.MatchString(lc.Command().String()) {
						fmt.Printf("%s\t%s=%s\n", colorImage(filepath.Base(img.Name)), colorField("load"), lc.Command())
						fmt.Printf("\t%s\n", lc)
					}
				}
			}
			if importReStr != "" {
				re, err := regexp.Compile(importReStr)
				if err != nil {
					return fmt.Errorf("invalid regex '%s': %w", importReStr, err)
				}
				for _, imp := range m.ImportedLibraries() {
					if re.MatchString(imp) {
						fmt.Printf("%s\t%s=%s\n", colorImage(filepath.Base(img.Name)), colorField("import"), imp)
						break
					}
				}
			}
			if sectionReStr != "" {
				re, err := regexp.Compile(sectionReStr)
				if err != nil {
					return fmt.Errorf("invalid regex '%s': %w", sectionReStr, err)
				}
				for _, sec := range m.Sections {
					if re.MatchString(fmt.Sprintf("%s.%s", sec.Seg, sec.Name)) {
						fmt.Printf("%-55s%s=%s\n", colorImage(filepath.Base(img.Name)), colorField("load"), fmt.Sprintf("%s.%s", sec.Seg, sec.Name))
					}
				}
			}
		}

		return nil
	},
}
