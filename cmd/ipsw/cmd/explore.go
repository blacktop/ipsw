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
	"fmt"

	tea "charm.land/bubbletea/v2"
	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/explore"
	"github.com/blacktop/ipsw/internal/tui"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	rootCmd.AddCommand(exploreCmd)

	exploreCmd.Flags().String("proxy", "", "HTTP/HTTPS proxy")
	exploreCmd.Flags().Bool("insecure", false, "do not verify ssl certs")
	exploreCmd.Flags().String("pem-db", "", "AEA pem DB JSON file")
	exploreCmd.Flags().String("key-val", "", "Base64 encoded AEA symmetric encryption key")
	exploreCmd.Flags().StringP("output", "o", "", "Folder to extract files to (default: current folder)")
	exploreCmd.MarkFlagDirname("output")
	viper.BindPFlag("explore.proxy", exploreCmd.Flags().Lookup("proxy"))
	viper.BindPFlag("explore.insecure", exploreCmd.Flags().Lookup("insecure"))
	viper.BindPFlag("explore.pem-db", exploreCmd.Flags().Lookup("pem-db"))
	viper.BindPFlag("explore.key-val", exploreCmd.Flags().Lookup("key-val"))
	viper.BindPFlag("explore.output", exploreCmd.Flags().Lookup("output"))
}

// exploreCmd represents the explore command
var exploreCmd = &cobra.Command{
	Use:   "explore <IPSW|OTA|DMG|PKG|URL>",
	Short: "Browse firmware in place, local or remote",
	Long: `Browse an IPSW, OTA, disk image or installer package as one tree of folders.

Archives and disk images inside it open as folders too, without being mounted
or unpacked: step from an IPSW into an encrypted DMG and on into its file
system. Given a URL, only the parts you look at are downloaded.`,
	Example: `  # Browse a local IPSW
  ❯ ipsw explore iPhone17,3_27.2_24B119_Restore.ipsw

  # Browse a remote IPSW without downloading it
  ❯ ipsw explore https://updates.cdn-apple.com/.../iPhone17,3_27.2_24B119_Restore.ipsw

  # Browse an OTA and extract what you select into ./out
  ❯ ipsw explore OTA.aea --output out`,
	Args:          cobra.ExactArgs(1),
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if Verbose {
			log.SetLevel(log.DebugLevel)
		}
		output := viper.GetString("explore.output")
		if output == "" {
			output = "."
		}
		session, err := explore.Open(args[0], explore.Options{
			Proxy:    viper.GetString("explore.proxy"),
			Insecure: viper.GetBool("explore.insecure"),
			PemDB:    viper.GetString("explore.pem-db"),
			AEAKey:   viper.GetString("explore.key-val"),
		})
		if err != nil {
			return err
		}
		_, err = tea.NewProgram(tui.NewExplorer(session, output)).Run()
		if cerr := session.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("failed to clean up: %w", cerr)
		}
		return err
	},
}
