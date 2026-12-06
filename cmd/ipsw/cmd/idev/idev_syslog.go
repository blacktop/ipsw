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
package idev

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/usb/lockdownd"
	"github.com/blacktop/ipsw/pkg/usb/syslog"
	"github.com/caarlos0/ctrlc"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func init() {
	IDevCmd.AddCommand(SyslogCmd)

	SyslogCmd.Flags().Uint64P("timeout", "t", 0, "Stop after this many seconds (0 runs until interrupted)")
	viper.BindPFlag("idev.syslog.timeout", SyslogCmd.Flags().Lookup("timeout"))
}

var colorTime = color.New(color.Bold, color.FgHiBlue).SprintFunc()
var colorProc = color.New(color.Bold, color.FgHiMagenta).SprintFunc()
var colorLib = color.New(color.Bold, color.FgHiCyan).SprintFunc()
var colorNotice = color.New(color.Bold, color.FgHiGreen).SprintFunc()
var colorError = color.New(color.Bold, color.FgHiRed).SprintFunc()
var colorErrorMsg = color.New(color.Faint, color.FgHiRed).SprintFunc()
var colorWarning = color.New(color.Bold, color.FgHiYellow).SprintFunc()
var colorWarningMsg = color.New(color.FgYellow).SprintFunc()
var colorDebug = color.New(color.Bold, color.FgHiWhite).SprintFunc()

var syslogLineRE = regexp.MustCompile(`(?s)(?P<date>\w{3}\s\d{1,2}\s\d{2}:\d{2}:\d{2})\s(?P<device>\S+)\s(?P<proc>[a-zA-Z]+)(\((?P<lib>\S+)\))?\[(?P<pid>\S+)\]\s(?P<type>\S+)\s(?P<msg>.*)$`)

func colorSyslog(line string) string {
	return syslogLineRE.ReplaceAllStringFunc(line, func(s string) string {
		matches := syslogLineRE.FindStringSubmatch(line)
		level := strings.Trim(matches[7], "<>:")
		body := matches[8]
		switch level {
		case "Notice":
			level = colorNotice(level)
		case "Error":
			level = colorError(level)
			body = colorErrorMsg(body)
		case "Warning":
			level = colorWarning(level)
			body = colorWarningMsg(body)
		case "Debug":
			level = colorDebug(level)
		default:
			level = colorDebug(level)
		}
		t, _ := time.ParseInLocation(time.Stamp, matches[1], time.Local)
		t = t.AddDate(time.Now().Year(), 0, 0)
		var lib string
		if matches[5] != "" {
			lib = fmt.Sprintf("(%s)", colorLib(matches[5]))
		}
		proc := fmt.Sprintf("%s%s[%s]", colorProc(matches[3]), lib, colorDebug(matches[6]))
		return colorTime(t.Format("02Jan2006 15:04:05 MST")) + " " + level + " " + proc + " " + body
	})
}

// syslogTimeout returns the --timeout flag, which is a number of seconds.
func syslogTimeout() time.Duration {
	return time.Duration(viper.GetUint64("idev.syslog.timeout")) * time.Second
}

// deviceLocation returns the time zone the device stamps its syslog lines in.
func deviceLocation(udid string) (*time.Location, error) {
	lc, err := lockdownd.NewClient(udid)
	if err != nil {
		return nil, err
	}
	defer lc.Close()
	offset, err := lc.GetValue("", "TimeZoneOffsetFromUTC")
	if err != nil {
		return nil, err
	}
	seconds, ok := offset.(float64)
	if !ok {
		return nil, fmt.Errorf("unexpected TimeZoneOffsetFromUTC value %v", offset)
	}
	return time.FixedZone("device", int(seconds)), nil
}

// hostStamp rewrites the leading "Jan _2 15:04:05" stamp of a syslog message
// from the device's time zone to the host's. now supplies the missing year.
func hostStamp(msg string, device *time.Location, now time.Time) string {
	if len(msg) < len(time.Stamp) {
		return msg
	}
	t, err := time.Parse(time.Stamp, msg[:len(time.Stamp)])
	if err != nil {
		return msg
	}
	t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, device)
	return t.In(now.Location()).Format(time.Stamp) + msg[len(time.Stamp):]
}

// writeSyslog copies the NUL separated messages of a syslog_relay stream to w
// as text, one message per line, until r ends.
func writeSyslog(w io.Writer, r io.Reader, format func(string) string) error {
	br := bufio.NewReader(r)
	for {
		msg, err := br.ReadString('\x00')
		if msg = strings.Trim(msg, "\x00\n"); msg != "" {
			if _, werr := io.WriteString(w, format(msg)+"\n"); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("failed to read syslog line: %w", err)
		}
	}
}

// SyslogCmd represents the syslog command
var SyslogCmd = &cobra.Command{
	Use:   "syslog",
	Short: "Dump syslog lines",
	Long: `Dump syslog lines

Lines are streamed as the device logs them. The device stamps each line in its
own time zone, so the stamps are converted to this host's time zone. Lines the
device replays from before the command started are printed as they arrive.`,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {

		udid := viper.GetString("idev.udid")
		timeout := syslogTimeout()

		if len(udid) == 0 {
			dev, err := utils.PickDevice()
			if err != nil {
				return fmt.Errorf("failed to pick USB connected devices: %w", err)
			}
			udid = dev.UniqueDeviceID
		}

		devLoc, err := deviceLocation(udid)
		if err != nil {
			return fmt.Errorf("failed to read the device's time zone: %w", err)
		}
		colorize := utils.ColorEnabled()
		format := func(msg string) string {
			msg = hostStamp(msg, devLoc, time.Now())
			if colorize {
				return colorSyslog(msg)
			}
			return msg
		}

		var ctx context.Context
		var cancel context.CancelFunc
		if timeout > 0 {
			ctx, cancel = context.WithTimeout(context.Background(), timeout)
		} else {
			ctx, cancel = context.WithCancel(context.Background())
		}
		defer cancel()

		if err := ctrlc.Default.Run(ctx, func() error {
			r, err := syslog.Syslog(udid)
			if err != nil {
				return err
			}
			defer r.Close()

			return writeSyslog(os.Stdout, r, format)
		}); err != nil {
			switch {
			case errors.As(err, &ctrlc.ErrorCtrlC{}):
				log.Warn("Exiting...")
			case errors.Is(err, context.DeadlineExceeded): // the --timeout was reached
			default:
				return err
			}
		}

		return nil
	},
}
