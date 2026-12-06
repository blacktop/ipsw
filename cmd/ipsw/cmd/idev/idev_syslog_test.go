package idev

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestSyslogTimeoutIsInSeconds(t *testing.T) {
	if err := SyslogCmd.Flags().Set("timeout", "10"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SyslogCmd.Flags().Set("timeout", "0") })

	if got := syslogTimeout(); got != 10*time.Second {
		t.Errorf("--timeout 10 = %s, want 10s", got)
	}
}

func TestWriteSyslogFramesMessagesAsText(t *testing.T) {
	stream := "Dec  6 10:00:00 phone kernel[0] <Notice>: first\n\x00" +
		"\x00Dec  6 10:00:01 phone app[42] <Error>: second\nwith a second line\n\x00" +
		"Dec  6 10:00:02 phone app[42] <Notice>: cut off"
	var out bytes.Buffer

	asIs := func(msg string) string { return msg }
	if err := writeSyslog(&out, strings.NewReader(stream), asIs); err != nil {
		t.Fatal(err)
	}

	want := "Dec  6 10:00:00 phone kernel[0] <Notice>: first\n" +
		"Dec  6 10:00:01 phone app[42] <Error>: second\nwith a second line\n" +
		"Dec  6 10:00:02 phone app[42] <Notice>: cut off\n"
	if got := out.String(); got != want {
		t.Errorf("output = %q\nwant     %q", got, want)
	}
}

func TestHostStampConvertsDeviceTimeToHostTime(t *testing.T) {
	device := time.FixedZone("device", -6*60*60)
	now := time.Date(2026, time.December, 6, 21, 24, 45, 0, time.FixedZone("host", 9*60*60))

	got := hostStamp("Dec  6 06:24:45 phone kernel[0] <Notice>: hello", device, now)
	if want := "Dec  6 21:24:45 phone kernel[0] <Notice>: hello"; got != want {
		t.Errorf("hostStamp = %q, want %q", got, want)
	}

	continuation := "\twith no stamp of its own"
	if got := hostStamp(continuation, device, now); got != continuation {
		t.Errorf("unstamped text was changed to %q", got)
	}
}
