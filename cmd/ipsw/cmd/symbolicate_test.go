package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/commands/mount"
	"github.com/blacktop/ipsw/pkg/crashlog"
	"github.com/blacktop/ipsw/pkg/dyld"
)

func TestOpenDSCArgReportsBothErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "neither")
	if err := os.WriteFile(path, []byte("neither a cache nor an IPSW"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := openDSCArg(path, "", "", "")
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{path, "invalid dyld_shared_cache magic", "not a valid zip file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestOpenIPSWCacheSelectsSystemCache(t *testing.T) {
	first, second := &dyld.File{UUID: types.UUID{1}}, &dyld.File{UUID: types.UUID{2}}
	for uuid, want := range map[string]*dyld.File{
		"": first, second.UUID.String(): second, types.UUID{3}.String(): first,
	} {
		got, _, err := openIPSWCache("fake.ipsw", "fake.pem", "Mac99,1", uuid, func(
			path, pemDB, device string, driverKit, all bool,
		) (*mount.Context, []*dyld.File, error) {
			args := fmt.Sprintln(path, pemDB, device, driverKit, all)
			if args != "fake.ipsw fake.pem Mac99,1 false false\n" {
				t.Errorf("opened with %s", args)
			}
			return &mount.Context{}, []*dyld.File{first, second}, nil
		})
		if err != nil || got != want {
			t.Errorf("UUID %q: got %p, %v; want %p", uuid, got, err, want)
		}
	}
}

// A sysdiagnose can hold reports from several caches, but only one is opened.
func TestRenderCrashlogSkipsOtherCache(t *testing.T) {
	const addr = 0x180001000
	cache := &dyld.File{UUID: types.UUID{1}, AddressToSymbol: dyld.NewA2STable(1),
		Images: []*dyld.CacheImage{{Name: "/usr/lib/libfake.dylib",
			CacheImageTextInfo: dyld.CacheImageTextInfo{LoadAddress: addr}}}}
	cache.AddressToSymbol.Set(addr+16, "_fake")
	for name, tc := range map[string]struct {
		field string
		named bool
	}{
		"same cache":  {"Shared Cache: " + cache.UUID.String() + " slid base\n", true},
		"no cache":    {"", true},
		"other cache": {"Shared Cache: " + types.UUID{2}.String() + " slid base\n", false},
	} {
		path := filepath.Join(t.TempDir(), "fake.ips")
		report := `{"bug_type":"145","timestamp":"2020-01-02 03:04:05.00 +0000"}` + "\n" + tc.field +
			"Heaviest stack for the target process:\n  9  ??? (libfake.dylib + 16)\n"
		if err := os.WriteFile(path, []byte(report), 0o600); err != nil {
			t.Fatal(err)
		}
		got := renderCrashlog(path, &crashlog.Config{}, cache)
		if !strings.Contains(got, "libfake.dylib") || strings.Contains(got, "_fake") != tc.named {
			t.Errorf("%s: want a named frame = %t in:\n%s", name, tc.named, got)
		}
	}
}
