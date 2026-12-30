package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
	"github.com/blacktop/ipsw/pkg/crashlog"
	"github.com/blacktop/ipsw/pkg/dyld"
	"github.com/blacktop/ipsw/pkg/info"
)

func TestOpenDSCArgReportsBothErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "neither")
	if err := os.WriteFile(path, []byte("neither a cache nor an IPSW"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := openDSCArg(t.Context(), path, "", "", "")
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{path, "invalid dyld_shared_cache magic", "not a valid zip file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestOpenIPSWCacheFallsBackToSystemCache(t *testing.T) {
	const path = "fake.ipsw"
	want := dyld.OpenLocalOptions{PemDB: "fake.pem", Device: "Mac99,1", UUIDs: []types.UUID{{2}}}
	system := want
	system.UUIDs = nil
	broken := errors.New("broken")
	for _, tc := range []struct {
		name    string
		opts    dyld.OpenLocalOptions
		results []error // of each attempt
		err     error
	}{
		{"has the UUID", want, []error{nil}, nil},
		{"lacks the UUID", want, []error{dyld.ErrNoDscFound, nil}, nil},
		{"no UUID", system, []error{nil}, nil},
		{"no cache", system, []error{dyld.ErrNoDscFound}, dyld.ErrNoDscFound},
		{"broken", want, []error{broken}, broken},
	} {
		opener := &fakeOpener{results: tc.results, cache: &dyld.File{}}
		f, cleanup, err := openIPSWCache(t.Context(), nil, path, tc.opts, opener.open)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: error = %v, want %v", tc.name, err, tc.err)
		}
		if (f == opener.cache) != (tc.err == nil) {
			t.Errorf("%s: returned cache %p, opened %p", tc.name, f, opener.cache)
		}
		expected := []openCall{{path, tc.opts}, {path, system}}[:len(tc.results)]
		if !reflect.DeepEqual(opener.opened, expected) {
			t.Errorf("%s: opened %+v, want %+v", tc.name, opener.opened, expected)
		}
		if err == nil {
			if cleanup(); opener.released != 1 {
				t.Errorf("%s: released %d times", tc.name, opener.released)
			}
		}
	}
}

type openCall struct {
	path string
	opts dyld.OpenLocalOptions
}

// fakeOpener stands in for dyld.OpenLocal; each call takes the next result.
type fakeOpener struct {
	results  []error
	cache    *dyld.File // returned on success
	opened   []openCall
	released int
}

func (o *fakeOpener) open(
	_ context.Context, _ *info.Info, path string, opts dyld.OpenLocalOptions,
) ([]*dyld.File, func() error, error) {
	err := o.results[len(o.opened)]
	o.opened = append(o.opened, openCall{path, opts})
	if err != nil {
		return nil, nil, err
	}
	return []*dyld.File{o.cache}, func() error { o.released++; return nil }, nil
}

// TestOpenDSCArgSelectsReportCache tells the caches of a synthetic IPSW apart by
// the name in the error, as neither has more than a header.
func TestOpenDSCArgSelectsReportCache(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	const name = "dyld_shared_cache_arm64e"
	files := make(map[string]string)
	for path, id := range map[string]byte{
		"System/Library/dyld/" + name: 1, "System/Library/dyld/" + name + "_x1": 2,
		"System/DriverKit/System/Library/dyld/" + name: 3,
	} {
		header := dyld.CacheHeader{UUID: types.UUID{id}}
		header.MappingOffset = uint32(binary.Size(header))
		var data bytes.Buffer
		if err := binary.Write(&data, binary.LittleEndian, header); err != nil {
			t.Fatal(err)
		}
		files[path] = data.String()
	}
	ipsw := testutil.WriteIPSW(t,
		map[string]testutil.IPSWMember{"system.dmg": {Data: testutil.APFSImage(t, files)}},
		map[string]string{"Cryptex1,SystemOS": "system.dmg"})
	for uuid, want := range map[string]string{
		"": name, "not a UUID": name, types.UUID{2}.String(): name + "_x1", types.UUID{9}.String(): name,
	} {
		_, _, err := openDSCArg(t.Context(), ipsw, "", "Mac99,1", uuid)
		if err == nil || !strings.Contains(err.Error(), "failed to open "+want+":") {
			t.Errorf("UUID %q: error = %v, want one about %s", uuid, err, want)
		}
	}
	testutil.WantNoTempFiles(t)
}

// TestSymbolicateMicrostackshotWithoutCache checks that a missing cache leaves the
// report as it is, but that a canceled command does not go on to print it.
func TestSymbolicateMicrostackshotWithoutCache(t *testing.T) {
	testutil.SetTempDir(t, t.TempDir())
	ipsw := testutil.WriteIPSW(t,
		map[string]testutil.IPSWMember{"system.dmg": {Data: testutil.APFSImage(t, nil)}},
		map[string]string{"Cryptex1,SystemOS": "system.dmg"})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for ctx, want := range map[context.Context]error{t.Context(): nil, canceled: context.Canceled} {
		ms := &crashlog.Microstackshot{HardwareModel: "Mac99,1"}
		err := symbolicateMicrostackshot(ctx, []string{"synthetic-report", ipsw}, ms, "")
		if !errors.Is(err, want) {
			t.Errorf("error = %v, want %v", err, want)
		}
	}
	testutil.WantNoTempFiles(t)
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
