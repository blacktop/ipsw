package diff

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/memory"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/testutil"
)

func writeResources(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func debugMessages(t *testing.T) *memory.Handler {
	t.Helper()
	logger, ok := log.Log.(*log.Logger)
	if !ok {
		t.Fatal("unexpected logger")
	}
	handler, level, captured := logger.Handler, logger.Level, memory.New()
	t.Cleanup(func() { logger.Handler, logger.Level = handler, level })
	logger.Handler, logger.Level = captured, log.DebugLevel
	return captured
}

func TestCollectLocalizationPairSkipsEqualFiles(t *testing.T) {
	logs := debugMessages(t)
	files := map[string]string{"Same.strings": "not a plist {"}
	prev, next, err := collectLocalizationPair("v",
		volumeTree{root: writeResources(t, files)},
		volumeTree{root: writeResources(t, files)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(prev)+len(next) != 0 || len(logs.Entries) != 0 {
		t.Fatalf("equal files were decoded: %v %v %d messages", prev, next, len(logs.Entries))
	}
}

func TestCollectLocalizationPairDropsEqualTexts(t *testing.T) {
	before := writeResources(t, map[string]string{
		"Reformatted.strings": `{a = "1"; b = "2";}`,
		"Changed.strings":     `{a = "1";}`,
		"Gone.strings":        `{}`,
	})
	after := writeResources(t, map[string]string{
		"Reformatted.strings": `{b = "2"; a = "1";}`,
		"Changed.strings":     `{a = "2";}`,
		"Added.strings":       `{}`,
	})
	prev, next, err := collectLocalizationPair("v",
		volumeTree{root: before}, volumeTree{root: after}, "")
	if err != nil {
		t.Fatal(err)
	}
	// A resource on one side only stays, although its text is empty.
	got := [][]string{slices.Sorted(maps.Keys(prev)), slices.Sorted(maps.Keys(next))}
	if !slices.Equal(got[0], []string{"v/Changed.strings", "v/Gone.strings"}) ||
		!slices.Equal(got[1], []string{"v/Added.strings", "v/Changed.strings"}) {
		t.Fatalf("keys = %v", got)
	}
}

func TestLocalizationsRenderPerVolume(t *testing.T) {
	d := &Diff{conf: &Config{}}
	job := newLocalizationsJob(d)
	// Each volume has its own new text; the last one does not change.
	for _, volume := range [][2]string{{"fs", "first"}, {"sys", "second"}, {"app", "old"}} {
		before := writeResources(t, map[string]string{"A.strings": `{a = "old";}`})
		after := writeResources(t, map[string]string{"A.strings": `{a = "` + volume[1] + `";}`})
		if err := job.ProcessVolume(volume[0], before, after); err != nil {
			t.Fatal(err)
		}
	}
	if d.Localizations != nil {
		t.Fatalf("published before Finalize: %v", d.Localizations)
	}
	if err := job.Finalize(); err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(d.Localizations))
	if !slices.Equal(got, []string{"FileSystem", "SystemOS"}) {
		t.Fatalf("volumes = %v", got)
	}
	for label, text := range map[string]string{"FileSystem": "first", "SystemOS": "second"} {
		patch := d.Localizations[label].Updated[label+"/A.strings"]
		if !strings.Contains(patch, `+a = "`+text+`"`) {
			t.Errorf("%s patch = %q", label, patch)
		}
	}
}

// entTree has one binary for each name, with the given entitlements.
func entTree(t *testing.T, binaries map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, entitlements := range binaries {
		testutil.WriteMacho(t, filepath.Join(root, name), testutil.MachoArch{
			CPU: types.CPUArm64, SubCPU: types.CPUSubtypeArm64E, Entitlements: entitlements,
		})
	}
	return root
}

func scanEntVolume(t *testing.T, job *entsJob, typ string, before, after map[string]string) {
	t.Helper()
	roots := volumeRoots{old: entTree(t, before), new: entTree(t, after)}
	if errs := runVolumeTasks(typ, roots, []Task{job}); len(errs) != 0 {
		t.Fatal(errs)
	}
}

func TestEntsJobRendersAndReleasesEachVolume(t *testing.T) {
	before := map[string]string{"same": "<same/>", "changed": "<old/>", "gone": "<gone/>"}
	after := map[string]string{"same": "<same/>", "changed": "<new/>", "added": ""}
	d := &Diff{conf: &Config{}}
	job := newEntitlementsJob(d)
	for _, typ := range []string{"sys", "fs", "app"} {
		if typ == "app" {
			scanEntVolume(t, job, typ, before, before)
		} else {
			scanEntVolume(t, job, typ, before, after)
		}
		if len(job.prevByVolume)+len(job.nextByVolume) != 0 {
			t.Fatalf("%s: buckets kept after EndVolume", typ)
		}
	}
	if err := job.Finalize(); err != nil {
		t.Fatal(err)
	}
	// The rendering of the complete databases is what the report must hold.
	want, err := renderEntitlementsDiff(
		map[string]string{"/same": "<same/>", "/changed": "<old/>", "/gone": "<gone/>"},
		map[string]string{"/same": "<same/>", "/changed": "<new/>", "/added": ""})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(d.Ents, map[string]string{"SystemOS": want, "filesystem": want}) {
		t.Fatalf("d.Ents = %q, want %q", d.Ents, want)
	}
	if !slices.Equal(job.volumes, []string{"SystemOS", "filesystem", "AppOS"}) {
		t.Fatalf("volume order = %v", job.volumes)
	}
}

func TestEntsJobAbortVolume(t *testing.T) {
	d := &Diff{conf: &Config{}}
	job := newEntitlementsJob(d)
	if err := job.BeginVolume("fs"); err != nil {
		t.Fatal(err)
	}
	commit, err := job.PairHandler("fs")("/tool", nil, &macho.File{})
	if err != nil {
		t.Fatal(err)
	}
	commit()
	job.AbortVolume("fs")
	if len(job.volumes)+len(job.prevByVolume)+len(job.nextByVolume) != 0 {
		t.Fatalf("state kept after abort: %v", job.volumes)
	}
	if err := job.Finalize(); err != nil || len(d.Ents) != 0 {
		t.Fatalf("Finalize = %v, %v", err, d.Ents)
	}
}

func TestEntsJobReportsRenderErrorInFinalize(t *testing.T) {
	bin := t.TempDir()
	script := []byte("#!/bin/sh\nexit 2\n")
	if err := os.WriteFile(filepath.Join(bin, "git"), script, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	d := &Diff{conf: &Config{}}
	job := newEntitlementsJob(d)
	scanEntVolume(t, job, "fs",
		map[string]string{"tool": "<old/>"}, map[string]string{"tool": "<new/>"})
	if err := job.Finalize(); err == nil || d.Ents != nil {
		t.Fatalf("Finalize = %v, d.Ents = %v; want the rendering error", err, d.Ents)
	}
}
