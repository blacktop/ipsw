package dsc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/pkg/dyld"
)

func testDiffConfig() *mcmd.DiffConfig {
	return &mcmd.DiffConfig{CStrings: true, DiffTool: "go"}
}

// diffCache returns a cache of one image per string plus libobjc, which a cache of this age makes
// the first image to be parsed read.
func diffCache(t *testing.T, literals ...string) *dyld.File {
	t.Helper()
	images := make([]testImage, len(literals), len(literals)+1)
	for idx, literal := range literals {
		images[idx] = testImage{
			name:     fmt.Sprintf("/usr/lib/lib%02d.dylib", idx),
			sections: []testSection{cstringSection(literal + "\x00")},
		}
	}
	return newTestCache(t, append(images, testImage{
		name: "/usr/lib/libobjc.A.dylib",
		sections: []testSection{{
			seg: "__TEXT", name: "__objc_opt_ro", data: make([]byte, binary.Size(dyld.ObjcOptT{})),
		}},
	})...)
}

func TestDiffMatchesSerialResult(t *testing.T) {
	const count = 24
	before, after := make([]string, count), make([]string, count)
	for idx := range count {
		before[idx] = fmt.Sprintf("old %02d", idx)
		after[idx] = before[idx]
		if idx%3 == 0 {
			after[idx] = fmt.Sprintf("new %02d", idx)
		}
	}
	after = append(after, "added")

	setProcs(t, 1)
	serial, err := Diff(diffCache(t, before...), diffCache(t, after...), testDiffConfig())
	if err != nil {
		t.Fatal(err)
	}
	checkSerialDiff(t, serial, count)
	for _, procs := range []int{4, maxDiffWorkers} {
		setProcs(t, procs)
		got, err := Diff(diffCache(t, before...), diffCache(t, after...), testDiffConfig())
		if err != nil || !reflect.DeepEqual(got, serial) {
			t.Errorf("procs=%d: got %+v, %v, want %+v", procs, got, err, serial)
		}
	}
}

// checkSerialDiff checks that one image was added after the first count and every third updated.
func checkSerialDiff(t *testing.T, diff *mcmd.MachoDiff, count int) {
	t.Helper()
	added := []string{fmt.Sprintf("/usr/lib/lib%02d.dylib", count)}
	if !slices.Equal(diff.New, added) {
		t.Errorf("got new images %q, want %q", diff.New, added)
	}
	if len(diff.Removed) != 0 || len(diff.Updated) != count/3 {
		t.Errorf("got %d removed and %d updated images, want 0 and %d",
			len(diff.Removed), len(diff.Updated), count/3)
	}
	for idx := 0; idx < count; idx += 3 {
		out := diff.Updated[fmt.Sprintf("/usr/lib/lib%02d.dylib", idx)]
		want := fmt.Sprintf("CStrings:\n+ \"new %02d\"\n- \"old %02d\"\n", idx, idx)
		if !strings.Contains(out, want) {
			t.Errorf("image %d: %q lacks %q", idx, out, want)
		}
	}
}

// Under -race this fails if the first image makes its worker parse libobjc while another worker
// compares it.
func TestDiffReadsLibObjCBeforeWorkers(t *testing.T) {
	setProcs(t, 2)
	for range 20 {
		got, err := Diff(diffCache(t, "old"), diffCache(t, "new"), testDiffConfig())
		if err != nil || len(got.Updated) != 1 {
			t.Fatalf("got %+v, %v, want one updated image", got, err)
		}
	}
}

func TestDiffComparesLastOfDuplicateNames(t *testing.T) {
	setProcs(t, 4)
	cache := func(literals ...string) *dyld.File {
		images := make([]testImage, len(literals))
		for idx, literal := range literals {
			images[idx] = testImage{
				name: "/lib/twin", sections: []testSection{cstringSection(literal + "\x00")},
			}
		}
		return newTestCache(t, images...)
	}
	got, err := Diff(cache("one", "two", "old"), cache("three", "new"), testDiffConfig())
	if err != nil {
		t.Fatal(err)
	}
	out := got.Updated["/lib/twin"]
	if len(got.Updated) != 1 || !strings.Contains(out, "CStrings:\n+ \"new\"\n- \"old\"\n") {
		t.Errorf("got %q, want only the last twins compared", got.Updated)
	}
	if len(got.New) != 0 || len(got.Removed) != 0 {
		t.Errorf("got new %q and removed %q, want none", got.New, got.Removed)
	}
}

func TestDiffEmptyCaches(t *testing.T) {
	got, err := Diff(&dyld.File{}, &dyld.File{}, testDiffConfig())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.New) != 0 || len(got.Removed) != 0 || got.Updated == nil || len(got.Updated) != 0 {
		t.Errorf("got %+v, want an empty diff", got)
	}
}

// localCache returns a cache of one image that has an empty symbol table and one private symbol,
// whose table entry and name are stored in a section of the image.
func localCache(t *testing.T, name string) *dyld.File {
	t.Helper()
	nlist := types.Nlist64{Nlist: types.Nlist{Type: types.N_SECT}, Value: imageBase(0)}
	data := make([]byte, binary.Size(nlist))
	encode(t, data, nlist)
	f := newTestCache(t, testImage{name: "/lib/local", sections: []testSection{
		{seg: "__TEXT", name: "__const", data: append(data, name+"\x00"...)},
	}})
	header := f.Headers[f.UUID]
	header.LocalSymbolsOffset = 1
	f.Headers[f.UUID] = header
	f.LocalSymInfo.NListFileOffset = testPageSize + testDataStart
	f.LocalSymInfo.StringsFileOffset = uint32(testPageSize + testDataStart + len(data))
	f.LocalSymInfo.StringsSize = uint32(len(name) + 1)
	f.Images[0].NlistCount = 1
	m, err := f.Images[0].GetMacho()
	if err != nil {
		t.Fatal(err)
	}
	m.Symtab = &macho.Symtab{}
	return f
}

func TestDiffReadsLocalSymbolsWithoutPublishing(t *testing.T) {
	f1, f2 := localCache(t, "_old"), localCache(t, "_new")
	parsed, err := f1.Images[0].GetMacho()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Diff(f1, f2, testDiffConfig())
	if err != nil {
		t.Fatal(err)
	}
	if out := got.Updated["/lib/local"]; !strings.Contains(out, "Symbols:\n+ _new\n- _old\n") {
		t.Errorf("got %q, want the private symbols compared", out)
	}
	for _, f := range []*dyld.File{f1, f2} {
		if n := f.AddressToSymbol.Len(); n != 0 {
			t.Errorf("published %d addresses, want none", n)
		}
	}
	if again, err := f1.Images[0].GetMacho(); err != nil || again == parsed {
		t.Errorf("the parsed image was not freed (error %v)", err)
	}
}

func TestDiffReturnsRenderError(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/missing") // the git renderer needs temporary files
	conf := &mcmd.DiffConfig{CStrings: true, DiffTool: "git"}
	got, err := Diff(diffCache(t, "a", "b"), diffCache(t, "a longer", "b longer"), conf)
	if err == nil || got != nil {
		t.Errorf("got %+v, %v, want an error", got, err)
	}
}

// numberedPairs returns n pairs whose next image has the pair's index.
func numberedPairs(n int) []imagePair {
	pairs := make([]imagePair, n)
	for idx, img := range namedImages(n) {
		pairs[idx] = imagePair{next: img}
	}
	return pairs
}

func TestDiffPairsReturnsFirstErrorByIndex(t *testing.T) {
	setProcs(t, 2)
	errFirst, errSecond := errors.New("first"), errors.New("second")
	second := make(chan struct{})
	got, err := diffPairs(numberedPairs(2), func(pair imagePair) (string, error) {
		if pair.next.Index == 0 {
			<-second // fail last
			return "", errFirst
		}
		defer close(second)
		return "", errSecond
	})
	if err != errFirst || got != nil {
		t.Errorf("got %v, %v, want nil, %v", got, err, errFirst)
	}
}

func TestDiffPairsStopsAfterError(t *testing.T) {
	for _, workers := range []int32{1, 4} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			setProcs(t, int(workers))
			var started atomic.Int32
			_, err := diffPairs(numberedPairs(100), func(pair imagePair) (string, error) {
				started.Add(1)
				return "", fmt.Errorf("pair %d", pair.next.Index)
			})
			if err == nil || err.Error() != "pair 0" {
				t.Errorf("got error %v, want pair 0", err)
			}
			// Every diff fails, so no slot is reused.
			if n := started.Load(); n < 1 || n > workers {
				t.Errorf("started %d diffs, want 1 to %d", n, workers)
			}
		})
	}
}

func TestDiffPairsBoundsWorkers(t *testing.T) {
	setProcs(t, maxDiffWorkers+4)
	var active, peak atomic.Int32
	_, err := diffPairs(numberedPairs(200), func(imagePair) (string, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		runtime.Gosched()
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := peak.Load(); n > maxDiffWorkers {
		t.Errorf("ran %d diffs at once, want at most %d", n, maxDiffWorkers)
	}
}

// recoverFrom returns what run panicked with on this goroutine.
func recoverFrom(run func()) (value any) {
	defer func() { value = recover() }()
	run()
	return nil
}

func explode() { panic("broken image") }

// TestWorkerPanicReachesCaller has a second call that still runs when the first one panics.
func TestWorkerPanicReachesCaller(t *testing.T) {
	setProcs(t, 2)
	var finished atomic.Bool
	work := func(index uint32, running chan struct{}) {
		if index == 0 {
			<-running
			explode()
		}
		close(running)
		runtime.Gosched()
		finished.Store(true)
	}
	for name, run := range map[string]func(running chan struct{}){
		"diffPairs": func(running chan struct{}) {
			_, _ = diffPairs(numberedPairs(2), func(pair imagePair) (string, error) {
				work(pair.next.Index, running)
				return "", nil
			})
		},
		"scanImages": func(running chan struct{}) {
			_, _ = scanImages(namedImages(2), func(img *dyld.CacheImage) ([]String, error) {
				work(img.Index, running)
				return nil, nil
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			finished.Store(false)
			got := fmt.Sprint(recoverFrom(func() { run(make(chan struct{})) }))
			if !strings.HasPrefix(got, "broken image\n") || !strings.Contains(got, "dsc.explode") {
				t.Errorf("recovered %q, want the panic and its stack", got)
			}
			if !finished.Load() {
				t.Error("did not wait for the call that was running")
			}
		})
	}
}

func TestRunWorkersStopsAfterPanic(t *testing.T) {
	setProcs(t, 4)
	var started atomic.Int32
	got := recoverFrom(func() {
		_, _ = runWorkers(make([]int, 100), 4, func(int) (int, error) {
			started.Add(1)
			panic("broken")
		})
	})
	if n := started.Load(); got == nil || n < 1 || n > 4 {
		t.Errorf("recovered %v after %d calls, want a panic after 1 to 4", got, n)
	}
}

// TestRunWorkersReportsFirstFailure has an error and a panic, in both orders.
func TestRunWorkersReportsFirstFailure(t *testing.T) {
	setProcs(t, 2)
	broken := errors.New("broken")
	for panicking := range 2 {
		var both sync.WaitGroup
		both.Add(2)
		var err error
		value := recoverFrom(func() {
			_, err = runWorkers([]int{0, 1}, 2, func(item int) (int, error) {
				both.Done()
				both.Wait()
				if item == panicking {
					explode()
				}
				return 0, broken
			})
		})
		if (value != nil) != (panicking == 0) || (err == broken) != (panicking == 1) {
			t.Errorf("item %d panics: recovered %v, got error %v", panicking, value, err)
		}
	}
}
