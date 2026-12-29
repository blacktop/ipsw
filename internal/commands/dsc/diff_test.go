package dsc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	mcmd "github.com/blacktop/ipsw/internal/commands/macho"
	"github.com/blacktop/ipsw/pkg/dyld"
)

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

func TestDiff(t *testing.T) {
	const count = 24
	conf := &mcmd.DiffConfig{CStrings: true, DiffTool: "go"}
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
	serial, err := Diff(diffCache(t, before...), diffCache(t, after...), conf)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/usr/lib/lib24.dylib"}; !slices.Equal(serial.New, want) {
		t.Errorf("got new images %q, want %q", serial.New, want)
	}
	if len(serial.Removed) != 0 || len(serial.Updated) != count/3 {
		t.Errorf("got %d removed and %d updated images, want 0 and %d",
			len(serial.Removed), len(serial.Updated), count/3)
	}
	for idx := 0; idx < count; idx += 3 {
		out := serial.Updated[fmt.Sprintf("/usr/lib/lib%02d.dylib", idx)]
		want := fmt.Sprintf("CStrings:\n+ \"new %02d\"\n- \"old %02d\"\n", idx, idx)
		if !strings.Contains(out, want) {
			t.Errorf("image %d: %q lacks %q", idx, out, want)
		}
	}

	setProcs(t, maxDiffWorkers)
	got, err := Diff(diffCache(t, before...), diffCache(t, after...), conf)
	if err != nil || !reflect.DeepEqual(got, serial) {
		t.Errorf("concurrent diff is %+v, %v, want %+v", got, err, serial)
	}
}

// Under -race this fails if the first image makes its worker parse libobjc while another worker
// compares it.
func TestDiffReadsLibObjCBeforeWorkers(t *testing.T) {
	setProcs(t, 2)
	conf := &mcmd.DiffConfig{CStrings: true, DiffTool: "go"}
	for range 20 {
		got, err := Diff(diffCache(t, "old"), diffCache(t, "new"), conf)
		if err != nil || len(got.Updated) != 1 {
			t.Fatalf("got %+v, %v, want one updated image", got, err)
		}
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
	got, err := Diff(f1, f2, &mcmd.DiffConfig{DiffTool: "go"})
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
	got, err := Diff(diffCache(t, "a"), diffCache(t, "a longer"), conf)
	if err == nil || got != nil {
		t.Errorf("got %+v, %v, want an error", got, err)
	}
}

func explode() { panic("broken image") }

// TestRunWorkersReportsFirstFailure has an error and a panic at once, in both orders. A panic has
// to reach the goroutine of the caller, with the stack of the worker.
func TestRunWorkersReportsFirstFailure(t *testing.T) {
	setProcs(t, 2)
	broken := errors.New("broken")
	run := func(panicking int) (panicked any, err error) {
		defer func() { panicked = recover() }()
		var both sync.WaitGroup
		both.Add(2)
		_, err = runWorkers([]int{0, 1}, 2, func(item int) (int, error) {
			both.Done()
			both.Wait()
			if item == panicking {
				explode()
			}
			return 0, broken
		})
		return nil, err
	}
	panicked, _ := run(0)
	got := fmt.Sprint(panicked)
	if !strings.HasPrefix(got, "broken image\n") || !strings.Contains(got, "dsc.explode") {
		t.Errorf("recovered %q, want the panic and its stack", got)
	}
	if panicked, err := run(1); err != broken || panicked != nil {
		t.Errorf("got error %v and panic %v, want only the error", err, panicked)
	}
}

func TestRunWorkersStopsAfterPanic(t *testing.T) {
	defer func() {
		if got := fmt.Sprint(recover()); !strings.HasPrefix(got, "broken image\n") {
			t.Errorf("recovered %q, want the panic of the first item", got)
		}
	}()
	_, _ = runWorkers([]int{0, 1}, 1, func(item int) (int, error) {
		if item == 1 {
			t.Error("the second item started after the first panicked")
			return 0, nil
		}
		explode()
		return 0, nil
	})
}
