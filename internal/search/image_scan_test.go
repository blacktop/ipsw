package search

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

var errStop = errors.New("synthetic stop")

func scanFake(t *testing.T, image *fakeImage, visit MachoVisitor) error {
	t.Helper()
	ipsw := useImages(t, fakeImages{testDMG: image}, nil)
	return openTestVolumes(t, ipsw).ForEachMacho(testDMG, visit)
}

func scannedPaths(t *testing.T, image *fakeImage) ([]string, error) {
	t.Helper()
	var paths []string
	err := scanFake(t, image, MachoVisitor{Slices: func(name string, _ []*macho.File) error {
		paths = append(paths, name)
		return nil
	}})
	return paths, err
}

// setProcs sets GOMAXPROCS, which decides how many handles are opened.
func setProcs(t *testing.T, n int) {
	t.Helper()
	previous := runtime.GOMAXPROCS(n)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
}

// manyMachos has more than the runs of all handles, with other files between.
func manyMachos(t *testing.T) (nodes map[string]*fakeNode, machos []string) {
	t.Helper()
	nodes = make(map[string]*fakeNode)
	for n := range 40 * scanRun {
		name := fmt.Sprintf("/folder %02d/file %04d", n/100, n)
		if n%3 != 0 {
			nodes[name] = &fakeNode{data: "text"}
			continue
		}
		nodes[name] = machoNode(t)
		machos = append(machos, name)
	}
	return nodes, machos
}

func TestScanOrder(t *testing.T) {
	for _, procs := range []int{1, 2, 8} {
		t.Run(fmt.Sprintf("%d procs", procs), func(t *testing.T) {
			setProcs(t, procs)
			nodes, want := manyMachos(t)
			// The first file cannot be read before the last of another run.
			last := make(chan struct{})
			if procs > 1 {
				var once, wait sync.Once
				nodes[want[0]].before = func() { wait.Do(func() { <-last }) }
				nodes[fmt.Sprintf("/folder %02d/file %04d", scanRun/100, scanRun)] = &fakeNode{
					data: "text", before: func() { once.Do(func() { close(last) }) },
				}
				want = slices.DeleteFunc(want, func(s string) bool { return nodes[s].data == "text" })
			}
			var got []string
			var inside atomic.Int32
			visit := func(name string, slices []*macho.File) error {
				if inside.Add(1) != 1 {
					t.Error("the visitor was called while it was running")
				}
				defer inside.Add(-1)
				got = append(got, name)
				// Read with a handle that is parsing other files by now.
				if _, err := slices[0].ReadAt(make([]byte, 32), 0); err != nil {
					return err
				}
				return nil
			}
			image := newFakeImage(nodes)
			if err := scanFake(t, image, MachoVisitor{Slices: visit}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("visited %d Mach-Os out of order or not all of %d", len(got), len(want))
			}
			if opened := image.opened.Load(); opened != int32(procs) {
				t.Errorf("opened %d handles with %d procs", opened, procs)
			}
		})
	}
}

// settled returns the count once it stays the same.
func settled(count *atomic.Int32) int32 {
	last := int32(-1)
	for now := count.Load(); now != last; now = count.Load() {
		last = now
		time.Sleep(100 * time.Millisecond)
	}
	return last
}

// TestScanBounds holds the visitor at the first Mach-O until the parsers come
// to a halt.
func TestScanBounds(t *testing.T) {
	setProcs(t, 4)
	for name, tc := range map[string]struct {
		node *fakeNode
		most int
	}{
		"other files": {&fakeNode{data: "text"}, (scanWindow + 4 + 2) * scanRun},
		"Mach-Os":     {machoNode(t), 4 * (scanLeases + 1)},
	} {
		t.Run(name, func(t *testing.T) {
			nodes := map[string]*fakeNode{"/0": machoNode(t)}
			for n := range 2 * (scanWindow + 6) * scanRun {
				nodes[fmt.Sprintf("/1/%05d", n)] = tc.node
			}
			image := newFakeImage(nodes)
			held := false
			err := scanFake(t, image, MachoVisitor{Slices: func(string, []*macho.File) error {
				if held {
					return nil
				}
				held = true
				if opened := settled(&image.files); opened < 2 || int(opened) > tc.most {
					t.Errorf("opened %d files ahead of the visitor, want at most %d", opened, tc.most)
				}
				return nil
			}})
			if err != nil || int(image.files.Load()) != len(nodes) {
				t.Fatalf("opened %d of %d files, %v", image.files.Load(), len(nodes), err)
			}
		})
	}
}

func TestScanStops(t *testing.T) {
	for _, procs := range []int{1, 8} {
		setProcs(t, procs)
		for _, stopAt := range []int{0, 1, 500} {
			nodes, want := manyMachos(t)
			calls := 0
			err := scanFake(t, newFakeImage(nodes), MachoVisitor{
				Slices: func(name string, _ []*macho.File) error {
					if name != want[calls] {
						t.Errorf("call %d is for %s, want %s", calls, name, want[calls])
					}
					calls++
					if calls > stopAt {
						return errStop
					}
					return nil
				},
			})
			if !errors.Is(err, errStop) || calls != stopAt+1 {
				t.Errorf("%d calls, %v, want %d", calls, err, stopAt+1)
			}
			if !strings.Contains(err.Error(), "failed to handle macho "+want[stopAt]) {
				t.Errorf("error does not name the file: %v", err)
			}
		}
	}
}

// TestScanReadFailures checks that a file which cannot be read ends the scan in
// its turn, whoever saw the error.
func TestScanReadFailures(t *testing.T) {
	size := int64(len(machoNode(t).data))
	for name, change := range map[string]func(*fakeNode){
		"open":       func(n *fakeNode) { n.fail = errBackend },
		"magic":      func(n *fakeNode) { n.broken = errBackend },
		"parse":      func(n *fakeNode) { n.broken, n.sound = errBackend, 40 },
		"signature":  func(n *fakeNode) { n.broken, n.sound = errBackend, size-1 },
		"other file": func(n *fakeNode) { n.data, n.broken = "text", errBackend },
	} {
		t.Run(name, func(t *testing.T) {
			nodes := map[string]*fakeNode{"/a": machoNode(t), "/b": machoNode(t), "/c": machoNode(t)}
			change(nodes["/b"])
			got, err := scannedPaths(t, newFakeImage(nodes))
			if !errors.Is(err, errBackend) || !strings.Contains(err.Error(), "/b") {
				t.Errorf("error %v does not name the file or the cause", err)
			}
			if !slices.Equal(got, []string{"/a"}) {
				t.Errorf("visited %q, want only what is before the failure", got)
			}
		})
	}
	t.Run("inside the visitor", func(t *testing.T) {
		nodes := map[string]*fakeNode{"/a": machoNode(t), "/b": machoNode(t)}
		calls := 0
		err := scanFake(t, newFakeImage(nodes), MachoVisitor{
			Slices: func(_ string, slices []*macho.File) error {
				calls++
				nodes["/a"].broken = errBackend
				_, _ = slices[0].ReadAt(make([]byte, 8), 0) // as a visitor that does not care
				return nil
			},
		})
		if !errors.Is(err, errBackend) || calls != 1 {
			t.Errorf("%d calls, %v", calls, err)
		}
	})
}

// TestScanParserPanic checks that a panic in a parser, which runs in a goroutine
// of its own, reaches the caller as an error and does not end the process.
func TestScanParserPanic(t *testing.T) {
	nodes := map[string]*fakeNode{"/a": machoNode(t), "/b": machoNode(t), "/c": machoNode(t)}
	nodes["/b"].before = func() { panic("synthetic internals") }
	got, err := scannedPaths(t, newFakeImage(nodes))
	if err == nil || !strings.Contains(err.Error(), "/b") {
		t.Fatalf("error %v does not name the file", err)
	}
	if strings.Contains(err.Error(), "synthetic internals") {
		t.Errorf("error shows the value of the panic: %v", err)
	}
	if !slices.Equal(got, []string{"/a"}) {
		t.Errorf("visited %q, want only what is before the panic", got)
	}
}

func TestScanSkipsMalformed(t *testing.T) {
	le := binary.LittleEndian
	short := string(le.AppendUint32(nil, types.Magic64.Int()))
	truncated := machoNode(t).data[:20] + "\xff\xff\xff\x7f\x00\x00\x00\x00"
	past := []byte(machoNode(t).data)
	le.PutUint32(past[40:], 1<<30) // the signature is far past the end
	image := newFakeImage(map[string]*fakeNode{
		"/class": {data: "\xca\xfe\xba\xbe\x00\x00\x00\x34"}, "/empty": {}, "/short": {data: short},
		"/truncated": {data: truncated}, "/past": {data: string(past)}, "/tiny": {data: "abc"},
		"/tool": machoNode(t),
	})
	var visited, skipped []string
	err := scanFake(t, image, MachoVisitor{
		Slices: func(name string, _ []*macho.File) error {
			visited = append(visited, name)
			return nil
		},
		Skipped: func(name string, err error) { skipped = append(skipped, name) },
	})
	if err != nil || !slices.Contains(visited, "/tool") {
		t.Fatalf("visited %q, %v", visited, err)
	}
	if want := []string{"/past", "/short", "/truncated"}; !slices.Equal(skipped, want) {
		t.Errorf("skipped %q, want %q", skipped, want)
	}
}

// TestScanCleanup checks that a handle which cannot be closed is reported, also
// next to the error of a visitor that stopped early.
func TestScanCleanup(t *testing.T) {
	for _, stop := range []error{nil, errStop} {
		image := newFakeImage(map[string]*fakeNode{"/a": machoNode(t)})
		image.failShut = errBackend
		err := scanFake(t, image, MachoVisitor{Slices: func(string, []*macho.File) error { return stop }})
		if !errors.Is(err, errBackend) || errors.Is(err, errStop) != (stop != nil) {
			t.Errorf("visitor returned %v, scan %v", stop, err)
		}
	}
}

func TestScanPanicReleasesHandles(t *testing.T) {
	nodes, _ := manyMachos(t)
	defer func() {
		if recover() == nil {
			t.Error("the panic of the visitor was lost")
		}
	}()
	image := newFakeImage(nodes)
	ipsw := useImages(t, fakeImages{testDMG: image}, nil)
	_ = openTestVolumes(t, ipsw).ForEachMacho(testDMG, MachoVisitor{
		Slices: func(string, []*macho.File) error { panic("synthetic") },
	})
}
