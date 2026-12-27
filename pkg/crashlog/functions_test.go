package crashlog

import (
	"math/rand/v2"
	"testing"

	"github.com/blacktop/go-macho/types"
)

// scanFunctions is the plain definition of functionTable.find.
func scanFunctions(funcs []types.Function, addr uint64) (types.Function, bool) {
	for _, fn := range funcs {
		if fn.StartAddr <= addr && addr < fn.EndAddr {
			return fn, true
		}
	}
	return types.Function{}, false
}

func checkFunctionTable(t *testing.T, funcs []types.Function, limit uint64) {
	t.Helper()
	table := &functionTable{}
	for _, fn := range funcs {
		table.add(fn)
	}
	for addr := range limit {
		want, wantOK := scanFunctions(funcs, addr)
		if got, ok := table.find(addr); got != want || ok != wantOK {
			t.Fatalf("find(%#x) = %+v, %t; want %+v, %t in %+v", addr, got, ok, want, wantOK, funcs)
		}
	}
}

func TestFunctionTableFind(t *testing.T) {
	for name, funcs := range map[string][]types.Function{
		"empty": nil,
		"adjacent with a gap": {
			{Name: "a", StartAddr: 0x10, EndAddr: 0x20},
			{Name: "b", StartAddr: 0x20, EndAddr: 0x30},
			{Name: "c", StartAddr: 0x40, EndAddr: 0x41},
		},
		"image that contains the next ones": {
			{Name: "a", StartAddr: 0x10, EndAddr: 0x20},
			{Name: "outer", StartAddr: 0x20, EndAddr: 0x70},
			{Name: "b", StartAddr: 0x08, EndAddr: 0x18},
			{Name: "c", StartAddr: 0x60, EndAddr: 0x80},
		},
		"same start": {
			{Name: "short", StartAddr: 0x10, EndAddr: 0x20},
			{Name: "long", StartAddr: 0x10, EndAddr: 0x30},
			{Name: "short again", StartAddr: 0x10, EndAddr: 0x20},
		},
		"without addresses": {
			{Name: "nothing", StartAddr: 0x10, EndAddr: 0x10},
			{Name: "backwards", StartAddr: 0x20, EndAddr: 0x08},
			{Name: "a", StartAddr: 0x10, EndAddr: 0x18},
		},
	} {
		t.Run(name, func(t *testing.T) { checkFunctionTable(t, funcs, 0x90) })
	}
}

func TestFunctionTableMatchesScan(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		funcs := make([]types.Function, rng.IntN(12))
		for i := range funcs {
			start := rng.Uint64N(64)
			funcs[i] = types.Function{StartAddr: start, EndAddr: start + rng.Uint64N(16)}
		}
		checkFunctionTable(t, funcs, 90)
	}
}

func TestFunctionTableSearchesImagesOnce(t *testing.T) {
	table := &functionTable{}
	for image := range uint64(3) {
		// the images go down in memory, each with its functions in order
		base := 0x10000 * (3 - image)
		for i := range uint64(100) {
			table.add(types.Function{StartAddr: base + 16*i, EndAddr: base + 16*i + 16})
		}
	}
	if len(table.runs) != 3 {
		t.Errorf("three ordered images make %d runs, want 3", len(table.runs))
	}
}
