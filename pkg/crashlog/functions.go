package crashlog

import (
	"sort"

	"github.com/blacktop/go-macho/types"
)

// functionTable finds the function that contains an address. When functions
// overlap, the one that was added first wins.
type functionTable struct {
	// Each run holds functions that are in address order and do not overlap, so
	// it can be searched on its own. A Mach-O's functions usually make one run.
	runs [][]types.Function
}

func (t *functionTable) add(fn types.Function) {
	if fn.EndAddr <= fn.StartAddr {
		return // contains no address
	}
	last := len(t.runs) - 1
	if last < 0 || fn.StartAddr < t.runs[last][len(t.runs[last])-1].EndAddr {
		t.runs = append(t.runs, []types.Function{fn})
		return
	}
	t.runs[last] = append(t.runs[last], fn)
}

// find returns the function whose range, end excluded, contains addr.
func (t *functionTable) find(addr uint64) (types.Function, bool) {
	for _, run := range t.runs {
		idx := sort.Search(len(run), func(i int) bool { return addr < run[i].EndAddr })
		if idx < len(run) && run[idx].StartAddr <= addr {
			return run[idx], true
		}
	}
	return types.Function{}, false
}
