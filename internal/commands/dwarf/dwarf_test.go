package dwarf

import (
	"testing"

	dwf "github.com/blacktop/go-dwarf"
)

func TestFileAt(t *testing.T) {
	// DWARF 2-4 line tables leave slot 0 nil.
	fs := []*dwf.LineFile{nil, {Name: "main.c"}}
	for _, tc := range []struct {
		idx  int64
		want string
		ok   bool
	}{
		{-1, "", false},
		{0, "", false},
		{1, "main.c", true},
		{2, "", false},
	} {
		got, ok := fileAt(fs, tc.idx)
		if got != tc.want || ok != tc.ok {
			t.Errorf("fileAt(fs, %d) = (%q, %t), want (%q, %t)", tc.idx, got, ok, tc.want, tc.ok)
		}
	}
}
