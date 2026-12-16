package macho

import (
	"path/filepath"
	"testing"
)

// TestHeaderFilesClaim checks that objects wanting the same header file, such
// as two categories named Extras on classes the image does not name, each get
// their own file and include guard.
func TestHeaderFilesClaim(t *testing.T) {
	dir := filepath.Join("out", "Fake")
	files := make(headerFiles)
	wants := []struct{ in, file, guard string }{
		{"Extras.h", "Extras.h", "Extras"},
		{"Extras.h", "Extras-2.h", "Extras_2"},
		{"Extras-2.h", "Extras-2-2.h", "Extras_2_2"},
		{"Extras.h", "Extras-3.h", "Extras_3"},
		{"NSFake+Extras.h", "NSFake+Extras.h", "NSFake_Extras"},
		{"Fake-Protocol.h", "Fake-Protocol.h", "Fake_Protocol"},
		{"Fake-Protocol.h", "Fake-Protocol-2.h", "Fake_Protocol_2"},
	}
	for _, want := range wants {
		got := files.claim(filepath.Join(dir, want.in))
		if got != filepath.Join(dir, want.file) {
			t.Errorf("claim(%s) = %s, want %s", want.in, got, filepath.Join(dir, want.file))
		}
		if guard := headerGuard(got); guard != want.guard {
			t.Errorf("headerGuard(%s) = %s, want %s", got, guard, want.guard)
		}
	}
}
