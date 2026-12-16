package macho

import (
	"os"
	"path/filepath"
	"testing"
)

// TestUniqueHeaders checks that objects wanting the same header file or
// include guard, such as two categories named Extras on classes the image does
// not name, each get their own; that a header keeps a free file name when only
// its guard is taken, so imports of it still resolve; and that no renamed
// header takes a name another header wants for itself.
func TestUniqueHeaders(t *testing.T) {
	dir := filepath.Join("out", "Fake")
	hdrs := []*headerInfo{
		{FileName: "Extras_2.h", Name: "Extras_2"},           // a class
		{FileName: "Fake_Protocol.h", Name: "Fake_Protocol"}, // a class
		{FileName: "Fake-Protocol.h", Name: "Fake_Protocol"}, // a protocol, guard taken
		{FileName: "Fake-Protocol.h", Name: "Fake_Protocol"}, // the same protocol name again
		{FileName: "NSFake+Extras.h", Name: "NSFake_Extras"}, // a category on a named class
		{FileName: "Extras.h", Name: "Extras"},               // categories on unnamed classes
		{FileName: "Extras.h", Name: "Extras"},
		{FileName: "Extras.h", Name: "Extras"},
		{FileName: "Extras-3.h", Name: "Extras-3"},           // a category named Extras-3
		{FileName: "Odd+Name-With.h", Name: "Odd_Name-With"}, // keeps its own guard
		{FileName: "Other.h", Name: "Extras_2"},              // guard taken, file free
	}
	for _, hdr := range hdrs {
		hdr.FileName = filepath.Join(dir, hdr.FileName)
	}
	uniqueHeaders(hdrs)
	wants := []struct{ file, guard string }{
		{"Extras_2.h", "Extras_2"},
		{"Fake_Protocol.h", "Fake_Protocol"},
		{"Fake-Protocol.h", "Fake_Protocol_2"},
		{"Fake-Protocol-2.h", "Fake_Protocol_3"},
		{"NSFake+Extras.h", "NSFake_Extras"},
		{"Extras.h", "Extras"},
		{"Extras-2.h", "Extras_3"},
		{"Extras-4.h", "Extras_4"},
		{"Extras-3.h", "Extras-3"},
		{"Odd+Name-With.h", "Odd_Name-With"},
		{"Other.h", "Extras_2_2"},
	}
	for i, want := range wants {
		if got := hdrs[i].FileName; got != filepath.Join(dir, want.file) {
			t.Errorf("header %d file = %s, want %s", i, got, filepath.Join(dir, want.file))
		}
		if got := hdrs[i].Name; got != want.guard {
			t.Errorf("header %d guard = %s, want %s", i, got, want.guard)
		}
	}
}

// TestWriteHeaderError checks that a header that cannot be written is
// reported instead of skipped.
func TestWriteHeaderError(t *testing.T) {
	fname := filepath.Join(t.TempDir(), "Fake.h")
	if err := os.Mkdir(fname, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeHeader(&headerInfo{FileName: fname, Name: "Fake"}); err == nil {
		t.Fatal("writeHeader over a folder returned no error")
	}
}
