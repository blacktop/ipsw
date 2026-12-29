package macho

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blacktop/go-macho/types/objc"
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

func TestForwardDeclarationsSplitsLocalAndExternal(t *testing.T) {
	o := &ObjC{baseFWs: map[string][]string{}}
	classes := []objc.Class{
		{Name: "Base"},
		{Name: "Child", SuperClass: "Base", Protocols: []objc.Protocol{
			{Name: "LocalProto"}, {Name: "OtherProto"},
		}},
	}
	protos := []objc.Protocol{{Name: "LocalProto"}}
	imps, err := o.forwardDeclarations(classes, protos)
	if err != nil {
		t.Fatal(err)
	}
	got := imps["Child"]
	if want := []string{"Base.h", "LocalProto-Protocol.h"}; !slices.Equal(got.Locals, want) {
		t.Errorf("Locals = %v, want %v", got.Locals, want)
	}
	if want := []string{"OtherProto"}; !slices.Equal(got.Protos, want) {
		t.Errorf("Protos = %v, want %v", got.Protos, want)
	}
}

func TestFillImportsForTypeUsesDeclaredNames(t *testing.T) {
	o := &ObjC{}
	names := newObjCNames(
		[]objc.Class{{Name: "Local"}, {Name: "Owner"}},
		[]objc.Protocol{{Name: "Near"}})
	var imp Imports
	for _, typ := range []string{"Local *", "Owner *", "Remote *", "id <Near, Far>"} {
		if err := o.fillImportsForType(typ, declOwner{class: "Owner"}, names, &imp); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"Local.h", "Near-Protocol.h"}; !slices.Equal(imp.Locals, want) {
		t.Errorf("Locals = %v, want %v", imp.Locals, want)
	}
	if want := []string{"Remote"}; !slices.Equal(imp.Classes, want) {
		t.Errorf("Classes = %v, want %v", imp.Classes, want)
	}
	if want := []string{"Far"}; !slices.Equal(imp.Protos, want) {
		t.Errorf("Protos = %v, want %v", imp.Protos, want)
	}
}

// protocolHeaders has no Mach-O to read: it writes the protocols it is given.
func TestProtocolHeadersUsesParsedProtocols(t *testing.T) {
	o := &ObjC{
		conf:    &ObjcConfig{Name: "Kit"},
		baseFWs: map[string][]string{"protocols": {"NSCopying"}},
	}
	protos := []objc.Protocol{{Name: "Mine", Ptr: 1}, {Name: "Mine", Ptr: 1}, {Name: "NSCopying"}}
	imps := map[string]Imports{"Mine-Protocol": {Protos: []string{"Other"}}}
	got := o.protocolHeaders(protos, imps, headerMeta{})
	if len(got) != 1 || got[0].Name != "Mine_Protocol" {
		t.Fatalf("headers = %v", got)
	}
	if !slices.Equal(got[0].Imports.Protos, []string{"Other"}) {
		t.Errorf("Imports = %v", got[0].Imports)
	}
}

// Names come from the Mach-O being dumped, which must not choose where headers go.
func TestHeaderNamesStayInOutputFolder(t *testing.T) {
	o := &ObjC{conf: &ObjcConfig{Name: "Kit", Output: "out"}}
	want := filepath.Join("out", "Kit")
	for _, file := range []string{"../../x.h", `..\..\x.h`, "Cls+../../../x.h", "a\x00b.h"} {
		got := o.newHeader(headerMeta{}, file, "x", "").FileName
		if filepath.Dir(got) != want || strings.ContainsAny(filepath.Base(got), "\\\x00") {
			t.Errorf("header %q written to %q, want a file in %q", file, got, want)
		}
	}
	for _, id := range []string{"..", "/usr/lib/..", ".", "", "/"} {
		o.useDylibName(id)
		if o.conf.Name != "Kit" {
			t.Fatalf("dylib ID %q renamed the output folder to %q", id, o.conf.Name)
		}
	}
	o.useDylibName("/System/Library/Frameworks/UIKit.framework/UIKit")
	if o.conf.Name != "UIKit" {
		t.Fatalf("output folder = %q, want UIKit", o.conf.Name)
	}
}

func TestPropAccessorsUnnamedProperty(t *testing.T) {
	names, setters := propAccessors([]objc.Property{{Name: "size"}, {Name: ""}})
	if want := []string{"", "size"}; !slices.Equal(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}
	if want := []string{"setSize:"}; !slices.Equal(setters, want) {
		t.Errorf("setters = %q, want %q", setters, want)
	}
}

func TestWriteHeaderKeepsLongNamesApart(t *testing.T) {
	dir := t.TempDir()
	prefix := strings.Repeat("a", 300)
	written := make(map[string]string)
	for _, tail := range []string{"One", "Two"} {
		hdr := &headerInfo{
			FileName: filepath.Join(dir, prefix+tail+".h"),
			Name:     tail,
			Object:   "@interface " + tail,
		}
		if err := writeHeader(hdr); err != nil {
			t.Fatal(err)
		}
		written[hdr.FileName] = hdr.Object
	}
	if len(written) != 2 {
		t.Fatalf("two long names share a file: %v", written)
	}
	for fname, object := range written {
		data, err := os.ReadFile(fname)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), object) {
			t.Errorf("%s does not hold %q", fname, object)
		}
	}
	if got := shortHeaderName("ab"); !strings.HasPrefix(got, "ab-") {
		t.Errorf("shortHeaderName(ab) = %q", got)
	}
}
