package macho

import (
	"slices"
	"testing"

	"github.com/blacktop/go-macho/types/objc"
)

// TestMethodImports_WellFormed verifies the helper collects imports for
// the return type and every real argument (including the last one, which a prior
// off-by-one dropped), and never for the implicit self/_cmd parameters.
func TestMethodImports_WellFormed(t *testing.T) {
	o := &ObjC{}
	// - (void)doThing:(NSArray *)a with:(NSData *)b
	method := objc.Method{Types: "v32@0:8@\"NSArray\"16@\"NSData\"24"}
	owner := objc.Class{Name: "Owner", InstanceMethods: []objc.Method{method}}
	imp := o.forwardDeclarations([]objc.Class{owner}, nil)["Owner"]
	for _, want := range []string{"NSArray", "NSData"} {
		if !contains(imp.Classes, want) {
			t.Errorf("missing import %q; got Classes=%v", want, imp.Classes)
		}
	}
	if contains(imp.Classes, "id") || contains(imp.Classes, "SEL") {
		t.Errorf("self/_cmd leaked into imports: Classes=%v", imp.Classes)
	}
}

// TestMethodImports_Malformed verifies a truncated/garbage type encoding
// does not inject a bogus import (e.g. a stray "=" fragment or the "<error>"
// out-of-range sentinel becoming "@class =;" / "@protocol error;").
func TestMethodImports_Malformed(t *testing.T) {
	o := &ObjC{}
	for _, types := range []string{"v16@0:8{Foo=", "v16@0:8^^", "i16@0:8{X="} {
		owner := objc.Class{Name: "Owner", InstanceMethods: []objc.Method{{Types: types}}}
		imp := o.forwardDeclarations([]objc.Class{owner}, nil)["Owner"]
		for _, junk := range []string{"=", "<error>", "error", "{Foo", "{X"} {
			if contains(imp.Classes, junk) || contains(imp.Protos, junk) {
				t.Errorf("types %q injected bogus import %q (Classes=%v Protos=%v)", types, junk, imp.Classes, imp.Protos)
			}
		}
	}
}

func contains(s []string, v string) bool {
	return slices.Contains(s, v)
}
