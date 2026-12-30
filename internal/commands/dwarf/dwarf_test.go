package dwarf

import (
	"encoding/binary"
	"strings"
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

func makeSyntheticDWARF(t *testing.T, corruptTail bool) *dwf.Data {
	t.Helper()
	// Abbrev 1: compile_unit (has children), 2: struct_type (name, byte_size),
	// 3: enumeration_type (name, byte_size).
	abbrev := []byte{
		1, byte(dwf.TagCompileUnit), 1, 0, 0,
		2, byte(dwf.TagStructType), 0,
		byte(dwf.AttrName), 0x08, byte(dwf.AttrByteSize), 0x0b, 0, 0,
		3, byte(dwf.TagEnumerationType), 0,
		byte(dwf.AttrName), 0x08, byte(dwf.AttrByteSize), 0x0b, 0, 0,
		0,
	}
	var body []byte
	body = append(body, 1) // compile_unit
	body = append(body, 2) // struct alpha
	body = append(body, "alpha\x00"...)
	body = append(body, 4)
	body = append(body, 3) // enum mode
	body = append(body, "mode\x00"...)
	body = append(body, 4)
	if corruptTail {
		body = append(body, 99) // unknown abbrev code triggers r.Next() error
	}
	body = append(body, 0) // end compile_unit children

	info := make([]byte, 11+len(body))
	binary.LittleEndian.PutUint32(info[0:4], uint32(7+len(body)))
	binary.LittleEndian.PutUint16(info[4:6], 4) // DWARF v4
	binary.LittleEndian.PutUint32(info[6:10], 0)
	info[10] = 8 // addrSize
	copy(info[11:], body)

	df, err := dwf.New(abbrev, nil, nil, info, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("dwf.New() error = %v", err)
	}
	return df
}

func TestAllStructsAndEnumsErrorPropagation(t *testing.T) {
	okDF := makeSyntheticDWARF(t, false)
	structs, err := allStructs(okDF)
	if err != nil || structs["alpha"] == nil {
		t.Fatalf("allStructs(valid) = (%v, %v), want alpha", structs, err)
	}
	enums, err := allEnums(okDF)
	if err != nil || enums["mode"] == nil {
		t.Fatalf("allEnums(valid) = (%v, %v), want mode", enums, err)
	}

	badDF := makeSyntheticDWARF(t, true)
	if _, err := allStructs(badDF); err == nil {
		t.Fatal("allStructs(corrupt) succeeded; want read error")
	}
	if _, err := allEnums(badDF); err == nil {
		t.Fatal("allEnums(corrupt) succeeded; want read error")
	}
}

func TestFormatType(t *testing.T) {
	enum := &dwf.EnumType{
		CommonType: dwf.CommonType{ByteSize: 4, Name: "fake_state"},
		EnumName:   "fake_state",
		Val:        []*dwf.EnumValue{{Name: "STATE_OK", Val: 0}},
	}
	base := &dwf.UintType{BasicType: dwf.BasicType{CommonType: dwf.CommonType{Name: "uint32_t"}}}

	cases := []struct {
		name    string
		tag     dwf.Tag
		typ     dwf.Type
		want    string
		wantOK  bool
		wantErr bool
	}{
		{
			name:   "typedef enum keeps full enum body",
			tag:    dwf.TagTypedef,
			typ:    &dwf.TypedefType{Name: "fake_state_t", Type: enum},
			want:   "typedef " + enum.String() + " fake_state_t;",
			wantOK: true,
		},
		{
			name:   "typedef scalar uses underlying name",
			tag:    dwf.TagTypedef,
			typ:    &dwf.TypedefType{Name: "fake_u32_t", Type: base},
			want:   "typedef uint32_t fake_u32_t;",
			wantOK: true,
		},
		{
			name:   "incomplete struct is skipped",
			tag:    dwf.TagStructType,
			typ:    &dwf.StructType{StructName: "opaque", Incomplete: true},
			wantOK: false,
		},
		{
			name:    "unsupported type returns error",
			tag:     dwf.TagBaseType,
			typ:     base,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		got, ok, err := formatType(tc.tag, tc.typ, false)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err = %v, wantErr=%t", tc.name, err, tc.wantErr)
		}
		if ok != tc.wantOK || got != tc.want {
			t.Fatalf("%s: got (%q, %t), want (%q, %t)", tc.name, got, ok, tc.want, tc.wantOK)
		}
		if tc.name == "typedef enum keeps full enum body" && !strings.Contains(got, "STATE_OK") {
			t.Fatalf("%s: enum members missing from %q", tc.name, got)
		}
	}
}
