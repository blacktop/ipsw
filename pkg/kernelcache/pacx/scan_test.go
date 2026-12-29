package pacx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/blacktop/go-macho"
	mtypes "github.com/blacktop/go-macho/types"
)

func TestFunctionsForScanFallsBackToGeneratedStarts(t *testing.T) {
	t.Parallel()

	called := false
	funcs, err := functionsForScan(nil, func() ([]mtypes.Function, error) {
		called = true
		return []mtypes.Function{
			{StartAddr: 0xfffffe0007101000, EndAddr: 0xfffffe0007101100},
			{StartAddr: 0xfffffe0007100000, EndAddr: 0xfffffe0007100100},
		}, nil
	})
	if err != nil {
		t.Fatalf("functionsForScan: %v", err)
	}
	if !called {
		t.Fatal("GenerateFunctionStarts fallback was not called")
	}
	if len(funcs) != 2 || funcs[0].StartAddr != 0xfffffe0007100000 || funcs[1].StartAddr != 0xfffffe0007101000 {
		t.Fatalf("functions not generated and sorted: %+v", funcs)
	}
}

func TestFunctionsForScanKeepsDirectStarts(t *testing.T) {
	t.Parallel()

	direct := []mtypes.Function{{StartAddr: 0xfffffe0007100000, EndAddr: 0xfffffe0007100100}}
	funcs, err := functionsForScan(direct, func() ([]mtypes.Function, error) {
		t.Fatal("GenerateFunctionStarts should not be called when direct starts exist")
		return nil, nil
	})
	if err != nil {
		t.Fatalf("functionsForScan: %v", err)
	}
	if len(funcs) != 1 || funcs[0].StartAddr != direct[0].StartAddr {
		t.Fatalf("direct functions changed: %+v", funcs)
	}
}

func TestFunctionsForScanReturnsGeneratedError(t *testing.T) {
	t.Parallel()

	want := errors.New("no prologues")
	if _, err := functionsForScan(nil, func() ([]mtypes.Function, error) { return nil, want }); err == nil {
		t.Fatal("functionsForScan returned nil error")
	} else if !errors.Is(err, want) {
		t.Fatalf("functionsForScan error = %v, want wrapping %v", err, want)
	}
}

func TestCollectFilesetImageFuncsReturnsCollectionError(t *testing.T) {
	t.Parallel()

	want := errors.New("no function starts")
	_, err := collectFilesetImageFuncs(
		[]*macho.FilesetEntry{{EntryID: "com.apple.driver.Example"}},
		func(string) (*macho.File, error) { return &macho.File{}, nil },
		func(string, *macho.File) ([]imageFunc, error) { return nil, want },
	)
	if !errors.Is(err, want) {
		t.Fatalf("collectFilesetImageFuncs error = %v, want wrapping %v", err, want)
	}
}

const textAddr = uint64(0x100000000)

// syntheticMachO has one __TEXT segment with a code section of three functions
// and two words of non-code data after it.
func syntheticMachO(t *testing.T) *macho.File {
	t.Helper()
	const textOff, textSize, dataSize, linkOff = 0x200, 0x40, 0x8, 0x300
	starts := []byte{0x80, 0x04, 0x10, 0x20, 0x00}
	name := func(s string) (out [16]byte) {
		copy(out[:], s)
		return out
	}
	var buf bytes.Buffer
	for _, v := range []any{
		[]uint32{0xfeedfacf, 0x100000c, 0, 2, 3, 72 + 2*80 + 72 + 16, 0, 0},
		mtypes.Segment64{
			LoadCmd: mtypes.LC_SEGMENT_64, Len: 72 + 2*80, Name: name("__TEXT"),
			Addr: textAddr, Memsz: linkOff, Filesz: linkOff, Maxprot: 5, Prot: 5, Nsect: 2,
		},
		mtypes.Section64{
			Name: name("__text"), Seg: name("__TEXT"), Addr: textAddr + textOff,
			Size: textSize, Offset: textOff, Flags: 0x80000400,
		},
		mtypes.Section64{
			Name: name("__const"), Seg: name("__TEXT"), Addr: textAddr + textOff + textSize,
			Size: dataSize, Offset: textOff + textSize,
		},
		mtypes.Segment64{
			LoadCmd: mtypes.LC_SEGMENT_64, Len: 72, Name: name("__LINKEDIT"), Addr: textAddr + linkOff,
			Memsz: 0x100, Offset: linkOff, Filesz: 0x100, Maxprot: 1, Prot: 1,
		},
		[]uint32{uint32(mtypes.LC_FUNCTION_STARTS), 16, linkOff, uint32(len(starts))},
	} {
		if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	image := make([]byte, linkOff+0x100)
	copy(image, buf.Bytes())
	for i := textOff; i < textOff+textSize+dataSize; i++ {
		image[i] = byte(i)
	}
	copy(image[linkOff:], starts)
	m, err := macho.NewFile(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFuncBodiesMatchGetFunctionData(t *testing.T) {
	t.Parallel()
	m := syntheticMachO(t)
	bodies, err := funcBodiesFor("image", m)
	if err != nil || len(bodies) != 3 {
		t.Fatalf("funcBodiesFor() = %+v, %v; want three functions", bodies, err)
	}
	for i, fn := range m.GetFunctions() {
		want, err := m.GetFunctionData(fn)
		if err != nil || bodies[i].body.Addr != fn.StartAddr || !bytes.Equal(bodies[i].body.Code, want) {
			t.Errorf("function %d = %+v, want %x at %#x, %v", i, bodies[i], want, fn.StartAddr, err)
		}
	}

	const code = textAddr + 0x200
	reader := codeReader{m: m, sections: make(map[*mtypes.Section][]byte)}
	for _, tt := range []struct {
		name       string
		start, end uint64
	}{
		{"last", code + 0x30, code + 0x40},
		{"straddles end", code + 0x38, code + 0x48},
		{"outside code", code + 0x40, code + 0x48},
		{"empty", code, code},
		{"unmapped", textAddr + 0x10000, textAddr + 0x10010},
	} {
		fn := mtypes.Function{StartAddr: tt.start, EndAddr: tt.end}
		want, wantErr := m.GetFunctionData(fn)
		got, err := reader.function(fn)
		if (err != nil) != (wantErr != nil) || !bytes.Equal(got, want) {
			t.Errorf("%s: function() = %x, %v; want %x, %v", tt.name, got, err, want, wantErr)
		}
	}
	if len(reader.sections) != 1 {
		t.Errorf("read %d sections, want the one code section", len(reader.sections))
	}
}
