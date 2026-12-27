package crashlog

import (
	"bytes"
	"encoding/binary"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/pkg/signature"
)

const (
	fakeKernelBase  = 0xfffffe0007004000
	fakeProcessBase = 0x100000000
	fakeSlide       = 0x4000000
)

// writePanicMacho writes a Mach-O with functions at +0x800, +0x840 and +0x880, up
// to +0x8c0, of which the first two have the symbols <prefix>_first and
// <prefix>_second.
func writePanicMacho(t *testing.T, path string, uuid types.UUID, base uint64, prefix string) {
	t.Helper()
	data := make([]byte, 0x1000)
	put := func(off int, value any) int {
		t.Helper()
		n, err := binary.Encode(data[off:], binary.LittleEndian, value)
		if err != nil {
			t.Fatal(err)
		}
		return off + n
	}
	segment := types.Segment64{LoadCmd: types.LC_SEGMENT_64, Len: 72 + 2*80,
		Addr: base, Memsz: 0x1000, Filesz: 0x1000, Nsect: 2}
	copy(segment.Name[:], "__TEXT")
	text := types.Section64{Addr: base + 0x800, Size: 0xc0, Offset: 0x800,
		Flags: types.PURE_INSTRUCTIONS}
	copy(text.Name[:], "__text")
	copy(text.Seg[:], "__TEXT")
	constants := types.Section64{Addr: base + 0xa00, Size: 0x100, Offset: 0xa00}
	copy(constants.Name[:], "__const")
	copy(constants.Seg[:], "__TEXT")
	strtab := "\x00_" + prefix + "_first\x00_" + prefix + "_second\x00"
	second := uint32(len("\x00_" + prefix + "_first\x00"))

	off := 0
	for _, value := range []any{
		types.FileHeader{Magic: types.Magic64, CPU: types.CPUArm64, Type: types.MH_EXECUTE,
			NCommands: 4, SizeCommands: segment.Len + 24 + 24 + 16},
		segment, text, constants,
		types.UUIDCmd{LoadCmd: types.LC_UUID, Len: 24, UUID: uuid},
		types.SymtabCmd{LoadCmd: types.LC_SYMTAB, Len: 24,
			Symoff: 0xc00, Nsyms: 2, Stroff: 0xd00, Strsize: uint32(len(strtab))},
		types.LinkEditDataCmd{LoadCmd: types.LC_FUNCTION_STARTS, Len: 16, Offset: 0xe00, Size: 8},
	} {
		off = put(off, value)
	}
	copy(data[0x800:], bytes.Repeat([]byte{0x1f, 0x20, 0x03, 0xd5}, 0x30)) // nop
	put(0x808, uint32(0x9400000e))                                         // bl +0x840
	copy(data[0xa00:], "Darwin Kernel Version 27.0.0: Mon Jun  1 12:00:00 PDT 2026; "+
		"root:xnu-1.0.0~1/RELEASE_ARM64_FAKE\x00")
	off = put(0xc00, types.Nlist64{Name: 1, Type: types.N_SECT | types.N_EXT, Sect: 1,
		Value: base + 0x800})
	put(off, types.Nlist64{Name: second, Type: types.N_SECT | types.N_EXT, Sect: 1,
		Value: base + 0x840})
	copy(data[0xd00:], strtab)
	copy(data[0xe00:], []byte{0x80, 0x10, 0x40, 0x40, 0})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// panicReport returns a synthetic report and the folder of its process's Mach-O.
func panicReport(t *testing.T) (i *Ips, extras string) {
	t.Helper()
	extras = t.TempDir()
	writePanicMacho(t, filepath.Join(extras, "fake"), types.UUID{2}, fakeProcessBase, "fake")
	type offsets [][2]uint64 // an image index and an offset into the image
	frames := func(images offsets) (frames []PanicFrame) {
		for _, image := range images {
			frames = append(frames, PanicFrame{
				ImageIndex: image[0], ImageOffset: image[1], ImageName: "image_"})
		}
		return frames
	}
	return &Ips{
		Config: &Config{ExtrasDir: extras, Peek: true, PeekCount: 3},
		Payload: IPSPayload{
			PanicString: "panic(cpu 0 caller 0x1): fake\n" +
				"KernelCache slide: 0x0000000000004000\n" +
				"Kernel UUID: 01000000-0000-0000-0000-000000000000\n" +
				"Panicked task 0x1: 1 pages, 1 threads: pid 42: fake\n" +
				"Panicked thread: 0x2, backtrace: 0x3, tid: 7\n",
			BinaryImages: []BinaryImage{
				{Source: "Absolute"},
				{Source: "KernelCache", Base: fakeKernelBase},
				{Source: "Process", Base: fakeProcessBase + fakeSlide, UUID: types.UUID{2}.String()},
				{Source: "Process", Base: 0x5000, UUID: types.UUID{3}.String()},
			},
			ProcessByPid: map[int]Process{42: {Name: "fake", ThreadByID: map[int]Thread{7: {
				UserFrames: frames(offsets{{0, 0x10}, {2, 0x800}, {2, 0x87c}, {2, 0x8bc},
					{2, 0x8c0}, {3, 0x10}, {9, 0x10}}),
				KernelFrames: frames(offsets{{1, 0x7fc}, {1, 0x808}, {1, 0x840}, {1, 0x8bf},
					{1, 0xa00}, {1, 0x9000}, {3, 0x10}}),
			}}}},
		},
	}, extras
}

type frameWant struct {
	symbol   string
	location uint64
	name     string
}

func checkFrames(t *testing.T, kind string, frames []PanicFrame, want []frameWant) {
	t.Helper()
	for i, frame := range frames {
		if got := (frameWant{frame.Symbol, frame.SymbolLocation, frame.ImageName}); got != want[i] {
			t.Errorf("%s frame %d = %+v, want %+v", kind, i, got, want[i])
		}
	}
}

// checkPeek checks that got holds the three instructions that want describes.
func checkPeek(t *testing.T, got, want PanicFrame) {
	t.Helper()
	if len(got.PeekBytes) != 12 || got.PeekAddr != want.PeekAddr ||
		got.PeekFrameIdx != want.PeekFrameIdx || !maps.Equal(got.PeekSymbols, want.PeekSymbols) {
		t.Errorf("peek = %+v, want %+v", got, want)
	}
}

func TestSymbolicate210Frames(t *testing.T) {
	i, extras := panicReport(t)
	kernel := filepath.Join(t.TempDir(), "kernelcache.fake")
	writePanicMacho(t, kernel, types.UUID{1}, fakeKernelBase, "kernel")
	if err := i.Symbolicate210(kernel, nil, ""); err != nil {
		t.Fatal(err)
	}

	thread := i.Payload.ProcessByPid[42].ThreadByID[7]
	fake := filepath.Join(extras, "fake")
	checkFrames(t, "user", thread.UserFrames, []frameWant{
		{"", 0, "absolute"},
		{"_fake_first", 0, fake},
		{"_fake_second", 0x3c, fake},
		{"func_104000880", 0x3c, fake},
		{"", 0, fake},
		{"", 0, "image_ (probably fake)"},
		{"", 0, "image_"},
	})
	checkFrames(t, "kernel", thread.KernelFrames, []frameWant{
		{"__TEXT", 0, "kernelcache"},
		{"_kernel_first", 8, "kernelcache"},
		{"_kernel_second", 0, "kernelcache"},
		{"func_fffffe0007004880", 0x3f, "kernelcache"},
		{"__TEXT.__const", 0, "kernelcache"},
		{"???", 0, "kernelcache"},
		{"", 0, "image_ (maybe a kext)"},
	})

	checkPeek(t, thread.KernelFrames[1], PanicFrame{
		PeekAddr: fakeKernelBase + 0x804, PeekFrameIdx: 1,
		PeekSymbols: map[uint64]string{fakeKernelBase + 0x840: "_kernel_second"}})
	checkPeek(t, thread.UserFrames[1], PanicFrame{PeekAddr: fakeProcessBase + fakeSlide + 0x800,
		PeekSymbols: map[uint64]string{fakeProcessBase + fakeSlide + 0x840: "_fake_second"}})
	if _, err := os.Stat(kernel); err != nil {
		t.Errorf("the supplied kernelcache is gone: %v", err)
	}
}

// unnameFirstSymbol gives the first symbol of a writePanicMacho file no name.
func unnameFirstSymbol(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(data[0xc00:], 0)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// dropFunctionStarts turns a writePanicMacho file into one that, like a dSYM, has
// the UUID and symbols of the binary but no functions.
func dropFunctionStarts(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(data[16:], 3)         // NCommands
	binary.LittleEndian.PutUint32(data[20:], 232+24+24) // SizeCommands
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSymbolicate210WithDSYM(t *testing.T) {
	i, extras := panicReport(t)
	dsym := filepath.Join(extras, "fake.dSYM") // is visited after the binary
	writePanicMacho(t, dsym, types.UUID{2}, fakeProcessBase, "fake")
	dropFunctionStarts(t, dsym)
	if err := i.Symbolicate210("", nil, ""); err != nil {
		t.Fatal(err)
	}
	frames := i.Payload.ProcessByPid[42].ThreadByID[7].UserFrames[1:3]
	checkFrames(t, "user", frames, []frameWant{
		{"_fake_first", 0, dsym},
		{"_fake_second", 0x3c, dsym},
	})
}

func TestSymbolicate210EmptySymbolName(t *testing.T) {
	i, extras := panicReport(t)
	i.Config.Peek = false
	fake := filepath.Join(extras, "fake")
	unnameFirstSymbol(t, fake)
	kernel := filepath.Join(t.TempDir(), "kernelcache.fake")
	writePanicMacho(t, kernel, types.UUID{1}, fakeKernelBase, "kernel")
	unnameFirstSymbol(t, kernel)
	if err := i.Symbolicate210(kernel, nil, ""); err != nil {
		t.Fatal(err)
	}
	thread := i.Payload.ProcessByPid[42].ThreadByID[7]
	checkFrames(t, "user", thread.UserFrames[1:4], []frameWant{
		{"", 0, fake}, {"_fake_second", 0x3c, fake}, {"func_104000880", 0x3c, fake}})
	checkFrames(t, "kernel", thread.KernelFrames[1:4], []frameWant{
		{"", 8, "kernelcache"}, {"_kernel_second", 0, "kernelcache"},
		{"func_fffffe0007004880", 0x3f, "kernelcache"}})
}

// The signature's name for a function applies only when it has no symbol.
func TestAddKernelFunctionsEmptySymbolName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kernelcache.fake")
	writePanicMacho(t, path, types.UUID{1}, fakeKernelBase, "kernel")
	unnameFirstSymbol(t, path)
	m, err := macho.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	smap := signature.SymbolMap{
		fakeKernelBase + 0x800: "signature_first", fakeKernelBase + 0x880: "signature_third"}
	for _, tc := range []struct {
		inFileset bool
		first     string
	}{{false, ""}, {true, "func_fffffe0007004800"}} {
		functions := &functionTable{}
		addKernelFunctions(functions, m, smap, tc.inFileset)
		for offset, want := range map[uint64]string{
			0x800: tc.first, 0x840: "_kernel_second", 0x880: "signature_third"} {
			if fn, ok := functions.find(fakeKernelBase + offset); !ok || fn.Name != want {
				t.Errorf("fileset %t: function at +%#x = %q, %t, want %q",
					tc.inFileset, offset, fn.Name, ok, want)
			}
		}
	}
}

func TestSymbolicate210WithoutKernel(t *testing.T) {
	i, _ := panicReport(t)
	if err := i.Symbolicate210("", nil, ""); err != nil {
		t.Fatal(err)
	}
	thread := i.Payload.ProcessByPid[42].ThreadByID[7]
	if got := thread.UserFrames[1].Symbol; got != "_fake_first" {
		t.Errorf("user frame symbol = %q", got)
	}
	if got := thread.KernelFrames[1]; got.Symbol != "" || got.ImageOffset != 0x808 {
		t.Errorf("kernel frame = %+v, want it left raw", got)
	}
	if img := i.Payload.BinaryImages[1]; img.Name != "kernelcache" || img.Slide != 0x4000 {
		t.Errorf("kernel image = %+v", img)
	}
}
