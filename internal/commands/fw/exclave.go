package fw

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/bundle"
)

// ErrUnsupportedExclaveAppBundleType means the bundle parsed, but it is not an
// Exclave app-bundle layout ExtractExclaveCores can reconstruct into Mach-Os.
var ErrUnsupportedExclaveAppBundleType = errors.New("unsupported exclave app bundle type")

// ShowExclaveCores prints information about the Exclave cores in the bundle.
func ShowExclaveCores(data []byte) {
	bn, err := bundle.Parse(bytes.NewReader(data))
	if err != nil {
		fmt.Printf("failed to open bundle: %v\n", err)
		return
	}
	if !isSupportedExclaveBundle(bn) {
		fmt.Printf("%v: %d\n", ErrUnsupportedExclaveAppBundleType, bn.Type)
		return
	}
	fmt.Println(bn)
}

// ExtractExclaveCores reconstructs the bundle's cores and their assets under
// output, as <type>/<name> and <type>/<name>.<asset>, and returns their paths.
// Names that would leave output, directly or through a symlink, are an error.
func ExtractExclaveCores(data []byte, output string) ([]string, error) {
	bn, err := bundle.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("failed to open exclave bundle: %v", err)
	}
	defer bn.Close()

	if !isSupportedExclaveBundle(bn) {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedExclaveAppBundleType, bn.Type)
	}
	x := &coreExtractor{bn: bn, data: data, output: output}
	if err := x.checkNames(); err != nil {
		return nil, err
	}
	x.root, err = utils.OpenFolder(output, 0o750)
	if err != nil {
		return nil, fmt.Errorf("failed to open output directory %s: %v", output, err)
	}
	defer x.root.Close()

	for idx, bf := range bn.Files {
		if err := x.extract(idx, bf); err != nil {
			return nil, err
		}
	}
	return x.outfiles, nil
}

// coreExtractor writes the cores of one bundle below root.
type coreExtractor struct {
	bn       *bundle.Bundle
	data     []byte
	root     *os.Root
	output   string
	outfiles []string
}

// checkNames rejects the whole bundle, before anything is written, when an
// output name is not made of single path components.
func (x *coreExtractor) checkNames() error {
	for idx, bf := range x.bn.Files {
		parts := []string{bf.Type, bf.Name}
		if assetName, assets := x.assets(idx); len(assets) > 0 {
			parts = append(parts, assetName, bf.Name+"."+assetName)
		}
		for _, part := range parts {
			if err := utils.ValidatePathComponent(part); err != nil {
				return fmt.Errorf("unsafe exclave core %q/%q: %w", bf.Type, bf.Name, err)
			}
		}
	}
	return nil
}

// assets returns the assets of core idx and the name their file adds, after a
// dot, to the core's name. The first core (the kernel) has none.
func (x *coreExtractor) assets(idx int) (string, []bundle.Asset) {
	if idx == 0 || idx >= len(x.bn.Config.TOC) {
		return "", nil
	}
	entry := x.bn.Config.TOC[idx].GetEntry()
	if entry == nil {
		return "", nil
	}
	var assets []bundle.Asset
	for _, asset := range x.bn.Config.Assets {
		if entry.Type == asset.Type {
			assets = append(assets, asset)
		}
	}
	return string(entry.Name.Bytes), assets
}

// create creates or truncates name, a path relative to the output directory,
// lets write fill it and records it as an output file.
func (x *coreExtractor) create(name string, write func(*os.File, string) error) error {
	fname := filepath.Join(x.output, name)
	of, err := x.root.Create(name)
	if err != nil {
		return fmt.Errorf("failed to create file %s: %v", fname, err)
	}
	defer of.Close()
	if err := write(of, fname); err != nil {
		return err
	}
	if err := of.Close(); err != nil {
		return fmt.Errorf("failed to write data to file %s: %v", fname, err)
	}
	x.outfiles = append(x.outfiles, fname)
	return nil
}

// extract writes one core and, for all but the first, its assets.
func (x *coreExtractor) extract(idx int, bf bundle.File) error {
	if err := x.root.MkdirAll(bf.Type, 0o750); err != nil {
		dir := filepath.Join(x.output, bf.Type)
		return fmt.Errorf("failed to create directory %s: %v", dir, err)
	}
	name := filepath.Join(bf.Type, bf.Name)
	err := x.create(name, func(of *os.File, fname string) error {
		return x.writeCore(of, fname, idx, bf)
	})
	if err != nil {
		return err
	}
	return x.extractAssets(idx, name)
}

func (x *coreExtractor) writeCore(of *os.File, fname string, idx int, bf bundle.File) error {
	var m *macho.File
	var err error
	if idx == 0 { // SYSTEM/kernel
		m, err = x.writeKernelHeader(of, fname)
	} else {
		m, err = x.textMachO(fname, bf)
	}
	if err != nil {
		return err
	}
	defer m.Close()

	// write data to correct offsets
	for _, sec := range bf.Sections {
		seg := m.Segment("__" + sec.Name)
		if seg == nil { // lookup segment in MachO header
			return fmt.Errorf("failed to find segment %s for %s", sec.Name, fname)
		}
		data, err := x.read(fname, x.sectionOffset(idx, sec, seg), sec.Size)
		if err != nil {
			return err
		}
		if _, err := of.WriteAt(data, int64(seg.Offset)); err != nil {
			return fmt.Errorf("failed to write data to file %s: %v", fname, err)
		}
	}
	return nil
}

// sectionOffset returns where in the bundle the bytes of sec start. A type 4
// kernel gives TEXT no offset of its own, so it counts from the header asset.
func (x *coreExtractor) sectionOffset(idx int, sec bundle.Section, seg *macho.Segment) uint64 {
	if x.bn.Type == 4 && idx == 0 && sec.Name == "TEXT" && sec.Offset == 0 {
		return uint64(x.bn.Config.Assets[0].Offset) + seg.Offset
	}
	return sec.Offset
}

// read returns the size bytes of the bundle at offset that go into fname.
func (x *coreExtractor) read(fname string, offset, size uint64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	if length := uint64(len(x.data)); offset > length || size > length-offset {
		return nil, fmt.Errorf("failed to read data for file %s: "+
			"%d bytes at offset %d exceed the %d byte bundle", fname, size, offset, length)
	}
	return x.data[offset : offset+size], nil
}

// writeKernelHeader writes the kernel's Mach-O header asset to of and returns
// the parsed header.
func (x *coreExtractor) writeKernelHeader(of *os.File, fname string) (*macho.File, error) {
	if len(x.bn.Config.Assets) == 0 {
		return nil, fmt.Errorf("failed to find Mach-O header asset for %s", fname)
	}
	asset := x.bn.Config.Assets[0]
	data, err := x.read(fname, uint64(asset.Offset), uint64(asset.Size))
	if err != nil {
		return nil, err
	}
	m, err := parseSegments(data)
	if err != nil {
		return nil, err
	}
	// write MACHOHEADERLC to kernel
	if _, err := of.Write(data); err != nil {
		return nil, fmt.Errorf("failed to write data to file %s: %v", fname, err)
	}
	return m, nil
}

// textMachO parses the Mach-O header at the start of a core's TEXT segment.
func (x *coreExtractor) textMachO(fname string, bf bundle.File) (*macho.File, error) {
	text := bf.Segment("TEXT")
	if text == nil {
		text = bf.Segment("HEADER")
	}
	if text == nil {
		return nil, fmt.Errorf("failed to find TEXT segment")
	}
	data, err := x.read(fname, text.Offset, text.Size)
	if err != nil {
		return nil, err
	}
	return parseSegments(data)
}

func parseSegments(data []byte) (*macho.File, error) {
	m, err := macho.NewFile(bytes.NewReader(data), macho.FileConfig{
		LoadIncluding: []types.LoadCmd{types.LC_SEGMENT_64},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to parse MachO file: %v", err)
	}
	return m, nil
}

// extractAssets writes the assets belonging to the core written as name.
func (x *coreExtractor) extractAssets(idx int, name string) error {
	assetName, assets := x.assets(idx)
	for _, asset := range assets { // brkr_artifact
		aname := name + "." + assetName
		fname := filepath.Join(x.output, aname)
		// TODO: parse 'brkr_artifact' which is a map[string]any or a plist essentially
		data, err := x.read(fname, uint64(asset.Offset), uint64(asset.Size))
		if err != nil {
			return err
		}
		err = x.create(aname, func(of *os.File, fname string) error {
			if _, err := of.Write(data); err != nil {
				return fmt.Errorf("failed to write data to file %s: %v", fname, err)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func isSupportedExclaveBundle(bn *bundle.Bundle) bool {
	if bn.Type == 3 {
		return true
	}
	return bn.Type == 4 && len(bn.Files) > 0
}
