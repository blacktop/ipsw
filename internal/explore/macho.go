package explore

import (
	"errors"
	"fmt"
	"strings"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/magic"
)

// MachO is one architecture of a Mach-O file: its header and load commands.
type MachO struct {
	Arch     string // as `ipsw macho info --arch` takes it: arm64e, x86_64
	Magic    string
	Type     string
	CPU      string
	Flags    string
	LoadSize uint32
	Commands []MachOCommand
}

// MachOCommand is one load command. Detail is what `ipsw macho info` prints
// after the command's name; a segment command has Segment set in its place.
type MachOCommand struct {
	Name    string
	Detail  string
	Segment *MachOSegment
}

// MachOSegment is a segment command and the sections it maps.
type MachOSegment struct {
	Name     string
	Prot     string
	Addr     uint64
	MemSize  uint64
	Offset   uint64
	Flags    string
	Sections []MachOSection
}

// MachOSection is one section of a segment.
type MachOSection struct {
	Name   string
	Addr   uint64
	Size   uint64
	Offset uint32
	Flags  string
}

// isMachO reports whether content starts as a Mach-O or universal file.
func isMachO(content *Content) bool {
	var head [4]byte
	if _, err := content.ReadAt(head[:], 0); err != nil {
		return false
	}
	ok, _ := magic.IsMachOData(head[:])
	return ok
}

// readMachO reads the header and load commands of a Mach-O file, one for
// each architecture of a universal file.
func readMachO(content *Content) ([]MachO, error) {
	fat, err := macho.NewFatFileWithConfig(content, macho.FatConfig{LargeImages: true})
	switch {
	case errors.Is(err, macho.ErrNotFat):
		file, err := macho.NewFile(content)
		if err != nil {
			return nil, fmt.Errorf("reading the load commands: %w", err)
		}
		return []MachO{describeMachO(file)}, nil
	case err != nil:
		return nil, fmt.Errorf("reading the universal header: %w", err)
	}
	arches := make([]MachO, 0, len(fat.Arches))
	for _, arch := range fat.Arches {
		arches = append(arches, describeMachO(arch.File))
	}
	return arches, nil
}

func describeMachO(f *macho.File) MachO {
	cpu := f.CPU.String() + ", " + f.SubCPU.String(f.CPU)
	if caps := f.SubCPU.Capabilities(f.CPU); caps != "" {
		cpu += " caps: " + caps
	}
	m := MachO{
		Arch:     strings.ToLower(f.SubCPU.String(f.CPU)),
		Magic:    f.Magic.String(),
		Type:     f.Type.String(),
		CPU:      cpu,
		Flags:    f.Flags.String(),
		LoadSize: f.SizeCommands,
		Commands: make([]MachOCommand, 0, len(f.Loads)),
	}
	for _, load := range f.Loads {
		command := MachOCommand{Name: load.Command().String()}
		if segment, ok := load.(*macho.Segment); ok {
			command.Segment = describeSegment(f, segment)
		} else {
			command.Detail = load.String()
		}
		m.Commands = append(m.Commands, command)
	}
	return m
}

func describeSegment(f *macho.File, segment *macho.Segment) *MachOSegment {
	out := &MachOSegment{
		Name:    segment.Name,
		Prot:    segment.Prot.String(),
		Addr:    segment.Addr,
		MemSize: segment.Memsz,
		Offset:  segment.Offset,
		Flags:   strings.TrimSpace(segment.Flag.String()),
	}
	first := min(uint64(segment.Firstsect), uint64(len(f.Sections)))
	last := min(first+uint64(segment.Nsect), uint64(len(f.Sections)))
	for _, section := range f.Sections[first:last] {
		flags := strings.TrimSpace(section.Flags.Attributes())
		if !section.Flags.IsRegular() {
			flags = strings.TrimSpace(flags + " (" + section.Flags.String() + ")")
		}
		out.Sections = append(out.Sections, MachOSection{
			Name:   section.Name,
			Addr:   section.Addr,
			Size:   section.Size,
			Offset: section.Offset,
			Flags:  flags,
		})
	}
	return out
}
