package dwarf

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"

	"github.com/apex/log"
	dwf "github.com/blacktop/go-dwarf"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/utils"
)

type Config struct {
	Markdown    bool
	Color       bool
	DiffTool    string
	ShowOffsets bool
}

func GetAllStructs(path string) (map[string]*dwf.StructType, error) {
	m, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer m.Close()

	df, err := m.DWARF()
	if err != nil {
		return nil, err
	}

	return allStructs(df)
}

func allStructs(df *dwf.Data) (map[string]*dwf.StructType, error) {
	types := make(map[string]*dwf.StructType)
	r := df.Reader()

	for {
		entry, err := r.Next()
		if err != nil {
			return nil, fmt.Errorf("failed to read DWARF entry: %w", err)
		}
		if entry == nil {
			return types, nil
		}
		if entry.Tag != dwf.TagStructType {
			continue
		}
		typ, err := df.Type(entry.Offset)
		if err != nil {
			continue
		}
		st, ok := typ.(*dwf.StructType)
		if !ok || st.Incomplete {
			continue
		}
		types[st.StructName] = st
	}
}

func GetAllEnums(path string) (map[string]*dwf.EnumType, error) {
	m, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer m.Close()

	df, err := m.DWARF()
	if err != nil {
		return nil, err
	}

	return allEnums(df)
}

func allEnums(df *dwf.Data) (map[string]*dwf.EnumType, error) {
	enums := make(map[string]*dwf.EnumType)
	r := df.Reader()

	for {
		entry, err := r.Next()
		if err != nil {
			return nil, fmt.Errorf("failed to read DWARF entry: %w", err)
		}
		if entry == nil {
			return enums, nil
		}
		if entry.Tag != dwf.TagEnumerationType {
			continue
		}
		typ, err := df.Type(entry.Offset)
		if err != nil {
			continue
		}
		enum, ok := typ.(*dwf.EnumType)
		if !ok {
			continue
		}
		enums[enum.EnumName] = enum
	}
}

func fileAt(fs []*dwf.LineFile, idx int64) (string, bool) {
	if idx < 0 || idx >= int64(len(fs)) || fs[idx] == nil {
		return "", false
	}
	return fs[idx].Name, true
}

func GetName(path, name string) (nameMap map[string]*dwf.FuncType, err error) {
	nameMap = make(map[string]*dwf.FuncType)

	m, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer m.Close()

	df, err := m.DWARF()
	if err != nil {
		return nil, err
	}

	r := df.Reader()

	var nameOffs []dwf.Offset

	off, err := df.LookupName(name)
	if err != nil {
		if !errors.Is(err, dwf.ErrHashNotFound) {
			return nil, fmt.Errorf("failed to find name %s: %v", name, err)
		}
		offs, err := df.LookupDebugName(name)
		if err != nil {
			return nil, fmt.Errorf("failed to find debug name %s: %v", name, err)
		}
		if len(offs) > 1 {
			log.Warnf("found multiple debug names entries for %s", name)
		}
		for _, o := range offs {
			switch o.Tag {
			case dwf.TagStructType, dwf.TagEnumerationType, dwf.TagUnionType, dwf.TagTypedef, dwf.TagArrayType, dwf.TagPointerType:
			default: // NOT a type
				nameOffs = append(nameOffs, o.DIEOffset)
			}
		}
	} else {
		nameOffs = append(nameOffs, off)
	}

	for _, off := range nameOffs {
		filename := "<unknown>"

		r.Seek(off)

		entry, err := r.Next()
		if err != nil {
			return nil, err
		}

		fs, err := df.FilesForEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("failed to get files for entry: %v", err)
		}
		if idx, ok := entry.Val(dwf.AttrDeclFile).(int64); ok {
			if name, ok := fileAt(fs, idx); ok {
				filename = name
			}
		}
		if idx, ok := entry.Val(dwf.AttrCallFile).(int64); ok {
			if name, ok := fileAt(fs, idx); ok {
				filename = name
			}
		}
		if line, ok := entry.Val(dwf.AttrDeclLine).(int64); ok {
			filename += fmt.Sprintf("#L%d", line)
		}
		if line, ok := entry.Val(dwf.AttrCallLine).(int64); ok {
			filename += fmt.Sprintf("#L%d", line)
		}

		if entry.Tag == dwf.TagSubprogram || entry.Tag == dwf.TagSubroutineType || entry.Tag == dwf.TagInlinedSubroutine {
			typ, err := df.Type(entry.Offset)
			if err != nil {
				return nil, err
			}
			nameMap[filename] = typ.(*dwf.FuncType)
		} else {
			typ, err := df.Type(entry.Offset)
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("did not find tag func type: found %s; %s", entry.Tag, typ.String())
		}
	}

	return nameMap, nil
}

func GetType(path, name string, showOffsets bool) (typeMap map[string]string, err error) {
	typeMap = make(map[string]string)

	m, err := macho.Open(path)
	if err != nil {
		return nil, err
	}
	defer m.Close()

	df, err := m.DWARF()
	if err != nil {
		return nil, err
	}

	r := df.Reader()

	var typoffs []dwf.Offset

	off, err := df.LookupType(name)
	if err != nil {
		if !errors.Is(err, dwf.ErrHashNotFound) {
			return nil, fmt.Errorf("failed to find name %s: %v", name, err)
		}
		offs, err := df.LookupDebugName(name)
		if err != nil {
			return nil, fmt.Errorf("failed to find debug name %s: %v", name, err)
		}
		if len(offs) > 1 {
			log.Warnf("found multiple debug names entries for %s", name)
		}
		for _, o := range offs {
			switch o.Tag {
			case dwf.TagStructType, dwf.TagEnumerationType, dwf.TagUnionType, dwf.TagTypedef, dwf.TagArrayType, dwf.TagPointerType:
				typoffs = append(typoffs, o.DIEOffset)
			}
		}
	} else {
		typoffs = append(typoffs, off)
	}

	for _, off := range typoffs {
		filename := "<unknown>"

		r.Seek(off)

		entry, err := r.Next()
		if err != nil {
			return nil, err
		}

		fs, err := df.FilesForEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("failed to get files for entry: %v", err)
		}
		if idx, ok := entry.Val(dwf.AttrDeclFile).(int64); ok {
			if name, ok := fileAt(fs, idx); ok {
				filename = name
			}
		}
		if line, ok := entry.Val(dwf.AttrDeclLine).(int64); ok {
			filename += fmt.Sprintf("#L%d", line)
		}

		typ, err := df.Type(entry.Offset)
		if err != nil {
			return nil, fmt.Errorf("failed to get type for entry: %v", err)
		}

		rendered, ok, err := formatType(entry.Tag, typ, showOffsets)
		if err != nil {
			return nil, err
		}
		if ok {
			typeMap[filename] = rendered
		}
	}

	return typeMap, nil
}

func formatType(tag dwf.Tag, typ dwf.Type, showOffsets bool) (string, bool, error) {
	switch t := typ.(type) {
	case *dwf.StructType:
		if t.Incomplete {
			return "", false, nil
		}
		return t.Defn(showOffsets), true, nil
	case *dwf.ArrayType, *dwf.PtrType, *dwf.EnumType:
		return t.String(), true, nil
	case *dwf.TypedefType:
		if enum, ok := t.Type.(*dwf.EnumType); ok {
			return fmt.Sprintf("typedef %s %s;", enum.String(), t.Name), true, nil
		}
		return fmt.Sprintf("typedef %s %s;", t.Type.Common().Name, t.Name), true, nil
	default:
		return "", false, fmt.Errorf(
			"did not find supported type: found %s; %s", tag, typ.String(),
		)
	}
}

func DiffStructures(prevMachO, currMachO string, conf *Config) (string, error) {
	var dat bytes.Buffer
	buf := bufio.NewWriter(&dat)

	types1, err := GetAllStructs(prevMachO)
	if err != nil {
		return "", err
	}

	types2, err := GetAllStructs(currMachO)
	if err != nil {
		return "", err
	}

	seen := make(map[string]bool)

	for name, struct2 := range types2 {
		if _, ok := seen[name]; !ok {
			seen[name] = true
			if struct2.Incomplete {
				continue
			}
			if struct1, found := types1[name]; found {
				if conf.Markdown {
					out, err := utils.GitDiff(struct1.Defn(conf.ShowOffsets), struct2.Defn(conf.ShowOffsets), &utils.GitDiffConfig{Color: false, Tool: "git"})
					if err != nil {
						return "", err
					}
					if len(out) > 0 {
						buf.WriteString(fmt.Sprintf("#### %s\n\n```diff\n%s\n```\n", name, out))
					}
				} else {
					out, err := utils.GitDiff(struct1.Defn(conf.ShowOffsets), struct2.Defn(conf.ShowOffsets), &utils.GitDiffConfig{Color: conf.Color, Tool: conf.DiffTool})
					if err != nil {
						return "", err
					}
					if len(out) > 0 {
						buf.WriteString(fmt.Sprintf("DIFF: %s\n\n%s\n", name, out))
					}
				}
			} else { // NOT FOUND (NEW STRUCT)
				if conf.Markdown {
					buf.WriteString(fmt.Sprintf("#### %s\n\n```c\n%s\n```\n", struct2.StructName, utils.ClangFormat(struct2.Defn(conf.ShowOffsets), struct2.StructName+".h", false)))
				} else {
					buf.WriteString(fmt.Sprintf("NEW: %s\n\n%s\n", struct2.StructName, utils.ClangFormat(struct2.Defn(conf.ShowOffsets), struct2.StructName+".h", conf.Color)))
				}
			}
		}
	}

	buf.Flush()

	return dat.String(), nil
}

func DiffEnums(prevMachO, currMachO string, conf *Config) (string, error) {
	var dat bytes.Buffer
	buf := bufio.NewWriter(&dat)

	enums1, err := GetAllEnums(prevMachO)
	if err != nil {
		return "", err
	}

	enums2, err := GetAllEnums(currMachO)
	if err != nil {
		return "", err
	}

	seen := make(map[string]bool)

	for name, enum2 := range enums2 {
		if _, ok := seen[name]; !ok {
			seen[name] = true
			if enum1, found := enums1[name]; found {
				if conf.Markdown {
					out, err := utils.GitDiff(enum1.String(), enum2.String(), &utils.GitDiffConfig{Color: false, Tool: "git"})
					if err != nil {
						return "", err
					}
					if len(out) > 0 {
						buf.WriteString(fmt.Sprintf("#### %s\n\n```diff\n%s\n```\n", name, out))
					}
				} else {
					out, err := utils.GitDiff(enum1.String(), enum2.String(), &utils.GitDiffConfig{Color: conf.Color, Tool: conf.DiffTool})
					if err != nil {
						return "", err
					}
					if len(out) > 0 {
						buf.WriteString(fmt.Sprintf("DIFF: %s\n\n%s\n", name, out))
					}
				}
			} else { // NOT FOUND (NEW STRUCT)
				if conf.Markdown {
					buf.WriteString(fmt.Sprintf("#### %s\n\n```c\n%s\n```\n", name, utils.ClangFormat(enum2.String(), name+".h", false)))
				} else {
					buf.WriteString(fmt.Sprintf("NEW: %s\n\n%s\n", name, utils.ClangFormat(enum2.String(), name+".h", conf.Color)))
				}
			}
		}
	}

	buf.Flush()

	return dat.String(), nil
}

func DumpAllStructs(path string, conf *Config) error {
	types, err := GetAllStructs(path)
	if err != nil {
		return err
	}

	for name, st := range types {
		fmt.Println(utils.ClangFormat(st.Defn(conf.ShowOffsets), name+".h", conf.Color))
		println()
	}

	return nil
}

func DumpAllEnums(path string, conf *Config) error {
	types, err := GetAllEnums(path)
	if err != nil {
		return err
	}

	for name, enum := range types {
		fmt.Println(utils.ClangFormat(enum.String(), name+".h", conf.Color))
		println()
	}

	return nil
}

func DumpAllTypes(path string, conf *Config) error {
	m, err := macho.Open(path)
	if err != nil {
		return err
	}
	defer m.Close()

	df, err := m.DWARF()
	if err != nil {
		return err
	}

	r := df.Reader()

	for {
		entry, err := r.Next()
		if err != nil {
			break
		}
		if entry == nil {
			break
		}

		typ, err := df.Type(entry.Offset)
		if err != nil {
			continue
		}

		fmt.Println(utils.ClangFormat(typ.String()+";", typ.Common().Name+".h", conf.Color))
		println()
	}

	return nil
}
