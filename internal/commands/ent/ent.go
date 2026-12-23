// Package ent contains functions to extract entitlements from an IPSW
package ent

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/gob"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alecthomas/chroma/v2/quick"
	"github.com/apex/log"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/fatih/color"
)

// Entitlements is a map of entitlements
type Entitlements map[string]any

// Config is the configuration for the entitlements command
type Config struct {
	Device            string
	AllDevices        bool // Firmware-wide database ingestion scans every SystemOS variant.
	IPSW              string
	Folder            string
	Database          string
	PemDB             string
	Markdown          bool
	Color             bool
	DiffTool          string
	LaunchConstraints bool

	// UI Config
	Version string
	Host    string
	Port    int
}

// GetDatabase returns the entitlement database for the given IPSW
func GetDatabase(conf *Config) (map[string]string, error) {
	database := deviceScopedDatabase(conf.Database, conf.Device)
	if _, err := os.Stat(database); !os.IsNotExist(err) {
		return loadDatabase(database)
	}
	entDB := make(map[string]string)
	if len(conf.IPSW) > 0 {
		if err := scanIPSW(entDB, conf); err != nil {
			return nil, err
		}
	}
	if len(conf.Folder) > 0 {
		if err := scanFolder(entDB, conf); err != nil {
			return nil, err
		}
	}
	if len(database) > 0 {
		if err := saveDatabase(database, entDB); err != nil {
			return nil, err
		}
	}
	return entDB, nil
}

func scanFolder(entDB map[string]string, conf *Config) error {
	var files []string
	if err := search.WalkFilesInRoot(conf.Folder, func(path string) error {
		files = append(files, path)
		return nil
	}); err != nil {
		return fmt.Errorf("failed to walk files in dir %s: %v", conf.Folder, err)
	}
	for _, file := range files {
		output, ok, err := scanFileEntitlements(file, conf)
		if err != nil {
			return err
		}
		if ok {
			entDB[strings.TrimPrefix(file, conf.Folder)] = output
		}
	}
	return nil
}

func saveDatabase(database string, entDB map[string]string) error {
	buff := new(bytes.Buffer)
	if err := gob.NewEncoder(buff).Encode(entDB); err != nil {
		return fmt.Errorf("failed to encode entitlement db to binary: %v", err)
	}
	of, err := os.Create(database)
	if err != nil {
		return fmt.Errorf("failed to create file %s: %v", database, err)
	}
	gzw := gzip.NewWriter(of)
	_, err = buff.WriteTo(gzw)
	if err := errors.Join(err, gzw.Close(), of.Close()); err != nil {
		return fmt.Errorf("failed to write entitlement db to gzip file: %w", err)
	}
	return nil
}

func loadDatabase(database string) (map[string]string, error) {
	log.WithField("database", filepath.Base(database)).Info("Loading Entitlement DB")

	edbFile, err := os.Open(database)
	if err != nil {
		return nil, fmt.Errorf("failed to open entitlement database file %s; %v", database, err)
	}
	defer func() { _ = edbFile.Close() }()

	gzr, err := gzip.NewReader(edbFile)
	if err != nil {
		return nil, fmt.Errorf("failed to create gzip reader: %v", err)
	}
	defer func() { _ = gzr.Close() }()

	// Decoding the serialized data
	entDB := make(map[string]string)
	if err := gob.NewDecoder(gzr).Decode(&entDB); err != nil {
		return nil, fmt.Errorf("failed to decode entitlement database; %v", err)
	}
	return entDB, nil
}

// deviceScopedDatabase keeps a device selection's blob cache apart from the
// unscoped one (ents.gob -> ents.Mac18,5.gob): the scan covers only that
// device's images, and existing caches do not record which device they hold.
func deviceScopedDatabase(database, device string) string {
	if database == "" || device == "" {
		return database
	}
	ext := filepath.Ext(database)
	return strings.TrimSuffix(database, ext) + "." + device + ext
}

// DiffDatabases compares two entitlement databases and returns a diff
func DiffDatabases(db1, db2 map[string]string, conf *Config) (string, error) {
	var err error
	var dat bytes.Buffer
	buf := bufio.NewWriter(&dat)

	// sort latest entitlements DB's files
	var files []string
	for f := range db2 {
		files = append(files, f)
	}

	sort.Strings(files)

	found := false
	for _, f2 := range files { // DIFF ALL ENTITLEMENTS
		e2 := db2[f2]
		if e1, ok := db1[f2]; ok {
			var out string
			if conf.Markdown {
				out, err = utils.GitDiff(e1+"\n", e2+"\n", &utils.GitDiffConfig{Color: false, Tool: "git"})
				if err != nil {
					return "", err
				}
			} else {
				out, err = utils.GitDiff(e1+"\n", e2+"\n", &utils.GitDiffConfig{Color: conf.Color, Tool: conf.DiffTool})
				if err != nil {
					return "", err
				}
			}
			if len(out) == 0 {
				continue
			}
			found = true
			if conf.Markdown {
				buf.WriteString(fmt.Sprintf("### %s\n\n> `%s`\n\n", filepath.Base(f2), f2))
				buf.WriteString("```diff\n" + out + "\n```\n")
			} else {
				buf.WriteString(color.New(color.Bold).Sprintf("\n%s\n\n", f2))
				buf.WriteString(out + "\n")
			}
		} else {
			found = true
			if conf.Markdown {
				buf.WriteString(fmt.Sprintf("\n### 🆕 %s\n\n> `%s`\n\n", filepath.Base(f2), f2))
			} else {
				buf.WriteString(color.New(color.Bold).Sprintf("\n🆕 %s\n\n", f2))
			}
			if len(e2) == 0 {
				buf.WriteString("- No entitlements *(yet)*\n")
			} else {
				if conf.Color {
					if err := quick.Highlight(buf, e2, "xml", "terminal256", "nord"); err != nil {
						return "", err
					}
				} else {
					if conf.Markdown {
						buf.WriteString("```xml\n" + e2 + "\n```\n")
					} else {
						buf.WriteString(e2 + "\n")
					}
				}
			}
		}
	}

	if !found {
		buf.WriteString("- No differences found\n")
	}

	buf.Flush()

	return dat.String(), nil
}
