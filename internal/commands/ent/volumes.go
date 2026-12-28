package ent

import (
	"errors"
	"fmt"
	"path"

	"github.com/apex/log"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/ipsw/internal/search"
	"github.com/blacktop/ipsw/internal/utils"
	"github.com/blacktop/ipsw/pkg/info"
)

// entVolume is a disk image to scan.
type entVolume struct {
	name   string
	dmg    string
	prefix string // of the database keys
}

// scanIPSW adds the entitlements in every volume of the IPSW. Where volumes
// have the same path, the last one scanned wins.
func scanIPSW(entDB map[string]string, conf *Config) error {
	i, err := info.Parse(conf.IPSW)
	if err != nil {
		return fmt.Errorf("failed to parse IPSW: %v", err)
	}
	return scanVolumes(entDB, conf, i)
}

// ipswDatabase is [GetDatabase] for every device of an IPSW that is already
// parsed.
func ipswDatabase(ipswPath string, i *info.Info) (map[string]string, error) {
	entDB := make(map[string]string)
	if err := scanVolumes(entDB, &Config{IPSW: ipswPath, AllDevices: true}, i); err != nil {
		return nil, err
	}
	return entDB, nil
}

// scanVolumes is scanIPSW with the parsed info of conf.IPSW.
func scanVolumes(entDB map[string]string, conf *Config, i *info.Info) (err error) {
	utils.Indent(log.Info, 2)("Generating entitlement database file...")

	if conf.AllDevices {
		i, err = i.ForDevice(conf.Device)
	} else {
		i, err = i.SelectDevice(conf.Device)
	}
	if err != nil {
		return err
	}
	planned, err := entVolumes(i)
	if err != nil {
		return err
	}
	volumes, err := search.OpenVolumes(conf.IPSW, conf.PemDB)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, volumes.Close()) }()
	for _, volume := range planned {
		utils.Indent(log.Info, 3)("Scanning " + volume.name)
		if err := volumes.ForEachMacho(volume.dmg, entVisitor(entDB, volume.prefix, conf)); err != nil {
			return fmt.Errorf("failed to scan files in %s %s: %w", volume.name, volume.dmg, err)
		}
	}
	return nil
}

// entVolumes lists the volumes in the order they are scanned. The keys of
// several SystemOS images name the image, since these hold the same paths.
func entVolumes(i *info.Info) ([]entVolume, error) {
	var volumes []entVolume
	add := func(name string, find func() (string, error)) {
		if dmg, err := find(); err == nil {
			volumes = append(volumes, entVolume{name: name, dmg: dmg})
		}
	}
	add("AppOS", i.GetAppOsDmg)
	systems, err := i.GetSystemOsDmgs()
	if err != nil && !errors.Is(err, info.ErrorCryptexNotFound) {
		return nil, err
	}
	for _, system := range systems {
		volume := entVolume{name: "SystemOS", dmg: system.Path}
		if len(systems) > 1 {
			volume.prefix = path.Join("SystemOS", system.Path)
		}
		volumes = append(volumes, volume)
	}
	add("FileSystem", i.GetFileSystemOsDmg)
	add("ExclaveOS", i.GetExclaveOSDmg)
	return volumes, nil
}

func entVisitor(entDB map[string]string, prefix string, conf *Config) search.MachoVisitor {
	return search.MachoVisitor{
		Slices: func(name string, slices []*macho.File) error {
			entDB[prefix+name] = sliceOutput(name, slices, conf)
			return nil
		},
		Skipped: func(name string, err error) {
			log.WithError(err).Warnf("failed to get entitlements for %s", name)
		},
	}
}
