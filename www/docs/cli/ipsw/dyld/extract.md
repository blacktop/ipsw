---
id: extract
title: extract
hide_title: true
hide_table_of_contents: true
sidebar_label: extract
description: Extract dylib(s) for reverse engineering
---
## ipsw dyld extract

Extract dylib(s) for reverse engineering

```
ipsw dyld extract <DSC|IPSW|URL> <DYLIB> [flags]
```

### Examples

```bash
# Extract a dylib from a dyld_shared_cache
$ ipsw dyld extract dyld_shared_cache_arm64e libobjc.A.dylib

# Extract a dylib straight from an IPSW
$ ipsw dyld extract iPhone.ipsw /usr/lib/libobjc.A.dylib --objc

# Extract a dylib from a remote IPSW, for one device of a multi-device IPSW
$ ipsw dyld extract https://updates.cdn-apple.com/.../UniversalMac.ipsw Foundation --device Mac18,5
```

### Options

```
  -a, --all[=true|false]         Extract all dylibs
      --arch string              IPSW/URL: dyld_shared_cache architecture to read (e.g. arm64e)
  -c, --cache string             Path to .a2s addr to sym cache file (speeds up analysis)
      --device string            IPSW/URL: device to select the cache for (product type or DMG board, e.g. Mac18,5)
      --driverkit[=true|false]   IPSW/URL: read the DriverKit dyld_shared_cache
      --force[=true|false]       Overwrite existing extracted dylib(s)
  -h, --help[=true|false]        help for extract
      --insecure[=true|false]    do not verify ssl certs
      --no-locals[=true|false]   Leave local symbols out of extracted dylib(s) symtab
      --objc[=true|false]        Add ObjC metadata to extracted dylib(s) symtab (implies --slide)
  -o, --output string            Directory to extract the dylib(s)
      --pem-db string            IPSW/URL: AEA pem DB JSON file
      --proxy string             HTTP/HTTPS proxy
      --slide[=true|false]       Apply slide info to extracted dylib(s)
      --stubs[=true|false]       Add stub islands to extracted dylib(s) symtab
```

### Options inherited from parent commands

```
      --color[=true|false]      colorize output
      --config string           config file (default is $HOME/.config/ipsw/config.yaml)
      --no-color[=true|false]   disable colorize output
  -V, --verbose[=true|false]    verbose output
```

### SEE ALSO

* [ipsw dyld](/docs/cli/ipsw/dyld)	 - Parse dyld_shared_cache

