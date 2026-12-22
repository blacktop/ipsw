---
id: extract
title: extract
hide_title: true
hide_table_of_contents: true
sidebar_label: extract
description: List or extract files from a Kernel Debug Kit
---
## ipsw kdk extract

List or extract files from a Kernel Debug Kit

```
ipsw kdk extract <KDK.dmg|KDK.pkg> [flags]
```

### Options

```
  -h, --help[=true|false]   help for extract
  -l, --list[=true|false]   List package paths without extracting
  -o, --output string       Output directory (default ".")
  -p, --pattern string      Select package paths matching a regex
```

### Options inherited from parent commands

```
      --color[=true|false]      colorize output
      --config string           config file (default is $HOME/.config/ipsw/config.yaml)
      --no-color[=true|false]   disable colorize output
  -V, --verbose[=true|false]    verbose output
```

### SEE ALSO

* [ipsw kdk](/docs/cli/ipsw/kdk)	 - Work with Kernel Debug Kits

