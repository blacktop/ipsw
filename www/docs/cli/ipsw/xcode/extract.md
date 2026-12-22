---
id: extract
title: extract
hide_title: true
hide_table_of_contents: true
sidebar_label: extract
description: Verify and extract a signed Xcode archive
---
## ipsw xcode extract

Verify and extract a signed Xcode archive

```
ipsw xcode extract <Xcode.aea> [flags]
```

### Options

```
  -h, --help[=true|false]   help for extract
  -l, --list[=true|false]   List archive paths without extracting
  -o, --output string       Output directory (default ".")
  -p, --pattern string      Select archive paths matching a regex
```

### Options inherited from parent commands

```
      --color[=true|false]      colorize output
      --config string           config file (default is $HOME/.config/ipsw/config.yaml)
      --no-color[=true|false]   disable colorize output
  -V, --verbose[=true|false]    verbose output
```

### SEE ALSO

* [ipsw xcode](/docs/cli/ipsw/xcode)	 - Work with Xcode archives

