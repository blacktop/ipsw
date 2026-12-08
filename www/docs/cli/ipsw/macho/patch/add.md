---
id: add
title: add
hide_title: true
hide_table_of_contents: true
sidebar_label: add
description: Add a load command to a MachO file
---
## ipsw macho patch add

Add a load command to a MachO file

```
ipsw macho patch add <MACHO> <LC> <LC_FIELDS...> [flags]
```

### Examples

```bash
# Add an LC_RPATH like install_name_tool
❯ ipsw macho patch add MACHO LC_RPATH @executable_path/Frameworks
```

### Options

```
  -h, --help[=true|false]        help for add
  -o, --output string            Output new file
  -f, --overwrite[=true|false]   Overwrite file
  -s, --re-sign[=true|false]     Ad-hoc sign file (an unsigned MachO gets its file name as identifier)
```

### Options inherited from parent commands

```
      --color[=true|false]      colorize output
      --config string           config file (default is $HOME/.config/ipsw/config.yaml)
      --no-color[=true|false]   disable colorize output
  -V, --verbose[=true|false]    verbose output
```

### SEE ALSO

* [ipsw macho patch](/docs/cli/ipsw/macho/patch)	 - Patch MachO Load Commands

