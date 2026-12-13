---
id: explore
title: explore
hide_title: true
hide_table_of_contents: true
sidebar_label: explore
description: Browse firmware in place, local or remote
---
## ipsw explore

Browse firmware in place, local or remote

### Synopsis

Browse an IPSW, OTA, disk image or installer package as one tree of folders.

Archives and disk images inside it open as folders too, without being mounted
or unpacked: step from an IPSW into an encrypted DMG and on into its file
system. Given a URL, only the parts you look at are downloaded.

```
ipsw explore <IPSW|OTA|DMG|PKG|URL> [flags]
```

### Examples

```bash
  # Browse a local IPSW
  ❯ ipsw explore iPhone17,3_27.2_24B119_Restore.ipsw

  # Browse a remote IPSW without downloading it
  ❯ ipsw explore https://updates.cdn-apple.com/.../iPhone17,3_27.2_24B119_Restore.ipsw

  # Browse an OTA and extract what you select into ./out
  ❯ ipsw explore OTA.aea --output out
```

### Options

```
  -h, --help[=true|false]       help for explore
      --insecure[=true|false]   do not verify ssl certs
      --key-val string          Base64 encoded AEA symmetric encryption key
  -o, --output string           Folder to extract files to (default: current folder)
      --pem-db string           AEA pem DB JSON file
      --proxy string            HTTP/HTTPS proxy
```

### Options inherited from parent commands

```
      --color[=true|false]      colorize output
      --config string           config file (default is $HOME/.config/ipsw/config.yaml)
      --no-color[=true|false]   disable colorize output
  -V, --verbose[=true|false]    verbose output
```

### SEE ALSO

* [ipsw](/docs/cli/ipsw)	 - Download and Parse IPSWs (and SO much more)

