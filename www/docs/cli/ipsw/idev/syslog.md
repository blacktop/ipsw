---
id: syslog
title: syslog
hide_title: true
hide_table_of_contents: true
sidebar_label: syslog
description: Dump syslog lines
---
## ipsw idev syslog

Dump syslog lines

### Synopsis

Dump syslog lines

Lines are streamed as the device logs them. The device stamps each line in its
own time zone, so the stamps are converted to this host's time zone. Lines the
device replays from before the command started are printed as they arrive.

```
ipsw idev syslog [flags]
```

### Options

```
  -h, --help[=true|false]   help for syslog
  -t, --timeout uint        Stop after this many seconds (0 runs until interrupted)
```

### Options inherited from parent commands

```
      --color[=true|false]      colorize output
      --config string           config file (default is $HOME/.config/ipsw/config.yaml)
      --no-color[=true|false]   disable colorize output
  -u, --udid string             Device UniqueDeviceID to connect to
  -V, --verbose[=true|false]    verbose output
```

### SEE ALSO

* [ipsw idev](/docs/cli/ipsw/idev)	 - USB connected device commands

