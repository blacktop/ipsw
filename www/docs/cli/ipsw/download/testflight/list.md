---
id: list
title: list
hide_title: true
hide_table_of_contents: true
sidebar_label: list
description: List the TestFlight betas you have joined
---
## ipsw download testflight list

List the TestFlight betas you have joined

### Synopsis

List the betas the signed-in Apple ID has joined in TestFlight. With --bundle-id, list that beta's builds and which of them --device can install. With no saved TestFlight sign-in, ipsw signs in first.

```
ipsw download testflight list [flags]
```

### Options

```
      --bundle-id string              Bundle ID of the beta app
      --device string                 Device model the builds are for, such as iPhone18,1
  -h, --help[=true|false]             help for list
      --json[=true|false]             Print the list as JSON
      --password-stdin[=true|false]   Read the Apple ID password from standard input
      --profile FILE                  Sign in with the sign-in profile in FILE (JSON) instead of reading this Mac
```

### Options inherited from parent commands

```
      --color[=true|false]                   colorize output
      --config string                        config file (default is $HOME/.config/ipsw/config.yaml)
      --enable-node-selection[=true|false]   spread streams across CDN addresses by measured throughput
      --min-part-size int                    minimum scheduler range size in MiB (0 uses the URL profile)
      --min-parts int                        connections opened immediately and never retired (0 uses the URL profile)
      --no-color[=true|false]                disable colorize output
      --parts int                            maximum parallel connections per download (0 uses the URL profile)
  -V, --verbose[=true|false]                 verbose output
```

### SEE ALSO

* [ipsw download testflight](/docs/cli/ipsw/download/testflight)	 - Download TestFlight beta IPAs

