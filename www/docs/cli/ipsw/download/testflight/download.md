---
id: download
title: download
hide_title: true
hide_table_of_contents: true
sidebar_label: download
description: Download a TestFlight beta IPA
---
## ipsw download testflight download

Download a TestFlight beta IPA

### Synopsis

Download a beta build of an app the signed-in Apple ID tests in TestFlight. Without --version, --build or --build-id, ipsw downloads the latest build --device can install. With no saved TestFlight sign-in, ipsw signs in first.

```
ipsw download testflight download [flags]
```

### Options

```
      --build string                  Download the build with this build number, such as 2604
      --build-id uint                 Download the build with this build ID, as 'list' shows it
      --bundle-id string              Bundle ID of the beta app
      --decrypt[=true|false]          Also decrypt the IPA (needs 'ipsw macho export-auth' once)
      --device string                 Device model the builds are for, such as iPhone18,1
      --force[=true|false]            Overwrite an IPA that already exists
  -h, --help[=true|false]             help for download
  -o, --output string                 Folder to save the IPA in (default ".")
      --password-stdin[=true|false]   Read the Apple ID password from standard input
      --profile FILE                  Sign in with the sign-in profile in FILE (JSON) instead of reading this Mac
      --version string                Download a build of this version, such as 7.4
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

