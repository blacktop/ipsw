---
id: testflight
title: testflight
hide_title: true
hide_table_of_contents: true
sidebar_label: testflight
description: Download TestFlight beta IPAs
---
## ipsw download testflight

Download TestFlight beta IPAs

### Synopsis

Download beta builds of the apps your Apple ID tests in TestFlight. This needs a Mac with Apple silicon; signing in also needs the TestFlight app from the Mac App Store.

The first run fetches Apple's support files (about 300 MB), as 'ipsw download ipa' does, and both commands share them. The TestFlight sign-in is saved apart from the App Store one.

### Examples

```bash
# Sign in with the Apple ID you test betas with
❯ ipsw download testflight signin

# List the betas you have joined
❯ ipsw download testflight list --device iPhone18,5

# List the builds of one beta and which of them an iPhone18,5 can install
❯ ipsw download testflight list --device iPhone18,5 --bundle-id org.wikimedia.wikipedia

# Download the latest build of a beta and decrypt it
❯ ipsw download testflight download --device iPhone18,5 --bundle-id org.wikimedia.wikipedia --decrypt
```

### Options

```
  -h, --help[=true|false]   help for testflight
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

* [ipsw download](/docs/cli/ipsw/download)	 - Download Apple Firmware files (and more)
* [ipsw download testflight download](/docs/cli/ipsw/download/testflight/download)	 - Download a TestFlight beta IPA
* [ipsw download testflight list](/docs/cli/ipsw/download/testflight/list)	 - List the TestFlight betas you have joined
* [ipsw download testflight signin](/docs/cli/ipsw/download/testflight/signin)	 - Sign in to TestFlight

