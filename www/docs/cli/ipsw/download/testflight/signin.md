---
id: signin
title: signin
hide_title: true
hide_table_of_contents: true
sidebar_label: signin
description: Sign in to TestFlight
---
## ipsw download testflight signin

Sign in to TestFlight

### Synopsis

Sign in with the Apple ID you test betas with and save the sign-in, password included, in the Keychain, apart from the App Store sign-in of 'ipsw download ipa'.

ipsw asks for the Apple ID, the password and a verification code if Apple requests one. TestFlight sign-in needs the TestFlight app from the Mac App Store; without it, pass a sign-in profile with --profile FILE.

```
ipsw download testflight signin [flags]
```

### Options

```
  -h, --help[=true|false]             help for signin
      --password-stdin[=true|false]   Read the Apple ID password from standard input
      --profile FILE                  Sign in with the sign-in profile in FILE (JSON) instead of reading this Mac
      --username string               Apple ID to sign in with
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

