---
description: Download an App Store app and decrypt it.
---

# IPA decryption

App Store apps ship encrypted, so tools such as `ipsw class-dump` and
`ipsw macho disass` cannot read their code. `ipsw` can download an app and
decrypt it.

Use decryption for security research and malware analysis, such as checking
how an app handles user data or looking for vulnerabilities. We do not support
piracy. Do not share decrypted apps or use them to get paid apps or features
for free.

:::info
Install `ipsw` from the official Homebrew tap (`brew install blacktop/tap/ipsw`)
or a [GitHub Releases](https://github.com/blacktop/ipsw/releases) binary.
`brew install ipsw` installs the `homebrew-core` formula, which is built from
source and does not include IPA decryption or `ipsw download ipa` sign-in/setup
support.

Exporting needs an Apple Silicon Mac that is signed in to the App Store with
the Apple ID that owns the app, on macOS 26 or later. That Mac must also have
downloaded at least one iPhone or iPad app with that Apple ID. Downloading
also works on Linux (arm64 and x86-64). So does decrypting, with the file
exported on that Mac. Downloads work for free apps only.
:::

:::warning Bulk downloads
Routine downloads with `ipsw` have caused no account problems for us, but we
haven't tested bulk downloads yet. We plan to test them soon and update this
guide.

Apple may flag a large batch of downloads as unusual and lock the account. Use
a separate Apple ID if you choose to download apps in bulk;
`ipsw download ipa signin --username` switches the saved sign-in to it. To
decrypt those apps, sign in to the App Store on your Mac with that same Apple
ID and download one iPhone or iPad app with it before you run
`ipsw macho export-auth`. The export replaces the file from your other Apple
ID; pass `--output DIR` to keep both.
:::

## Quick start

Export the Mac's App Store authorization. You do this once.

```bash
❯ ipsw macho export-auth
```

Download an app and decrypt it

```bash
❯ ipsw download ipa --decrypt --output ./apps com.example.app
```

The first download fetches Apple's support files (about 300 MB) and asks for
your Apple ID, your password and a verification code if Apple requests one.
Later downloads reuse the saved sign-in, password included.

`./apps` receives the IPA as the App Store delivers it and, beside it, the
decrypted copy with the suffix `.decrypted.ipa`.

:::note
A decrypted IPA is not installable as it is. Decryption does not replace the
app's signing or provisioning requirements.
:::

## The two sign-ins

- `ipsw macho export-auth` copies the authorization that decrypts apps. It
  comes from the Mac's own App Store sign-in; the command does not sign in.
- `ipsw download ipa` has its own sign-in, which only downloads.

Use the same Apple ID for both. With an export from another Apple ID the
decryption fails and writes nothing.

## Export the authorization

Run the export as your normal user from an interactive terminal. It requests
sudo approval for its own short-lived helper, so do not run the whole command
with sudo.

```bash
❯ ipsw macho export-auth
```

This creates `~/.config/ipsw/fairplay/authorization.fpauth`. Pass
`--output DIR` to use another directory. Exporting again replaces the file
once the new export succeeds; a failed export leaves the old one as it was.

:::warning
Keep this file private. Together with an IPA from the same Apple ID it is all
that decryption needs, on any machine.
:::

## Download

Download by bundle ID

```bash
❯ ipsw download ipa --output ./apps com.example.app
```

If you don't already own the app, `ipsw` adds it to your Apple ID's purchases
for free before downloading it. Apple requires a recent sign-in to add an app.
When the saved one is too old, `ipsw` signs in again with the saved password.

See the [download guide](/docs/guides/download#download-ipa) for searching and
for signing in from a script.

## Decrypt an IPA you already have

```bash
❯ ipsw macho decrypt-ipa ./apps/Example.ipa --output ./decrypted
```

This writes `./decrypted/repacked.ipa` and leaves the input unchanged. Without
`--output` the result goes to the current directory. The authorization is read
from `~/.config/ipsw/fairplay/authorization.fpauth` unless you pass
`--auth FILE`.

## Decrypt on another machine

The authorization file is not tied to the Mac that exported it. Copy it, and
the IPA unless you download it there, to another Apple Silicon Mac or to a
Linux machine (arm64 or x86-64) and decrypt there. The export cannot run on
Linux, so a Linux machine always needs the file from a Mac.

Restore the permissions after copying, then decrypt as above

```bash
❯ chmod 700 ~/.config/ipsw/fairplay
❯ chmod 600 ~/.config/ipsw/fairplay/authorization.fpauth
❯ ipsw macho decrypt-ipa ./Example.ipa --output ./decrypted
```

On Linux, `ipsw download ipa` downloads without the file. With `--decrypt` and
no file, the download still succeeds and the IPA is kept; run the command
again once the file is in place to decrypt it.

## Troubleshooting

The decryption errors are short on purpose: they name no path and no account.

| Message | What to do |
| --- | --- |
| `matching license record was not found` | The authorization file was not exported by an Apple ID that can open this IPA. Export it on a Mac signed in to the App Store with the Apple ID that owns the app. If that Mac has never downloaded an iPhone or iPad app with this Apple ID, download one first. |
| `authorization has a record for the IPA's Apple ID that does not fit this IPA` | Export the file again on a Mac signed in with the IPA's Apple ID. If the message repeats, open an issue and include it. |
| `authorization does not unlock this IPA's license` | Export the file again. If the message repeats, download the IPA again; if it still repeats, open an issue and include it. |
| `authorization file contents were not accepted; export it again` | Export the file again on the Mac and copy it unchanged. If the message repeats, open an issue and include the code it shows. |
| `IPA's layout is not supported by this version of ipsw` | Update `ipsw`. If the latest release prints it, open an issue with the app's name and version. |
| `Some of this app's binaries are in an older format and were left encrypted` | The decrypted IPA was written, but those binaries are still encrypted. |
| `This app carries no code checksums, so the decrypted result could not be verified` | The decrypted IPA was written, but ipsw could not confirm its contents. |
| `IPA's license format is not supported by this version of ipsw` | Update `ipsw`. If the latest release prints it, open an issue with the app's name and version. |
| `the app's binaries could not be decrypted` or `the decrypted app failed its final check` | Nothing was written. Open an issue with the message and the app's name and version. |
| `output location was rejected` | The directory that will contain the output must be a real directory, owned by you and not writable by your group or by others. On macOS `/tmp` and `/var` are symbolic links, so `--output /tmp/result` is refused; a directory you created inside `/tmp` works as the parent. |
| `input IPA was rejected` | The IPA must be a regular file, not a symbolic link, and no larger than 1 TiB. |
| `authorization access or file permissions were rejected` | The authorization file needs mode `0600` and its directory mode `0700`, exactly. Neither may be a symbolic link. |
| `offline operation could not read or write its files` | The IPA, the authorization file or the directory that will contain the output is missing. |
| `platform or input format is not supported` | This version of `ipsw` cannot read the authorization file. Update `ipsw` on both machines and export the file again. `export-auth` reports it on Linux. |
| `offline processing failed` | A failure with no message of its own. Update `ipsw`; if it repeats, open an issue with the app's name and version. |
| `Apple did not accept the Apple ID or password` | Check both and run the command again. Apple does not say which one was wrong, and a saved sign-in stays as it was. |
| `authorization export requires an interactive terminal for sudo approval` | Run `export-auth` in a terminal, not from a script or a job runner. |
| `the environment variable … is set; unset it and try again` | Downloads refuse to run while `APPSTORE_GUID`, `APPSTORE_PROXY`, `APPSTORE_REDOWNLOAD`, `APPSTORE_UA` or `IPSW_ANISETTE_URL` is set. |
| `offline decryption is unavailable in this build` | Use a release build for an Apple Silicon Mac, Linux arm64 or Linux x86-64. |

`ipsw download ipa setup --check` prints `available` when your build can
download. To use your own copies of Apple's support files, pass `--images DIR`
to the download and to `setup`.
