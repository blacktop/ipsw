# Apps: Download and Decrypt App Store and TestFlight IPAs

## Contents
- [Before you start](#before-you-start)
- [Sign-ins need the user](#sign-ins-need-the-user)
- [Download an App Store app](#download-an-app-store-app)
- [Download a TestFlight beta](#download-a-testflight-beta)
- [Decrypt](#decrypt)
- [Read the decrypted app](#read-the-decrypted-app)
- [Errors](#errors)

App Store apps ship encrypted, so `class-dump`, `swift-dump` and `macho disass` cannot read
their code until the IPA is decrypted. Decrypt for security research and malware analysis
only, and never share a decrypted app or beta.

## Before you start

| Command | Runs on | Notes |
|---------|---------|-------|
| `download ipa` | release builds for Apple Silicon Macs and Linux arm64/x86-64 | free apps only |
| `download testflight` | release builds for Apple Silicon Macs (ipsw 3.1.759+) | betas the Apple ID has joined in the TestFlight app |
| `macho export-auth` | Apple Silicon Mac, macOS 26+ | needs an interactive terminal for sudo approval |
| `macho decrypt-ipa`, `--decrypt` | Apple Silicon Mac, Linux arm64/x86-64 | needs the file `export-auth` writes |

`ipsw download ipa setup --check` prints `available` when this build can download. The first
download fetches Apple's support files (about 300 MB) into `~/.config/ipsw/fairplay`;
`download ipa setup` does that ahead of time, and both commands share the files.

Apple may lock an Apple ID that downloads a large batch of apps. Do not loop over many bundle
IDs on the user's main Apple ID; ask first, and suggest a separate Apple ID for bulk work.

## Sign-ins need the user

Every sign-in asks for an Apple ID, a password and often a verification code, and
`macho export-auth` asks for sudo approval. An agent cannot answer those prompts. Ask the user
to run the command in their own terminal, then continue:

```bash
ipsw download ipa signin                 # App Store; saved in the Keychain item "ipsw fairplay session"
ipsw download testflight signin          # TestFlight; saved apart, in "ipsw TestFlight session"
ipsw macho export-auth                   # as the normal user, not with sudo; writes ~/.config/ipsw/fairplay/authorization.fpauth
```

After that, downloads reuse the saved sign-in, password included, and run unattended. The
`--username <APPLE_ID> --password-stdin` form is for a script the user runs in their own
terminal, piping the password from their own secret store. Do not run that pipeline, and do not
read a password from the Keychain (`security find-generic-password`), `secret-tool` or any other
secret store. Never ask the user to paste a password into the conversation.

A later `export-auth` replaces that file; `--output DIR` writes another one, for a second Apple
ID.

The two kinds of sign-in are separate: `download ipa signin` only downloads, and
`export-auth` copies the Mac's own App Store authorization, which decrypts. Both must use the
Apple ID that owns the app, or decryption fails and writes nothing.

## Download an App Store app

```bash
ipsw download ipa --output ./apps com.example.app            # by bundle ID; adds a free app to the purchases first
ipsw download ipa --decrypt --output ./apps com.example.app  # also writes <name>.decrypted.ipa beside the IPA
ipsw download ipa --force --output ./apps com.example.app    # replace an IPA already in ./apps
```

- Pass the bundle ID. `--search` opens a picker, which fails without a terminal.
- An IPA already in the output folder is not downloaded again; with `--decrypt` it is decrypted
  if it has no decrypted copy yet. A single app that is already there exits with an error
  unless you pass `--force`.
- On Linux, `--decrypt` without the authorization file still downloads and keeps the IPA, then
  fails naming the missing file. Copy the file from the Mac (below) and run the same command.
- `--password`, `--proxy`, `--insecure`, `--sms`, `--store-front` and `--vault-password`
  select the legacy downloader, which has its own sign-in and state in `~/.ipsw`.

## Download a TestFlight beta

The user joins the beta in the TestFlight app first. `list` and `download` require `--device`
with a model identifier (`ipsw device-list` PRODUCT column); Apple offers builds per model, so pick
one the beta supports.

```bash
ipsw download testflight list --device iPhone18,5 --json                 # betas joined
ipsw download testflight list --device iPhone18,5 --bundle-id org.example.app --json
ipsw download testflight download --device iPhone18,5 --bundle-id org.example.app -o ./betas
ipsw download testflight download --device iPhone18,5 --bundle-id org.example.app \
  --build-id <BUILD_ID> --decrypt -o ./betas
```

- `list` without `--bundle-id` returns apps only; with it, that beta's builds and whether
  `--device` can install each one. In `--json`, `trains` is absent for apps not requested.
- `download` picks the latest build the device can install. `--version`, `--build` or
  `--build-id` (values from `list`) pick another.
- The IPA is named `<bundle-id>_<app-id>_<build-id>.ipa`; `--force` replaces an existing one.
- `signin` needs the TestFlight app from the Mac App Store, or `--profile FILE`.
- `--decrypt` needs an `export-auth` file from the Apple ID that tests the beta.

## Decrypt

```bash
ipsw macho decrypt-ipa ./apps/Example.ipa --output ./decrypted        # writes ./decrypted/repacked.ipa
ipsw macho decrypt-ipa ./Example.ipa --auth ./private-auth/authorization.fpauth --output ./decrypted
```

`decrypt-ipa` leaves the input unchanged and replaces an earlier `repacked.ipa` in the output
directory. Wherever the authorization file lives, it needs mode `0600` in a `0700` directory. The authorization file is not tied to the Mac that exported it, so it works on
another Apple Silicon Mac or on Linux:

```bash
mkdir -p ~/.config/ipsw/fairplay && chmod 700 ~/.config/ipsw/fairplay
# copy authorization.fpauth from the Mac into that directory, then:
chmod 600 ~/.config/ipsw/fairplay/authorization.fpauth
```

Treat the authorization file as a secret: with an IPA from the same Apple ID it is all that
decryption needs. Do not print it, copy it into a repository or upload it.

The output's parent directory must be a real directory owned by the user and not writable by
group or others. On macOS `/tmp` and `/var` are symbolic links, so `--output /tmp/x` is
refused; create a directory first (for example `./decrypted`).

A decrypted IPA is not installable; its signature and provisioning are unchanged.

## Read the decrypted app

```bash
mkdir -p ./app && unzip -q ./apps/Example.decrypted.ipa -d ./app
APP="$(ls -d ./app/Payload/*.app)"
BIN="$APP/$(ipsw plist "$APP/Info.plist" --no-color | jq -r .CFBundleExecutable)"
ipsw macho info "$BIN" | grep ENCRYPTION     # "not-encrypted yet" = decrypted; "CryptID: 0x1" = still encrypted
ipsw class-dump "$BIN" --headers -o ./headers/
ipsw swift-dump "$BIN" > swift.txt
ipsw macho disass "$BIN" --entry --count 40  # app binaries are usually stripped; use --vaddr from class-dump --re -V
```

Check app extensions (`$APP/PlugIns/*.appex`) and frameworks (`$APP/Frameworks/*.framework`)
the same way: each encrypted binary is decrypted separately.

## Errors

Decryption errors name no path or account on purpose. The common ones:

| Message | Fix |
|---------|-----|
| `matching license record was not found` | Export again on a Mac signed in to the App Store with the Apple ID that owns the app; if that Mac never downloaded an iPhone/iPad app with it, download one first |
| `authorization access or file permissions were rejected` | Authorization file mode `0600`, its directory `0700`, neither a symlink |
| `output location was rejected` | Use an output directory inside a real, private directory (not `/tmp/x` on macOS) |
| `input IPA was rejected` | The IPA must be a regular file, not a symlink, at most 1 TiB |
| `Some of this app's binaries are in an older format and were left encrypted` | The IPA was written; those binaries stay encrypted |
| `Apple did not accept the Apple ID or password` | The user checks both and signs in again; the saved sign-in is unchanged |
| `authorization export requires an interactive terminal for sudo approval` | The user runs `export-auth` in their own terminal |
| `the environment variable … is set; unset it and try again` | Unset `APPSTORE_GUID`, `APPSTORE_PROXY`, `APPSTORE_REDOWNLOAD`, `APPSTORE_UA`, `IPSW_ANISETTE_URL` |
| `offline decryption is unavailable in this build` | Use a release build for an Apple Silicon Mac, Linux arm64 or Linux x86-64 |

The full table is in the IPA decryption guide: https://blacktop.github.io/ipsw/docs/guides/offline-ipa
