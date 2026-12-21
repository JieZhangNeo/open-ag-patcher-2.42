# Open AG Patcher for Antigravity 2.42 (macOS arm64)

[![CI](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml/badge.svg)](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-macOS%20arm64-lightgrey)
![Antigravity](https://img.shields.io/badge/Antigravity-2.42.0-green)

**English** | [简体中文](README.zh-CN.md)

A small, dependency-free Python script that re-applies the `hasValidAuth` gate patch to
Google Antigravity **2.42.0** on Apple Silicon, after the original
[Open AG Patcher](https://github.com/AvenCores/open-antigravity-patcher) v1.3.8 stopped
matching the new `language_server` binary.

> [!WARNING]
> This is an unofficial community project. It is **not affiliated with Google or
> AvenCores**. Use at your own risk. The patch modifies a signed application binary and
> re-signs it ad-hoc; it may stop working after any Antigravity update and may not be
> permitted by Google's Terms of Service. This repository does **not** contain any Google
> binaries.

## Why a new patcher was needed

The original Open AG Patcher v1.3.8 matched a fixed ARM64 instruction sequence inside
`authclient.(*PersonalAuthValidator).Validate`. In Antigravity 2.42.0 the same logic was
refactored: the base register moved from `x0` to `x3`, the flag register from `w3` to
`w4`, and the stack slots changed. The old signature therefore no longer matches and the
old patcher reports `gate signature not found (unsupported version?)`.

See [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md) for the full analysis.

```text
2.35.2 (old signature)                    2.42.0 (this repo)
ldrb w3, [x0, #8]                         ldrb w4, [x3, #8]
tbz  w3, #0, skip                         tbz  w4, #0, skip
ldp  x3, x4, [sp, #0x80]                  ldp  x4, x5, [sp, #0x98]
stp  x3, x4, [x0, #0x60]                  stp  x4, x5, [x3, #0x60]
```

## How it works

`open_ag_patcher.py` locates the 16-byte gate window in
`/Applications/Antigravity.app/Contents/Resources/bin/language_server` and replaces the
first 8 bytes:

```text
before:  ldrb w4, [x3, #8] ; tbz  w4, #0, skip      (64 20 40 39 a4 01 00 36)
after:   mov  w4, #1       ; strb w4, [x3, #8]      (24 00 80 52 64 20 00 39)
```

Execution then falls through into the token-attachment block, so the auth result reports
`hasValidAuth = true`. The original binary is backed up to `language_server.agybak`
before any write, and the app bundle and binary are re-signed ad-hoc afterwards.

## Requirements

- Apple Silicon Mac (`arm64`), macOS with `codesign`, `xattr`, `chflags`, `pgrep`
  (all built in)
- Python 3.9 or newer (no third-party packages)
- Antigravity **2.42.0** installed at `/Applications/Antigravity.app`
- Terminal permission to modify `/Applications/Antigravity.app` (see Troubleshooting)

## Usage

Quit Antigravity completely (`Cmd+Q`) first.

```bash
# 1. Check what the script sees (read-only)
python3 open_ag_patcher.py status

# 2. Patch, back up, and re-sign
python3 open_ag_patcher.py apply

# 3. Revert to the backed-up original binary
python3 open_ag_patcher.py restore
```

Example `status` output on a patched install:

```text
App:      /Applications/Antigravity.app
Bundle:   com.google.antigravity 2.42.0
Binary:   /Applications/Antigravity.app/Contents/Resources/bin/language_server (229967248 bytes, arm64)
Gate:     PersonalAuthValidator.Validate: hasValidAuth=true (arm64, 2.42.0)
Location: file 0x1ef3ae8 (vaddr ~0x101ef3ae8)
Status:   patched
Backup:   yes (.../language_server.agybak)
```

### Commands

| Command                            | Description                                                        |
| ---------------------------------- | ------------------------------------------------------------------ |
| `status`                           | Show version, architecture, gate location, state, and backup state |
| `apply [--force]`                  | Back up, patch, re-sign, and verify                                |
| `restore [--force]`                | Restore the original binary from `language_server.agybak`          |
| `--app PATH`                       | Use a different `Antigravity.app` (default: `/Applications/...`)   |
| `--force`                          | Skip the "Antigravity is still running" check                      |
| `--version`                        | Print the patcher version                                          |

Exit codes: `0` success, `1` internal/patch error, `2` unsupported build/binary,
`3` Antigravity is still running.

## Troubleshooting

**`PermissionError: [Errno 1] Operation not permitted` while creating `language_server.agybak`**

macOS App Management blocks Terminal from modifying another app bundle. Either:

1. Open **System Settings → Privacy & Security → App Management** and enable your
   terminal app (e.g. Terminal / iTerm), then run `apply` again; or
2. Run the script with `sudo`:
   `sudo python3 open_ag_patcher.py apply`, then restore ownership if needed

**`Unsupported build: gate signature not found`**

This script only knows the 2.42.0 arm64 gate layout. Antigravity auto-updates can replace
`language_server` with a new build at any time. Check the version with `status`; if it is
newer than 2.42.0, wait for an updated gate or open an issue with the `status` output.

**Antigravity updated itself and the patch is gone**

Updates replace the whole app bundle. Set Antigravity's update mode to *manual*/*none* in
its settings if you want to keep the patch, and re-check after any update.

**Antigravity does not start after patching**

Run `python3 open_ag_patcher.py restore` and reinstall from the official installer if
needed.

## Safety and ethics

- Back up your app first (the script also stores `language_server.agybak` next to the
  binary).
- Only run builds/scripts you trust; this project never phones home or downloads
  anything.
- The patch only affects the local auth-result flag in the language server. It does not
  touch your Google account, credentials, or subscription.

## Credits

- [AvenCores/open-antigravity-patcher](https://github.com/AvenCores/open-antigravity-patcher)
  (Open AG Patcher v1.3.8) — original concept, gate discovery, and patch layout. The
  upstream repository is currently unavailable; this project is an independent
  re-implementation and adaptation for Antigravity 2.42.0.
- Everyone who reported the 2.42.0 breakage and tested builds.

## License

[GNU General Public License v3.0 or later](LICENSE) (GPL-3.0-or-later).
