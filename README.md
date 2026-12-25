# Open AG Patcher for Antigravity 2.42 / 2.43.0 (macOS arm64 / Windows x64)

[![CI](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml/badge.svg)](https://github.com/JieZhangNeo/open-ag-patcher-2.42/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
![macOS arm64](https://img.shields.io/badge/macOS-arm64-lightgrey)
![Windows x64](https://img.shields.io/badge/Windows-x64-lightgrey)
![Antigravity](https://img.shields.io/badge/Antigravity-2.42.0%20%2F%202.43.0-green)

**English** | [简体中文](README.zh-CN.md)

A small, dependency-free Python script that re-applies the `hasValidAuth` gate patch to
Google Antigravity on **macOS arm64** and **Windows 10/11 x64**, after the original
[Open AG Patcher](https://github.com/AvenCores/open-antigravity-patcher) v1.3.8 stopped
matching the newer `language_server` binaries.

| Supported builds | macOS arm64 | Windows x64 |
| --- | --- | --- |
| **Antigravity 2.42.0** | ✅ | ✅ |
| **Antigravity 2.43.0** | ✅ | ✅ |
| Antigravity 2.43.1 | ❌ withdrawn (new validation rules) | ❌ withdrawn (new validation rules) |

> [!NOTE]
> v0.3.0 briefly enabled 2.43.1 on Windows; that enablement was rolled back in v0.4.0
> because 2.43.1 added new validation rules. The script also checks the app version and
> refuses 2.43.1 even though its Windows binary shares the 2.43.0 gate layout.

> [!WARNING]
> This is an unofficial community project. It is **not affiliated with Google or
> AvenCores**. Use at your own risk. The patch modifies an application binary; it may stop
> working after any Antigravity update and may not be permitted by Google's Terms of
> Service. This repository does **not** contain any Google binaries.

## Why a new patcher was needed

**macOS arm64** — v1.3.8 matched a fixed ARM64 instruction sequence inside
`authclient.(*PersonalAuthValidator).Validate`. In 2.42.0 the same logic moved to
different registers and stack slots, so the old signature no longer matches.

```text
2.35.2 (old signature)                    2.42.0 (this repo)
ldrb w3, [x0, #8]                         ldrb w4, [x3, #8]
tbz  w3, #0, skip                         tbz  w4, #0, skip
ldp  x3, x4, [sp, #0x80]                  ldp  x4, x5, [sp, #0x98]
stp  x3, x4, [x0, #0x60]                  stp  x4, x5, [x3, #0x60]
```

The 2.43.0 build keeps the same register layout but moves the `ldp` stack slot from
`0x98` to `0xa8`, so it has its own gate entry (file offset `0x1f392c4`).

**Windows x64** — the gate lives inside `authclient.ValidateAndOnboardAccount` and loads
the token via a 32-bit stack displacement (`mov rdx, [rsp+slot]`). The old x64 signature
only matched short displacements / the older stack slot, so it reports
`gate signature not found`. The stack slot moved from `0x88` (2.42.0) to `0x98` (2.43.0);
both builds are covered by explicit gates using the same 6-byte fix. **2.43.1** shares the
2.43.0 Windows layout but adds new validation rules, so its support was withdrawn in
v0.4.0 and the version check refuses it.

```text
unpatched (2.42.0 / 2.43.0 x64)            patched (this repo)
cmp byte ptr [rax+8], 0                    mov byte ptr [rax+8], 1
je  short skip                             nop ; nop
mov rdx, [rsp+0x88 / 0x98]                 mov rdx, [rsp+0x88 / 0x98]
mov [rax+0x60], rdx                        mov [rax+0x60], rdx
```

See [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md) for the full analysis of
both platforms.

## How it works

`open_ag_patcher.py` locates the gate window in the installed `language_server` binary
and replaces only the first bytes of the check:

**macOS** (`/Applications/Antigravity.app/Contents/Resources/bin/language_server`)
```text
before: ldrb w4, [x3, #8] ; tbz  w4, #0, skip   (64 20 40 39 a4 01 00 36)
after:  mov  w4, #1       ; strb w4, [x3, #8]   (24 00 80 52 64 20 00 39)
```

**Windows** (`...\Antigravity\resources\bin\language_server.exe`)
```text
before: 80 78 08 00 74 ??                       (cmp byte [rax+8],0 ; je)
after:  c6 40 08 01 90 90                       (mov byte [rax+8],1 ; nop ; nop)
```

The Windows gate covers stack slot `0x88` (2.42.0) and `0x98` (2.43.0). For macOS 2.43.0
the first 8 bytes are the same; only the following `ldp` slot changes from `0x98` to
`0xa8` (dedicated gate). Execution then falls through into the token-attachment block, so
the auth result reports `hasValidAuth = true`. The original binary is backed up next to it
(`language_server.agybak` or `language_server.exe.agybak`) before any write. On macOS the
app bundle is re-signed ad-hoc afterwards; on Windows no signing step is needed to run the
patched binary locally.

## Requirements

- **macOS**: Apple Silicon (`arm64`), macOS with built-in `codesign`, `xattr`, `chflags`,
  `pgrep`; Python 3.9+; Antigravity **2.42.0 or 2.43.0** in `/Applications` (or `~/Applications`)
- **Windows**: Windows 10 or 11 (64-bit, `x64`); Python 3.9+ from
  [python.org](https://www.python.org/downloads/windows/) (tick *Add python.exe to PATH*);
  Antigravity **2.42.0 or 2.43.0** installed for the current user or all users
- No third-party packages are required

## Usage

Quit Antigravity completely before patching (macOS: `Cmd+Q`; Windows: exit from the tray
icon, then make sure `Antigravity.exe` and `language_server.exe` are gone from Task Manager).

### macOS / Linux-style shells

```bash
# 1. Check what the script sees (read-only)
python3 open_ag_patcher.py status

# 2. Back up, patch and ad-hoc re-sign
python3 open_ag_patcher.py apply

# 3. Revert to the backed-up original binary
python3 open_ag_patcher.py restore
```

Example `status` output on a patched macOS install:

```text
App:      /Applications/Antigravity.app
Product:  com.google.antigravity 2.42.0
Binary:   /Applications/Antigravity.app/Contents/Resources/bin/language_server (229967248 bytes, macho-arm64)
Gate:     PersonalAuthValidator.Validate: hasValidAuth=true (arm64, 2.42.0, macOS)
Location: file 0x1ef3ae8 (vaddr ~0x101ef3ae8)
Status:   patched
Backup:   yes (.../language_server.agybak)
```

### Windows (PowerShell or cmd)

```powershell
py -3 open_ag_patcher.py status
py -3 open_ag_patcher.py apply
py -3 open_ag_patcher.py restore
```

The install is auto-discovered (`%LOCALAPPDATA%\Programs\Antigravity`, `Program Files`,
`Program Files (x86)`, `%APPDATA%`, and the uninstall registry key). If your install is in
a custom folder, pass it explicitly:

```powershell
py -3 open_ag_patcher.py apply --app "D:\Apps\Antigravity"
py -3 open_ag_patcher.py apply --app "C:\Users\me\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe"
```

Example `status` output on a patched Windows install:

```text
App:      C:\Users\me\AppData\Local\Programs\Antigravity
Product:  antigravity 2.43.0
Binary:   C:\Users\me\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe (256059136 bytes, pe-x86_64)
Gate:     ValidateAndOnboardAccount: hasValidAuth=true (x64, 2.43.0, Windows)
Location: file 0x2588002
Status:   patched
Backup:   yes (...\language_server.exe.agybak)
```

### Commands

| Command                         | Description                                                              |
| ------------------------------- | ------------------------------------------------------------------------ |
| `status`                        | Show version, platform, architecture, gate location, state and backup  |
| `apply [--force]`               | Back up, patch, verify (and ad-hoc re-sign on macOS)                    |
| `restore [--force]`             | Restore the original binary from `*.agybak`                             |
| `--app PATH`                    | Override auto-detection: `Antigravity.app` (macOS) or install dir/exe   |
| `--force`                       | Skip the running-process check                                           |
| `--version`                     | Print the patcher version                                                |

Exit codes: `0` success, `1` internal/patch error, `2` unsupported build or installation
not found, `3` Antigravity is still running.

## Troubleshooting

**macOS: `Operation not permitted` while creating `language_server.agybak`**

macOS App Management blocks Terminal from modifying another app bundle. Either enable
your terminal in **System Settings → Privacy & Security → App Management**, or run with
`sudo python3 open_ag_patcher.py apply`.

**Windows: `Access is denied` / `PermissionError`**

Antigravity or `language_server.exe` is still running, or the terminal lacks write access.
Quit Antigravity (check Task Manager for `Antigravity.exe` and `language_server.exe`) and
run again. If needed, right-click Start → *Terminal (Admin)* and retry.

**Windows: installation not found**

Pass `--app` pointing to the Antigravity install folder (the one containing
`resources\bin\language_server.exe`) or to `language_server.exe` directly.

**`Unsupported build: gate signature not found`**

This script supports **2.42.0** and **2.43.0** on macOS arm64 and Windows x64. Antigravity
**2.43.1** added new validation rules and is intentionally refused by the version check
even though its Windows binary shares the 2.43.0 gate layout. Use 2.43.0 or wait for an
updated patcher. If an earlier release (v0.3.0) already patched a 2.43.1 install, run
`restore` to recover the original binary. Unknown versions/builds are never written to.

**Antigravity updated itself and the patch is gone**

Updates replace the app files. Set Antigravity's update mode to *manual*/*none* in its
settings if you want to keep the patch, and re-check with `status` after any update.

**Antigravity does not start after patching**

Run `open_ag_patcher.py restore` (or reinstall from the official installer).

## Verification

- Unit tests cover gate detection (including the Windows branch-displacement wildcard),
  patching, binary format detection and target resolution: `python3 -m unittest discover -s tests -v`.
- CI runs the suite on Ubuntu (Python 3.9, 3.12, 3.13) and Windows (Python 3.12).
- Windows x64 gates were validated against the official binaries:
  - 2.42.0 (`251,691,160` bytes): original `2d697d329d0653b2cc0252898e2bf59e877d977aa9e53e554c89f8a6dc91073c`
    → patched `167f98503bb1c6ef29547bb8dc9f4fe326efe80b6d6c9159e413102acabf523e`
  - 2.43.0 (`256,059,136` bytes): original `549edf224263ae64d0fda3c66f7d27357f207b6260d9d6e023fc3400e584f3d8`
    → patched `91c01d35d86d2527f8d6f0ad46abd615047c56b1ef52c8308252a125e1086dcd`
  `restore` returns the original hash in both cases; see `docs/REVERSE_ENGINEERING.md`.
- macOS arm64 2.43.0 was validated on the official app copy: original binary SHA-256
  `f99dd61feaf00864f1a22759ff58969b4b9329b81f28ceaef5b24665b5b8fa30`; `apply` reaches
  `patched`, `codesign --verify` passes and the patched binary starts with `--help`.

## Safety and ethics

- Back up your app first (the script also stores the `.agybak` backup next to the binary).
- Only run builds/scripts you trust; this project never phones home or downloads anything.
- The patch only affects the local auth-result flag in the language server. It does not
  touch your Google account, credentials, or subscription.
- Do not redistribute modified Google binaries; run the script locally instead.

## Credits

- [AvenCores/open-antigravity-patcher](https://github.com/AvenCores/open-antigravity-patcher)
  (Open AG Patcher v1.3.8) — original concept, gate discovery and patch layout. The
  upstream repository is currently unavailable; this project is an independent
  re-implementation and adaptation for Antigravity 2.42.0.
- Community testers who validated the 2.42.0 gates on macOS and Windows.

## License

[GNU General Public License v3.0 or later](LICENSE) (GPL-3.0-or-later).
