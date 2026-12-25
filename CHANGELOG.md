# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-26

### Changed

- **Rolled back Antigravity 2.43.1 support.** 2.43.1 adds new validation rules; its
  Windows gate was removed and a version check now refuses 2.43.1 installs (exit `2`)
  even though their Windows binary matches the 2.43.0 gate layout. `restore` still works
  for installs patched by v0.3.0.
- **Added Antigravity 2.43.0 support on both platforms** (2.42.0 support kept):
  - macOS arm64: `PersonalAuthValidator.Validate` at file offset `0x1f392c4`; `ldp`
    stack slot moved `0x98` → `0xa8`, same 8-byte fix.
  - Windows x64: `ValidateAndOnboardAccount` at file offset `0x2588002` / RVA
    `0x2588a02`; stack slot `0x98`, same 6-byte fix.
- Gates now carry an exact `version`; `status`/`apply` report unsupported versions
  instead of patching. Tests expanded to 30 cases.

### Verified

- Windows 2.43.0 (official `language_server.exe`, 256,059,136 bytes):
  `549edf22…584f3d8` → `91c01d35…1086dcd`, `restore` → original.
- macOS 2.43.0 (official app copy): patch applied, ad-hoc re-signed, `codesign --verify`
  OK, binary runs with `--help`.

[0.4.0]: https://github.com/JieZhangNeo/open-ag-patcher-2.42/releases/tag/v0.4.0

## [0.3.0] - 2026-12-26

### Added

- Windows x64 support for Antigravity **2.43.1**: gate in
  `authclient.ValidateAndOnboardAccount` (file offset `0x2588002` / RVA `0x2588a02`)
  with stack slot `0x98`; same 6-byte fix as 2.42.0.
- `_windows_gate(version, stack_disp)` helper to register additional Windows gate layouts.
- Tests for the 2.43.1 gate and stack-slot separation (22 tests total).

### Changed

- Unsupported-build message lists all supported builds (macOS arm64 2.42.0; Windows x64
  2.42.0 / 2.43.1).
- Validated against the official 2.43.1 `language_server.exe`
  (original SHA-256 `4983d9bd…`, patched `28a9810e…`).

[0.3.0]: https://github.com/JieZhangNeo/open-ag-patcher-2.42/releases/tag/v0.3.0

## [0.2.0] - 2026-12-25

### Added

- Windows 10/11 x64 support for Antigravity **2.42.0**:
  `authclient.ValidateAndOnboardAccount` gate (`cmp byte [rax+8],0; je` ->
  `mov byte [rax+8],1; nop; nop`), with automatic install discovery
  (`%LOCALAPPDATA%\Programs`, Program Files, uninstall registry) and `--app` override.
- PE / Mach-O binary format detection (`pe-x86_64`, `pe-arm64`, `macho-arm64`,
  `macho-x86_64`) and Windows process check via `tasklist`.
- Version detection from `resources/app.asar` (`package.json`) for Windows installs.
- Windows CI job (Python 3.12) alongside Ubuntu CI; tests for Windows gate matching
  (including the branch-displacement wildcard), PE detection and target resolution.

### Changed

- Gate signatures are now byte regexes; `apply`/`restore` skip macOS code-signing for
  PE targets and only re-sign Mach-O bundles.
- `status` prints `Product:` instead of `Bundle:`; `--app` is optional on all platforms
  and accepts an install directory, `Antigravity.exe` or `language_server.exe` on Windows.
- Target-not-found now exits with code `2` (same as unsupported build).

[0.2.0]: https://github.com/JieZhangNeo/open-ag-patcher-2.42/releases/tag/v0.2.0

## [0.1.0] - 2026-12-21

### Added

- Gate signature and patch for Antigravity **2.42.0** (macOS arm64) in
  `authclient.(*PersonalAuthValidator).Validate` (`hasValidAuth=true`).
- Standalone CLI with `status`, `apply`, and `restore` actions, `--app` path override,
  `--force` process-check override, and `--version`.
- Automatic backup to `language_server.agybak` (refreshed after app updates),
  atomic in-place write, and ad-hoc re-signing of the app bundle and binary.
- Guardrails: unique-match check before patching, byte-diff assertion, post-patch
  verification, architecture check, and exit codes for scripting.
- English and Simplified Chinese documentation, reverse-engineering notes, unit tests,
  and GitHub Actions CI.

[0.1.0]: https://github.com/JieZhangNeo/open-ag-patcher-2.42/releases/tag/v0.1.0
