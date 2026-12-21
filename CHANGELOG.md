# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
