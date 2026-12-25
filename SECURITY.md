# Security Policy

## Supported versions

Only the latest release of `open_ag_patcher.py` in this repository is supported.

## Reporting a vulnerability

Please report security issues **privately** through GitHub:
open the repository's **Security** tab and choose **Report a vulnerability** (GitHub
private vulnerability reporting). Do not publish exploit details in public issues before
a fix is available.

Examples of issues that belong here:

- The script can modify files outside the Antigravity app bundle or invoke external
  commands with untrusted input.
- Backup/restore or signing logic can leave the app in an unsafe or unverifiable state.
- A processed binary or log leaks local secrets.

## Scope notes

- This project patches and re-signs a Google application binary. Only download releases
  and scripts from the official repository
  (`https://github.com/JieZhangNeo/open-ag-patcher-2.42`).
- The script performs no network requests and collects no telemetry.
- macOS may reject the patched bundle if you copy it to another machine; re-run `apply`
  locally instead of distributing a modified app.
- On Windows the patched `language_server.exe` keeps an invalid Authenticode signature;
  the script skips re-signing there, so only use it locally and never redistribute
  modified binaries.
