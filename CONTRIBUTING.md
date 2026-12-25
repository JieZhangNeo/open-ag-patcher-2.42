# Contributing

Thanks for helping keep this patcher usable! Antigravity ships updates often, so the most
valuable contributions are reports and gate signatures for new builds.

## Reporting a new Antigravity version

If `status` prints `Status: unknown` (or `apply` prints
`Unsupported build: gate signature not found`), please open an issue that includes:

1. Output of `python3 open_ag_patcher.py status`
2. Output of `python3 open_ag_patcher.py --version`
3. Platform: macOS version + `uname -m` (should be `arm64`), or Windows version +
   PowerShell `$env:PROCESSOR_ARCHITECTURE` (should be `AMD64`)
4. The Antigravity version (from `status` or the app's About dialog)

Please do **not** upload Google binaries or extracted machine code from them.

## Adding a gate

1. Locate the `hasValidAuth` check in the new `language_server` binary: on macOS it is
   normally in `authclient.(*PersonalAuthValidator).Validate`; on Windows x64 look for the
   `ValidateAndOnboardAccount` gate described in
   [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md).
2. Add an entry to `GATES` in `open_ag_patcher.py` with:
   - `id`, `version` (exact Antigravity version this gate targets, e.g. `"2.43.0"`),
     `format` (`macho-arm64`, `macho-x86_64`, `pe-x86_64` or `pe-arm64`), `desc`
   - `unpatched` / `patched` as byte regexes (`re.S`), using `.` only for variable
     branch displacements — never wildcard the whole check or stack slot
   - `fix` bytes replacing the start of a match, and `vaddr_base` (or `None`)

   For Windows x64 builds, add `_windows_gate("2.43.0", "98")`-style entries instead
   (the second argument is the hex stack slot; use `re.escape` for literal bytes and
   keep the branch displacement as the only wildcard). `version_supported()` refuses a
   detected app version that does not match the gate, so do not enable a build that has
   known extra validation rules until those are handled too.
3. Keep older gates and make sure the new unpatched/patched signatures are unique in the
   binary. Extend `tests/test_gate.py` with literal byte samples for the new gate.
4. Run the test suite:

   ```bash
   python3 -m unittest discover -s tests -v
   ```

5. Update `README.md`, `README.zh-CN.md`, `docs/REVERSE_ENGINEERING.md`, and
   `CHANGELOG.md`, then open a pull request.

## Style

- Python 3.9+ compatible, standard library only.
- Keep the script self-contained and dependency-free.
- Do not print or upload secrets, tokens, or Google binaries.

## Security

Please report security issues privately as described in [SECURITY.md](SECURITY.md).
