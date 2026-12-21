# Contributing

Thanks for helping keep this patcher usable! Antigravity ships updates often, so the most
valuable contributions are reports and gate signatures for new builds.

## Reporting a new Antigravity version

If `status` prints `Status: unknown` (or `apply` prints
`Unsupported build: gate signature not found`), please open an issue that includes:

1. Output of `python3 open_ag_patcher.py status`
2. Output of `python3 open_ag_patcher.py --version`
3. macOS version and `uname -m`
4. The Antigravity version (`CFBundleShortVersionString`)

Please do **not** upload Google binaries or extracted machine code from them.

## Adding a gate

1. Locate the `hasValidAuth` check in `PersonalAuthValidator.Validate` for the new
   `language_server` (see [docs/REVERSE_ENGINEERING.md](docs/REVERSE_ENGINEERING.md)).
2. Add a 16-byte `unpatched`/`patched` window plus the 8-byte `fix` and `vaddr_base` to
   `GATES` in `open_ag_patcher.py`. Keep both the old and new entries, and make sure the
   new unpatched and patched signatures are unique in the binary.
3. Add or extend tests in `tests/test_gate.py` if the signature shape differs.
4. Run the test suite:

   ```bash
   python3 -m unittest discover -s tests -v
   ```

5. Update `README.md`, `README.zh-CN.md`, and `CHANGELOG.md`, then open a pull request.

## Style

- Python 3.9+ compatible, standard library only.
- Keep the script self-contained and dependency-free.
- Do not print or upload secrets, tokens, or Google binaries.

## Security

Please report security issues privately as described in [SECURITY.md](SECURITY.md).
