# Reverse-engineering notes: Antigravity 2.42.0 gates

This document records how the 2.42.0 gates were found for **macOS arm64** and
**Windows x64**, and why the original Open AG Patcher v1.3.8 signatures no longer match.
It is provided for research and interoperability purposes and contains no Google binaries.

## Targets

| Platform | Binary | Version | Notes |
| --- | --- | --- | --- |
| macOS arm64 | `Antigravity.app/Contents/Resources/bin/language_server` | 2.35.2 / 2.42.0 / 2.43.0 | thin arm64 Mach-O, Go |
| Windows x64 | `Antigravity/resources/bin/language_server.exe` | 2.42.0 / 2.43.0 | PE32+ x86-64, Go |

Analysis tools: `otool`, `objdump`, Python standard library (Go `pclntab` parser, PE/Mach-O
section mapping). Both binaries keep full Go function names in their `pclntab` tables, so the
gate is located by symbol first and then verified against its machine code.

---

## macOS arm64 (2.42.0)

### Function of interest

`google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate`

- 2.35.2: entry offset `0x280a530`, size `0x140`
- 2.42.0: entry offset `0x1ef2b40`, size `0x1f0`

Both versions call `EnterpriseAuthValidator.Validate` first and store the returned
`AuthResult`. The code then inspects a boolean at offset `8` of the result structure and
only copies the OAuth token to offsets `0x60`/`0x58` when that flag is set. In 2.42.0 the
function was refactored (larger stack frame, `x3` as the result base, `w4` for the flag),
which changed the instruction encodings the old signature depended on.

### Disassembly (arm64)

2.35.2:

```text
10280b560: 39402003  ldrb w3, [x0, #8]   ; result->hasValidAuth
10280b564: 360001a3  tbz  w3, #0, skip
10280b568: a94813e3  ldp  x3, x4, [sp, #0x80]
10280b56c: a9061003  stp  x3, x4, [x0, #0x60]
```

Old signature (simplified): `ldrb w3,[x0,#8]; tbz w3,#0,skip; <1-2 setup>; stp x3,x4,[x0,#0x60]`.

2.42.0:

```text
101ef3ad4: f94027e0  ldr  x0, [sp, #0x48]   ; error check
101ef3ad8: b4000060  cbz  x0, 0x101ef3ae4
101ef3adc: f9402be3  ldr  x3, [sp, #0x50]
101ef3ae0: 14000010  b    0x101ef3b20
101ef3ae4: f9402be3  ldr  x3, [sp, #0x50]   ; result pointer
101ef3ae8: 39402064  ldrb w4, [x3, #8]      ; result->hasValidAuth
101ef3aec: 360001a4  tbz  w4, #0, 0x101ef3b20
101ef3af0: a94997e4  ldp  x4, x5, [sp, #0x98]
101ef3af4: a9061464  stp  x4, x5, [x3, #0x60]
```

Gate window used by the script (file offset `0x1ef3ae8`):

```text
unpatched: 64 20 40 39  a4 01 00 36  e4 97 49 a9  64 14 06 a9
patched:   24 00 80 52  64 20 00 39  e4 97 49 a9  64 14 06 a9
```

`fix = 24 00 80 52 64 20 00 39` encodes:

```text
mov  w4, #1
strb w4, [x3, #8]
```

Execution then falls through to `0x101ef3af0`, attaching the token as it would for an
authenticated result. The 16-byte window with the unpatched prefix, and the 16-byte window
with the patched prefix, each occur exactly once in the 2.42.0 binary.

Replacing the branch with `mov` + `strb` (rather than NOP-ing the `tbz`) keeps both the
stored flag and the token-attachment path consistent, matching the original patcher's
behaviour.

### 2.43.0 update (macOS arm64)

The official 2.43.0 arm64 app contains `language_server` of **232,557,200 bytes**
(SHA-256 `f99dd61feaf00864f1a22759ff58969b4b9329b81f28ceaef5b24665b5b8fa30`). The gate
is still in `PersonalAuthValidator.Validate` (entry RVA `0x1f382d0`, vaddr
`0x101f391d0`, size `0x360`), at file offset `0x1f392c4` / vaddr `0x101f392c4`:

```text
101f392c0: f94033e3  ldr  x3, [sp, #0x60]   ; result pointer
101f392c4: 39402064  ldrb w4, [x3, #8]      ; result->hasValidAuth
101f392c8: 360001a4  tbz  w4, #0, 0x101f392fc
101f392cc: a94a97e4  ldp  x4, x5, [sp, #0xa8]
101f392d0: a9061464  stp  x4, x5, [x3, #0x60]
```

Only the `ldp` stack slot changed versus 2.42.0: `0x98` → `0xa8` (stack frame grew from
`0x70` to `0x80`). The 8-byte fix `24 00 80 52 64 20 00 39` is identical:

```text
unpatched: 64 20 40 39  a4 01 00 36  e4 97 4a a9  64 14 06 a9
patched:   24 00 80 52  64 20 00 39  e4 97 4a a9  64 14 06 a9
```

Validated on a copy of the official app: `apply` patches the gate, the bundle re-signs
ad-hoc, `codesign --verify` succeeds and the patched binary starts with `--help`.

---

## Windows x64 (2.42.0 / 2.43.0)

### Binary provenance

- Official installer: `Antigravity-x64.exe` (NSIS) from the official download bucket;
  inner archive `$PLUGINSDIR/app-64.7z` contains `resources/bin/language_server.exe`.
- `language_server.exe`: PE32+ x86-64, **251,691,160 bytes**, Go.
- Original SHA-256:
  `2d697d329d0653b2cc0252898e2bf59e877d977aa9e53e554c89f8a6dc91073c`

### Function and gate

Go `pclntab` in the PE has `textStart = 0`, so function offsets are RVAs. The gate RVA
`0x2535aa1` maps to file offset `0x25350a1` inside `.text` and lies in:

`google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount`
(entry RVA `0x2535620`, gate at relative offset `0x481`).

```text
2535aa1: 80 78 08 00              cmp byte ptr [rax+8], 0   ; result->hasValidAuth
2535aa5: 74 47                    je  short 0x2535aee
2535aa7: 48 8b 94 24 88 00 00 00  mov rdx, [rsp+0x88]       ; token on stack
2535aaf: 48 89 50 60              mov [rax+0x60], rdx
```

Why v1.3.8 missed it: the old x64 signature matched an 8-bit stack displacement slot
(`48 8b .. 24 ..`) with the older stack layout; 2.42.0 uses a 32-bit displacement and stack
slot `0x88` (the intermediate 2.40/2.41 community signatures accepted `0x90`/`0x88` via a
disp32 form, but v1.3.8 itself does not).

The script matches the branch byte as a wildcard and pins the stack slot to `0x88`:

```text
unpatched regex: 80 78 08 00 74 . 48 8b 94 24 88 00 00 00 48 89 50 60
patched regex:   c6 40 08 01 90 90 48 8b 94 24 88 00 00 00 48 89 50 60
```

`fix = c6 40 08 01 90 90` encodes:

```text
mov byte ptr [rax+8], 1
nop
nop
```

Execution falls through to `mov rdx, [rsp+0x88]` / `mov [rax+0x60], rdx`, attaching the
token as for an authenticated result.

### Verification against the official binary

The gate pattern occurs exactly once in the official 251,691,160-byte binary. Applying the
6-byte fix at file offset `0x25350a1` gives SHA-256:

`167f98503bb1c6ef29547bb8dc9f4fe326efe80b6d6c9159e413102acabf523e`

which matches the independently validated 2.42.0 Windows patched binary hash. Restoring
the `.agybak` copy returns the original SHA-256 above. There is no code-signing step on
Windows; the modified executable still loads locally even though its Authenticode
signature is no longer valid. Do not distribute modified binaries.

### 2.43.0 update (Windows x64)

The official 2.43.0 installer contains a rebuilt `language_server.exe` of
**256,059,136 bytes** (SHA-256
`549edf224263ae64d0fda3c66f7d27357f207b6260d9d6e023fc3400e584f3d8`). The gate is still in
`authclient.ValidateAndOnboardAccount` (entry RVA `0x25886c0`), now at gate RVA
`0x2588a02` / file offset `0x2588002` (relative offset `0x342`):

```text
2588002: 80 78 08 00              cmp byte ptr [rax+8], 0
2588006: 74 47                    je  short 0x258804f
2588008: 48 8b 94 24 98 00 00 00  mov rdx, [rsp+0x98]
2588010: 48 89 50 60              mov [rax+0x60], rdx
```

Only the stack slot changed versus 2.42.0: `0x88` → `0x98`. The 6-byte fix
`c6 40 08 01 90 90` (`mov byte ptr [rax+8],1 ; nop ; nop`) is identical. Applying it gives
SHA-256:

`91c01d35d86d2527f8d6f0ad46abd615047c56b1ef52c8308252a125e1086dcd`

and `restore` returns the original hash above. The branch target (`0x258804f`) is the
epilogue path (`mov rcx,[rsp+0x58]; leave; ret`); the patched fall-through reaches the
token-attachment instructions as in 2.42.0. The script keeps separate gates for
`0x88` and `0x98` instead of wildcarding the stack slot, so an unknown layout is refused
rather than guessed.

**Note on 2.43.1:** its `language_server.exe` is slightly different (256,059,616 bytes,
SHA-256 `4983d9bda866057ad119e6635f268eeb1f0a6fa26d7155a703d3ca7b58152674`), yet the gate
bytes are identical to 2.43.0. 2.43.1 adds new validation rules, so v0.3.0's brief
enablement was rolled back in v0.4.0: each gate now carries a `version` and the script
refuses a detected 2.43.1 install with exit code `2` instead of patching it. If v0.3.0
already patched a 2.43.1 install, `restore` returns the original binary from `.agybak`.

---

## Script verification

- `open_ag_patcher.py status` reports the gate location and `patched` state after apply.
- `objdump -d --start-address=0x101ef3ae4 --stop-address=0x101ef3af8` shows the patched
  macOS instructions; running the patched arm64 binary with `--help` exits normally.
- `codesign --verify --verbose=2 language_server` succeeds after macOS ad-hoc re-signing.
- Windows path: status reports `pe-x86_64`, `unpatched`/`patched`, and the SHA-256 values
  above before/after in the end-to-end test.
- Version guard: a gate only applies to its own Antigravity version. A 2.43.1 install is
  reported as `unsupported` / refused with exit code `2` even though its Windows bytes
  match the 2.43.0 gate; `restore` remains available for backups.
- Gate patterns are matched as byte regexes; `apply` refuses to write if no match or more
  than one match is found, verifies `patched` state after writing, and keeps the original
  in `*.agybak`.
