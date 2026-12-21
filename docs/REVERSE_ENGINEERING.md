# Reverse-engineering notes: Antigravity 2.42.0 gate

This document records how the 2.42.0 arm64 gate was found and why the original
Open AG Patcher v1.3.8 signature no longer matches. It is provided for research and
interoperability purposes and contains no Google binaries.

## Target

- App: Google Antigravity `com.google.antigravity`
- Versions compared: **2.35.2** (original patched build) and **2.42.0** (updated build)
- Binary: `Antigravity.app/Contents/Resources/bin/language_server` (Go, Mach-O arm64)
- Analysis tools: `otool`, `objdump`, Python standard library (Go `pclntab` parser)

Both binaries are thin arm64 Mach-O. Their Go symbol tables (`__lrodata_gopcln` ->
pclntab) still carry full function names, so the relevant function can be located by
name rather than by scanning blindly.

## Function of interest

`google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate`

- 2.35.2: entry offset `0x280a530`, size `0x140`
- 2.42.0: entry offset `0x1ef2b40`, size `0x1f0`

Both versions call `EnterpriseAuthValidator.Validate` first and store the returned
`AuthResult`. The code then inspects a boolean at offset `8` of the result structure and
only copies the OAuth token to offsets `0x60`/`0x58` when that flag is set. In 2.42.0 the
function was refactored (larger stack frame, `x3` as the result base, `w4` for the flag),
which changed the instruction encodings the old signature depended on.

## Disassembly (arm64)

### 2.35.2

```text
10280b4f4: cbz  x0, ...                  ; result nil check
...
10280b558: bl   ...                      ; Validate
10280b55c: cbnz x1, ...                  ; error check
10280b560: 39402003  ldrb w3, [x0, #8]   ; result->hasValidAuth
10280b564: 360001a3  tbz  w3, #0, skip
10280b568: a94813e3  ldp  x3, x4, [sp, #0x80]
10280b56c: a9061003  stp  x3, x4, [x0, #0x60]
```

Old signature (simplified):

```text
ldrb w3, [x0, #8]
tbz  w3, #0, skip
<1-2 setup instructions>
stp  x3, x4, [x0, #0x60]
```

### 2.42.0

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
authenticated result. The 16-byte window with the unpatched prefix, and the 16-byte
window with the patched prefix, each occur exactly once in the 2.42.0 binary; the script
refuses to proceed if either count is not exactly one.

## Verification

- `open_ag_patcher.py status` reports the gate location and `patched` state after apply.
- `objdump -d --start-address=0x101ef3ae4 --stop-address=0x101ef3af8` shows the patched
  instructions.
- `codesign --verify --verbose=2 language_server` succeeds after ad-hoc re-signing.
- Running the patched binary with `--help` exits normally (flag usage), confirming the
  modified code section loads on arm64.

## Note on the patch technique

Replacing the branch with `mov` + `strb` is used instead of simply NOP-ing the `tbz`
because the boolean itself is also consumed by the result object; forcing the stored byte
to `1` keeps both the flag and the token-attachment path consistent, matching the
behaviour of the original patcher.
