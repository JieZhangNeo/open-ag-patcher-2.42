#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Open AG Patcher for Antigravity 2.42.0 (macOS arm64).

A dependency-free gate adaptation for the Antigravity 2.42.0 `language_server`
binary. It restores the behaviour of the original Open AG Patcher v1.3.8 on the
new build: force the `hasValidAuth` flag produced by
`authclient.(*PersonalAuthValidator).Validate` so the local client accepts the
account's auth result.

Why the old patcher stopped matching
------------------------------------
2.35.2 (arm64), PersonalAuthValidator.Validate:
    10280b560: 39402003  ldrb w3, [x0, #8]        ; result->hasValidAuth
    10280b564: 360001a3  tbz  w3, #0, skip
    10280b568: a94813e3  ldp  x3, x4, [sp, #0x80]
    10280b56c: a9061003  stp  x3, x4, [x0, #0x60]  ; attach token

2.42.0 (arm64), same function, refactored (different registers/stack layout):
    101ef3ae8: 39402064  ldrb w4, [x3, #8]
    101ef3aec: 360001a4  tbz  w4, #0, skip
    101ef3af0: a94997e4  ldp  x4, x5, [sp, #0x98]
    101ef3af4: a9061464  stp  x4, x5, [x3, #0x60]

Patch: replace `ldrb w4,[x3,#8]; tbz w4,#0,skip` (8 bytes) with
       `mov w4,#1; strb w4,[x3,#8]` and fall through into the token block.

Usage
-----
    python3 open_ag_patcher.py status  [--app /Applications/Antigravity.app]
    python3 open_ag_patcher.py apply   [--app ...] [--force]
    python3 open_ag_patcher.py restore [--app ...] [--force]

Only the Python standard library is used; macOS `codesign`, `xattr`, `chflags`
and `pgrep` are invoked for signing and process checks.
"""

from __future__ import annotations

import argparse
import os
import plistlib
import struct
import subprocess
import sys
import tempfile

__version__ = "0.1.0"

DEFAULT_APP = "/Applications/Antigravity.app"
BINARY_REL = "Contents/Resources/bin/language_server"
BAK_EXT = ".agybak"

# Gate signatures: the unpatched 16-byte window and its patched counterpart.
# The first 8 bytes are swapped (ldrb+tbz -> mov+strb); the following ldp/stp
# pair that copies the token into the result stays intact.
GATES = [
    {
        "desc": "PersonalAuthValidator.Validate: hasValidAuth=true (arm64, 2.42.0)",
        "unpatched": bytes.fromhex("64204039a4010036e49749a9641406a9"),
        "patched": bytes.fromhex("2400805264200039e49749a9641406a9"),
        "fix": bytes.fromhex("2400805264200039"),
        "vaddr_base": 0x100000000,
    },
]


class PatchError(Exception):
    pass


def read_info(app: str) -> tuple[str, str]:
    info = os.path.join(app, "Contents", "Info.plist")
    with open(info, "rb") as f:
        pl = plistlib.load(f)
    version = str(pl.get("CFBundleShortVersionString", "?"))
    bundle_id = str(pl.get("CFBundleIdentifier", "?"))
    return version, bundle_id


def macho_arch(data: bytes) -> str:
    if len(data) < 32:
        return "unknown"
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        return "not-macho64-le"
    cputype = struct.unpack_from("<I", data, 4)[0]
    return {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cputype, f"cpu_{cputype:#x}")


def find_gate(data: bytes):
    """Return (state, gate, offset).

    state is one of: 'unpatched', 'patched', 'unknown'.
    Raises PatchError when more than one candidate is found.
    """
    hits = []
    for gate in GATES:
        for state in ("unpatched", "patched"):
            sig = gate[state]
            start = 0
            while True:
                i = data.find(sig, start)
                if i < 0:
                    break
                hits.append((state, gate, i))
                start = i + 1
    if len(hits) == 1:
        return hits[0]
    if not hits:
        return ("unknown", None, None)
    raise PatchError(f"ambiguous gate match ({len(hits)} hits): refusing to guess")


def run(cmd, timeout=180, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        detail = (r.stderr or r.stdout).strip()
        raise PatchError(f"command failed ({r.returncode}): {' '.join(cmd)}\n{detail}")
    return r


def running_processes(app: str) -> list[int]:
    pattern = os.path.join(os.path.realpath(app), "Contents")
    r = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
    pids = []
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if line.isdigit():
            pids.append(int(line))
    return pids


def remove_quarantine(path: str):
    subprocess.run(["xattr", "-dr", "com.apple.quarantine", path], capture_output=True)
    subprocess.run(["xattr", "-d", "com.apple.quarantine", path], capture_output=True)


def resign(app: str, binary: str):
    # Same order the original patcher used: whole bundle first (deep), then binary.
    run(["/usr/bin/codesign", "--force", "--deep", "--sign", "-", app])
    run(["/usr/bin/codesign", "--force", "--sign", "-", binary])
    remove_quarantine(app)
    remove_quarantine(binary)


def atomic_write_exec(path: str, data: bytes):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".agpatch-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        st = None
        try:
            st = os.stat(path)
        except FileNotFoundError:
            pass
        os.chmod(tmp, (st.st_mode & 0o777) if st else 0o755)
        if st is not None:
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except PermissionError:
                pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def cmd_status(app: str) -> int:
    version, bundle_id = read_info(app)
    binary = os.path.join(app, BINARY_REL)
    if not os.path.isfile(binary):
        print(f"[!] language_server not found: {binary}")
        return 2
    with open(binary, "rb") as f:
        data = f.read()
    arch = macho_arch(data)
    state, gate, off = find_gate(data)
    print(f"App:      {app}")
    print(f"Bundle:   {bundle_id} {version}")
    print(f"Binary:   {binary} ({len(data)} bytes, {arch})")
    if gate:
        print(f"Gate:     {gate['desc']}")
        print(f"Location: file 0x{off:x} (vaddr ~0x{gate['vaddr_base'] + off:x})")
    print(f"Status:   {state}")
    bak = binary + BAK_EXT
    print(f"Backup:   {'yes' if os.path.exists(bak) else 'no'} ({bak})")
    return 0 if state != "unknown" else 2


def cmd_apply(app: str, force: bool) -> int:
    version, _ = read_info(app)
    binary = os.path.join(app, BINARY_REL)
    if not os.path.isfile(binary):
        print(f"[!] language_server not found: {binary}")
        return 2
    with open(binary, "rb") as f:
        data = f.read()
    arch = macho_arch(data)
    if arch != "arm64":
        print(f"[!] unsupported architecture: {arch} (this patcher only covers arm64)")
        return 2
    state, gate, off = find_gate(data)
    print(f"Antigravity {version} | {arch} | status: {state}")
    if state == "patched":
        print("[i] Already patched - nothing to do.")
        return 0
    if state != "unpatched":
        print("[!] Unsupported build: gate signature not found in language_server.")
        print("    This patcher only knows the 2.42.0 arm64 gate layout.")
        return 2

    pids = running_processes(app)
    if pids and not force:
        print(f"[!] Antigravity is still running (pids: {pids}).")
        print("    Quit Antigravity (Cmd+Q) completely and run again, or pass --force.")
        return 3

    bak = binary + BAK_EXT
    if os.path.exists(bak) and open(bak, "rb").read() == data:
        print(f"[i] Backup already up to date: {os.path.basename(bak)}")
    else:
        note = "Refreshing stale backup (app was updated)" if os.path.exists(bak) else "Creating backup"
        print(f"[i] {note} -> {os.path.basename(bak)}")
        atomic_write_exec(bak, data)

    new = data[:off] + gate["fix"] + data[off + 8:]
    if len(new) != len(data):
        raise PatchError("internal error: size changed")
    changed = sum(1 for a, b in zip(data[off:off + 8], new[off:off + 8]) if a != b)
    if changed != 7 or new[off + 8:off + 16] != data[off + 8:off + 16]:
        raise PatchError(f"internal error: unexpected byte diff count {changed}")

    subprocess.run(["chflags", "nouchg", binary], capture_output=True)
    atomic_write_exec(binary, new)
    print(f"[+] Patched gate at file 0x{off:x} (vaddr ~0x{gate['vaddr_base'] + off:x})")

    print("[*] Re-signing app bundle and binary (ad-hoc)...")
    resign(app, binary)

    with open(binary, "rb") as f:
        state2, _, _ = find_gate(f.read())
    if state2 != "patched":
        raise PatchError(f"verification failed: post-patch state is {state2}")
    vr = run(["/usr/bin/codesign", "--verify", "--verbose=2", binary], check=False)
    print("[+] Signature check:", "OK" if vr.returncode == 0 else f"WARN: {(vr.stderr or '').strip()}")
    print("[+] Done. Launch Antigravity and test. Backup kept at:", bak)
    return 0


def cmd_restore(app: str, force: bool) -> int:
    binary = os.path.join(app, BINARY_REL)
    bak = binary + BAK_EXT
    if not os.path.isfile(bak):
        print(f"[!] No backup found: {bak}")
        return 2
    pids = running_processes(app)
    if pids and not force:
        print(f"[!] Antigravity is still running (pids: {pids}). Quit it first or pass --force.")
        return 3
    with open(bak, "rb") as f:
        data = f.read()
    state, _, _ = find_gate(data)
    if state != "unpatched":
        print(f"[!] Backup does not look like an unpatched 2.42.0 binary (state={state}); aborting.")
        return 2
    subprocess.run(["chflags", "nouchg", binary], capture_output=True)
    atomic_write_exec(binary, data)
    resign(app, binary)
    print("[+] Restored original language_server from backup and re-signed.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="open_ag_patcher.py",
        description="Open AG Patcher for Antigravity 2.42.0 (macOS arm64)",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("action", choices=["status", "apply", "restore"])
    ap.add_argument("--app", default=DEFAULT_APP, help=f"path to Antigravity.app (default: {DEFAULT_APP})")
    ap.add_argument("--force", action="store_true", help="skip the running-process check")
    args = ap.parse_args(argv)
    try:
        if args.action == "status":
            return cmd_status(args.app)
        if args.action == "apply":
            return cmd_apply(args.app, args.force)
        return cmd_restore(args.app, args.force)
    except PatchError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
