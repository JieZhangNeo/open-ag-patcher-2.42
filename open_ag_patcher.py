#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Open AG Patcher for Antigravity 2.42.0 / 2.43.0 (macOS arm64 / Windows x64).

A dependency-free gate adaptation for the Antigravity 2.42.0 / 2.43.0
`language_server` binaries. It restores the behaviour of the original Open AG
Patcher v1.3.8 on the newer builds: force the `hasValidAuth` flag in the auth
result so the local client accepts the account's auth result.

Antigravity 2.43.1 adds new validation rules and is intentionally NOT enabled;
the script refuses it based on the detected app version.

macOS arm64, authclient.(*PersonalAuthValidator).Validate:
    2.42.0: ldrb w4,[x3,#8] ; tbz w4,#0,skip ; ldp x4,x5,[sp,#0x98] ; stp x4,x5,[x3,#0x60]
            (file offset 0x1ef3ae8)
    2.43.0: ldrb w4,[x3,#8] ; tbz w4,#0,skip ; ldp x4,x5,[sp,#0xa8] ; stp x4,x5,[x3,#0x60]
            (file offset 0x1f392c4)
    patched: mov w4,#1      ; strb w4,[x3,#8] ; ...   (same 8-byte fix for both)

Windows x64, authclient.ValidateAndOnboardAccount:
    unpatched: cmp byte ptr [rax+8],0 ; je short skip ; mov rdx,[rsp+slot] ; mov [rax+0x60],rdx
               slot 0x88: file offset 0x25350a1 (RVA 0x2535aa1) in 2.42.0 x64
               slot 0x98: file offset 0x2588002 (RVA 0x2588a02) in 2.43.0 x64
    patched:   mov byte ptr [rax+8],1 ; nop ; nop ; ...

The original patcher v1.3.8 stopped matching 2.42.0 on macOS because the same
logic moved to different registers and stack slots, and on Windows because the
gate lives in a refactored function with a new stack layout (0x88, later 0x98)
while the older signature only accepted 0x90 / short displacements.

Usage
-----
    python3 open_ag_patcher.py status  [--app PATH]
    python3 open_ag_patcher.py apply   [--app PATH] [--force]
    python3 open_ag_patcher.py restore [--app PATH] [--force]

On macOS the default --app is /Applications/Antigravity.app.
On Windows the default is auto-discovered (e.g. %LOCALAPPDATA%\\Programs\\Antigravity);
--app may be the install directory, Antigravity.exe, or language_server.exe.

Only the Python standard library is used; macOS `codesign`, `xattr`, `chflags`
and `pgrep` are invoked for signing and process checks, Windows uses `tasklist`.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import struct
import subprocess
import sys
import tempfile

__version__ = "0.4.0"

BAK_EXT = ".agybak"
MAC_BINARY_REL = os.path.join("Contents", "Resources", "bin", "language_server")
WIN_BINARY_REL = os.path.join("resources", "bin", "language_server.exe")


def _windows_gate(version: str, stack_disp: str) -> dict:
    """Build the x64 gate entry for one Antigravity version (stack slot 0x88/0x98)."""
    tail = bytes.fromhex(stack_disp) + b"\x00\x00\x00\x48\x89\x50\x60"  # [rsp+slot] ; mov [rax+0x60],rdx
    rest = bytes.fromhex("488b9424") + tail
    return {
        "id": "windows-x64-" + version,
        "version": version,
        "format": "pe-x86_64",
        "desc": f"ValidateAndOnboardAccount: hasValidAuth=true (x64, {version}, Windows)",
        # cmp byte ptr [rax+8],0 ; je short skip ; mov rdx,[rsp+slot] ; mov [rax+0x60],rdx
        # re.escape keeps literal bytes (e.g. 0x24 '$') from being parsed as regex syntax;
        # only the je displacement after 0x74 is a wildcard.
        "unpatched": re.escape(bytes.fromhex("8078080074")) + b"." + re.escape(rest),
        "patched": re.escape(bytes.fromhex("c64008019090") + rest),
        "fix": bytes.fromhex("c64008019090"),  # mov byte ptr [rax+8],1 ; nop ; nop
        "vaddr_base": None,
    }


# Gate patterns are byte regexes (re.S) because a variable branch displacement
# can be matched with '.'. `fix` replaces the first len(fix) bytes of a match.
GATES = [
    {
        "id": "macos-arm64-2.42.0",
        "version": "2.42.0",
        "format": "macho-arm64",
        "desc": "PersonalAuthValidator.Validate: hasValidAuth=true (arm64, 2.42.0, macOS)",
        # ldrb w4,[x3,#8] ; tbz w4,#0,skip ; ldp x4,x5,[sp,#0x98] ; stp x4,x5,[x3,#0x60]
        "unpatched": rb"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x97\x49\xa9\x64\x14\x06\xa9",
        "patched": rb"\x24\x00\x80\x52\x64\x20\x00\x39\xe4\x97\x49\xa9\x64\x14\x06\xa9",
        "fix": bytes.fromhex("2400805264200039"),  # mov w4,#1 ; strb w4,[x3,#8]
        "vaddr_base": 0x100000000,
    },
    {
        "id": "macos-arm64-2.43.0",
        "version": "2.43.0",
        "format": "macho-arm64",
        "desc": "PersonalAuthValidator.Validate: hasValidAuth=true (arm64, 2.43.0, macOS)",
        # ldrb w4,[x3,#8] ; tbz w4,#0,skip ; ldp x4,x5,[sp,#0xa8] ; stp x4,x5,[x3,#0x60]
        "unpatched": rb"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x97\x4a\xa9\x64\x14\x06\xa9",
        "patched": rb"\x24\x00\x80\x52\x64\x20\x00\x39\xe4\x97\x4a\xa9\x64\x14\x06\xa9",
        "fix": bytes.fromhex("2400805264200039"),  # mov w4,#1 ; strb w4,[x3,#8]
        "vaddr_base": 0x100000000,
    },
    _windows_gate("2.42.0", "88"),
    _windows_gate("2.43.0", "98"),
]

for _gate in GATES:
    _gate["unpatched_re"] = re.compile(_gate["unpatched"], re.S)
    _gate["patched_re"] = re.compile(_gate["patched"], re.S)


class PatchError(Exception):
    pass


class TargetNotFound(PatchError):
    pass


def binary_kind(data: bytes) -> str:
    """Return macho-arm64, macho-x86_64, pe-x86_64, pe-arm64 or unknown."""
    if len(data) >= 8 and data[:4] == b"\xcf\xfa\xed\xfe":  # MH_MAGIC_64 (LE)
        cputype = struct.unpack_from("<I", data, 4)[0]
        return {0x0100000C: "macho-arm64", 0x01000007: "macho-x86_64"}.get(cputype, "macho-unknown")
    if len(data) >= 0x40 and data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if pe + 6 <= len(data) and data[pe:pe + 4] == b"PE\0\0":
            machine = struct.unpack_from("<H", data, pe + 4)[0]
            return {0x8664: "pe-x86_64", 0xAA64: "pe-arm64"}.get(machine, "pe-unknown")
    return "unknown"


def find_gate(data: bytes):
    """Return (state, gate, offset).

    state is one of: 'unpatched', 'patched', 'unknown'.
    Raises PatchError when more than one candidate is found.
    """
    hits = []
    for gate in GATES:
        for state in ("unpatched", "patched"):
            for m in gate[state + "_re"].finditer(data):
                hits.append((state, gate, m.start()))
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


def _strip_quotes(text: str) -> str:
    return text.strip().strip('"').strip("'")


def _root_from_binary(binary: str) -> str:
    # macOS:  .../Antigravity.app/Contents/Resources/bin/language_server -> 4 levels up
    # Windows: ...\Antigravity\resources\bin\language_server.exe      -> 3 levels up
    ups = 3 if os.path.basename(binary).lower().endswith(".exe") else 4
    root = binary
    for _ in range(ups):
        root = os.path.dirname(root)
    return root


def _read_asar_package(asar_path: str):
    """Return (version, name) from package.json inside an Electron app.asar."""
    try:
        with open(asar_path, "rb") as f:
            head = f.read(16)
            if len(head) != 16:
                return None, None
            _, header_size, _, json_size = struct.unpack("<IIII", head)
            if json_size <= 0 or json_size > 64 * 1024 * 1024:
                return None, None
            header = json.loads(f.read(json_size).decode("utf-8"))
            entry = header.get("files", {}).get("package.json")
            if not entry or "offset" not in entry or "size" not in entry:
                return None, None
            f.seek(8 + header_size + int(entry["offset"]))
            pkg = json.loads(f.read(int(entry["size"])).decode("utf-8"))
            version = pkg.get("version")
            return (str(version) if version else None), str(pkg.get("name") or "antigravity")
    except Exception:
        return None, None


def _windows_registry_install_locations() -> list:
    if sys.platform != "win32":
        return []
    out = []
    try:
        import winreg
    except ImportError:
        return out
    subkeys = (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    )
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for sub in subkeys:
            try:
                with winreg.OpenKey(hive, sub) as key:
                    for i in range(winreg.QueryInfoKey(key)[0]):
                        try:
                            with winreg.OpenKey(key, winreg.EnumKey(key, i)) as sk:
                                disp, _ = winreg.QueryValueEx(sk, "DisplayName")
                                if "antigravity" not in str(disp).lower():
                                    continue
                                loc, _ = winreg.QueryValueEx(sk, "InstallLocation")
                                if loc:
                                    out.append(str(loc))
                        except OSError:
                            pass
            except OSError:
                pass
    return out


def discover_windows_target():
    cands = []
    for var in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA", "APPDATA"):
        base = os.environ.get(var)
        if not base:
            continue
        for root in (os.path.join(base, "Programs"), base):
            cands.append(root)
            try:
                with os.scandir(root) as it:
                    for entry in it:
                        if entry.is_dir() and "antigravity" in entry.name.lower():
                            cands.append(entry.path)
                            try:
                                with os.scandir(entry.path) as sub_it:
                                    for sub in sub_it:
                                        if sub.is_dir() and "antigravity" in sub.name.lower():
                                            cands.append(sub.path)
                            except OSError:
                                pass
            except OSError:
                pass
    cands.extend(_windows_registry_install_locations())
    hits = []
    seen = set()
    for d in cands:
        key = os.path.normcase(os.path.abspath(d))
        if key in seen:
            continue
        seen.add(key)
        b = os.path.join(d, WIN_BINARY_REL)
        if os.path.isfile(b):
            hits.append((os.path.getmtime(b), b, d))
    if not hits:
        raise TargetNotFound(
            "Antigravity installation not found (looked in Program Files, "
            "%LOCALAPPDATA%\\Programs and the uninstall registry keys); "
            "pass --app <install dir or language_server.exe>"
        )
    hits.sort(key=lambda t: t[0], reverse=True)
    _, binary, root = hits[0]
    return binary, root


def resolve_target(app_arg):
    """Return (binary_path, install_root) for an explicit or auto-detected target."""
    if app_arg:
        p = os.path.abspath(os.path.expandvars(os.path.expanduser(_strip_quotes(app_arg))))
        if os.path.isfile(p):
            name = os.path.basename(p).lower()
            if name in ("language_server", "language_server.exe"):
                return p, _root_from_binary(p)
            if name == "antigravity.exe":
                root = os.path.dirname(p)
                b = os.path.join(root, WIN_BINARY_REL)
                if os.path.isfile(b):
                    return b, root
            raise TargetNotFound(f"--app does not point to Antigravity or language_server: {p}")
        if os.path.isdir(p):
            for rel in (WIN_BINARY_REL, MAC_BINARY_REL):
                b = os.path.join(p, rel)
                if os.path.isfile(b):
                    return b, p
            for name in ("language_server.exe", "language_server"):
                b = os.path.join(p, name)
                if os.path.isfile(b):
                    return b, _root_from_binary(b)
            raise TargetNotFound(f"language_server not found under: {p}")
        raise TargetNotFound(f"path not found: {p}")

    if sys.platform == "darwin":
        for cand in ("/Applications/Antigravity.app", os.path.expanduser("~/Applications/Antigravity.app")):
            b = os.path.join(cand, MAC_BINARY_REL)
            if os.path.isfile(b):
                return b, cand
        raise TargetNotFound("Antigravity.app not found in /Applications or ~/Applications; pass --app")
    if sys.platform == "win32":
        return discover_windows_target()
    raise TargetNotFound("no default install location on this OS; pass --app")


def read_info(root: str, binary: str):
    """Return (version, product_label) for a macOS .app bundle or Windows install."""
    plist_path = os.path.join(root, "Contents", "Info.plist")
    if os.path.isfile(plist_path):
        try:
            with open(plist_path, "rb") as f:
                pl = plistlib.load(f)
            return str(pl.get("CFBundleShortVersionString", "?")), str(pl.get("CFBundleIdentifier", "?"))
        except Exception:
            pass
    for rel in (("resources", "app.asar"), ("Contents", "Resources", "app.asar")):
        asar = os.path.join(root, *rel)
        if os.path.isfile(asar):
            version, name = _read_asar_package(asar)
            if version:
                return version, (name or "antigravity")
    return "?", ("antigravity" if binary.lower().endswith(".exe") else "?")


def running_processes(kind: str, root: str) -> list:
    pids = []
    if kind.startswith("macho") and sys.platform == "darwin":
        pattern = os.path.join(os.path.realpath(root), "Contents")
        r = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if line.isdigit():
                pids.append(int(line))
    elif kind.startswith("pe") and sys.platform == "win32":
        for image in ("Antigravity.exe", "language_server.exe"):
            r = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
            )
            for line in (r.stdout or "").splitlines():
                cols = [c.strip().strip('"') for c in line.split('","')]
                if len(cols) >= 2 and cols[0].lower() == image.lower() and cols[1].isdigit():
                    pids.append(int(cols[1]))
    return sorted(set(pids))


def remove_quarantine(path: str):
    if sys.platform != "darwin":
        return
    subprocess.run(["xattr", "-dr", "com.apple.quarantine", path], capture_output=True)
    subprocess.run(["xattr", "-d", "com.apple.quarantine", path], capture_output=True)


def clear_macos_flags(path: str):
    if sys.platform == "darwin":
        subprocess.run(["chflags", "nouchg", path], capture_output=True)


def resign_macos(app: str, binary: str):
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
        if st is not None and hasattr(os, "chown"):
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except PermissionError:
                pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def version_supported(gate, version: str) -> bool:
    """True when `version` matches the gate, or could not be detected ('?' / '')."""
    if version in ("", "?"):
        return True
    expected = gate.get("version")
    return not expected or version == expected


def _location_text(gate, off: int) -> str:
    text = f"file 0x{off:x}"
    if gate.get("vaddr_base"):
        text += f" (vaddr ~0x{gate['vaddr_base'] + off:x})"
    return text


def cmd_status(app_arg) -> int:
    binary, root = resolve_target(app_arg)
    with open(binary, "rb") as f:
        data = f.read()
    kind = binary_kind(data)
    state, gate, off = find_gate(data)
    version, product = read_info(root, binary)
    version_ok = gate is None or version_supported(gate, version)
    print(f"App:      {root}")
    print(f"Product:  {product} {version}")
    print(f"Binary:   {binary} ({len(data)} bytes, {kind})")
    if gate:
        print(f"Gate:     {gate['desc']}")
        print(f"Location: {_location_text(gate, off)}")
    print(f"Status:   {'unsupported' if not version_ok else state}")
    if not version_ok:
        print(f"          detected {version}, but the matching gate targets {gate['version']}")
        print("          2.43.1 is intentionally disabled; supported builds are 2.42.0 and 2.43.0.")
    bak = binary + BAK_EXT
    print(f"Backup:   {'yes' if os.path.exists(bak) else 'no'} ({bak})")
    return 0 if (state != "unknown" and version_ok) else 2


def cmd_apply(app_arg, force: bool) -> int:
    binary, root = resolve_target(app_arg)
    with open(binary, "rb") as f:
        data = f.read()
    kind = binary_kind(data)
    version, _ = read_info(root, binary)
    state, gate, off = find_gate(data)
    print(f"Antigravity {version} | {kind} | status: {state}")
    if gate is not None and not version_supported(gate, version):
        print(f"[!] Antigravity {version} is not supported by this release (the matching gate targets {gate['version']}).")
        print("    2.43.1 added new validation rules and is intentionally disabled; use Antigravity 2.43.0.")
        print('    If an earlier release already patched this build, run "restore" to bring back the original binary.')
        return 2
    if state == "patched":
        print("[i] Already patched - nothing to do.")
        return 0
    if state != "unpatched":
        print("[!] Unsupported build: gate signature not found in language_server.")
        print("    Supported gates: macOS arm64 2.42.0 / 2.43.0; Windows x64 2.42.0 / 2.43.0.")
        return 2
    if gate["format"] != kind:
        print(f"[!] Gate/binary mismatch: gate is for {gate['format']}, binary is {kind}")
        return 2

    pids = running_processes(kind, root)
    if pids and not force:
        print(f"[!] Antigravity is still running (pids: {pids}).")
        print("    Quit Antigravity completely (close language_server too) and run again, or pass --force.")
        return 3

    bak = binary + BAK_EXT
    existing_bak = None
    if os.path.exists(bak):
        with open(bak, "rb") as f:
            existing_bak = f.read()
    if existing_bak == data:
        print(f"[i] Backup already up to date: {os.path.basename(bak)}")
    else:
        note = "Refreshing stale backup (app was updated)" if existing_bak is not None else "Creating backup"
        print(f"[i] {note} -> {os.path.basename(bak)}")
        atomic_write_exec(bak, data)

    fix = gate["fix"]
    old = data[off:off + len(fix)]
    if old == fix:
        raise PatchError("internal error: patch bytes already present")
    new = data[:off] + fix + data[off + len(fix):]
    if len(new) != len(data):
        raise PatchError("internal error: size changed")

    clear_macos_flags(binary)
    atomic_write_exec(binary, new)
    print(f"[+] Patched gate at {_location_text(gate, off)}")

    if kind.startswith("macho"):
        if sys.platform == "darwin":
            print("[*] Re-signing app bundle and binary (ad-hoc)...")
            resign_macos(root, binary)
        else:
            print("[!] macOS binary on a non-macOS host: skipped ad-hoc re-signing")
    else:
        print("[i] PE binary: no code-signing step needed.")

    with open(binary, "rb") as f:
        state2, _, _ = find_gate(f.read())
    if state2 != "patched":
        raise PatchError(f"verification failed: post-patch state is {state2}")
    if kind.startswith("macho") and sys.platform == "darwin":
        vr = run(["/usr/bin/codesign", "--verify", "--verbose=2", binary], check=False)
        print("[+] Signature check:", "OK" if vr.returncode == 0 else f"WARN: {(vr.stderr or '').strip()}")
    print("[+] Done. Launch Antigravity and test. Backup kept at:", bak)
    return 0


def cmd_restore(app_arg, force: bool) -> int:
    binary, root = resolve_target(app_arg)
    bak = binary + BAK_EXT
    if not os.path.isfile(bak):
        print(f"[!] No backup found: {bak}")
        return 2
    with open(binary, "rb") as f:
        current = f.read()
    kind = binary_kind(current)
    pids = running_processes(kind, root)
    if pids and not force:
        print(f"[!] Antigravity is still running (pids: {pids}). Quit it first or pass --force.")
        return 3
    with open(bak, "rb") as f:
        data = f.read()
    state, _, _ = find_gate(data)
    if state != "unpatched":
        print(f"[!] Backup does not look like an unpatched supported binary (state={state}); aborting.")
        return 2
    clear_macos_flags(binary)
    atomic_write_exec(binary, data)
    if kind.startswith("macho") and sys.platform == "darwin":
        resign_macos(root, binary)
    print("[+] Restored original language_server from backup.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="open_ag_patcher.py",
        description="Open AG Patcher for Antigravity 2.42.0 / 2.43.0 (macOS arm64 / Windows x64)",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("action", choices=["status", "apply", "restore"])
    ap.add_argument(
        "--app",
        default=None,
        help="Antigravity.app (macOS) or install dir / language_server.exe (Windows); default: auto-detect",
    )
    ap.add_argument("--force", action="store_true", help="skip the running-process check")
    args = ap.parse_args(argv)
    try:
        if args.action == "status":
            return cmd_status(args.app)
        if args.action == "apply":
            return cmd_apply(args.app, args.force)
        return cmd_restore(args.app, args.force)
    except TargetNotFound as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    except PatchError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    except PermissionError as e:
        print(f"[!] Permission denied: {e}", file=sys.stderr)
        print(
            "    Close Antigravity completely. On macOS grant your terminal App Management "
            "(Privacy & Security) or use sudo; on Windows close language_server.exe / run as administrator.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
