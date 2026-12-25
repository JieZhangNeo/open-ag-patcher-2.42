import os
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import open_ag_patcher as patcher  # noqa: E402

# Literal gate windows (branch displacements taken from the 2.42.0 builds).
MAC_UNPATCHED = bytes.fromhex("64204039a4010036e49749a9641406a9")
MAC_PATCHED = bytes.fromhex("2400805264200039e49749a9641406a9")
MAC_2430_UNPATCHED = bytes.fromhex("64204039a4010036e4974aa9641406a9")
MAC_2430_PATCHED = bytes.fromhex("2400805264200039e4974aa9641406a9")
WIN_UNPATCHED = bytes.fromhex("807808007447488b94248800000048895060")
WIN_UNPATCHED_ALT = bytes.fromhex("807808007433488b94248800000048895060")
WIN_PATCHED = bytes.fromhex("c64008019090488b94248800000048895060")
WIN_2430_UNPATCHED = bytes.fromhex("807808007447488b94249800000048895060")
WIN_2430_PATCHED = bytes.fromhex("c64008019090488b94249800000048895060")


def _gate(gate_id):
    for gate in patcher.GATES:
        if gate["id"] == gate_id:
            return gate
    raise KeyError(gate_id)


class GateSignatureTests(unittest.TestCase):
    def setUp(self):
        self.mac = _gate("macos-arm64-2.42.0")
        self.mac2430 = _gate("macos-arm64-2.43.0")
        self.win = _gate("windows-x64-2.42.0")
        self.win2430 = _gate("windows-x64-2.43.0")

    def test_fix_lengths(self):
        self.assertEqual(len(self.mac["fix"]), 8)
        self.assertEqual(len(self.mac2430["fix"]), 8)
        self.assertEqual(len(self.win["fix"]), 6)
        self.assertEqual(len(self.win2430["fix"]), 6)

    def test_mac_fix_produces_patched_window(self):
        self.assertEqual(self.mac["fix"] + MAC_UNPATCHED[len(self.mac["fix"]):], MAC_PATCHED)
        self.assertEqual(self.mac["patched_re"].search(MAC_PATCHED).start(), 0)
        self.assertEqual(self.mac["unpatched_re"].search(MAC_UNPATCHED).start(), 0)

    def test_windows_fix_produces_patched_window(self):
        self.assertEqual(self.win["fix"] + WIN_UNPATCHED[len(self.win["fix"]):], WIN_PATCHED)
        self.assertEqual(self.win["patched_re"].search(WIN_PATCHED).start(), 0)

    def test_windows_unpatched_wildcards_branch_displacement(self):
        self.assertEqual(self.win["unpatched_re"].search(WIN_UNPATCHED).start(), 0)
        self.assertEqual(self.win["unpatched_re"].search(WIN_UNPATCHED_ALT).start(), 0)

    def test_macos_2430_fix_produces_patched_window(self):
        self.assertEqual(self.mac2430["fix"] + MAC_2430_UNPATCHED[8:], MAC_2430_PATCHED)
        self.assertEqual(self.mac2430["unpatched_re"].search(MAC_2430_UNPATCHED).start(), 0)
        self.assertEqual(self.mac2430["patched_re"].search(MAC_2430_PATCHED).start(), 0)

    def test_macos_stack_slots_are_not_interchangeable(self):
        self.assertIsNone(self.mac["unpatched_re"].search(MAC_2430_UNPATCHED))
        self.assertIsNone(self.mac2430["unpatched_re"].search(MAC_UNPATCHED))

    def test_windows_2430_fix_produces_patched_window(self):
        self.assertEqual(self.win2430["fix"] + WIN_2430_UNPATCHED[6:], WIN_2430_PATCHED)
        self.assertEqual(self.win2430["unpatched_re"].search(WIN_2430_UNPATCHED).start(), 0)
        self.assertEqual(self.win2430["patched_re"].search(WIN_2430_PATCHED).start(), 0)

    def test_windows_stack_slots_are_not_interchangeable(self):
        self.assertIsNone(self.win["unpatched_re"].search(WIN_2430_UNPATCHED))
        self.assertIsNone(self.win2430["unpatched_re"].search(WIN_UNPATCHED))


class FindGateTests(unittest.TestCase):
    def test_detects_macos_unpatched(self):
        buf = b"\x00" * 32 + MAC_UNPATCHED + b"\x00" * 32
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("unpatched", 32))
        self.assertEqual(gate["id"], "macos-arm64-2.42.0")

    def test_detects_macos_patched(self):
        buf = b"\x00" * 16 + MAC_PATCHED + b"\x00" * 16
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("patched", 16))
        self.assertEqual(gate["id"], "macos-arm64-2.42.0")

    def test_detects_windows_unpatched(self):
        buf = b"\x00" * 24 + WIN_UNPATCHED + b"\x00" * 24
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("unpatched", 24))
        self.assertEqual(gate["id"], "windows-x64-2.42.0")

    def test_detects_windows_patched(self):
        buf = b"\x00" * 12 + WIN_PATCHED + b"\x00" * 12
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("patched", 12))
        self.assertEqual(gate["id"], "windows-x64-2.42.0")

    def test_detects_macos_2430_unpatched(self):
        buf = b"\x00" * 8 + MAC_2430_UNPATCHED + b"\x00" * 8
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("unpatched", 8))
        self.assertEqual(gate["id"], "macos-arm64-2.43.0")

    def test_detects_macos_2430_patched(self):
        buf = b"\x00" * 8 + MAC_2430_PATCHED + b"\x00" * 8
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("patched", 8))
        self.assertEqual(gate["id"], "macos-arm64-2.43.0")

    def test_detects_windows_2430_unpatched(self):
        buf = b"\x00" * 20 + WIN_2430_UNPATCHED + b"\x00" * 20
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("unpatched", 20))
        self.assertEqual(gate["id"], "windows-x64-2.43.0")

    def test_detects_windows_2430_patched(self):
        buf = b"\x00" * 20 + WIN_2430_PATCHED + b"\x00" * 20
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual((state, off), ("patched", 20))
        self.assertEqual(gate["id"], "windows-x64-2.43.0")

    def test_unknown_when_absent(self):
        self.assertEqual(patcher.find_gate(b"\x00" * 64), ("unknown", None, None))

    def test_refuses_ambiguous(self):
        buf = MAC_UNPATCHED + b"\x00" * 8 + MAC_UNPATCHED
        with self.assertRaises(patcher.PatchError):
            patcher.find_gate(buf)


class VersionGuardTests(unittest.TestCase):
    def test_matching_versions_allowed(self):
        self.assertTrue(patcher.version_supported(_gate("macos-arm64-2.42.0"), "2.42.0"))
        self.assertTrue(patcher.version_supported(_gate("macos-arm64-2.43.0"), "2.43.0"))
        self.assertTrue(patcher.version_supported(_gate("windows-x64-2.42.0"), "2.42.0"))
        self.assertTrue(patcher.version_supported(_gate("windows-x64-2.43.0"), "2.43.0"))

    def test_2431_is_refused_even_though_win_layout_matches(self):
        self.assertFalse(patcher.version_supported(_gate("windows-x64-2.43.0"), "2.43.1"))
        self.assertFalse(patcher.version_supported(_gate("macos-arm64-2.43.0"), "2.43.1"))

    def test_unknown_version_is_allowed(self):
        self.assertTrue(patcher.version_supported(_gate("windows-x64-2.43.0"), "?"))
        self.assertTrue(patcher.version_supported(_gate("windows-x64-2.43.0"), ""))

    def test_no_2431_gate_in_registry(self):
        self.assertEqual([g["version"] for g in patcher.GATES], ["2.42.0", "2.43.0", "2.42.0", "2.43.0"])
        self.assertFalse(any(g["id"].endswith("2.43.1") for g in patcher.GATES))


class BinaryKindTests(unittest.TestCase):
    def test_macho_arm64(self):
        hdr = struct.pack("<II", 0xFEEDFACF, 0x0100000C) + b"\x00" * 24
        self.assertEqual(patcher.binary_kind(hdr), "macho-arm64")

    def test_macho_x86_64(self):
        hdr = struct.pack("<II", 0xFEEDFACF, 0x01000007) + b"\x00" * 24
        self.assertEqual(patcher.binary_kind(hdr), "macho-x86_64")

    def _pe(self, machine):
        buf = bytearray(0x100)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", buf, 0x84, machine)
        return bytes(buf)

    def test_pe_x86_64(self):
        self.assertEqual(patcher.binary_kind(self._pe(0x8664)), "pe-x86_64")

    def test_pe_arm64(self):
        self.assertEqual(patcher.binary_kind(self._pe(0xAA64)), "pe-arm64")

    def test_other_data(self):
        self.assertEqual(patcher.binary_kind(b"\x7fELF" + b"\x00" * 28), "unknown")
        self.assertEqual(patcher.binary_kind(b"short"), "unknown")


class TargetResolutionTests(unittest.TestCase):
    def test_macos_layout_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "Contents", "Resources", "bin")
            os.makedirs(bindir)
            binary = os.path.join(bindir, "language_server")
            open(binary, "wb").close()
            self.assertEqual(patcher.resolve_target(tmp), (binary, tmp))
            self.assertEqual(patcher.resolve_target(binary), (binary, tmp))

    def test_windows_layout_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "resources", "bin")
            os.makedirs(bindir)
            binary = os.path.join(bindir, "language_server.exe")
            open(binary, "wb").close()
            self.assertEqual(patcher.resolve_target(tmp), (binary, tmp))
            self.assertEqual(patcher.resolve_target(binary), (binary, tmp))

    def test_missing_explicit_path_raises(self):
        with self.assertRaises(patcher.TargetNotFound):
            patcher.resolve_target(os.path.join(tempfile.gettempdir(), "does-not-exist-ag-patch"))


if __name__ == "__main__":
    unittest.main()
