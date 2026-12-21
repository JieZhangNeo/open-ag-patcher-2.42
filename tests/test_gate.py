import os
import struct
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import open_ag_patcher as patcher  # noqa: E402


class GateSignatureTests(unittest.TestCase):
    def setUp(self):
        self.gate = patcher.GATES[0]

    def test_signature_lengths(self):
        self.assertEqual(len(self.gate["unpatched"]), 16)
        self.assertEqual(len(self.gate["patched"]), 16)
        self.assertEqual(len(self.gate["fix"]), 8)

    def test_fix_matches_patched_signature(self):
        self.assertEqual(self.gate["fix"] + self.gate["unpatched"][8:], self.gate["patched"])
        self.assertNotEqual(self.gate["unpatched"][:8], self.gate["patched"][:8])

    def test_tail_is_preserved(self):
        # The ldp/stp pair after the branch must stay identical in both states.
        self.assertEqual(self.gate["unpatched"][8:], self.gate["patched"][8:])


class FindGateTests(unittest.TestCase):
    def setUp(self):
        self.gate = patcher.GATES[0]

    def test_detects_unpatched(self):
        buf = b"\x00" * 32 + self.gate["unpatched"] + b"\x00" * 32
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual(state, "unpatched")
        self.assertIs(gate, self.gate)
        self.assertEqual(off, 32)

    def test_detects_patched(self):
        buf = b"\x00" * 16 + self.gate["patched"] + b"\x00" * 16
        state, gate, off = patcher.find_gate(buf)
        self.assertEqual(state, "patched")
        self.assertIs(gate, self.gate)
        self.assertEqual(off, 16)

    def test_unknown_when_absent(self):
        state, gate, off = patcher.find_gate(b"\x00" * 64)
        self.assertEqual((state, gate, off), ("unknown", None, None))

    def test_refuses_ambiguous(self):
        buf = self.gate["unpatched"] + b"\x00" * 8 + self.gate["unpatched"]
        with self.assertRaises(patcher.PatchError):
            patcher.find_gate(buf)


class MachOArchTests(unittest.TestCase):
    def test_arm64_header(self):
        hdr = struct.pack("<II", 0xFEEDFACF, 0x0100000C) + b"\x00" * 24
        self.assertEqual(patcher.macho_arch(hdr), "arm64")

    def test_x86_64_header(self):
        hdr = struct.pack("<II", 0xFEEDFACF, 0x01000007) + b"\x00" * 24
        self.assertEqual(patcher.macho_arch(hdr), "x86_64")

    def test_non_macho(self):
        self.assertEqual(patcher.macho_arch(b"\x7fELF" + b"\x00" * 28), "not-macho64-le")
        self.assertEqual(patcher.macho_arch(b"short"), "unknown")


if __name__ == "__main__":
    unittest.main()
