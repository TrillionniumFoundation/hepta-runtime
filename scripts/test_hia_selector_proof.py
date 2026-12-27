#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the fixed B3 model on the real object and changed instruction streams."""
from pathlib import Path
import json
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prove_hia_selfhost_selector as p


class SelectorProofControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if __name__ != "__main__":
            raise unittest.SkipTest("run with the paired Hepta root and B3 proof input")
        global z
        import z3 as z
        cls.obj = p.proof_input(sys.stdin.buffer.read(16385))
        cls.code = p.extract(cls.obj)
        cls.words = [z.BitVec("word_" + str(i), 64) for i in range(6)]

    def change(self, at, old, new):
        self.assertEqual(self.code[at:at+len(old)], old)
        self.assertEqual(len(old), len(new))
        return self.code[:at] + new + self.code[at+len(old):]

    def reject(self, code):
        with self.assertRaises(p.Refusal):
            p.execute(code, z, self.words)

    def test_model_coverage(self):
        _, coverage = p.execute(self.code, z, self.words)
        self.assertEqual(coverage, dict(reads=50, writes=39, instructions=176,
            covered_bytes=968, stack_below_entry=1336, direct_calls=1, returns=2))

    def test_exact_input(self):
        self.assertEqual(p.proof_input(json.dumps(dict(status="ignored",
                         object_hex=self.obj.hex())).encode()), self.obj)
        with self.assertRaises(p.Refusal):
            p.proof_input(json.dumps(dict(status="PASS", object_hex="ab"*1624)).encode())
        with self.assertRaises(p.Refusal):
            p.extract(self.obj[:-1]+bytes([self.obj[-1]^1]))
        with self.assertRaises(ValueError):
            p.proof_input(b'{"object_hex":"","object_hex":""}')

    def test_no_gaps_or_extra_instructions(self):
        self.reject(self.code[:-1])
        self.reject(self.code + b"\x90")
        self.reject(self.change(0x363, b"\xc9", b"\x90"))

    def test_exact_control_flow(self):
        self.reject(self.change(0x3bb, b"\x41", b"\x42"))
        self.reject(self.change(0x365, b"\x55", b"\x53"))
        self.reject(self.change(0x369+3, b"\xa0", b"\xa8"))

    def test_memory_and_pointer_violations(self):
        # Frame base, saved RBP, pointer slot, unaligned and past bottom.
        for disp in (0, 8, -8, -15, -1160):
            self.reject(self.change(0x20, (-32).to_bytes(4, "little", signed=True),
                                    disp.to_bytes(4, "little", signed=True)))
        self.reject(self.change(0x35f, b"\0", b"\x40"))
        self.reject(self.change(0x3c2, b"\xc0", b"\xd0"))

    def test_unsigned_byte_semantics(self):
        self.reject(self.change(0x7f, b"\x92", b"\x9c"))
        self.reject(self.change(0x80, b"\xc0", b"\xc4"))
        self.reject(self.change(0x82, b"\xb6", b"\xbe"))
        self.reject(self.change(0x83, b"\xc0", b"\xc1"))

    def test_changed_results_really_differ(self):
        # Neither stream passes the public object pin. Exercise the inner model
        # directly to ensure a well-formed but incorrect result is observable.
        actual, _ = p.execute(self.code, z, self.words)
        altered, _ = p.execute(self.change(0x338, b"\x02", b"\x03"), z, self.words)
        solver = z.SolverFor("QF_BV")
        solver.set(timeout=5000)
        solver.add(*[w == v for w, v in zip(self.words, (100, 50, 20, 0, 0, 1), strict=True)])
        solver.add(actual == 2, altered == 3)
        self.assertEqual(solver.check(), z.sat)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(sys.argv.pop(1)).resolve(strict=True)))
    unittest.main()
