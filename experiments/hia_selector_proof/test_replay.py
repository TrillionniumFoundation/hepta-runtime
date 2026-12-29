# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pin, grammar, result and positive controls for the alternate solver."""
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from experiments.hia_selector_proof import replay


class ReplayTests(unittest.TestCase):
    root = Path(__file__).resolve().parent

    def test_all_original_queries(self):
        result = replay.replay(self.root)
        self.assertEqual(set(result["queries"]), {"direct", "machine", "policy"})
        self.assertEqual({v["result"] for v in result["queries"].values()}, {"unsat"})

    def test_refuse_altered_query(self):
        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "selector-machine.smt2"
            shutil.copy(self.root / data.name, data)
            data.write_bytes(data.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                replay.replay(data.parent)

    def test_satisfiable_control_is_distinct(self):
        declarations = "".join(f"(declare-fun a{i} () (_ BitVec 64))\n" for i in range(6))
        query = declarations + "(assert (= a1 a0))\n(check-sat)\n"
        self.assertEqual(replay.solve(query), "sat")
        for changed in (declarations, query + "(check-sat)\n", declarations + "(exit)\n"):
            with self.assertRaises(ValueError):
                replay.solve(changed)


if __name__ == "__main__":
    unittest.main()
