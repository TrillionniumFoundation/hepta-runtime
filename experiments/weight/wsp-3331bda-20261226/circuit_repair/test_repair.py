"""No compiler, fixture or live service is needed for these tests."""
from collections import Counter
from dataclasses import replace
import json
import math
from pathlib import Path
import tempfile
import unittest

import repair as cr
from ablation import overwrite
from verify_repair import BEFORE_NATIVE, canonical, original, verify


class Memory(cr.Sandbox):
    def __init__(self, mode):
        super().__init__(None, None, Counter())
        self.mode = mode

    def patch(self, proposal, src, before):
        self.counts["create"] += 1
        n = int.from_bytes(before[:8], "little")
        meta = json.loads(before[8:8+n])
        row = meta[proposal.tensor_name]
        offset = 8+n+row["data_offsets"][0]+proposal.index*8
        cr.check(before[offset:offset+8] == proposal.old, "expected preimage")
        data = bytearray(before)
        data[offset:offset+8] = proposal.new
        cr.check(bytes(data) == proposal.projected, "reconstructed patch")
        if self.mode == "bad_payload":
            data[-1] ^= 1
        h = "0"*64 if self.mode == "bad_parent" else cr.digest(before)
        return dict(content=bytes(data), source_sha256=h, artifact_id="test")

    def reload(self, item):
        self.counts["reload"] += 1
        if self.mode == "failed_read":
            raise OSError("injected reload error")
        return super().reload(item)

    def restore(self, token, before):
        self.counts["restore"] += 1
        return before[:-1] if self.mode == "failed_restore" else before


class RepairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gold = json.loads((cr.HERE/"golden.json").read_bytes())
        cls.model = cr.cd.split([(i-2150)/(1 << 16) for i in range(4324)], 48)
        cls.rows = [((x/1024.,)+tuple([0.]*84), (1, 1, 1, 1, 1, 1)) for x in range(64)]
        cls.labels = cr.protect(cls.model, cls.rows)

    def params(self, name="b2_0"):
        a, b, t, labels, _ = cr.challenge(name, self.model, self.labels, self.rows)
        return a, b, t, self.rows, labels

    def test_synthetic_positive(self):
        io = Memory(None)
        r, _, _ = cr.transaction(io, cr.PythonOps, *self.params())
        self.assertTrue(r["admitted"] and r["restored"])
        self.assertEqual(io.counts, {"create": 1, "reload": 1, "restore": 1})

    def test_mandatory_evidence(self):
        a, b, t, rows, labels = self.params()
        for bad in (None, replace(t, scope=("other",)), replace(t, anchor=cr.digest(b)),
                    replace(t, before=cr.digest(a)), replace(t, expected=""), replace(t, expected=t.before)):
            io = Memory(None)
            r, _, _ = cr.transaction(io, cr.PythonOps, a, b, bad, rows, labels)
            self.assertFalse(r["created"])
            self.assertFalse(io.counts)

    def test_wrong_reference_and_bad_postimage(self):
        for name in ("wrong_reference", "wrong_issuer", "stale_target", "untrusted"):
            io = Memory(None)
            result, token, _ = cr.transaction(io, cr.PythonOps, *self.params(name))
            self.assertFalse(result["created"])
            self.assertIsNone(token)
        io = Memory(None)
        result, _, _ = cr.transaction(io, cr.PythonOps, *self.params("bad_pair"))
        self.assertTrue(result["created"] and result["restored"])
        self.assertFalse(result["admitted"])
        self.assertEqual(result["after"][1], 64)

    def test_post_creation_failure(self):
        for mode in ("bad_payload", "bad_parent"):
            io = Memory(mode)
            r, _, _ = cr.transaction(io, cr.PythonOps, *self.params())
            self.assertEqual((r["status"], r["admitted"], r["restored"]),
                             ("artifact_identity", False, True))
            self.assertEqual(io.counts["restore"], 1)
        io = Memory("failed_read")
        with self.assertRaisesRegex(OSError, "injected"):
            cr.transaction(io, cr.PythonOps, *self.params())
        self.assertEqual(io.counts["restore"], 1)
        io = Memory("failed_restore")
        with self.assertRaisesRegex(AssertionError, "rollback"):
            cr.transaction(io, cr.PythonOps, *self.params())

    def test_holdout_independent_veto(self):
        for name, wanted in (("score_conflict", [1, 1, 0]), ("action_conflict", [1, 0, 1])):
            io = Memory(None)
            r, _, _ = cr.transaction(io, cr.PythonOps, *self.params(name))
            self.assertFalse(r["admitted"])
            self.assertTrue(r["restored"])
            self.assertEqual(r["after"], wanted)
        io = Memory(None)
        a, b, t, rows, labels = self.params()
        r, _, _ = cr.transaction(io, cr.PythonOps, a, b, t, rows[:-1], labels[:-1])
        self.assertFalse(r["admitted"])
        self.assertEqual(r["status"], "incomplete_protection")
        self.assertFalse(io.counts)

    def test_signed_subnormals_and_zero(self):
        for x in (math.ulp(0.), -math.ulp(0.), -0., 0., .75):
            for sign in (-1, 1):
                predicted = cr.PythonOps.rebuild(cr.bits(x), cr.bits(1.), sign, 15)
                self.assertEqual(predicted, cr.bits(sign*x))
        self.assertEqual(cr.PythonOps.rebuild(0, cr.bits(-0.), 1, 15), cr.ERR)
        self.assertEqual(cr.PythonOps.rebuild(0, cr.bits(-1.), 2, 15), cr.ERR)

    def test_legal_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base/"inputs"
            root.mkdir()
            (base/"state").mkdir()
            path = root/"untrusted.bin"
            path.write_bytes(b"trial")
            with self.assertRaises(ValueError):
                cr.read_back(root, dict(artifact_path=str(path), sha256=cr.digest(b"trial")))

    def test_manifest_and_shadow(self):
        self.assertEqual(self.gold["summary"], cr.summarize(self.gold["records"]))
        self.assertEqual(cr.qualify(cr.PythonOps), self.gold["qualification"])
        self.assertEqual(cr.digest((cr.HERE/"PROTOCOL.md").read_bytes()), cr.PROTOCOL)
        shadow = json.loads((cr.HERE/"ablation.json").read_bytes())
        self.assertEqual([len(shadow["would_create"][m]["wrong_bytes"]) for m in (
            "coordinate_only", "plus_source_and_scope", "plus_expected_digest")], [4,3,1])
        self.assertEqual(shadow["would_pass_after_reload"]["all"]["n"], 8)
        self.assertEqual(shadow["main_methods"]["untouched"]["wrong_actions"], 200)
        self.assertEqual(shadow["main_methods"]["signed_copy"]["exact"], 8)

    def test_native_and_regression(self):
        native = json.loads((cr.HERE/"native.json").read_bytes())
        self.assertTrue(verify(self.gold, native)["original_records_unchanged"])
        self.assertEqual(canonical(original(native)), BEFORE_NATIVE)
        self.assertEqual(native["records"]["incomplete"]["status"], "incomplete_protection")
        native["records"]["interrupted"]["restored"] = False
        with self.assertRaises(AssertionError):
            verify(self.gold, native)

    def test_address_ablation(self):
        a, b, t, *_ = self.params("b1_1")
        selection = cr.reference(a, b, cr.PRIOR)
        (src, i), (dst, j), sign = selection[-1]
        self.assertEqual(sign, -1)
        x = cr.real(cr.decode(a)[src][1][i])
        self.assertEqual(cr.digest(overwrite(b, dst, j, sign*x)), t.expected)
        self.assertNotEqual(cr.digest(overwrite(b, dst, j, x)), t.expected)


if __name__ == "__main__":
    unittest.main()
