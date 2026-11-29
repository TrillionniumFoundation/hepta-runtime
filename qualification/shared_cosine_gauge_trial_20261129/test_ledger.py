"""Durable cost-prefix controls, including partial final records."""
import json
import unittest
import ledger


def encode(rows):
    return b"".join((json.dumps(x)+"\n").encode() for x in rows)


class LedgerTests(unittest.TestCase):
    def test_failed_work_remains_unknown_and_success_is_exact(self):
        rows=[dict(event="started",id=0,operation="first",charged_upper_bounds=dict(gradients=1)),
              dict(event="completed",id=0,exact_cost=dict(gradients=1)),
              dict(event="started",id=1,operation="second",charged_upper_bounds=dict(dev=4)),
              dict(event="failed",id=1,error="bounded failure")]
        result=ledger.prefix(encode(rows))
        self.assertEqual(result["completed"],dict(gradients=1))
        self.assertEqual(result["unresolved_upper"],dict(dev=4))
        self.assertEqual(result["unresolved_operations"],1)
        ledger.verify(encode(rows),result,dict(gradients=1,dev=4))
        result["completed"]["dev"]=4
        with self.assertRaises(ValueError):
            ledger.verify(encode(rows),result,dict(gradients=1,dev=4))

    def test_partial_line_preserves_started_prefix_without_inventing_completion(self):
        row=dict(event="started",id=0,operation="opaque",charged_upper_bounds=dict(dev=4))
        raw=encode([row])+b'{"event":"completed"'
        result=ledger.prefix(raw,allow_truncated=True)
        self.assertTrue(result["truncated_tail"])
        self.assertEqual(result["unresolved_upper"],dict(dev=4))
        with self.assertRaises(ValueError):
            ledger.prefix(raw)


if __name__=="__main__":
    unittest.main()
