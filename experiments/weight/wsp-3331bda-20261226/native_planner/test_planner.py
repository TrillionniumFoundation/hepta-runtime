"""Contract tests suitable for a CPU-only CI environment."""
from itertools import permutations
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import planner
import qualify


class Planner(unittest.TestCase):
    def setUp(self):
        self.ok=[255,3,0,1000,-12,-30,0,1,1400,-10,-40,0,2]
        self.panel=[self.ok]+[planner.EMPTY]*3

    def test_reference_and_saved_results(self):
        import json
        document=json.loads((planner.HERE/"result.json").read_bytes())
        self.assertEqual(document["result"],qualify.exercise(None))
        self.assertTrue(document["execution"]["native"])
        for filename,expected in document["execution"]["inputs"].items():
            self.assertEqual(planner.digest(planner.HERE/filename),expected)

    def test_raw_baseline(self):
        self.assertEqual(planner.decide(0,147,[planner.EMPTY]*4)["index"],0)
        self.assertEqual(planner.decide(0,147,self.panel)["index"],1)
        self.assertEqual(planner.decide(0,2,self.panel)["index"],0)
        self.assertEqual(planner.decide(0,147,[[255,0,0]+[0]*10]*4)["index"],0)

    def test_reject_adversely_changed_law(self):
        for pos,wrong in [(0,254),(2,1),(4,1),(5,1),(6,1),(7,-1),
                          (9,1),(10,1),(11,1),(12,-1)]:
            row=self.ok.copy()
            row[pos]=wrong
            self.assertIsNone(planner.score(1,0,147,row))

    def test_price_cannot_improve_rank(self):
        last=1<<63
        for extra in range(1500):
            row=self.ok.copy()
            row[7]=extra
            key=planner.pack(planner.score(1,0,147,row))
            self.assertLessEqual(key,last)
            last=key
        self.assertEqual(last,0)

    def test_tie_and_order(self):
        tied=[[255,n,0]+[8,0,0,0,0]*2 for n in (4,3,1,2)]
        for order in permutations(tied):
            chosen=planner.decide(0,147,list(order))
            self.assertEqual(order[chosen["index"]-1][1],1)
        self.assertEqual(planner.decide(0,147,[self.ok]*4)["index"],1)

    def test_bad_types(self):
        for value in (True,1.0,None,-2**63-1,2**63):
            with self.assertRaises(ValueError):
                planner.decide(value,147,self.panel)
        with self.assertRaises(ValueError):
            planner.decide(0,147,self.panel[:-1])

    def test_ffi_disagreement(self):
        class Wrong:
            def call(self,function,args):
                return 0
        with self.assertRaises(RuntimeError):
            planner.decide(0,147,self.panel,Wrong())


if __name__=="__main__":
    unittest.main()
