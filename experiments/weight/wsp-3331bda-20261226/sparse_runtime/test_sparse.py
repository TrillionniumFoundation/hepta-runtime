"""Local regression checks. These do not count as native executions."""
from pathlib import Path
from contextlib import nullcontext
from unittest import TestCase,main
import tempfile,struct,json,zlib
from oracle import (Golden as G,MAX,Q,ORDER,BAD,bits,encode,sha,parse,
                    BYTES,PIN,evaluate,verify,prepare)
from export import build
from replay import PUBLIC,apply,restore,validate,HERE
from execute import execute
import subprocess,sys


class Tests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data=build()
        assert sha(cls.data)==PIN
        cls.source=cls.data[:BYTES]
        cls.rows=json.loads(cls.data[BYTES:])
        cls.by_id={r["case"]:r for r in cls.rows}

    def stage(self,case):
        return evaluate(G,self.source,self.by_id[case],lambda items,blob:nullcontext(blob))

    def test_noop(self):
        for case in ("pressure0","iid0","iid3","pressure3"):
            r=self.stage(case)
            self.assertEqual(r["required"],0)
            self.assertEqual(r["records"],[])
            self.assertEqual(r["actions"],[r["prior"]]*2)

    def test_rank(self):
        x=G.rank(48,MAX-1,196,0,196,0,1,1)
        self.assertGreater(x,0)
        self.assertLess(x,G.rank(0,-1,1,1,196,0,2,1))
        for fields in ((48,MAX,196,0,196,0,1,1),(1,1,1,-1,196,0,2,1),
                       (1,1,3,-1,196,0,1,1),(1,1,196,0,180,1,2,1),
                       (1,1,196,0,196,0,1,0),(-1,1,196,0,196,0,1,1)):
            self.assertEqual(G.rank(*fields),-1)
        self.assertEqual(G.order(ORDER+1,1),-1)
        self.assertGreater(G.order(-ORDER,0),G.order(ORDER,48))

    def test_word(self):
        a=bits(-.375)
        self.assertEqual(G.add(a,3*Q//8,0,a),0)
        for args in ((a,1,195,a+1),(a,1,196,a),(a,0,0,a),(a,MAX+1,0,a)):
            self.assertEqual(G.add(*args),BAD)
        x=bits(2.**-11)
        self.assertEqual(G.add(x,1,0,x),BAD)

    def test_two_branches(self):
        r=self.stage("pressure165")
        self.assertEqual([rec["words"] for rec in r["records"]],[2,3])
        self.assertEqual(r["actions"],[4,5])
        q=self.stage("pressure49")
        self.assertEqual([i for i,v in q["records"][1]["edits"]],[190,195])
        for cid in ("two_only","inverted"):
            ref=self.stage(cid)
            self.assertEqual((ref["required"],ref["verified"]),(3,1))
            self.assertEqual(ref["actions"],[ref["prior"]]*2)
        self.assertLess(self.stage("inverted")["records"][1]["margin"],0.)

    def test_rollback(self):
        entries=self.stage("pressure165")["records"][1]["edits"]
        after,rec=apply(PUBLIC,entries)
        self.assertEqual(restore(after,rec),PUBLIC)
        with self.assertRaises(ValueError):
            restore(PUBLIC,rec)
        with self.assertRaises(ValueError):
            apply(after,entries)
        with self.assertRaises(ValueError):
            apply(PUBLIC,[entries[0],entries[0]])
        with self.assertRaises(ValueError):
            apply(PUBLIC,[(0,struct.pack("<d",1.e4).hex())])
        restored=list(rec["inverse"])
        restored[0]=(restored[0][0],0.)
        with self.assertRaises(ValueError):
            restore(after,dict(rec,inverse=restored))

    def test_replay(self):
        with tempfile.TemporaryDirectory() as path:
            src=Path(path)/"test.z"
            ans=Path(path)/"reply.z"
            src.write_bytes(zlib.compress(self.data,9))
            execute(src,ans,True)
            actual=json.loads(zlib.decompress(ans.read_bytes()))
            audit=validate(src,actual,False)
            self.assertEqual(audit["checks"]["gzip_restored"],14)
            self.assertEqual(audit["checks"]["rejected"],1)
            self.assertLess(audit["maximum_dose_rounding"],2.**-29+1.e-13)
            self.assertGreaterEqual(audit["minimum_approved_margin"],2.**-17)

    def test_reference_saved(self):
        if (HERE/"result.json").exists():
            with tempfile.TemporaryDirectory() as path:
                src=Path(path)/"test.z"
                src.write_bytes(zlib.compress(self.data))
                saved=json.loads((HERE/"result.json").read_bytes())
                self.assertEqual(validate(src,saved["receipt"],True),saved)


if __name__=="__main__":
    main(verbosity=2)
