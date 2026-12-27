"""Small regression controls for support inequalities and input boundaries."""
from fractions import Fraction
from math import ceil
from struct import pack
import json,unittest
from support import Engine,Refused,ROOT,Q,DIV,LIMIT,INT,sha
from study import negative,digest


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=Engine()
        cls.old=list(range(49,95))
        cls.h=[[1.]+[0.]*48]

    def test_joint_signed(self):
        bank=[(0,1,0,-Q//2),(0,0,1,-Q//2)]
        p=self.e.prepare(self.h,bank,self.old,Q)
        rows,summary=p.batch([{0:1},{1:1},{0:1,1:1}])
        for q,t in rows[:2]:
            self.assertEqual((q[0],t),(DIV,DIV//4))
            self.assertGreaterEqual(sum(q[:4]),t)
        q,t=rows[2]
        self.assertEqual((sum(q),t),(0,DIV//4))
        self.assertEqual(summary['nonempty'],3)

    def test_mixed_signs(self):
        bank=[(0,1,0,-Q),(0,0,1,Q//4)]
        p=self.e.prepare(self.h,bank,self.old,Q)
        self.assertEqual(p.derive({0:1,1:5}),None)
        q,r=p.derive({0:3,1:1})
        self.assertEqual((q[0],r),(DIV//4,121*DIV//256))
        self.assertEqual((q,r),p.derive({0:3<<55,1:1<<55}))

    def test_layout(self):
        b=[(0,2,0,-Q)]
        raw=pack('<49d',*self.h[0])
        p=self.e.prepare(raw,b,self.old,Q)
        for h in (self.h,[[Fraction(x) for x in self.h[0]]],memoryview(raw).cast('d',shape=[1,49])):
            self.assertEqual(self.e.prepare(h,b,self.old,Q).input_sha256,p.input_sha256)
        with self.assertRaises(ValueError):
            self.e.prepare([[Fraction(1,3)]+[0.]*48],b,self.old,Q)

    def test_projection(self):
        bank=[(0,1,2,-Q)]
        p=self.e.prepare(self.h,bank,self.old,Q)
        self.assertIsNone(p.derive({0:1}))
        q,r=self.e.prepare(self.h,bank,self.old,Q//2).derive({0:1})
        self.assertEqual((q[0],sum(q),r),(DIV,DIV,DIV))

    def test_hidden_fine_grid(self):
        bank=[(0,1,0,-Q),(1,0,1,-Q)]
        for exponent in (127,128,129,1074):
            h=self.h+[[2.**-exponent]+[0.]*48]
            p=self.e.prepare(h,bank,self.old,Q)
            q,r=p.derive({0:1,1:1})
            self.assertEqual(q[0],DIV//4+int(exponent>128))
            self.assertEqual(r,DIV)

    def test_edge(self):
        bank=[(0,1,0,-Q)]
        p=self.e.prepare(self.h,bank,self.old,Q//64)
        self.assertEqual(p.derive({0:INT})[1],LIMIT)
        with self.assertRaises(Refused):
            self.e.prepare(self.h,bank,self.old,Q//128).derive({0:1})

    def test_faults(self):
        self.assertGreaterEqual(negative(self.e)['native'],30)

    def test_receipt(self):
        obj=json.loads((ROOT/'answer.json').read_bytes())
        self.assertEqual(digest(obj['facts']),obj['semantic'])
        self.assertEqual(obj['binary'],self.e.receipt['binary'])
        for name,checksum in obj['pins'].items():
            self.assertEqual(sha((ROOT/name).read_bytes()),checksum)


if __name__=='__main__':
    unittest.main()
