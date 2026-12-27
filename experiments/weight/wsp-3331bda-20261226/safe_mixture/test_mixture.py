import unittest,json
from fractions import Fraction as F
from itertools import product
from mixture import Direction,D,U,certify,direct,flags,HERE
from rapid import EndpointPlanner,propose
from portable import fixture
from exercise import faults,boundaries,stream,roots
from account import Account
from audit import audit,Reference


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context=fixture()
        cls.base=cls.context.__enter__()
        cls.fast=EndpointPlanner.__new__(EndpointPlanner)
        cls.fast.__dict__.update(vars(cls.base))

    @classmethod
    def tearDownClass(cls):
        cls.context.__exit__(None,None,None)

    def test_limits(self):
        for plan in [self.base,self.fast]:
            self.assertEqual(faults(plan),37)
            goals=boundaries(plan)
            self.assertEqual([v[:2] for v in goals],[v[:2] for v in boundaries(Reference())])

    def test_strict_positivity(self):
        z=Direction([1]*7,[F(1,2**1300)]+[1]*6)
        self.assertEqual(z.quote(D)[1],0)
        self.assertTrue(min(z.output(D))>0)
        self.assertEqual(self.fast.choose(z,None,None),D-1)
        self.assertEqual(self.base.choose(z,None,0),D-1)

    def test_different_worst_labels(self):
        z=Direction([10,2,1,1,1,1,4],[8,1,1,1,1,1,7])
        rows=direct(z,D)
        self.assertEqual(rows[0][0],max(a for a,b in rows))
        self.assertEqual(rows[1][1],min(b for a,b in rows))
        self.assertEqual(z.quote(D),((37*U+199)//200,U//2))
        self.assertNotIn(z.quote(D),rows)
        self.assertEqual(self.fast.choose(z,*z.quote(D)),D)

    def test_every_grid_point(self):
        z=Direction([1,5,9,2,2,1,3],[1]*7)
        b,r=z.quote(226751)
        n=0
        best=None
        for k in range(D+1):
            x,y=z.quote(k)
            if x<=b and y>=r:
                n+=1
                best=k
        self.assertEqual(n,best+1)
        for p in [self.fast,self.base]:
            self.assertEqual(best,p.choose(z,b,r))
            with self.assertRaises(ValueError):
                p.verify([(z,b,r)],[best-1])
            with self.assertRaises(ValueError):
                p.verify([(z,b,r)],[best+1])

    def test_pending_label_combinations(self):
        z=Direction([2,3,4,5,6,7,8],[3,2,3,4,6,8,10])
        book=Account(self.fast,F(2),F(1,16))
        choices=[book.issue(i,i,z) for i in range(3)]
        outcomes=[direct(z,t.k) for t in choices]
        for a,b,c in product(*outcomes):
            self.assertLessEqual(a[0]+b[0]+c[0],book.spent)
            self.assertGreaterEqual(F(a[1]*b[1]*c[1],U**3),book.product)
        for i in [2,0,1]:
            cost,ratio=book.spent,book.product
            book.settle(i,6,5,i)
            self.assertLessEqual(book.spent,cost)
            self.assertGreaterEqual(book.product,ratio)
        self.assertFalse(book.open)

    def test_scaled_normalization(self):
        p=[F(i+1,19) for i in range(7)]
        q=[F(i+2,47) for i in range(7)]
        z=Direction(p,q)
        v=Direction([x*7 for x in p],[x*9 for x in q])
        self.assertEqual(z,v)
        for k in (0,1,D//2,D-1,D):
            b,r=z.quote(k)
            expected=roots(z,b,r)
            self.assertEqual(expected,propose(z,b,r))
            certify(v,b,r,expected)

    def test_receipts(self):
        if not (HERE/'compare.json').exists():
            self.skipTest('requires two native receipts')
        docs=[json.loads((HERE/s).read_bytes()) for s in ['answer.json','compare.json','hia.json']]
        audit(*docs)
        docs[1]['original']['endpoint_calls']+=2
        with self.assertRaises(ValueError):
            audit(*docs)


if __name__=='__main__':
    unittest.main()
