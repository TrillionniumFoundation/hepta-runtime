"""Short deterministic checks and stored-receipt audit."""
import unittest,json
from itertools import combinations
from cover import Engine,TOP,TOTAL,ROOT,rank,sha
from study import check,digest,negative,only,must


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=Engine()

    def test_ranks(self):
        for n,triple in enumerate(combinations(range(101),3)):
            self.assertEqual(rank(*triple),n)
        self.assertEqual(n+1,TOTAL)

    def test_single_missing(self):
        rec=check(self.e,[must(i) for i in (7,98,100)])
        self.assertEqual((rec['remaining'],rec['example']),(1,[7,98,100]))
        self.assertTrue(self.e.certify([must(i) for i in (1,7,98,100)])['complete'])

    def test_one_exclusion(self):
        rec=check(self.e,[only((1,57,100))])
        self.assertEqual(rec['covered'],1)
        self.assertEqual(rec['example'],[0,1,2])

    def test_carries(self):
        k=1<<48
        q=[k-1,1,TOP-k]+[TOP]*98
        rec=check(self.e,[(q,TOP)])
        self.assertEqual(rec['covered'],0)
        q[1]=0
        self.assertEqual(check(self.e,[(q,TOP)])['covered'],1)

    def test_full_input(self):
        x=[([0]*101,0)]*999+[([0]*101,1)]
        self.assertTrue(self.e.certify(x)['complete'])
        self.assertEqual(negative(self.e)['native'],24)

    def test_receipt(self):
        r=json.loads((ROOT/'answer.json').read_bytes())
        self.assertEqual(digest(r['facts']),r['semantic'])
        for n,h in r['pins'].items():
            self.assertEqual(sha((ROOT/n).read_bytes()),h)


if __name__=='__main__':
    unittest.main()
