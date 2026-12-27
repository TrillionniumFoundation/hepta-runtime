"""Small checks including strict inequalities, unknown states and raw replay boundaries."""
from math import comb
import json,unittest
from mix import Engine,Refused,ROOT,COEF,sha,_queries
from study import check,example,integer_gap,digest,negative


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=Engine()

    def test_joint(self):
        p,reports=check(self.e,example(),[(1,1),(1,5)],[(),(0,),(1,)])
        self.assertEqual(reports[0]['single'],'open')
        self.assertEqual(reports[0]['witness'],3)
        self.assertEqual(p.search(4)['direct'],0)

    def test_equality(self):
        p,r=check(self.e,example(True),[(1,5)],[(),(0,),(1,)])
        self.assertEqual(r[0]['bounds'][-1][1],r[0]['bounds'][-1][2])
        self.assertEqual([q['joint'] for q in r],['open','open','reject'])
        self.assertEqual(p.search(1)['count'],comb(50,2)*50)

    def test_leaf_invariance(self):
        p=self.e.prepare(example(True),[(1,1),(1,5),(COEF,COEF)])
        cases=p.bounds([(0,1,2,4),(0,1,2,3),(1,2,3,4)])
        self.assertEqual([x['single'] for x in cases],['all','reject','reject'])
        self.assertTrue(all(x['single']==x['joint'] for x in cases))

    def test_fractional(self):
        p=self.e.prepare(integer_gap(),[(1,1,1,1,1)])
        self.assertEqual(p.bounds([()])[0]['joint'],'open')
        self.assertEqual(p.search(4)['count'],0)

    def test_conditional_validity(self):
        p=self.e.prepare(example(),[(1,5)])
        self.assertEqual(p.bounds([()])[0]['joint'],'reject')
        # A standalone downstream query cannot prove that a supplied table
        # originated in form_rows. Here only the last threshold is forged.
        table=p._table[:-16]+bytes(16)
        self.assertNotEqual(sha(table),p.table_sha256)
        data=self.e._run(table,p._ids,_queries([()]),p._n,p._m)
        self.assertEqual(data[1],0)
        self.assertEqual(p.bounds([()])[0]['joint'],'reject')

    def test_faults(self):
        r=negative(self.e)
        self.assertGreaterEqual(r['host'],20)
        self.assertGreaterEqual(r['native'],20)

    def test_receipt(self):
        rec=json.loads((ROOT/'answer.json').read_bytes())
        self.assertEqual(rec['semantic'],digest(rec['facts']))
        self.assertEqual(rec['binary'],self.e.receipt['binary'])
        for path,h in rec['pins'].items():
            self.assertEqual(h,sha((ROOT/path).read_bytes()))


if __name__=='__main__':
    unittest.main()
