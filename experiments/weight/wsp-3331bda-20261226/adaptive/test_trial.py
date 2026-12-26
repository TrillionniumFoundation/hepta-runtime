import json,unittest,os,struct,math
from pathlib import Path
from trial import Golden,qualify,digest,PIN,RUNTIME,summarize,challenge
from identify import integer_box,bin_edges,grid_sample,cast,MIN,CAP
from integrity import checks,xor

HERE=Path(__file__).parent

class Test(unittest.TestCase):
    def test_domain(self):
        result=qualify(Golden)
        self.assertEqual(sum(result.values()),49724)
    def test_receipt(self):
        r=json.loads((HERE/'native.json').read_bytes())
        self.assertEqual(r['hia']['source'],digest((HERE/'mixed.hia').read_bytes()))
        self.assertEqual(r['runtime'],RUNTIME)
        self.assertEqual(r['fixture'],PIN)
        self.assertFalse(r['activated'])
        self.assertEqual(r['checks'],qualify(Golden))
        self.assertEqual(r['results'],summarize(r['cases']))
        self.assertEqual([row['i'] for row in r['cases']],list(range(96)))
        self.assertEqual(r['audit']['forced']['approved'],0)
        self.assertEqual(r['audit']['after_restart'],r['audit']['source'])
        self.assertEqual(r['audit']['after_rejection'],r['audit']['source'])
        for row in r['cases']:
            if row['i']%6<4:
                self.assertEqual(row['restored'],row['source'])
                self.assertNotEqual(row['source'],row['arms']['new']['candidate'])
            else:
                self.assertNotIn('restored',row)
        for arm in ('same','full','new'):
            a=r['results']['single'][arm]
            self.assertEqual((a['correct'],a['exact'],a['remaining_flip_rows']),(64,58,0))
    def test_integrity(self):
        r=json.loads((HERE/'integrity.json').read_bytes())
        self.assertEqual(r['hia']['source'],digest((HERE/'integrity.hia').read_bytes()))
        self.assertEqual(r['fixture'],PIN)
        self.assertEqual(r['results']['single']['corrected'],64)
        self.assertEqual(r['results']['double']['corrected'],0)
        raw=b'\0'*(4324*8)
        three=struct.pack('<qqq',1,1,1)+raw[24:]
        four=struct.pack('<qqqq',1,1,1,1)+raw[32:]
        self.assertEqual(checks(three,xor),[1,1,1]+[0]*11)
        self.assertEqual(checks(four,xor),[0]*14)
    def test_inversion(self):
        v=json.loads((HERE/'preimages.json').read_bytes())
        r=json.loads((HERE/'native.json').read_bytes())
        self.assertEqual([row['i'] for row in v['examples']],
              [row['i'] for row in r['cases'] if row['arms']['new'].get('exact') is False])
        self.assertTrue(all(x['distinct_witnesses']>=2 for x in v['examples']))
    def test_interval(self):
        self.assertEqual(list(integer_box(Golden,[0.],[(.1,.11)])),[])
        self.assertEqual(list(integer_box(Golden,[1.,-1.],[(.05,.06),(.05,.06)])),[])
        self.assertEqual(list(integer_box(Golden,[1.,-1.],[(.05,.06),(-.06,-.05)])),[(52429,62914)])
        for prec in ('e','f'):
            for v in (-1.,0.,.5,3.):
                lo,hi=bin_edges(v,prec)
                self.assertLess(lo,v)
                self.assertGreater(hi,v)
                self.assertEqual(cast([(v+lo)/2]*4,prec)[0],v)
            self.assertRaises(ValueError,bin_edges,65504.,'e')
    def test_large_grid(self):
        grid=list(grid_sample([('b1',0,MIN,CAP),('b2',1,-CAP,-MIN)],2*(CAP-MIN+1)))
        self.assertEqual(len(grid),4096)
        self.assertEqual(len(set(grid)),4096)
        self.assertEqual(grid[0],('b1',0,MIN/(1<<20)))
        self.assertEqual(grid[-1],('b2',1,-MIN/(1<<20)))
    def test_native_vs_golden(self):
        path=os.getenv('GOLDEN')
        if not path:
            self.skipTest('set GOLDEN for the independent full replay')
        r=json.loads((HERE/'native.json').read_bytes())
        s=json.loads(Path(path).read_bytes())
        for row,py in zip(r['cases'],s['cases'],strict=True):
            self.assertEqual(row['prior_flips'],py['prior_flips'])
            self.assertEqual(row['prior_wrong'],py['prior_wrong'])
            for arm in row['arms']:
                a,b=row['arms'][arm],py['arms'][arm]
                for t in (a,b):
                    t.pop('cpu_us')
                    t.pop('candidate',None)
                self.assertEqual(a,b)
if __name__=='__main__':
    unittest.main()
