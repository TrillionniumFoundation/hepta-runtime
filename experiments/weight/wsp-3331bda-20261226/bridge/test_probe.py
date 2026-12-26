from probe import *
import unittest

def match(w,x,r):
    if abs(w)>16*S or abs(x)>S or abs(r)>64*S:
        return -1
    return int(abs(2*w*x+r*S)<=64*S)
def word(u,h,n,k):
    return u^2**31 if h==n==32 and k==1 and 0<u%2**31<0x7f800000 and 0<=u<2**32 else -1

class Replay(unittest.TestCase):
    def test_silent(self):
        x=[[.5]*49 for _ in range(32)]
        raw=struct.pack('<147f',*([.25]*147))
        y=[[0.]*3 for _ in x]
        self.assertEqual(locate(raw,x,y,y,match,word),(None,'no_residual'))
        z=[[0.,0.,.25] for _ in x]
        self.assertEqual(locate(raw,x,y,z,match,word),(None,'nonunique_or_unsupported'))
        for row in x:
            row[:]=[v/2 for v in row]
            row[2]=.5
        edit,why=locate(raw,x,y,z,match,word)
        self.assertEqual(edit['index'],100)
        self.assertEqual(bytes.fromhex(edit['replacement_hex']),struct.pack('<f',-.25))
        self.assertEqual(why,'single')
    def test_census(self):
        a,b=[json.loads((HERE/f).read_bytes()) for f in ('result.json','census.json')]
        self.assertEqual(a['hia'],b['hia'])
        self.assertEqual(a['fixture'],b['fixture'])
        self.assertEqual(a['fixture'],PIN)
        self.assertEqual(a['hia']['source'],sha((HERE/'locate.hia').read_bytes()))
        self.assertEqual(a['qualification'],qualify(match,word))
        self.assertTrue(a['cold_restore'])
        self.assertFalse(a['activated'])
        self.assertEqual(b['native_f32_parity_rows'],148*32)
        for n,row in b['probes'].items():
            self.assertEqual(sum(row.values()),147)
            self.assertFalse(row.get('incorrect',0))
            if int(n)>=16:
                self.assertEqual(row['correct'],147)
        self.assertEqual(b['within_row_double'],{'nonunique_or_unsupported':3528})
        self.assertEqual([r['disposition'] for r in a['cases']].count('REPAIRED_IN_SANDBOX'),3)
        self.assertEqual([r['disposition'] for r in a['cases']].count('REJECT'),1)
        for r in a['cases']:
            self.assertTrue(r['original_unchanged'])
            if r['location']=='single':
                self.assertEqual(r['source'],r['restored'])
                self.assertTrue(r['exact_reference'])
                self.assertEqual(r['validation_max']>0,r['disposition']=='REJECT')
if __name__=='__main__':
    unittest.main()
