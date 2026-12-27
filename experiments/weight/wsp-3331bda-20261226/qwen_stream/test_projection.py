from projection import ALPHA,SCALE,Ref,Cells,value,unit_round,to_int,derive
import random
def word(n,d):
    return unit_round(n,d,16)+(32768 if n<0 else 0)
def synthetic(h,w):
    rng=random.Random(314159)
    x=[[word(round(rng.gauss(0,.015)*SCALE),1) for _ in range(w)] for _ in range(h)]
    X=[[value(q) for q in row] for row in x]
    A=to_int([rng.gauss(0,.05) for _ in range(h)])
    n,dots=derive(A,X)
    return [[(source,word(value(source)*n+ALPHA*A[i]*dots[j],n)) for j,source in enumerate(row)] for i,row in enumerate(x)]


import itertools,json,unittest
from pathlib import Path
import packing,projection,independent,blind,verify


class Proof(unittest.TestCase):
    def test_synthetic(self):
        data=synthetic(300,12)
        result=projection.projection(data,'common',Cells(Ref))
        self.assertEqual(result['verdict'],'projector')
        self.assertEqual(result['necessary']['excluded'],[1])
        self.assertEqual(result['witness']['missed'],0)
        code=packing.solve(data)
        self.assertEqual(code['checked'],3600)

    def test_significands(self):
        for word in range(65536):
            if word&32640!=32640:
                self.assertEqual(independent.exact(word),value(word))
        rng=random.Random(5678)
        for k in range(20000):
            n=rng.randrange(-2**185,2**185)
            d=rng.randrange(1,2**170)
            self.assertEqual(independent.bf16(n,d),unit_round(n,d,16)+(32768 if n<0 else 0))
            self.assertEqual(independent.fp32(n,d),projection.f32(n,d))
        for v in [1<<17,1<<23,1<<24,1<<25,1<<80,1<<130]:
            for n in [v-1,v,v+1,3*v]:
                self.assertEqual(independent.bf16(n,2),unit_round(n,2,16))
                self.assertEqual(independent.fp32(n,2),projection.f32(n,2))

    def test_mask(self):
        data=synthetic(50,7)
        masked=blind.preprocess(data,[3,6])
        for row in data:
            for j in (3,6):
                row[j]=(row[j][0],0xFFFF)
        self.assertEqual(masked,blind.preprocess(data,[3,6]))

    def test_worlds(self):
        z=independent.limits([[0,0],[0,1],[1,0],[1,1]])
        self.assertEqual(z['query_depth'],2)
        self.assertEqual(z['minimum_worst_errors'],1)
        z=independent.limits([[0],[1],[2],[3]])
        self.assertEqual(z['query_depth'],1)
        self.assertEqual(z['minimum_worst_errors'],1)
        z=independent.limits([[0],[0],[0],[0]])
        self.assertEqual(z['query_depth'],0)
        self.assertEqual(z['minimum_worst_errors'],0)

    def test_lp(self):
        try:
            import calibrate as c
        except ImportError:
            self.skipTest('optional NumPy/SciPy')
        data=synthetic(300,12)
        info,_=c.fit(data)
        self.assertTrue(info['trials'][0]['verified'])
        obs=blind.preprocess(data,[11])
        info,preds=c.fit(obs)
        self.assertEqual(len(preds),3)
        self.assertTrue(all(r['verified'] for r in info['trials']))
        self.assertGreater(c.score(info,preds,[r[-1][1] for r in data])['guaranteed_worst_case_errors']['real'],0)

    def test_radii(self):
        import radius
        root=Path(__file__).parent
        data=json.loads((root/'certificates.json').read_bytes())
        answer=json.loads((root/'radius.json').read_bytes())
        checked=radius.audit(data,answer)
        self.assertEqual(len(checked),12)
        answer['allocation']['15/1/real']['15'][0]+=1
        with self.assertRaises(AssertionError):
            radius.audit(data,answer)

    def test_receipts(self):
        data=json.loads((Path(__file__).parent/'certificates.json').read_bytes())
        self.assertEqual(set(verify.validate(data)),{'15','19'})
        data['calibrate']['layers']['15']['1']['hidden']+=1
        with self.assertRaises(AssertionError):
            verify.validate(data)


if __name__=='__main__':
    unittest.main()
