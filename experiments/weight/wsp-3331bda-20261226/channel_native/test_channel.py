import unittest,random,json
from common import (HERE,Q,G,S,L,C,V,D,H,N,BAD,BASE_WORDS,PARENT,SCENES,dataset,simplex,sha,encode)
from audit import replay,emit,parse,check
import oracle,engine


class Readout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ops=parse(emit.generate())

    def test_replay(self):
        ref=replay()
        self.assertEqual([[v['decision'] for v in i['variants']] for i in ref['cases']],[[0,2],[0],[0],[4],[12]])
        self.assertEqual(ref['cases'][0]['plan'],ref['cases'][-1]['plan'])
        self.assertEqual(ref['cases'][2]['plan']['norms'],[0]*7)
        self.assertLess(ref['cases'][1]['plan']['s'][1],S)
        self.assertEqual(ref['cases'][0]['plan']['s'],[S]*3)
        self.assertTrue(all(c['proof']['output_error']<=c['proof']['upper'] for c in ref['cases']))

    def test_adversarial_inputs(self):
        rng=random.Random(401)
        for j in range(8):
            def row(i):
                values=[rng.randrange(1,2048) for _ in range(7)]
                values[i%7]+=10**j
                label=3 if j==1 else rng.randrange(1+j%7)
                return simplex(values),label
            samples=[row(i) for i in range(N)]
            plan=engine.fit(self.ops,samples)
            control=oracle.audit(plan,samples,[row(i) for i in range(V)])
            self.assertLessEqual(control['output_error'],control['upper'])
            self.assertEqual([sum(r) for r in plan['q']],[G]*7)

    def test_residual_and_integrity(self):
        ops=self.ops
        data=dataset('rotation')
        p=engine.fit(ops,data)
        px,n,A,B=engine.moments(ops,data)
        u,v=engine.split(ops,A)
        w,z=engine.split(ops,B)
        p['M'][0][0]+=Q//4
        with self.assertRaises(ArithmeticError):
            engine.residual(ops,u,v,w,z,p['M'])
        raw,_=engine.packet(ops,PARENT,p['q'])
        stale=bytearray(raw);stale[-1]^=1
        with self.assertRaises(ArithmeticError):
            engine.reverse(ops,PARENT,p['q'],bytes(stale))
        wrong=bytearray(raw);wrong[-1]=255
        with self.assertRaises(ValueError):
            engine.judge(ops,p,dataset('rotation',True),PARENT,bytes(wrong),49)

    def test_scaling(self):
        ops=self.ops
        for count in (1,7,33):
            for d in (-6*Q,-Q//2,-1,0,1,Q,6*Q):
                for err in (1,99,16385):
                    a,b,c=[ops.scale(d,err,count,m) for m in range(3)]
                    self.assertTrue(0<=c<=a<=b<=S)
                    self.assertGreaterEqual(7*S*Q*count+312*c*(d-err),312*S*(Q//G))
                    if a<S:
                        self.assertLess(7*S*Q*count+312*(a+1)*(d-err),0)

    def test_receipt(self):
        path=HERE/'result.json'
        if not path.exists():
            self.skipTest('requires the native receipt')
        record=json.loads(path.read_bytes())
        self.assertEqual(check(record)['receipt'],record['digest'])
        record['native']['runtime_calls']['restore']-=1
        with self.assertRaises(AssertionError):
            check(record)


if __name__=='__main__':
    unittest.main()
