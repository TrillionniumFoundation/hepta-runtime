"""Source, group logic, state protection and actual hardware checks."""
from dataclasses import replace
from itertools import combinations
from pathlib import Path
from contextlib import ExitStack
import json,unittest
from study import raw,data,graph,truth,cases,runtime,sse,ROOT,UP,Pair,Refused,digest,sha
from build_flush import BAD,encode


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack=ExitStack()
        available=all(p.exists() for p in (ROOT/'ftz_hia.so',ROOT/'group.so',
                                           UP/'guard_hia.so',UP/'layer.so'))
        cls.g=cls.stack.enter_context(runtime(translated=not available))

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()

    def test_sse(self):
        evidence=sse(self.g)
        self.assertEqual([evidence[k]['pairs'] for k in ('input','parameter','hidden','cancellation')],
                         [8,8,12,12])
        self.assertEqual(evidence['conservative']['pairs'],0)
        self.assertEqual(evidence['conservative']['verdict'],'partial_risk')

    def test_coverage(self):
        a=self.g.api
        self.assertEqual(a.done(256,255,256),BAD)
        self.assertEqual(a.done(256,256,255),BAD)
        self.assertEqual(a.bucket(encode(0,0),0,1,2,2,0,0),BAD)
        self.assertEqual(a.bucket(encode(-149,-148),0,3,2,2,0,0),2)
        self.assertEqual(a.bucket(encode(-149,-148),0,3,2,2,0,1),-11)
        self.assertEqual(a.lattice(encode(-125,0),-1),1)
        self.assertEqual(a.lattice(encode(-125,0),-2),-13)
        self.assertEqual(a.weights(1,0x7f7fffff,2,1),BAD)
        self.assertEqual(a.weights(1,0x7f7fffff,2,2),-12)

    def test_mixed_subnormals(self):
        p=[0,1,2,3,4,7,8,15,16,0x3fffff,0x400000,0x7fffff]
        for a,b in combinations(p,2):
            x=raw([a,b|0x80000000])
            for low in (-149,-148,-147,-133):
                for high in (-147,-138,-126):
                    if low>high:
                        continue
                    env=((low,high),)
                    expected=truth(x,env,False)
                    try:
                        self.g.scan(x,env,robust=False,method='group')
                        yes=True
                    except Refused:
                        yes=False
                    self.assertEqual(yes,expected)

    def test_bias(self):
        p=Pair(data([1]),data([1]),(0,),raw([1]),raw([1]))
        profile=((0,0),)
        self.g.base.certify([p],profile)
        with self.assertRaises(Refused) as exc:
            self.g.certify([p],profile)
        self.assertEqual(exc.exception.reason,'weight_subnormal')

    def test_shape(self):
        net=graph([1,2],8,1)
        x=data([1,-.25])
        env=self.g.profile(x,2)
        p=self.g.certify(net,env,independent=True)
        self.assertTrue(self.g.verify(net,x,p,independent=True))
        with self.assertRaises(ValueError):
            self.g.verify(net,x,replace(p,scope='other'))
        with self.assertRaises(ValueError):
            self.g.verify(net,x,self.g.base.certify(net,env))
        for value in (b'',x[:-1],x[:4]):
            with self.assertRaises(ValueError):
                self.g.contains(value,p)

    def test_batched_membership(self):
        good=data([1,-1,0,-0.]*256)
        env=[(0,0),(-1,1)]
        self.assertEqual(self.g.scan(good,env,method='word'),1024)
        self.assertLess(self.g.scan(good,env,method='group'),1024)
        for index in (0,1,2,3,1023):
            bad=bytearray(good)
            bad[4*index:4*index+4]=data([.25])
            for method in ('group','word','auto'):
                with self.assertRaises(Refused):
                    self.g.scan(bad,env,method=method)

    def test_receipts(self):
        reference=json.loads((ROOT/'native.json').read_bytes())
        for name in ('local','native','x230','second'):
            file=ROOT/(name+'.json')
            if not file.exists():
                continue
            receipt=json.loads(file.read_bytes())
            self.assertEqual(digest(receipt['facts']),reference['summary'])
            self.assertEqual(receipt['summary'],reference['summary'])
            for p,h in receipt['pins'].items():
                self.assertEqual(sha((ROOT/p).read_bytes()),h)


if __name__=='__main__':
    unittest.main()
