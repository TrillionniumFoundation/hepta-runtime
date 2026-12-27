import json,unittest,random
from contextlib import ExitStack
from dataclasses import replace
from itertools import product
from guard import ROOT,Rejected,Pair,engine,sha,digest,unpack,encode
from exercise import pair,rank_one,fault_checks,check,fixed
from oracle import value,pow2,word,words,raw,run_trees,analyze
from build import decode,UNIT
from emit import generate,MAX,BAD,EXACT
from domain import widen


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stack=ExitStack()
        cls.g=cls.stack.enter_context(engine(translated=not (ROOT/'guard_hia.so').exists()))

    @classmethod
    def tearDownClass(cls):
        cls.stack.close()

    def test_decode_random(self):
        rng=random.Random(1530)
        for _ in range(20000):
            w=rng.getrandbits(32)
            self.assertEqual(self.g.api.word(w),decode(w))

    def test_signed_zero(self):
        a,b=words([0,0x80000000]).tobytes(),words([0x80000000]).tobytes()
        net=(Pair(a,a,(50,),b,b),pair([1],(50,),(0,)))
        cert=self.g.certify(net,((0,0),(0,0)),independent=True)
        self.assertEqual(cert.outputs,(None,))
        for x in product((0,0x80000000,0x3f800000,0xbf800000),repeat=2):
            self.assertEqual(set(run_trees(net,x)),{((0,),(0,))})

    def test_zero_profile_and_enlargement(self):
        net=rank_one([1,1],4)
        raw0=words([0,0x80000000]).tobytes()
        env=self.g.profile(raw0,2)
        self.assertEqual(env,(None,None))
        self.assertTrue(self.g.contains(raw0,env))
        self.assertRaises(Rejected,self.g.contains,raw([1,0]),env)
        cert,steps=widen(self.g,net,2,-3,0,independent=True)
        self.assertTrue(cert.independent)
        self.assertEqual(cert.inputs,((-23,0),(-23,0)))
        self.assertGreater(len(steps),2)

    def test_word_scaling(self):
        q=encode((0,0))
        for p in range(-149,128):
            for d in (-276,-150,-13,-1,0,1,15,143,276):
                if -149<=p+d<=127:
                    a,b=word(pow2(p)),word(pow2(p+d))
                    f=self.g.api
                    v=f.term(f.word(a),f.word(b),0,d,q)
                    self.assertEqual(unpack(v),(p,p))
                    self.assertEqual(f.term(f.word(a),f.word(b|0x80000000),0,d,q),-2)

    def test_row_guard(self):
        f=self.g.api
        e=encode((0,0))
        self.assertEqual(f.gate(e,1<<32,1,0,0,0),BAD)
        self.assertEqual(f.gate(e,1<<32,1,1,-149,1),e+EXACT)
        self.assertEqual(f.gate(e,1<<32,1,1,-150,1),-3)
        self.assertEqual(f.gate(e,1<<32,1,1,128,1),-4)
        self.assertEqual(f.gate(e,(MAX+1)<<32,MAX+1,MAX+1,0,1),encode((0,21))+EXACT)
        self.assertEqual(f.sum(e,encode((-149,-149)),1<<32),(1<<32)+1)
        self.assertEqual(f.sum(e,e,(MAX+1)<<32),BAD)
        self.assertEqual(f.finish(2,1,1,0),BAD)

    def test_random_small_inputs(self):
        rng=random.Random(21619)
        for i in range(32):
            k=int(rng.getrandbits(4))-8
            if i%2:
                w=[rng.randint(-5,5) for _ in range(2)]
            else:
                w=[value(0x3f800000+rng.getrandbits(23)) for _ in range(2)]
            layers=rank_one(w,k)
            sample=[value(0x34000000+rng.getrandbits(23)) for _ in range(2)]
            dom=self.g.profile(raw(sample),2)
            rec=check(self.g,layers,dom)
            self.assertNotIsInstance(rec,str)
            result=run_trees(layers,words(raw(sample)))
            self.assertTrue(all(a==b for a,b in result))
            if rec.independent:self.assertEqual(len(result),1)

    def test_boundary(self):
        s=fixed(self.g)
        self.assertEqual(s['overflow']['outcomes'],'overflow')
        self.assertEqual(s['safe_subnormal']['strict'],'exact')
        self.assertEqual(s['conservative']['different_same_order'],0)
        self.assertEqual(s['underflow_after']['verdict'],'lattice')
        self.assertEqual(s['fusion']['strict'],'order')
        self.assertEqual(s['ordering']['strict'],'order')
        self.assertEqual(len(fault_checks(self.g)),13)

    def test_adapters(self):
        a=memoryview(array('f',[1.,2.,3.,4.])).cast('B').cast('f',shape=[2,2])
        net=(Pair(a,a,(0,0)),)
        profile=self.g.profile(a,2)
        rec=self.g.certify(net,profile)
        self.assertTrue(self.g.verify(rec,net,a))
        self.assertRaises(ValueError,self.g.verify,replace(rec,traces=()),net,a)
        self.assertRaises(ValueError,self.g.certify,net,[(0,0)])
        self.assertRaises(ValueError,self.g.profile,a,4)
        self.assertRaises(ValueError,self.g.profile,array('d',[1.,2.]),2)
        self.assertRaises(ValueError,self.g.contains,raw([1]),((1,0),))

    def test_receipts(self):
        self.assertEqual(generate(),(ROOT/'certificate.hia').read_bytes())
        expected=json.loads((ROOT/'native.json').read_bytes())
        for file in ('native','local','x230','second'):
            path=ROOT/(file+'.json')
            self.assertTrue(path.is_file())
            if path.exists():
                item=json.loads(path.read_bytes())
                self.assertEqual(item['facts'],expected['facts'])
                self.assertEqual(item['summary'],digest(item['facts']))
                for p,h in item['sources'].items():
                    self.assertEqual(sha((ROOT/p).read_bytes()),h)
        reach=json.loads((ROOT/'domain.json').read_bytes())
        self.assertEqual(reach['facts']['model'],expected['facts']['dense']['proof']['layout'])
        self.assertEqual(reach['digest'],digest(reach['facts']))


from array import array
if __name__=='__main__':
    unittest.main()
