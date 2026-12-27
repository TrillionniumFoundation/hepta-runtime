"""Standard-library checks. Uses the adjacent wb_native HIA interpreter."""
from train import (HERE,Q,BAD,ROLES,State,Ref,bits,pack,unpack,sha,encode,valid_clock,identity,
                   initial,parent,choose,step,edit,run,loss,gradient,good_moments,replace,audit)
from execute import qualify
from emit import generate
from journal import words
from pathlib import Path
import json,math,random,sys,unittest
sys.path.append(str(HERE.parent/'wb_native'))
from interpreter import parse


class Training(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng=random.Random(50040)
        cls.seed=512
        cls.e=tuple(rng.uniform(.01,.7) for _ in range(32))
        cls.w=tuple(rng.uniform(-.25,.5) for _ in range(32))
        cls.a=parent(Ref,cls.e,cls.w,cls.seed)

    def test_gradient(self):
        for k in range(8):
            for code in (5,8):
                g=gradient(self.e,self.w,k,code)
                def half(w):
                    u=[sum(w[4*i+j]*self.e[8*j+k] for j in range(4))-int(i==k) for i in range(8)]
                    return (code/8)**2*sum(x*x for x in u)/2
                for i,v in enumerate(self.w):
                    h=2**-12
                    exact=(half(replace(self.w,i,v+h))-half(replace(self.w,i,v-h)))/(2*h)
                    self.assertAlmostEqual(g[i],exact,delta=2.e-12)

    def test_best_coordinate(self):
        j,u,gain=choose(Ref,self.e,self.w)
        b=edit(Ref,self.e,initial(Ref,self.e,self.w,self.seed))
        self.assertEqual(b.w[j],self.w[j]+u)
        self.assertAlmostEqual(loss(self.e,self.w)-loss(self.e,b.w),gain,delta=3.e-13)
        for i,v in enumerate(self.w):
            old=loss(self.e,self.w)
            plus=loss(self.e,replace(self.w,i,v+1))
            minus=loss(self.e,replace(self.w,i,v-1))
            step_size=(minus-plus)/(2*(minus+plus-2*old))
            self.assertGreaterEqual(loss(self.e,replace(self.w,i,v+step_size))+2.e-12,loss(self.e,b.w))

    def test_accepted_state(self):
        x,b,c,g=run(Ref,self.e,self.a)
        self.assertTrue(good_moments(Ref,x,b,g))
        self.assertEqual(self.a.clock[:3],(7,1/64,7))
        self.assertEqual(b.clock[:3],(8,1/128,1))
        self.assertTrue(valid_clock(Ref,self.seed,b))
        j,_,_=choose(Ref,self.e,self.a.w)
        indices=[i for i in range(32) if self.a.g[i]!=x.g[i]]
        self.assertEqual(indices,list(range(j//4*4,j//4*4+4)))
        self.assertEqual(pack(unpack(pack(b))),pack(b))
        self.assertEqual(pack(step(Ref,self.e,unpack(pack(b)))[0]),pack(c))

    def test_restore_no_step(self):
        # Restoring the only changed payload after speculative inference is sufficient.
        w=edit(Ref,self.e,self.a).w
        reverted=self.a._replace(w=w)._replace(w=self.a.w)
        self.assertEqual(pack(reverted),pack(self.a))
        partial=run(Ref,self.e,self.a)[1]._replace(w=self.a.w)
        self.assertEqual(partial.w,self.a.w)
        self.assertNotEqual(pack(step(Ref,self.e,partial)[0])[0],pack(step(Ref,self.e,self.a)[0])[0])

    def test_replay_blindspot(self):
        _,b,c,_=run(Ref,self.e,self.a)
        tag=replace(b.clock,5,5 if b.clock[5]!=5 else 6)
        corrupted=b._replace(clock=tag)
        self.assertEqual(pack(step(Ref,self.e,corrupted)[0]),pack(c))
        report=audit(Ref,self.e,self.seed,self.a,pack(corrupted),'repair',True,True)
        self.assertTrue(report['replay'])
        self.assertFalse(report['clock'])
        self.assertEqual(report['mask'],15)
        self.assertNotEqual(report['reason'],0)

    def test_roles_and_bytes(self):
        b=run(Ref,self.e,self.a)[1]
        for i,(before,next) in enumerate(zip(pack(self.a),pack(b),strict=True)):
            forward=words(Ref,i,before,before,next,0)
            reverse=words(Ref,i,before,next,next,1)
            self.assertEqual([a['replacement_hex'] for a in forward],
                             [a['expected_hex'] for a in reverse])
            with self.assertRaises(ArithmeticError):
                words(Ref,i,before,next,next,0)
        items=pack(b)
        with self.assertRaises(ValueError):
            unpack((items[0],items[2],items[1],*items[3:]))
        with self.assertRaises(ValueError):
            unpack(pack(b._replace(v=replace(b.v,0,-1.))))
        with self.assertRaises(ValueError):
            unpack(pack(b._replace(g=replace(b.g,0,math.inf))))


class Integers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source=(HERE/'training.hia').read_bytes()
        assert generate()==source
        cls.ops=parse(source)

    def test_compiled_contracts(self):
        self.assertEqual(qualify(self.ops),qualify(Ref))
        self.assertEqual(self.ops.moments(Q,Q,Q,Q,Q),1)
        self.assertEqual(self.ops.moments(Q,Q,Q,Q+2,Q),0)
        self.assertEqual(self.ops.moments(Q,Q,Q,Q,Q+3),0)
        self.assertEqual(self.ops.word(2,0,0,0,bits(-1.),0),BAD)
        self.assertEqual(self.ops.word(4,7,0,0,bits(1.),0),BAD)

    def test_masks(self):
        for flags in range(32):
            aggregate=0
            for i in range(5):
                aggregate=self.ops.binding(i,aggregate,(flags>>i)&1)
            self.assertEqual(aggregate,flags)
            gate=self.ops.gate(flags,1,1,1,1,1,1)
            self.assertEqual(self.ops.reader(1,gate,1),int(flags==31))
            self.assertEqual(self.ops.reader(0,gate,1),0)
            self.assertEqual(self.ops.reader(1,gate,0),-1)
        self.assertEqual(self.ops.binding(2,4,1),-1)

    def test_adam_guard(self):
        rng=random.Random(1973)
        for _ in range(1000):
            m=rng.uniform(-8,8);g=rng.uniform(-8,8);v=rng.uniform(0.,64.)
            inputs=[g,m,v,(7*m+g)/8,(31*v+g*g)/32]
            self.assertEqual(self.ops.moments(*(round(x*Q) for x in inputs)),1)

    def test_receipt(self):
        metadata=json.loads((HERE/'result.json').read_bytes())
        receipt=metadata['receipt']
        self.assertEqual(metadata['receipt_sha'],sha(encode(receipt)))
        self.assertFalse(receipt['activated'])
        self.assertEqual(receipt['calls']['weight_artifact_patch'],receipt['calls']['weight_artifact_restore'])
        for path,digest in receipt['sources'].items():
            self.assertEqual(digest,sha((HERE/path).read_bytes()))
        for file,label in [('study.json','code'),('cuts.json','files')]:
            obj=json.loads((HERE/file).read_bytes())
            for path,digest in obj[label].items():
                self.assertEqual(digest,sha((HERE/path).read_bytes()))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    unittest.main()
