"""No outside files required for standard-library arithmetic and receipt checks."""
from control import (HERE,Reference,Q,B,KEY,UNIT,T,MONEY,DELTA,MAX,encode,sha,bits,
                     targets,plan,safefile,parse,materialize,certify)
from emit import generate
from emit_grid import generate_grid
from execute import qualify
from grid import check,Fine
from interpreter import parse as interpret
from fractions import Fraction as F
import random,struct,json,itertools,math,unittest


class TestIntegers(unittest.TestCase):
    def test_assembly(self):
        old=(HERE/'horizon.hia').read_bytes()
        later=(HERE/'atlas.hia').read_bytes()
        self.assertEqual(generate(),old)
        self.assertEqual(generate_grid(),later)
        self.assertEqual(qualify(interpret(old)),qualify(Reference))
        ops=interpret(later)
        ops.word=staticmethod(ops.word_grid)
        self.assertEqual(check(ops),check(Fine))

    def test_bellman(self):
        p=(1/8,)*64
        a=(.25,.75)*8
        self.assertEqual(targets(Reference,p,a),[1]*8)
        self.assertIsNone(targets(Reference,p,(.5,math.nextafter(.5,1.))*8))
        self.assertIsNone(targets(Reference,p,(.5,)*16))
        self.assertIsNone(targets(Reference,[0.]*64,a))
        # A clock shift changes all actions on this alternating chain.
        p=[int(j==i^1) for i in range(8) for j in range(8)]
        r=[int(j==i%2) for i in range(8) for j in range(2)]
        self.assertEqual(targets(Reference,p,r,1),[-1,1]*4)
        self.assertEqual(targets(Reference,p,r,4),[1,-1]*4)

    def test_outward(self):
        rng=random.Random(2458173)
        for _ in range(80):
            weights=[rng.randrange(1,10**7) for j in range(8)]
            p=[F(j,sum(weights)) for j in weights]
            v=[F(rng.randrange(10**8),10**8) for j in range(8)]
            real=sum(a*b for a,b in zip(p,v))
            lo=Reference.step(0,*(math.floor(x*Q) for x in p+v))
            hi=Reference.step(1,*(math.ceil(x*Q) for x in p+v))
            self.assertLessEqual(lo,real*Q)
            self.assertGreaterEqual(hi,real*Q)

    def test_exact_row_projection(self):
        rng=random.Random(531)
        for i in range(96):
            old=rng.randint(-4*B,4*B)
            pre=[rng.randint(-8*B,8*B) for _ in range(8)]
            c=([0,-1,1,-4*B,4*B]+[rng.randint(-8*B,8*B)])[i%6]
            s=[rng.randint(-4*T,5*T) for _ in range(8)]
            j=i%8
            if min(s)>=T:
                want=0
            else:
                want=min((((grid*DELTA-old)**2)*KEY+j*2048+grid+1025 for grid in range(-1024,1024)
                          if all(v+c*(max(0,z+grid*DELTA-old)-max(0,z))>=T
                                 for z,v in zip(pre,s))),default=-1)
            self.assertEqual(want,Reference.choose(j,c,old,*pre,*s))

    def test_conservative(self):
        exact=Reference.choose(0,B,B,*([B]*8),*([B**2]*8))
        self.assertNotEqual(exact,0)
        self.assertEqual((exact-1)%2048-1024,129)
        self.assertEqual(Reference.reject(B**2,0,1,1,1),1)
        self.assertEqual(Reference.reject(T,1,1,1,1),2)
        self.assertEqual(Reference.reject(T,0,1,1,0),4)
        self.assertEqual(Reference.reject(T-1,1,1,1,0),7)

    def test_word_and_order(self):
        prior=bits(.3)
        for g in (-1024,-10,0,7,1023):
            target=Reference.word(2,2,g,prior,prior,0)
            self.assertEqual(target,bits(g/128))
            self.assertEqual(Reference.word(2,2,g,prior,target,8),prior)
            self.assertEqual(Reference.word(2,2,g,prior,prior,8),-1)
        self.assertEqual(Reference.word(112,112,17,prior,prior,0),-1)
        self.assertEqual(Fine.word(112,112,17,prior,prior,0),bits(17/128))
        for j in (-1,8,13,111,128):
            self.assertEqual(Fine.word(j,j,17,prior,prior,0),-1)
        self.assertEqual(Reference.elect(2*UNIT+3,UNIT+4,2,0),UNIT+4)
        self.assertEqual(Reference.elect(2*UNIT+3,UNIT+4,2,1),2*UNIT+3)
        self.assertEqual(Reference.elect(2*UNIT+3,UNIT+4,0,1),-1)

    def test_front(self):
        rng=random.Random(524)
        for _ in range(160):
            sign=rng.choice([-1,1])
            old=rng.randint(-4*B,4*B)
            z=rng.randint(-12*B,12*B)
            total=rng.randint(-6*T,6*T)
            same=rng.randrange(2)
            coeff=rng.randint(-8*B,8*B)
            cur=z if same else rng.randint(-12*B,12*B)
            base=rng.randint(-4*B,4*B)
            grid=rng.choice([-1024,0,1023])
            after=max(0,cur if grid==0 else cur-base+grid*DELTA)
            current=total+coeff*(after-max(0,cur))
            h=after if same else max(z,0)
            truth=min((g for g in range(-512,513) if current+h*(g*DELTA-sign*old)>=T),default=513)
            self.assertEqual(Fine.front(sign,old,z,total,same,coeff,cur,base,grid),truth)

    def test_constants(self):
        self.assertLess((MAX+1)*KEY,2**63)
        self.assertLess(9*MAX,UNIT)
        self.assertLess(16*9*MAX+9,2**63)
        self.assertLess(8*(Q+1)*2*Q+Q,2**63)
        self.assertLess(MONEY*4,2**63)

    def test_silent(self):
        blob=safefile(bytes(512))
        none=plan(Reference,blob,[1,-1]*4)
        self.assertEqual(none,{})
        target=plan(Reference,blob,[1]*8)
        self.assertEqual(len(target['words'][1]),9)
        selected=target['words'][1]
        after,_=materialize(Reference,blob,selected)
        self.assertEqual(certify(Reference,blob,after,selected,[1]*8,9)[1],0)
        self.assertEqual(plan(Reference,after,[1]*8)['words'],(0,[]))
        self.assertEqual(plan(Reference,blob,[1]*8,budget=8),{})
        with self.assertRaises(ValueError):
            parse(blob[:-1])


class TestRecords(unittest.TestCase):
    def test_receipt(self):
        for file in ('result.json','grid_result.json'):
            r=json.loads((HERE/file).read_bytes())
            x=r['receipt']
            self.assertEqual(sha(encode(x)),r['receipt_sha'])
            for p,h in x['sources'].items():
                self.assertEqual(sha((HERE/p).read_bytes()),h)
            self.assertFalse(x['activated'])
            self.assertEqual(x['calls']['weight_artifact_patch'],x['calls']['weight_artifact_restore'])
            self.assertEqual(x['calls']['weight_artifact_restore'],len(x['events']))

    def test_posthoc(self):
        x=json.loads((HERE/'continuous.json').read_bytes())
        for p,h in x['digests'].items():
            self.assertEqual(sha((HERE/p).read_bytes()),h)
        for r in x['cases']:
            self.assertGreaterEqual(r['native'],r['dict_optimum'])
            self.assertGreaterEqual(r['dict_optimum'],r['continuous']['cost'])
            self.assertGreaterEqual(F(r['continuous']['minimum']),1)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    unittest.main()
