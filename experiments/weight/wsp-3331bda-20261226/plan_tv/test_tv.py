"""Regression and adversarial tests. No simulator, checkpoints or compiler required."""
from pathlib import Path
import sys,json,unittest,random
from fractions import Fraction as F
from core import P,R,S,HERE,sha,require,pack,check,native,encode
from emit import generate
from bound import issue,validate
from bench import dual,run,sample,guards,synthetic
sys.path.insert(0,str(HERE.parent/'wb_native'))
from interpreter import parse


def backend():
    if (HERE/'tv.so').exists():
        return native(HERE,json.loads((HERE/'hia.json').read_bytes())['image'])
    return parse(generate())


def fixed(a,b):
    # Exhaust all allowable two-atom distributions on a percent grid. Each
    # expectation is affine in the first mass, so both exact extrema are seen.
    ans=[]
    for radius in (0,1,5):
        worst=None
        for k in set(r for r,n,p in a+b):
            sides=[]
            for direction,rows in ((-1,a),(1,b)):
                hits=rows[0][2]//(P//100)
                u,v=[direction*(r-n*(R//100)-5*max(k-r,0)) for r,n,m in rows]
                sides.append(min((i*u+(100-i)*v)*(P//100)
                                 for i in range(max(0,hits-radius),min(100,hits+radius)+1)))
            val=sum(sides)
            worst=val if worst is None else min(worst,val)
        ans.append(worst)
    return ans


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ops=backend()

    def test_public_panel(self):
        self.assertEqual(generate(),(HERE/'transport.hia').read_bytes())
        published=json.loads((HERE/'hia.json').read_bytes())
        for k,h in published['sources'].items():
            self.assertEqual(sha((HERE/k).read_bytes()),h)
        probe=run(self.ops,sample())
        for key in ('items','outputs','counts'):
            self.assertEqual(probe[key],published['public'][key])
        self.assertEqual(guards(self.ops),published['faults'])

    def test_grid(self):
        randomizer=random.Random(536187)
        for _ in range(100):
            def make():
                q=randomizer.randrange(101)*(P//100)
                return [[randomizer.randint(-2*R,2*R),randomizer.randint(1,7),m] for m in (q,P-q)]
            a,b=make(),make()
            self.assertEqual(check(self.ops,a,b,1)['gain'],fixed(a,b))

    def test_error(self):
        rng=random.Random(778123)
        for n in range(1,55):
            for _ in range(7):
                vals=[rng.randint(1,10**20) for k in range(n)]
                d=[((F(j,54),1+j%7),F(x,sum(vals))) for j,x in enumerate(vals)]
                q=encode(d)
                err=sum(abs(F(y[2],P)-m) for (_,m),y in zip(d,q))/2
                self.assertLessEqual(err,F(n,4*P))
                self.assertTrue(all(abs(F(y[0],R)-r)<=F(1,2*R) for ((r,j),m),y in zip(d,q)))

    def test_zero_mass_support(self):
        epsilon=F(1,10**15)
        old=[((F(0),1),F(1))]
        new=[((F(-2),1),epsilon),((F(1,100),1),1-epsilon)]
        seal,data=issue('b'*64,old,new,1)
        actual=validate(self.ops,seal,data)
        self.assertEqual(actual['mask'],1)
        self.assertEqual(actual['gain'][1],-33030000000000000)
        field=json.loads(data)
        self.assertEqual(field[3][0][2],0)
        field[3]=field[3][1:]
        # Without a separate commitment, a different model support can masquerade
        # as the same normalized integer payload and silently change the decision.
        self.assertEqual(check(self.ops,field[2],field[3],1)['mask'],7)
        with self.assertRaisesRegex(ValueError,'HIA rejected'):
            validate(self.ops,seal,pack(field))

    def test_uncertainty(self):
        old=[((F(0),1),F(1))]
        new=[((F(1,10**10),1),F(1))]
        seal,data=issue('b'*64,old,new,1)
        result=validate(self.ops,seal,data)
        self.assertEqual(result['mask'],56)
        self.assertEqual(result['gain'],[0]*3)
        for lo,hi in result['bounds']:
            self.assertLess(lo,0)
            self.assertGreater(F(hi,S),F(1,10**10))

    def test_corruption(self):
        old=[((F(-1),2),F(2,3)),((F(1),1),F(1,3))]
        new=[((F(1,4),1),F(1))]
        seal,data=issue('0'*64,old,new,1)
        for i in range(5):
            field=json.loads(data)
            if i==0:field[0]='1'*64
            elif i==1:field[1]=0
            elif i==2:field[2].reverse()
            elif i==3:field[2][0][0]+=1
            else:field[2][0][2]-=1
            with self.assertRaises(ValueError):
                validate(self.ops,seal,pack(field))
        for bad in [[],new*2,[((F(0),1),F(99,100))],[((F(0),1),F(0)),*new],
                    [((F(0),1),1.0)],[((F(-3),1),F(1))],[((F(0),True),F(1))]]:
            with self.assertRaises(ValueError):
                encode(bad)

    def test_extremes(self):
        lo=[[-2*R,7,P]]
        hi=[[2*R,1,P]]
        for x,y in [(lo,hi),(hi,lo),(lo,lo),(hi,hi)]:
            ans=check(self.ops,x,y,1)
            self.assertEqual(ans,dual(x,y,1))
            for a,b in ans['bounds']:
                self.assertTrue(-(1<<63)<a<b<(1<<63))
        self.assertEqual(check(self.ops,hi,lo,1)['gain'][0],-24*S-6*S//100)

    def test_complete_hashes(self):
        file=HERE/'full.json'
        if not file.exists():
            self.skipTest('full replay pending')
        result=json.loads(file.read_bytes())
        self.assertEqual(result['hia'],sha((HERE/'hia.json').read_bytes()))
        for k,pin in result['sources'].items():
            self.assertEqual(sha((HERE/k).read_bytes()),pin)
        self.assertEqual(result['totals']['prefixes'],7138)
        self.assertTrue(all(v['false_positive']==0 for v in result['arms'].values()))


if __name__=='__main__':
    unittest.main()
