from fractions import Fraction as F
import ast
import json
import math
from pathlib import Path
import random
import unittest
import benchmark as b
import emit_refine
import refine as r
import guard
import study

ROOT=Path(__file__).resolve().parent

class Refined(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ops=b.local()
        cls.rows=dict(study.examples())['fp32_imbalanced']
        cls.plan=study.adapter.adapt(study.memory.interpreter(),cls.rows)
        cls.tier=r.Tier3(cls.ops,cls.plan,cls.rows)

    def test_reproduce_source(self):
        code=(ROOT/'refine.hia').read_bytes()
        self.assertEqual(emit_refine.generate(),code)
        self.assertEqual(guard.sha256(code).hexdigest(),r.KERNEL_SHA)
        tree=ast.parse((ROOT/'refine.py').read_text())
        imports={k.name for n in ast.walk(tree) if isinstance(n,ast.Import) for k in n.names}
        modules={n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
        self.assertFalse((imports|modules)&{'oracle','numpy','scipy','fractions'})
        self.assertFalse(any(isinstance(n,ast.Attribute) and n.attr in
                             ('ideal','solve','exact','certify') for n in ast.walk(tree)))

    def test_exact_training_equations(self):
        a,c,sx,count,grid=r.moments(self.plan,self.rows)
        rows=[]
        for x,y in self.rows:
            n,d=guard.ratios(x)
            gridx=guard.encode(n,d,r.P)[0]
            rows.append(([F(v*guard.D,r.P) for v in gridx],y))
        aa,cc,m,d,_,_,_,mu=study.oracle.exact(rows)
        self.assertTrue(grid)
        self.assertEqual([[v*r.R for v in row] for row in aa],a)
        self.assertEqual([[v*r.R for v in row] for row in cc],c)
        self.assertEqual([v*r.L for v in mu],sx)
        z,radius,initial=r.refine(a,c,self.plan['M'])
        self.assertLess(max(radius),max(initial))
        for j in r.I:
            self.assertLessEqual(sum((z[i][j]-m[i][j]*r.P)**2 for i in r.I),radius[j]**2)

    def test_interval(self):
        t=study.truth(self.rows)
        self.assertTrue(all(self.tier.lo[i][j]<=t[i][j]*r.D<=self.tier.hi[i][j]
                            for i in r.I for j in r.I))
        for row in ([.1]*7,[.25,.1,0,.02,.005,1,0], [2.**-1074,0,0,0,0,0,1]):
            x,d=guard.ratios(row)
            v=[sum(x[i]*t[i][j] for i in r.I)/d for j in r.I]
            k,l,h,q=self.tier.intervals(row)
            self.assertEqual(k,self.tier.fast(row))
            self.assertTrue(all(l[j]<=v[j]*q<=h[j] for j in r.I))
            self.assertEqual(k,max(r.I,key=v.__getitem__))

    def test_digit_products(self):
        rng=random.Random(91302)
        for z in range(30):
            n=guard.encode([1]*7,7,r.D)[0] if not z else [0]*6+[r.D]
            if z>2:
                row=[rng.getrandbits(175) for _ in r.I]
                n=guard.encode(row,sum(row),r.D)[0]
            col=[rng.randrange(r.D+1) for _ in r.I] if z>1 else [r.D]*7
            a,c=r.dot(self.ops,r.digits(n),r.digits(col))
            self.assertEqual(a*r.U+c,sum(x*y for x,y in zip(n,col))//r.D)
        self.assertEqual(self.ops.dot(21*r.B*r.B,*[r.B]*14),28*r.B*r.B)
        self.assertLess(28*r.B*r.B+29*r.B,1<<61)
        self.assertEqual(self.ops.dot(0,*[r.B+1]*14),r.BAD)
        self.assertEqual(self.ops.pack(r.B,1),r.BAD)
        self.assertEqual(self.ops.pack(r.B,0),r.U)

    def test_strict_cross_word(self):
        for shift in range(8):
            for base in (0,r.U-1,r.U,r.U*7-5,r.D-17):
                for gap in range(17):
                    a,b0=divmod(base+gap,r.U)
                    c,d=divmod(base,r.U)
                    accepted=gap>2*shift+1
                    self.assertEqual(self.ops.prove(4,a,b0,c,d,shift),4 if accepted else -1)
        self.assertEqual(self.ops.best(*([0,15]*7)),0)
        self.assertEqual(self.ops.best(*([0,r.U-1]*6+[1,0])),6)
        self.assertEqual(self.ops.best(*([r.U,0]*6+[1,0])),0)
        self.assertEqual(self.ops.best(*([1,r.U]*7)),r.BAD)

    def test_refusal(self):
        rows=dict(study.examples())['symmetric']
        plan=study.adapter.adapt(study.memory.interpreter(),rows)
        x=r.Tier3(self.ops,plan,rows)
        self.assertEqual(x.fast([1,1]+[0]*5),-1)
        self.assertEqual(x.fast([math.nextafter(1.,0.),1.]+[0]*5),1)
        self.assertEqual(x.fast([0.,2.**-1074,1.]+[0]*4),-1)
        self.assertEqual(x.fast([1,F(1)+F(1,2**108)]+[0]*5),1)
        self.assertEqual(x.fast([1,F(1)+F(1,2**109)]+[0]*5),-1)
        self.assertRaises(ValueError,r.Tier3,self.ops,self.plan,rows)
        self.assertRaises(ValueError,r.Tier3,self.ops,self.plan,self.rows[:-1])
        self.assertRaises(ValueError,r.Tier3,self.ops,dict(self.plan,M=[[4*guard.Q]*7]*7),self.rows)
        self.assertRaises(ValueError,x.fast,[1,float('nan')]+[0]*5)
        self.assertRaises(ValueError,x.fast,[0]*7)

    def test_reports(self):
        report=json.loads((ROOT/'report.json').read_text())
        for name,digest in report['inputs'].items():
            self.assertEqual(guard.sha256((ROOT.parent/name).read_bytes()).hexdigest(),digest)
        total=report['total']
        self.assertEqual(total['rows'],2586)
        self.assertEqual(total['prior_rejected'],642)
        self.assertEqual(total['wrong'],0)
        self.assertEqual(total['newly_proved']+total['unresolved'],642)
        self.assertEqual(total['strict_unresolved'],0)
        self.assertEqual(total['unresolved'],174)
        for v in report['boundary']['dyadic'].values():
            self.assertEqual(v,dict(accepted=108,largest=108,contiguous=True))
        if (ROOT/'native.json').exists():
            native=json.loads((ROOT/'native.json').read_text())
            self.assertEqual(native.pop('compiler')['source'],r.KERNEL_SHA)
            for v in (native,report):
                v.pop('median_cpu_us')
            self.assertEqual(native,report)

if __name__=='__main__':
    unittest.main()
