import copy
from fractions import Fraction as F
import json
import math
import random
import struct
from pathlib import Path
import unittest

import guard as g
import probe
import emit_guard
import study

HERE=Path(__file__).resolve().parent

def get(name):
    return json.loads((HERE/(name+'.json')).read_bytes())

class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ops=probe.local()
        cls.records=dict(study.examples())['symmetric']
        cls.plan=study.adapter.adapt(study.memory.interpreter(),cls.records)
        cls.gate=g.Gate(cls.ops,cls.plan)
        cls.oracle=g.Gate(cls.ops,cls.plan,cls.records)

    def test_sources(self):
        source=(HERE/'guard.hia').read_bytes()
        self.assertEqual(source,emit_guard.generate())
        self.assertEqual(g.sha256(source).hexdigest(),g.HIA_SHA)
        self.assertEqual(g.HIA_SHA,get('native')['compiler']['source'])
        self.assertEqual(probe.validate(self.ops),get('native')['probe'])

    def test_endpoints_and_overflow(self):
        self.assertLess(g.MAX_RADIUS*(4096+g.TRAIN)+66*g.ROOT2,g.MAX_EPS)
        self.assertLess(6*g.UNIT1+g.MAX_EPS,7*g.UNIT1)
        self.assertLess(7*g.UNIT1+33*g.UNIT1,1<<63)
        self.assertLess(g.UNIT0+7*g.K*g.Q,1<<63)
        self.assertGreater(g.TRAIN**2,7*(20*g.Q//g.D)**2)
        self.assertGreater(g.ROOT2**2,7*g.Q*g.Q)
        self.assertEqual(self.ops.edge(g.G-1,g.Q//512,1),g.Q)
        self.assertEqual(self.ops.edge(1,g.Q//512,-1),0)
        self.assertEqual(self.ops.edge(0,1,1),g.BAD)
        self.assertEqual(self.ops.center(*[0]*14,1<<60,1),g.BAD)

    def test_normalization(self):
        for value in (math.ulp(0.),1.,float.fromhex('0x1.fffffffffffffp1023')):
            a=[0.,-0.,0.,value,value,value,value]
            x=g.ratios(a)
            self.assertEqual(x,g.ratios(struct.pack('<7d',*a)))
            self.assertEqual(g.encode(*x,g.D)[0],[0,0,0]+[g.D//4]*4)
        raw=g.ratios([1]*7)
        n,d=g.encode(*raw,g.D)
        self.assertEqual(n[:g.D%7],[g.D//7+1]*(g.D%7))
        self.assertEqual(sum(d),0)

    def test_strict_certification(self):
        for j in g.I:
            a=[0]*7
            b=[g.UNIT0-1]*7
            a[j]=b[j]=g.UNIT0
            self.assertEqual(self.ops.winner(*a,*b,g.UNIT0),j)
            a[j]-=1
            self.assertEqual(self.ops.winner(*a,*b,g.UNIT0),-1)
        row=[1,1]+[0]*5
        self.assertEqual(self.gate.fast(row),-1)
        self.assertEqual(self.gate.decide(row)['label'],-1)
        self.assertEqual(self.oracle.decide(row),dict(label=0,stage='exact',strict=False))
        self.assertRaises(ValueError,self.gate.exact,row)

    def test_ulp_witness(self):
        row=struct.pack('<7f',1.-2.**-24,1.,0.,0.,0.,0.,0.)
        self.assertEqual(study.naive(self.plan,row),0)
        self.assertEqual(self.gate.fast(row),-1)
        self.assertEqual(self.gate.decide(row),dict(label=1,stage='moment',strict=True))
        scores=self.oracle.exact(row)
        self.assertGreater(scores[1],scores[0])
        tiny=[math.nextafter(1.,0.),1.]+[0.]*5
        self.assertEqual(self.gate.decide(tiny)['label'],-1)
        self.assertEqual(self.oracle.decide(tiny),dict(label=1,stage='exact',strict=True))

    def test_record_and_plan_integrity(self):
        bad=self.records.copy()
        bad[-1]=(bad[-1][0],0)
        self.assertRaises(ValueError,g.Gate,self.ops,self.plan,bad)
        self.assertRaises(ValueError,g.Gate,self.ops,self.plan,bad[:-1])
        for field in ('bound','q','d','M','s','count','px','input_extra','limit','err'):
            p=copy.deepcopy(self.plan)
            if field in ('bound','q','d','M'):
                p[field][0][0]+=1
            elif isinstance(p[field],list):
                p[field][0]+=1
            else:
                p[field]+=1
            with self.subTest(field=field),self.assertRaises(ValueError):
                g.Gate(self.ops,p,records=self.records)

    def test_rejected_inputs(self):
        for wrong in ([0]*7,[1]*8,[1]*6,[True]+[1]*6,[float('inf')]*7,
                      [float('nan')]*7,[-1]+[1]*6,b'\0'*27,b'\0'*56):
            self.assertRaises(ValueError,self.gate.fast,wrong)

    def test_non_grid_support(self):
        src=study.memory.interpreter()
        r=dict(study.examples())['fp32_smooth']
        p=study.adapter.adapt(src,r)
        self.assertEqual(p['input_extra'],648)
        gate=g.Gate(self.ops,p,r)
        self.assertEqual(gate.truth,study.truth(r))
        for key,row in study.cases(gate.truth):
            s=gate.exact(row)
            for j,lo,hi,den in gate.intervals(row):
                self.assertTrue(all(F(lo[k],den)<=s[k]<=F(hi[k],den) for k in g.I))
                if j!=-1:
                    self.assertEqual(j,max(g.I,key=s.__getitem__))
                    self.assertEqual(s.count(s[j]),1)

    def test_c_header(self):
        rec=get('ctest')['checks']
        self.assertEqual(rec['code'],g.sha256((HERE/'ctest.py').read_bytes()).hexdigest())
        self.assertEqual(rec['header'],g.sha256((HERE/'guard.h').read_bytes()).hexdigest())
        self.assertEqual(rec['normalizations'],2048)
        self.assertEqual(rec['cross_checked'],2578)
        self.assertEqual(rec['abstained'],750)
        if (HERE/'ctest-native.json').exists():
            self.assertEqual(rec,get('ctest-native')['checks'])

    def test_native_report(self):
        native=get('study-native')
        self.assertEqual(native.pop('compiler'),get('native')['compiler'])
        self.assertEqual(native,get('report'))
        for filename,pin in native['files'].items():
            self.assertEqual(pin,g.sha256((HERE.parent/filename).read_bytes()).hexdigest())
        r=native['total']
        self.assertEqual(r['rows'],2586)
        self.assertEqual(r['rows'],r['column']+r['moment']+r['reject'])
        self.assertEqual(r['unsafe'],0)
        self.assertEqual(r['naive_strict_miss'],175)
        self.assertEqual(r['corrected_by_second'],6)
        self.assertEqual(r['exact_ties'],174)
        self.assertEqual(sum(v['rows'] for v in native['groups'].values()),r['rows'])

if __name__=='__main__':
    unittest.main()
