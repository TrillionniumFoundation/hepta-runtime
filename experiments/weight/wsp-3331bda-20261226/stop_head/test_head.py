"""Targeted regression and metamorphic checks."""
from fractions import Fraction
from itertools import product
from os import environ
from random import Random
from pathlib import Path
import unittest

from stop_head import Engine,S,UNIT,ZERO,ROOT,TERMINAL,scale
from envelope import relative,protected
from reference import solve


class TestHead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=Engine(Path(environ.get('STOP_HEAD_DIR',ROOT)))

    def test_rounding(self):
        for unit in (S,UNIT):
            for i in range(-8,9):
                exact=Fraction(2*i+1,2*unit)
                value=i+(i%2)
                self.assertEqual(scale(exact,unit),value)
                self.assertEqual(scale(float(exact),unit),value)

    def test_common_baseline(self):
        x=Fraction(1,2)
        full=Fraction(-101,200)
        a=relative(full,x,x)
        b=relative(full,x,x,0)
        self.assertEqual(a,-b)
        act=lambda v:self.e.decide(S//2,S//2,S//2,(v,0,0),51)['action']
        self.assertEqual((act(a),act(b),act(scale(full,UNIT))),(1,0,0))

    def test_terminal_symmetry(self):
        rng=Random(309)
        for _ in range(200):
            p,c,e=rng.randint(0,S),rng.randint(0,2*S),rng.randint(-S,3*S)
            a=self.e.decide(e,p,c)
            b=self.e.decide(e,S-p,c)
            self.assertEqual(a['scores'][4:],b['scores'][4:][::-1])
            self.assertEqual(a['gap'],b['gap'])
            self.assertEqual(a['worst_gap4'],b['worst_gap4'])
            self.assertEqual(a['action'],9-b['action'] if b['action'] else 0)

    def test_cost_shift(self):
        for p,c,e in product((0,S//2,S),(1,S,2*S-2),(-S+1,0,S,3*S-2)):
            self.assertEqual(self.e.decide(e,p,c),self.e.decide(e+1,p,c+1))

    def test_pair_tie(self):
        for q,expected in (((2,1,0),True),((1,2,0),False)):
            d=self.e.decide(0,S//2,0,q,63)
            self.assertEqual(d['worst_gap4'],0)
            self.assertEqual(d['robust'],expected)

    def test_midpoint(self):
        p=Fraction(1,2)+Fraction(1,4*S)
        self.assertGreater(2*p-1,0)
        d=self.e.decide(2*S,scale(p),0)
        self.assertEqual((d['action'],d['gap'],d['robust']),(0,0,False))

    def test_separate_raw_errors(self):
        for q in product((-4,0,1,4),repeat=3):
            d=self.e.decide(0,S//2,0,q,63)
            self.assertEqual(protected(d,63,[Fraction(1,2)]*3),d['robust'])
            if protected(d,63,[1]*3):
                for dx in product((-1,1),repeat=3):
                    other=tuple(v+w for v,w in zip(q,dx))
                    self.assertEqual(self.e.decide(0,S//2,0,other,63)['action'],d['action'])

    def test_hinge_knots(self):
        for e,p,mask in product((0,S,2*S),(0,S//2,S),range(49,64,2)):
            args=(e,p,S,ZERO,mask)
            self.assertEqual(self.e.decide(*args),solve(*args))

    def test_malformed(self):
        for bad in (1,17,48,0,64):
            with self.assertRaises(ValueError):
                self.e.decide(S,0,0,ZERO,bad)
        with self.assertRaises(ValueError):
            self.e.batch(0,[(0,0),(S+1,0)])
        self.assertEqual(self.e.decide(0,0,0),self.e.decide(0,0,0,ZERO,TERMINAL))


if __name__=='__main__':
    unittest.main()
