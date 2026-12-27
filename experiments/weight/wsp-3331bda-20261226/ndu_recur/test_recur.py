"""Run against --lib via NDU_RECUR_DIR. Only synthetic numerical inputs."""
from random import Random
from fractions import Fraction
from os import environ
from pathlib import Path
from struct import pack_into
import unittest
from recur import Engine,Q,H,LOW,HIGH,ROOT,OH,HEAD,Refused,_read,_encode
from reference import values


class TestRecur(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder=Path(environ.get('NDU_RECUR_DIR',ROOT))
        cls.engine=Engine(cls.folder)

    def test_ties(self):
        a=[-7,-5,-3,-1,1,3,5,7]
        self.assertEqual(self.engine.products((j,H) for j in a),[-4,-2,-2,0,0,2,2,4])
        self.assertEqual(self.engine.products((j,-H) for j in a),[4,2,2,0,0,-2,-2,-4])
        self.assertEqual(self.engine.mul(LOW,Q),LOW)
        with self.assertRaises(OverflowError):
            self.engine.mul(LOW,-Q)
        self.assertEqual(self.engine.products([(LOW,-Q),(HIGH,Q),(LOW,0)]),[None,HIGH,0])

    def test_wide(self):
        a=([(LOW,Q)],LOW,LOW,HIGH)
        b=([(HIGH,Q)],HIGH,LOW,HIGH)
        left,right=self.engine.compare(a,b),self.engine.compare(b,a)
        self.assertEqual(left['before']['adjustments'],[2**63])
        self.assertEqual(left['after']['adjustments'],[-HIGH])
        self.assertEqual(left['delta'],2**64-1)
        self.assertEqual(right['delta'],-(2**64-1))

    def test_interaction(self):
        a=([(0,0)],Q,-4*Q,4*Q)
        b=([(0,Q)],2*Q,-4*Q,4*Q)
        prior=self.engine.explain(a,b)
        post=self.engine.explain(a,b,'after')
        self.assertEqual((prior['discount'],prior['terminal']),(2*Q,0))
        self.assertEqual((post['discount'],post['terminal']),(Q,Q))
        self.assertEqual(sum(prior.values()),sum(post.values()))
        self.assertEqual(sum(post.values()),2*Q)
        self.assertFalse(self.engine.compare(a,b)['same_discounts'])

    def test_projection(self):
        a=([(0,Q),(Q,Q)],H,0,Q)
        b=([(0,Q),(Q,Q)],Q,0,Q)
        prior=self.engine.explain(a,b)
        self.assertEqual((prior['terminal'],prior['projection']),(H,-H))
        self.assertEqual(sum(prior.values()),0)
        self.assertEqual(self.engine.compare(a,b)['value_deltas'],[0,0,H])
        self.assertEqual(self.engine.evaluate([(Q,Q)],0,0,Q)['projection_count'],0)

    def test_rounding(self):
        a=([(0,H)],1,-8,8)
        b=([(0,H)],3,-8,8)
        prior=self.engine.explain(a,b)
        self.assertEqual(prior['rounding'],1)
        self.assertEqual(prior['terminal'],1)
        self.assertEqual(sum(prior.values()),2)
        self.assertEqual(self.engine.explain(a,([(0,H)],2,-8,8))['rounding'],Fraction(1,2))

    def test_order(self):
        a=([(0,0),(Q,Q)],0,-Q,Q)
        b=(a[0][::-1],*a[1:])
        c=(a[0][1:],*a[1:])
        z=self.engine.compare(a,b)
        self.assertEqual(z['delta'],Q)
        self.assertTrue(z['same_bounds'] and z['same_horizon'])
        self.assertFalse(z['same_discounts'])
        self.assertIsNone(self.engine.compare(a,c)['value_deltas'])
        with self.assertRaises(ValueError):
            self.engine.explain(a,c)

    def test_exact_tail(self):
        r=Random(333951)
        events=[(r.randint(-Q,Q),r.randint(0,Q)) for _ in range(512)]
        a=(events,7,-Q,Q)
        v=self.engine.evaluate(*a)
        self.assertEqual(v,values(a))
        for k in (1,15,191,511):
            tail=self.engine.evaluate(events[k:],*a[1:])
            head=self.engine.evaluate(events[:k],tail['root'],-Q,Q)
            self.assertEqual(head['values'][:-1]+tail['values'],v['values'])
            self.assertEqual(head['projection_count']+tail['projection_count'],v['projection_count'])

    def test_signs(self):
        r=Random(3199)
        low,high=-3*Q,2*Q
        for _ in range(30):
            events=[(r.randint(low,high),r.randint(0,Q)) for _ in range(32)]
            t=r.randint(low,high)
            left=self.engine.evaluate(events,t,low,high)
            right=self.engine.evaluate([(-x,d) for x,d in events],-t,-high,-low)
            self.assertEqual(left['projection_count'],right['projection_count'])
            for k in ('values','projections','continuations','adjustments','rounding_residuals'):
                self.assertEqual(left[k],[-x for x in right[k]])

    def test_batch(self):
        events=[(-3,H),(0,0)]
        a=(events,3,-4,4)
        b=dict(upper=4,lower=-4,terminal=3,events=events)
        expected=values(a)
        self.assertEqual(self.engine.batch((a,b)),[expected,expected])
        for p,code in (((events,0,0,0),1),(([(5,Q+1)],0,0,4),2),(([],0,-1,1),3)):
            with self.assertRaises(Refused) as ctx:
                self.engine.batch([b,p])
            self.assertEqual(ctx.exception.status,code)

    def test_readback(self):
        a=([(1,H)],3,-5,5)
        data=self.engine._run(_encode(a),HEAD+OH+17,0)
        for p,v in ((0,0),(4,1),(8,4),(16,2),(24,2),(32,1),(40,1)):
            buf=bytearray(data)
            pack_into('<B',buf,HEAD+p,v)
            with self.assertRaises(ValueError):
                _read(buf,HEAD,a)
        with self.assertRaises(ValueError):
            Engine(self.folder,expected_binary='0'*64)


if __name__=='__main__':
    unittest.main()
