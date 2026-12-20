"""Artificial arithmetic/contract checks only. Never opens captured model inputs."""
from fractions import Fraction
import math
import struct
import unittest
import numpy as np
import readout_math as m
from protection_guards import logit_drift,price_argmax_stability
from candidate_plan import ROSTER


class Contracts(unittest.TestCase):
    def test_exact_f32_lattice(self):
        raw=struct.pack('<5I',0,0x80000000,1,0x3f800000,0xbf800000)
        self.assertEqual(m.f32_scaled_integers(raw),[0,0,1,1<<149,-(1<<149)])
        with self.assertRaises(ValueError):m.f32_scaled_integers(struct.pack('<I',0x7f800000))

    def test_upward_sqrt(self):
        for x in [Fraction(0),Fraction(1,4),Fraction(2),Fraction(1,3)]:
            q=m.sqrt_upper(x);self.assertGreaterEqual(q*q,x)
            if q: self.assertLess((q-Fraction(1,1<<128))**2,x)

    def test_complete_norm_domain(self):
        parents={n:struct.pack('<f',1.)*count for n,count in [('scorer.1',768*768),('scorer.3',768),('act_head.2',512)]}
        out=m.exact_budget(parents,parents)
        self.assertEqual(out['nominal_radius_squared'],Fraction(768,40000))
        cropped=dict(parents);cropped['scorer.1']=cropped['scorer.1'][:4]
        with self.assertRaises(ValueError):m.exact_budget(cropped,cropped)
        changed=dict(parents);changed['scorer.1']=struct.pack('<f',17.)+parents['scorer.1'][4:]
        with self.assertRaises(ValueError):m.exact_budget(parents,changed)

    def test_downward_radius(self):
        for x in [Fraction(2),Fraction(1,3),Fraction(0),Fraction(1,40000)]:
            self.assertLessEqual(Fraction.from_float(m.radius_float_down(x))**2,x)

    def test_margin_and_tie_outer_bound(self):
        parent=np.zeros(768,dtype='<f4');parent[0]=-1
        H=np.zeros((1,7,768),dtype='<f4');H[0,1,0]=2
        out=m.ideal_margin_outer_bounds(H.tobytes(),parent.tobytes(),[1],Fraction(1,4))
        self.assertTrue(out[0]['ideal_classification_impossible'])
        H.fill(0)
        self.assertFalse(m.ideal_margin_outer_bounds(H.tobytes(),parent.tobytes(),[0],0)[0]['ideal_classification_impossible'])
        self.assertTrue(m.ideal_margin_outer_bounds(H.tobytes(),parent.tobytes(),[1],0)[0]['ideal_classification_impossible'])

    def test_two_dimensional_trust_region(self):
        p={'section':{'radius':1.},'eigenvalues':np.array([1.,2.]),'eigenvectors':np.eye(2),'gradient':np.array([-4.,0.])}
        u,c=m.direct_constrained_ridge(p,release=True)
        self.assertLessEqual(float(np.linalg.norm(u)),1.)
        np.testing.assert_allclose(u,[1.,0.],atol=1e-14,rtol=0)
        self.assertEqual(c['gradient_steps'],0);self.assertEqual(c['dual_bisection_steps'],128)

    def test_two_dimensional_pgd_checkpoints(self):
        p={'section':{'radius':2.,'start':np.zeros(2),'Z':np.eye(2)},'eigenvalues':np.array([1.,2.]),'Hessian':np.diag([1.,2.]),'gradient':np.array([-1.,0.])}
        points,c=m.projected_gradient_checkpoints(p,'ridge',release=True)
        self.assertEqual(set(points),{1,10,64,1000})
        self.assertEqual(c['gradient_steps'],1000);self.assertEqual(c['gradient_steps_started'],1000)
        np.testing.assert_allclose(points[1000],[1.,0.],atol=1e-14,rtol=0)

    def test_residual_not_word_parity(self):
        b=struct.pack('<7f',1,0,-1,-2,-3,-4,-5)
        c=struct.pack('<7f',1+2**-23,0,-1,-2,-3,-4,-5)
        self.assertTrue(logit_drift(b,c,7)['within_declared_residual'])
        self.assertFalse(logit_drift(b,c,7)['exact_F32_word_equality'])
        self.assertTrue(price_argmax_stability(b,c)['finite_point_stability_certified'])

    def test_tied_argmax_requires_exact_words_or_margin(self):
        b=struct.pack('<7f',*([0]*7));c=struct.pack('<7f',2**-30,0,0,0,0,0,0)
        self.assertTrue(price_argmax_stability(b,c)['argmax_equal'])
        self.assertFalse(price_argmax_stability(b,c)['finite_point_stability_certified'])
        self.assertTrue(price_argmax_stability(b,b)['finite_point_stability_certified'])

    def test_roster_and_default_no_release(self):
        self.assertEqual(len(ROSTER),24);self.assertEqual(len(set(ROSTER)),24)
        with self.assertRaises(RuntimeError):m.direct_constrained_ridge({})
        with self.assertRaises(RuntimeError):m.affine_ball(None,None,None,0)


if __name__=='__main__':unittest.main(verbosity=2)
