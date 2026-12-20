"""Artificial boundary tests; no original data, Torch, real fit or encoder."""
from pathlib import Path
from fractions import Fraction
import hashlib
import os
import struct
import tempfile
import unittest
from unittest.mock import patch
from capture_contract import read_stable,read_pin,unique_json
from protection_guards import protected_row_guard
import candidate_plan


class OwnerContractTests(unittest.TestCase):
    def test_bounded_stable_read_and_pin(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a';p.write_bytes(b'abc')
            self.assertEqual(read_pin(p,hashlib.sha256(b'abc').hexdigest()),b'abc')
            with self.assertRaises(ValueError):read_stable(p,2)
            with self.assertRaises(ValueError):read_pin(p,'0'*64)

    def test_symlink_and_hardlink_inputs_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'a';p.write_bytes(b'abc')
            s=Path(d)/'s';s.symlink_to(p)
            with self.assertRaises(OSError):read_stable(s)
            h=Path(d)/'h';os.link(p,h)
            with self.assertRaises(ValueError):read_stable(p)

    def test_duplicate_json_key_rejected(self):
        with self.assertRaises(ValueError):unique_json(b'{"a":1,"a":2}')

    def test_unchanged_ACT_signal_does_not_label_changed_answer(self):
        before=struct.pack('<7f',3,2,0,0,0,0,0);after=struct.pack('<7f',2,3,0,0,0,0,0)
        a=struct.pack('<2f',4,-4);decision={'recommendations':['RESEARCH_ONLY_ACT_CANDIDATE']}
        guard=protected_row_guard(before,after,a,a,decision,decision)
        self.assertTrue(guard['original_v2_research_recommendation_equal'])
        self.assertFalse(guard['same_noop_PRICE_answer'])
        self.assertFalse(guard['fixed_answer_label_transfer_condition_met'])
        self.assertFalse(guard['edited_answer_correctness_or_trading_cost_computed'])
        self.assertFalse(guard['protected_pass'])

    def test_resource_failure_propagates_from_constructor(self):
        import numpy as np
        H=np.zeros((32,7,768));C=np.zeros((40,7,768));p=np.zeros(768)
        with patch.object(candidate_plan,'affine_ball',side_effect=MemoryError('synthetic')):
            with self.assertRaises(MemoryError):
                candidate_plan.construct(H,[0]*32,C,p,p,{'construction_radius_squared':Fraction(1)},release=True)

    def test_failed_trajectory_completed_steps_retained(self):
        import numpy as np
        H=np.zeros((32,7,768));C=np.zeros((40,7,768));p=np.zeros(768)
        section={'parent':p,'center':p,'Z':np.zeros((768,1)),
                 'rank':0,'rank_cutoff':0.,'affine_residual':0.}
        def direct(problem,*,release,accounting):
            accounting.update(gradient_steps=0,dual_bracket_steps=0,dual_bisection_steps=2)
            return np.zeros(1),accounting
        def failed(problem,objective,*,release,accounting):
            accounting.update(gradient_steps=7,gradient_steps_started=8)
            raise ValueError('ARTIFICIAL_NUMERICAL_FAILURE_AFTER_SEVEN_STEPS')
        with patch.object(candidate_plan,'affine_ball',return_value=section),\
             patch.object(candidate_plan,'ridge_problem',return_value={}),\
             patch.object(candidate_plan,'direct_constrained_ridge',side_effect=direct),\
             patch.object(candidate_plan,'projected_gradient_checkpoints',side_effect=failed):
            out=candidate_plan.construct(H,[0]*32,C,p,p,{'construction_radius_squared':Fraction(1)},release=True)
        self.assertEqual(out['accounting']['completed_gradient_steps'],14)
        self.assertEqual(out['accounting']['gradient_steps_started'],16)
        self.assertEqual(out['accounting']['scalar_dual_steps_completed'],4)
        self.assertEqual(len(out['records']),24)
        self.assertEqual(sum(x['status']=='CONSTRUCTION_FAILED' for x in out['records']),20)


if __name__=='__main__':unittest.main()
