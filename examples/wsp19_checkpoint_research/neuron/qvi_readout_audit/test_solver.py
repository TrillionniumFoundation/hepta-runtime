"""Algebra/support checks on synthetic matrices only; no dataset scoring."""
from pathlib import Path
import json
import unittest
import numpy as np
from qvi_solver import encode_candidate,solve_parent

class SyntheticFormat:
    @staticmethod
    def encode(params):
        return b'0'*806+params['readout'].astype('<f8').tobytes()+params['offset'].astype('<f8').tobytes()
    @staticmethod
    def decode(data):
        values=np.frombuffer(data[806:],dtype='<f8')
        return {'readout':values[:80].reshape(8,10).copy(),'offset':values[80:].copy()}

class SolverChecks(unittest.TestCase):
    def test_strict_physical_support_and_projected_optima(self):
        protocol=json.loads((Path(__file__).parent/'PROTOCOL_FROZEN.json').read_bytes())
        rng=np.random.default_rng(37)
        f=rng.normal(size=(80,8))+np.arange(8)[None,:]*.2
        labels=np.arange(80)%10
        params={'readout':rng.normal(size=(8,10)),'offset':rng.normal(size=10)}
        parent={'params':params,'bytes':SyntheticFormat.encode(params)}
        fit=solve_parent(f,labels,params,protocol)
        self.assertTrue(fit['metadata']['gradient']['converged'])
        self.assertLess(np.linalg.norm(fit['delta_gd']-fit['delta_direct']),1e-9)
        full=fit['metadata']['objectives']['full_direct']
        for arm,delta in fit['deltas'].items():
            encoded,decoded,meta=encode_candidate(parent,delta,fit,arm,SyntheticFormat,protocol)
            self.assertEqual(encoded[:806],parent['bytes'][:806])
            self.assertLessEqual(full,fit['metadata']['objectives'][arm]+1e-12)
            dw=delta[:8]/fit['scale'][:,None]
            if arm=='bias_only_direct':self.assertEqual(encoded[806:1446],parent['bytes'][806:1446])
            if arm=='physical_weights_only_direct':
                self.assertEqual(encoded[1446:],parent['bytes'][1446:])
                self.assertLess(np.linalg.norm(delta[8]-fit['mu']@dw),1e-12)
            else:np.testing.assert_array_equal(decoded['offset'],params['offset']+(delta[8]-fit['mu']@dw))
        encoded,_,_=encode_candidate(parent,np.zeros((9,10)),fit,'full_direct',SyntheticFormat,protocol)
        self.assertEqual(encoded,parent['bytes'])

if __name__=='__main__':unittest.main()
