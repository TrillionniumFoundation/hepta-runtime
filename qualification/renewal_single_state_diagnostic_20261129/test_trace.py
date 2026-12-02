"""Original APIs and public one-row trace controls; zero real checkpoint work."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OLD = HERE.parent / "renewal_native_parity_20261129"
sys.path[:0] = [str(HERE), str(HERE/"reference"), str(OLD/"reference")]
import numpy as np
import run as diagnostic
import own_context
import value_graph


def fixture():
    protocol = json.loads((HERE/"PROTOCOL.json").read_text())
    for path, sha in protocol["source_sha256"].items():
        if hashlib.sha256((REPO/path).read_bytes()).hexdigest() != sha:
            raise ValueError("frozen source control")
    pins = {key: dict(pin, path=str(HERE/"reference"/pin["path"]))
            for key,pin in protocol["semantic_sources"].items()}
    ctx = own_context.load(pins)
    base = dict(schema="joint-policy-v1", family="renewal", fit=11,
        public_dimensions=43, head_dimensions=[85,48,4], n_grid=31,
        coordinates=list(np.linspace(-1.,1.,33)[1:-1])+[-1.,1.],
        confusion=[[.75,.25],[.25,.75]],
        network=dict(w1=np.zeros((48,85)).tolist(), b1=np.zeros(48).tolist(),
                     w2=np.zeros((4,48)).tolist(), b2=np.zeros(4).tolist()),
        core=dict(tables=[dict(dt=1.,drive=0,matrix=np.eye(33).tolist())]))
    public=dict(schema="joint-current-at-due-fixed-deadline-v1",id="public-one-state-control",
        deadline=6,target_tick=6,initial_budget=3,duration=[1.]*6,drive=[0]*6,
        reliability=[1.]*6,read_price=[0.]*6,read_delay=[1]*6,latency_price=0.,
        repair_price=0.,failure_probability=0.,prior_distance=.375,
        packets=["unused"]*6,packet_sha256=["0"*64]*6)
    return ctx,base,public


class TraceControls(unittest.TestCase):
    def test_original_semantic_and_hidden_apis_are_real_one_state_calls(self):
        ctx,base,public=fixture()
        state=ctx.initial(public)
        before=dict(value_graph.WORK)
        X,counts=value_graph.semantic_inputs(ctx,public,ctx.NumpyPolicy(base),[state],lambda:None)
        identity=np.tanh
        H,z=diagnostic.capture_hidden(np,value_graph,base,X)
        self.assertEqual(X.shape,(1,85))
        self.assertEqual(X[0,42],.375)
        self.assertEqual(counts["complete_feature_rows"],1)
        self.assertEqual(z.tobytes(),np.zeros((1,48),dtype="<f8").tobytes())
        self.assertEqual(H.tobytes(),np.r_[np.zeros(48),1.].reshape(1,49).tobytes())
        self.assertIs(np.tanh,identity)
        self.assertIsNone(sys.getprofile())
        delta={key:value_graph.WORK[key]-before[key] for key in before}
        self.assertEqual(delta["hidden_forward_calls"],1)
        self.assertEqual(delta["semantic_physical_calls"],1)
        self.assertEqual(delta["own_graphs"],0)
        self.assertEqual(delta["readout_forward_calls"],0)
        self.assertGreater(ctx.arithmetic_audit["count"],0)
        print("ONE_STATE_PYTHON_CONTROL "+json.dumps(dict(work=delta,real_checkpoint_rows=0)))

    def test_real_pre_tanh_capture_has_independent_known_pairwise85_word(self):
        _,base,_=fixture()
        base["network"]["w1"][0]=[1.]+[2.**-54]*84
        before=dict(value_graph.WORK)
        _,z=diagnostic.capture_hidden(np,value_graph,base,np.ones((1,85)))
        self.assertEqual(float(z[0,0]).hex(),float(1.+17.*2.**-52).hex())
        self.assertIsNone(sys.getprofile())
        print("ONE_STATE_PYTHON_CONTROL "+json.dumps(dict(work={
            key:value_graph.WORK[key]-before[key] for key in before},real_checkpoint_rows=0)))

    def test_profile_restored_after_original_rejection_and_existing_hook_refused(self):
        _,base,_=fixture()
        before=dict(value_graph.WORK)
        with self.assertRaises(ValueError):
            diagnostic.capture_hidden(np,value_graph,base,np.full((1,85),float("nan")))
        self.assertIsNone(sys.getprofile())
        hook=lambda *args:None
        sys.setprofile(hook)
        try:
            with self.assertRaises(ValueError):
                diagnostic.capture_hidden(np,value_graph,base,np.ones((1,85)))
            self.assertIs(sys.getprofile(),hook)
        finally:
            sys.setprofile(None)
        self.assertEqual(before,value_graph.WORK)


if __name__=="__main__":
    if np.__version__!="2.3.5":raise ValueError("fixed original API NumPy")
    unittest.main()
