"""Real child boundary tests on public analytical arrays; no actual model inputs."""
import hashlib
from pathlib import Path
import tempfile
import time
import unittest
import sys
import numpy as np
from native_adapter import NativeCore

BINARY = Path(sys.argv.pop()).resolve()

class Core:
    @staticmethod
    def charge(work,key,value=1):
        work[key]=work.get(key,0)+value

class NativeAdapterTests(unittest.TestCase):
    def setup_case(self,directory,delta,binary=BINARY):
        directory.mkdir()
        reference=directory/"old.npz"
        np.savez(reference,delta=np.asarray(delta,dtype=float))
        state=dict(work={},cpu_start=time.process_time())
        digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
        core=NativeCore(Core(),binary,digest(binary),directory,state,reference,digest(reference))
        def budget():
            if time.process_time()-state["cpu_start"]>120:
                raise TimeoutError("test whole parent budget")
        return core,state,budget

    def test_actual_success_cost_parity_and_no_second_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            core,state,budget=self.setup_case(Path(tmp)/"one",[1.,2.])
            x,lam,report=core.solve_dual(np.eye(2),np.array([1.,2.]),state["work"],budget)
            self.assertTrue(report["converged"])
            self.assertLess(float(np.max(np.abs(x-[1.,2.]))),1e-12)
            self.assertTrue(state["work"]["native_reference_comparison"]["pass_frozen_tolerance"])
            self.assertGreater(state["native_child_cpu_seconds"],0)
            self.assertEqual(state["work"]["native_process"]["returncode"],0)
            prior=state["native_child_cpu_seconds"]
            with self.assertRaisesRegex(RuntimeError,"one native solve"):
                core.solve_dual(np.eye(2),np.ones(2),state["work"],budget)
            self.assertEqual(prior,state["native_child_cpu_seconds"])

    def test_numerical_reference_mismatch_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            core,state,budget=self.setup_case(Path(tmp)/"one",[0.,0.])
            with self.assertRaisesRegex(ArithmeticError,"parity gate"):
                core.solve_dual(np.eye(2),np.array([1.,2.]),state["work"],budget)
            self.assertFalse(state["work"]["native_reference_comparison"]["pass_frozen_tolerance"])
            self.assertGreater(state["native_child_cpu_seconds"],0)

    def test_actual_worker_refusal_preserves_native_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            core,state,budget=self.setup_case(Path(tmp)/"one",[0.])
            with self.assertRaisesRegex(ArithmeticError,"worker abstained"):
                core.solve_dual(np.array([[1.],[-1.]]),np.ones(2),state["work"],budget)
            self.assertEqual(state["work"]["native_complete_ledger"]["status"],"ABSTAIN")
            self.assertEqual(state["work"]["native_process"]["returncode"],1)

    def test_spawn_failure_is_charged_and_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary=Path(tmp)/"not-executable"
            binary.write_bytes(b"not an executable")
            binary.chmod(0o400)
            core,state,budget=self.setup_case(Path(tmp)/"one",[1.],binary)
            with self.assertRaises(OSError):
                core.solve_dual(np.array([[1.]]),np.ones(1),state["work"],budget)
            self.assertEqual(state["work"]["native_child_attempts"],1)
            self.assertFalse(state["work"]["native_process"]["completed"])
            self.assertEqual(state["work"]["native_process"]["retries"],0)

    def test_truncated_child_json_is_retained_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary=Path(tmp)/"malformed-output"
            binary.write_bytes(b'#!/bin/sh\nprintf \'{\' > "$3"\n')
            binary.chmod(0o500)
            core,state,budget=self.setup_case(Path(tmp)/"one",[1.],binary)
            with self.assertRaises(ValueError):
                core.solve_dual(np.array([[1.]]),np.ones(1),state["work"],budget)
            self.assertEqual(state["work"]["native_process"]["returncode"],0)
            self.assertIn("native_output_sha256",state["work"])

if __name__=="__main__":
    unittest.main()
