"""Finite offline interface qualification, with original metadata held read-only."""
from pathlib import Path
from types import SimpleNamespace
import ast
import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "qualification_closure"))
import stage_failure_evidence as evidence
import stage_continuation as continuation
import stage_phase_receipts as phases
import colab_private_protocol as private
import hepta_colab as adapter

INPUT = ROOT / "qualification_inputs"
JOB_PATH = INPUT / "ORIGINAL_JOB_DECODED.json"
PHASE_PATH = INPUT / "ORIGINAL_STAGE_RECEIPTS.jsonl"
JOB = json.loads(JOB_PATH.read_bytes())
PHASE = PHASE_PATH.read_bytes()
ORIGINAL_ADAPTER = Path("/workspace/scratch/601614ff46a5/hia_rank4_modular_diagnosis_v71/sources/scientific_adapter__hepta_colab.py")
ORIGINAL_RUNNER = ORIGINAL_ADAPTER.with_name("scientific_runner__remote_runner.py")
ORIGINAL_PROTOCOL = ORIGINAL_ADAPTER.with_name("private_protocol__colab_private_protocol.py")
PROTOCOL = json.loads((ROOT / "QUALIFICATION_PROTOCOL.json").read_bytes())
BEFORE = {str(p): evidence.digest(p.read_bytes()) for p in (JOB_PATH, PHASE_PATH,
          ORIGINAL_ADAPTER, ORIGINAL_RUNNER, ORIGINAL_PROTOCOL)}


def fixture_payload():
    profile = adapter.Profile(**JOB["profile"])
    payload = continuation.payload_for(copy.deepcopy(JOB), profile)
    body = b"offline-interface-fixture-only"
    payload["private_inputs"]["archive"] = {"bytes": len(body), "sha256": evidence.digest(body)}
    _, stage, claim = private.contract(payload)
    return payload, body, stage, private.canonical(claim)


class ReadOnlyFixture:
    """No network implementation; finite declared responses only."""
    def __init__(self, payload, body, claim, *, root_exists=False):
        _, stage, _ = private.contract(payload)
        self.values = {str(stage / "claim.json"): claim, str(stage / "inputs.zip"): body}
        self.root = payload["remote_dir"]
        self.root_exists = root_exists
        self.calls = []
        self.contents = self
    def read_bytes(self, path):
        self.calls.append(("read", path))
        return self.values[path]
    def _request(self, method, path, params):
        assert method == "GET" and path == self.root and params == {"content": "0"}
        self.calls.append(("GET", path))
        if not self.root_exists:
            raise FileNotFoundError()
        return {"type": "directory"}
    def upload_private_archive(self, *args):
        raise AssertionError("upload API must be unreachable")
    def execute(self, *args):
        raise AssertionError("execute API must be unreachable in stage reads")


class Checks(unittest.TestCase):
    def reject(self, code, function, *args, **kwargs):
        with self.assertRaises(evidence.ContinuationError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_actual_original_source_bound_failure(self):
        answer = evidence.validate_failure(JOB, PHASE)
        self.assertEqual(answer["phase_sha256"], BEFORE[str(PHASE_PATH)])
        self.assertTrue(answer["scientific_wrapper_not_reached_by_original_invocation"])
        self.assertFalse(answer["partial_upload_absence_inferred"])

    def test_actual_original_payload_matches_old_adapter_ast(self):
        tree = ast.parse(ORIGINAL_ADAPTER.read_bytes())
        engine = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Engine")
        run = next(n for n in engine.body if isinstance(n, ast.FunctionDef) and n.name == "run")
        guarded = next(n for n in run.body if isinstance(n, ast.Try))
        start = next(i for i,n in enumerate(guarded.body) if isinstance(n, ast.Assign)
                     and any(isinstance(t, ast.Name) and t.id == "payload" for t in n.targets))
        selected = guarded.body[start:start+4]
        self.assertIsInstance(selected[-1], ast.AugAssign)
        self.assertEqual(selected[-1].target.id, "wrapper")
        profile = adapter.Profile(**JOB["profile"])
        scope = {"job": copy.deepcopy(JOB), "self": SimpleNamespace(profile=profile),
                 "identity": adapter.identity, "private_source": ORIGINAL_PROTOCOL.read_text(),
                 "source": ORIGINAL_RUNNER.read_text()}
        exec(compile(ast.Module(body=selected, type_ignores=[]), "<old-fixed-payload-assembly-only>", "exec"), scope)
        payload = continuation.payload_for(copy.deepcopy(JOB), profile)
        wrapper = ORIGINAL_PROTOCOL.read_text() + "\n_HEPTA_PAYLOAD = " + repr(payload) + "\n" + ORIGINAL_RUNNER.read_text()
        self.assertEqual(scope["payload"], payload)
        self.assertEqual(scope["wrapper"].encode(), wrapper.encode())

    def test_changed_source_binding_rejected(self):
        job = copy.deepcopy(JOB);job["code"] += "\n# distinct negative input\n"
        self.reject("STAGE_CONTINUATION_PHASE_CHAIN_INVALID", evidence.validate_failure, job, PHASE)

    def test_partial_phase_tail_rejected(self):
        self.reject("STAGE_CONTINUATION_PHASE_CHAIN_INVALID", evidence.validate_failure, JOB, PHASE[:-1])

    def test_science_intent_suffix_rejected(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            tmp = Path(tmp);os.chmod(tmp, 0o700)
            path = tmp / (JOB["job_id"] + ".stage-receipts-v1.jsonl")
            private.create_file(path, PHASE)
            journal = phases.Journal(tmp, phases._binding(JOB, JOB["private_input"]["phase_capture"]))
            entered = journal.emit("science_wrapper_execute", "ENTER", {})
            journal.emit("science_wrapper_execute", "RETURN", {}, enter=entered)
            self.reject("STAGE_CONTINUATION_POST_FAILURE_EFFECT_UNKNOWN", evidence.validate_failure, JOB, path.read_bytes())

    def test_cancelled_original_rejected(self):
        job = copy.deepcopy(JOB);job["cancel_requested_at"] = 1
        self.reject("STAGE_CONTINUATION_ORIGINAL_STATE", evidence.validate_failure, job, PHASE)

    def test_already_terminal_original_rejected(self):
        job = copy.deepcopy(JOB);job["state"] = "succeeded"
        self.reject("STAGE_CONTINUATION_ORIGINAL_STATE", evidence.validate_failure, job, PHASE)

    def test_unidentified_local_worker_rejected(self):
        self.reject("STAGE_CONTINUATION_ORIGINAL_WORKER_IDENTITY_MISSING",
                    evidence.original_worker_ended, {"worker_pid": 1, "worker_start_ticks": None})

    def test_same_local_worker_rejected(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            p = Path(tmp) / "123";p.mkdir()
            fields = [b"S"] + [b"0"] * 18 + [b"777"]
            (p / "stat").write_bytes(b"123 (offline fixture) " + b" ".join(fields))
            self.reject("STAGE_CONTINUATION_ORIGINAL_WORKER_STILL_PRESENT",
                evidence.original_worker_ended, {"worker_pid": 123, "worker_start_ticks": "777"}, Path(tmp))

    def test_missing_local_worker_observation(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            answer = evidence.original_worker_ended({"worker_pid": 123, "worker_start_ticks": "777"}, Path(tmp))
            self.assertEqual(answer["observation"], "PID_ABSENT_THIS_READ")

    def test_complete_stage_three_reads_no_upload(self):
        payload, body, _, claim = fixture_payload();fixture = ReadOnlyFixture(payload, body, claim)
        answer = continuation.verify_complete_stage(fixture, payload, private)
        self.assertEqual(len(fixture.calls), 3)
        self.assertFalse(answer["archive_uploaded_by_continuation"])
        self.assertFalse(answer["atomic_remote_snapshot"])

    def test_mismatched_complete_archive_rejected(self):
        payload, body, _, claim = fixture_payload();fixture = ReadOnlyFixture(payload, body + b"x", claim)
        self.reject("STAGE_CONTINUATION_REMOTE_ARCHIVE_MISMATCH", continuation.verify_complete_stage, fixture, payload, private)
        self.assertEqual(len(fixture.calls), 2)

    def test_mismatched_claim_rejected(self):
        payload, body, _, claim = fixture_payload();value = private.unique_json(claim);value["job_id"] = "different"
        fixture = ReadOnlyFixture(payload, body, private.canonical(value))
        self.reject("STAGE_CONTINUATION_REMOTE_CLAIM_MISMATCH", continuation.verify_complete_stage, fixture, payload, private)
        self.assertEqual(len(fixture.calls), 1)

    def test_existing_runner_directory_rejected(self):
        payload, body, _, claim = fixture_payload();fixture = ReadOnlyFixture(payload, body, claim, root_exists=True)
        self.reject("STAGE_CONTINUATION_RUNNER_ROOT_ALREADY_PRESENT", continuation.verify_complete_stage, fixture, payload, private)

    def test_single_durable_intent_and_original_wrapper_call(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / (JOB["job_id"] + ".stage-continuation-v1.json")
            result = {"schema": continuation.SCHEMA, "status": "CONTINUATION_INTENT_RECORDED",
                      "scientific_terminal_claimed": False, "iopub_capture": {"bytes": 0, "disabled": False}}
            calls = []
            def execute(job, wrapper, capture):
                saved = json.loads(path.read_bytes())
                self.assertEqual(saved["status"], "CONTINUATION_INTENT_RECORDED")
                self.assertEqual(wrapper, "opaque-original-wrapper-not-executed-by-fixture")
                calls.append("interface_call")
                capture({"offline_fixture": True})
            def complete(target, value, *, no_clobber):
                self.assertTrue(no_clobber)
                private.create_file(target, evidence.canonical(value))
            final = continuation.dispatch_once(SimpleNamespace(execute=execute), JOB,
                "opaque-original-wrapper-not-executed-by-fixture", path, result, private=private, write_completion=complete)
            self.assertEqual(calls, ["interface_call"])
            self.assertEqual(json.loads(path.read_bytes())["status"], "CONTINUATION_INTENT_RECORDED")
            self.assertEqual(final["intent_record_sha256"], evidence.digest(path.read_bytes()))
            self.assertFalse(final["scientific_terminal_claimed"])
            self.assertTrue(path.with_name(JOB["job_id"] + ".stage-continuation-v1.completion.json").is_file())

    def test_second_call_rejected_before_provider(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / (JOB["job_id"] + ".stage-continuation-v1.json")
            private.create_file(path, b"original-intent-preserved")
            self.reject("STAGE_CONTINUATION_ALREADY_ATTEMPTED_NO_REPLAY", continuation.dispatch_once,
                SimpleNamespace(), JOB, "not-executed", path, {}, private=private, write_completion=None)
            self.assertEqual(path.read_bytes(), b"original-intent-preserved")


if __name__ == "__main__":
    expected = {"test_"+name for name in PROTOCOL["cases"]}
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    observed = {case._testMethodName for case in suite}
    assert expected == observed and len(observed) == PROTOCOL["case_count"]
    for name, sha in PROTOCOL["implementation_hashes_at_freeze"].items():
        assert evidence.digest((ROOT/"source"/name).read_bytes()) == sha
        assert (ROOT/"source"/name).read_bytes() == (ROOT/"qualification_closure"/name).read_bytes()
    start_cpu, start_wall = time.process_time_ns(), time.monotonic_ns()
    output = io.StringIO();result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
    after = {p: evidence.digest(Path(p).read_bytes()) for p in BEFORE}
    final = {"schema": "hepta-complete-stage-offline-result-v1", "tests_run": result.testsRun,
             "failures": len(result.failures), "errors": len(result.errors), "success": result.wasSuccessful(),
             "scientific_dispatch": 0, "live_provider_calls": 0, "runtime_allocation": 0,
             "cpu_ns": time.process_time_ns()-start_cpu, "wall_ns": time.monotonic_ns()-start_wall,
             "original_inputs_sha256": BEFORE, "original_inputs_unchanged": after == BEFORE,
             "protocol_sha256": evidence.digest((ROOT/"QUALIFICATION_PROTOCOL.json").read_bytes())}
    destination = ROOT/"qualification_v1";destination.mkdir(exist_ok=False)
    (destination/"RESULT.json").write_text(json.dumps(final,indent=2)+"\n")
    (destination/"UNITTEST_OUTPUT.txt").write_text(output.getvalue())
    print(json.dumps(final,indent=2))
    print(output.getvalue())
    raise SystemExit(0 if result.wasSuccessful() and after == BEFORE else 1)
