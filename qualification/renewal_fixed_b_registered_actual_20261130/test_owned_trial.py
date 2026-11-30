# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real qualified owner APIs; only manufactured science claims, never a model."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import owned_trial as owner
import trial_artifacts as artifacts

HERE = Path(__file__).resolve().parent
PROCESS = HERE / "vendor/owned_process.py"
PROCESS_SHA = "8757bcae47d800b077085b07a9d053e4231071c062ca97b44ef2c2e3c1206d9a"


def put(path, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def file_pin(path):
    return dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())


@unittest.skipUnless(sys.platform == "linux", "qualified Linux process owner")
class OriginalOwnerAPI(unittest.TestCase):
    def prepare(self, root, returned_attainment=1):
        self.assertEqual(hashlib.sha256(PROCESS.read_bytes()).hexdigest(), PROCESS_SHA)
        source = root / "source"
        source.mkdir()
        for name in ("owned_trial.py", "trial_entry.py", "trial_artifacts.py"):
            shutil.copyfile(HERE / name, source / name)
        program_dir = root / "program"
        program_dir.mkdir()
        program = program_dir / "run.py"
        program.write_text("""import hashlib,json
from pathlib import Path
GATES=GATE_LITERAL
def execute(config, protocol_sha):
    root=Path(config["owned_root"]);root.mkdir()
    (root/"installed").mkdir();native=Path(config["runtime"]).read_bytes()
    (root/"installed/hepta-runtime").write_bytes(native)
    (root/"retained-copy.txt").write_bytes(b"public manufactured byte artifact")
    counts={k:1 for k in ("complete_graph_calls_attempted","complete_graph_calls_returned",
      "exact_envelope_calls_attempted","exact_envelope_calls_returned",
      "cell_derivations_attempted","cell_derivations_returned","proposal_calls_attempted",
      "proposal_calls_returned","attainment_checks_attempted","attainment_checks_returned")}
    counts["attainment_checks_returned"]=RETURNED_ATTAINMENT
    result=dict(schema="hepta.renewal.fixed-b.actual-owned-trial.v1",
      protocol_sha256=protocol_sha,runtime_sha256=hashlib.sha256(native).hexdigest(),
      gates={name:True for name in GATES},all_pass=True,actual_roundtrip_submissions=1,
      manufactured_api_claims_only=True,original_inputs_unchanged=True,
      native_execution=dict(complete=True,method="renewal-gen0-fixed-b147-certified-candidate-v1",
        work_counts=counts,graph_work=dict(decision_nodes=306,hidden_forwards=306,head_forwards=306),
        generated=dict(solver_calls=1)),
      controller_startup_attempts=2,controller_instances_tracked=2,
      caller_candidate_or_proof_used=False,independent_python_dp_replay=False,
      scientific_quality_remeasured=False,production_promotion=False,
      release_cold_sigkill_exercised=False,all_state_nonnegative_advantage_required=False,
      full_q147_optimum=False,full32world_optimum=False,
      original_five_parent_numeric_gate="0/5_UNCHANGED",
      mcp_shutdowns=[dict(owner_reaped=True,reader_threads_joined=True,exit_code=0,reader_errors=[]) for _ in range(2)])
    raw=(json.dumps(result,sort_keys=True)+"\\n").encode()
    (root/"RESULT.json").write_bytes(raw)
    return dict(all_pass=True,result_sha256=hashlib.sha256(raw).hexdigest())
""".replace("GATE_LITERAL", repr(sorted(owner.GATES))).replace("RETURNED_ATTAINMENT", str(returned_attainment)))
        scientific = program_dir / "PROTOCOL.json"
        put(scientific, dict(status="SEALED_BEFORE_SINGLE_EXECUTION",
            source_sha256={"run.py": file_pin(program)["sha256"]}, manufactured_only=True))
        helper = root / "HELPER_NOT_EXECUTED"
        helper.write_bytes(b"public helper placeholder")
        runtime = root / "RUNTIME_NOT_EXECUTED"
        runtime.write_bytes(b"public runtime placeholder")
        profile = root / "PROFILE.json"
        put(profile, dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            numeric_capsule=dict(python_executable_sha256=file_pin(Path(sys.executable).resolve())["sha256"])))
        paths = dict(process=PROCESS, program=program, protocol=scientific, mcp_helper=helper,
            runtime=runtime, profile=profile, base_io=helper, base_source_bytes=helper)
        pins = {name: file_pin(path) for name, path in paths.items()}
        protocol = dict(status="SEALED_FOR_ONE_REGISTERED_FIXED_B_TRIAL",
            scope="MANUFACTURED_OWNER_API_CONTROL",
            local_sources={name: file_pin(source / name)["sha256"]
                for name in ("owned_trial.py", "trial_entry.py", "trial_artifacts.py")},
            pins={name: pin["sha256"] for name, pin in pins.items()})
        protocol_sha = put(source / "OWNER_PROTOCOL.json", protocol)
        request = dict(schema="hepta.renewal.registered-fixed-b-owned-request.v1",
            owned_root=str(root / "owner"), original_root=str(root / "UNUSED_ORIGINALS"), **pins)
        request_path = root / "REQUEST.json"
        request_sha = put(request_path, request)
        return [sys.executable, "-B", str(source / "owned_trial.py"),
            str(request_path), request_sha, protocol_sha]

    def save_completed(self, root, completed, label):
        target = os.environ.get("WSP_OWNER_CONTROL_OUTPUT")
        if not target:
            return
        destination = Path(target) / label
        destination.mkdir()
        saved = {}
        for name in ("FIXED_B_OWNER_FINAL.json", "PROCESS_RESULT.json", "SUMMARY.json",
                "TRIAL_RESULTS.zip", "ENTRY.json"):
            raw = (root / "owner" / name).read_bytes()
            (destination / name).write_bytes(raw)
            saved[name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        for name, raw in (("stdout.log", completed.stdout), ("stderr.log", completed.stderr)):
            (destination / name).write_bytes(raw)
            saved[name] = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        print("FIXED_B_OWNER_CONTROL_ARTIFACTS " + json.dumps(
            dict(label=label, members=saved), sort_keys=True))

    def test_actual_original_owner_two_argument_entry_and_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            completed = subprocess.run(self.prepare(root), stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=25)
            final = json.loads((root / "owner/FIXED_B_OWNER_FINAL.json").read_bytes())
            self.save_completed(root, completed, "positive")
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertTrue(final["owned_chain_qualified"])
            self.assertFalse(final["original_checkpoint_trial_qualified"])
            self.assertFalse(final["native_verified_plan_consumed"])
            self.assertFalse(final["native_fixed_b_certificate_consumed"])
            self.assertTrue(final["original_process_result"]["child_reaped"])
            self.assertTrue(final["original_process_result"]["cleanup_certain"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            self.assertGreater(final["whole_cost"]["wall_seconds_upper"], 0)
            self.assertLessEqual(final["whole_cost"]["cpu_seconds"], 90)
            print("FIXED_B_ORIGINAL_OWNER_API_PASS real_supervisor_children=1 "
                "original_models=0 actual_mcp_processes=0 native_computations=0 manufactured_claims_only=true")

    def test_attempt_counter_without_returned_attainment_is_not_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            completed = subprocess.run(self.prepare(root, returned_attainment=0),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
            final = json.loads((root / "owner/FIXED_B_OWNER_FINAL.json").read_bytes())
            self.save_completed(root, completed, "missing_attainment")
            self.assertEqual(completed.returncode, 1, completed.stderr.decode())
            self.assertFalse(final["owned_chain_qualified"])
            self.assertFalse(final["native_fixed_b_certificate_consumed"])
            self.assertTrue(final["original_process_result"]["child_reaped"])
            self.assertTrue(final["original_process_result"]["cleanup_certain"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            print("FIXED_B_ATTEMPT_COUNTER_REJECT_PASS real_supervisor_children=1 original_models=0")

    def test_uncertain_constructor_refuses_artifact_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "attempt").mkdir()
            protocol_sha = "1" * 64
            put(root / "attempt/RESULT.json", dict(protocol_sha256=protocol_sha,
                controller_startup_attempts=1, controller_instances_tracked=0, mcp_shutdowns=[]))
            with mock.patch.object(artifacts, "inventory", side_effect=AssertionError("must not traverse")):
                with self.assertRaisesRegex(ValueError, "uncertain controller construction"):
                    artifacts.package(root, "2" * 64, protocol_sha, lambda: None)
            self.assertFalse((root / "TRIAL_RESULTS.zip").exists())
            print("FIXED_B_UNKNOWN_CONSTRUCTOR_NO_TRAVERSAL_PASS real_children=0 original_models=0")


if __name__ == "__main__":
    unittest.main()
