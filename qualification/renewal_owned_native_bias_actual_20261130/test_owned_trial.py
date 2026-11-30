# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real original supervisor and new source-native entry; manufactured API records only."""
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile
import unittest
import owned_trial as owner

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
    def prepare(self, root):
        self.assertEqual(hashlib.sha256(PROCESS.read_bytes()).hexdigest(), PROCESS_SHA)
        source = root / "source"; source.mkdir()
        for name in ("owned_trial.py", "trial_entry.py", "trial_artifacts.py"):
            shutil.copyfile(HERE / name, source / name)
        program_dir = root / "program"; program_dir.mkdir()
        program = program_dir / "run.py"
        program.write_text("""import hashlib,json
from pathlib import Path
GATES=GATE_LITERAL
def execute(config, protocol_sha):
    root=Path(config["owned_root"]);root.mkdir()
    (root/"installed").mkdir(); native=Path(config["runtime"]).read_bytes()
    (root/"installed/hepta-runtime").write_bytes(native)
    (root/"retained-copy.txt").write_bytes(b"public manufactured byte artifact")
    result=dict(schema="hepta.renewal.native-bias.actual-owned-trial.v1",
      protocol_sha256=protocol_sha,runtime_sha256=hashlib.sha256(native).hexdigest(),
      gates={name:True for name in GATES},all_pass=True,actual_roundtrip_submissions=1,
      manufactured_api_claims_only=True,original_inputs_unchanged=True,
      native_execution=dict(complete=True,original_five_pin_authentication=True,
        native_thread_rn_gradual_verified=True,graph_calls_attempted=1),
      caller_candidate_or_proof_used=False,scientific_quality_remeasured=False,
      production_promotion=False,release_cold_sigkill_exercised=False,
      full_q147_optimum=False,full32world_optimum=False,original_five_parent_numeric_gate="0/5_UNCHANGED",
      mcp_shutdowns=[dict(owner_reaped=True,reader_threads_joined=True,exit_code=0,reader_errors=[]) for _ in range(2)])
    raw=(json.dumps(result,sort_keys=True)+"\\n").encode();(root/"RESULT.json").write_bytes(raw)
    return dict(all_pass=True,result_sha256=hashlib.sha256(raw).hexdigest())
""".replace("GATE_LITERAL", repr(sorted(owner.GATES))))
        scientific = program_dir / "PROTOCOL.json"
        scientific_sha = put(scientific, dict(status="SEALED_BEFORE_SINGLE_EXECUTION",
            source_sha256={"run.py": file_pin(program)["sha256"]}, manufactured_only=True))
        helper = root / "HELPER_NOT_EXECUTED"; helper.write_bytes(b"public placeholder")
        runtime = root / "RUNTIME_NOT_EXECUTED"; runtime.write_bytes(b"public runtime placeholder")
        profile = root / "PROFILE.json"
        put(profile, dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            numeric_capsule=dict(python_executable_sha256=file_pin(Path(sys.executable).resolve())["sha256"])))
        paths = dict(process=PROCESS,program=program,protocol=scientific,mcp_helper=helper,runtime=runtime,profile=profile,
            base_io=helper,base_source_bytes=helper)
        pins = {name:file_pin(path) for name,path in paths.items()}
        protocol = dict(status="SEALED_FOR_ONE_NATIVE_BIAS_TRIAL",scope="MANUFACTURED_OWNER_API_CONTROL",
            local_sources={name:file_pin(source/name)["sha256"] for name in ("owned_trial.py","trial_entry.py","trial_artifacts.py")},
            pins={name:pin["sha256"] for name,pin in pins.items()})
        protocol_sha = put(source/"OWNER_PROTOCOL.json",protocol)
        request = dict(schema="hepta.renewal.native-bias-owned-request.v1",owned_root=str(root/"owner"),
            original_root=str(root/"UNUSED_ORIGINALS"),**pins)
        request_path=root/"REQUEST.json";request_sha=put(request_path,request)
        argv=[sys.executable,"-B",str(source/"owned_trial.py"),str(request_path),request_sha,protocol_sha]
        return argv,request,request_path,protocol_sha

    def test_original_tuple_api_entry_archive_and_complete_process_cost(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);argv,_,_,_=self.prepare(root)
            completed=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25)
            self.assertEqual(completed.returncode,0,completed.stderr.decode())
            final=json.loads((root/"owner/NATIVE_BIAS_OWNER_FINAL.json").read_bytes())
            self.assertTrue(final["owned_chain_qualified"])
            self.assertFalse(final["original_checkpoint_trial_qualified"])
            self.assertFalse(final["native_verified_plan_consumed"])
            self.assertTrue(final["original_process_result"]["child_reaped"])
            self.assertTrue(final["original_process_result"]["cleanup_certain"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            self.assertGreater(final["whole_cost"]["wall_seconds_upper"],0)
            self.assertLessEqual(final["whole_cost"]["cpu_seconds"],90)
            self.assertTrue((root/"owner/TRIAL_RESULTS.zip").is_file())
            target=os.environ.get("WSP_OWNER_CONTROL_OUTPUT")
            if target:
                destination=Path(target); destination.mkdir(exist_ok=True)
                saved={}
                for name in ("NATIVE_BIAS_OWNER_FINAL.json","PROCESS_RESULT.json","SUMMARY.json","TRIAL_RESULTS.zip","ENTRY.json"):
                    body=(root/"owner"/name).read_bytes()
                    (destination/("CONTROL_"+name)).write_bytes(body)
                    saved[name]=dict(bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
                print("NATIVE_BIAS_OWNER_CONTROL_ARTIFACTS "+json.dumps(saved,sort_keys=True))
            print("NATIVE_BIAS_ORIGINAL_OWNER_CHAIN_PASS actual_supervisor_children=1 original_inputs=0 mcp_processes=0 native_plans=0 manufactured_api_claims_only=true")

    def test_wrong_program_pin_refused_before_owned_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);argv,request,path,_=self.prepare(root)
            request["program"]["sha256"]="0"*64
            argv[-2]=put(path,request)
            completed=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
            self.assertNotEqual(completed.returncode,0)
            self.assertFalse((root/"owner").exists())
            self.assertIn(b"fixed request pin program",completed.stderr)

    def test_inherited_low_cpu_refused_before_original_fork(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);argv,_,_,_=self.prepare(root)
            completed=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,
                preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CPU,(90,95)))
            self.assertNotEqual(completed.returncode,0)
            self.assertFalse((root/"owner").exists())
            self.assertIn(b"inherited hard CPU",completed.stderr)


if __name__ == "__main__":
    unittest.main()
