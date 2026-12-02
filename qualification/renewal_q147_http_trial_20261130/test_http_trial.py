# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Three public controls of new adapters; no original model or Q147 trial."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
WORK = dict(original_checkpoints=0, Q147_roundtrips=0, model_forwards=0,
    native_planner_calls=0, actual_HTTP_controllers=0, owned_supervisor_invocations=0)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


class Controls(unittest.TestCase):
    def test_real_http_transport_retains_prefix_without_credentials(self):
        binary = Path(os.environ["Q147_HTTP_CONTROL_ELF"])
        helper_path = Path(os.environ["Q147_HTTP_CONTROL_HELPER"])
        self.assertEqual(digest(binary), "0c2e0a4f43d76ae8c2e161c3d6dac9309ed30ef9b0a92be0f9a78100a3878378")
        self.assertEqual(digest(helper_path), "b6fb30835c26739b0982acd607763242d1db407d91083d53162dca0f1aee3818")
        helper, io = load(helper_path, "_control_http"), load(HERE / "http_io.py", "_control_io")
        with tempfile.TemporaryDirectory(prefix="q147-public-http-wire-") as directory:
            root = Path(directory)
            (root / "workspace").mkdir()
            policy = root / "policy.json"
            io.save(policy, dict(state_dir=str(root / "state"),
                controller_workspace_roots=[str(root / "workspace")],
                hosts={"denied": dict(ssh_target="never-connect-public-control", allow_execute=False,
                    allow_pty=False, allow_write=False, allow_job_network=False,
                    remote_state_dir=str(root / "no-remote"))}))
            source = root / "workspace/public.safetensors"
            io.put(source, helper.fixture())
            report, token = {}, secrets.token_hex(32)
            chain = io.Controllers(helper, binary, root, policy, report)
            try:
                server = chain.start("wire", token)
                WORK["actual_HTTP_controllers"] += 1
                with self.assertRaisesRegex(ValueError, "prior controller"):
                    chain.start("overlap", token)
                wire = io.Transport(root / "rpc", {}, lambda recovery: 10)
                opened = wire.call(server.client, "rea_model_session_open",
                    dict(path=str(source), expected_sha256=digest(source)))
                result = wire.call(server.client, "rea_model_session_read",
                    dict(session_id=opened["session_id"], tensor_name="t0000", offset=0, length=8))
                self.assertEqual(result["bytes_hex"], "000000000000803d")
                original_count = wire.sequence
                wire.deadline = lambda recovery: (_ for _ in ()).throw(TimeoutError("closed phase"))
                with self.assertRaises(TimeoutError):
                    wire.call(server.client, "rea_model_session_list", {})
                self.assertEqual(wire.sequence, original_count)
                self.assertEqual(len(list((root / "rpc").glob("*.request.json"))), 2)
                self.assertEqual(len(list((root / "rpc").glob("*.response"))), 2)
                for path in (root / "rpc").iterdir():
                    self.assertNotIn(token.encode(), path.read_bytes())
                self.assertEqual(len(report["controllers"]), 1)
            finally:
                chain.stop()
            self.assertTrue(report["controllers"][0]["reaped"])
            self.assertTrue(report["cleanup_certain"])

    def test_real_original_owner_and_entry_keep_false_result_unqualified(self):
        owner_api = load(HERE / "owned_http.py", "_public_owner_api")
        process_path = Path(os.environ["Q147_HTTP_CONTROL_PROCESS"])
        self.assertEqual(digest(process_path), owner_api.PROCESS_SHA)
        with tempfile.TemporaryDirectory(prefix="q147-public-owned-api-") as directory:
            root = Path(directory)
            for name in ("owned_http.py", "http_entry.py", "http_artifacts.py"):
                shutil.copyfile(HERE / name, root / name)
            fake_runtime = root / "public-byte-binding"
            fake_runtime.write_bytes(b"public immutable non-executable binding\n")
            helper = Path(os.environ["Q147_HTTP_CONTROL_HELPER"])
            profile = root / "PROFILE.json"
            profile.write_text(json.dumps(dict(boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                numeric_capsule=dict(python_executable_sha256=digest(Path(sys.executable).resolve())))))
            program = root / "program.py"
            # Deliberately false scientific result despite a returned all_pass and exit0.
            # This is a real subprocess/API/archive negative control, not a simulated original trial.
            program.write_text(
                "import json,hashlib,os\nfrom pathlib import Path\n"
                "def execute(config,protocol_sha):\n"
                " r=Path(config['owned_root']);r.mkdir(mode=0o700)\n"
                " (r/'installed').mkdir();(r/'credentials').mkdir(mode=0o700)\n"
                " runtime=Path(config['runtime']).read_bytes();(r/'installed/hepta-runtime').write_bytes(runtime)\n"
                " for n,c in [('owner-a.token','a'),('owner-b.token','b')]:\n"
                "  p=r/'credentials'/n;p.write_bytes((c*64).encode());p.chmod(0o600)\n"
                " result=dict(protocol_sha256=protocol_sha,runtime_sha256=hashlib.sha256(runtime).hexdigest(),"
                "all_pass=False,controllers=[],cleanup_certain=True,manufactured=True)\n"
                " (r/'RESULT.json').write_text(json.dumps(result)+'\\n')\n"
                " return dict(all_pass=True,manufactured=True)\n")
            scientific = root / "PROTOCOL.json"
            scientific.write_text(json.dumps(dict(status="SEALED_BEFORE_SINGLE_HTTP_TRIAL",
                source_sha256={"program.py": digest(program)})))
            pins = dict(process=digest(process_path), program=digest(program), protocol=digest(scientific),
                http_helper=digest(helper), runtime=digest(fake_runtime), profile=digest(profile))
            owner_protocol = root / "OWNER_PROTOCOL.json"
            owner_protocol.write_text(json.dumps(dict(status="SEALED_FOR_ONE_HTTP_TRIAL",
                scope="PUBLIC_MANUFACTURED_API_CONTROL", pins=pins,
                local_sources={name: digest(root / name) for name in (
                    "owned_http.py", "http_entry.py", "http_artifacts.py")})))
            paths = dict(process=process_path, program=program, protocol=scientific,
                http_helper=helper, runtime=fake_runtime, profile=profile)
            request = root / "REQUEST.json"
            request.write_text(json.dumps(dict(schema="hepta.q147.real-http-owned-request.v1",
                owned_root=str(root / "owner"), original_root=str(root / "unused"),
                original_result_zip=str(root / "unused.zip"),
                **{name:dict(path=str(path),sha256=pins[name]) for name,path in paths.items()})))
            run = subprocess.run([sys.executable, "-B", str(root / "owned_http.py"),
                str(request), digest(request), digest(owner_protocol)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25, check=False)
            WORK["owned_supervisor_invocations"] += 1
            if os.environ.get("Q147_HTTP_CONTROL_EVIDENCE"):
                destination = Path(os.environ["Q147_HTTP_CONTROL_EVIDENCE"])
                destination.mkdir(mode=0o700, exist_ok=False)
                for name in ("PROCESS_RESULT.json", "OWNED_PROCESS.json", "OWNED_LAUNCH.json",
                        "STDOUT.log", "STDERR.log", "ENTRY.json", "HTTP_OWNER_FINAL.json", "SUMMARY.json"):
                    path = root / "owner" / name
                    if path.is_file():
                        shutil.copyfile(path, destination / name)
            self.assertEqual(run.returncode, 1, run.stderr.decode())
            final = json.loads((root / "owner/HTTP_OWNER_FINAL.json").read_bytes())
            process = final["original_process_result"]
            WORK["observed_owned_leader_started"] = process.get("pid") is not None
            WORK["observed_owned_leader_reaped"] = process.get("child_reaped")
            WORK["observed_cleanup_certain"] = process.get("cleanup_certain")
            self.assertFalse(final["owned_chain_qualified"])
            self.assertFalse(final["original_checkpoint_trial_qualified"])
            self.assertIsNone(final["error"])
            self.assertTrue(final["archive_crosscheck"]["all_members_verified"])
            self.assertEqual(process["child_exit_code"], 0)
            self.assertTrue(process["child_reaped"] and process["cleanup_certain"] and process["process_group_terminated"])
            summary = json.loads((root / "owner/SUMMARY.json").read_bytes())
            self.assertEqual(summary["excluded_credentials"],
                ["attempt/credentials/owner-a.token", "attempt/credentials/owner-b.token"])
            self.assertFalse(summary["credential_bytes_in_archive"])
            WORK["actual_owned_control"] = dict(scientific_cpu_seconds=process["scientific_cpu_seconds"],
                whole_cost=final["whole_cost"], original_model_calls=0)

    def test_archive_refuses_literal_credential_and_unknown_writer(self):
        archive = load(HERE / "http_artifacts.py", "_public_archive")
        with tempfile.TemporaryDirectory(prefix="q147-public-secret-control-") as directory:
            root = Path(directory)
            attempt = root / "attempt"
            (attempt / "credentials").mkdir(parents=True, mode=0o700)
            for name, value in (("owner-a.token", b"a"*64), ("owner-b.token", b"b"*64)):
                archive.put(attempt / "credentials" / name, value)
            archive.put(attempt / "RESULT.json", archive.encoded(dict(protocol_sha256="x",
                cleanup_certain=False, controllers=[dict(reaped=False)])))
            with self.assertRaisesRegex(ValueError, "unknown writer"):
                archive.package(root, "0"*64, "x", lambda: None)
            self.assertFalse((root / "TRIAL_RESULTS.zip").exists())
            archive.put(attempt / "leaking.log", b"private credential: "+b"a"*64)
            with self.assertRaisesRegex(ValueError, "credential bytes"):
                archive.inventory(root, "0"*64, lambda: None)
            self.assertFalse((root / "TRIAL_RESULTS.zip").exists())


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    print("PUBLIC_HTTP_TRIAL_ADAPTER_WORK " + json.dumps(WORK, sort_keys=True), flush=True)
    raise SystemExit(0 if result.wasSuccessful() else 1)
