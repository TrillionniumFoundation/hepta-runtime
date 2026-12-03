#!/usr/bin/env python3
"""Controls for the separate actual-Agent supplied-byte observer.

The emitted scalar fixture below is a CONTROL, never an Agent result or a
release qualification. The production consumer accepts only original hia_read
bytes. Live memory refusal controls execute in bounded isolated subprocesses.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("loaded_observer", HERE / "hia_current_native_agent_loaded.py")
observer = importlib.util.module_from_spec(SPEC)
exec(compile((HERE / "hia_current_native_agent_loaded.py").read_bytes(),
             str(HERE / "hia_current_native_agent_loaded.py"), "exec"), observer.__dict__)


def ref(name):
    return {"id": name, "sha256": observer.pin(name.encode())["sha256"], "uri": "hia://artifacts/" + name}


def setup_protocol():
    candidate, native, build_ref = ref("candidate"), ref("native"), ref("build")
    context = {"id": "context", "sha256": "1" * 64}
    backend = {"id": "backend", "sha256": "2" * 64}
    target = {"id": "target", "sha256": "3" * 64}
    profile = {"id": "validation", "sha256": "4" * 64}
    installation = {name: character * 64 for name, character in zip(
        ("worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"), "5678")}
    selection, prover = "a" * 64, "b" * 64
    arguments = {"catalog_sha256": installation["catalog_sha256"], "context": context,
        "request_key": "fresh/encoding", "candidate": candidate, "base_program": None,
        "validation_profile": profile, "subject": {"kind": "native_artifact", "backend_profile": backend,
            "native_artifact": native, "build_receipt": build_ref}, "claims": ["encoding_check"]}
    original_check = {"checker": {"native_selection_sha256": selection, "native": {"image_sha256": prover}}}
    calls = [{"tool": "hia_verify", "arguments": arguments, "response": {"status": "completed",
        "result": {"checks": [original_check]}}}]
    scenario = {"candidate": candidate, "build": {"native_artifact": native, "build_receipt": build_ref,
        "backend_profile": backend, "target_profile": target}}
    return calls, scenario, {"context": context}, {"request_prefix": "fresh/"}, installation, selection, prover


def proof_response(arguments, installation, target, selection, prover):
    subject = {**arguments["subject"], "context": arguments["context"], "candidate": arguments["candidate"],
        "candidate_core_sha256": arguments["candidate"]["sha256"], "target_profile": target,
        "base_program": arguments["base_program"], "base_core_sha256": None}
    check = {"claim": "lowering_refinement", "status": "proved", "subject": subject,
        "profile": arguments["validation_profile"], "property": {"id": "lowering_refinement"},
        "checker": {"method": "checked_supplied_machine_bytes", "installation": installation,
            "native_selection_sha256": selection, "native": {"image_sha256": prover},
            "solver": None, "auxiliary_checker_sha256": None}, "assumptions": ["trusted models"],
        "unproved_obligations": ["whole language"], "global_safety_proved": False,
        "execution_authority_granted": False}
    return {"status": "completed", "result": {"candidate": arguments["candidate"],
        "subject": arguments["subject"], "checks": [check], "adopted": False}}


class ProtocolControls(unittest.TestCase):
    def setUp(self):
        (self.calls, self.scenario, self.binding, self.descriptor,
         self.installation, self.selection, self.prover) = setup_protocol()
        self.arguments, _ = observer.proof_request(self.calls, self.scenario, self.binding,
                                                   self.descriptor, "fresh/observer-new")
        self.response = proof_response(self.arguments, self.installation,
            self.scenario["build"]["target_profile"], self.selection, self.prover)

    def validate(self, response=None):
        return observer.validate_native_proof(self.response if response is None else response,
            self.arguments, self.installation, self.scenario["build"]["target_profile"], self.selection, self.prover)

    def test_overflowed_json_number_is_not_a_finite_observation(self):
        for raw in (b'{"duration":1e999}', b'{"duration":-1e999}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                observer.strict_json(raw)
        self.assertEqual(observer.strict_json(b'{"duration":1e3}'), {"duration": 1000.0})

    def test_new_proof_keeps_original_authority_and_never_requests_reemission(self):
        original = copy.deepcopy(self.calls)
        arguments, selection = observer.proof_request(self.calls, self.scenario, self.binding,
                                                     self.descriptor, "fresh/another-new")
        self.assertEqual(self.calls, original)
        self.assertEqual(selection, self.selection)
        self.assertEqual(arguments["claims"], ["lowering_refinement"])
        self.assertEqual({k: v for k, v in arguments.items() if k not in ("claims", "request_key")},
            {k: v for k, v in original[0]["arguments"].items() if k not in ("claims", "request_key")})

    def test_old_or_foreign_request_key_refused(self):
        for key in ("fresh/encoding", "another/key", "fresh/" + "x" * 192):
            with self.subTest(key=key), self.assertRaises(ValueError):
                observer.proof_request(self.calls, self.scenario, self.binding, self.descriptor, key)

    def test_wrong_machine_build_and_context_refused(self):
        for kind in ("build_receipt", "native_artifact", "context"):
            calls = copy.deepcopy(self.calls)
            target = calls[0]["arguments"] if kind == "context" else calls[0]["arguments"]["subject"]
            target[kind] = ref("wrong")
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                observer.proof_request(calls, self.scenario, self.binding, self.descriptor, "fresh/new")

    def test_actual_native_proof_positive(self):
        self.assertEqual(self.validate()["checker"]["method"], "checked_supplied_machine_bytes")

    def test_old_encoding_receipt_cannot_stand_in_for_new_semantic_proof(self):
        response = copy.deepcopy(self.response)
        response["result"]["checks"][0]["checker"]["method"] = "complete_native_rederivation"
        with self.assertRaises(ValueError):
            self.validate(response)

    def test_incomplete_or_refuted_native_verdict_refused(self):
        for status in ("unknown", "unsupported", "refuted", "not_run"):
            response = copy.deepcopy(self.response)
            response["result"]["checks"][0]["status"] = status
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.validate(response)

    def test_checker_selection_actual_prover_and_installation_cannot_drift(self):
        for key in ("native_selection_sha256", "prover", "installation", "python"):
            response = copy.deepcopy(self.response)
            checker = response["result"]["checks"][0]["checker"]
            if key == "prover":
                checker["native"]["image_sha256"] = "c" * 64
            elif key == "installation":
                checker["installation"]["worker_sha256"] = "c" * 64
            elif key == "python":
                checker["python"] = {"implementation": "CPython", "version": "3.12"}
            else:
                checker[key] = "c" * 64
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate(response)

    def test_same_proof_for_other_subject_or_erased_limit_refused(self):
        for field in ("subject", "global_safety_proved", "execution_authority_granted", "assumptions"):
            response = copy.deepcopy(self.response)
            check = response["result"]["checks"][0]
            if field == "subject":
                check[field]["candidate_core_sha256"] = "c" * 64
            else:
                check[field] = [] if field == "assumptions" else True
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.validate(response)

    def test_parent_must_be_real_completed_same_product_agent(self):
        sources = {"runtime": {"commit": "1" * 40}, "hepta": {"commit": "2" * 40}}
        parent = {"schema": observer.AGENT_SCHEMA, "status": "PASS", "cleanup_errors": [], "sources": sources,
            "claims": {"real_fresh_agent": True, "agent_candidate_reexecutes_after_service_restart": True},
            "provider": {"version": "codex-cli 0.144.1"}, "provider_process": {"status": "exited", "returncode": 0},
            "restart_execution": {"actor": "observer", "second_model_turn": False}, "captured_inputs": {"x": {}}}
        self.assertIs(observer.validate_agent_parent(parent, sources), parent)
        for field in ("status", "claims", "sources", "cleanup_errors", "provider_process", "error"):
            changed = copy.deepcopy(parent)
            changed[field] = "HOLD" if field == "status" else (["unreaped"] if field == "cleanup_errors" else {})
            with self.subTest(field=field), self.assertRaises(ValueError):
                observer.validate_agent_parent(changed, sources)

    def test_single_admission_binds_full_source_trees_contract_and_original_agent(self):
        sources = {"runtime": {"commit": "1" * 40, "tree": "2" * 40},
                   "hepta": {"commit": "3" * 40, "tree": "4" * 40}}
        raw = b'{"synthetic_current_source_contract":true}\n'
        admission = {"schema": "hepta.runtime.current-native-source-admission.v1",
            "status": "ADMITTED", "qualification_executed": False,
            "runtime_source": sources["runtime"],
            "hepta_source": {**sources["hepta"], "catalog_sha256": "5" * 64},
            "contract": observer.pin(raw)}
        parent = {"source_admission": copy.deepcopy(admission)}
        self.assertEqual(observer.validate_source_admission(admission, parent, sources, raw),
                         admission["hepta_source"])
        for field in ("schema", "status", "qualification_executed", "runtime_source",
                      "hepta_commit", "hepta_tree", "contract", "parent", "raw"):
            changed, old, material = copy.deepcopy(admission), copy.deepcopy(parent), raw
            if field.startswith("hepta_"):
                changed["hepta_source"][field.removeprefix("hepta_")] = "6" * 40
            elif field == "parent":
                old = {}
            elif field == "raw":
                material += b" "
            elif field == "qualification_executed":
                changed[field] = True
            else:
                changed[field] = {} if field in ("runtime_source", "contract") else "foreign"
            with self.subTest(field=field), self.assertRaises(ValueError):
                observer.validate_source_admission(changed, old, sources, material)

    def test_new_native_certificate_binds_all_three_original_bytes(self):
        core, obj, final = b"core", b"object", b"final"
        raw = bytearray(464)
        raw[:8] = b"HIAPRR01"
        struct.pack_into("<5Q", raw, 8, 1, 2, 1, 1, 5)
        struct.pack_into("<Q", raw, 64, 9)
        raw[208:217] = b"transform"
        for offset, data in ((80, core), (112, obj), (144, final)):
            raw[offset:offset + 32] = bytes.fromhex(observer.pin(data)["sha256"])
        for _ in range(5):
            raw.extend(struct.pack("<Q", 80) + bytes(80))
        evidence = {"profile": 2, "obligations_observed": 5}
        self.assertEqual(len(observer.validate_certificate(bytes(raw), evidence, core, obj, final)["obligations"]), 5)
        for changed in (bytes(raw[:-1]), bytes(raw) + b"x", b"HIAPRX01" + bytes(raw[8:]),
                        bytes(raw[:80]) + bytes(32) + bytes(raw[112:])):
            with self.assertRaises(ValueError):
                observer.validate_certificate(changed, evidence, core, obj, final)


class RPCControls(unittest.TestCase):
    def test_mcp_grace_does_not_reset_the_shared_cleanup_deadline(self):
        import types
        stderr = tempfile.TemporaryFile(mode="w+b")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
            "import sys,time;sys.stdin.buffer.read();time.sleep(0.8)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
        transport = types.SimpleNamespace(process=child, stderr_file=stderr,
            initialized={}, protocol_records=[], cleanup_deadline=time.monotonic() + 0.20)
        result = observer.close_mcp(transport)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["returncode"], -signal.SIGKILL)
        self.assertTrue(result["exact_child_echild"])
        self.assertLess(result["elapsed_seconds"], 0.4)

    def close_fixture(self, payload, pending=b""):
        import types
        stderr = tempfile.TemporaryFile(mode="w+b")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
            "import sys;sys.stdin.buffer.read();sys.stdout.buffer.write(b'x'*int(sys.argv[1]));sys.stdout.buffer.flush()",
            str(payload)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=stderr, start_new_session=True)
        transport = types.SimpleNamespace(process=child, stderr_file=stderr,
                                           initialized={}, protocol_records=[], pending_bytes=pending)
        return observer.close_mcp(transport)

    def test_actual_unread_close_output_cannot_be_discarded_as_success(self):
        result = self.close_fixture(4)
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(result["output_eof"])
        self.assertEqual(result["stdout_tail"], observer.pin(b"xxxx"))
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["exact_child_echild"])

    def test_actual_multimegabyte_close_tail_is_drained_retained_and_refused(self):
        import base64
        result = self.close_fixture(2 << 20)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["output_eof"])
        self.assertTrue(result["exact_child_echild"])
        self.assertEqual(base64.b64decode(result["stdout_tail_base64"]), b"x" * (2 << 20))
        self.assertLessEqual(result["elapsed_seconds"], 3)

    def test_buffered_protocol_reply_cannot_be_discarded_as_success(self):
        result = self.close_fixture(0, b'{"unconsumed":"reply"}\n')
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(result["output_eof"])
        self.assertEqual(result["pending_protocol_bytes"], len(b'{"unconsumed":"reply"}\n'))

    def test_empty_closed_output_is_confirmed_with_original_deadline(self):
        result = self.close_fixture(0)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["output_eof"])
        self.assertEqual(result["stdout_tail"], observer.pin(b""))
        self.assertEqual(result["pending_protocol_bytes"], 0)
        self.assertLessEqual(result["elapsed_seconds"], 3)

    def call(self, responses, arguments=None, tool="hia_verify"):
        class Transport:
            timeout = 180
            sent = []
            def rpc(self, method, params):
                self.sent.append(copy.deepcopy((method, params)))
                return responses.pop(0)
        transport = Transport()
        records = []
        args = {"request_key": "fresh/only"} if arguments is None else arguments
        schema = {"inputSchema": {"type": "object", "required": ["request_key"]},
            "outputSchema": {"type": "object", "required": ["status"]}}
        result = observer.observer_call(transport, tool, args, schema, records,
            time.monotonic() + 1, lambda: None, lambda value: value)
        return result, transport, records

    def test_accepted_is_observed_only_with_same_original_key_and_body(self):
        accepted = {"status": "accepted", "operation": {"host": "public_native", "job_id": "j", "request_sha256": "a" * 64}}
        result, transport, records = self.call([accepted, copy.deepcopy(accepted), {"status": "completed"}])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(transport.timeout, 180)
        self.assertEqual(len(transport.sent), 3)
        self.assertTrue(all(value == transport.sent[0] for value in transport.sent))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["operation"]["job_id"], "j")

    def test_accepted_cannot_switch_original_native_job(self):
        first = {"status": "accepted", "operation": {"host": "public_native", "job_id": "j", "request_sha256": "a" * 64}}
        changed = copy.deepcopy(first)
        changed["operation"]["job_id"] = "j2"
        with self.assertRaisesRegex(ValueError, "another native job"):
            self.call([first, changed])

    def test_rejection_and_emission_are_never_promoted(self):
        with self.assertRaises(ValueError):
            self.call([{"status": "rejected"}])
        with self.assertRaisesRegex(ValueError, "cannot mutate or emit"):
            self.call([], tool="hia_emit")

    def test_mcp_cleanup_retains_stderr_and_exact_child_terminal(self):
        import types
        stderr = tempfile.TemporaryFile(mode="w+b")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
            "import sys;sys.stderr.write('controlled stderr');sys.stderr.flush();sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
        transport = types.SimpleNamespace(process=child, stderr_file=stderr,
                                           initialized={}, protocol_records=[])
        result = observer.close_mcp(transport)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["returncode"], 0)
        self.assertTrue(result["exact_child_echild"])
        import base64
        self.assertEqual(base64.b64decode(result["stderr_base64"]), b"controlled stderr")
        self.assertLessEqual(result["elapsed_seconds"], 3)

    def test_pipe_cleanup_error_cannot_skip_owned_service_termination(self):
        import types
        stderr = tempfile.TemporaryFile(mode="w+b")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time;time.sleep(30)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
        original_stdin = child.stdin
        class BrokenInput:
            closed = False
            def close(self):
                raise BrokenPipeError("controlled pipe close failure")
        child.stdin = BrokenInput()
        transport = types.SimpleNamespace(process=child, stderr_file=stderr,
                                           initialized={}, protocol_records=[])
        try:
            result = observer.close_mcp(transport)
        finally:
            original_stdin.close()
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["returncode"], -signal.SIGKILL)
        self.assertTrue(result["exact_child_echild"])
        self.assertIn("stdin_close_error", result)
        self.assertLessEqual(result["elapsed_seconds"], 3)


class CleanupBudgetControls(unittest.TestCase):
    def fixture(self, root, delay):
        import types
        role = root / "hia-job-observation"
        marker = root / "launched.json"
        raw = ("#!" + sys.executable + "\nimport json,pathlib,sys,time\n"
               "value=json.loads(sys.stdin.buffer.read())\n"
               "time.sleep(value.get('startup_delay',0))\n"
               "pathlib.Path(" + repr(str(marker)) + ").write_text('launched')\n"
               "time.sleep(value.get('delay'," + repr(delay) + "))\n"
               "print(json.dumps({'job_id':value['job_id'],'terminal_publication_confirmed':True}))\n").encode()
        role.write_bytes(raw)
        role.chmod(0o700)
        jobs = object.__new__(observer.NativeJobs)
        jobs.binding = {"controller_directory": str(root), "roles": {role.name: observer.pin(raw)}}
        jobs.consumer = types.SimpleNamespace(observation_frame=observer.encoded)
        jobs.output = root
        jobs.environment = os.environ.copy()
        jobs.deadline = time.monotonic() - 1
        jobs.sequence = 0
        jobs.commands = []
        return jobs, marker

    def test_native_cleanup_uses_remaining_shared_time_and_reaps(self):
        with tempfile.TemporaryDirectory(prefix="hia-native-cleanup-deadline-") as temporary:
            root = Path(temporary)
            jobs, marker = self.fixture(root, 0.8)
            started = time.monotonic()
            jobs.cleanup_deadline = started + 0.20
            with self.assertRaisesRegex(ValueError, "did not finish cleanly"):
                jobs.control("hia-job-observation", {"job_id": "owned-fixture", "startup_delay": 0.8},
                             cleanup=True)
            self.assertLess(time.monotonic() - started, 0.4)
            # The remaining work window may end before interpreter startup or
            # fixture initialization. Cancellation must not wait for this marker.
            self.assertFalse(marker.exists())
            record = json.loads((root / "native-control-1/process.json").read_bytes())
            self.assertTrue(record["cleanup_confirmed"])
            self.assertTrue(record["exact_child_echild"])
            self.assertEqual(record["returncode"], -signal.SIGKILL)
            self.assertEqual(record["group_signal"], "SIGKILL-before-reap")
            self.assertEqual(record["shared_cleanup_deadline"], jobs.cleanup_deadline)
            self.assertGreater(record["pid"], 0)
            with self.assertRaises(ChildProcessError):
                os.waitpid(record["pid"], os.WNOHANG)
            self.assertLessEqual(record["wall_limit_seconds"], 0.20)

    def test_exhausted_cleanup_never_launches_a_fresh_job(self):
        with tempfile.TemporaryDirectory(prefix="hia-native-cleanup-exhausted-") as temporary:
            root = Path(temporary)
            jobs, marker = self.fixture(root, 0)
            jobs.cleanup_deadline = time.monotonic() - 1
            with self.assertRaisesRegex(ValueError, "deadline expired"):
                jobs.control("hia-job-observation", {"job_id": "owned-fixture"}, cleanup=True)
            self.assertFalse(marker.exists())
            self.assertEqual(jobs.commands, [])

    def test_multiple_owned_jobs_share_one_cleanup_clock_and_keep_failed_cost(self):
        with tempfile.TemporaryDirectory(prefix="hia-native-cleanup-shared-") as temporary:
            root = Path(temporary)
            jobs, marker = self.fixture(root, 0)
            jobs.cleanup_deadline = None
            jobs.before = {}
            jobs.inventory = lambda **kwargs: {
                "one.json": {"query": {"job_id": "one", "delay": 0.02}},
                "two.json": {"query": {"job_id": "two", "delay": 0.8}},
            }
            started = time.monotonic()
            errors = jobs.cancel_owned_pending(
                [{"operation": {"job_id": "one"}}, {"operation": {"job_id": "two"}}],
                deadline=started + 0.30)
            self.assertEqual(len(errors), 1)
            self.assertIn("two.json", errors[0])
            self.assertLess(time.monotonic() - started, 0.45)
            self.assertEqual(len(jobs.commands), 2)
            self.assertEqual(jobs.commands[0]["returncode"], 0)
            self.assertEqual(jobs.commands[1]["returncode"], -signal.SIGKILL)
            self.assertTrue(all(row["exact_child_echild"] for row in jobs.commands))
            self.assertEqual(jobs.commands[0]["shared_cleanup_deadline"],
                             jobs.commands[1]["shared_cleanup_deadline"])


class ActualLoadedControls(unittest.TestCase):
    hepta = None
    output = None
    runtime_source = None

    @classmethod
    def setUpClass(cls):
        if cls.hepta is None:
            raise RuntimeError("--hepta must identify the explicit D4 source for real loaded controls")
        sys.path.insert(0, str(cls.hepta))
        from hepta.hia_program import verify_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        from hepta.hia_safe_core import validate_safe_core_artifact
        from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
        if cls.output is None:
            cls.temporary = tempfile.TemporaryDirectory(prefix="hia-agent-loaded-controls-")
            cls.addClassCleanup(cls.temporary.cleanup)
            cls.root = Path(cls.temporary.name)
        else:
            cls.root = cls.output
            cls.root.mkdir(parents=True, exist_ok=False)
        cls.core = verify_program(add_program(optimized=True, increment=17))
        cls.workload = exhaustive_u8_workload(increment=17)
        # Control-only fixture creation. Production observer never calls these.
        cls.image = emit_program_machine(cls.core)
        cls.final_path = cls.root / "fixture.so"
        compile_program_machine(cls.image, program=cls.core, output=cls.final_path, linker="ld")
        cls.final = cls.final_path.read_bytes()
        cls.validation = validate_safe_core_artifact(cls.core, cls.image.object_bytes, cls.final,
                                                    timeout_ms=observer.SOLVER_TIMEOUT_MS)
        cls.core_path, cls.object_path = cls.root / "fixture.core", cls.root / "fixture.o"
        cls.core_path.write_bytes(cls.core.canonical_bytes)
        cls.object_path.write_bytes(cls.image.object_bytes)
        cls.workload_path = cls.root / "workload.json"
        cls.workload_path.write_bytes(observer.encoded(cls.workload))

    def execute(self, mode):
        code = r'''
import ctypes, importlib.util, json, os, pathlib, sys
from unittest.mock import patch
root, implementation, core_path, object_path, final_path, workload_path, mode = sys.argv[1:]
sys.path.insert(0, root)
spec = importlib.util.spec_from_file_location('observer', implementation)
consumer = importlib.util.module_from_spec(spec)
exec(compile(pathlib.Path(implementation).read_bytes(), implementation, 'exec'), consumer.__dict__)
from hepta.hia_program import verify_program
from hepta.hia_safe_core import validate_safe_core_artifact
from hepta.native_mapping_identity import verify_loaded_symbols
core_raw = pathlib.Path(core_path).read_bytes()
object_raw = pathlib.Path(object_path).read_bytes()
final_raw = pathlib.Path(final_path).read_bytes()
workload = json.loads(pathlib.Path(workload_path).read_bytes())
core = verify_program(core_raw)
if mode == 'bad-elf':
    final_raw = b'notELF' + final_raw[6:]
elif mode == 'wrong-core':
    doc = core.as_dict()
    doc['functions'][0]['blocks'][0]['ops'][0]['attrs']['value'] = 18
    core = verify_program(doc)
try:
    with patch('hepta.hia_program_native.emit_program_machine', side_effect=AssertionError('consumer re-emitted')):
        validation = validate_safe_core_artifact(core, object_raw, final_raw, timeout_ms=15000)
        consumer.validate_audit(validation, core.canonical_bytes, object_raw, final_raw)
        if mode in ('bad-elf', 'wrong-core'):
            raise AssertionError('invalid semantic subject accepted')
        original = consumer.bind_loaded_image
        def tampered(obj, final, export, fd, entry, memory):
            if mode == 'wrong-entry':
                address = ctypes.cast(entry, ctypes.c_void_p).value
                wrong = ctypes.CFUNCTYPE(ctypes.c_uint8, ctypes.c_uint8)(address - 1)
                verify_loaded_symbols(fd, {export: wrong})
                return original(obj, final, export, fd, wrong, memory)
            if mode == 'cow':
                address = ctypes.cast(entry, ctypes.c_void_p).value
                size = os.sysconf('SC_PAGE_SIZE')
                page = address // size * size
                libc = ctypes.CDLL(None, use_errno=True)
                libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
                libc.mprotect.restype = ctypes.c_int
                byte = ctypes.string_at(address, 1)
                assert libc.mprotect(page, size, 3) == 0
                ctypes.memmove(address, bytes([byte[0] ^ 1]), 1)
                assert libc.mprotect(page, size, 5) == 0
                assert os.pread(fd, len(final), 0) == final
                verify_loaded_symbols(fd, {export: entry})
                # This actual private COW change MUST be rejected before any
                # candidate entry is called. The child exits after refusal.
                return original(obj, final, export, fd, entry, memory)
            if mode == 'no-memory':
                with patch.object(memory, 'read', side_effect=PermissionError('controlled missing actual memory')):
                    return original(obj, final, export, fd, entry, memory)
            if mode == 'replaced-memory-fd':
                with open(final_path, 'rb') as ordinary:
                    os.dup2(ordinary.fileno(), memory.fd)
                return original(obj, final, export, fd, entry, memory)
            if mode == 'unsealed':
                with open(final_path, 'rb') as ordinary:
                    return original(obj, final, export, ordinary.fileno(), entry, memory)
            return original(obj, final, export, fd, entry, memory)
        with patch.object(consumer, 'bind_loaded_image', side_effect=tampered):
            result = consumer.observe_image(core.as_dict(), object_raw, final_raw, workload, validation)
        if mode != 'positive':
            raise AssertionError('live mutation accepted')
        assert result['native_calls'] == 256
        assert result['loaded_before'] == result['loaded_after']
        assert result['loaded_before']['exact_live_executable_bytes_observed'] is True
        print(json.dumps({'status':'PASS','native_calls':256,'kernel_policy':result['kernel_policy']}), flush=True)
except (ValueError, OSError) as error:
    if mode == 'positive':
        raise
    print(json.dumps({'status':'REJECTED','mode':mode,'error':str(error)}), flush=True)
'''
        folder = self.root / ("child-" + mode)
        environment = {key: value for key, value in os.environ.items()
            if not key.startswith(("HEPTA_HIA_", "HIA_TRANSPORT_"))
            and key not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME")}
        record = observer.run_child([sys.executable, "-I", "-B", "-c", code, self.hepta,
            HERE / "hia_current_native_agent_loaded.py", self.core_path, self.object_path,
            self.final_path, self.workload_path, mode], folder, cwd=self.root, env=environment)
        result = json.loads((folder / "stdout.raw").read_bytes())
        self.assertTrue(record["exact_child_echild"])
        self.assertLessEqual(record["cleanup_elapsed_seconds"], 3)
        return result

    def test_original_bytes_smt_sealed_full_rx_and_all_256_calls(self):
        result = self.execute("positive")
        self.assertEqual(result["native_calls"], 256)
        self.assertTrue(result["kernel_policy"]["original_policy_unmodified"])

    def test_actual_bad_final_elf_is_refused_before_load(self):
        self.assertEqual(self.execute("bad-elf")["status"], "REJECTED")

    def test_actual_machine_for_changed_core_is_refused_before_load(self):
        self.assertEqual(self.execute("wrong-core")["status"], "REJECTED")

    def test_different_entry_in_same_rx_file_is_refused(self):
        result = self.execute("wrong-entry")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("entry offset", result["error"])

    def test_actual_private_cow_with_unchanged_sealed_file_is_refused(self):
        result = self.execute("cow")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("actual executable mapping bytes differ", result["error"])

    def test_unavailable_actual_memory_cannot_be_replaced_by_file_digest(self):
        self.assertEqual(self.execute("no-memory")["status"], "REJECTED")

    def test_unsealed_descriptor_cannot_replace_the_original_memfd(self):
        self.assertEqual(self.execute("unsealed")["status"], "REJECTED")

    def test_regular_file_cannot_replace_owned_actual_memory_descriptor(self):
        result = self.execute("replaced-memory-fd")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("owned memory capability", result["error"])

    def test_registered_workload_is_complete_and_independent_of_internal_argument_name(self):
        core = self.core.as_dict()
        observer.validate_workload(core, self.workload)
        core["functions"][0]["params"][0]["name"] = "renamed_internal_parameter"
        observer.validate_workload(core, self.workload)
        for change in ("missing", "duplicate", "wrong-result"):
            workload = copy.deepcopy(self.workload)
            if change == "missing":
                workload["cases"].pop()
            elif change == "duplicate":
                workload["cases"][1] = workload["cases"][0]
            else:
                workload["cases"][255]["expected"]["values"] = [0]
            with self.subTest(change=change), self.assertRaises(ValueError):
                observer.validate_workload(self.core.as_dict(), workload)

    def test_sealed_descriptor_has_all_kernel_seals_and_exact_file_extent(self):
        descriptor = observer.seal_image(self.final)
        try:
            self.assertEqual(os.pread(descriptor, len(self.final), 0), self.final)
            with self.assertRaises(OSError):
                os.pwrite(descriptor, b"x", 0)
            with self.assertRaises(OSError):
                os.ftruncate(descriptor, 1)
        finally:
            os.close(descriptor)

    def test_owned_timeout_retains_failure_and_reaps_exact_child(self):
        folder = self.root / "bounded-timeout"
        with self.assertRaisesRegex(ValueError, "did not finish cleanly"):
            observer.run_child([sys.executable, "-I", "-B", "-c", "import time; time.sleep(30)"],
                folder, cwd=self.root, env=os.environ.copy(), wall_seconds=0.1)
        report = json.loads((folder / "process.json").read_bytes())
        self.assertEqual(report["status"], "HOLD")
        self.assertTrue(report["cleanup_confirmed"])
        self.assertTrue(report["exact_child_echild"])
        self.assertLess(report["cleanup_elapsed_seconds"], 3)

    def test_complete_source_admitted_audit_child_path(self):
        runtime = HERE.parent if self.runtime_source is None else self.runtime_source
        product_runtime = subprocess.check_output(["git", "-C", str(runtime), "rev-parse", "HEAD"], text=True).strip()
        product_hepta = subprocess.check_output(["git", "-C", str(self.hepta), "rev-parse", "HEAD"], text=True).strip()
        hepta_tree = subprocess.check_output(["git", "-C", str(self.hepta), "rev-parse", "HEAD^{tree}"], text=True).strip()
        own = HERE / "hia_current_native_agent_loaded.py"
        descriptor = {"hepta": str(self.hepta), "runtime": str(runtime), "product_runtime": product_runtime,
            "product_hepta": product_hepta, "hepta_identity": {"commit": product_hepta, "tree": hepta_tree},
            "cache": str(self.root / "full-child-cache"), "queries": str(self.root / "full-child-queries"),
            "proof_profile": 2, "observer": {"path": str(own), "pin": observer.file_pin(own)},
            "inputs": {name: {"path": str(path), "pin": observer.file_pin(path)} for name, path in
                (("core", self.core_path), ("object", self.object_path), ("final", self.final_path),
                 ("workload", self.workload_path))}}
        path = self.root / "full-child.json"
        observer.save(path, descriptor)
        env = {key: value for key, value in os.environ.items() if not key.startswith(("HEPTA_HIA_", "HIA_TRANSPORT_"))
               and key not in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME")}
        folder = self.root / "complete-source-bound-audit-child"
        observer.run_child([sys.executable, "-I", "-B", own, "--audit-child", path,
                            observer.file_pin(path)["sha256"]], folder, cwd=self.root, env=env)
        result = json.loads((folder / "stdout.raw").read_bytes())
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["python_checker_in_native_wheel"])
        self.assertFalse(result["producer_reemission_used"])
        self.assertEqual(result["proof_profile"], 2)
        self.assertEqual(result["memory_limit_bytes"], 512 << 20)
        self.assertEqual(result["loaded_execution"]["native_calls"], 256)
        queries = result["query_files"]
        self.assertEqual(sum(name.endswith(".smt2") for name in queries), 5)
        self.assertEqual(set(queries), {path.name for path in (self.root / "full-child-queries").iterdir()})
        for row in result["fresh_semantic_validation"]["obligations"]:
            self.assertEqual(queries[row["query_file"]]["sha256"], row["query_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--runtime-source", type=Path)
    args, remaining = parser.parse_known_args()
    ActualLoadedControls.hepta = args.hepta.resolve(strict=True)
    ActualLoadedControls.output = None if args.output is None else args.output.absolute()
    ActualLoadedControls.runtime_source = None if args.runtime_source is None else args.runtime_source.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *remaining])
