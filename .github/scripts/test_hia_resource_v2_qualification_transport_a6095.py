"""Source-only controls: no subprocess, native library, image, target or network call."""
from __future__ import annotations
import ast
import copy
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

AUDIT = {"native_library": 0, "native_symbol": 0, "mmap": 0,
         "subprocess": 0, "exec_or_system": 0, "network": 0, "signals": 0}
def audit(event, args):
    category = None
    if event == "ctypes.dlopen": category = "native_library"
    elif event == "ctypes.dlsym": category = "native_symbol"
    elif event == "mmap.__new__": category = "mmap"
    elif event == "subprocess.Popen": category = "subprocess"
    elif event in ("os.system", "os.exec", "os.posix_spawn"): category = "exec_or_system"
    elif event in ("socket.connect", "socket.connect_ex"): category = "network"
    elif event in ("os.kill", "os.killpg"): category = "signals"
    if category:
        AUDIT[category] += 1
        raise RuntimeError("Source control forbids " + category)
sys.addaudithook(audit)
HERE = Path(__file__).resolve().parent
DRIVER_PATH = HERE / "hia_resource_v2_qualification_transport_a6095.py"
OWNER_PATH = HERE / "hia_resource_v2_transport_owner_a6095.py"
POLICY_PATH = HERE / "hia_resource_v2_qualification_policy_a6095.json"
METHOD_PATH = HERE / "qualify_resource_v2_public_a6095.py"
PLAN_PATH = HERE / "hia_resource_v2_public_plan_a6095.json"
SOURCE_BYTES = {path.name: path.read_bytes() for path in
                (DRIVER_PATH, OWNER_PATH, POLICY_PATH, METHOD_PATH, PLAN_PATH)}
for path in (DRIVER_PATH, OWNER_PATH, METHOD_PATH):
    ast.parse(SOURCE_BYTES[path.name], filename=path.name)
spec = importlib.util.spec_from_file_location("transport_source_under_test", DRIVER_PATH)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
# Only pure validators are compiled. No supervision or ctypes import is loaded.
tree = ast.parse(SOURCE_BYTES[OWNER_PATH.name], filename=OWNER_PATH.name)
wanted = {"phase_seconds", "validate_command", "validate_request", "require", "OwnerFailure"}
selected = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted]
assert {node.name for node in selected} == wanted
O = {"Path": Path, "re": re, "SCHEMA": M.OWNER_SCHEMA, "PHASE_SECONDS": {"compile": 480, "owned": 120},
     "CLEANUP_SECONDS": 3, "TRANSPORT_ENABLED": False, "ENV_KEYS": M.ENV_KEYS,
     "METHOD_BASENAME": M.METHOD_BASENAME, "METHOD_ENABLED_SHA256": M.METHOD_ENABLED_PIN["sha256"]}
exec(compile(ast.Module(body=selected, type_ignores=[]), "<owner-pure-validators>", "exec"), O)
ACTUAL_POLICY = json.loads(SOURCE_BYTES[POLICY_PATH.name])
M.require_policy(ACTUAL_POLICY, execution=ACTUAL_POLICY["enabled"])
POLICY = copy.deepcopy(ACTUAL_POLICY)
POLICY["enabled"] = False
POLICY["approved_environment"] = None

def fixture_owner(phase="compile"):
    return {"schema": M.OWNER_SCHEMA, "phase": phase, "status": "TRANSPORT_PROCESS_COMPLETED",
            "transport_seconds": M.PHASE_SECONDS[phase], "cleanup_seconds": 3,
            "subreaper_enabled": True, "transport_started": True, "returncode": 0,
            "supervisor_returncode": 0, "exit_observed_before_deadline": True,
            "timed_out": False, "interrupted_signals": [], "event_overflow": False,
            "client_interrupted": False, "client_completion_late": False, "client_elapsed_ns": 1,
            "cleanup": {"attempted": True, "complete": True, "observed_echild": True,
                        "leader_reaped": True, "deadline_exceeded": False, "errors": [],
                        "remaining_direct_children": [], "elapsed_ns": 1}}

def fixture_expected():
    return {"method": dict(M.METHOD_ENABLED_PIN), "plan": M.pin(b"fictional reviewed plan\n"),
            "source_manifest": {"fictional/registered.py": "1"*64}}

def fixture_compile(expected=None):
    expected = fixture_expected() if expected is None else expected
    child = {"schema": "hepta.audit.resource-v2-public-build-child.v1",
             "status": "PUBLIC_V2_LINKED_UNEXECUTED", "product_commit": M.SOURCE_COMMIT,
             "product_tree": M.SOURCE_TREE, "source_manifest": expected["source_manifest"],
             "actual_public_entries": {"graph": 1, "module_frontend": 1, "module_object": 1, "resource_linker": 1},
             "target_executed": False, "full_f0_native_execution_pass": False,
             "installed_pass": False, "mcp_pass": False}
    child_raw = M.wire(child)
    return {"schema": M.COMPILE_SCHEMA, "status": M.COMPILE_STATUS,
            "product_commit": M.SOURCE_COMMIT, "product_tree": M.SOURCE_TREE,
            "method": expected["method"], "plan": expected["plan"], "source_map": M.SOURCE_MAP,
            "source_manifest": expected["source_manifest"], "target_executed": False,
            "owned_qualification": "PENDING", "all_input_equivalence_proved": False,
            "build_child": M.pin(child_raw), "child_result": child}, child_raw

def fixture_owned(expected):
    return {"schema": M.OWNED_SCHEMA, "status": M.OWNED_STATUS,
            "product_commit": M.SOURCE_COMMIT, "product_tree": M.SOURCE_TREE,
            "method": expected["method"], "plan": expected["plan"], "source_map": M.SOURCE_MAP,
            "full_input_replaced_by_small_input": False, "all_input_equivalence_proved": False,
            "three_generation_v2_bootstrap": False, "installed_pass": False,
            "mcp_pass": False, "absolute_safety": False,
            "state": {"compile_result": expected["compile_result"], "automatic_retry": False,
                      "native_entry_count": 2, "cases": [
                          {"case": "small-bytesum", "target_outcome": "FINITE_INPUT_COMPILATION_PASS"},
                          {"case": "full-selfhost", "target_outcome": "FINITE_INPUT_COMPILATION_PASS"}]}}

def fixture_args():
    return SimpleNamespace(method=Path("/fictional/qualify_resource_v2_public_a6095.py"),
        source=Path("/fictional/source"), task_root=Path("/fictional/evidence"),
        method_plan=Path("/fictional/plan.json"), source_map=Path("/fictional/map.json"))

def fixture_request(phase="compile"):
    command = M.exact_command(phase, fixture_args(), "a"*64, "b"*64 if phase == "owned" else None)
    folder = "/fictional/transport/" + phase
    return {"schema": M.OWNER_SCHEMA, "phase": phase, "command": command, "cwd": folder,
            "env": {"PATH": "/usr/bin:/bin", "HOME": "/fictional/home", "TMPDIR": "/fictional/tmp",
                    "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
            "stdout_path": folder + "/" + phase + ".stdout",
            "stderr_path": folder + "/" + phase + ".stderr",
            "receipt_path": folder + "/" + phase + ".owner.json",
            "parent_pid": 123, "started_ns": 1,
            "deadline_ns": 1 + M.PHASE_SECONDS[phase]*1000000000,
            "transport_seconds": M.PHASE_SECONDS[phase], "cleanup_seconds": 3,
            "implementation_sha256": "c"*64, "method_sha256": M.METHOD_ENABLED_PIN["sha256"]}

class TransportSourceTests(unittest.TestCase):
    def test_disabled_policy_stops_before_prepare_and_any_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            policy_file = root / "disabled.json"
            raw = M.wire(POLICY)
            M.write_new(policy_file, raw)
            argv = ["--policy", str(policy_file), "--policy-sha256", M.pin(raw)["sha256"],
                    "--transport-sha256", "a"*64, "--source", str(root/"source"),
                    "--task-root", str(root/"new-evidence"), "--method", str(root/M.METHOD_BASENAME),
                    "--method-plan", str(root/"plan"), "--source-map", str(root/"map"),
                    "--transport-owner", str(root/M.OWNER_BASENAME), "--controller-commit", "b"*40,
                    "--run-id", "1", "--run-attempt", "1", "--ref", M.BRANCH]
            with patch.object(M, "prepare", side_effect=AssertionError("must not prepare")) as prepare, \
                    patch.object(M.subprocess, "Popen", side_effect=AssertionError("must not spawn")) as spawn:
                with self.assertRaises(M.Hold):
                    M.main(argv)
                prepare.assert_not_called(); spawn.assert_not_called()
            self.assertFalse((root/"new-evidence").exists())

    def test_enabled_flag_or_observed_hashes_do_not_create_approval(self):
        changed = copy.deepcopy(POLICY)
        changed.update(enabled=True, method=M.METHOD_ENABLED_PIN, transport_owner=M.ENABLED_TRANSPORT_OWNER)
        for approval in (None, {}, {"observed": {"python": "runtime-only-digest"}}, {"schema": "wrong"}):
            with self.subTest(approval=approval):
                changed["approved_environment"] = approval
                with self.assertRaises(M.Hold):
                    M.require_policy(changed)
        self.assertIsNone(POLICY["approved_environment"])

    def test_source_counts_types_and_original_inner_limits_are_closed(self):
        M.require_policy(POLICY, execution=False)
        mutations = [
            ("source_commit", "f"*40), ("source_file_count", 3377.0),
            ("source_bytes", 91439731.0), ("source_authority_files_including_contract", 1179.0),
            ("enabled", 0), ("controller_parent", "e"*40), ("branch", "refs/heads/main"),
            ("all_input_equivalence_proved", 0), ("mcp_qualification", True)]
        for key, value in mutations:
            changed = copy.deepcopy(POLICY); changed[key] = value
            with self.subTest(key=key), self.assertRaises(M.Hold):
                M.require_policy(changed, execution=False)
        for section, key, value in (("inner_limits", "aggregate_region_bytes", 3145728),
                                    ("inner_limits", "cold_qualification_seconds", 480),
                                    ("inner_limits", "target_qualification_seconds", 3),
                                    ("outer_limits", "compile_seconds", 480.0)):
            changed = copy.deepcopy(POLICY); changed[section][key] = value
            with self.subTest(section=section, key=key), self.assertRaises(M.Hold):
                M.require_policy(changed, execution=False)

    def test_new_owner_has_only_two_phase_budgets_and_no_product_schema(self):
        for phase in ("compile", "owned"):
            request = fixture_request(phase)
            self.assertEqual(O["validate_request"](request, "c"*64, execution=False), M.PHASE_SECONDS[phase])
            for seconds in (180, 20, 2, 481, 121, 480.0, True):
                if type(seconds) is int and seconds == M.PHASE_SECONDS[phase]:
                    continue
                changed = copy.deepcopy(request); changed["transport_seconds"] = seconds
                with self.subTest(phase=phase, seconds=seconds), self.assertRaises(O["OwnerFailure"]):
                    O["validate_request"](changed, "c"*64, execution=False)
            changed = copy.deepcopy(request); changed["schema"] = "hepta.hia.cold-process-owner.v1"
            with self.assertRaises(O["OwnerFailure"]):
                O["validate_request"](changed, "c"*64, execution=False)
        for phase in ("build-child", "native", "shell", "", None):
            with self.assertRaises(O["OwnerFailure"]):
                O["phase_seconds"](phase)

    def test_owner_request_rejects_extra_environment_clock_and_path_mutation(self):
        request = fixture_request()
        changes = [("parent_pid", True), ("cleanup_seconds", 3.0),
                   ("deadline_ns", request["deadline_ns"]+1), ("stdout_path", "/fictional/outside"),
                   ("method_sha256", "d"*64)]
        for key, value in changes:
            changed = copy.deepcopy(request); changed[key] = value
            with self.subTest(key=key), self.assertRaises(O["OwnerFailure"]):
                O["validate_request"](changed, "c"*64, execution=False)
        changed = copy.deepcopy(request); changed["env"]["GITHUB_TOKEN"] = "fictional-not-a-credential"
        with self.assertRaises(O["OwnerFailure"]):
            O["validate_request"](changed, "c"*64, execution=False)
        with self.assertRaises(O["OwnerFailure"]):
            O["validate_request"](request, "c"*64, execution=True)

    def test_command_shape_cannot_run_arbitrary_phase_or_missing_predecessor(self):
        for phase in ("compile", "owned"):
            command = fixture_request(phase)["command"]
            self.assertEqual(O["validate_command"](phase, command), command)
            for index, value in ((3, "/fictional/other.py"), (5, "build-child"), (9, "/fictional/../task")):
                changed = command.copy(); changed[index] = value
                with self.subTest(phase=phase, index=index), self.assertRaises(O["OwnerFailure"]):
                    O["validate_command"](phase, changed)
            with self.assertRaises(O["OwnerFailure"]):
                O["validate_command"](phase, command+["--extra"])
        with self.assertRaises(M.Hold):
            M.exact_command("owned", fixture_args(), "a"*64)
        with self.assertRaises(M.Hold):
            M.exact_command("compile", fixture_args(), "a"*64, "b"*64)

    def test_owner_requires_kernel_cleanup_and_both_final_zero_exits(self):
        M.accept_owner(fixture_owner(), "compile")
        mutations = [("returncode", 1), ("returncode", False), ("supervisor_returncode", 1),
                     ("subreaper_enabled", False), ("transport_started", False), ("timed_out", True),
                     ("client_interrupted", True), ("client_completion_late", True),
                     ("event_overflow", True), ("exit_observed_before_deadline", False),
                     ("interrupted_signals", [15]), ("client_elapsed_ns", 485000000000)]
        for key, value in mutations:
            changed = fixture_owner(); changed[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(M.Hold):
                M.accept_owner(changed, "compile")
        for key, value in (("observed_echild", False), ("complete", False), ("leader_reaped", False),
                           ("errors", ["fictional cleanup failure"]), ("remaining_direct_children", [123]),
                           ("elapsed_ns", 3000000000), ("deadline_exceeded", True)):
            changed = fixture_owner(); changed["cleanup"][key] = value
            with self.subTest(cleanup=key), self.assertRaises(M.Hold):
                M.accept_owner(changed, "compile")

    def test_failure_record_overrides_a_complete_success_shaped_compile(self):
        expected = fixture_expected(); result, _ = fixture_compile(expected)
        raw = M.wire(result)
        accepted, actual_pin = M.validate_compile_result(raw, expected, fixture_owner(), failure_present=False)
        self.assertEqual(accepted, result); self.assertEqual(actual_pin, M.pin(raw))
        with self.assertRaises(M.Hold):
            M.validate_compile_result(raw, expected, fixture_owner(), failure_present=True)
        with self.assertRaises(M.Hold):
            M.validate_compile_result(raw, expected, fixture_owner(), failure_present=None)

    def test_compile_gate_refuses_source_method_plan_scope_and_numeric_aliases(self):
        expected = fixture_expected(); value, _ = fixture_compile(expected)
        for key, changed_value in (("product_commit", "f"*40), ("product_tree", "e"*40),
                                   ("method", M.pin(b"another method")), ("plan", M.pin(b"another plan")),
                                   ("source_manifest", {}), ("target_executed", 0),
                                   ("owned_qualification", "PASS"), ("all_input_equivalence_proved", True)):
            changed = copy.deepcopy(value); changed[key] = changed_value
            with self.subTest(key=key), self.assertRaises(M.Hold):
                M.validate_compile_result(M.wire(changed), expected, fixture_owner(), failure_present=False)
        changed = copy.deepcopy(value); changed["method"]["bytes"] = float(changed["method"]["bytes"])
        with self.assertRaises(M.Hold):
            M.validate_compile_result(M.wire(changed), expected, fixture_owner(), failure_present=False)
        changed = copy.deepcopy(value); changed["child_result"]["actual_public_entries"]["graph"] = 1.0
        with self.assertRaises(M.Hold):
            M.validate_compile_result(M.wire(changed), expected, fixture_owner(), failure_present=False)

    def test_complete_child_and_compile_bytes_are_reread_not_marker_accepted(self):
        expected = fixture_expected(); value, child = fixture_compile(expected)
        with tempfile.TemporaryDirectory() as temp:
            task = Path(temp)
            M.write_new(task/"compile-result.json", M.wire(value))
            M.write_new(task/"build-child-result.json", child)
            actual, actual_pin = M.read_compile_gate(task, expected, fixture_owner())
            self.assertEqual(actual, value); self.assertEqual(actual_pin, M.pin(M.wire(value)))
            with (task/"build-child-result.json").open("ab") as stream:
                stream.write(b"\n")
            with self.assertRaises(M.Hold):
                M.read_compile_gate(task, expected, fixture_owner())
            self.assertTrue((task/"compile-result.json").exists())
            self.assertEqual((task/"build-child-result.json").read_bytes(), child+b"\n")

    def test_copied_task_directory_cannot_replace_same_job_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            first, second = Path(temp)/"first", Path(temp)/"copy"
            first.mkdir(mode=0o700); second.mkdir(mode=0o700)
            original = M.private_directory(first)
            M.same_task(original, M.private_directory(first))
            with self.assertRaises(M.Hold):
                M.same_task(original, M.private_directory(second))
            changed = dict(original); changed["ino"] = float(changed["ino"])
            with self.assertRaises(M.Hold):
                M.same_task(original, changed)

    def test_owned_success_requires_both_distinct_full_inputs_and_predecessor(self):
        expected = fixture_expected(); expected["compile_result"] = M.pin(b"original compile result")
        value = fixture_owned(expected)
        accepted, _ = M.validate_owned_result(M.wire(value), expected, fixture_owner("owned"), failure_present=False)
        self.assertEqual(accepted, value)
        mutations = [
            lambda x: x["state"]["cases"].pop(),
            lambda x: x["state"]["cases"][1].update(case="small-bytesum"),
            lambda x: x["state"]["cases"][1].update(target_outcome="CAPACITY_HOLD"),
            lambda x: x["state"].update(compile_result=M.pin(b"copied other task")),
            lambda x: x.update(full_input_replaced_by_small_input=True),
            lambda x: x["state"].update(native_entry_count=2.0),
            lambda x: x.update(installed_pass=True)]
        for mutate in mutations:
            changed = copy.deepcopy(value); mutate(changed)
            with self.assertRaises(M.Hold):
                M.validate_owned_result(M.wire(changed), expected, fixture_owner("owned"), failure_present=False)
        with self.assertRaises(M.Hold):
            M.validate_owned_result(M.wire(value), expected, fixture_owner("owned"), failure_present=True)

    def test_capacity_hold_is_only_a_failed_method_report_not_qualification(self):
        failure = {"schema": "hepta.audit.resource-v2-public-failure.v1", "status": "HOLD",
                   "native_qualification": False, "automatic_retry": False,
                   "completed": {"cases": [
                       {"case": "small-bytesum", "target_outcome": "FINITE_INPUT_COMPILATION_PASS"},
                       {"case": "full-selfhost", "target_outcome": "CAPACITY_HOLD"}]}}
        self.assertEqual(M.failure_status(failure), "CAPACITY_HOLD")
        self.assertIs(failure["native_qualification"], False)
        self.assertEqual(M.INNER_LIMITS["aggregate_region_bytes"], 2097152)
        self.assertEqual(466227+1048576+582349, 2097152)
        self.assertEqual(673413-582349, 91064)
        changed = copy.deepcopy(failure); changed["native_qualification"] = True
        self.assertEqual(M.failure_status(changed), "FAILED_OR_UNCONFIRMED")
        changed = copy.deepcopy(failure); changed["completed"]["cases"].pop()
        self.assertEqual(M.failure_status(changed), "FAILED_OR_UNCONFIRMED")

    def test_complete_file_custody_rejects_hash_mode_symlink_and_hardlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"record.json"
            raw = b"source-only fixture\n"
            M.write_new(path, raw); expected = M.pin(raw)
            self.assertEqual(M.read_regular(path, 1024, expected, private=True)[0], raw)
            with path.open("ab") as stream: stream.write(b"x")
            with self.assertRaises(M.Hold): M.read_regular(path, 1024, expected, private=True)
            path.write_bytes(raw); path.chmod(0o666)
            with self.assertRaises(M.FileRefusal) as refusal: M.read_regular(path, 1024, expected, private=True)
            self.assertEqual(refusal.exception.observation["failed_conditions"], ["group_or_other_writable"])
            self.assertIs(refusal.exception.observation["identity_accepted"], False)
            self.assertIs(refusal.exception.observation["file_body_read"], False)
            self.assertIsNone(refusal.exception.observation["accepted_sha256"])
            path.chmod(0o600)
            alias = Path(temp)/"alias"; os.link(path, alias)
            with self.assertRaises(M.Hold): M.read_regular(path, 1024, expected, private=True)
            alias.unlink()
            symbolic = Path(temp)/"symbolic"; symbolic.symlink_to(path)
            with self.assertRaises(M.Hold): M.read_regular(symbolic, 1024, expected, private=True)

    def test_clean_environment_does_not_accept_ambient_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            home, temporary = Path(temp)/"home", Path(temp)/"tmp"
            home.mkdir(mode=0o700); temporary.mkdir(mode=0o700)
            environment = {"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(temporary),
                           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
            with patch.dict(os.environ, environment, clear=True):
                self.assertEqual(M.clean_environment(), environment)
            for key in ("GITHUB_TOKEN", "PYTHONPATH", "HEPTA_HIA_TEST_OVERRIDE"):
                with patch.dict(os.environ, dict(environment, **{key: "fictional"}), clear=True):
                    with self.assertRaises(M.Hold):
                        M.clean_environment()

    def test_old_python_plan_cannot_be_transferred_to_hosted_observation(self):
        plan = json.loads(SOURCE_BYTES[PLAN_PATH.name])
        policy = copy.deepcopy(POLICY)
        policy["method"] = M.METHOD_ENABLED_PIN
        policy["approved_environment"] = {"python": {"version": "3.14.10", "jsonschema_version": "4.26.0",
                                                    "executable": {"bytes": 512, "sha256": "e"*64}}}
        plan.update(execution_enabled=True, method=M.METHOD_ENABLED_PIN)
        plan["python"]["version"] = "3.14.4"
        with self.assertRaises(M.Hold):
            M.validate_method_plan(plan, policy)
        plan["python"] = copy.deepcopy(policy["approved_environment"]["python"])
        M.validate_method_plan(plan, policy)
        plan["python"]["executable"]["bytes"] = 512.0
        with self.assertRaises(M.Hold):
            M.validate_method_plan(plan, policy)

    def test_slow_final_write_is_not_success_and_preserves_written_record(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"result.json"
            original_save = M.save
            clock = [1.0]
            def slow_save(target, value):
                result = original_save(target, value); clock[0] = 10.0
                return result
            with patch.object(M.time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(M, "save", side_effect=slow_save), redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(M.Hold):
                    M.finish(path, {"status": "fictional success"}, 10.0)
            self.assertEqual(json.loads(path.read_bytes())["status"], "fictional success")
            self.assertEqual(output.getvalue(), "")

    def test_slow_final_flush_is_not_success_and_preserves_record_and_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"result.json"; clock = [1.0]
            class SlowFlush(io.StringIO):
                def flush(self):
                    super().flush(); clock[0] = 10.0
            output = SlowFlush()
            with patch.object(M.time, "monotonic", side_effect=lambda: clock[0]), redirect_stdout(output):
                with self.assertRaises(M.Hold):
                    M.finish(path, {"status": "fictional success"}, 10.0)
            self.assertEqual(json.loads(path.read_bytes())["status"], "fictional success")
            self.assertEqual(json.loads(output.getvalue())["status"], "fictional success")

    def test_raw_request_receipt_join_rejects_changed_method_and_failure_status(self):
        phase = "compile"; command = fixture_request()["command"]
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            request = fixture_request()
            request.update(cwd=str(folder), parent_pid=os.getpid(),
                stdout_path=str(folder/"compile.stdout"), stderr_path=str(folder/"compile.stderr"),
                receipt_path=str(folder/"compile.owner.json"))
            request_raw = M.wire(request)
            raw_owner = fixture_owner()
            client = {key: raw_owner.pop(key) for key in
                      ("supervisor_returncode", "client_interrupted", "client_completion_late", "client_elapsed_ns")}
            raw_owner.update(parent_pid=os.getpid(), supervisor_pid=123, request_sha256=M.pin(request_raw)["sha256"],
                implementation_sha256="c"*64, scope="fixed-method outer lifecycle only",
                original_product_owner_unchanged=M.PRODUCT_OWNER["git_blob"])
            receipt_raw = M.wire(raw_owner)
            returned = dict(raw_owner, **client, receipt_sha256=M.pin(receipt_raw)["sha256"])
            data = {".stdout": b"", ".stderr": b"", ".owner.json": receipt_raw,
                    ".owner.json.request.json": request_raw,
                    ".owner.json.stdout.log": b"", ".owner.json.stderr.log": b""}
            for suffix, raw in data.items(): M.write_new(folder/(phase+suffix), raw)
            owner_module = SimpleNamespace(validate_request=O["validate_request"])
            kwargs = (folder, phase, owner_module, returned, command, request["env"],
                      {"sha256": "c"*64}, {"sha256": M.METHOD_ENABLED_PIN["sha256"]})
            records = M.read_phase_originals(*kwargs)
            self.assertEqual(records[".owner.json"], M.pin(receipt_raw))
            changed = dict(request, method_sha256="e"*64)
            (folder/"compile.owner.json.request.json").write_bytes(M.wire(changed))
            with self.assertRaises((M.Hold, O["OwnerFailure"])): M.read_phase_originals(*kwargs)
            (folder/"compile.owner.json.request.json").write_bytes(request_raw)
            changed_owner = dict(raw_owner, status="TRANSPORT_FAILED")
            changed_raw = M.wire(changed_owner)
            (folder/"compile.owner.json").write_bytes(changed_raw)
            returned["receipt_sha256"] = M.pin(changed_raw)["sha256"]
            with self.assertRaises(M.Hold): M.read_phase_originals(*kwargs)


class GitQueryLifecycleSourceTests(unittest.TestCase):
    def scenario(self, *, timeout=False, late_exit=False, already_reaped=False,
                 lost_child=False, wrong_group=False, cleanup_timeout=False,
                 number_reused=False, cleanup_late=False, observe_error=False):
        events = []
        clock = [5.0 if timeout or late_exit else 0.0]
        process = SimpleNamespace(pid=4242, returncode=0 if already_reaped else None)
        waits = [0]
        def observe(which, pid, flags):
            events.append(("observe", process.returncode))
            self.assertEqual((which, pid), (M.os.P_PID, process.pid))
            self.assertEqual(flags, M.os.WEXITED | M.os.WNOHANG | M.os.WNOWAIT)
            self.assertIsNone(process.returncode)
            waits[0] += 1
            if lost_child and waits[0] == 2:
                raise ChildProcessError("fictional child already collected elsewhere")
            if observe_error and waits[0] == 1:
                raise RuntimeError("fictional observation transport error")
            return None if timeout else SimpleNamespace(si_pid=process.pid)
        def terminate(pid, number):
            events.append(("signal", number, process.returncode))
            self.assertEqual(pid, process.pid)
            if number == M.signal.SIGKILL:
                self.assertIsNone(process.returncode, "a destructive signal followed reap")
                self.assertGreaterEqual(waits[0], 2)
                return
            self.assertEqual(number, 0, "only one held group-termination signal is allowed")
            self.assertIsNotNone(process.returncode)
            if not number_reused:
                raise ProcessLookupError("fictional numeric group is absent")
        def reap(*, timeout):
            events.append(("reap", timeout))
            self.assertTrue(any(e[:2] == ("signal", M.signal.SIGKILL) for e in events))
            self.assertIsNone(process.returncode)
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, M.OUTER_LIMITS["query_cleanup_seconds"])
            if cleanup_timeout:
                raise M.subprocess.TimeoutExpired("fictional-query", timeout)
            process.returncode = -9 if timeout_case else 0
            clock[0] += 3.0 if cleanup_late else 0.001
            return process.returncode
        timeout_case = timeout
        process.wait = reap
        with patch.object(M.os, "waitid", side_effect=observe), \
                patch.object(M.os, "getpgid", return_value=process.pid + int(wrong_group)), \
                patch.object(M.os, "getsid", return_value=process.pid), \
                patch.object(M.os, "killpg", side_effect=terminate), \
                patch.object(M.signal, "getsignal", return_value=M.signal.SIG_DFL), \
                patch.object(M.sys, "platform", "linux"), \
                patch.object(M.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(M.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0]+seconds)):
            result = M.observe_git_query(process, 5.0)
        return result, events

    def test_normal_exit_terminates_original_group_before_reaping(self):
        result, events = self.scenario()
        self.assertTrue(result["exit_observed_before_deadline"])
        self.assertTrue(result["cleanup_confirmed"])
        self.assertTrue(result["leader_waitable_at_group_signal"])
        destructive = next(i for i,e in enumerate(events) if e[:2] == ("signal", M.signal.SIGKILL))
        reaped = next(i for i,e in enumerate(events) if e[0] == "reap")
        self.assertLess(destructive, reaped)
        self.assertFalse(result["timed_out"])
        self.assertEqual(result["errors"], [])

    def test_timeout_and_late_terminal_observation_are_not_success(self):
        for settings in ({"timeout": True}, {"late_exit": True}):
            with self.subTest(settings=settings):
                result, events = self.scenario(**settings)
                self.assertTrue(result["timed_out"])
                self.assertFalse(result["exit_observed_before_deadline"])
                self.assertTrue(result["cleanup_confirmed"])
                self.assertTrue(any(e[0] == "reap" for e in events))

    def test_reaped_or_lost_child_has_no_group_signal_authority(self):
        for settings in ({"already_reaped": True}, {"lost_child": True}):
            with self.subTest(settings=settings):
                result, events = self.scenario(**settings)
                self.assertFalse(result["cleanup_confirmed"])
                self.assertFalse(result["leader_waitable_at_group_signal"])
                self.assertFalse(any(e[0] == "signal" for e in events))
                self.assertTrue(result["errors"])

    def test_changed_process_group_is_not_signalled_by_cached_pid(self):
        result, events = self.scenario(wrong_group=True)
        self.assertFalse(result["cleanup_confirmed"])
        self.assertFalse(result["group_termination_attempted"])
        self.assertFalse(any(e[0] == "signal" for e in events))
        self.assertTrue(result["errors"])

    def test_reap_timeout_retains_failure_without_followup_group_kill(self):
        result, events = self.scenario(cleanup_timeout=True)
        self.assertFalse(result["cleanup_confirmed"])
        self.assertFalse(result["leader_reaped"])
        self.assertEqual([e[1] for e in events if e[0] == "signal"], [M.signal.SIGKILL])
        self.assertIn("TimeoutExpired", " ".join(result["errors"]))

    def test_reused_numeric_group_after_reap_is_only_a_conservative_refusal(self):
        result, events = self.scenario(number_reused=True)
        self.assertTrue(result["leader_reaped"])
        self.assertFalse(result["numeric_group_absent_after_reap"])
        self.assertFalse(result["cleanup_confirmed"])
        self.assertEqual([e[1] for e in events if e[0] == "signal"], [M.signal.SIGKILL, 0])
        self.assertIsNone(next(e[2] for e in events if e[:2] == ("signal", M.signal.SIGKILL)))

    def test_late_cleanup_stays_failed_even_with_reap_and_absent_group(self):
        result, events = self.scenario(cleanup_late=True)
        self.assertTrue(result["leader_reaped"])
        self.assertTrue(result["numeric_group_absent_after_reap"])
        self.assertTrue(result["cleanup_late"])
        self.assertFalse(result["cleanup_confirmed"])

    def test_initial_observation_error_is_retained_after_safe_cleanup(self):
        result, events = self.scenario(observe_error=True)
        self.assertTrue(result["leader_waitable_at_group_signal"])
        self.assertTrue(result["leader_reaped"])
        self.assertFalse(result["cleanup_confirmed"])
        self.assertFalse(result["exit_observed_before_deadline"])
        self.assertIn("fictional observation transport error", " ".join(result["errors"]))


QUERY_EXPECTED = [
    "test_normal_exit_terminates_original_group_before_reaping",
    "test_timeout_and_late_terminal_observation_are_not_success",
    "test_reaped_or_lost_child_has_no_group_signal_authority",
    "test_changed_process_group_is_not_signalled_by_cached_pid",
    "test_reap_timeout_retains_failure_without_followup_group_kill",
    "test_reused_numeric_group_after_reap_is_only_a_conservative_refusal",
    "test_late_cleanup_stays_failed_even_with_reap_and_absent_group",
    "test_initial_observation_error_is_retained_after_safe_cleanup",
]


EXPECTED = [
    "test_disabled_policy_stops_before_prepare_and_any_process",
    "test_enabled_flag_or_observed_hashes_do_not_create_approval",
    "test_source_counts_types_and_original_inner_limits_are_closed",
    "test_new_owner_has_only_two_phase_budgets_and_no_product_schema",
    "test_owner_request_rejects_extra_environment_clock_and_path_mutation",
    "test_command_shape_cannot_run_arbitrary_phase_or_missing_predecessor",
    "test_owner_requires_kernel_cleanup_and_both_final_zero_exits",
    "test_failure_record_overrides_a_complete_success_shaped_compile",
    "test_compile_gate_refuses_source_method_plan_scope_and_numeric_aliases",
    "test_complete_child_and_compile_bytes_are_reread_not_marker_accepted",
    "test_copied_task_directory_cannot_replace_same_job_identity",
    "test_owned_success_requires_both_distinct_full_inputs_and_predecessor",
    "test_capacity_hold_is_only_a_failed_method_report_not_qualification",
    "test_complete_file_custody_rejects_hash_mode_symlink_and_hardlink",
    "test_clean_environment_does_not_accept_ambient_credentials",
    "test_old_python_plan_cannot_be_transferred_to_hosted_observation",
    "test_slow_final_write_is_not_success_and_preserves_written_record",
    "test_slow_final_flush_is_not_success_and_preserves_record_and_marker",
    "test_raw_request_receipt_join_rejects_changed_method_and_failure_status"
]

class Recorded(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs); self.seen = []; self.passed = []
    def startTest(self, test):
        self.seen.append(test.id()); super().startTest(test)
    def addSuccess(self, test):
        self.passed.append(test.id()); super().addSuccess(test)

def main():
    if sys.argv[1:] not in (["--source-controls"], ["--query-lifecycle-controls"]):
        raise SystemExit("only --source-controls or --query-lifecycle-controls is supported")
    if (set(unittest.defaultTestLoader.getTestCaseNames(TransportSourceTests)) != set(EXPECTED)
            or set(unittest.defaultTestLoader.getTestCaseNames(GitQueryLifecycleSourceTests)) != set(QUERY_EXPECTED)):
        raise ValueError("the reviewed Source case sets changed")
    query_only = sys.argv[1:] == ["--query-lifecycle-controls"]
    selected = [(GitQueryLifecycleSourceTests, name) for name in sorted(QUERY_EXPECTED)]
    if not query_only:
        selected = [(TransportSourceTests, name) for name in sorted(EXPECTED)] + selected
    count = len(selected)
    before = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2, resultclass=Recorded).run(
        unittest.TestSuite(cls(name) for cls,name in selected))
    elapsed = time.monotonic() - before
    unchanged = all((HERE/name).read_bytes() == raw for name,raw in SOURCE_BYTES.items())
    report = {"schema": "hepta.audit.resource-v2-transport-source-controls.v1",
              "tests_run": result.testsRun, "seen": result.seen, "passed": result.passed,
              "selected_scope": "query-lifecycle8" if query_only else "transport19-plus-query8",
              "actual_os_processes_or_signals_in_controls": False,
              "errors": len(result.errors), "failures": len(result.failures), "skips": len(result.skipped),
              "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses),
              "elapsed_seconds": elapsed, "source_unchanged": unchanged, "audit": AUDIT,
              "environment_observation_performed": False, "native_or_compiler_executed": False,
              "file_policy_enabled": ACTUAL_POLICY["enabled"],
              "file_policy_approved_environment_is_null": ACTUAL_POLICY["approved_environment"] is None,
              "hia_qualification": False, "runtime": sys.version}
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    accepted = (result.wasSuccessful() and result.testsRun == count
                and len(result.seen) == len(set(result.seen)) == count
                and set(result.seen) == set(result.passed)
                and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses
                and not any(AUDIT.values()) and unchanged and elapsed < 60)
    return 0 if accepted else 1

if __name__ == "__main__":
    raise SystemExit(main())
