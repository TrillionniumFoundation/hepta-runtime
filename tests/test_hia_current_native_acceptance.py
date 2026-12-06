"""Refusal controls for the current installed-native consumer's evidence boundary."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock


PATH = Path(__file__).with_name("hia_current_native_acceptance.py")
SPEC = importlib.util.spec_from_file_location("current_native_consumer", PATH)
consumer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(consumer)
HEAD = "a" * 40


def defaults():
    cases = []
    for name, supplied in (("omitted", False), ("explicit-false", True)):
        cases.append({"name": name, "config_settings_supplied": supplied,
            "config_settings": {"hia.reference-wheel": "false"} if supplied else None,
            "qualified_first_cold_reused": supplied,
            "actual_native_adapter_calls": [{"returned": True}], "observed_reference_calls": [],
            "actual_cold": consumer.pin(b"cold"), "actual_compiler": consumer.pin(b"compiler"),
            "ordinary_installation": {"returncode": 0, "stderr": {"bytes": 0}},
            "artifact_gate": {"passed": True,
                "scope": "COMPLETE_NATIVE_WHEEL_PIP_INSTALL_AND_ORIGINAL_7_CLI",
                "all_installed_native_members_identical": True, "no_hosted_runtime_files": True,
                "terminal_inputs_unchanged": True, "original_cli_cases": 7,
                "cli": [{"equal": True} for _ in range(7)]}})
    return {"schema": "hepta.hia.native-default-pep517-install-qualification.v1",
        "scope": "ACTUAL_PUBLIC_PEP517_DEFAULT_AND_FALSE_NATIVE_BUILDS", "source_head": HEAD,
        "passed": True, "public_default_calls": 2, "actual_native_builds": 2,
        "reference_build_called": False, "terminal_source_unchanged": True, "cases": cases}


def distribution():
    return {"schema": "hepta.hia.native-distribution-build.v1", "passed": True,
        "scope": "distribution", "source": "/source", "output": "/result", "cold_fresh": False,
        "native_distribution_qualified": True, "source_and_inputs_unchanged": True,
        "installed_rebuild_equal": True, "installed_verify_passed": True,
        "whole_worker_or_public_qualification_claimed": False,
        "stages": [{"name": name, "wall_limit_seconds": seconds,
            "cleanup_wall_limit_seconds": 3, "executed": name != "cold"}
            for name, seconds in consumer.NATIVE_STAGES]}


def metadata():
    row = {"accepted_unix_ms": 1, "elapsed_ms": 2, "request_id": "original",
           "state": "completed", "tool_name": "hia_context"}
    common = {"automatic_operation_retry": False, "history_is_live": True,
              "requests": [row], "next_after_id": None}
    history = [{**copy.deepcopy(common), "cross_session_resume": False,
                "session_scope": "native_mcp_session_only"}]
    archive = [{**copy.deepcopy(common), "contains_parameters_or_output": False,
                "archive_retention": "no_automatic_metadata_eviction", "total": 1}]
    usage = {"schema": "hepta-private-usage-v1", "contains_parameters_or_output": False,
             "scope": "same_verified_credential_or_native_session",
             "first_accepted_unix_ms": 1, "last_accepted_unix_ms": 1,
             "total_requests": 1, "tool_counts": {"hia_context": 1},
             "active": 0, "completed": 1, "failed": 0, "unknown": 0}
    return history, archive, usage


class AdmissionControls(unittest.TestCase):
    def test_complete_default_false_pair_is_admitted(self):
        self.assertEqual(len(consumer.validate_default_report(defaults(), HEAD)), 2)

    def test_old_source_partial_build_or_reference_builder_is_refused(self):
        for field, value in (("source_head", "b" * 40), ("actual_native_builds", 1),
                             ("reference_build_called", True), ("passed", False),
                             ("terminal_source_unchanged", False)):
            with self.subTest(field=field):
                value_report = defaults()
                value_report[field] = value
                with self.assertRaises(ValueError):
                    consumer.validate_default_report(value_report, HEAD)

    def test_false_case_cannot_reuse_an_unqualified_or_different_cold(self):
        for field, value in (("qualified_first_cold_reused", False),
                             ("actual_cold", consumer.pin(b"different")),
                             ("actual_compiler", consumer.pin(b"different")),
                             ("observed_reference_calls", [{"called": True}])):
            with self.subTest(field=field):
                value_report = defaults()
                value_report["cases"][1][field] = value
                with self.assertRaises(ValueError):
                    consumer.validate_default_report(value_report, HEAD)

    def test_partial_install_and_cli_subset_are_not_success(self):
        for field, value in (("cli", [{"equal": True}]),
                             ("cli", [{"equal": True}] * 6 + [{"equal": False}]),
                             ("terminal_inputs_unchanged", False),
                             ("all_installed_native_members_identical", False),
                             ("no_hosted_runtime_files", False),
                             ("scope", "mocked-default-caller")):
            with self.subTest(field=field):
                value_report = defaults()
                value_report["cases"][0]["artifact_gate"][field] = value
                with self.assertRaises(ValueError):
                    consumer.validate_default_report(value_report, HEAD)

    def test_all_native_stages_keep_original_budgets(self):
        value = distribution()
        self.assertEqual(len(consumer.validate_distribution_receipt(value, Path("/source"), Path("/result"))), 8)
        for index in range(8):
            changed = copy.deepcopy(value)
            changed["stages"][index]["wall_limit_seconds"] += 1
            with self.subTest(stage=index), self.assertRaises(ValueError):
                consumer.validate_distribution_receipt(changed, Path("/source"), Path("/result"))

    def test_skipped_rebuild_and_false_full_scope_are_refused(self):
        for field in ("installed_rebuild_equal", "installed_verify_passed", "source_and_inputs_unchanged"):
            value = distribution()
            value[field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                consumer.validate_distribution_receipt(value, Path("/source"), Path("/result"))
        value = distribution()
        value["stages"][6]["executed"] = False
        with self.assertRaises(ValueError):
            consumer.validate_distribution_receipt(value, Path("/source"), Path("/result"))

    def test_json_duplicates_nonfinite_and_boolean_extent_are_refused(self):
        for raw in (b'{"a":1,"a":1}', b'{"a":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                consumer.read_json(raw)
        with self.assertRaises(ValueError):
            consumer.content({"bytes": True, "sha256": "a" * 64})

    def test_complete_metadata_pages_have_independent_usage_readback(self):
        result = consumer.validate_audit(*metadata())
        self.assertEqual(result, {"retained_requests": 1, "tool_counts": {"hia_context": 1}})

    def test_incomplete_pages_duplicates_parameters_and_wrong_counts_are_refused(self):
        history, archive, usage = metadata()
        variations = []
        changed = copy.deepcopy(archive)
        changed[0]["next_after_id"] = "original"
        variations.append((history, changed, usage))
        changed = copy.deepcopy(archive)
        changed[0]["requests"] *= 2
        variations.append((history, changed, usage))
        changed = copy.deepcopy(archive)
        changed[0]["requests"][0]["arguments"] = {"private": True}
        variations.append((history, changed, usage))
        variations.append((history, archive, {**usage, "tool_counts": {"hia_emit": 1}}))
        variations.append((history, archive, {**usage, "total_requests": 2}))
        variations.append((history, archive, {**usage, "active": 1, "completed": 0}))
        for index, args in enumerate(variations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                consumer.validate_audit(*args)


class TerminalDeadlineControls(unittest.TestCase):
    def test_terminal_witness_must_return_inside_original_thirty_seconds(self):
        query = {"job_id": "original"}
        for returned, accepted in ((29.999, True), (30.0, False), (30.001, False)):
            observe = mock.Mock(return_value={"terminal_publication_confirmed": True})
            with self.subTest(returned=returned), \
                    mock.patch.object(consumer.time, "monotonic", side_effect=[0, 0, 0.05, returned]), \
                    mock.patch.object(consumer.time, "sleep"):
                if accepted:
                    self.assertTrue(consumer.wait_native_terminal(query, observe)["terminal_publication_confirmed"])
                else:
                    with self.assertRaisesRegex(ValueError, "exceeded its observation deadline"):
                        consumer.wait_native_terminal(query, observe)
            observe.assert_called_once_with(query)

    def test_poll_delay_cannot_start_an_observation_after_the_deadline(self):
        observe = mock.Mock(return_value={"terminal_publication_confirmed": True})
        with mock.patch.object(consumer.time, "monotonic", side_effect=[0, 29.99, 30.04]), \
                mock.patch.object(consumer.time, "sleep") as sleep:
            with self.assertRaisesRegex(ValueError, "observation deadline elapsed"):
                consumer.wait_native_terminal({"job_id": "original"}, observe)
        sleep.assert_called_once_with(0.05)
        observe.assert_not_called()


class OwnedControlTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-native-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def test_isolated_child_imports_exact_selected_module_and_writes_no_cache(self):
        source = self.root / "source"
        (source / "tools").mkdir(parents=True)
        (source / "tools/probe.py").write_text(
            "import json,sys\nprint(json.dumps({'isolated':sys.flags.isolated,"
            "'bytecode':sys.dont_write_bytecode,'args':sys.argv[1:],'file':__file__}))\n")
        command = consumer.isolated_module_command(source, "tools.probe", self.root / "cache", ["one"])
        result = subprocess.run(command, check=True, capture_output=True, timeout=10,
                                cwd=self.root, env={**os.environ, "PYTHONPATH": "/wrong-source"})
        value = json.loads(result.stdout)
        self.assertEqual((value["isolated"], value["bytecode"], value["args"]), (1, True, ["one"]))
        self.assertEqual(value["file"], str(source / "tools/probe.py"))
        self.assertFalse(list(self.root.rglob("*.pyc")))

    def test_capture_keeps_original_input_output_and_exit(self):
        row = consumer.capture_owned([sys.executable, "-I", "-B", "-c",
            "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read());sys.stderr.write('e')"],
            self.root, "actual", cwd=self.root, env=dict(os.environ), timeout=10, packet=b"original")
        self.assertEqual(row["stdin"], consumer.pin(b"original"))
        self.assertEqual(row["stdout"], consumer.pin(b"original"))
        self.assertEqual(row["stderr"], consumer.pin(b"e"))
        self.assertEqual(row["exit_code"], 0)
        self.assertFalse(row["automatic_retry"])
        self.assertTrue(row["output_finalized"])
        self.assertEqual(row["owner"]["closure_proof"], "waitpid_echild")

    def test_deadline_is_failure_and_original_child_is_reaped(self):
        command = [sys.executable, "-I", "-B", "-c", "import time;time.sleep(10)"]
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            consumer.capture_owned(command,
                self.root, "deadline", cwd=self.root, env=dict(os.environ), timeout=0.1)
        self.assertEqual(caught.exception.cmd, command)
        row = json.loads((self.root / "deadline.command.json").read_bytes())
        self.assertTrue(row["timed_out"])
        self.assertNotEqual(row["exit_code"], 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(row["pid"], os.WNOHANG)

    def descendant_command(self, *, detach=False, ignore_term=False, leader_wait=False):
        # The ready pipe makes the leader wait for the actual descendant's
        # signal disposition, identity file and output before exiting.
        code = """import json,os,signal,sys,time
from pathlib import Path
read,write=os.pipe()
child=os.fork()
if not child:
    os.close(read)
    if sys.argv[1]=='True':
        os.setsid()
        if os.fork():
            os._exit(0)
    def terminal(number, frame):
        os.write(1,b'child terminal stdout\\n')
        os.write(2,b'child terminal stderr\\n')
        os._exit(0)
    signal.signal(signal.SIGTERM, signal.SIG_IGN if sys.argv[2]=='True' else terminal)
    pid=os.getpid()
    raw=Path('/proc/%d/stat'%pid).read_text()
    fields=raw[raw.rfind(')')+2:].split()
    Path('descendant.json').write_text(json.dumps({'pid':pid,'start_time_ticks':int(fields[19])}))
    os.write(1,b'child ready\\n')
    os.write(write,b'1')
    os.close(write)
    while True:
        time.sleep(1)
os.close(write)
os.read(read,1)
os.close(read)
if sys.argv[3]=='True':
    time.sleep(30)
os._exit(0)
"""
        return [sys.executable, "-I", "-B", "-c", code,
                str(detach), str(ignore_term), str(leader_wait)]

    def assert_owned_tree_closed(self, label):
        row = json.loads((self.root / (label + ".command.json")).read_bytes())
        owned = row["owner"]
        self.assertTrue(row["output_finalized"])
        self.assertEqual(row["owner_exit_code"], 0)
        self.assertTrue(owned["owned_tree_empty"])
        self.assertEqual(owned["closure_proof"], "waitpid_echild")
        identity = json.loads((self.root / "descendant.json").read_bytes())
        path = Path(f"/proc/{identity['pid']}/stat")
        if path.exists():
            raw = path.read_text()
            self.assertNotEqual(int(raw[raw.rfind(")") + 2:].split()[19]),
                                identity["start_time_ticks"])
        with self.assertRaises(ChildProcessError):
            os.waitpid(row["owner_pid"], os.WNOHANG)
        for sent in owned["signals"]:
            self.assertEqual(sent["delivery"], "pidfd")
            self.assertEqual(sent["identity"]["parent_pid"], row["owner_pid"])
        for name in ("stdout", "stderr"):
            self.assertEqual(row[name], consumer.pin((self.root / (label + "." + name)).read_bytes()))
        return row

    def test_zero_leader_with_live_child_is_rejected_after_final_output_and_closure(self):
        unrelated = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time;time.sleep(30)"])
        try:
            with self.assertRaisesRegex(ValueError, "left local descendants"):
                consumer.capture_owned(self.descendant_command(), self.root, "leaked",
                    cwd=self.root, env=dict(os.environ), timeout=15)
            row = self.assert_owned_tree_closed("leaked")
            self.assertEqual(row["exit_code"], 0)
            self.assertTrue(row["owner"]["descendants_after_leader_exit"])
            self.assertEqual((self.root / "leaked.stdout").read_bytes(),
                             b"child ready\nchild terminal stdout\n")
            self.assertEqual((self.root / "leaked.stderr").read_bytes(), b"child terminal stderr\n")
            self.assertIsNone(unrelated.poll())
        finally:
            if unrelated.poll() is None:
                unrelated.kill()
            unrelated.wait(timeout=5)

    def test_double_fork_setsid_term_ignorer_is_killed_and_reaped_without_pass(self):
        with self.assertRaisesRegex(ValueError, "left local descendants"):
            consumer.capture_owned(self.descendant_command(detach=True, ignore_term=True),
                self.root, "escaped", cwd=self.root, env=dict(os.environ), timeout=25)
        row = self.assert_owned_tree_closed("escaped")
        self.assertEqual(row["exit_code"], 0)
        self.assertIn(signal.SIGKILL, [sent["signal"] for sent in row["owner"]["signals"]])
        self.assertGreaterEqual(row["owner"]["reaped_descendants"], 2)

    def test_timeout_reaps_actual_leader_and_escaped_descendants(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            consumer.capture_owned(self.descendant_command(detach=True, leader_wait=True),
                self.root, "tree-timeout", cwd=self.root, env=dict(os.environ), timeout=0.5)
        row = self.assert_owned_tree_closed("tree-timeout")
        self.assertTrue(row["timed_out"])
        self.assertTrue(row["owner"]["cancelled"])
        self.assertNotEqual(row["exit_code"], 0)

    def test_controller_interruption_reaps_actual_descendant_tree(self):
        stop = threading.Event()
        def interrupt_after_fork():
            deadline = time.monotonic() + 5
            while not stop.wait(0.01) and time.monotonic() < deadline:
                if (self.root / "descendant.json").exists():
                    os.kill(os.getpid(), signal.SIGINT)
                    return
        def interrupted(number, frame):
            raise KeyboardInterrupt("original controller interruption")
        previous = signal.signal(signal.SIGINT, interrupted)
        interrupter = threading.Thread(target=interrupt_after_fork)
        interrupter.start()
        try:
            with self.assertRaisesRegex(KeyboardInterrupt, "original controller interruption"):
                consumer.capture_owned(self.descendant_command(detach=True, leader_wait=True),
                    self.root, "interrupted", cwd=self.root, env=dict(os.environ), timeout=10)
        finally:
            stop.set()
            interrupter.join(timeout=5)
            signal.signal(signal.SIGINT, previous)
        row = self.assert_owned_tree_closed("interrupted")
        self.assertFalse(row["timed_out"])
        self.assertTrue(row["owner"]["cancelled"])
        self.assertEqual(row["error"]["type"], "KeyboardInterrupt")

    def test_large_binary_stdin_and_early_nonzero_exit_keep_original_semantics(self):
        packet = bytes(range(256)) * 1024
        row = consumer.capture_owned([sys.executable, "-I", "-B", "-c",
            "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())"],
            self.root, "binary", cwd=self.root, env=dict(os.environ), timeout=10, packet=packet)
        self.assertEqual(row["stdin"], consumer.pin(packet))
        self.assertEqual(row["stdout"], consumer.pin(packet))
        with self.assertRaisesRegex(ValueError, "early failed"):
            consumer.capture_owned([sys.executable, "-I", "-B", "-c",
                "import os;os.write(2,b'original error');os._exit(7)"],
                self.root, "early", cwd=self.root, env=dict(os.environ), timeout=10, packet=packet)
        row = json.loads((self.root / "early.command.json").read_bytes())
        self.assertEqual(row["exit_code"], 7)
        self.assertEqual(row["stdin"], consumer.pin(packet))
        self.assertEqual(row["stderr"], consumer.pin(b"original error"))
        self.assertTrue(row["output_finalized"])

    def test_command_that_joins_its_children_passes_without_forced_cleanup(self):
        code = "import os,time;pid=os.fork();time.sleep(0.02);os._exit(0) if not pid else os.waitpid(pid,0)"
        row = consumer.capture_owned([sys.executable, "-I", "-B", "-c", code],
            self.root, "joined", cwd=self.root, env=dict(os.environ), timeout=10)
        self.assertEqual(row["exit_code"], 0)
        self.assertTrue(row["output_finalized"])
        self.assertFalse(row["owner"]["descendants_after_leader_exit"])
        self.assertEqual(row["owner"]["signals"], [])

    def test_owner_executes_admitted_buffer_despite_source_replacement_and_valid_old_cache(self):
        selected = self.root / "selected_consumer.py"
        marker = self.root / "unadmitted-code-executed"
        admitted = PATH.read_bytes()
        poison = ("from pathlib import Path\nPath(" + repr(str(marker))
                  + ").write_text('unadmitted')\n").encode()
        poison += b"#" + b" " * (len(admitted) - len(poison) - 1)
        stamp = 1700000000
        selected.write_bytes(poison)
        os.utime(selected, (stamp, stamp))
        cache = Path(py_compile.compile(str(selected), doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP))
        selected.write_bytes(admitted)
        os.utime(selected, (stamp, stamp))
        self.assertEqual(struct.unpack("<II", cache.read_bytes()[8:16]), (stamp, len(admitted)))
        # A real import proves that the same-size/timestamp cache is poisonous.
        subprocess.run([sys.executable, "-I", "-B", "-c",
            "import importlib.util,sys;s=importlib.util.spec_from_file_location('old',sys.argv[1]);"
            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)", str(selected)],
            check=True, timeout=5)
        self.assertTrue(marker.exists())
        marker.unlink()
        frozen = types.ModuleType("admitted_consumer")
        frozen.__file__ = str(selected)
        exec(compile(admitted, str(selected), "exec", dont_inherit=True), frozen.__dict__)
        for label, source_bytes in (("old-cache", admitted), ("replaced-source", poison)):
            selected.write_bytes(source_bytes)
            os.utime(selected, (stamp, stamp))
            row = frozen.capture_owned([sys.executable, "-I", "-B", "-c", "print('admitted')"],
                self.root, label, cwd=self.root, env=dict(os.environ), timeout=10)
            self.assertEqual(row["exit_code"], 0)
            self.assertTrue(row["output_finalized"])
            self.assertEqual(row["stdout"], consumer.pin(b"admitted\n"))
            self.assertFalse(marker.exists())

    def test_unavailable_pidfd_refuses_before_starting_any_command(self):
        harness = """import errno,sys
namespace={'__name__':'pidfd_probe'}
exec(compile(sys.argv[1],'<admitted-owner>','exec',dont_inherit=True),namespace)
def unavailable(*args):
    raise OSError(errno.ENOSYS,'pidfd unavailable in this kernel')
namespace['os'].pidfd_open=unavailable
raise SystemExit(namespace['_owned_command_main'](int(sys.argv[2]),int(sys.argv[3]),sys.argv[4:]))
"""
        read, write = os.pipe()
        try:
            with tempfile.TemporaryFile() as receipt:
                process = subprocess.run([sys.executable, "-I", "-B", "-c", harness,
                    consumer._OWNED_COMMAND_PROGRAM, str(read), str(receipt.fileno()),
                    sys.executable, "-I", "-B", "-c",
                    "from pathlib import Path;Path('should-not-launch').touch()"],
                    cwd=self.root, pass_fds=(read, receipt.fileno()), stdin=subprocess.DEVNULL,
                    capture_output=True, timeout=5)
                receipt.seek(0)
                owned = json.load(receipt)
            self.assertEqual(process.returncode, 1)
            self.assertFalse(owned["pidfd_ready"])
            self.assertIsNone(owned["leader"])
            self.assertTrue(owned["owned_tree_empty"])
            self.assertEqual(owned["closure_proof"], "waitpid_echild")
            self.assertFalse((self.root / "should-not-launch").exists())
        finally:
            os.close(read)
            os.close(write)

    def test_only_exact_private_native_job_can_be_observed_or_cancelled(self):
        config = {"hosts": {consumer.HOST: {"remote_state_dir": str(self.root / "owner")}}}
        installed = self.root / "installed"
        row = {"id": "original-1", "host": consumer.HOST, "ssh_target": "same-host",
               "execution_mode": "operator", "system_jobctl": False,
               "executable": str(installed / "hia-agent-worker"), "cwd": str(installed),
               "remote_job_dir": str(self.root / "owner/jobs/original-1"),
               "unit": "hepta-runtime-job-original-1", "request_digest": "a" * 64,
               "idempotency_key": "hia-agent-" + "b" * 64}
        query = consumer.job_query(row, config, installed, "same-host")
        for field, value in (("host", "other"), ("ssh_target", "other"), ("system_jobctl", True),
                             ("remote_job_dir", "/unrelated/job"), ("executable", "/unrelated/worker"),
                             ("unit", "shared.service"), ("id", "../outside"), ("idempotency_key", "unrelated")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                consumer.job_query({**row, field: value}, config, installed, "same-host")
        frame = consumer.observation_frame(query)
        self.assertEqual(struct.unpack_from("<8s9Q", frame)[:5], (b"HIAJOBQ1", 1, 0, 0, 16384))
        self.assertEqual(struct.unpack_from("<8s9Q", frame)[-1], 63)
        images = [b"\x7fELF\x02\x01\x01" + bytes([i]) * 100 for i in (1, 2)]
        cancel = consumer.cancellation_frame(query, *images)
        header = struct.unpack_from("<8s9Q", cancel)
        self.assertEqual(header[:5], (b"HIAJCQ02", 1000000000, 107, 107, 0))
        self.assertEqual(cancel[-278:-214], b"".join(bytes.fromhex(consumer.digest(raw)) for raw in images))
        self.assertEqual(cancel[-214:], b"".join(images))



PUBLIC_PATH = Path(__file__).with_name("hia_installed_public_jobs_integration.py")
PUBLIC_SPEC = importlib.util.spec_from_file_location("current_native_public_witness", PUBLIC_PATH)
public = importlib.util.module_from_spec(PUBLIC_SPEC)
PUBLIC_SPEC.loader.exec_module(public)


def terminal_fixture(root="/original/jobs/original-1", exit_code=4):
    query = {"job_dir": str(root), "job_id": "original-1",
             "unit": "hepta-runtime-job-original-1", "request_digest": "a" * 64}
    nonce = "b" * 32
    request = {**query, "launch_nonce": nonce, "terminal_publication_protocol": 1}
    streams = {"stdout": b"", "stderr": b"native launcher refused\n"}
    terminal = {"job_id": query["job_id"], "launch_nonce": nonce, "terminal_publication_protocol": 1,
        "exit_code": exit_code, "timed_out": False, "cancelled": False,
        "output_complete": True, "output_durable": True,
        "log_bytes": {name: {"seen": len(raw), "stored": len(raw)} for name, raw in streams.items()},
        "log_eof": {"stdout": True, "stderr": True}, "log_synced": {"stdout": True, "stderr": True},
        "log_truncated": {"stdout": False, "stderr": False}, "log_errors": {"stdout": None, "stderr": None}}
    raw = json.dumps(terminal, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    witness = {"job_id": query["job_id"], "launch_nonce": nonce,
               "terminal_publication_protocol": 1, "exit_sha256": consumer.digest(raw)}
    observed = {"job_id": query["job_id"], "_hia_terminal": {"receipt": copy.deepcopy(terminal),
        "confirmed": False, "witness": {"protocol": [1, 1, 1], "request_nonce": nonce,
        "job": query["job_id"], "nonce": nonce, "digest": consumer.digest(raw), "raw": raw.hex()}}}
    return {"observed": observed, "query": query, "request_raw": json.dumps(request).encode(),
            "terminal_raw": raw, "witness_raw": json.dumps(witness).encode(), "streams": streams}


def rebind_terminal(fixture, terminal=None, raw=None):
    if raw is None:
        raw = json.dumps(terminal, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    fixture["terminal_raw"] = raw
    envelope = fixture["observed"]["_hia_terminal"]
    if terminal is not None:
        envelope["receipt"] = copy.deepcopy(terminal)
    envelope["witness"]["raw"] = raw.hex()
    envelope["witness"]["digest"] = consumer.digest(raw)
    witness = json.loads(fixture["witness_raw"])
    witness["exit_sha256"] = consumer.digest(raw)
    fixture["witness_raw"] = json.dumps(witness).encode()


class DeferredTerminalControls(unittest.TestCase):
    def project(self, fixture):
        return consumer.project_native_terminal_observation(**fixture, public=public)

    def refused(self, fixture):
        with self.assertRaises((ValueError, RuntimeError)):
            self.project(fixture)

    def test_actual_original_exit_four_is_confirmed_without_success_or_replay(self):
        root = Path(__file__).parent / "data/hia_current_native_terminal/v1"
        request_raw = (root / "request.json").read_bytes()
        request = consumer.read_json(request_raw)
        fixture = {"observed": consumer.read_json((root / "observation.json").read_bytes()),
            "query": {name: request[name] for name in ("job_dir", "job_id", "unit", "request_digest")},
            "request_raw": request_raw, "terminal_raw": (root / "exit.json").read_bytes(),
            "witness_raw": (root / "exit.witness.json").read_bytes(),
            "streams": {name: (root / (name + ".log")).read_bytes() for name in ("stdout", "stderr")}}
        original = copy.deepcopy(fixture)
        projected, evidence = self.project(fixture)
        self.assertEqual(fixture, original)
        self.assertEqual((projected["exit_code"], projected["state"]), (4, "failed"))
        self.assertTrue(projected["terminal_publication_confirmed"])
        self.assertFalse(projected["automatic_retry"])
        self.assertEqual(evidence["terminal"]["sha256"],
            "f96be6314925de27c668827b95370245079d2f6304a97a427c8acc0a6c320f54")
        self.assertEqual(evidence["verification"], "source-bound-acceptance-reader")

    def test_zero_nonzero_timeout_cancel_and_unknown_effect_remain_distinct(self):
        for exit_code, field, value, state in (
                (0, None, None, "succeeded"), (4, None, None, "failed"),
                (-15, None, None, "failed"), (0, "timed_out", True, "timed_out"),
                (0, "cancelled", True, "cancelled"), (0, "effect_outcome", "unknown", "effect_unknown")):
            fixture = terminal_fixture(exit_code=exit_code)
            terminal = json.loads(fixture["terminal_raw"])
            if field:
                terminal[field] = value
                rebind_terminal(fixture, terminal)
            with self.subTest(exit_code=exit_code, field=field):
                projected, _ = self.project(fixture)
                self.assertEqual((projected["exit_code"], projected["state"]), (exit_code, state))
                self.assertFalse(projected["automatic_retry"])

    def test_extra_envelope_fields_and_claimed_confirmation_are_refused(self):
        for where in ("top", "envelope", "witness", "confirmed"):
            fixture = terminal_fixture()
            envelope = fixture["observed"]["_hia_terminal"]
            if where == "top":
                fixture["observed"]["terminal_publication_confirmed"] = True
            elif where == "envelope":
                envelope["facts"] = [0] * 6
            elif where == "witness":
                envelope["witness"]["extra"] = "unbound"
            else:
                envelope["confirmed"] = True
            with self.subTest(where=where):
                self.refused(fixture)

    def test_missing_boolean_unsupported_or_partial_protocols_are_refused(self):
        for protocols in ([], [1, 1], [1, 1, 1, 1], [True, 1, 1], [1, 0, 1],
                          [1, 1, 2], [1, 1, 3], "1,1,1"):
            fixture = terminal_fixture()
            fixture["observed"]["_hia_terminal"]["witness"]["protocol"] = protocols
            with self.subTest(protocols=protocols):
                self.refused(fixture)

    def test_other_job_nonce_digest_and_request_nonce_are_refused(self):
        for field, value in (("job", "other-1"), ("nonce", "c" * 32),
                             ("request_nonce", "c" * 32), ("digest", "0" * 64)):
            fixture = terminal_fixture()
            fixture["observed"]["_hia_terminal"]["witness"][field] = value
            with self.subTest(field=field):
                self.refused(fixture)
        fixture = terminal_fixture()
        fixture["observed"]["job_id"] = "other-1"
        self.refused(fixture)

    def test_hex_encoding_is_lowercase_complete_and_bounded(self):
        fixture = terminal_fixture()
        raw = fixture["observed"]["_hia_terminal"]["witness"]["raw"]
        for value in ("", raw[:-1], raw.upper(), raw + " ", "gg", "0" * ((2 << 20) + 2)):
            changed = copy.deepcopy(fixture)
            changed["observed"]["_hia_terminal"]["witness"]["raw"] = value
            with self.subTest(length=len(value)):
                self.refused(changed)

    def test_receipt_value_and_json_number_type_must_match_raw_bytes(self):
        for field, value in (("exit_code", 0), ("exit_code", 4.0),
                             ("terminal_publication_protocol", True), ("cancelled", 0)):
            fixture = terminal_fixture()
            fixture["observed"]["_hia_terminal"]["receipt"][field] = value
            with self.subTest(field=field, value=value):
                self.refused(fixture)

    def test_duplicate_and_nonfinite_raw_terminal_json_are_refused(self):
        for raw in (b'{"job_id":"original-1","job_id":"other"}', b'{"value":NaN}'):
            fixture = terminal_fixture()
            rebind_terminal(fixture, raw=raw)
            self.refused(fixture)

    def test_reencoded_equal_terminal_cannot_replace_original_raw_bytes(self):
        fixture = terminal_fixture()
        fixture["terminal_raw"] = json.dumps(json.loads(fixture["terminal_raw"]), indent=2).encode()
        self.refused(fixture)

    def test_original_durable_query_must_match_all_remote_request_fields(self):
        for field in ("job_dir", "job_id", "unit", "request_digest"):
            fixture = terminal_fixture()
            request = json.loads(fixture["request_raw"])
            request[field] = "other"
            fixture["request_raw"] = json.dumps(request).encode()
            with self.subTest(field=field):
                self.refused(fixture)

    def test_disk_witness_hash_nonce_protocol_and_shape_are_not_delegated(self):
        for field, value in (("exit_sha256", "0" * 64), ("launch_nonce", "c" * 32),
                             ("job_id", "other"), ("terminal_publication_protocol", True),
                             ("extra", "unbound")):
            fixture = terminal_fixture()
            witness = json.loads(fixture["witness_raw"])
            witness[field] = value
            fixture["witness_raw"] = json.dumps(witness).encode()
            with self.subTest(field=field):
                self.refused(fixture)

    def test_typed_noncomplete_terminal_is_refused_even_with_recomputed_hashes(self):
        for field, value in (("exit_code", True), ("terminal_publication_protocol", True),
                             ("output_complete", False), ("output_durable", False),
                             ("timed_out", 0), ("cancelled", 0)):
            fixture = terminal_fixture()
            terminal = json.loads(fixture["terminal_raw"])
            terminal[field] = value
            rebind_terminal(fixture, terminal)
            with self.subTest(field=field):
                self.refused(fixture)

    def test_both_full_streams_and_exact_integer_counts_and_eof_are_required(self):
        fixture = terminal_fixture()
        del fixture["streams"]["stdout"]
        self.refused(fixture)
        fixture = terminal_fixture()
        fixture["streams"]["stderr"] = b"partial"
        self.refused(fixture)
        for field in ("seen", "stored", "eof"):
            fixture = terminal_fixture()
            terminal = json.loads(fixture["terminal_raw"])
            if field == "eof":
                terminal["log_eof"]["stderr"] = False
            else:
                terminal["log_bytes"]["stdout"][field] = False
            rebind_terminal(fixture, terminal)
            with self.subTest(field=field):
                self.refused(fixture)

    def test_synced_truncated_error_and_extra_stream_metadata_are_checked(self):
        for field, value in (("log_synced", False), ("log_truncated", True), ("log_errors", "I/O")):
            fixture = terminal_fixture()
            terminal = json.loads(fixture["terminal_raw"])
            terminal[field]["stderr"] = value
            rebind_terminal(fixture, terminal)
            with self.subTest(field=field):
                self.refused(fixture)
        fixture = terminal_fixture()
        terminal = json.loads(fixture["terminal_raw"])
        terminal["log_synced"]["unbound"] = True
        rebind_terminal(fixture, terminal)
        self.refused(fixture)

    def test_filesystem_reader_requires_owned_regular_private_original_files(self):
        with tempfile.TemporaryDirectory(prefix="hia-native-terminal-") as directory:
            root = Path(directory).resolve()
            fixture = terminal_fixture(root=root)
            files = {"request.json": fixture["request_raw"], "exit.json": fixture["terminal_raw"],
                     "exit.witness.json": fixture["witness_raw"], "stdout.log": fixture["streams"]["stdout"],
                     "stderr.log": fixture["streams"]["stderr"]}
            for name, raw in files.items():
                (root / name).write_bytes(raw)
                (root / name).chmod(0o600)
            result = consumer.verify_native_terminal_observation(fixture["observed"], fixture["query"], public)
            self.assertEqual(result[0]["exit_code"], 4)
            path = root / "exit.witness.json"
            path.chmod(0o644)
            with self.assertRaises(RuntimeError):
                consumer.verify_native_terminal_observation(fixture["observed"], fixture["query"], public)
            path.chmod(0o600)
            link = root / "witness-hardlink"
            os.link(path, link)
            with self.assertRaises(RuntimeError):
                consumer.verify_native_terminal_observation(fixture["observed"], fixture["query"], public)
            link.unlink()
            path.rename(link)
            path.symlink_to(link)
            with self.assertRaises(OSError):
                consumer.verify_native_terminal_observation(fixture["observed"], fixture["query"], public)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                consumer.verify_native_terminal_observation(fixture["observed"], fixture["query"], public)

    def test_reader_does_not_shrink_the_original_native_stdout_budget(self):
        with tempfile.TemporaryDirectory(prefix="hia-native-large-terminal-") as directory:
            root = Path(directory).resolve()
            fixture = terminal_fixture(root=root)
            fixture["streams"]["stdout"] = b"x" * (9 << 20)
            terminal = json.loads(fixture["terminal_raw"])
            terminal["log_bytes"]["stdout"] = {"seen": 9 << 20, "stored": 9 << 20}
            rebind_terminal(fixture, terminal)
            files = {"request.json": fixture["request_raw"], "exit.json": fixture["terminal_raw"],
                     "exit.witness.json": fixture["witness_raw"], "stdout.log": fixture["streams"]["stdout"],
                     "stderr.log": fixture["streams"]["stderr"]}
            for name, raw in files.items():
                path = root / name
                path.write_bytes(raw)
                path.chmod(0o600)
            projected, evidence = consumer.verify_native_terminal_observation(
                fixture["observed"], fixture["query"], public)
            self.assertEqual(projected["exit_code"], 4)
            self.assertEqual(evidence["streams"]["stdout"], consumer.pin(fixture["streams"]["stdout"]))

    def test_nonterminal_status_is_not_promoted_or_read_as_a_terminal(self):
        query = terminal_fixture()["query"]
        value = {"job_id": query["job_id"], "state": "running", "automatic_retry": False}
        class NoTerminalReads:
            def ordinary(self, *args, **kwargs):
                raise AssertionError("nonterminal observation must not read terminal files")
        result, evidence = consumer.verify_native_terminal_observation(value, query, NoTerminalReads())
        self.assertIs(result, value)
        self.assertIsNone(evidence)
        with self.assertRaises(RuntimeError):
            public.validate_observation(result, query["job_id"])


if __name__ == "__main__":
    unittest.main()
