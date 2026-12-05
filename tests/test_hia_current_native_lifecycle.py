"""Evidence refusal and owned-kernel controls for the lifecycle consumer.

Synthetic reports test refusal only; they never qualify an installed Worker.
The lease control uses an actual private reader and the Linux kernel barrier.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


PATH = Path(__file__).with_name("hia_current_native_lifecycle.py")
SPEC = importlib.util.spec_from_file_location("current_native_lifecycle", PATH)
lifecycle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lifecycle)
RUNTIME = "a" * 40
HEPTA = "b" * 40
SOURCE = "c" * 64
ROLES = {name: lifecycle.pin(name.encode()) for name in
         ("hia-job-launch", "hia-job-cancel", "hia-worker-prepare", "hia-job-receipt", "hia-job-supervisor")}


class SourceBufferControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-current-source-buffer-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "tests").mkdir()
        self.path = self.root / "tests/probe.py"
        annotated = b"\ndef identity(x: int) -> int:\n    return x\n"
        self.expected = b"SOURCE = 'admitted'\n" + annotated
        self.cached = b"SOURCE = 'cached!!'\n" + annotated
        self.assertEqual(len(self.expected), len(self.cached))
        self.path.write_bytes(self.expected)
        environment = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        def git(*arguments):
            return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull,
                "-c", "user.name=HIA source control", "-c", "user.email=hia-source-control@example.invalid",
                *arguments], cwd=self.root, env=environment, check=True, capture_output=True, timeout=10)
        git("init", "--quiet", "--template=")
        git("add", "tests/probe.py")
        git("commit", "--quiet", "--no-gpg-sign", "-m", "Freeze the admitted test source")
        acceptance_path = PATH.with_name("hia_current_native_acceptance.py")
        spec = importlib.util.spec_from_file_location("source_buffer_acceptance", acceptance_path)
        acceptance = importlib.util.module_from_spec(spec)
        exec(compile(acceptance_path.read_bytes(), str(acceptance_path), "exec", dont_inherit=True),
             acceptance.__dict__)
        self.loaders = (("acceptance", acceptance.load_runtime), ("lifecycle", lifecycle.load_runtime))
        source = git("rev-parse", "HEAD").stdout.decode().strip()
        self.annotation_loaders = [(name, loader, ()) for name, loader in self.loaders]
        for name in ("campaign", "agent", "agent_loaded", "protocol", "full_campaign"):
            path = PATH.with_name("hia_current_native_" + name + ".py")
            spec = importlib.util.spec_from_file_location("source_buffer_" + name, path)
            module = importlib.util.module_from_spec(spec)
            exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
            self.annotation_loaders.append((name, module.load_runtime, (source,)))
            if name in {"protocol", "full_campaign"}:
                self.loaders += ((name, lambda root, filename, selected=module:
                                  selected.load_runtime(root, filename, source)),)

    def test_source_does_not_inherit_the_consumers_future_flags(self):
        for name, loader, arguments in self.annotation_loaders:
            with self.subTest(consumer=name):
                loaded = loader(self.root, self.path.name, *arguments)
                self.assertIs(loaded.identity.__annotations__["x"], int)
                self.assertIs(loaded.identity.__annotations__["return"], int)

    def test_timestamp_valid_bytecode_cannot_replace_the_admitted_source(self):
        stamp = self.path.stat()
        self.path.write_bytes(self.cached)
        os.utime(self.path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        cache = Path(py_compile.compile(str(self.path), doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP))
        self.path.write_bytes(self.expected)
        os.utime(self.path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        original_cache = cache.read_bytes()
        self.assertEqual(self.path.read_bytes(), self.expected)
        ordinary_spec = importlib.util.spec_from_file_location("timestamp_cached_control", self.path)
        ordinary = importlib.util.module_from_spec(ordinary_spec)
        ordinary_spec.loader.exec_module(ordinary)
        self.assertEqual(ordinary.SOURCE, "cached!!", "the real bytecode substitution must be effective")
        for name, loader in self.loaders:
            with self.subTest(consumer=name):
                self.assertEqual(loader(self.root, self.path.name).SOURCE, "admitted")
        self.assertEqual(cache.read_bytes(), original_cache)

    def test_changed_source_is_refused_before_execution(self):
        marker = self.root / "unexpected-execution"
        self.path.write_text("from pathlib import Path\nPath(" + repr(str(marker)) + ").touch()\n")
        for name, loader in self.loaders:
            with self.subTest(consumer=name), self.assertRaises(ValueError):
                loader(self.root, self.path.name)
        self.assertFalse(marker.exists())

    def test_execution_uses_the_admitted_buffer_after_source_replacement(self):
        original_read = Path.read_bytes
        def replace_after_read(path):
            raw = original_read(path)
            if path == self.path:
                path.write_bytes(self.cached)
            return raw
        for name, loader in self.loaders:
            self.path.write_bytes(self.expected)
            with self.subTest(consumer=name), mock.patch.object(Path, "read_bytes", replace_after_read):
                self.assertEqual(loader(self.root, self.path.name).SOURCE, "admitted")


def parent():
    return {"schema": "hepta.runtime.current-native-installed-consumer.v2", "status": "PASS",
        "sources": {"runtime": {"commit": RUNTIME}, "hepta": {"commit": HEPTA}},
        "checks": dict.fromkeys(lifecycle.PARENT_CHECKS, True), "cleanup_errors": [],
        "claims": {"production_activated": False, "general_runtime_136_handlers_replaced": False},
        "original_native_jobs": {"one": {"observed": {"terminal_publication_confirmed": True}}}}


def launch():
    names = ["original-" + str(number) for number in range(114)]
    return names, {"schema": "hepta.hia.job-launch-qualification.v1", "success": True,
        "status": "COMPONENT_QUALIFIED", "scope": "FULL_LAUNCH_COMPONENT", "requested_cases": [],
        "behavior_pairs_passed": True, "exec_trace_qualified": True, "cases": 114,
        "runtime_source_sha256": SOURCE, "oracle_sha256": lifecycle.LAUNCH_ORACLE_SHA256,
        "executable_sha256": ROLES["hia-job-launch"]["sha256"],
        "images": {key: ROLES[name]["sha256"] for key, name in
                   (("encoder", "hia-worker-prepare"), ("writer", "hia-job-receipt"),
                    ("supervisor", "hia-job-supervisor"))},
        "rows": [{"name": name, "native": side} for name in names for side in (False, True)]}


def cancellation():
    names = lifecycle.expected_cancel_cases()
    return {"schema": "hepta.hia.job.cancel.qualification.v1", "passed": True, "selector": None,
        "runtime_source_sha256": SOURCE, "executable_sha256": ROLES["hia-job-cancel"]["sha256"],
        "authority_sha256": ROLES["hia-worker-prepare"]["sha256"],
        "writer_sha256": ROLES["hia-job-receipt"]["sha256"], "invalid_native_frame_cases": 8,
        "case_count": len(names), "cases": [{"case": name, "semantic_match": True} for name in names]}


class EvidenceControls(unittest.TestCase):
    def test_parent_requires_exact_sources_all_checks_and_reconciled_original_jobs(self):
        value = parent()
        self.assertIs(lifecycle.validate_parent(value, RUNTIME, HEPTA), value)
        changed = []
        for name in lifecycle.PARENT_CHECKS:
            row = parent()
            row["checks"][name] = False
            changed.append(row)
        for name in ("runtime", "hepta"):
            row = parent()
            row["sources"][name]["commit"] = "d" * 40
            changed.append(row)
        for field, value in (("status", "HOLD"), ("cleanup_errors", ["original outcome unknown"]),
                             ("schema", "hepta.runtime.current-native-installed-consumer.v1"),
                             ("original_native_jobs", {})):
            row = parent()
            row[field] = value
            changed.append(row)
        row = parent()
        row["original_native_jobs"]["one"]["observed"]["terminal_publication_confirmed"] = False
        changed.append(row)
        row = parent()
        row["original_native_jobs"]["one"]["error"] = "late cleanup failed"
        changed.append(row)
        for index, row in enumerate(changed):
            with self.subTest(index=index), self.assertRaises(ValueError):
                lifecycle.validate_parent(row, RUNTIME, HEPTA)

    def test_parent_cannot_claim_a_different_catalog_or_production_activation(self):
        for field in ("production_activated", "general_runtime_136_handlers_replaced"):
            row = parent()
            row["claims"][field] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                lifecycle.validate_parent(row, RUNTIME, HEPTA)

    def test_full_launch_requires_both_sides_of_every_original_pair(self):
        names, value = launch()
        self.assertEqual(lifecycle.validate_launch_report(value, names, ROLES, SOURCE)["pairs"], 114)
        changed = []
        for edit in (lambda rows: rows.pop(), lambda rows: rows.__setitem__(0, rows[1]),
                     lambda rows: rows[0].__setitem__("native", 0),
                     lambda rows: rows[0].__setitem__("name", "replacement")):
            row = copy.deepcopy(value)
            edit(row["rows"])
            changed.append(row)
        for row in changed:
            with self.assertRaises(ValueError):
                lifecycle.validate_launch_report(row, names, ROLES, SOURCE)

    def test_launch_selectors_untraced_results_and_old_images_do_not_qualify(self):
        names, original = launch()
        for field, value in (("scope", "NAMED_COMPONENT_CASES"), ("requested_cases", [names[0]]),
                             ("exec_trace_qualified", False), ("status", "BEHAVIOR_PASS_EXEC_TRACE_OPEN"),
                             ("executable_sha256", "0" * 64), ("runtime_source_sha256", "0" * 64),
                             ("oracle_sha256", "0" * 64), ("cases", 113)):
            row = copy.deepcopy(original)
            row[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                lifecycle.validate_launch_report(row, names, ROLES, SOURCE)

    def test_current_launch_keeps_all_original_pairs_and_five_operator_cwd_pairs(self):
        names, value = launch()
        value["cases"] = 119
        value["rows"] += [{"name": name, "native": side}
                          for name in lifecycle.CURRENT_LAUNCH_ADDITIONAL_CASES
                          for side in (False, True)]
        selected = lifecycle.CURRENT_LAUNCH_PRODUCER_SHA256
        self.assertEqual(lifecycle.validate_launch_report(
            value, names, ROLES, SOURCE, producer_sha256=selected),
            {"pairs": 119, "rows": 238, "oracle_sha256": lifecycle.LAUNCH_ORACLE_SHA256})
        # Each original and added pair remains mandatory, including both sides.
        for index in range(len(value["rows"])):
            changed = copy.deepcopy(value)
            changed["rows"][index] = changed["rows"][(index + 1) % len(value["rows"])]
            with self.subTest(row=index), self.assertRaises(ValueError):
                lifecycle.validate_launch_report(
                    changed, names, ROLES, SOURCE, producer_sha256=selected)
        for field, replacement in (("cases", 114), ("requested_cases", [names[0]]),
                                    ("exec_trace_qualified", False), ("oracle_sha256", "0" * 64)):
            changed = copy.deepcopy(value)
            changed[field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                lifecycle.validate_launch_report(
                    changed, names, ROLES, SOURCE, producer_sha256=selected)

    def test_launch_source_domains_cannot_exchange_or_truncate_their_corpora(self):
        names, original = launch()
        selected = lifecycle.CURRENT_LAUNCH_PRODUCER_SHA256
        with self.assertRaises(ValueError):
            lifecycle.validate_launch_report(
                original, names, ROLES, SOURCE, producer_sha256=selected)
        current = copy.deepcopy(original)
        current["cases"] = 119
        current["rows"] += [{"name": name, "native": side}
                            for name in lifecycle.CURRENT_LAUNCH_ADDITIONAL_CASES
                            for side in (False, True)]
        with self.assertRaises(ValueError):
            lifecycle.validate_launch_report(current, names, ROLES, SOURCE)
        for producer in (None, "0" * 64, selected[:-1], selected.upper()):
            with self.subTest(producer=producer), self.assertRaises(ValueError):
                lifecycle.validate_launch_report(
                    current, names, ROLES, SOURCE, producer_sha256=producer)
        for changed_names in (names[:-1], names + ["extra"], [names[0]] * 114,
                              [*names[:-1], lifecycle.CURRENT_LAUNCH_ADDITIONAL_CASES[0]]):
            with self.subTest(names=changed_names[-1]), self.assertRaises(ValueError):
                lifecycle.validate_launch_report(
                    current, changed_names, ROLES, SOURCE, producer_sha256=selected)

    def test_original_cancel_inventory_has_all_79_cases_and_eight_invalid_frames(self):
        value = cancellation()
        self.assertEqual(lifecycle.validate_cancel_report(value, ROLES, SOURCE),
                         {"cases": 79, "invalid_native_frames": 8})
        self.assertEqual(len(set(lifecycle.expected_cancel_cases())), 79)
        for field, replacement in (("selector", "detached"), ("case_count", 78),
                                    ("invalid_native_frame_cases", 7), ("authority_sha256", "0" * 64),
                                    ("writer_sha256", "0" * 64), ("passed", False)):
            row = copy.deepcopy(value)
            row[field] = replacement
            with self.subTest(field=field), self.assertRaises(ValueError):
                lifecycle.validate_cancel_report(row, ROLES, SOURCE)

    def test_missing_duplicate_or_nonmatching_cancel_cases_are_refused(self):
        for change in (lambda rows: rows.pop(), lambda rows: rows.__setitem__(0, rows[1]),
                       lambda rows: rows[0].__setitem__("semantic_match", False)):
            row = cancellation()
            change(row["cases"])
            row["case_count"] = len(row["cases"])
            with self.assertRaises(ValueError):
                lifecycle.validate_cancel_report(row, ROLES, SOURCE)

    def test_rpc_cancel_is_bound_to_exact_wire_identity_and_scope(self):
        value = {"jsonrpc": "2.0", "id": "poll", "error": {"code": -32800}}
        lifecycle.validate_rpc_cancel(value, "poll")
        variants = [dict(value, id="other"), dict(value, id=True), dict(value, result={}),
                    dict(value, error={"code": 0}), dict(value, error={"code": "-32800"})]
        for row in variants:
            with self.assertRaises(ValueError):
                lifecycle.validate_rpc_cancel(row, "poll")
        with self.assertRaises(ValueError):
            lifecycle.validate_rpc_cancel(dict(value, id=True), 1)

    def test_native_cancel_ack_is_not_termination_confirmation(self):
        query, owner = {"job_id": "original"}, {"supervisor_pid": 12345}
        value = {"job_id": "original", "result": "term_sent", "atomic_identity": True,
                 "supervisor_pid": 12345, "termination_confirmed": False, "reconcile_via": "process_status"}
        lifecycle.validate_cancel_ack(value, query, owner)
        for field, replacement in (("termination_confirmed", True), ("job_id", "replacement"),
                                   ("supervisor_pid", 23456), ("atomic_identity", False)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                lifecycle.validate_cancel_ack(dict(value, **{field: replacement}), query, owner)

    def test_restart_must_keep_original_operation_request_and_full_job_inventory(self):
        value = {"status": "accepted", "request_id": "request", "operation": {
            "host": "public_native", "job_id": "original", "request_sha256": "a" * 64, "report_artifact": None}}
        before = {"original": {"sha256": "b" * 64}}
        lifecycle.validate_replay(value, copy.deepcopy(value), before, copy.deepcopy(before))
        changed = copy.deepcopy(value)
        changed["operation"]["job_id"] = "replacement"
        with self.assertRaises(ValueError):
            lifecycle.validate_replay(value, changed, before, before)
        with self.assertRaises(ValueError):
            lifecycle.validate_replay(value, dict(value, request_id="new-request"), before, before)
        for after in ({}, {**before, "extra": {}}, {"original": {"sha256": "c" * 64}}):
            with self.assertRaises(ValueError):
                lifecycle.validate_replay(value, value, before, after)

    def test_same_key_completion_refuses_extra_job_even_with_identical_artifact(self):
        accepted = {"contract_version": "hepta.hia.agent-native.v1", "status": "accepted",
                    "request_id": "hia_" + "a" * 64, "operation": {"job_id": "original"}}
        completed = {"contract_version": accepted["contract_version"], "status": "completed",
                     "request_id": "r-" + "b" * 64, "result": {"artifact": {"sha256": "c" * 64}}}
        jobs = {"original": {"pin": "d" * 64}}
        # The original completed schema forbids operation. The actual Worker
        # report, rather than an invented common request-id format, binds it.
        lifecycle.validate_published_poll(accepted, completed, jobs, copy.deepcopy(jobs))
        for changed in ({**jobs, "duplicate-effect": {}}, {}, {"original": {"pin": "e" * 64}}):
            with self.assertRaises(ValueError):
                lifecycle.validate_published_poll(accepted, completed, jobs, changed)
        for changed in (dict(completed, operation=accepted["operation"]),
                        dict(completed, contract_version="another-contract"), dict(completed, status="unknown")):
            with self.assertRaises(ValueError):
                lifecycle.validate_published_poll(accepted, changed, jobs, jobs)

    def test_auxiliary_publication_is_one_request_and_later_polls_cannot_add_jobs(self):
        before = {"original": {"pin": "a" * 64}}
        after = {**before, "read-job": {"pin": "b" * 64}}
        self.assertEqual(lifecycle.validate_new_auxiliary_job(before, after), "read-job")
        for changed in (before, {**after, "extra": {}}, {"read-job": after["read-job"]},
                        {**after, "original": {"pin": "c" * 64}}):
            with self.assertRaises(ValueError):
                lifecycle.validate_new_auxiliary_job(before, changed)
        accepted = {"status": "accepted", "request_id": "hia_" + "b" * 64,
                    "operation": {"job_id": "read-job", "request_sha256": "b" * 64}}
        for replay, observed in ((dict(accepted, operation={"job_id": "extra"}), after),
                                 (accepted, {**after, "extra": {}})):
            with self.assertRaises(ValueError):
                lifecycle.validate_replay(accepted, replay, after, observed)

    def test_worker_report_binds_completed_bytes_to_actual_original_stdin(self):
        arguments = {"catalog_sha256": "c" * 64, "artifact": {"id": "artifact"}, "max_bytes": 65536}
        request = {"schema": "hia-agent-worker-request-v1", "tool": "hia_read", "arguments": arguments,
                   "catalog_sha256": "c" * 64, "profile_sha256": "d" * 64}
        request["request_sha256"] = lifecycle.digest(lifecycle.encoded(request))
        operation = {"request_sha256": request["request_sha256"]}
        lifecycle.validate_worker_request(request, "hia_read", arguments, "c" * 64, operation)
        for value in (dict(request, tool="hia_artifact"), dict(request, request_sha256="e" * 64),
                      dict(request, arguments={**arguments, "max_bytes": 65535})):
            with self.assertRaises(ValueError):
                lifecycle.validate_worker_request(value, "hia_read", arguments, "c" * 64, operation)
        with self.assertRaises(ValueError):
            lifecycle.validate_worker_request(request, "hia_read", arguments, "c" * 64,
                                              {"request_sha256": "f" * 64})
        profile = {key: str(number) * 64 for number, key in enumerate(
                   ("worker_sha256", "backend_sha256", "native_helpers_sha256"))}
        response = {"status": "completed", "request_id": "r-" + "8" * 64, "result": {"bytes": "same"}}
        report = {"schema": "hia-agent-worker-report-v1", "complete": True, "response": response,
                  **profile, **{key: request[key] for key in
                               ("tool", "request_sha256", "profile_sha256", "catalog_sha256")}}
        lifecycle.validate_worker_completion(report, request, response, profile)
        for value in (dict(report, request_sha256="9" * 64), dict(report, complete=False),
                      dict(report, worker_sha256="9" * 64),
                      dict(report, response={**response, "request_id": "replacement"})):
            with self.assertRaises(ValueError):
                lifecycle.validate_worker_completion(value, request, response, profile)

    def test_final_inventory_requires_three_original_cases_and_only_explicit_read_jobs(self):
        names = ("public-rpc-cancel-after-publication", "installed-native-durable-cancel",
                 "public-crash-restart-same-key")
        cases = [{"name": name, "job": {"query": {"job_id": name}}} for name in names]
        auxiliary = {"describe": {"query": {"job_id": "describe"}}, "read": {"query": {"job_id": "read"}}}
        expected = {**auxiliary, **{row["name"]: row["job"] for row in cases}}
        lifecycle.validate_final_inventory(cases, auxiliary, expected)
        for observed in ({**expected, "extra-effect": {}}, {key: value for key, value in expected.items() if key != names[0]},
                         {**expected, names[0]: {"query": {"job_id": "replacement"}}}):
            with self.assertRaises(ValueError):
                lifecycle.validate_final_inventory(cases, auxiliary, observed)
        with self.assertRaises(ValueError):
            lifecycle.validate_final_inventory(cases[:2], auxiliary, expected)

    def test_late_terminal_success_cannot_satisfy_original_thirty_second_bound(self):
        observe = mock.Mock(return_value={"terminal_publication_confirmed": True})
        with mock.patch.object(lifecycle.time, "monotonic", side_effect=[0, 0, 30.001]):
            with self.assertRaises(ValueError):
                lifecycle.wait_native_terminal({"job_id": "original"}, observe)
        observe.assert_called_once_with({"job_id": "original"})
        with mock.patch.object(lifecycle.time, "monotonic", side_effect=[0, 0, 29.999]):
            self.assertTrue(lifecycle.wait_native_terminal({}, observe)["terminal_publication_confirmed"])

    def test_ambiguous_json_and_nonfinite_receipts_are_refused(self):
        for raw in (b'{"status":"PASS","status":"HOLD"}', b'{"elapsed":NaN}'):
            with self.assertRaises(ValueError):
                lifecycle.strict_json(raw)

    def test_component_entry_keeps_isolation_and_unmodified_producer_name(self):
        command = lifecycle.isolated_component_command(Path("/exact-source"),
            "tools.qualify_hia_job_cancel", Path("/fresh-empty-cache"), ["--output", "/new-result"])
        self.assertEqual(command[:4], [sys.executable, "-I", "-B", "-c"])
        self.assertEqual(command[-4:], ["tools.qualify_hia_job_cancel", "/fresh-empty-cache", "--output", "/new-result"])
        for value in ("--selector", "--case", "--allow-untraced-observations"):
            self.assertNotIn(value, command)
        with self.assertRaises(ValueError):
            lifecycle.isolated_component_command(Path("/source"), "tools.other", Path("/cache"), [])

    @unittest.skipUnless(sys.platform == "linux", "the lifecycle profile is Linux only")
    def test_actual_kernel_break_blocks_owned_reader_until_explicit_release(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "owned-input"
            raw = b"original private input\n"
            path.write_bytes(raw)
            path.chmod(0o600)
            child = None
            original_handler = signal.getsignal(signal.SIGIO)
            try:
                with lifecycle.InputLease(path) as lease:
                    child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                        "import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())", str(path)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    proof = lease.wait()
                    self.assertIsNotNone(proof["break_monotonic_ns"])
                    self.assertIsNone(child.poll())
                    self.assertFalse(select.select([child.stdout], [], [], 0)[0])
                    self.assertFalse(proof["read_open_released"])
                    lease.close()
                    lease.close()
                    output, error = child.communicate(timeout=5)
                    self.assertEqual((child.returncode, output, error), (0, raw, b""))
                self.assertEqual(signal.getsignal(signal.SIGIO), original_handler)
            finally:
                if child is not None and child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)

    @unittest.skipUnless(sys.platform == "linux", "the lifecycle profile is Linux only")
    def test_nonprivate_lease_input_is_refused_without_leaking_descriptors_or_signal_handler(self):
        before = set(Path("/proc/self/fd").iterdir())
        original_handler = signal.getsignal(signal.SIGIO)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "wide-input"
            path.write_bytes(b"private data")
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                lifecycle.InputLease(path)
        self.assertEqual(signal.getsignal(signal.SIGIO), original_handler)
        self.assertEqual(set(Path("/proc/self/fd").iterdir()), before)

    @unittest.skipUnless(sys.platform == "linux", "the lifecycle profile requires Linux pidfds")
    def test_wire_owner_keeps_complete_pipe_bytes_and_observed_private_crash(self):
        # This tiny transport fixture tests capture and process custody only.
        # It is never accepted as a native role or a lifecycle success report.
        script = """import json,sys
for line in sys.stdin:
    value=json.loads(line)
    if 'id' in value:
        print(json.dumps({'jsonrpc':'2.0','id':value['id'],'result':{}}),flush=True)
"""
        before = set(Path("/proc/self/fd").iterdir())
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            connection = lifecycle.Wire([sys.executable, "-I", "-B", "-c", script],
                root, 1, {"PATH": "", "LANG": "C"}, root)
            self.assertEqual(connection.request("ping", {}, timeout=5), {})
            connection.crash()
            receipt = connection.close()
            self.assertEqual(connection.close(), receipt)
            self.assertEqual(receipt["exit_code"], -signal.SIGKILL)
            self.assertTrue(receipt["injected_crash"])
            self.assertEqual(receipt["cleanup_errors"], [])
            output = (root / "session-1/stdout").read_bytes()
            self.assertEqual(receipt["files"]["stdout"], lifecycle.pin(output))
            self.assertEqual(len(output.splitlines()), 2)
            self.assertEqual(receipt["files"]["stderr"]["bytes"], 0)
        self.assertEqual(set(Path("/proc/self/fd").iterdir()), before)

    @unittest.skipUnless(sys.platform == "linux", "the lifecycle profile requires Linux pidfds")
    def test_wrong_initial_rpc_identity_refuses_and_retains_terminal_custody(self):
        script = """import json,sys
for line in sys.stdin:
    value=json.loads(line)
    if 'id' in value:
        print(json.dumps({'jsonrpc':'2.0','id':'wrong-id','result':{}}),flush=True)
"""
        before = set(Path("/proc/self/fd").iterdir())
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            with self.assertRaises(ValueError):
                lifecycle.Wire([sys.executable, "-I", "-B", "-c", script],
                    root, 1, {"PATH": "", "LANG": "C"}, root)
            self.assertTrue((root / "session-1/startup-error.json").is_file())
            receipt = json.loads((root / "session-1/receipt.json").read_bytes())
            self.assertEqual(receipt["exit_code"], 0)
            self.assertEqual(receipt["cleanup_errors"], [])
            with self.assertRaises(ProcessLookupError):
                os.kill(receipt["pid"], 0)
        self.assertEqual(set(Path("/proc/self/fd").iterdir()), before)

    @unittest.skipUnless(sys.platform == "linux", "the lifecycle profile requires Linux pidfds")
    def test_close_timeout_signals_only_original_pidfd_and_retains_unknown_scope(self):
        script = """import json,os,pathlib,sys,time
child=os.fork()
if child == 0:
    for fd in (0,1,2):
        os.close(fd)
    time.sleep(60)
    os._exit(0)
pathlib.Path(sys.argv[1]).write_text(str(child))
for line in sys.stdin:
    value=json.loads(line)
    if 'id' in value:
        print(json.dumps({'jsonrpc':'2.0','id':value['id'],'result':{}}),flush=True)
time.sleep(60)
"""
        child_handle = None
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            connection = lifecycle.Wire([sys.executable, "-I", "-B", "-c", script, str(root / "child")],
                root, 1, {"PATH": "", "LANG": "C"}, root)
            child = int((root / "child").read_text())
            child_handle = os.pidfd_open(child)
            original_wait = connection.process.wait
            attempts = 0
            def wait(timeout=None):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise subprocess.TimeoutExpired(connection.command, timeout)
                return original_wait(timeout=timeout)
            try:
                with mock.patch.object(connection.process, "wait", side_effect=wait), \
                        mock.patch.object(lifecycle.os, "killpg", side_effect=AssertionError("process-group signal forbidden")):
                    with self.assertRaises(ValueError):
                        connection.close()
                self.assertFalse(select.select([child_handle], [], [], 0)[0])
                receipt = json.loads((root / "session-1/receipt.json").read_bytes())
                self.assertEqual(receipt["exit_code"], -signal.SIGKILL)
                self.assertFalse(receipt["injected_crash"])
                self.assertIn("owned MCP did not close within the original owner bound", receipt["cleanup_errors"])
                events = [json.loads(line) for line in (root / "session-1/events.jsonl").read_bytes().splitlines()]
                self.assertEqual([row["value"]["target"] for row in events
                                  if row["direction"] == "owned_close_timeout"], ["pidfd"])
            finally:
                if connection.process.poll() is None:
                    signal.pidfd_send_signal(connection.pidfd, signal.SIGKILL)
                    original_wait(timeout=5)
                if child_handle is not None:
                    signal.pidfd_send_signal(child_handle, signal.SIGKILL)
                    self.assertTrue(select.select([child_handle], [], [], 5)[0])
                    os.close(child_handle)


class ReleasePackageControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.path = self.root / "store.hiapack"
        self.raw = bytes(range(256))
        self.path.write_bytes(self.raw)
        self.path.chmod(0o400)
        self.expected = lifecycle.digest(self.raw)

    def tearDown(self):
        self.temporary.cleanup()

    def test_native_three_alias_archive_is_admitted_but_ordinary_file_is_not(self):
        work = self.root / "work.hiapack"
        authority = self.root / "authority.hiapack"
        os.link(self.path, work)
        os.link(self.path, authority)
        self.assertEqual(self.path.stat().st_nlink, 3)
        for path in (self.path, work, authority):
            self.assertEqual(lifecycle.release_package(path, self.expected), self.raw)
        original = PATH.with_name("hia_installed_public_jobs_integration.py")
        spec = importlib.util.spec_from_file_location("strict_ordinary_package_control", original)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with self.assertRaises(RuntimeError):
            module.ordinary(self.path, 512 << 20, mode=0o400)

    def test_single_link_archive_still_requires_the_complete_expected_hash(self):
        self.assertEqual(lifecycle.release_package(self.path, self.expected), self.raw)
        changed = lifecycle.digest(self.raw[:-1] + bytes([self.raw[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "actual installed package changed"):
            lifecycle.release_package(self.path, changed)

    def test_invalid_digest_is_rejected_before_open(self):
        for value in (None, True, 0, self.expected.upper(), self.expected[:-1],
                      self.expected + "0", "g" * 64):
            with self.subTest(value=value), mock.patch.object(
                    lifecycle.os, "open", side_effect=AssertionError("opened unpinned input")):
                with self.assertRaises(ValueError):
                    lifecycle.release_package(self.path, value)

    def test_writable_group_readable_and_executable_modes_are_rejected(self):
        for mode in (0o600, 0o444, 0o500, 0o000):
            self.path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises((ValueError, OSError)):
                lifecycle.release_package(self.path, self.expected)
        self.path.chmod(0o400)

    def test_symlink_file_and_parent_are_rejected(self):
        alias = self.root / "alias.hiapack"
        alias.symlink_to(self.path)
        with self.assertRaises(OSError):
            lifecycle.release_package(alias, self.expected)
        directory = self.root / "directory-alias"
        directory.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            lifecycle.release_package(directory / self.path.name, self.expected)

    def test_same_bytes_restored_through_an_alias_during_read_are_rejected(self):
        alias = self.root / "authority.hiapack"
        os.link(self.path, alias)
        original_read = os.read
        mutated = []
        def read(descriptor, count):
            data = original_read(descriptor, count)
            if data and not mutated:
                mutated.append(True)
                alias.chmod(0o600)
                with alias.open("r+b") as stream:
                    stream.write(b"x")
                    stream.seek(0)
                    stream.write(self.raw[:1])
                alias.chmod(0o400)
            return data
        with mock.patch.object(lifecycle.os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "changed during capture"):
                lifecycle.release_package(self.path, self.expected)
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertEqual(mutated, [True])

    def test_same_bytes_path_replacement_during_read_is_rejected(self):
        replacement = self.root / "replacement.hiapack"
        replacement.write_bytes(self.raw)
        replacement.chmod(0o400)
        original_read = os.read
        replaced = []
        def read(descriptor, count):
            data = original_read(descriptor, count)
            if data and not replaced:
                replaced.append(True)
                os.replace(replacement, self.path)
            return data
        with mock.patch.object(lifecycle.os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "changed during capture"):
                lifecycle.release_package(self.path, self.expected)
        self.assertEqual(self.path.read_bytes(), self.raw)
        self.assertEqual(replaced, [True])

    def test_extent_is_checked_before_any_payload_read(self):
        for size in (0, 63, (512 << 20) + 1):
            self.path.chmod(0o600)
            with self.path.open("wb") as stream:
                stream.truncate(size)
            self.path.chmod(0o400)
            with self.subTest(size=size), mock.patch.object(
                    lifecycle.os, "read", side_effect=AssertionError("read outside profile")):
                with self.assertRaises(ValueError):
                    lifecycle.release_package(self.path, self.expected)

    def test_fifo_is_rejected_without_blocking(self):
        fifo = self.root / "not-an-archive"
        os.mkfifo(fifo, 0o400)
        with self.assertRaises(ValueError):
            lifecycle.release_package(fifo, self.expected)

    def test_other_owner_is_rejected_before_payload_read(self):
        actual = os.stat(self.path)
        values = {key: getattr(actual, key) for key in (
            "st_mode", "st_nlink", "st_uid", "st_size")}
        values["st_uid"] = os.geteuid() + 1
        class ForeignOwner:
            pass
        foreign = ForeignOwner()
        for key, value in values.items():
            setattr(foreign, key, value)
        with mock.patch.object(lifecycle.os, "fstat", return_value=foreign), mock.patch.object(
                lifecycle.os, "read", side_effect=AssertionError("read foreign archive")):
            with self.assertRaises(ValueError):
                lifecycle.release_package(self.path, self.expected)


if __name__ == "__main__":
    unittest.main()
