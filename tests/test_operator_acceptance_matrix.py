#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite metadata controls for original operator observations.

Every host, process, source identity and success below is an inert fixture.
No SSH, MCP endpoint, runtime binary, service, permission change or host canary
is executed. The original package tests import this class into their same gate.
"""
from __future__ import annotations
import ast
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_script(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


package = load_script(ROOT / "deploy/release_package.py", "_matrix_control_package")
BASE_CHECKS = (
    "real SSH target account",
    "real authenticated MCP discovery and explicit capability mode",
    "all operator entry points rejected on isolated host without target execution",
    "shell pipes/redirects/env/Unicode/real UID/idempotency",
    "native remote file API sees the same operator-created file",
    "actual host PID pagination",
    "external disposable PID: stale identity denied, actual signal delivered",
    "real SSH PTY shell input/output/Ctrl-C/close",
    "real split-write Unicode PTY: text-safe pages and exact raw-byte pages",
    "actual test-controller restart: same job, logs, once-only side effect",
)
SUDO_CHECKS = (
    "temporary sudo PTY real uid=0 using existing authorization only",
    "durable operator backend does not accidentally block existing sudo",
    "real root-owned disposable PID: user permission denied, explicit existing sudo signal works",
)


def original(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "base64": base64.b64encode(raw).decode("ascii")}


def encoded(value):
    return original(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False).encode() + b"\n")


def unpack(value):
    return json.loads(base64.b64decode(value["base64"]))


def inert_input(path, size, digest, number, *, executable=False):
    return {"path": path, "bytes": size, "sha256": digest,
            "identity": {"dev": 1, "ino": number, "mode": stat.S_IFREG | (0o755 if executable else 0o644),
                         "uid": 1000, "gid": 1000, "nlink": 1, "bytes": size,
                         "mtime_ns": 123456789, "ctime_ns": 123456789}}


def fixture_host(name="fixture", alias="fixture-alias", uid=1000, platform="linux"):
    return {"host": name, "ssh_target": alias, "uid": uid, "platform": platform}


def fixture_binding():
    pair_raw = (ROOT / "config/hia-source-pair.json").read_bytes()
    capture = (ROOT / "deploy/capture-operator-acceptance.py").read_bytes()
    return {"source_revision": "a" * 40, "source_tree": "b" * 40,
            "binary_sha256": "c" * 64, "source_pair_sha256": hashlib.sha256(pair_raw).hexdigest(),
            "source_pair": json.loads(pair_raw),
            "capture_source": {"bytes": len(capture), "sha256": hashlib.sha256(capture).hexdigest()}}


def fixture_observation(binding, host, index=1, *, sudo=False, hosts=None):
    import shlex
    source = "/fixture/original-source"
    evidence = "/fixture/evidence/" + host["host"]
    check_names = BASE_CHECKS[:-1] + (SUDO_CHECKS if sudo else ()) + BASE_CHECKS[-1:]
    target = "/tmp/hepta-operator-canary-" + format(index, "032x")
    checks = [{"check": name, "result": "passed", "detail": None} for name in check_names]
    checks[0]["detail"] = {"uid": host["uid"], "platform": host["platform"], "workdir": target}
    checks[3]["detail"] = {"backend": "inert fixture; not a host result", "uid": host["uid"]}
    output = {"checks": checks, "complete": True, "passed": len(checks),
              "ssh_target": host["ssh_target"], "target_test_directory": target,
              "password_prompt_tested": False, "chatgpt_tunnel_tested": False}
    argv = ["/fixture/python", source + "/tests/operator_acceptance.py", "--binary", source + "/bin/hepta-runtime",
            "--ssh-target", host["ssh_target"], "--out", evidence + "/acceptance.json"]
    if sudo:
        argv.append("--sudo-smoke")
    inputs = {
        "interpreter": inert_input("/fixture/python", 100, "d" * 64, 1, executable=True),
        "binary": inert_input(source + "/bin/hepta-runtime", 101, binding["binary_sha256"], 2, executable=True),
        "source_pair": inert_input(source + "/config/hia-source-pair.json", 102,
                                  binding["source_pair_sha256"], 3),
        "bash": inert_input("/usr/bin/bash", 103, "f" * 64, 4, executable=True),
    }
    for number, (key, rel) in enumerate((
        ("acceptance", "tests/operator_acceptance.py"), ("http_client", "tests/runtime_http_acceptance.py"),
        ("capture", "deploy/capture-operator-acceptance.py"),
        ("owner", "scripts/hia_release_formal_owner.py"), ("formal", "scripts/hia_release_formal.py"),
        ("bundle", "scripts/hia_release_bundle.py")), 5):
        raw = (ROOT / rel).read_bytes()
        inputs[key] = inert_input(source + "/" + rel, len(raw), hashlib.sha256(raw).hexdigest(), number)
    identity = "fixture-original-call-" + str(index)
    stdout = ("\n".join("PASS " + name for name in check_names) +
              "\nALL_PASS " + str(len(check_names)) + "\n").encode()
    script = ("exec " + shlex.join(argv) + "\n").encode()
    script_pin = {"path": evidence + "/steps/001.sh", **package.pin(script)}
    owner_pin = {"path": inputs["owner"]["path"],
                 **{key: inputs["owner"][key] for key in ("bytes", "sha256")}}
    request = {"schema": "hepta.runtime.release-formal-step-owner.v1",
        "command": ["/usr/bin/bash", "-e", evidence + "/steps/001.sh"], "cwd": source,
        "script": script_pin,
        "streams": {key: {"fd": fd, "dev": 1, "ino": 700 + fd, "mode": stat.S_IFREG | 0o600,
                          "size": 0, "nlink": 1} for key, fd in (("stdout", 4), ("stderr", 5))},
        "parent_pid": 90, "started_ns": 1_000_000_000, "deadline_ns": 361_000_000_000,
        "cleanup_seconds": 3, "implementation": owner_pin, "receipt_path": evidence + "/owners/001.json"}
    request_raw = package.canonical(request)
    leader = {"pid": 100 + index, "ppid": 91, "pgid": 100 + index, "sid": 100 + index,
              "start_ticks": 1000 + index}
    events = [
        {"kind": "qualification_started", "monotonic_ns": 1_000_000_001, "pid": leader["pid"]},
        {"kind": "owned_child_observed", "monotonic_ns": 1_000_000_002, **leader},
        {"kind": "qualification_exit_observed", "monotonic_ns": 2_250_000_000,
         "pid": leader["pid"], "si_code": os.CLD_EXITED, "si_status": 0},
        {"kind": "owned_child_reaped", "monotonic_ns": 2_250_000_001,
         "pid": leader["pid"], "start_ticks": leader["start_ticks"], "returncode": 0},
    ]
    receipt = {"schema": request["schema"], "status": "OWNED_FORMAL_STEP_COMPLETED", "supervisor_pid": 91,
        "parent_pid": 90, "qualification_pid": leader["pid"], "qualification_started": True, "returncode": 0,
        "exit_observed_before_deadline": True, "timed_out": False, "interrupted_signals": [],
        "subreaper_enabled": True, "events": events, "event_overflow": False,
        "direct_and_adopted_children": [leader], "owner_error": None,
        "historical_descendant_inventory_complete": False, "receipt_authorizes_execution": False,
        "cleanup": {"complete": True, "observed_echild": True, "leader_reaped": True,
                    "deadline_exceeded": False, "errors": [], "remaining_direct_children": [], "elapsed_ns": 1},
        "request_sha256": package.digest(request_raw), "implementation": owner_pin, "script": script_pin,
        "deadline_ns": request["deadline_ns"], "cleanup_seconds": 3}
    receipt_raw = package.canonical(receipt)
    files = {"steps/001.sh": original(script), "logs/001.stdout": original(stdout),
             "logs/001.stderr": original(b""), "owners/001.request.json": original(request_raw),
             "owners/001.json": original(receipt_raw), "owners/001.stdout": original(b""),
             "owners/001.stderr": original(b"")}
    step = {"index": 1, "name": "original operator_acceptance.py", "run": package.pin(script), "env": {},
        "script": "steps/001.sh", "stdout": "logs/001.stdout", "stderr": "logs/001.stderr",
        "returncode": 0, "elapsed_seconds": 1.25, "interrupted": False, "error": None,
        "leader_reaped": True, "group_remaining": False, "observed_echild": True,
        "owner": {"request": "owners/001.request.json", "receipt": "owners/001.json",
                  "stdout": "owners/001.stdout", "stderr": "owners/001.stderr", "supervisor_pid": 91,
                  "supervisor_returncode": 0, "request_pin": package.pin(request_raw),
                  "receipt_pin": package.pin(receipt_raw)}}
    capture = {"schema": "hepta.runtime.operator-acceptance-capture.v1", "ready": True,
               "intent_id": identity, "release_manifest": source + "/manifest.json",
               "expected_release_manifest_sha256": "e" * 64, "binary": argv[3],
               "hosts": copy.deepcopy(hosts if hosts is not None else [host]),
               "host": host["host"], "sudo_smoke": sudo, "evidence_directory": evidence}
    capture_raw = package.canonical(capture)
    selection = {"schema": "hepta.runtime.selected-private-release.v2", "root": source,
        "manifest_path": capture["release_manifest"], "manifest_sha256": capture["expected_release_manifest_sha256"],
        "source_commit": binding["source_revision"], "source_tree": binding["source_tree"],
        "binary": argv[3], "binary_sha256": binding["binary_sha256"], "hia_source_pair": copy.deepcopy(binding["source_pair"]),
        "publisher_authenticated": False, "native_or_mcp_qualified": False, "production_activated": False}
    intent = {"schema": "hepta.runtime.operator-acceptance-intent.v1", "id": identity,
        "capture_request": original(capture_raw),
        "capture_argv": ["/fixture/python", "-I", "-B", inputs["capture"]["path"], "--request",
                         "/fixture/requests/" + host["host"] + ".json", "--request-sha256", package.digest(capture_raw)],
        "capture_process": {"pid": 90, "start_ticks": 900, "boot_id": "00000000-0000-0000-0000-000000000000"},
        "binding": copy.deepcopy(binding), "test_argv": copy.deepcopy(argv),
        "inputs_before": copy.deepcopy(inputs), "package_selection": selection}
    return {"schema": "hepta.runtime.operator-host-observation.v1", "host": host["host"],
            "selected_host": copy.deepcopy(host), "binding": copy.deepcopy(binding),
            "request": {"id": identity, "argv": argv, "cwd": source, "timeout_seconds": 360},
            "completion": {"request_id": identity, "argv": copy.deepcopy(argv),
                           "process": {"pid": leader["pid"], "start_id": "linux-start-ticks:" + str(leader["start_ticks"])},
                           "returncode": 0, "timed_out": False, "cancelled": False,
                           "output_complete": True, "output_durable": True, "elapsed_seconds": 1.25},
            "inputs_before": inputs, "inputs_after": copy.deepcopy(inputs),
            "stdout": original(stdout), "stderr": original(b""),
            "acceptance_output": {"path": argv[7], "original": encoded(output)},
            "owner": {"row": step, "original_output": evidence, "files": files}, "intent": encoded(intent)}


def fixture_matrix(binding, hosts):
    rows = []
    for index, host in enumerate(sorted(hosts, key=lambda item: item["host"]), 1):
        value = fixture_observation(binding, host, index, hosts=hosts)
        rows.append({"host": host["host"], "exit_code": 0,
                     "acceptance": unpack(value["acceptance_output"]["original"]),
                     "original_observation": encoded(value)})
    return {"schema": "hepta.runtime.operator-acceptance-matrix.v1", "complete": True,
            "source_revision": binding["source_revision"], "binary_sha256": binding["binary_sha256"],
            "binding": copy.deepcopy(binding), "hosts": sorted(copy.deepcopy(hosts), key=lambda item: item["host"]),
            "results": rows, "scope": {
                "original_single_host_observations": True, "observation_producer_authenticated": False,
                "assembly_executed_host_calls": False, "installation_authorized": False,
                "service_installed": False, "cross_boot_recovery_qualified": False}}

class OperatorAcceptanceMatrixTests(unittest.TestCase):
    def setUp(self):
        self.binding = fixture_binding()
        self.hosts = [fixture_host()]
        self.matrix = fixture_matrix(self.binding, self.hosts)

    def validate(self, matrix=None, **kwargs):
        return package.validate_operator_acceptance_matrix(
            self.matrix if matrix is None else matrix, self.hosts, self.binding, **kwargs)

    def observation(self, mutate, *, resync_summary=True):
        result = copy.deepcopy(self.matrix)
        value = unpack(result["results"][0]["original_observation"])
        mutate(value)
        result["results"][0]["original_observation"] = encoded(value)
        if resync_summary:
            result["results"][0]["exit_code"] = value["completion"]["returncode"]
            result["results"][0]["acceptance"] = unpack(value["acceptance_output"]["original"])
        return result

    def test_complete_originals_assemble_deterministically_in_explicit_host_order(self):
        hosts = [fixture_host("zeta"), fixture_host("alpha", "other-alias", 1001, "macos")]
        values = [encoded(fixture_observation(self.binding, host, index, hosts=hosts)) for index, host in enumerate(hosts, 1)]
        first = package.assemble_operator_acceptance_matrix(hosts, self.binding, values)
        second = package.assemble_operator_acceptance_matrix(list(reversed(hosts)), self.binding, list(reversed(values)))
        self.assertEqual(package.canonical(first), package.canonical(second))
        self.assertEqual([row["host"] for row in first["results"]], ["alpha", "zeta"])
        self.assertEqual({row["original_observation"]["sha256"] for row in first["results"]},
                         {value["sha256"] for value in values})
        self.assertFalse(first["scope"]["assembly_executed_host_calls"])
        self.assertFalse(first["scope"]["installation_authorized"])

    def test_duplicate_expected_hosts_never_collapse_into_a_set(self):
        with self.assertRaises(package.OperatorMatrixRefused):
            package.operator_matrix_hosts(self.hosts * 2)

    def test_missing_extra_duplicate_and_reordered_host_rows_are_refused(self):
        for rows in ([], self.matrix["results"] * 2,
                     [{**self.matrix["results"][0], "host": "foreign"}]):
            with self.subTest(rows=len(rows)), self.assertRaises(package.OperatorMatrixRefused):
                self.validate({**self.matrix, "results": rows})
        hosts = [fixture_host("a"), fixture_host("b")]
        value = fixture_matrix(self.binding, hosts)
        value["results"].reverse()
        with self.assertRaises(package.OperatorMatrixRefused):
            package.validate_operator_acceptance_matrix(value, hosts, self.binding)

    def test_complete_must_be_the_boolean_true_at_both_levels(self):
        for wrong in (1, "yes", [], {}, None, False):
            for outer in (True, False):
                value = copy.deepcopy(self.matrix)
                if outer:
                    value["complete"] = wrong
                else:
                    value["results"][0]["acceptance"]["complete"] = wrong
                with self.subTest(value=wrong, outer=outer), self.assertRaises(package.OperatorMatrixRefused):
                    self.validate(value)

    def test_exit_code_false_and_float_zero_are_not_integer_zero(self):
        for wrong in (False, 0.0, "0", None, 1):
            value = copy.deepcopy(self.matrix); value["results"][0]["exit_code"] = wrong
            with self.subTest(value=wrong), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(value)
            with self.subTest(original=wrong), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(lambda item: item["completion"].update(returncode=wrong)))

    def test_bare_single_host_output_or_legacy_summary_cannot_be_upgraded(self):
        for value in (
            self.matrix["results"][0]["acceptance"],
            {"complete": True, "binary_sha256": self.binding["binary_sha256"],
             "source_revision": self.binding["source_revision"],
             "results": [{"host": "fixture", "exit_code": 0, "acceptance": {"complete": True}}]},
        ):
            with self.assertRaises(package.OperatorMatrixRefused):
                self.validate(value)

    def test_changed_source_binary_tree_or_complete_pair_is_refused(self):
        for field in ("source_revision", "binary_sha256"):
            value = copy.deepcopy(self.matrix); value[field] = "0" * len(value[field])
            with self.subTest(field=field), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(value)
        for field in ("source_tree", "source_pair_sha256"):
            value = copy.deepcopy(self.matrix); value["binding"][field] = "0" * len(value["binding"][field])
            with self.subTest(field=field), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(value)
        value = copy.deepcopy(self.matrix); value["binding"]["source_pair"]["hepta_source_sha"] = "0" * 40
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(value)

    def test_original_binding_cannot_be_relabelled_by_outer_matrix_fields(self):
        value = self.observation(lambda item: item["binding"].update(source_revision="0" * 40))
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(value)

    def test_full_original_bytes_and_digest_are_required(self):
        for mutate in (
            lambda row: row.update(bytes=False),
            lambda row: row.update(bytes=row["bytes"] - 1),
            lambda row: row.update(sha256="0" * 64),
            lambda row: row.update(base64=row["base64"] + "\n"),
            lambda row: row.pop("base64"),
        ):
            value = copy.deepcopy(self.matrix); mutate(value["results"][0]["original_observation"])
            with self.subTest(mutation=mutate), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(value)

    def test_duplicate_json_members_are_refused_in_original_observation_and_output(self):
        raw = base64.b64decode(self.matrix["results"][0]["original_observation"]["base64"])
        value = copy.deepcopy(self.matrix)
        value["results"][0]["original_observation"] = original(b'{"host":"foreign",' + raw[1:])
        with self.assertRaises(ValueError):
            self.validate(value)
        def mutate(item):
            raw = base64.b64decode(item["acceptance_output"]["original"]["base64"])
            item["acceptance_output"]["original"] = original(b'{"complete":false,' + raw[1:])
        value = self.observation(mutate)
        with self.assertRaises(ValueError):
            self.validate(value)

    def test_call_and_return_identity_argv_and_process_are_bound(self):
        changes = (
            lambda item: item["completion"].update(request_id="another-call"),
            lambda item: item["completion"]["argv"].__setitem__(5, "other-alias"),
            lambda item: item["completion"]["process"].update(pid=True),
            lambda item: item["completion"]["process"].update(start_id=""),
            lambda item: item["request"].update(id=""),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(change))

    def test_argv_target_binary_source_and_assertion_flags_are_exact(self):
        for index, wrong in ((0, "/other/python"), (1, "/other/operator_acceptance.py"),
                             (2, "-O"), (3, "/other/runtime"), (5, "other-target"), (6, "--foreign-out")):
            def mutate(item):
                item["request"]["argv"][index] = wrong
                item["completion"]["argv"][index] = wrong
            with self.subTest(index=index), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(mutate))
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(self.observation(lambda item: item["request"].update(cwd="/different/source")))

    def test_original_timeout_and_terminal_flags_are_strict(self):
        for key, wrong in (("timed_out", True), ("cancelled", True), ("output_complete", 1),
                           ("output_durable", "yes"), ("elapsed_seconds", 361),
                           ("elapsed_seconds", False), ("returncode", -9)):
            with self.subTest(key=key), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(lambda item: item["completion"].update({key: wrong})))
        for value in (True, 359, 361, 360.0):
            with self.subTest(budget=value), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(lambda item: item["request"].update(timeout_seconds=value)))

    def test_original_program_drift_and_all_input_identity_changes_are_refused(self):
        for role in ("interpreter", "binary", "acceptance", "http_client", "source_pair"):
            with self.subTest(role=role), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(
                    lambda item: item["inputs_after"][role]["identity"].update(ctime_ns=123456790)))
        for role in ("acceptance", "http_client", "binary", "source_pair"):
            def mutate(item):
                for side in ("inputs_before", "inputs_after"):
                    item[side][role]["sha256"] = "0" * 64
            with self.subTest(role=role), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(mutate))

    def test_private_input_link_mode_type_and_size_are_not_relaxed(self):
        for field, wrong in (("nlink", 2), ("ino", True), ("bytes", 99), ("mode", stat.S_IFLNK | 0o777),
                             ("mode", stat.S_IFREG | 0o666)):
            def mutate(item):
                for side in ("inputs_before", "inputs_after"):
                    item[side]["acceptance"]["identity"][field] = wrong
            with self.subTest(field=field), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(mutate))

    def test_original_check_count_order_and_result_cannot_be_rehashed_to_success(self):
        def changed_output(item, change):
            value = unpack(item["acceptance_output"]["original"])
            change(value); item["acceptance_output"]["original"] = encoded(value)
        changes = (
            lambda value: value.update(complete=1),
            lambda value: value.update(passed=True),
            lambda value: value["checks"].pop(),
            lambda value: value["checks"].reverse(),
            lambda value: value["checks"][0].update(result="failed"),
            lambda value: value.update(password_prompt_tested=True),
            lambda value: value.update(chatgpt_tunnel_tested=True),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(lambda item: changed_output(item, change)))

    def test_target_alias_account_and_disposable_directory_match_original_selection(self):
        for field, wrong in (("ssh_target", "wrong-alias"), ("target_test_directory", "/home/fixture"),
                             ("target_test_directory", "/tmp/hepta-operator-canary-" + "f" * 32)):
            def mutate(item):
                value = unpack(item["acceptance_output"]["original"]); value[field] = wrong
                item["acceptance_output"]["original"] = encoded(value)
            with self.subTest(field=field), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(mutate))
        for field, wrong in (("uid", True), ("uid", 1001), ("platform", "macos")):
            def mutate(item):
                value = unpack(item["acceptance_output"]["original"]); value["checks"][0]["detail"][field] = wrong
                item["acceptance_output"]["original"] = encoded(value)
            with self.subTest(field=field), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(mutate))

    def test_every_stdout_pass_and_final_count_remain_original(self):
        for raw in (b"", b"ALL_PASS 10\n", b"PASS not-the-original-check\n", b"\xff"):
            with self.subTest(stdout=raw), self.assertRaises(package.OperatorMatrixRefused):
                self.validate(self.observation(lambda item: item.update(stdout=original(raw))))

    def test_matrix_summary_cannot_differ_from_full_original(self):
        value = copy.deepcopy(self.matrix); value["results"][0]["acceptance"]["passed"] += 1
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(value)
        value = copy.deepcopy(self.matrix); value["results"][0]["acceptance"]["checks"][0]["detail"]["uid"] += 1
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(value)

    def test_actual_sudo_selection_has_all_three_original_checks(self):
        value = fixture_observation(self.binding, self.hosts[0], sudo=True)
        matrix = package.assemble_operator_acceptance_matrix(self.hosts, self.binding, [encoded(value)])
        self.assertEqual(matrix["results"][0]["acceptance"]["passed"], 13)
        self.validate(matrix, require_sudo_smoke=True)
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(require_sudo_smoke=True)
        with self.assertRaises(package.OperatorMatrixRefused):
            self.validate(require_sudo_smoke=1)

    def test_two_aliases_for_one_target_still_need_two_distinct_calls_and_outputs(self):
        hosts = [fixture_host("first"), fixture_host("second")]
        for duplicate in ("request", "output"):
            values = [fixture_observation(self.binding, host, index, hosts=hosts) for index, host in enumerate(hosts, 1)]
            if duplicate == "request":
                values[1]["request"]["id"] = values[0]["request"]["id"]
                values[1]["completion"]["request_id"] = values[0]["request"]["id"]
            else:
                path = values[0]["acceptance_output"]["path"]
                values[1]["acceptance_output"]["path"] = path
                values[1]["request"]["argv"][7] = path
                values[1]["completion"]["argv"][7] = path
            with self.subTest(duplicate=duplicate), self.assertRaises(package.OperatorMatrixRefused):
                package.assemble_operator_acceptance_matrix(hosts, self.binding, [encoded(value) for value in values])

    def test_original_program_pins_match_both_complete_current_sources(self):
        for name, relative in (("acceptance", "tests/operator_acceptance.py"),
                               ("http_client", "tests/runtime_http_acceptance.py")):
            raw = (ROOT / relative).read_bytes()
            self.assertEqual(package.OPERATOR_PROGRAMS[name]["bytes"], len(raw))
            self.assertEqual(package.OPERATOR_PROGRAMS[name]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(package.OPERATOR_BASE_CHECKS, BASE_CHECKS)
        self.assertEqual(package.OPERATOR_SUDO_CHECKS, SUDO_CHECKS)

    def file_fixture(self, work):
        root = work / "selected"; (root / "config").mkdir(parents=True, mode=0o755)
        pair_raw = (ROOT / "config/hia-source-pair.json").read_bytes()
        (root / "config/hia-source-pair.json").write_bytes(pair_raw)
        (root / "deploy").mkdir(mode=0o755)
        (root / "deploy/capture-operator-acceptance.py").write_bytes(
            (ROOT / "deploy/capture-operator-acceptance.py").read_bytes())
        selection = {"schema": "hepta.runtime.selected-private-release.v2", "root": str(root),
                     "source_commit": self.binding["source_revision"], "source_tree": self.binding["source_tree"],
                     "binary_sha256": self.binding["binary_sha256"],
                     "hia_source_pair": copy.deepcopy(self.binding["source_pair"])}
        evidence = work / "originals"; evidence.mkdir(mode=0o700)
        path = evidence / "host.json"
        raw = base64.b64decode(self.matrix["results"][0]["original_observation"]["base64"])
        path.write_bytes(raw)
        plan = {"schema": "hepta.runtime.operator-matrix-assembly.v1", "hosts": self.hosts,
                "observations": [{"path": str(path), "sha256": hashlib.sha256(raw).hexdigest()}]}
        plan_path = evidence / "plan.json"; plan_path.write_text(json.dumps(plan))
        return selection, path, plan_path

    def test_file_assembler_retains_complete_pinned_bytes_and_rechecks_selected_package(self):
        with tempfile.TemporaryDirectory() as td:
            selection, path, plan = self.file_fixture(Path(td))
            with patch.object(package, "recheck_selection") as recheck:
                result = package.assemble_operator_matrix_file(plan, selection)
            recheck.assert_called_once_with(selection)
            self.assertEqual(base64.b64decode(result["results"][0]["original_observation"]["base64"]), path.read_bytes())

    def test_wrong_pin_and_symlink_observations_are_refused(self):
        for kind in ("digest", "symlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as td:
                selection, path, plan = self.file_fixture(Path(td))
                if kind == "digest":
                    value = json.loads(plan.read_bytes()); value["observations"][0]["sha256"] = "0" * 64
                    plan.write_text(json.dumps(value))
                else:
                    moved = path.with_suffix(".saved"); path.rename(moved); path.symlink_to(moved)
                with patch.object(package, "recheck_selection"), self.assertRaises((ValueError, OSError, RuntimeError)):
                    package.assemble_operator_matrix_file(plan, selection)

    def test_same_bytes_replacement_during_assembly_is_not_a_stable_original(self):
        with tempfile.TemporaryDirectory() as td:
            selection, path, plan = self.file_fixture(Path(td))
            actual = package.assemble_operator_acceptance_matrix
            def assemble(*args):
                result = actual(*args)
                raw = path.read_bytes(); saved = path.with_suffix(".saved")
                path.rename(saved); path.write_bytes(raw)
                return result
            with patch.object(package, "assemble_operator_acceptance_matrix", side_effect=assemble), \
                 patch.object(package, "recheck_selection"), self.assertRaises(package.OperatorMatrixRefused):
                package.assemble_operator_matrix_file(plan, selection)

    def test_assembler_refuses_changed_package_before_publication(self):
        with tempfile.TemporaryDirectory() as td:
            selection, _path, plan = self.file_fixture(Path(td))
            with patch.object(package, "recheck_selection", side_effect=ValueError("selected package changed")), \
                 self.assertRaisesRegex(ValueError, "selected package changed"):
                package.assemble_operator_matrix_file(plan, selection)

    def test_matrix_validation_is_before_token_lock_or_service_in_upgrade(self):
        module = load_script(ROOT / "deploy/upgrade-operator-user.py", "_matrix_order_upgrade")
        tree = ast.parse((ROOT / "deploy/upgrade-operator-user.py").read_bytes())
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        validators = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Attribute) and node.func.attr == "validate_operator_acceptance_matrix"]
        self.assertEqual(len(validators), 1)
        tokens = [node for node in ast.walk(main) if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == "token" for target in node.targets)]
        locks = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and node.func.attr == "flock"]
        self.assertTrue(tokens and locks)
        self.assertLess(validators[0].lineno, min(node.lineno for node in tokens + locks))
        with tempfile.TemporaryDirectory() as td:
            home = Path(td); conf = home / ".config/hepta-runtime-operator"; conf.mkdir(parents=True)
            (conf / "manifest.json").write_text(json.dumps({
                "endpoint": module.URL, "service": module.SERVICE,
                "hosts": {"fixture": {"uid": 1000, "home": "/fixture", "platform": "linux"}}}))
            (conf / "runtime.json").write_text(json.dumps({"hosts": {
                "fixture": {"ssh_target": "fixture-alias", "remote_state_dir": "/fixture/state"}}}))
            # A missing token is intentional. All weak matrices must be refused
            # before any attempt to read it, open a lock or contact a service.
            matrix_path = home / "matrix.json"; binary = home / "runtime"; binary.write_bytes(b"inert")
            invalid = copy.deepcopy(self.matrix); invalid["binary_sha256"] = hashlib.sha256(b"inert").hexdigest()
            invalid["complete"] = 1
            matrix_path.write_text(json.dumps(invalid))
            selection = {"schema": "hepta.runtime.selected-private-release.v2", "root": str(ROOT),
                         "source_commit": self.binding["source_revision"], "source_tree": self.binding["source_tree"],
                         "binary_sha256": invalid["binary_sha256"],
                         "hia_source_pair": copy.deepcopy(self.binding["source_pair"])}
            argv = ["upgrade-operator-user.py", "--binary", str(binary), "--matrix", str(matrix_path),
                    "--out", str(home / "report.json")]
            with patch.object(module.sys, "argv", argv), patch.object(module.pathlib.Path, "home", return_value=home), \
                 patch.object(module.os, "geteuid", return_value=os.getuid() or 1000), \
                 patch.object(module._release_package, "select_for_installer", return_value=selection), \
                 patch.object(module._release_package, "load_http_client") as client, \
                 patch.object(module._release_package, "load_operator_recovery",
                              return_value=types.SimpleNamespace(DC_PROFILE="fixture")), \
                 patch.object(module, "run") as run, patch.object(module.fcntl, "flock") as flock:
                with self.assertRaisesRegex(module._release_package.OperatorMatrixRefused,
                                            "no matching successful real-host matrix"):
                    module.main()
            run.assert_not_called(); flock.assert_not_called()
            client.return_value.assert_not_called()
            self.assertFalse((conf / "install.lock").exists())


class OperatorAcceptanceOwnerTests(unittest.TestCase):
    """Owner records here are explicitly synthetic metadata, never host results."""
    def setUp(self):
        self.binding = fixture_binding()
        self.hosts = [fixture_host()]
        self.matrix = fixture_matrix(self.binding, self.hosts)

    def changed(self, change):
        matrix = copy.deepcopy(self.matrix)
        value = unpack(matrix["results"][0]["original_observation"])
        change(value)
        matrix["results"][0]["original_observation"] = encoded(value)
        return matrix

    def validate(self, value):
        return package.validate_operator_acceptance_matrix(value, self.hosts, self.binding)

    def owner_change(self, change):
        def mutate(value):
            proof = value["owner"]
            request = unpack(proof["files"]["owners/001.request.json"])
            receipt = unpack(proof["files"]["owners/001.json"])
            change(request, receipt, proof)
            request_raw = package.canonical(request)
            receipt["request_sha256"] = package.digest(request_raw)
            receipt_raw = package.canonical(receipt)
            proof["files"]["owners/001.request.json"] = original(request_raw)
            proof["files"]["owners/001.json"] = original(receipt_raw)
            proof["row"]["owner"]["request_pin"] = package.pin(request_raw)
            proof["row"]["owner"]["receipt_pin"] = package.pin(receipt_raw)
        return self.changed(mutate)

    def intent_change(self, change):
        def mutate(value):
            intent = unpack(value["intent"])
            capture = unpack(intent["capture_request"])
            change(intent, capture, value)
            raw = package.canonical(capture)
            intent["capture_request"] = original(raw)
            intent["capture_argv"][-1] = package.digest(raw)
            value["intent"] = encoded(intent)
        return self.changed(mutate)

    def test_complete_retained_owner_is_admitted_without_execution_authority(self):
        value = self.validate(self.matrix)
        receipt = unpack(unpack(value["results"][0]["original_observation"])["owner"]["files"]["owners/001.json"])
        self.assertFalse(receipt["receipt_authorizes_execution"])
        self.assertFalse(value["scope"]["installation_authorized"])
        self.assertFalse(value["scope"]["observation_producer_authenticated"])

    def test_each_original_owner_file_is_required(self):
        value = unpack(self.matrix["results"][0]["original_observation"])
        for name in value["owner"]["files"]:
            with self.subTest(file=name), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.changed(lambda item: item["owner"]["files"].pop(name)))

    def test_rehashed_owner_deadline_cleanup_and_script_changes_are_refused(self):
        changes = (
            lambda request, receipt, proof: request.update(deadline_ns=request["started_ns"] + 361_000_000_000),
            lambda request, receipt, proof: request.update(cleanup_seconds=4),
            lambda request, receipt, proof: request.update(cwd="/foreign/source"),
            lambda request, receipt, proof: request["implementation"].update(path="/foreign/owner.py"),
            lambda request, receipt, proof: request["command"].__setitem__(0, "/bin/sh"),
            lambda request, receipt, proof: proof["files"].update({"steps/001.sh": original(b"exit 0\n")}),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.owner_change(change))

    def test_rehashed_owner_non_success_and_partial_cleanup_never_authorize_matrix(self):
        changes = (
            lambda r, x, p: x.update(returncode=False),
            lambda r, x, p: x.update(timed_out=True),
            lambda r, x, p: x.update(interrupted_signals=[15]),
            lambda r, x, p: x.update(owner_error="inert failure"),
            lambda r, x, p: x.update(event_overflow=True),
            lambda r, x, p: x["cleanup"].update(complete=1),
            lambda r, x, p: x["cleanup"].update(observed_echild=False),
            lambda r, x, p: x["cleanup"].update(remaining_direct_children=[123]),
            lambda r, x, p: x["cleanup"].update(elapsed_ns=3_000_000_001),
            lambda r, x, p: x.update(receipt_authorizes_execution=True),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.owner_change(change))

    def test_original_child_reap_events_and_supervisor_identity_are_bound(self):
        changes = (
            lambda r, x, p: x["events"].pop(),
            lambda r, x, p: x["events"].append(copy.deepcopy(x["events"][-1])),
            lambda r, x, p: x.update(supervisor_pid=92),
            lambda r, x, p: x["direct_and_adopted_children"][0].update(start_ticks=999),
            lambda r, x, p: p["files"].update({"owners/001.stderr": original(b"inert unexpected error\n")}),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.owner_change(change))

    def test_completion_pid_start_and_elapsed_come_from_original_owner(self):
        for field, wrong in (("elapsed_seconds", 1.0), ("process", {"pid": 999, "start_id": "linux-start-ticks:1001"})):
            with self.subTest(field=field), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.changed(lambda value: value["completion"].update({field: wrong})))

    def test_original_capture_requires_active_intent_and_same_actual_argv(self):
        changes = (
            lambda intent, capture, value: capture.update(ready=False),
            lambda intent, capture, value: capture.update(ready=1),
            lambda intent, capture, value: capture.update(intent_id="different-attempt"),
            lambda intent, capture, value: intent["capture_argv"].__setitem__(1, "-O"),
            lambda intent, capture, value: intent["capture_process"].update(pid=91),
            lambda intent, capture, value: intent["capture_process"].update(start_ticks=True),
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.intent_change(change))

    def test_capture_selects_entire_host_set_without_dropping_or_adding_rows(self):
        for hosts in ([], self.hosts * 2, self.hosts + [fixture_host("extra")]):
            with self.subTest(hosts=hosts), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.intent_change(lambda intent, capture, value: capture.update(hosts=hosts)))

    def test_capture_package_identity_is_bound_to_binary_pair_and_manifest(self):
        changes = {
            "source_commit": "0" * 40, "source_tree": "0" * 40, "binary_sha256": "0" * 64,
            "manifest_sha256": "0" * 64, "root": "/other/root", "binary": "/other/runtime",
            "hia_source_pair": {}, "publisher_authenticated": True,
        }
        for key, wrong in changes.items():
            with self.subTest(field=key), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.intent_change(
                    lambda intent, capture, value: intent["package_selection"].update({key: wrong})))

    def test_owner_helper_bundle_and_capture_full_source_paths_are_not_aliases(self):
        for name in ("owner", "formal", "bundle", "capture"):
            def mutate(value):
                value["inputs_before"][name]["path"] = "/foreign/" + name
                value["inputs_after"] = copy.deepcopy(value["inputs_before"])
                intent = unpack(value["intent"]); intent["inputs_before"] = copy.deepcopy(value["inputs_before"])
                value["intent"] = encoded(intent)
            with self.subTest(input=name), self.assertRaises((ValueError, RuntimeError)):
                self.validate(self.changed(mutate))

    def test_original_owner_three_programs_remain_complete_exact_sources(self):
        for name, contract in package.OPERATOR_OWNER_PROGRAMS.items():
            raw = (ROOT / contract["relative"]).read_bytes()
            self.assertEqual({key: contract[key] for key in ("bytes", "sha256")}, package.pin(raw))
        module = package.operator_owner_module(ROOT)
        self.assertTrue(callable(module.execute_step))
        self.assertTrue(callable(module.admit_owner))

    def test_inactive_capture_refuses_before_package_or_owner_or_evidence(self):
        capture = load_script(ROOT / "deploy/capture-operator-acceptance.py", "_capture_inactive_control")
        with tempfile.TemporaryDirectory() as td:
            work = Path(td).resolve()
            request = {"schema": "hepta.runtime.operator-acceptance-capture.v1", "ready": False,
                       "intent_id": "inert-inactive", "release_manifest": "/inert/manifest.json",
                       "expected_release_manifest_sha256": "0" * 64, "binary": "/inert/runtime",
                       "hosts": self.hosts, "host": "fixture", "sudo_smoke": False,
                       "evidence_directory": str(work / "evidence")}
            raw = package.canonical(request); path = work / "request.json"; path.write_bytes(raw)
            with patch.object(capture, "package_source", return_value=package), \
                 patch.object(package, "verify_release") as verify, \
                 patch.object(package, "operator_owner_module") as owner, \
                 patch.object(capture, "write_new") as write, \
                 self.assertRaisesRegex(package.OperatorMatrixRefused, "explicit active request"):
                capture.capture(path, package.digest(raw))
            verify.assert_not_called(); owner.assert_not_called(); write.assert_not_called()
            self.assertFalse((work / "evidence").exists())

    def test_capture_intent_is_create_only_and_terminal_symlink_is_refused(self):
        capture = load_script(ROOT / "deploy/capture-operator-acceptance.py", "_capture_write_control")
        with tempfile.TemporaryDirectory() as td:
            work = Path(td).resolve(); path = work / "INTENT.json"
            capture.write_new(path, b"original intent\n")
            with self.assertRaises(FileExistsError):
                capture.write_new(path, b"replacement\n")
            self.assertEqual(path.read_bytes(), b"original intent\n")
            target = work / "target"; target.write_bytes(b"unchanged")
            link = work / "linked"; link.symlink_to(target)
            with self.assertRaises(OSError):
                capture.write_new(link, b"replacement")
            self.assertEqual(target.read_bytes(), b"unchanged")

    def test_package_source_domains_include_the_entry_and_original_owner_dependencies(self):
        expected = {"deploy/capture-operator-acceptance.py", "tests/operator_acceptance.py",
                    "scripts/hia_release_formal_owner.py", "scripts/hia_release_formal.py",
                    "scripts/hia_release_bundle.py"}
        standalone = load_script(ROOT / "deploy/release_package_v2.py", "_matrix_capture_v2")
        self.assertEqual(set(package.OPERATOR_CAPTURE_SOURCE_PAYLOAD), expected)
        self.assertEqual(set(standalone.OPERATOR_CAPTURE_SOURCE_PAYLOAD), expected)
        self.assertTrue(expected <= set(package.SOURCE_REQUIRED))


def capture_fixture_run(test, *, late_replace=False, fail_input=False):
    """Real file capture with an inert step adapter; it never launches a process."""
    import shutil
    import sys
    import time
    capture = load_script(ROOT / "deploy/capture-operator-acceptance.py", "_operator_capture_fixture")
    work_manager = tempfile.TemporaryDirectory(prefix="operator-capture-inert-")
    test.addCleanup(work_manager.cleanup)
    work = Path(work_manager.name).resolve(); source = work / "source"; source.mkdir(mode=0o755)
    required = {"config/hia-source-pair.json", "tests/operator_acceptance.py", "tests/runtime_http_acceptance.py",
                "deploy/capture-operator-acceptance.py", "deploy/release_package.py",
                "scripts/hia_release_formal_owner.py", "scripts/hia_release_formal.py", "scripts/hia_release_bundle.py"}
    for relative in required:
        path = source / relative; path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, path); path.chmod(0o644)
    binary = source / "bin/hepta-runtime"; binary.parent.mkdir(); binary.write_bytes(b"inert-not-executable-runtime"); binary.chmod(0o755)
    interpreter = work / "inert-python"; interpreter.write_bytes(b"inert-not-executable-python"); interpreter.chmod(0o755)
    bash_root = work / "inert-system-bin"; bash_root.mkdir(mode=0o755)
    (bash_root / "bash").write_bytes(b"inert-not-executable-shell"); (bash_root / "bash").chmod(0o755)
    manifest = source / "manifest.json"; manifest.write_text('{"scope":"inert selected-package adapter"}\n')
    host = fixture_host(uid=os.getuid())
    selection = {"schema": "hepta.runtime.selected-private-release.v2", "root": str(source),
        "manifest_path": str(manifest), "manifest_sha256": package.digest(manifest.read_bytes()),
        "source_commit": "a" * 40, "source_tree": "b" * 40,
        "binary": str(binary), "binary_sha256": package.digest(binary.read_bytes()),
        "hia_source_pair": json.loads((source / "config/hia-source-pair.json").read_bytes()),
        "publisher_authenticated": False, "native_or_mcp_qualified": False, "production_activated": False}
    binding = package.operator_matrix_binding(source, selection["binary_sha256"], selection)
    evidence = work / "evidence"
    request = {"schema": "hepta.runtime.operator-acceptance-capture.v1", "ready": True,
               "intent_id": "inert-capture-control", "release_manifest": str(manifest),
               "expected_release_manifest_sha256": selection["manifest_sha256"],
               "binary": str(binary), "hosts": [host], "host": host["host"], "sudo_smoke": False,
               "evidence_directory": str(evidence)}
    raw = package.canonical(request); request_path = work / "request.json"; request_path.write_bytes(raw)
    original_owner_module = package.operator_owner_module
    original_observation = package._operator_observation
    original_read = package.read_member
    original_root = package.canonical_root
    reads = []; step_calls = []
    def selected_root(path):
        # This is an inert tool adapter, like the inert interpreter and step.
        # It never admits or runs the executor's actual system shell.
        if Path(path) == Path("/usr/bin"):
            return original_root(bash_root)
        return original_root(path)
    def read(root, relative, **kwargs):
        path = str(Path(root) / relative); reads.append(path)
        if fail_input and path == str(source / "tests/runtime_http_acceptance.py"):
            raise OSError("inert selected input failure")
        return original_read(root, relative, **kwargs)
    def step_runner(step, core, output, env, core_sha, temp, attempt, deadline):
        step_calls.append(step)
        test.assertEqual(core, source); test.assertEqual(output, evidence)
        value = fixture_observation(binding, host)
        def project(value):
            if isinstance(value, str):
                return value.replace("/fixture/original-source", str(source)).replace(
                    "/fixture/evidence/fixture", str(evidence)).replace("/fixture/python", str(interpreter))
            if isinstance(value, list):return [project(x) for x in value]
            if isinstance(value, dict):return {k:project(v) for k,v in value.items()}
            return value
        proof = project(value["owner"]); row = proof["row"]
        owner_request = project(unpack(value["owner"]["files"]["owners/001.request.json"]))
        receipt = project(unpack(value["owner"]["files"]["owners/001.json"]))
        script = step["run"].encode(); row["run"] = package.pin(script)
        script_pin = {"path": str(evidence / "steps/001.sh"), **package.pin(script)}
        started = time.monotonic_ns(); delta = started - owner_request["started_ns"]
        owner_request.update(parent_pid=os.getpid(), started_ns=started,
                             deadline_ns=int(deadline * 1e9), script=script_pin)
        receipt.update(parent_pid=os.getpid(), deadline_ns=owner_request["deadline_ns"], script=script_pin)
        for event in receipt["events"]:event["monotonic_ns"] += delta
        request_bytes = package.canonical(owner_request)
        receipt["request_sha256"] = package.digest(request_bytes)
        receipt_bytes = package.canonical(receipt)
        row["owner"].update(request_pin=package.pin(request_bytes), receipt_pin=package.pin(receipt_bytes))
        files = {name:base64.b64decode(item["base64"]) for name,item in value["owner"]["files"].items()}
        files.update({"steps/001.sh":script, "owners/001.request.json":request_bytes, "owners/001.json":receipt_bytes})
        (output / "owners").mkdir(mode=0o700)
        for name, content in files.items():capture.write_new(output / name, content)
        capture.write_new(output / "acceptance.json", base64.b64decode(value["acceptance_output"]["original"]["base64"]))
        return row
    def owner_module(root):
        module = original_owner_module(root)
        if Path(root) == source:module.execute_step = step_runner
        return module
    def observation(*args, **kwargs):
        result = original_observation(*args, **kwargs)
        if late_replace:
            path = source / "tests/runtime_http_acceptance.py"
            saved = path.with_suffix(".original"); path.rename(saved); path.write_bytes(saved.read_bytes()); path.chmod(0o644)
        return result
    flags = types.SimpleNamespace(**{name:getattr(sys.flags,name) for name in dir(sys.flags)
                                     if not name.startswith("_") and not callable(getattr(sys.flags,name))})
    flags.isolated = 1; flags.optimize = 0
    actual_argv = [str(interpreter), "-I", "-B", str(source / "deploy/capture-operator-acceptance.py"),
                   "--request", str(request_path), "--request-sha256", package.digest(raw)]
    clean = {name:"" for name in ("BASH_ENV","ENV","PYTHONPATH","PYTHONHOME","PYTHONOPTIMIZE",
                                  "PYTHONSTARTUP","PYTHONINSPECT","LD_PRELOAD","LD_AUDIT")}
    error = None; result = None
    with patch.object(capture, "ROOT", source), patch.object(capture, "package_source", return_value=package), \
         patch.object(package, "verify_release", return_value=selection), patch.object(package, "recheck_selection"), \
         patch.object(package, "operator_owner_module", side_effect=owner_module), \
         patch.object(package, "_operator_observation", side_effect=observation), \
         patch.object(package, "read_member", side_effect=read), \
         patch.object(package, "canonical_root", side_effect=selected_root), \
         patch.object(sys, "flags", flags), patch.object(sys, "dont_write_bytecode", True), \
         patch.object(sys, "executable", str(interpreter)), patch.object(sys, "orig_argv", actual_argv), \
         patch.dict(os.environ, clean):
        try:result = capture.capture(request_path, package.digest(raw))
        except BaseException as caught:error = caught
    return {"work":work, "source":source, "evidence":evidence, "result":result, "error":error,
            "reads":reads, "step_calls":step_calls, "binding":binding, "host":host}


class OperatorCaptureConstructorTests(unittest.TestCase):
    def test_entry_constructs_protocol_from_retained_inert_owner_outputs(self):
        value = capture_fixture_run(self)
        self.assertIsNone(value["error"], repr(value["error"]))
        self.assertEqual(len(value["step_calls"]), 1)
        raw = (value["evidence"] / "OBSERVATION.json").read_bytes()
        original_result = json.loads(raw)
        self.assertEqual(original_result["inputs_before"], original_result["inputs_after"])
        self.assertEqual(original_result["owner"]["files"]["logs/001.stdout"], original_result["stdout"])
        matrix = package.assemble_operator_acceptance_matrix([value["host"]], value["binding"], [original(raw)])
        self.assertTrue(matrix["complete"])
        self.assertFalse(matrix["scope"]["observation_producer_authenticated"])
        self.assertFalse(value["result"]["service_installed"])
        self.assertFalse(value["result"]["installation_authorized"])
        for name in ("CLOSURE.json", "FINAL_CLOSURE.json"):
            self.assertEqual(json.loads((value["evidence"] / name).read_bytes())["errors"], [])

    def test_same_byte_source_replacement_in_final_validator_prevents_publication(self):
        value = capture_fixture_run(self, late_replace=True)
        self.assertIsInstance(value["error"], package.OperatorMatrixRefused)
        self.assertEqual(len(value["step_calls"]), 1)
        self.assertFalse((value["evidence"] / "OBSERVATION.json").exists())
        final = json.loads((value["evidence"] / "FINAL_CLOSURE.json").read_bytes())
        self.assertTrue(any("http_client" in item for item in final["errors"]))
        self.assertEqual(len(final["inputs_after"]), 10)

    def test_partial_input_failure_rechecks_every_completed_capture_without_dispatch(self):
        value = capture_fixture_run(self, fail_input=True)
        self.assertIsInstance(value["error"], OSError)
        self.assertEqual(value["step_calls"], [])
        self.assertFalse(value["evidence"].exists())
        for path in (value["work"] / "inert-python", value["source"] / "bin/hepta-runtime",
                     value["source"] / "deploy/capture-operator-acceptance.py", value["source"] / "tests/operator_acceptance.py"):
            self.assertGreaterEqual(value["reads"].count(str(path)), 2)


if __name__ == "__main__":
    unittest.main()
