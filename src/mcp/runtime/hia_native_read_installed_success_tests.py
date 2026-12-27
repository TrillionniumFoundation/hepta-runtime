# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite installed-success source controls: no service, image, Worker or lease.

Rust supplies its actual complete bundle. Direct/discovery execution reconstructs
that same closed projection. Root-owned file custody and gateway replies below
are explicitly inert fixtures, not an installation or native qualification.
"""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import types
import unittest
from unittest import mock

PROFILE = "same-boot-native-read-system-manager-installed-gateway-success-development-v1"
SCOPE = "system-manager-installed-gateway-success-v1"
INSTALLATION_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
OLD_SUCCESS = "same-boot-native-read-system-manager-owned-parent-success-sudo-n-development-v1"
OLD_SCOPE = "system-manager-owned-parent-success-sudo-n-v1"
KEYS = frozenset(("protocol", "native", "capture", "terminal", "directory", "custody", "manager"))
SELECTED = {
    "manager": (65071, "a4e96120cbe36f77bd2a6fa69d9ae0e88d82bb4a89de458f8442e30a3423acb6"),
    "native": (13047, "88002220d2137e3a519070175aebea226967eb7e2cb6d7c5af807e5ec2af3166"),
    "custody": (62417, "f79ac017a90b7275c066b88f415721a6934d61e4eddc93e3c0cf3fb53952d5b2"),
}
_CAPTURED = None


def source_control_cloexec_pipe(flags):
    """Test-only pipe2 capability for captured Linux source on other Unix hosts."""
    if flags != os.O_CLOEXEC:
        raise ValueError("source control requires exactly O_CLOEXEC")
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        if os.get_inheritable(read_fd) or os.get_inheritable(write_fd):
            raise ValueError("source control pipe must close both descriptors on exec")
    except BaseException as error:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError as cleanup:
                error.add_note("source control pipe cleanup failed: " + repr(cleanup))
        raise
    return read_fd, write_fd


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def decode(raw):
    def pairs(items):
        result = {}
        for name, value in items:
            if name in result:
                raise ValueError("duplicate finite control input")
            result[name] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite input")))


def project(original, declared):
    raw = original.encode()
    if len(raw) != declared["source_bytes"] or digest(raw) != declared["source_sha256"]:
        raise ValueError("complete original source differs")
    selected = original
    for patch in declared["patches"]:
        before, after = patch["before"], patch["after"]
        if not before or not after or selected.count(before) != 1 or after in selected:
            raise ValueError("unique projection boundary differs")
        selected = selected.replace(before, after, 1)
    raw = selected.encode()
    if len(raw) != declared["output_bytes"] or digest(raw) != declared["output_sha256"]:
        raise ValueError("complete selected source differs")
    inverse = selected
    for patch in reversed(declared["patches"]):
        if inverse.count(patch["after"]) != 1:
            raise ValueError("unique inverse boundary differs")
        inverse = inverse.replace(patch["after"], patch["before"], 1)
    if inverse != original:
        raise ValueError("original source is not preserved")
    return selected


def payload():
    global _CAPTURED
    if _CAPTURED is None:
        here = Path(__file__).resolve().parent
        names = {
            "protocol": "hia_native_read_success_protocol.py",
            "native": "hia_native_read_success_policy.py",
            "capture": "hia_native_read_release_ledger_transport.py",
            "terminal": "hia_native_read_release_terminal.py",
            "custody": "hia_native_read_success_custody.py",
            "manager": "hia_native_read_success_manager.py",
        }
        original = {key: (here / name).read_text(encoding="utf-8") for key, name in names.items()}
        jobs = (here / "jobs.rs").read_text(encoding="utf-8")
        matches = re.findall(r'const PRIVATE_DIRECTORY_CODE: &str = r#"(.*?)"#;', jobs, re.S)
        if len(matches) != 1:
            raise ValueError("exact shared directory source is absent")
        original["directory"] = matches[0]
        declaration = decode((here / "hia_native_read_installed_success.projection.json").read_bytes())
        selected = dict(original)
        for key, declared in declaration["sources"].items():
            selected[key] = project(original[key], declared)
        _CAPTURED = {"original": original, "selected": selected,
                     "declaration": declaration, "jobs": jobs}
    value = _CAPTURED
    if type(value) is not dict or set(value) != {"original", "selected", "declaration", "jobs"}:
        raise ValueError("closed finite control payload required")
    if type(value["jobs"]) is not str or not 0 < len(value["jobs"].encode()) <= 1 << 20:
        raise ValueError("complete captured Rust observation source required")
    for kind in ("original", "selected"):
        sources = value[kind]
        if type(sources) is not dict or set(sources) != KEYS or not all(
                type(raw) is str and 0 < len(raw.encode()) <= 1 << 20 for raw in sources.values()):
            raise ValueError("complete seven sources required")
    for key, (size, sha) in SELECTED.items():
        raw = value["selected"][key].encode()
        if len(raw) != size or digest(raw) != sha:
            raise ValueError("actual selected bundle differs: " + key)
    return value


def module(source, name):
    loaded = types.ModuleType(name)
    exec(compile(source, "<installed-success-source-control:" + name + ">",
                 "exec", dont_inherit=True, optimize=0), loaded.__dict__)
    return loaded


def request_fixture(sources, installation):
    manifest_raw = canonical({"profile": PROFILE, "manager_installation": installation})
    request = {
        "manager_scope": SCOPE, "execution_mode": "operator", "platform": "linux",
        "hia_worker_cgroup_protocol": 1, "job_id": "installed-success-control",
        "job_dir": "/synthetic-fixture/state/jobs/installed-success-control",
        "unit": "hepta-runtime-job-installed-success-control",
        "request_digest": "a" * 64, "launch_nonce": "1" * 32, "timeout_seconds": 20,
        "allow_job_network": False, "nice": 10, "cpu_quota_percent": 37,
        "memory_max_bytes": 32 << 20, "hia_worker_release": {"subject_sha256": "b" * 64},
        "hia_worker_terminal_sources": copy.deepcopy(sources),
    }
    request["hia_worker_terminal"] = {
        "schema": "hepta.hia.worker-terminal-success-custody-request.v1",
        "bindings": {key: request[key] for key in ("job_id", "job_dir", "unit", "request_digest")},
        "terminal": {
            "selection": {"profile": PROFILE, "manifest": "/synthetic-fixture/terminal.json",
                          "manifest_sha256": digest(manifest_raw)},
            "manifest_json": manifest_raw.decode(),
        },
        "ledger": {}, "timeout_seconds": 10, "custody_seconds": 80,
    }
    request["hia_worker_terminal"]["bindings"]["subject_sha256"] = "b" * 64
    return request


class InstalledSuccessSourceControls(unittest.TestCase):
    def setUp(self):
        self.sources = payload()["selected"]
        self.manager = module(self.sources["manager"], "installed_manager_control")
        self.manager.SOURCE_SHA256 = digest(self.sources["manager"].encode())
        self.deadline = time.monotonic() + 10
        self.files = {}
        self.directory = "/usr/local/libexec/hepta-worker-manager/u1001/" + "f" * 64
        self.installation_path = self.directory + "/INSTALLATION.json"
        members = {
            "gateway": (self.directory + "/gateway", b"inert gateway\n", 0o755),
            "policy": (self.directory + "/policy.py", b"inert policy\n", 0o644),
            "python": ("/synthetic-fixture/python3", b"inert python\n", 0o755),
            "systemctl": ("/usr/bin/systemctl", b"inert systemctl\n", 0o755),
            "systemd_run": ("/usr/bin/systemd-run", b"inert systemd-run\n", 0o755),
        }
        for index, (name, (path, raw, mode)) in enumerate(members.items(), 11):
            self.files[path] = [raw, {
                "path": path, "device": 1, "inode": index, "uid": 0, "gid": 0,
                "mode": mode, "bytes": len(raw), "sha256": digest(raw),
                "mtime_ns": 17, "ctime_ns": 19,
            }]
        self.config = {
            "schema": "hepta.hia.worker-manager-installation.v1",
            "profile": INSTALLATION_PROFILE, "installation_id": "f" * 64,
            "operator_uid": 1001, "operator_gid": 1002,
            "runtime_commit": "c" * 40, "runtime_tree": "d" * 40, "core_commit": "e" * 40,
            "gateway": {key: self.files[members["gateway"][0]][1][key] for key in ("bytes", "sha256")},
            "policy": {key: self.files[members["policy"][0]][1][key] for key in ("bytes", "sha256")},
            "executables": {name: {key: self.files[members[name][0]][1][key]
                                  for key in ("path", "bytes", "sha256")}
                            for name in ("python", "systemctl", "systemd_run")},
            "limits": {"active_jobs": 2, "cpu_quota_percent": 100,
                       "memory_max_bytes": 64 << 20, "minimum_nice": 10},
            "state_root": "/var/lib/hepta-worker-manager-gateway",
        }
        self.installation = self.install_config()
        self.request = request_fixture(self.sources, self.installation)
        for name, value in (("getuid", 1001), ("geteuid", 1001), ("getgid", 1002), ("getegid", 1002)):
            patch = mock.patch.object(self.manager.os, name, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        self.sudo = {"path": "/usr/bin/sudo", "device": 1, "inode": 2, "uid": 0, "gid": 0,
                     "mode": 0o4755, "bytes": 11, "sha256": digest(b"inert sudo\n"),
                     "mtime_ns": 17, "ctime_ns": 19}
        patch = mock.patch.object(self.manager, "sudo_identity", return_value=self.sudo)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(self.manager, "installed_file", side_effect=self.capture)
        self.capture_mock = patch.start()
        self.addCleanup(patch.stop)

    def install_config(self):
        raw = canonical(self.config)
        self.files[self.installation_path] = [raw, {
            "path": self.installation_path, "device": 1, "inode": 31, "uid": 0, "gid": 0,
            "mode": 0o644, "bytes": len(raw), "sha256": digest(raw),
            "mtime_ns": 17, "ctime_ns": 19,
        }]
        return {"path": self.installation_path, "sha256": digest(raw)}

    def capture(self, path, deadline, *, mode=None, maximum=32 << 20):
        # Only root-owned file custody is mocked; the original source, profile,
        # configuration/member bytes, limits and authority comparisons all run.
        self.manager.remaining(deadline)
        raw, identity = self.files[path]
        self.assertLessEqual(len(raw), maximum)
        if mode is not None:
            self.assertEqual(identity["mode"], mode)
        return raw, copy.deepcopy(identity)

    def freeze(self):
        return self.manager.freeze_request(self.request, self.deadline)

    def stopped(self, invocation, **kwargs):
        envelope = decode(kwargs["input"])
        reply = {
            "schema": "hepta.hia.worker-manager-gateway-result.v1", "status": "RETURNED",
            "request_sha256": digest(kwargs["input"]),
            "installation_sha256": envelope["installation_sha256"],
            "operation": envelope["operation"], "sequence": 1,
            "result": {"returncode": 0, "stdout_hex": b"stopped\n".hex(), "stderr_hex": ""},
            "root_owner_sha256": "2" * 64, "worker_execution_qualified": False,
            "lease_release_authorized": False, "full_hia_business_worker_qualified": False,
        }
        return subprocess.CompletedProcess(invocation, 0, canonical(reply), b"")

    def test_complete_projection_changes_only_the_explicit_three_members(self):
        value = payload()
        declared = value["declaration"]
        self.assertEqual(set(declared["sources"]), {"manager", "native", "custody"})
        self.assertEqual((declared["profile"], declared["manager_scope"], declared["installation_profile"]),
                         (PROFILE, SCOPE, INSTALLATION_PROFILE))
        for key in KEYS:
            if key in declared["sources"]:
                self.assertEqual(project(value["original"][key], declared["sources"][key]), self.sources[key])
            else:
                self.assertEqual(value["original"][key], self.sources[key])
        # Full inverse retains original cleanup/lease/image loading algorithms.
        for key in ("manager", "native", "custody"):
            inverse = self.sources[key]
            for patch in reversed(declared["sources"][key]["patches"]):
                inverse = inverse.replace(patch["after"], patch["before"], 1)
            self.assertEqual(inverse.encode(), value["original"][key].encode())
            self.assertEqual(ast.dump(ast.parse(inverse), include_attributes=False),
                             ast.dump(ast.parse(value["original"][key]), include_attributes=False))


        # Current Rust observation helpers are admitted by both the original
        # success manager and its installed projection, with no source fallback.
        jobs = value["jobs"]
        for selection in ("original", "selected"):
            manager = module(value[selection]["manager"], "observation_" + selection)
            for kind in ("status", "read", "cancel"):
                with self.subTest(selection=selection, kind=kind):
                    matches = re.findall(
                        r'const ' + kind.upper() + r'_CODE: &str = r#"(.*?)"#;',
                        jobs, re.S)
                    self.assertEqual(len(matches), 1)
                    source = matches[0]
                    expanded = manager.observation_source(source, kind)
                    self.assertIsInstance(ast.parse(expanded), ast.Module)
                    if kind == "status":
                        def identity(raw):
                            return next(node for node in ast.parse(raw).body
                                        if isinstance(node, ast.FunctionDef)
                                        and node.name == "process_identity")
                        self.assertEqual(ast.dump(identity(source), include_attributes=False),
                                         ast.dump(identity(expanded), include_attributes=False))
                    with self.assertRaises(ValueError):
                        manager.observation_source(source + "\n", kind)

    def test_captured_bundle_requires_observation_sources_without_filesystem_fallback(self):
        value = payload()
        rejected = [
            {key: raw for key, raw in value.items() if key != "jobs"},
            dict(value, jobs_path="/unread-finite-control/jobs.rs"),
        ]
        rejected.extend(dict(value, jobs=raw) for raw in
                        (None, b"inert bytes", "", "x" * ((1 << 20) + 1)))
        with mock.patch.object(Path, "read_text", side_effect=AssertionError("filesystem fallback")):
            with mock.patch.dict(globals(), {"_CAPTURED": value}):
                self.assertIs(payload(), value)
            for changed in rejected:
                with self.subTest(jobs_type=type(changed.get("jobs")).__name__,
                                  keys=sorted(changed)), \
                        mock.patch.dict(globals(), {"_CAPTURED": changed}), \
                        self.assertRaises(ValueError):
                    payload()

    def test_actual_seven_source_setup_requires_the_new_policy_manager_and_wire(self):
        custody = module(self.sources["custody"], "installed_custody_control")
        custody.setup(self.sources)
        self.assertEqual(custody.COMPILED_SOURCES, self.sources)
        self.assertEqual(custody.manager.PROFILE_SCOPES, {PROFILE: SCOPE})
        self.assertEqual(custody.native.PROFILE, PROFILE)
        self.assertEqual(custody.manager.SOURCE_SHA256, digest(self.sources["manager"].encode()))
        self.assertEqual((custody.p.REQUEST_BYTES, custody.p.RESULT_BYTES), (3008, 256))
        for key in ("manager", "native", "protocol"):
            changed = dict(self.sources)
            if key == "protocol":
                changed[key] = changed[key].replace("b'HHTSRQ01'", "b'OLDTRQ01'", 1)
            else:
                changed[key] = payload()["original"][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                module(self.sources["custody"], "crossed_custody_control").setup(changed)
        for changed in ({k: v for k, v in self.sources.items() if k != "manager"},
                        dict(self.sources, extra="pass")):
            with self.assertRaises(ValueError):
                custody.setup(changed)

    def test_selection_is_explicit_and_never_upgrades_an_old_or_absent_profile(self):
        self.assertIs(self.manager.selection(self.request), self.request["hia_worker_terminal"])
        for profile, scope in ((INSTALLATION_PROFILE, "system-manager-installed-gateway-v1"),
                               (OLD_SUCCESS, OLD_SCOPE), (PROFILE, OLD_SCOPE), (None, None)):
            changed = copy.deepcopy(self.request)
            changed["manager_scope"] = scope
            changed["hia_worker_terminal"]["terminal"]["selection"]["profile"] = profile
            with self.subTest(profile=profile, scope=scope), self.assertRaises(ValueError):
                self.manager.selection(changed)
        for key, value in (("execution_mode", "isolated"), ("platform", "macos"),
                           ("hia_worker_cgroup_protocol", True), ("timeout_seconds", 0)):
            changed = copy.deepcopy(self.request)
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.manager.selection(changed)
        self.capture_mock.assert_not_called()

    def test_root_installation_profile_remains_distinct_and_all_original_pins_are_required(self):
        accepted = self.manager.installed_configuration(self.installation, self.deadline)
        self.assertEqual(accepted["configuration"], self.config)
        self.assertEqual(set(accepted["members"]), {"gateway", "policy", "python", "systemctl", "systemd_run"})
        for key, value in (("profile", PROFILE), ("operator_uid", 0),
                           ("runtime_commit", "e" * 39), ("extra_authority", True)):
            original = copy.deepcopy(self.config)
            self.config[key] = value
            pin = self.install_config()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.manager.installed_configuration(pin, self.deadline)
            self.config = original
            self.installation = self.install_config()
        path = self.directory + "/gateway"
        self.files[path][0] += b"changed"
        with self.assertRaisesRegex(ValueError, "member bytes differ"):
            self.manager.installed_configuration(self.installation, self.deadline)

    def test_first_owner_freezes_complete_authority_and_same_byte_replacements_are_refused(self):
        owner = self.freeze()
        self.assertEqual(owner["scope"], SCOPE)
        self.assertEqual(owner["launch_deadline_monotonic_ns"], int(self.deadline * 1e9))
        self.assertEqual(owner["authority"]["source_closure_sha256"], digest(canonical(self.sources)))
        self.assertEqual(owner["authority"]["configuration"]["profile"], INSTALLATION_PROFILE)
        self.assertEqual(self.manager.validate_request(self.request, self.deadline), owner)
        with self.assertRaisesRegex(ValueError, "cannot be supplied or replaced"):
            self.freeze()
        for path in (self.installation_path, self.directory + "/gateway", "/usr/bin/systemctl"):
            self.files[path][1]["inode"] += 1
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "authority differs"):
                self.manager.validate_request(self.request, self.deadline)
            self.files[path][1]["inode"] -= 1
        changed = copy.deepcopy(self.request)
        changed["hia_worker_terminal_sources"]["capture"] += "\n"
        with self.assertRaisesRegex(ValueError, "authority differs"):
            self.manager.validate_request(changed, self.deadline)

    def test_gateway_effect_is_zero_argument_sudo_while_original_show_stays_unprivileged(self):
        owner = self.freeze()
        action = ["/usr/bin/systemctl", "--system", "--no-ask-password", "stop", owner["parent_unit"]]
        with mock.patch.object(self.manager.subprocess, "run", side_effect=self.stopped) as run:
            result = self.manager.command(action, self.deadline, text=True, request=self.request)
        self.assertEqual(result.stdout, "stopped\n")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0], [
            "/usr/bin/sudo", "-n", "-u", "root", "-g", "root", "--", self.directory + "/gateway"])
        envelope = decode(run.call_args.kwargs["input"])
        self.assertEqual(envelope["operation"], "parent-stop")
        self.assertEqual(envelope["bindings"]["request_digest"], self.request["request_digest"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 10)
        query = ["/usr/bin/systemctl", "--system", "--no-ask-password", "show",
                 self.request["unit"] + ".service", "--no-pager",
                 "--property=" + ",".join(self.manager.STATUS_PROPERTIES)]
        done = subprocess.CompletedProcess(query, 0, b"LoadState=loaded\n", b"")
        with mock.patch.object(self.manager.subprocess, "run", return_value=done) as run:
            result = self.manager.command(query, self.deadline, request=self.request)
        self.assertEqual(run.call_args.args[0], query)
        self.assertNotIn("input", run.call_args.kwargs)
        self.assertEqual(result.manager_command["installed_authority_after"], "unchanged")

    def test_refused_gateway_cannot_retry_fall_back_or_upgrade_a_receipt_claim(self):
        owner = self.freeze()
        argv = ["/usr/bin/systemctl", "--system", "--no-ask-password", "stop", owner["parent_unit"]]
        for field, replacement in (("request_sha256", "3" * 64),
                                   ("installation_sha256", "3" * 64),
                                   ("operation", "worker-launch"),
                                   ("worker_execution_qualified", True),
                                   ("lease_release_authorized", True),
                                   ("full_hia_business_worker_qualified", True)):
            def crossed(invocation, **kwargs):
                done = self.stopped(invocation, **kwargs)
                reply = decode(done.stdout)
                reply[field] = replacement
                return subprocess.CompletedProcess(invocation, 0, canonical(reply), b"")
            with self.subTest(field=field), mock.patch.object(
                    self.manager.subprocess, "run", side_effect=crossed) as run:
                with self.assertRaisesRegex(ValueError, "acknowledgement binding differs"):
                    self.manager.command(argv, self.deadline, request=self.request)
                self.assertEqual(run.call_count, 1)
        failure = subprocess.TimeoutExpired(["inert"], 0.01, output=b"partial", stderr=b"original")
        with mock.patch.object(self.manager.subprocess, "run", side_effect=failure) as run:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                self.manager.command(argv, self.deadline, request=self.request)
        self.assertIs(caught.exception, failure)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(failure.manager_command["state"], "timed_out")
        with self.assertRaisesRegex(ValueError, "no legacy fallback"):
            self.manager.authorized_argv(argv, self.request, self.deadline)

    def test_launch_preserves_all_sandbox_properties_and_installed_resource_bounds(self):
        owner = self.freeze()
        argv = self.manager.launch_command(self.request, "pass", "bound", "/synthetic-fixture/python3")
        properties = [argv[index + 1] for index, arg in enumerate(argv[:-1]) if arg == "--property"]
        for expected in ("User=1001", "Group=1002", "PrivateUsers=yes", "ProtectControlGroups=yes",
                         "NoNewPrivileges=yes", "Delegate=no", "KillMode=control-group", "Restart=no",
                         "CapabilityBoundingSet=", "AmbientCapabilities=", "UMask=0077",
                         "RuntimeMaxSec=80s", "PrivateNetwork=yes"):
            self.assertIn(expected, properties)
        with mock.patch.object(self.manager.os.path, "realpath", side_effect=lambda path: path):
            envelope = self.manager.installed_gateway_request(argv, self.request, owner, self.deadline)
            self.assertEqual(envelope["operation"], "worker-launch")
            self.assertEqual(envelope["payload"]["runner"], "pass")
            self.assertEqual(envelope["payload"]["timeout_seconds"], 20)
            for key, value in (("cpu_quota_percent", 101), ("memory_max_bytes", 65 << 20), ("nice", 9)):
                changed = copy.deepcopy(self.request)
                changed[key] = value
                expanded = self.manager.launch_command(changed, "pass", "bound", "/synthetic-fixture/python3")
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "resource authority"):
                    self.manager.installed_gateway_request(expanded, changed, owner, self.deadline)

    def test_original_observation_scope_and_current_authority_cannot_replace_the_frozen_owner(self):
        owner = self.freeze()
        query = {key: self.request[key] for key in ("manager_scope", "job_id", "job_dir", "unit", "request_digest")}
        self.manager.validate_observation(query, self.request)
        for key, value in (("manager_scope", OLD_SCOPE), ("job_id", "other"),
                           ("job_dir", "/synthetic-fixture/other"), ("unit", "other"),
                           ("request_digest", "4" * 64)):
            changed = dict(query, **{key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "cannot replace"):
                self.manager.validate_observation(changed, self.request)
        changed = copy.deepcopy(self.request)
        changed["system_manager_owner"]["authority"]["members"]["gateway"]["inode"] += 1
        with self.assertRaisesRegex(ValueError, "authority differs"):
            self.manager.validate_request(changed, self.deadline)
        self.assertEqual(owner["scope"], SCOPE)

    def test_selected_native_manifest_captures_the_sixth_installation_member_before_image_creation(self):
        native = module(self.sources["native"], "installed_native_manifest_control")
        rows = {"policy_source": b"inert source", "policy_image": b"inert image",
                "compiler_input": b"inert source", "compiler_output": b"inert output",
                "compiler_receipt": b"inert receipt", "manager_installation": b"inert installation"}
        files = {"/synthetic-fixture/" + name: raw for name, raw in rows.items()}
        manifest = {"schema": "hepta.hia.worker-terminal-success-native-manifest.v1",
                    "profile": PROFILE, "compiler_sha256": native.COMPILER_SHA,
                    "cold_qualified": False, "whole_stack_closure": False,
                    **{name: {"path": "/synthetic-fixture/" + name, "sha256": digest(raw)}
                       for name, raw in rows.items()}}
        manifest_raw = canonical(manifest)
        files["/synthetic-fixture/manifest.json"] = manifest_raw
        captured = {"selection": {"profile": PROFILE, "manifest": "/synthetic-fixture/manifest.json",
                                 "manifest_sha256": digest(manifest_raw)},
                    "manifest_json": manifest_raw.decode()}
        reads = []
        class InertInputs:
            def __init__(self, deadline):
                self.deadline = deadline
            def read(self, path):
                reads.append(str(path))
                return files[str(path)]
            def recheck(self):
                pass
            def close(self):
                pass
        class ImageBoundary(Exception):
            pass
        # Fixture-only flags/pins allow the original manifest checks to reach
        # Image; that constructor always raises before mmap or native execution.
        with mock.patch.object(native, "Inputs", InertInputs), \
                mock.patch.object(native.sys, "flags", types.SimpleNamespace(optimize=0, isolated=1, no_site=1)), \
                mock.patch.object(native.sys, "dont_write_bytecode", True), \
                mock.patch.object(native.sys, "platform", "linux"), \
                mock.patch.object(native.os, "uname", return_value=types.SimpleNamespace(machine="x86_64")), \
                mock.patch.object(native, "SOURCE_SHA", digest(rows["policy_source"])), \
                mock.patch.object(native, "IMAGE_SHA", digest(rows["policy_image"])), \
                mock.patch.object(native, "Image", side_effect=ImageBoundary("inert image boundary")) as image:
            with self.assertRaises(ImageBoundary):
                native.Native(captured, self.deadline)
            self.assertEqual(reads, ["/synthetic-fixture/manifest.json"] +
                             ["/synthetic-fixture/" + name for name in rows])
            self.assertEqual(image.call_count, 1)
            files["/synthetic-fixture/manager_installation"] += b"changed"
            with self.assertRaisesRegex(ValueError, "manager_installation pin differs"):
                native.Native(captured, self.deadline)
            self.assertEqual(image.call_count, 1)
            missing = copy.deepcopy(manifest)
            missing.pop("manager_installation")
            raw = canonical(missing)
            files["/synthetic-fixture/manifest.json"] = raw
            changed = copy.deepcopy(captured)
            changed["manifest_json"] = raw.decode()
            changed["selection"]["manifest_sha256"] = digest(raw)
            with self.assertRaisesRegex(ValueError, "bounded development profile"):
                native.Native(changed, self.deadline)
            self.assertEqual(image.call_count, 1)

    def test_custody_query_keeps_only_the_new_profile_and_cannot_switch_a_live_selection(self):
        custody = module(self.sources["custody"], "installed_custody_query_control")
        custody.setup(self.sources)
        query = {"terminal": {"selection": {"profile": PROFILE}}}
        with mock.patch.object(custody, "_original_query", return_value=("bindings", "old")):
            self.assertEqual(custody.query(query), ("bindings", "old"))
            self.assertEqual(custody._selected_manager_profile, PROFILE)
            for profile in (INSTALLATION_PROFILE, OLD_SUCCESS, None):
                changed = {"terminal": {"selection": {"profile": profile}}}
                with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "old owner profile"):
                    custody.query(changed)
            custody._selected_manager_profile = OLD_SUCCESS
            with self.assertRaisesRegex(ValueError, "cannot change"):
                custody.query(query)

    def test_original_success_decision_accepts_only_outcome_four_and_full_wire_bindings(self):
        custody = module(self.sources["custody"], "installed_custody_decision_control")
        custody.setup(self.sources)
        wire = bytes(range(256)) * 11 + bytes(range(192))
        self.assertEqual(len(wire), 3008)
        decision = {"version": 1, "status": 0, "action": 2, "operation": 2, "outcome": 4,
                    "authority_flags": [0, 0], "bindings_sha256": wire[256:288].hex(),
                    "policy_source_sha256": custody.native.SOURCE_SHA,
                    "request_digest": wire[320:352].hex(), "lease_sha256": wire[384:416].hex()}
        with mock.patch.object(custody.p, "result", return_value=decision):
            self.assertIs(custody.decision(bytes(256), wire, 2), decision)
        for field, value in (("outcome", 1), ("outcome", 2), ("outcome", 3), ("outcome", 5),
                             ("authority_flags", [1, 0]), ("request_digest", "0" * 64),
                             ("lease_sha256", "0" * 64), ("bindings_sha256", "0" * 64)):
            altered = dict(decision, **{field: value})
            with self.subTest(field=field, value=value), \
                    mock.patch.object(custody.p, "result", return_value=altered):
                with self.assertRaisesRegex(ValueError, "native terminal policy refused"):
                    custody.decision(bytes(256), wire, 2)



    def startup_custody_fixture(self):
        self.request["hia_worker_terminal"]["bindings"]["owner_sha256"] = "e" * 64
        owner = self.freeze()
        custody = module(self.sources["custody"], "installed_success_startup_custody")
        custody.setup(self.sources)
        bindings = self.request["hia_worker_terminal"]["bindings"]
        boot_id = "11111111-1111-1111-1111-111111111111"
        request_raw = custody.p.canonical(self.request)
        value = {"schema": "hepta.hia.worker-terminal-success-original-keeper.v1",
            "bindings": bindings,
            "query_sha256": custody.sha(custody.p.canonical(self.request["hia_worker_terminal"])),
            "request_sha256": custody.sha(request_raw), "pid": 4321, "start_ticks": 12345,
            "uid": owner["uid"], "boot_id": boot_id,
            "socket": custody.socket_name(bindings, self.request["launch_nonce"]),
            "expires_monotonic_ns": owner["launch_deadline_monotonic_ns"] + 60 * 10**9,
            "profile": PROFILE, "cold_qualified": False, "cross_boot_qualified": False}
        return custody, owner, bindings, request_raw, value

    def test_success_startup_identity_accepts_only_its_original_keeper_schema(self):
        custody, owner, bindings, request_raw, value = self.startup_custody_fixture()
        with mock.patch.object(custody, "boot", return_value=value["boot_id"]):
            keeper = custody._startup_identity(self.request, request_raw, bindings,
                custody.p.canonical(value), owner["launch_deadline_monotonic_ns"], 4321, 12345, value["boot_id"])
            self.assertEqual(keeper["custody_deadline_monotonic_ns"], value["expires_monotonic_ns"])
            crossed = dict(value, schema="hepta.hia.worker-terminal-original-keeper.v1")
            with self.assertRaises(ValueError):
                custody._startup_identity(self.request, request_raw, bindings,
                    custody.p.canonical(crossed), owner["launch_deadline_monotonic_ns"], 4321, 12345, value["boot_id"])

    def test_success_installed_start_keeps_success_ack_and_refuses_failure_ack(self):
        custody = module(self.sources["custody"], "installed_success_startup_ack")
        custody.setup(self.sources)
        for ack in (b"S", b"R"):
            child = types.SimpleNamespace(pid=4321, returncode=None)
            child.poll = mock.Mock(side_effect=lambda: child.returncode)
            child.kill = mock.Mock()
            def wait(timeout):
                self.assertEqual(timeout, 2)
                child.returncode = -9
                return -9
            child.wait = mock.Mock(side_effect=wait)
            def spawn(argv, **kwargs):
                self.assertEqual(argv[1:5], ["-I", "-S", "-B", "-c"])
                self.assertTrue(kwargs["start_new_session"])
                compile(argv[-1], "<captured-success-keeper-command>", "exec")
                return child
            with self.subTest(ack=ack), \
                    mock.patch.object(custody, "query", return_value=(self.request["hia_worker_terminal"]["bindings"], {})), \
                    mock.patch.object(custody, "boot", return_value="11111111-1111-1111-1111-111111111111"), \
                    mock.patch.object(custody.p, "ticks", return_value=12345), \
                    mock.patch.object(custody.os, "pipe2",
                        getattr(os, "pipe2", source_control_cloexec_pipe), create=True), \
                    mock.patch.object(custody.subprocess, "Popen", side_effect=spawn) as called, \
                    mock.patch.object(custody.select, "select", side_effect=lambda r, w, e, t: (r, [], [])), \
                    mock.patch.object(custody.os, "read", return_value=ack), \
                    mock.patch.object(custody, "_recover_unacknowledged_start", return_value={"cleanup_only": True}) as recovery:
                if ack == b"S":
                    custody.start_keeper(self.sources, self.request, self.deadline)
                    recovery.assert_not_called()
                    child.kill.assert_not_called()
                    child.wait.assert_not_called()
                else:
                    with self.assertRaisesRegex(ValueError, "did not acknowledge"):
                        custody.start_keeper(self.sources, self.request, self.deadline)
                    child.kill.assert_called_once()
                    child.wait.assert_called_once_with(timeout=2)
                    self.assertEqual(recovery.call_count, 1)
                self.assertEqual(called.call_count, 1)

    def test_original_success_sudo_keeps_its_original_startup_path(self):
        original = payload()["original"]
        custody = module(original["custody"], "original_success_startup_path")
        custody.setup(original)
        request = dict(self.request, manager_scope=OLD_SCOPE)
        with mock.patch.object(custody, "_original_start_keeper", return_value="original-success") as old, \
                mock.patch.object(custody.subprocess, "Popen") as spawn:
            self.assertEqual(custody.start_keeper(original, request, self.deadline), "original-success")
            old.assert_called_once_with(original, request, self.deadline)
            spawn.assert_not_called()


if __name__ == "__main__":
    if sys.argv[1:] == ["--captured-bundle"]:
        raw = sys.stdin.buffer.read((8 << 20) + 1)
        if not 0 < len(raw) <= 8 << 20:
            raise ValueError("bounded complete Rust bundle required")
        _CAPTURED = decode(raw)
        payload()
        unittest.main(argv=[sys.argv[0], "-v"])
    else:
        unittest.main()
