#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited; SPDX-License-Identifier: Apache-2.0
"""Source/refusal controls; not installed MCP, AppArmor, native or fs-verity qualification."""
from __future__ import annotations
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "deploy/worker-current-hosted.py"
spec = importlib.util.spec_from_file_location("current_hosted_under_test", PATH)
hosted = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hosted)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                        usedforsecurity=False).hexdigest()

class CurrentHostedWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="current-hosted-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.op = {"host": "worker", "uid": 1000, "gid": 1000, "groups": [27, 1000],
                   "state_root": "/home/worker/worker-state", "artifact_roots": ["/home/worker/artifacts"],
                   "timeout_seconds": 120, "memory_max_bytes": 1024 * 1024 * 1024}
        self.identity = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64,
                         "catalog_sha256": "3" * 64, "source_root": "/opt/core",
                         "package_root": "/opt/runtime"}
        self.base = {"state_dir": "/home/worker/controller-state", "hosts": {"worker": {
            "platform": "linux", "execution_mode": "operator", "allow_execute": True,
            "allow_write": True, "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_read_path_prefixes": ["/opt", "/home/worker"],
            "allowed_write_path_prefixes": ["/home/worker"],
            "protected_path_prefixes": [], "remote_state_dir": "/home/worker/process-state"}},
            "unrelated": {"preserve": [1, 2, 3]}}

    def configured(self, base=None, op=None):
        return hosted.configuration(self.base if base is None else base,
                                    self.op if op is None else op, "/opt/subject", "4" * 64,
                                    self.identity)

    def args(self, subject):
        p, i = subject["operator"], subject["identities"]
        value = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                 "--state-root", p["state_root"], "--expected-worker-sha256", i["worker_sha256"],
                 "--expected-backend-sha256", i["backend_sha256"],
                 "--expected-catalog-sha256", i["catalog_sha256"]]
        for root in p["artifact_roots"]:
            value.extend(("--artifact-root", root))
        return value + ["--request-json-stdin"]

    def row_and_commit(self):
        raw = b"installed source\n"
        row = {"a.py": {"bytes": len(raw), "sha256": digest(raw), "blob": blob(raw), "mode": "100644"}}
        tree_raw = b"100644 a.py\0" + bytes.fromhex(blob(raw))
        tree = hashlib.sha1(b"tree " + str(len(tree_raw)).encode() + b"\0" + tree_raw,
                            usedforsecurity=False).hexdigest()
        commit_raw = ("tree " + tree + "\nauthor Fixture <fixture@example.invalid> 1 +0000\n"
                      "committer Fixture <fixture@example.invalid> 1 +0000\n\nfixture\n").encode()
        commit = hashlib.sha1(b"commit " + str(len(commit_raw)).encode() + b"\0" + commit_raw,
                              usedforsecurity=False).hexdigest()
        return raw, row, commit_raw, commit

    def test_descriptor_separates_hosted_native_and_fsverity(self):
        value = hosted.descriptor()
        self.assertEqual(value["profile"], "linux-current-hosted-python-worker-v1")
        self.assertEqual(value["runtime_field"], "hia_worker")
        for field in ("native_hiaset01", "native_receipt", "native_hia_worker_qualified",
                      "fsverity_typed_worker_qualified", "default_memfd_qualified",
                      "installed_typed_mcp_qualified", "automatic_fallback"):
            self.assertIs(value["scope"][field], False)
        value["scope"]["native_receipt"] = True
        self.assertIs(hosted.SCOPE["native_receipt"], False)

    def test_describe_is_an_actual_isolated_cli_without_write(self):
        before = set(self.root.iterdir())
        result = subprocess.run([sys.executable, "-I", "-B", str(PATH), "describe",
                                 "--profile", hosted.PROFILE], cwd=self.root,
                                capture_output=True, timeout=20, check=True)
        self.assertEqual(json.loads(result.stdout), hosted.descriptor())
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertEqual(result.stderr, b"")

    def test_duplicate_and_nonfinite_json_refused(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                hosted.parse(raw)

    def test_paths_and_digests_reject_aliases(self):
        for name in ("/", "/a/../b", "/a//b", "a", "/a/", "/a with space", "/a\0b"):
            with self.subTest(path=name), self.assertRaises(ValueError):
                hosted.absolute(name)
        for value in ("0" * 64, "A" * 64, "f" * 63, None):
            with self.subTest(digest=value), self.assertRaises(ValueError):
                hosted.sha(value)

    def test_operator_account_and_groups_bound(self):
        account = types.SimpleNamespace(pw_name="worker", pw_gid=1000)
        with patch.object(hosted.pwd, "getpwuid", return_value=account), \
             patch.object(hosted.os, "getgrouplist", return_value=[1000, 27]):
            self.assertEqual(hosted.operator_selection(self.op), self.op)
            wrong = copy.deepcopy(self.op)
            wrong["groups"] = [999999]
            with self.assertRaisesRegex(ValueError, "account and group"):
                hosted.operator_selection(wrong)

    def test_operator_cannot_change_original_resource_contract(self):
        for field, value in (("timeout_seconds", 121), ("memory_max_bytes", 1),
                             ("uid", 0), ("groups", [1000, 27])):
            altered = copy.deepcopy(self.op)
            altered[field] = value
            with patch.object(hosted.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_name="worker", pw_gid=1000)), \
                 patch.object(hosted.os, "getgrouplist", return_value=[1000, 27]), \
                 self.subTest(field=field), self.assertRaises(ValueError):
                hosted.operator_selection(altered)

    def test_configuration_preserves_host_authority_and_adds_only_worker(self):
        before = copy.deepcopy(self.base)
        selected, roots = self.configured()
        self.assertEqual(self.base, before)
        self.assertEqual({k: v for k, v in selected.items() if k != "hia_worker"}, before)
        self.assertEqual(selected["hia_worker"]["python_executable"], "/opt/subject/worker-" + "4" * 64)
        self.assertEqual(selected["hia_worker"]["working_directory"], "/opt/core")
        self.assertEqual(selected["hia_worker"]["catalog_sha256"], "3" * 64)
        self.assertEqual(len(roots), 3)
        self.assertFalse(any(k.startswith("worker_release") for k in selected["hia_worker"]))

    def test_configuration_does_not_replace_native_or_other_selection(self):
        for field in ("hia_worker", "hia_worker_terminal", "hia_worker_connected_verity",
                      "hia_legacy_observation", "hia_native_read", "android_scalar", "hia_future_selection"):
            base = copy.deepcopy(self.base)
            base[field] = {}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "already selected"):
                self.configured(base)

    def test_configuration_refuses_missing_execute_or_write(self):
        for field in ("allow_execute", "allow_write", "allow_job_network"):
            base = copy.deepcopy(self.base)
            base["hosts"]["worker"][field] = False
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.configured(base)

    def test_configuration_cannot_widen_read_or_write_policy(self):
        for field, value in (("allowed_read_path_prefixes", ["/home/worker"]),
                             ("allowed_write_path_prefixes", []),
                             ("protected_path_prefixes", ["/opt"])):
            base = copy.deepcopy(self.base)
            base["hosts"]["worker"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.configured(base)

    def test_namespace_overlap_and_artifact_parent_refused(self):
        for state, artifacts in (("/home/worker", []), ("/opt/core/state", []),
                                 ("/home/worker/state", ["/opt"]),
                                 ("/home/worker/state", ["/opt/runtime/data"])):
            op = copy.deepcopy(self.op)
            op["state_root"], op["artifact_roots"] = state, artifacts
            with self.subTest(state=state, artifacts=artifacts), self.assertRaises(ValueError):
                self.configured(op=op)

    def test_nullable_absent_hia_worker_keeps_original_base_shape(self):
        base = copy.deepcopy(self.base)
        base["hia_worker"] = None
        selected, _ = self.configured(base)
        self.assertIs(base["hia_worker"], None)
        self.assertIsInstance(selected["hia_worker"], dict)

    def test_exact_original_worker_arguments_admitted(self):
        subject = {"operator": self.op, "identities": self.identity}
        values = self.args(subject)
        self.assertEqual(hosted.worker_arguments(subject, values), values[5:])

    def test_native_flags_and_changed_state_never_forwarded(self):
        subject = {"operator": self.op, "identities": self.identity}
        original = self.args(subject)
        changed = list(original)
        changed[6] = "/other-state"
        for argv in (original + ["--native-helpers-manifest", "/etc/unknown"],
                     original + ["--execution-mode", "linux-owned-native-v1"],
                     original[1:], changed, ["-c", "print('unreviewed')"]):
            with self.subTest(argv=argv), self.assertRaisesRegex(ValueError, "exact configured"):
                hosted.worker_arguments(subject, argv)

    def test_expected_identity_arguments_are_exact(self):
        subject = {"operator": self.op, "identities": self.identity}
        original = self.args(subject)
        for token in ("1" * 64, "2" * 64, "3" * 64):
            altered = list(original)
            altered[altered.index(token)] = "9" * 64
            with self.subTest(pin=token), self.assertRaises(ValueError):
                hosted.worker_arguments(subject, altered)

    def test_core_record_uses_real_raw_commit_oid(self):
        raw, rows, commit_raw, commit = self.row_and_commit()
        value = hosted.core_record(hosted.canonical(rows), commit_raw, commit)
        self.assertEqual(value["commit"], commit)
        self.assertEqual(value["files"], rows)
        self.assertEqual(value["raw_commit"], hosted.pin(commit_raw))
        self.assertFalse(value["publisher_authenticated"])
        self.assertFalse(value["execution_qualified"])

    def test_wrong_raw_commit_rejected(self):
        raw, rows, commit_raw, commit = self.row_and_commit()
        for altered in (commit_raw + b"\n", commit_raw.replace(b"fixture\n", b"other\n")):
            with self.subTest(raw=altered), self.assertRaisesRegex(ValueError, "raw Core commit"):
                hosted.core_record(hosted.canonical(rows), altered, commit)

    def test_core_rows_reject_wrong_types_and_modes(self):
        raw, rows, commit_raw, commit = self.row_and_commit()
        for field, value in (("bytes", True), ("sha256", "A" * 64), ("blob", "g" * 40),
                             ("mode", "120000")):
            changed = copy.deepcopy(rows)
            changed["a.py"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                hosted.core_record(hosted.canonical(changed), commit_raw, commit)

    def test_output_is_bounded_and_does_not_publish_itself(self):
        output = hosted.Output()
        output.write("report")
        output.buffer.write(b"\n")
        self.assertEqual(bytes(output.raw), b"report\n")
        with self.assertRaisesRegex(ValueError, "transport limit"):
            output.write(b"x" * hosted.REPORT_LIMIT)
        self.assertEqual(bytes(output.raw), b"report\n")

    def test_current_core_refuses_preimported_module(self):
        fake = types.ModuleType("hepta")
        with patch.dict(sys.modules, {"hepta": fake}):
            with self.assertRaisesRegex(ValueError, "before source admission"):
                with hosted.current_core(self.root):
                    self.fail("entered")

    def test_current_core_restores_import_path_on_exception(self):
        before = list(sys.path)
        with self.assertRaisesRegex(RuntimeError, "body"):
            with hosted.current_core(self.root):
                self.assertEqual(sys.path[0], str(self.root))
                module = types.ModuleType("hepta.fixture")
                module.__file__ = str(self.root / "fixture.py")
                sys.modules["hepta.fixture"] = module
                raise RuntimeError("body")
        self.assertEqual(sys.path, before)
        self.assertNotIn("hepta.fixture", sys.modules)

    def test_loaded_core_outside_installed_root_refused(self):
        with self.assertRaisesRegex(ValueError, "outside installed source"):
            with hosted.current_core(self.root):
                module = types.ModuleType("hepta.fixture")
                module.__file__ = "/outside/fixture.py"
                sys.modules["hepta.fixture"] = module
        self.assertNotIn("hepta.fixture", sys.modules)

    def test_fresh_path_never_reuses_existing_namespace(self):
        path = self.root / "existing"
        path.mkdir()
        with self.assertRaisesRegex(ValueError, "cannot be converted"):
            hosted.fresh(path)
        self.assertEqual(hosted.fresh(self.root / "new"), str(self.root / "new"))

    def test_inputs_read_actual_bytes_and_close_descriptors(self):
        path = self.root / "pin"
        raw = b"held input"
        path.write_bytes(raw)
        path.chmod(0o600)
        held = hosted.Inputs(time.monotonic() + 10)
        self.assertEqual(held.read(path, digest(raw)), raw)
        fds = [fd for item in held.items for fd in item["opened"]]
        held.close()
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_inputs_reject_link_and_replaced_name(self):
        source = self.root / "source"
        source.write_bytes(b"pin")
        source.chmod(0o600)
        alias = self.root / "alias"
        alias.symlink_to(source)
        held = hosted.Inputs(time.monotonic() + 10)
        with self.assertRaises(OSError):
            held.read(alias, digest(b"pin"))
        os.unlink(alias)
        self.assertEqual(held.read(source, digest(b"pin")), b"pin")
        replacement = self.root / "replacement"
        replacement.write_bytes(b"pin")
        replacement.chmod(0o600)
        os.replace(replacement, source)
        with self.assertRaisesRegex(ValueError, "changed|replaced"):
            held.close()

    def test_inputs_reject_hardlink_and_changed_content(self):
        source = self.root / "source"
        source.write_bytes(b"pin")
        source.chmod(0o600)
        other = self.root / "hard"
        os.link(source, other)
        held = hosted.Inputs(time.monotonic() + 10)
        with self.assertRaises(ValueError):
            held.read(source, digest(b"pin"))
        other.unlink()
        held.read(source, digest(b"pin"))
        source.write_bytes(b"PIN")
        with self.assertRaises(ValueError):
            held.close()

    def test_launcher_binds_subject_adapter_and_interpreter(self):
        raw = hosted.launcher("/opt/subject/subject.json", "1" * 64,
                              "/opt/package/" + hosted.ENTRY, "2" * 64, "/usr/bin/python3.12")
        self.assertTrue(raw.startswith(b"#!/usr/bin/python3.12 -I\n"))
        self.assertIn(b"sys.dont_write_bytecode=True", raw)
        self.assertIn(("'1" + "1" * 63 + "'").encode(), raw)
        self.assertIn(("'2" + "2" * 63 + "'").encode(), raw)
        compile(raw, "installed-launcher", "exec", dont_inherit=True)
        self.assertNotIn(b"subprocess", raw)
        self.assertNotIn(b"shell=True", raw)

    def test_actual_launcher_refuses_wrong_adapter_before_entering_it(self):
        source = self.root / "adapter"
        marker = self.root / "executed"
        source.write_text("open(" + repr(str(marker)) + ", 'w').write('bad')\n")
        source.chmod(0o644)
        script = self.root / "launcher"
        script.write_bytes(hosted.launcher("/opt/subject/subject.json", "1" * 64,
                                           str(source), "2" * 64, sys.executable))
        result = subprocess.run([sys.executable, "-I", "-B", str(script)], cwd=self.root,
                                capture_output=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists())
        self.assertEqual(result.stdout, b"")

    def test_admin_boundary_refuses_before_package_and_output(self):
        output = self.root / "out"
        with patch.object(hosted.os, "geteuid", return_value=1000), \
             self.assertRaisesRegex(ValueError, "administrator"):
            hosted.install(package_root="/missing", package_sha256="1" * 64,
                           core_root="/missing/core", core_rows="/missing/rows",
                           core_rows_sha256="2" * 64, core_commit_raw="/missing/raw",
                           core_commit_raw_sha256="3" * 64, operator_file="/missing/operator",
                           operator_sha256="4" * 64, base_file="/missing/base",
                           base_sha256="5" * 64, output=str(output))
        self.assertFalse(output.exists())

    def test_subject_refuses_native_schema_and_scope_upgrade(self):
        with self.assertRaises(ValueError):
            hosted.validate_subject({"schema": "hepta.hia.worker-release-subject.v1"})
        altered = hosted.descriptor()
        altered["scope"]["native_receipt"] = True
        with self.assertRaises(ValueError):
            hosted.validate_subject(altered)

    def test_readonly_subject_read_requires_exact_root_mode(self):
        source = self.root / "subject"
        source.write_bytes(b"{}")
        source.chmod(0o644)
        held = hosted.Inputs(time.monotonic() + 10)
        with self.assertRaises(ValueError):
            held.read(source, digest(b"{}"), root_readonly=True)
        self.assertEqual(held.items, [])

    def test_original_deadline_failure_does_not_write_namespace(self):
        path = self.root / "never"
        with self.assertRaises(TimeoutError):
            hosted.guard(time.monotonic() - 1)
        self.assertFalse(path.exists())

    def consumer(self):
        spec = importlib.util.spec_from_file_location("current_hosted_release_fixture",
                        ROOT / "deploy/release_package.py")
        value = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(value)
        return value

    def core_fixture(self):
        raw, rows, commit_raw, commit = self.row_and_commit()
        root = self.root / "installed-core"
        root.mkdir()
        (root / "a.py").write_bytes(raw)
        (root / "a.py").chmod(0o644)
        record = hosted.core_record(hosted.canonical(rows), commit_raw, commit)
        return root, record, commit

    def test_complete_core_reader_accepts_actual_tree_rows_and_bytes(self):
        root, record, commit = self.core_fixture()
        consumer = self.consumer()
        with patch.object(hosted, "protected_path") as protected:
            observed = hosted.admit_core(consumer, root, record, commit, time.monotonic() + 10)
        self.assertEqual(set(observed["files"]), {"a.py"})
        self.assertEqual(protected.call_args_list[0].args, (root,))
        self.assertIn(unittest.mock.call(root / "a.py"), protected.call_args_list)

    def test_complete_core_reader_rejects_byte_tamper(self):
        root, record, commit = self.core_fixture()
        (root / "a.py").write_bytes(b"different bytes\n")
        with patch.object(hosted, "protected_path"), self.assertRaisesRegex(ValueError, "Core file differs"):
            hosted.admit_core(self.consumer(), root, record, commit, time.monotonic() + 10)

    def test_complete_core_reader_rejects_extra_and_missing_members(self):
        root, record, commit = self.core_fixture()
        (root / "extra").write_bytes(b"extra")
        (root / "extra").chmod(0o644)
        with patch.object(hosted, "protected_path"), self.assertRaisesRegex(ValueError, "member set"):
            hosted.admit_core(self.consumer(), root, record, commit, time.monotonic() + 10)
        (root / "extra").unlink()
        (root / "a.py").unlink()
        with patch.object(hosted, "protected_path"), self.assertRaisesRegex(ValueError, "member set"):
            hosted.admit_core(self.consumer(), root, record, commit, time.monotonic() + 10)

    def test_complete_core_reader_rejects_changed_git_tree_and_source_row_pin(self):
        root, record, commit = self.core_fixture()
        for field, replacement in (("tree", "a" * 40),
                                   ("source_rows", {"bytes": 1, "sha256": "b" * 64})):
            altered = copy.deepcopy(record)
            altered[field] = replacement
            with self.subTest(field=field), patch.object(hosted, "protected_path"), self.assertRaises(ValueError):
                hosted.admit_core(self.consumer(), root, altered, commit, time.monotonic() + 10)

    def test_complete_core_reader_rejects_symlink_and_undeclared_directory(self):
        root, record, commit = self.core_fixture()
        (root / "alias").symlink_to(root / "a.py")
        with patch.object(hosted, "protected_path"), self.assertRaises(ValueError):
            hosted.admit_core(self.consumer(), root, record, commit, time.monotonic() + 10)
        (root / "alias").unlink()
        (root / "empty").mkdir()
        with patch.object(hosted, "protected_path"), self.assertRaisesRegex(ValueError, "directory set"):
            hosted.admit_core(self.consumer(), root, record, commit, time.monotonic() + 10)

    def test_request_is_byte_exact_and_overflow_is_refused(self):
        import io
        raw = b'{"literal":"unchanged"}\n'
        self.assertEqual(hosted.read_request(io.BytesIO(raw)), raw)
        with self.assertRaisesRegex(ValueError, "request exceeds"):
            hosted.read_request(io.BytesIO(b"x" * (hosted.REPORT_LIMIT + 1)))
        original = sys.stdin
        with self.assertRaisesRegex(RuntimeError, "body"):
            with hosted.request_stream(raw):
                self.assertEqual(sys.stdin.buffer.read(), raw)
                raise RuntimeError("body")
        self.assertIs(sys.stdin, original)

    def test_capability_guard_rejects_each_effective_capability_domain(self):
        names = ("CapEff", "CapPrm", "CapInh", "CapAmb")
        zero = "\n".join(name + ":\t0000000000000000" for name in names)
        with patch.object(hosted.Path, "read_text", return_value=zero):
            hosted.require_zero_capabilities()
        for name in names:
            value = "\n".join(item + ":\t" + ("0000000000200000" if item == name else "0000000000000000")
                              for item in names)
            with self.subTest(name=name), patch.object(hosted.Path, "read_text", return_value=value), self.assertRaisesRegex(ValueError, "zero"):
                hosted.require_zero_capabilities()

    def test_configured_group_subset_cannot_invent_account_groups(self):
        selected = copy.deepcopy(self.op)
        selected["groups"] = [1000]
        with patch.object(hosted.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_name="worker", pw_gid=1000)), \
             patch.object(hosted.os, "getgrouplist", return_value=[27, 1000]):
            self.assertEqual(hosted.operator_selection(selected), selected)
            selected["groups"] = [0, 1000]
            with self.assertRaises(ValueError):
                hosted.operator_selection(selected)

    def namespace_environment(self):
        return {"boot_id": "cf661505-1f86-4da3-8153-5a72021fac44",
                "user_namespace": [4, 4026531837]}

    def own_namespace_stat(self, name, *args, **kwargs):
        if name == "/proc/self/ns/user":
            return types.SimpleNamespace(st_dev=4, st_ino=4026531837)
        raise PermissionError(13, "Permission denied", name)

    def test_current_namespace_reads_only_self_when_pid1_is_denied(self):
        environment = self.namespace_environment()
        with patch.object(hosted.os, "stat", side_effect=self.own_namespace_stat) as observed, \
             patch.object(hosted.Path, "read_text", return_value=environment["boot_id"]):
            self.assertEqual(hosted.current_namespace(), environment)
        self.assertEqual(observed.call_args_list, [unittest.mock.call("/proc/self/ns/user")])

    def test_administrator_namespace_still_requires_pid1_access(self):
        with patch.object(hosted.os, "stat", side_effect=self.own_namespace_stat), \
             patch.object(hosted.Path, "read_text", return_value=self.namespace_environment()["boot_id"]), \
             self.assertRaises(PermissionError):
            hosted.namespace()

    def test_administrator_namespace_rejects_device_and_inode_mismatch(self):
        for device, inode in ((5, 4026531837), (4, 4026531838)):
            own = types.SimpleNamespace(st_dev=4, st_ino=4026531837)
            initial = types.SimpleNamespace(st_dev=device, st_ino=inode)
            with self.subTest(device=device, inode=inode), \
                 patch.object(hosted.os, "stat", side_effect=[own, initial]), \
                 patch.object(hosted.Path, "read_text", return_value=self.namespace_environment()["boot_id"]), \
                 self.assertRaisesRegex(ValueError, "initial user namespace required"):
                hosted.namespace()

    def test_administrator_namespace_records_exact_initial_environment(self):
        own = types.SimpleNamespace(st_dev=4, st_ino=4026531837)
        with patch.object(hosted.os, "stat", return_value=own) as observed, \
             patch.object(hosted.Path, "read_text", return_value=self.namespace_environment()["boot_id"]):
            self.assertEqual(hosted.namespace(), self.namespace_environment())
        self.assertEqual(observed.call_args_list, [
            unittest.mock.call("/proc/self/ns/user"), unittest.mock.call("/proc/1/ns/user")])

    def test_namespace_refuses_invalid_boot_identity_and_self_permission(self):
        for boot in ("", "CF661505-1f86-4da3-8153-5a72021fac44", "invalid",
                     "cf661505-1f86-4da3-8153-5a72021fac44\nextra"):
            for function in (hosted.current_namespace, hosted.namespace):
                with self.subTest(boot=boot, function=function.__name__), \
                     patch.object(hosted.os, "stat", side_effect=self.own_namespace_stat), \
                     patch.object(hosted.Path, "read_text", return_value=boot), \
                     self.assertRaisesRegex(ValueError, "kernel boot identity differs"):
                    function()
        with patch.object(hosted.os, "stat", side_effect=PermissionError(13, "self denied")), \
             self.assertRaises(PermissionError):
            hosted.current_namespace()

    def run_namespace_subject(self, environment):
        import contextlib
        import io
        subject = {
            "schema": hosted.SCHEMA, "profile": hosted.PROFILE, "scope": copy.deepcopy(hosted.SCOPE),
            "environment": environment, "operator": self.op, "core_root": "/opt/core",
            "core_source": {}, "identities": self.identity, "installation_root": "/opt/subject",
            "package": {"root": "/opt/runtime", "manifest_sha256": "4" * 64,
                        "runtime_commit": "5" * 40, "runtime_tree": "6" * 40, "core_commit": "7" * 40},
            "adapter": {"path": "/opt/runtime/" + hosted.ENTRY, "bytes": 1, "sha256": "8" * 64},
            "python": {"path": "/usr/bin/python3.12", "bytes": 1, "sha256": "9" * 64,
                       "version": [3, 12, 0], "prefix": "/usr", "base_prefix": "/usr"},
        }
        raw = hosted.canonical(subject)
        held = unittest.mock.Mock(spec=hosted.Inputs)
        held.read.return_value = raw
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            def mock(target, name, **kwargs):
                return stack.enter_context(patch.object(target, name, **kwargs))
            mock(hosted.sys, "flags", new=types.SimpleNamespace(isolated=1, optimize=0))
            mock(hosted.sys, "dont_write_bytecode", new=True)
            mock(hosted, "Inputs", return_value=held)
            protected = mock(hosted, "protected_path")
            for name in ("getuid", "geteuid", "getgid", "getegid"):
                mock(hosted.os, name, return_value=1000)
            mock(hosted.os, "getgroups", return_value=[27, 1000])
            mock(hosted.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_name="worker", pw_gid=1000))
            mock(hosted.os, "getgrouplist", return_value=[1000, 27])
            observed = mock(hosted.os, "stat", side_effect=self.own_namespace_stat)
            mock(hosted.Path, "read_text", return_value=self.namespace_environment()["boot_id"])
            capabilities = mock(hosted, "require_zero_capabilities",
                                side_effect=RuntimeError("capability boundary reached"))
            request = mock(hosted, "read_request")
            package = mock(hosted, "package_admission")
            stack.enter_context(contextlib.redirect_stderr(stderr))
            result = hosted.run_subject("/opt/subject/subject.json", digest(raw), self.args(subject))
        self.assertEqual(result, 2)
        protected.assert_called_once_with("/opt/subject/subject.json")
        held.read.assert_called_once_with("/opt/subject/subject.json", digest(raw),
                                          maximum=hosted.SUBJECT_LIMIT, root_readonly=True)
        held.close.assert_called_once_with()
        request.assert_not_called()
        package.assert_not_called()
        self.assertEqual(observed.call_args_list, [unittest.mock.call("/proc/self/ns/user")])
        return stderr.getvalue(), capabilities

    def test_worker_namespace_binding_never_needs_pid1_permission(self):
        error, capabilities = self.run_namespace_subject(self.namespace_environment())
        self.assertEqual(error, "capability boundary reached\n")
        capabilities.assert_called_once_with()

    def test_worker_namespace_rejects_boot_device_and_inode_drift(self):
        original = self.namespace_environment()
        cases = [
            {**original, "boot_id": "cf661505-1f86-4da3-8153-5a72021fac45"},
            {**original, "user_namespace": [5, 4026531837]},
            {**original, "user_namespace": [4, 4026531838]},
        ]
        for changed in cases:
            with self.subTest(environment=changed):
                error, capabilities = self.run_namespace_subject(changed)
                self.assertIn("same boot and initial user namespace required", error)
                capabilities.assert_not_called()

if __name__ == "__main__":
    unittest.main()
