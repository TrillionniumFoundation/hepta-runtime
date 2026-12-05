"""Negative controls for the current receipt/ELF/source admission boundary.

Synthetic images and records are explicitly component fixtures. The one local
producer below exercises the original process owner; it is not a Worker install,
and these tests never claim public, Agent, cold or full-release qualification.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    path = ROOT / "tests" / filename
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


mode8 = load("mode8_boundary", "hia_current_native_installation.py")
public = load("frozen_public", "hia_installed_public_jobs_integration.py")
consumer = load("actual_command_owner", "hia_current_native_acceptance.py")
CURRENT_JSON = types.SimpleNamespace(strict_json=public.strict_json, is_pin=public.is_pin)


def image(marker):
    value = bytearray(64)
    value[:7] = b"\x7fELF\x02\x01\x01"
    value[16:20] = b"\x02\x00\x3e\x00"
    return bytes(value) + marker


def record(worker_pin):
    installation = "/explicit-component-fixture/native-installation"
    result = {"native_helpers_manifest": installation + "/worker.json",
        "native_helpers_sha256": "1" * 64, "package_sha256": "2" * 64,
        "production_activated": False, "python_executable": installation + "/hia-agent-worker",
        "native_worker_executable_sha256": worker_pin, "runtime_config": installation + "/runtime-config.json",
        "hia_controller_manifest": installation + "/controller/" + "3" * 64 + "/hia-controller.json",
        "hia_controller_sha256": "4" * 64}
    for kind in ("read", "readonly", "native", "evaluate-replay", "evaluate-intake", "evaluate-full"):
        label = kind.replace("-", "_")
        result["native_" + label + "_worker_manifest"] = installation + "/" + kind + "-worker.json"
        result["native_" + label + "_worker_sha256"] = "5" * 64
    return json.dumps(result, sort_keys=True).encode() + b"\n"


def capsule(roots):
    rows = b"".join(struct.pack("<Q", len(root.encode())) + root.encode() for root in roots)
    artifact = b"HIARAC01" + b"a" * 64 + struct.pack("<2Q", 2, len(roots)) + b"{}" + rows
    return struct.pack("<8s6Q", b"HIANCP01", 1, 0, 0, 0, 0, len(artifact)) + artifact


class CurrentMode8Boundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        self.a, self.b = image(b"component A"), image(b"component B")
        self.raw = record(mode8.pin(self.a)["sha256"])
        self.path = self.root / "hia-agent-worker"
        self.path.write_bytes(self.a)
        self.path.chmod(0o500)

    def select(self, raw=None, package=None):
        return mode8.mode8_image_identity(self.raw if raw is None else raw, current=CURRENT_JSON,
            frozen=public, package_sha256=package or "2" * 64)

    def replace_fixture_image(self):
        other = self.root / "replacement-fixture"
        other.write_bytes(self.b)
        other.chmod(0o500)
        other.replace(self.path)

    def test_original_bytes_and_historical_guard_are_retained(self):
        before = mode8.pin(self.raw)
        value, expected, historical = self.select()
        self.assertEqual(expected, mode8.pin(self.a)["sha256"])
        self.assertFalse(historical["accepted"])
        self.assertEqual(historical["original_stdout"], before)
        self.assertEqual(mode8.pin(self.raw), before)
        self.assertFalse({"schema", "installed", "source_attested"} & set(value))
        self.assertEqual(hashlib.sha256((ROOT / "tests/hia_installed_public_jobs_integration.py").read_bytes()).hexdigest(),
                         mode8.FROZEN_SHA256)

    def test_one_actual_original_owner_pins_complete_stdout(self):
        code = "import os; os.write(1, bytes.fromhex(" + repr(self.raw.hex()) + "))"
        argv = [sys.executable, "-I", "-S", "-B", "-c", code]
        row = consumer.capture_owned(argv, self.root, "fixture-native-output", cwd=self.root,
                                     env={"PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=3630)
        stdout = (self.root / "fixture-native-output.stdout").read_bytes()
        stderr = (self.root / "fixture-native-output.stderr").read_bytes()
        mode8.verify_command(row, argv, stdout, stderr)
        self.assertEqual(stdout, self.raw)
        changed = record(mode8.pin(self.b)["sha256"])
        with self.assertRaisesRegex(ValueError, "stdout/stderr changed"):
            mode8.verify_command(row, argv, changed, stderr)
        for key, bad in (("output_finalized", False), ("owner_exit_code", False),
                         ("timed_out", True), ("automatic_retry", True), ("timeout_seconds", 3631)):
            value = copy.deepcopy(row)
            value[key] = bad
            with self.subTest(field=key), self.assertRaises(ValueError):
                mode8.verify_command(value, argv, stdout, stderr)
        value = copy.deepcopy(row)
        value["owner"]["closure_proof"] = "pid_disappeared"
        with self.assertRaises(ValueError):
            mode8.verify_command(value, argv, stdout, stderr)

    def test_installed_elf_swapped_after_original_stdout_is_rejected(self):
        _, expected, _ = self.select()
        binding = {"worker_entry_sha256": expected}
        mode8.verify_installed_image(public, self.path, expected, binding)
        self.replace_fixture_image()
        with self.assertRaisesRegex(ValueError, "original native producer"):
            mode8.verify_installed_image(public, self.path, expected, binding)

    def test_stdout_replaced_while_installed_elf_remains_is_rejected(self):
        _, expected, _ = self.select(record(mode8.pin(self.b)["sha256"]))
        with self.assertRaisesRegex(ValueError, "original native producer"):
            mode8.verify_installed_image(public, self.path, expected, {"worker_entry_sha256": expected})

    def test_a_self_hash_of_changed_elf_cannot_replace_producer_pin(self):
        _, expected, _ = self.select()
        self.replace_fixture_image()
        with self.assertRaises(ValueError):
            mode8.verify_installed_image(public, self.path, expected,
                {"worker_entry_sha256": mode8.pin(self.b)["sha256"]})

    def test_package_mismatch_and_synthetic_wrapper_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "another package"):
            self.select(package="f" * 64)
        for key, value in (("schema", "hepta.hia.native-worker-install.v1"),
                           ("installed", True), ("source_attested", True)):
            changed = {**json.loads(self.raw), key: value}
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.select(json.dumps(changed).encode())

    def test_non_receipt_historical_error_is_not_an_expected_refusal(self):
        def broken(*args):
            raise OSError("not the frozen guard")
        with self.assertRaisesRegex(ValueError, "outside its preserved"):
            mode8.mode8_image_identity(self.raw, current=CURRENT_JSON,
                frozen=types.SimpleNamespace(install_receipt=broken), package_sha256="2" * 64)

    def test_exact_git_source_pin_and_hidden_physical_change_are_rejected(self):
        repo = self.root / "explicit-git-fixture"
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(["/usr/bin/git", "-C", str(repo), *args], stderr=subprocess.PIPE)
        git("init", "-q")
        (repo / "profile.json").write_bytes(b'{"source":"original"}\n')
        git("add", "profile.json")
        git("-c", "user.name=Reader component fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-q", "-m", "Explicit component bytes")
        commit = git("rev-parse", "HEAD").decode().strip()
        mode8.git_bytes(public, repo, commit, "profile.json")
        (repo / "profile.json").write_bytes(b'{"source":"second committed source"}\n')
        git("add", "profile.json")
        git("-c", "user.name=Reader component fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-q", "-m", "Another explicit component source")
        with self.assertRaisesRegex(ValueError, "Git source bytes changed"):
            mode8.git_bytes(public, repo, commit, "profile.json")
        commit = git("rev-parse", "HEAD").decode().strip()
        git("update-index", "--assume-unchanged", "profile.json")
        (repo / "profile.json").write_bytes(b'{"source":"different"}\n')
        self.assertEqual(git("status", "--porcelain"), b"")
        with self.assertRaisesRegex(ValueError, "Git source bytes changed"):
            mode8.git_bytes(public, repo, commit, "profile.json")

    def test_capsule_main_magic_artifact_magic_extent_and_roots(self):
        roots = ["/explicit-fixture/inputs", "/explicit-fixture/other"]
        raw = capsule(roots)
        self.assertEqual(mode8.capsule_artifact_roots(raw, b"HIANCP01", b"HIARAC01"), roots)
        for offset in (0, 56):
            changed = bytearray(raw)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                mode8.capsule_artifact_roots(bytes(changed), b"HIANCP01", b"HIARAC01")
        for changed in (raw[:-1], raw + b"x", capsule(["relative"]), capsule(["/root/../different"])):
            with self.subTest(raw=changed), self.assertRaises(ValueError):
                mode8.capsule_artifact_roots(changed, b"HIANCP01", b"HIARAC01")

    def test_capsule_unconsumed_bytes_and_count_are_rejected(self):
        raw = bytearray(capsule(["/explicit-fixture/inputs"]))
        struct.pack_into("<Q", raw, 56 + 80, 0)
        with self.assertRaisesRegex(ValueError, "unconsumed"):
            mode8.capsule_artifact_roots(bytes(raw), b"HIANCP01", b"HIARAC01")
        struct.pack_into("<Q", raw, 56 + 80, 33)
        with self.assertRaises(ValueError):
            mode8.capsule_artifact_roots(bytes(raw), b"HIANCP01", b"HIARAC01")

    def test_typed_policy_drift_is_rejected(self):
        base = {"hosts": {"host": {"allow_write": True}}, "hia_worker": {"worker_sha256": "0" * 64}}
        installed = copy.deepcopy(base)
        installed["hosts"]["host"]["native_jobs"] = {}
        installed["hia_worker"]["worker_sha256"] = "1" * 64
        mode8.policy_preserved(base, installed, ["worker_sha256"], "host")
        installed["hosts"]["host"]["allow_write"] = 1
        with self.assertRaisesRegex(ValueError, "typed runtime authority"):
            mode8.policy_preserved(base, installed, ["worker_sha256"], "host")



class CompleteNativeReceiptBoundary(unittest.TestCase):
    """Component fixtures exercise the explicit new domain; no install is claimed."""

    def setUp(self):
        self.receipts = mode8.receipts
        self.old = json.loads(record(mode8.pin(image(b"complete receipt fixture"))["sha256"]))
        self.value = {**self.old, **self.receipts.FIELDS}
        self.raw = json.dumps(self.value, sort_keys=True).encode() + b"\n"
        self.observed = []
        self.rechecks = []
        def original_validator(value, **kwargs):
            self.observed.append(copy.deepcopy(value))
            mode8.require(mode8.exact(value, self.old), "original complete field guard rejected")
            return value
        self.current = types.SimpleNamespace(
            strict_json=public.strict_json, is_pin=public.is_pin,
            validate_worker_install_record=original_validator)
        self.adapter = self.receipts.NativeReceiptProfile(
            self.current, {"scope": "explicit component fixture", "raw_receipt_rewritten": False},
            lambda: self.rechecks.append(True))
        self.current.validate_worker_install_record = self.adapter.validate_worker_install_record
        self.current._native_receipt_profile = self.adapter

    def select(self, raw=None, frozen=None, package="2" * 64):
        return mode8.mode8_image_identity(
            self.raw if raw is None else raw, current=self.current,
            frozen=public if frozen is None else frozen, package_sha256=package)

    def test_complete_native_fields_reach_both_unchanged_readers_without_rewriting(self):
        before = mode8.pin(self.raw)
        value, worker, observation = self.select()
        returned = self.current.validate_worker_install_record(value)
        self.assertIs(returned, value)
        self.assertEqual(value, self.value)
        self.assertEqual(self.observed, [self.old])
        self.assertEqual(worker, self.old["native_worker_executable_sha256"])
        self.assertTrue(observation["accepted"])
        self.assertEqual(observation["original_stdout"], before)
        self.assertEqual(mode8.pin(self.raw), before)
        self.assertFalse(observation["native_receipt_generation"]["raw_receipt_rewritten"])
        self.assertEqual(self.rechecks, [True])

    def test_each_new_field_requires_exact_presence_type_and_value(self):
        for key, values in (
            ("schema", (None, False, True, 1, "", "hepta.hia.native-worker-install.v2")),
            ("installed", (None, False, 0, 1, "true")),
            ("source_attested", (None, False, 0, 1, "true")),
        ):
            missing = dict(self.value)
            missing.pop(key)
            with self.subTest(field=key, missing=True), self.assertRaises(ValueError):
                self.select(json.dumps(missing).encode())
            for bad in values:
                changed = {**self.value, key: bad}
                with self.subTest(field=key, bad=bad), self.assertRaises(ValueError):
                    self.select(json.dumps(changed).encode())
        self.assertEqual(self.rechecks, [])
        with self.assertRaises(ValueError):
            self.current.validate_worker_install_record(self.old)

    def test_every_old_field_and_unknown_field_still_reach_the_original_guard(self):
        for key in self.old:
            missing = dict(self.value)
            missing.pop(key)
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "original complete field"):
                self.current.validate_worker_install_record(missing)
        for changed in ({**self.value, "unknown_receipt_field": True},
                        {**self.value, "production_activated": 0},
                        {**self.value, "native_read_worker_sha256": "f" * 64}):
            with self.assertRaisesRegex(ValueError, "original complete field"):
                self.current.validate_worker_install_record(changed)

    def test_unknown_source_keeps_original_default_and_refuses_new_receipt(self):
        for commit in ("0" * 40, self.receipts.SOURCE_COMMIT[:-1] + "0"):
            current = types.SimpleNamespace(strict_json=public.strict_json, is_pin=public.is_pin)
            def unexpected(*args, **kwargs):
                self.fail("an unknown source attempted current source admission")
            result = self.receipts.admit_profile(
                current, public=public, source=Path("/explicit-component-fixture/absent"),
                commit=commit, git_reader=unexpected)
            self.assertIs(result, current)
            self.assertIsNone(self.receipts.proof(current))
            with self.assertRaisesRegex(ValueError, "synthetic wrapper fields"):
                mode8.mode8_image_identity(self.raw, current=current, frozen=public,
                                          package_sha256="2" * 64)
        with self.assertRaisesRegex(ValueError, "synthetic wrapper fields"):
            mode8.mode8_image_identity(self.raw, current=CURRENT_JSON, frozen=public,
                                      package_sha256="2" * 64)

    def test_changed_package_and_installed_image_are_still_rejected(self):
        with self.assertRaisesRegex(ValueError, "another package"):
            self.select(package="e" * 64)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "hia-agent-worker"
            path.write_bytes(image(b"changed component image"))
            path.chmod(0o500)
            _, expected, _ = self.select()
            with self.assertRaisesRegex(ValueError, "original native producer"):
                mode8.verify_installed_image(public, path, expected, {"worker_entry_sha256": expected})

    def test_historical_reader_failure_is_never_relabelled_as_current_success(self):
        def reject(*args):
            raise RuntimeError("ordinary native installation did not publish a bound success receipt")
        with self.assertRaisesRegex(ValueError, "rejected the complete"):
            self.select(frozen=types.SimpleNamespace(install_receipt=reject))
        def broken(*args):
            raise OSError("actual reader I/O failure")
        with self.assertRaisesRegex(ValueError, "outside its preserved"):
            self.select(frozen=types.SimpleNamespace(install_receipt=broken))

    def test_terminal_source_drift_and_replaced_adapter_are_rejected(self):
        def changed():
            raise ValueError("source changed after admission")
        self.adapter._recheck = changed
        with self.assertRaisesRegex(ValueError, "source changed"):
            self.select()
        self.current._native_receipt_profile = types.SimpleNamespace(proof=self.adapter.proof)
        with self.assertRaisesRegex(ValueError, "profile was replaced"):
            self.select()

    def test_incomplete_unknown_and_wrong_whole_source_endpoints_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "endpoint set differs"):
            self.receipts.source_relation({})
        for missing in self.receipts.ENDPOINTS:
            values = {name: b"explicit wrong whole source" for name in self.receipts.ENDPOINTS}
            values.pop(missing)
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "endpoint set differs"):
                self.receipts.source_relation(values)
        values = {name: b"explicit wrong whole source" for name in self.receipts.ENDPOINTS}
        with self.assertRaisesRegex(ValueError, "whole source endpoint differs"):
            self.receipts.source_relation(values)
        values["undeclared"] = b"extra"
        with self.assertRaisesRegex(ValueError, "endpoint set differs"):
            self.receipts.source_relation(values)


if __name__ == "__main__":
    unittest.main()
