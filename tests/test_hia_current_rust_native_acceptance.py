#!/usr/bin/env python3
"""Source-custody and request-ownership controls for the Rust/native consumer.

These controls do not claim a Rust build, native installation or MCP execution.
The filesystem controls use real Git objects, index flags and physical changes.
"""
from __future__ import annotations

import copy
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    path = ROOT / "tests" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


consumer = load("hia_current_rust_native_acceptance.py")
public = load("hia_installed_public_jobs_integration.py")


class SourceCustody(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-rust-native-custody-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "custody control", "GIT_AUTHOR_EMAIL": "custody@example.invalid",
            "GIT_COMMITTER_NAME": "custody control", "GIT_COMMITTER_EMAIL": "custody@example.invalid"}
        self.git("init", "--quiet")
        self.raw = b"complete original source\n"
        blob = self.git("hash-object", "-w", "--stdin", input=self.raw).strip()
        tree = self.git("mktree", input=b"100644 blob " + blob + b"\tsource.txt\n").strip()
        self.head = self.git("commit-tree", tree.decode(), "-m", "private immutable fixture").decode().strip()
        self.git("update-ref", "HEAD", self.head)
        self.git("read-tree", "HEAD")
        self.path = self.root / "source.txt"
        self.path.write_bytes(self.raw)
        self.path.chmod(0o644)

    def git(self, *arguments, input=None):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(self.root), *arguments],
                                       input=input, env=self.environment, stderr=subprocess.PIPE)

    def inventory(self):
        return consumer.checkout_inventory(self.root, self.head, public.ordinary)

    def test_complete_actual_bytes_match_the_immutable_git_object(self):
        result = self.inventory()
        self.assertEqual(set(result), {"source.txt"})
        self.assertEqual(result["source.txt"]["bytes"], len(self.raw))
        self.assertEqual(result["source.txt"]["sha256"], consumer.pin(self.raw)["sha256"])

    def test_assume_unchanged_cannot_hide_same_size_source_tampering(self):
        self.git("update-index", "--assume-unchanged", "source.txt")
        self.path.write_bytes(b"X" + self.raw[1:])
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=no"), b"")
        with self.assertRaisesRegex(ValueError, "complete tracked file differs"):
            self.inventory()

    def test_same_bytes_from_a_replacement_inode_change_terminal_custody(self):
        before = self.inventory()
        self.path.rename(self.root / "retained-original.txt")
        self.path.write_bytes(self.raw)
        self.path.chmod(0o644)
        after = self.inventory()
        self.assertEqual(before["source.txt"]["sha256"], after["source.txt"]["sha256"])
        self.assertNotEqual(before["source.txt"]["inode"], after["source.txt"]["inode"])
        self.assertNotEqual(before, after)

    def test_symlink_cannot_supply_tracked_source(self):
        retained = self.root / "retained-original.txt"
        self.path.rename(retained)
        self.path.symlink_to(retained)
        with self.assertRaises((OSError, ValueError)):
            self.inventory()

    def test_permission_changes_are_rejected_even_when_git_bytes_match(self):
        self.path.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "wrong file mode"):
            self.inventory()


class ReleaseCustody(unittest.TestCase):
    def setUp(self):
        self.source = {"commit": "a" * 40, "tree": "b" * 40}
        self.lock = "c" * 64
        self.deployed = ["deploy/contract.json", "deploy/entry.py"]
        self.document = {"schema": consumer.RUST_RELEASE_SCHEMA,
            "source_commit": self.source["commit"], "source_tree": self.source["tree"],
            "cargo_lock_sha256": self.lock, "rustc_version": "rustc 1.95.0 (fixture)",
            "cargo_version": "cargo 1.95.0 (fixture)",
            "build_command": "cargo +1.95.0 build --locked --release",
            "files": {name: {"bytes": 16, "sha256": "d" * 64,
                               "mode": "0755" if name.startswith("bin/") else "0644"}
                      for name in self.deployed + ["bin/hepta-runtime", "bin/hepta-runtime-jobctl"]}}

    def admit(self, document=None):
        return consumer.private_rust_release(self.document if document is None else document,
                                             self.source, self.lock, self.deployed)

    def test_original_complete_private_release_schema_is_admitted(self):
        self.assertEqual(self.admit(), self.document["files"])

    def test_another_source_tree_lock_or_toolchain_cannot_supply_the_binary(self):
        for field, replacement in (("source_commit", "e" * 40), ("source_tree", "e" * 40),
                ("cargo_lock_sha256", "e" * 64), ("rustc_version", "rustc 1.94.0 (fixture)"),
                ("cargo_version", "cargo 1.94.0 (fixture)"),
                ("build_command", "cargo +1.95.0 build --release")):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.document)
                changed[field] = replacement
                with self.assertRaises(ValueError):
                    self.admit(changed)

    def test_missing_or_extra_release_members_do_not_pass(self):
        for name in self.document["files"]:
            with self.subTest(missing=name):
                changed = copy.deepcopy(self.document)
                del changed["files"][name]
                with self.assertRaises(ValueError):
                    self.admit(changed)
        changed = copy.deepcopy(self.document)
        changed["files"]["../replacement"] = changed["files"]["bin/hepta-runtime"]
        with self.assertRaises(ValueError):
            self.admit(changed)

    def test_executable_mode_and_integer_counts_remain_bound(self):
        for field, value in (("mode", "0644"), ("bytes", True), ("bytes", -1), ("sha256", "d" * 63)):
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(self.document)
                changed["files"]["bin/hepta-runtime"][field] = value
                with self.assertRaises(ValueError):
                    self.admit(changed)


class OriginalOwnership(unittest.TestCase):
    def setUp(self):
        self.profile = {"host": "public_native", "python_executable": "/fixture/hia-agent-worker",
            "working_directory": "/fixture", "state_root": "/state", "artifact_roots": ["/inputs"],
            "worker_sha256": "a" * 64, "backend_sha256": "b" * 64, "catalog_sha256": "c" * 64,
            "native_helpers_manifest": "/fixture/worker.json", "native_helpers_sha256": "d" * 64,
            "timeout_seconds": 120, "memory_max_bytes": 1073741824}
        self.read = {"tool": "hia_describe", "arguments": {"section": "manifest"}}
        self.write = {"tool": "hia_artifact", "arguments": {"request_key": "original", "source": {"text": "one"}}}

    def test_readonly_jobs_are_owned_and_bound_to_the_full_profile_and_arguments(self):
        first = consumer.owner_keys([self.read], self.profile)
        self.assertEqual(len(first), 1)
        for field in self.profile:
            with self.subTest(field=field):
                other = copy.deepcopy(self.profile)
                value = other[field]
                other[field] = value + ["/other"] if type(value) is list else value + 1 if type(value) is int else value + "x"
                self.assertTrue(first.isdisjoint(consumer.owner_keys([self.read], other)))
        changed = {"tool": "hia_describe", "arguments": {"section": "language"}}
        self.assertTrue(first.isdisjoint(consumer.owner_keys([changed], self.profile)))

    def test_mutation_retries_keep_the_original_tool_and_key_collision(self):
        original = consumer.owner_keys([self.write], self.profile)
        changed = copy.deepcopy(self.write)
        changed["arguments"]["source"]["text"] = "different input must collide"
        profile = copy.deepcopy(self.profile)
        profile["worker_sha256"] = "e" * 64
        self.assertEqual(original, consumer.owner_keys([changed], profile))
        changed["arguments"]["request_key"] = "replacement"
        self.assertTrue(original.isdisjoint(consumer.owner_keys([changed], profile)))

    def test_mixed_original_read_and_mutation_jobs_are_all_retained(self):
        actual = consumer.owner_keys([self.read, self.write], self.profile)
        self.assertEqual(len(actual), 2)
        self.assertEqual(actual, consumer.owner_keys([self.read], self.profile)
                         | consumer.owner_keys([self.write], self.profile))

    def test_incomplete_profile_does_not_guess_serde_defaults(self):
        for field in self.profile:
            with self.subTest(field=field):
                incomplete = copy.deepcopy(self.profile)
                del incomplete[field]
                with self.assertRaises(ValueError):
                    consumer.owner_keys([self.read], incomplete)


class UnambiguousReceipts(unittest.TestCase):
    def test_duplicate_or_nonfinite_json_never_becomes_a_pass(self):
        for raw in (b'{"status":"HOLD","status":"PASS"}', b'{"duration":NaN}', b'{"duration":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                consumer.strict_json(raw)


class OriginalReleaseGates(unittest.TestCase):
    def test_all_original_release_jobs_and_budgets_remain_byte_identical(self):
        original = (ROOT / ".github/workflows/release.yml").read_text()
        current = (ROOT / ".github/workflows/hia-current-rust-native-release.yml").read_text()
        self.assertEqual(current.split("permissions:", 1)[1], original.split("permissions:", 1)[1])
        self.assertIn("branches: ['codex/hia-common-rust-native-final-*']", current.split("permissions:", 1)[0])
        self.assertNotIn("schedule:", current)


class SelectedPackageControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-selected-package-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.path = self.root / "package.bin"
        self.raw = b"original complete native release package\n" * 4
        self.path.write_bytes(self.raw)
        self.path.chmod(0o400)
        os.link(self.path, self.root / "publisher-alias")
        path = Path(__file__).with_name("hia_current_native_lifecycle.py")
        spec = importlib.util.spec_from_file_location("package_lifecycle", path)
        self.lifecycle = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), self.lifecycle.__dict__)
        self.digest = consumer.pin(self.raw)["sha256"]

    def read(self, digest=None):
        return consumer.selected_release_package(self.path, digest or self.digest, self.lifecycle)

    def test_actual_two_link_package_preserves_original_ordinary_refusal(self):
        self.assertEqual(self.path.stat().st_nlink, 2)
        self.assertEqual(self.read(), self.raw)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            public.ordinary(self.path, 1 << 20)

    def test_wrong_pin_writable_and_changed_package_bytes_are_rejected(self):
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            self.read("0" * 64)
        self.path.chmod(0o600)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            self.read()
        self.path.write_bytes(b"X" + self.raw[1:])
        self.path.chmod(0o400)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            self.read()


class CurrentInstallationControls(unittest.TestCase):
    def inputs(self):
        from types import SimpleNamespace
        admission = {"schema": "hepta.runtime.current-mode8-installation.v1",
                     "original_native_record": {"complete": True, "bytes": 1}}
        profile = {"runtime_config": {"private": True}, "original_authority": "retained"}
        calls = []
        def admit(**kwargs):
            calls.append(("admit", kwargs))
            return copy.deepcopy(admission)
        def bind(**kwargs):
            calls.append(("bind", kwargs))
            return copy.deepcopy(profile)
        reader = SimpleNamespace(admit_installation=admit, bind_runtime_config=bind)
        kwargs = {"parent": {"schema": "hepta.runtime.current-native-installed-consumer.v2",
                             "worker_installation_admission": copy.deepcopy(admission)},
            "acceptance_output": Path("/fixture/acceptance"), "runtime": Path("/fixture/runtime"),
            "source": Path("/fixture/hepta"), "public": object(), "common": object(), "consumer": object(),
            "runtime_config": Path("/fixture/private/runtime-config.json"),
            "expected": copy.deepcopy(admission), "expected_profile": copy.deepcopy(profile)}
        return reader, kwargs, admission, profile, calls

    def test_complete_mode8_authority_and_private_profile_are_both_read(self):
        reader, kwargs, admission, profile, calls = self.inputs()
        self.assertEqual(consumer.current_installation(reader, **kwargs), (admission, profile))
        self.assertEqual([name for name, _ in calls], ["admit", "bind"])
        self.assertEqual(calls[0][1]["expected"], admission)
        self.assertEqual(calls[1][1]["runtime_config"], kwargs["runtime_config"])

    def test_old_parent_and_boolean_integer_authority_transplants_are_refused(self):
        reader, kwargs, admission, profile, calls = self.inputs()
        kwargs["parent"]["schema"] = "hepta.runtime.current-native-installed-consumer.v1"
        with self.assertRaises(ValueError):
            consumer.current_installation(reader, **kwargs)
        self.assertEqual(calls, [])
        reader, kwargs, admission, profile, calls = self.inputs()
        kwargs["expected"]["original_native_record"]["complete"] = 1
        with self.assertRaises(ValueError):
            consumer.current_installation(reader, **kwargs)
        self.assertEqual(calls, [])
        reader, kwargs, admission, profile, calls = self.inputs()
        kwargs["expected_profile"]["runtime_config"]["private"] = 1
        with self.assertRaises(ValueError):
            consumer.current_installation(reader, **kwargs)

    def test_original_terminal_before_deadline_is_admitted_without_an_extra_poll(self):
        ticks = iter((0, 1, 89.999))
        calls = []
        def poll():
            calls.append(1)
            return {"terminal_publication_confirmed": True}
        actual = consumer.wait_original_terminal({"terminal_publication_confirmed": False}, poll,
                                                 deadline=90, clock=lambda: next(ticks))
        self.assertIs(actual["terminal_publication_confirmed"], True)
        self.assertEqual(calls, [1])

    def test_success_returned_at_or_after_original_deadline_is_refused(self):
        for late in (90, 91):
            ticks = iter((0, 1, late))
            with self.subTest(late=late), self.assertRaises(ValueError):
                consumer.wait_original_terminal({}, lambda: {"terminal_publication_confirmed": True},
                    deadline=90, clock=lambda: next(ticks))
        calls = []
        with self.assertRaises(ValueError):
            consumer.wait_original_terminal({}, lambda: calls.append(1), deadline=90, clock=lambda: 90)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
