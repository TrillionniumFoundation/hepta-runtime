#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admission controls for the additive installed-Worker integration client.

These controls do not execute a native installation or stand in for its real
MCP lifecycle. They check the client's captured-source and proof-scope fences.
"""
from copy import deepcopy
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import py_compile
import subprocess
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests/hia_installed_worker_mcp_integration.py"
LEGACY = ROOT / "tests/hia_native_helper_mcp_integration.py"
subject = types.ModuleType("installed_worker_integration_under_test")
subject.__file__ = str(HARNESS)
exec(compile(HARNESS.read_bytes(), str(HARNESS), "exec"), subject.__dict__)


class NativeCheckerScopeTests(unittest.TestCase):
    def proof(self, status="proved"):
        proof = json.loads((ROOT / "src/mcp/hia_scoped_proof_fixture.json").read_bytes())["result"]
        check = proof["checks"][0]
        checker = check["checker"]
        del checker["python"]
        checker["native"] = {"profile": "fixture-native-checker", "image_sha256": "a" * 64}
        checker["installation"]["native_helpers_sha256"] = "b" * 64
        check["status"] = status
        return proof

    def test_real_scoped_fixture_layout_checks_every_result_not_a_top_level_checker(self):
        actual = self.proof()
        self.assertNotIn("checker", actual)
        subject.require_native_checker(actual, "b" * 64)
        counterfeit = {"checker": actual["checks"][0]["checker"],
                       "checks": [{"claim": "core_admission", "status": "proved"}]}
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(counterfeit, "b" * 64)
        second = deepcopy(actual["checks"][0])
        second["checker"]["installation"]["native_helpers_sha256"] = "c" * 64
        actual["checks"].append(second)
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(actual, "b" * 64)

    def test_unsupported_is_accepted_only_when_explicitly_requested_as_a_refusal(self):
        subject.require_native_checker(self.proof(), "b" * 64)
        refused = self.proof("unsupported")
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(refused, "b" * 64)
        subject.require_native_checker(refused, "b" * 64, expected_status="unsupported")
        with self.assertRaises(RuntimeError):
            subject.require_native_checker(self.proof(), "b" * 64, expected_status="unsupported")

    def test_missing_mixed_or_unbound_native_checker_is_refused(self):
        original = self.proof()
        mutations = []
        missing = deepcopy(original)
        del missing["checks"][0]["checker"]["native"]
        mutations.append(missing)
        mixed = deepcopy(original)
        mixed["checks"][0]["checker"]["python"] = {"version": "fixture"}
        mutations.append(mixed)
        unbound = deepcopy(original)
        unbound["checks"][0]["checker"]["installation"]["native_helpers_sha256"] = "c" * 64
        mutations.append(unbound)
        wrong_image = deepcopy(original)
        wrong_image["checks"][0]["checker"]["native"]["image_sha256"] = "A" * 64
        mutations.append(wrong_image)
        empty = deepcopy(original)
        empty["checks"] = []
        mutations.append(empty)
        for value in mutations:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                subject.require_native_checker(value, "b" * 64)

    def test_failed_or_incomplete_obligations_cannot_become_a_proved_scalar_gate(self):
        for status in ("refuted", "unknown", "unsupported", "not_run"):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                subject.require_native_checker(self.proof(status), "b" * 64)


class CapturedSharedHarnessTests(unittest.TestCase):
    def test_same_size_changed_source_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = LEGACY.read_bytes()
            changed = bytes([original[0] ^ 1]) + original[1:]
            path = root / LEGACY.name
            path.write_bytes(changed)
            self.assertEqual(path.stat().st_size, len(original))
            self.assertNotEqual(sha256(changed).digest(), sha256(original).digest())
            with patch.object(subject, "__file__", str(root / HARNESS.name)):
                with self.assertRaisesRegex(RuntimeError, "differs from the reviewed source"):
                    subject._shared_helpers()

    def test_timestamp_valid_bytecode_cannot_replace_captured_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / LEGACY.name
            path.write_bytes(LEGACY.read_bytes())
            marker = root / "cache-executed"
            executable = ("from pathlib import Path\nPath(" + repr(str(marker))
                          + ").write_text('unexpected cached code')\n").encode()
            self.assertLess(len(executable), path.stat().st_size)
            counterfeit = root / "counterfeit.py"
            counterfeit.write_bytes(executable + b"#" * (path.stat().st_size - len(executable)))
            original_stat = path.stat()
            os.utime(counterfeit, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            cache = root / "__pycache__" / (path.stem + "." + sys.implementation.cache_tag + ".pyc")
            cache.parent.mkdir()
            py_compile.compile(str(counterfeit), cfile=str(cache), dfile=str(path), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            header = cache.read_bytes()[:16]
            self.assertEqual(int.from_bytes(header[8:12], "little"), int(original_stat.st_mtime) & 0xffffffff)
            self.assertEqual(int.from_bytes(header[12:16], "little"), original_stat.st_size)
            with patch.object(subject, "__file__", str(root / HARNESS.name)):
                actual = subject._shared_helpers()
            self.assertEqual(actual.encoded({"captured": True}), b'{"captured":true}')
            self.assertFalse(marker.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO admission is a POSIX control")
    def test_real_fifo_is_refused_before_any_blocking_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.mkfifo(root / LEGACY.name, 0o600)
            child = (
                "import types\nfrom pathlib import Path\n"
                "m=types.ModuleType('bounded_source_control')\n"
                "m.__file__=" + repr(str(HARNESS)) + "\n"
                "exec(compile(Path(m.__file__).read_bytes(),m.__file__,'exec'),m.__dict__)\n"
                "m.__file__=" + repr(str(root / HARNESS.name)) + "\n"
                "try:\n m._shared_helpers()\n"
                "except RuntimeError as e:\n"
                " assert str(e)=='original harness must be an ordinary bounded source file'\n"
                "else:\n raise AssertionError('FIFO was accepted')\n"
            )
            completed = subprocess.run([sys.executable, "-I", "-B", "-c", child],
                                       stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertEqual(completed.stdout, b"")
            self.assertEqual(completed.stderr, b"")


class CompletePhysicalSourceTests(unittest.TestCase):
    def test_same_size_rust_edit_hidden_by_git_is_rejected_on_fresh_source_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            rust = root / "src/main.rs"
            original = b"fn main() { println!(\"first\"); }\n"
            rust.write_bytes(original)
            (root / "Cargo.toml").write_bytes(b"# source identity fixture\n")
            environment = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                GIT_AUTHOR_NAME="HIA fixture", GIT_AUTHOR_EMAIL="hia-fixture@example.invalid",
                GIT_COMMITTER_NAME="HIA fixture", GIT_COMMITTER_EMAIL="hia-fixture@example.invalid")
            def git(*arguments, raw=None):
                return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C", str(root),
                    *arguments], input=raw, env=environment, stderr=subprocess.PIPE, timeout=3)
            git("init", "--quiet")
            git("add", ".")
            tree = git("write-tree").decode().strip()
            head = git("commit-tree", tree, raw=b"real Rust file custody fixture\n").decode().strip()
            git("update-ref", "HEAD", head)
            baseline = subject._shared.source_identity(root, head)
            admitted = subject.source_identity(root, head)
            self.assertEqual(admitted["physical_source"]["files"], 2)
            self.assertEqual(admitted["physical_source"]["mode_contract"], "exact_regular_100644_or_100755")
            self.assertRegex(admitted["physical_source"]["manifest_sha256"], r"^[0-9a-f]{64}$")
            git("update-index", "--assume-unchanged", "src/main.rs")
            rust.write_bytes(original.replace(b"first", b"other"))
            self.assertEqual(rust.stat().st_size, len(original))
            self.assertNotEqual(rust.read_bytes(), original)
            self.assertEqual(git("status", "--porcelain", "--untracked-files=no"), b"")
            self.assertEqual(subject._shared.source_identity(root, head), baseline)
            with self.assertRaisesRegex(RuntimeError, "differs from its Git blob"):
                subject.source_identity(root, head)
            rust.write_bytes(original)
            self.assertEqual(subject.source_identity(root, head), admitted)
            rust.chmod(0o600)
            self.assertEqual(subject._shared.source_identity(root, head), baseline)
            with self.assertRaisesRegex(RuntimeError, "mode differs from its Git mode"):
                subject.source_identity(root, head)

    def test_complete_reader_requires_pinned_source_and_never_timestamp_bytecode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "hia_installed_native_inputs.py"
            original = (ROOT / "tests" / path.name).read_bytes()
            path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            with patch.object(subject, "__file__", str(root / HARNESS.name)):
                with self.assertRaisesRegex(RuntimeError, "differs from the reviewed source"):
                    subject._native_input_helpers()
            path.write_bytes(original)
            marker = root / "unexpected-bytecode-executed"
            executable = ("from pathlib import Path\nPath(" + repr(str(marker))
                          + ").write_text('unexpected cached reader')\n").encode()
            self.assertLess(len(executable), len(original))
            counterfeit = root / "counterfeit.py"
            counterfeit.write_bytes(executable + b"#" * (len(original) - len(executable)))
            original_stat = path.stat()
            os.utime(counterfeit, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
            cache = root / "__pycache__" / (path.stem + "." + sys.implementation.cache_tag + ".pyc")
            cache.parent.mkdir()
            py_compile.compile(str(counterfeit), cfile=str(cache), dfile=str(path), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            header = cache.read_bytes()[:16]
            self.assertEqual(int.from_bytes(header[8:12], "little"), int(original_stat.st_mtime) & 0xffffffff)
            self.assertEqual(int.from_bytes(header[12:16], "little"), original_stat.st_size)
            with patch.object(subject, "__file__", str(root / HARNESS.name)):
                observed = subject._native_input_helpers()
            self.assertEqual(observed.read_regular(path), original)
            self.assertFalse(marker.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO admission is a POSIX control")
    def test_complete_reader_fifo_refuses_before_a_blocking_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.mkfifo(root / "hia_installed_native_inputs.py", 0o600)
            child = (
                "import types\nfrom pathlib import Path\n"
                "m=types.ModuleType('bounded_complete_reader_control')\n"
                "m.__file__=" + repr(str(HARNESS)) + "\n"
                "exec(compile(Path(m.__file__).read_bytes(),m.__file__,'exec'),m.__dict__)\n"
                "m.__file__=" + repr(str(root / HARNESS.name)) + "\n"
                "try:\n m._native_input_helpers()\n"
                "except RuntimeError as e:\n"
                " assert str(e)=='native input reader must be an ordinary bounded source file'\n"
                "else:\n raise AssertionError('FIFO was accepted')\n"
            )
            completed = subprocess.run([sys.executable, "-I", "-B", "-c", child],
                                       stdin=subprocess.DEVNULL, capture_output=True, timeout=3)
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            self.assertEqual(completed.stdout, b"")
            self.assertEqual(completed.stderr, b"")


class NativeColdClientRoutingTests(unittest.TestCase):
    """Test client routing with a stub gate, not native cold qualification.

    The fixture uses a real Git commit and actual source bytes. Only the
    already independently tested Hepta cold gate is stubbed; the client must
    call it, propagate refusal, and add the physical-source/commit binding.
    """

    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            original = b"native source fixture\n"
            (source / "source.hepta").write_bytes(original)
            environment = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                GIT_AUTHOR_NAME="HIA fixture", GIT_AUTHOR_EMAIL="hia-fixture@example.invalid",
                GIT_COMMITTER_NAME="HIA fixture", GIT_COMMITTER_EMAIL="hia-fixture@example.invalid")
            def git(*arguments, raw=None):
                return subprocess.check_output(["git", "--no-replace-objects", "-C", str(source),
                    *arguments], input=raw, env=environment, stderr=subprocess.PIPE, timeout=3)
            git("init", "--quiet")
            git("add", "source.hepta")
            tree = git("write-tree").decode().strip()
            head = git("commit-tree", tree, raw=b"isolated source binding fixture\n").decode().strip()
            git("update-ref", "HEAD", head)
            compiler_bytes = b"fixture compiler bytes; not a native qualification"
            generations = []
            for index in range(1, 4):
                path = root / ("B" + str(index) + ".flat")
                path.write_bytes(compiler_bytes)
                generations.append((path, compiler_bytes))
            cold = root / "cold.json"
            cold.write_bytes(b'{"fixture":true}\n')
            location = root / "cold.generations.json"
            location.write_bytes(b'{"location_fixture":true}\n')
            fixed = [(cold, cold.read_bytes()), (location, location.read_bytes()), *generations]
            unchanged_calls = []
            def unchanged():
                unchanged_calls.append(True)
                if any(path.read_bytes() != raw for path, raw in fixed):
                    raise ValueError("fixture physical cold input changed")
            admitted = types.SimpleNamespace(native=True, source_head=head,
                report_bytes=fixed[0][1], location_bytes=fixed[1][1],
                compiler=generations[-1][0], compiler_bytes=compiler_bytes,
                generations=tuple(generations),
                sources={"source.hepta": sha256(original).hexdigest()}, unchanged=unchanged)
            calls = []
            module = types.ModuleType("tools.hia_cold_compiler")
            def read_cold(path):
                calls.append(path)
                return admitted
            def regular(path, limit, *, allow_empty=False):
                raw = path.read_bytes()
                if not (0 if allow_empty else 1) <= len(raw) <= limit:
                    raise ValueError("fixture regular read exceeds the declared size")
                return raw
            module.read_cold_build_inputs = read_cold
            module._regular = regular
            release = types.ModuleType("tools.hia_release_contract")
            release.ROOT = source
            modules = {"tools": types.ModuleType("tools"),
                       module.__name__: module, release.__name__: release}
            with patch.dict(sys.modules, modules):
                yield types.SimpleNamespace(source=source, head=head, cold=cold,
                    admitted=admitted, calls=calls, unchanged_calls=unchanged_calls,
                    reader=module, git=git, original=original)

    def test_selected_native_gate_and_all_actual_inputs_are_required(self):
        with self.fixture() as fixture:
            actual, binding = subject.admit_installed_cold_compiler(
                fixture.source, fixture.cold, fixture.head)
            self.assertIs(actual, fixture.admitted)
            self.assertEqual(fixture.calls, [fixture.cold])
            self.assertEqual(fixture.unchanged_calls, [True])
            self.assertEqual(binding["domain"], "native-v2")
            self.assertEqual(binding["source_head"], fixture.head)
            self.assertEqual(len(binding["generation_paths"]), 3)
            self.assertIs(binding["qualification_granted_by_client"], False)
            with patch.object(fixture.reader, "read_cold_build_inputs",
                              side_effect=ValueError("full native gate rejected")):
                with self.assertRaisesRegex(ValueError, "full native gate rejected"):
                    subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)

    def test_legacy_domain_foreign_commit_and_foreign_reader_are_refused(self):
        with self.fixture() as fixture:
            fixture.admitted.native = False
            with self.assertRaisesRegex(RuntimeError, "requires native-v2"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)
            fixture.admitted.native = True
            fixture.admitted.source_head = "f" * 40
            with self.assertRaisesRegex(RuntimeError, "requires native-v2"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)
            fixture.admitted.source_head = fixture.head
            with patch.object(sys.modules["tools.hia_release_contract"], "ROOT", fixture.source.parent):
                with self.assertRaisesRegex(RuntimeError, "reader does not belong"):
                    subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)

    def test_actual_bytes_cannot_hide_behind_assume_unchanged_or_relabelled_closure(self):
        with self.fixture() as fixture:
            fixture.git("update-index", "--assume-unchanged", "source.hepta")
            path = fixture.source / "source.hepta"
            changed = bytes([fixture.original[0] ^ 1]) + fixture.original[1:]
            path.write_bytes(changed)
            self.assertEqual(path.stat().st_size, len(fixture.original))
            self.assertEqual(fixture.git("status", "--porcelain", "--untracked-files=no"), b"")
            with self.assertRaisesRegex(RuntimeError, "differs from its admitted bytes"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)
            fixture.admitted.sources["source.hepta"] = sha256(changed).hexdigest()
            with self.assertRaisesRegex(RuntimeError, "differs from the selected Git commit"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)

    def test_changed_cold_input_and_changed_source_are_refused_on_final_readback(self):
        with self.fixture() as fixture:
            first, _ = subject.admit_installed_cold_compiler(
                fixture.source, fixture.cold, fixture.head)
            path, raw = first.generations[0]
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.assertRaisesRegex(ValueError, "physical cold input changed"):
                first.unchanged()
            with self.assertRaisesRegex(ValueError, "physical cold input changed"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)
            path.write_bytes(raw)
            source = fixture.source / "source.hepta"
            source.write_bytes(bytes([fixture.original[0] ^ 1]) + fixture.original[1:])
            with self.assertRaisesRegex(RuntimeError, "differs from its admitted bytes"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)

    def test_untracked_missing_or_traversing_sources_cannot_gain_commit_identity(self):
        with self.fixture() as fixture:
            untracked = fixture.source / "untracked.hepta"
            untracked.write_bytes(b"untracked")
            fixture.admitted.sources[untracked.name] = sha256(untracked.read_bytes()).hexdigest()
            with self.assertRaisesRegex(RuntimeError, "differs from the selected Git commit"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)
            del fixture.admitted.sources[untracked.name]
            fixture.admitted.sources["../source.hepta"] = "0" * 64
            with self.assertRaisesRegex(RuntimeError, "invalid source identity"):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)
            del fixture.admitted.sources["../source.hepta"]
            (fixture.source / "source.hepta").unlink()
            with self.assertRaises(FileNotFoundError):
                subject.admit_installed_cold_compiler(fixture.source, fixture.cold, fixture.head)


class InstalledRoleReadbackTests(unittest.TestCase):
    """Read real fixture files; this parser control does not run native authority."""

    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / "release"
            release.mkdir()
            names = ("role-a", "role-b")
            for name in names:
                (release / name).write_bytes((name + " actual fixture bytes").encode())
            launcher = release / "hia-agent-evaluate-full-launcher"
            launcher.write_bytes(b"fixture launcher, not an installed native executable")
            rows = b"".join(struct.pack("<2Q32s", number, len((release / name).read_bytes()),
                                      sha256((release / name).read_bytes()).digest())
                            for number, name in enumerate(names, 1))
            capsule = struct.pack("<8s6Q", b"HIANCP01", 1, len(names), 0, 0, 0, 0) + rows
            descriptor = {"schema": "hepta.hia.evaluate-full-worker.v1",
                          "release": "release", "launcher": "release/" + launcher.name,
                          "launcher_sha256": sha256(launcher.read_bytes()).hexdigest(),
                          "capsule": "evaluate-full-worker-capsule.bin",
                          "capsule_sha256": sha256(capsule).hexdigest()}
            def write_capsule(raw):
                (root / descriptor["capsule"]).write_bytes(raw)
                descriptor["capsule_sha256"] = sha256(raw).hexdigest()
                (root / "evaluate-full-worker.json").write_text(json.dumps(descriptor))
            write_capsule(capsule)
            modules = {"tools": types.ModuleType("tools")}
            for name in ("hia_cold_compiler", "hia_native_cold_admission", "generate_hia_read_capsule",
                         "generate_hia_readonly_worker_capsule", "generate_hia_worker_evaluate_launcher"):
                modules["tools." + name] = types.ModuleType("tools." + name)
            def regular(path, limit, **unused):
                raw = path.read_bytes()
                if not 0 < len(raw) <= limit:
                    raise ValueError("fixture exceeds the specified bounded read")
                return raw
            modules["tools.hia_cold_compiler"]._regular = regular
            modules["tools.hia_native_cold_admission"].read_json = json.loads
            modules["tools.generate_hia_read_capsule"].MAX_ROLE_BYTES = 1024 * 1024
            modules["tools.generate_hia_readonly_worker_capsule"].CAPSULE_MAX = 1024 * 1024
            modules["tools.generate_hia_readonly_worker_capsule"].NATIVE_MANIFEST = b"HIANCP01"
            roles = modules["tools.generate_hia_worker_evaluate_launcher"]
            roles.inventory = lambda: names
            with patch.dict(sys.modules, modules):
                yield types.SimpleNamespace(root=root, release=release, names=names, roles=roles,
                    capsule=capsule, descriptor=descriptor, write_capsule=write_capsule,
                    reader=modules["tools.hia_cold_compiler"], regular=regular)

    def test_every_capsule_ordinal_binds_actual_role_bytes(self):
        with self.fixture() as fixture:
            actual = subject.inspect_installed_role_capsule(fixture.root)
            self.assertEqual(actual["role_count"], 2)
            self.assertEqual([row["name"] for row in actual["roles"]], list(fixture.names))
            self.assertEqual([row["ordinal"] for row in actual["roles"]], [1, 2])
            for row in actual["roles"]:
                raw = (fixture.release / row["name"]).read_bytes()
                self.assertEqual(row["bytes"], len(raw))
                self.assertEqual(row["sha256"], sha256(raw).hexdigest())

    def test_missing_and_same_size_changed_installed_roles_are_refused(self):
        with self.fixture() as fixture:
            path = fixture.release / fixture.names[0]
            raw = path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.assertRaisesRegex(RuntimeError, "role differs from its capsule"):
                subject.inspect_installed_role_capsule(fixture.root)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                subject.inspect_installed_role_capsule(fixture.root)

    def test_duplicate_inventory_wrong_ordinal_and_extra_capsule_rows_are_refused(self):
        with self.fixture() as fixture:
            with patch.object(fixture.roles, "inventory", return_value=("role-a", "role-a")):
                with self.assertRaisesRegex(RuntimeError, "duplicate or invalid roles"):
                    subject.inspect_installed_role_capsule(fixture.root)
            wrong = bytearray(fixture.capsule)
            struct.pack_into("<Q", wrong, 56, 2)
            fixture.write_capsule(bytes(wrong))
            with self.assertRaisesRegex(RuntimeError, "role differs from its capsule"):
                subject.inspect_installed_role_capsule(fixture.root)
            fixture.write_capsule(fixture.capsule + fixture.capsule[56:104])
            with self.assertRaisesRegex(RuntimeError, "omits or adds roles"):
                subject.inspect_installed_role_capsule(fixture.root)

    def test_descriptor_redirection_and_unaccounted_tail_are_refused(self):
        with self.fixture() as fixture:
            fixture.descriptor["release"] = "../release"
            fixture.write_capsule(fixture.capsule)
            with self.assertRaisesRegex(RuntimeError, "invalid path"):
                subject.inspect_installed_role_capsule(fixture.root)
            fixture.descriptor["release"] = "release"
            fixture.write_capsule(fixture.capsule + b"unaccounted")
            with self.assertRaisesRegex(RuntimeError, "omits or adds roles"):
                subject.inspect_installed_role_capsule(fixture.root)

    def test_role_changed_after_first_capture_is_rejected_by_terminal_reread(self):
        with self.fixture() as fixture:
            role = fixture.release / fixture.names[0]
            other = fixture.release / fixture.names[1]
            def mutating_read(path, limit, **kwargs):
                actual = fixture.regular(path, limit, **kwargs)
                if path == other:
                    raw = role.read_bytes()
                    role.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                return actual
            with patch.object(fixture.reader, "_regular", side_effect=mutating_read):
                with self.assertRaisesRegex(RuntimeError, "role changed during readback"):
                    subject.inspect_installed_role_capsule(fixture.root)


if __name__ == "__main__":
    unittest.main()
