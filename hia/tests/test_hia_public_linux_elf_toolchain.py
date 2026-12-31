#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and host-linker controls; no HIA image is executed or qualified."""
from __future__ import annotations

import ast
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts/public_linux_elf_toolchain.py"


class Fixture:
    def __init__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="public-elf-control-")
        self.base = Path(self.temporary.name).resolve()
        self.root = self.base / "source"
        self.folder = self.base / "build"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "native").mkdir()
        self.folder.mkdir()
        self.source = self.root / "scripts/public_linux_elf_toolchain.py"
        self.source.write_bytes(SOURCE.read_bytes())
        name = "elf_toolchain_control_" + self.base.name.replace("-", "_")
        spec = importlib.util.spec_from_file_location(name, self.source)
        self.tool = importlib.util.module_from_spec(spec)
        sys.modules[name] = self.tool
        self.module_name = name
        spec.loader.exec_module(self.tool)
        self.binding_path = self.root / self.tool.BINDING
        sources = {self.tool.SELF: self.tool.pin(self.source.read_bytes())}
        self.binding_path.write_bytes(self.tool.encode({
            "schema": "hepta.runtime.public-source-closure.v2", "sources": sources}))
        self.binding = {"manifest_sha256": self.tool.pin(self.binding_path.read_bytes())["sha256"],
                        "files": sources}
        self.old_path = os.environ.get("PATH")

    def close(self):
        if self.old_path is None:
            os.environ.pop("PATH", None)
        else:
            os.environ["PATH"] = self.old_path
        sys.modules.pop(self.module_name, None)
        self.temporary.cleanup()

    def context(self):
        return self.tool.construction(self.root, self.folder, self.binding)

    def invoke(self, *args, executable="ld"):
        return subprocess.run([str(executable), *args], cwd=self.folder,
                              capture_output=True, timeout=15)

    def closure(self):
        return json.loads((self.folder / "elf-toolchain/CLOSED.json").read_bytes())

    def calls(self):
        return sorted((self.folder / "elf-toolchain/calls").iterdir())

    def assemble(self):
        source = self.folder / "tiny.S"
        source.write_text(".text\n.global tiny\n.type tiny,@function\ntiny:\nret\n"
                          ".size tiny, .-tiny\n.section .note.GNU-stack,\"\",@progbits\n")
        result = subprocess.run(["as", "--64", "-o", str(self.folder / "tiny.o"), str(source)],
                                capture_output=True, timeout=15)
        if result.returncode:
            raise AssertionError(result.stderr)
        return self.folder / "tiny.o"

    def private_linker(self):
        directory = self.base / "linker"
        directory.mkdir()
        target = directory / "ld"
        shutil.copyfile(Path(shutil.which("ld")).resolve(strict=True), target)
        target.chmod(0o755)
        os.environ["PATH"] = str(directory) + os.pathsep + os.environ["PATH"]
        return target


class PublicElfToolchainControls(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)
        self.tool = self.fixture.tool

    def test_only_shared_link_gets_one_explicit_gnu_style(self):
        for args in (["-shared", "-o", "out", "in.o"],
                     ["--shared", "-Bsymbolic", "--build-id=none", "in.o"]):
            with self.subTest(args=args):
                effective, added = self.tool.effective_arguments(args)
                self.assertEqual(effective, ["--hash-style=gnu", *args])
                self.assertEqual(added, ["--hash-style=gnu"])
                self.assertIsNot(effective, args)

    def test_explicit_gnu_and_nonshared_vectors_are_unchanged(self):
        for args in (["-shared", "--hash-style=gnu", "in.o"],
                     ["-r", "-o", "out.o", "in.o"], ["-static", "in.o"],
                     ["--version"], ["--hash-style=both", "-r", "in.o"]):
            with self.subTest(args=args):
                self.assertEqual(self.tool.effective_arguments(args), (args, []))

    def test_conflicting_duplicate_and_ambiguous_shared_options_are_refused(self):
        for args in (["-shared", "--hash-style=both"],
                     ["-shared", "--hash-style=sysv"],
                     ["-shared", "--hash-style", "gnu"],
                     ["-shared", "--hash-style=gnu", "--hash-style=gnu"],
                     ["-shared", "-shared"], ["--shared", "-shared"],
                     ["-shared", "--hash-styles=gnu"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.tool.effective_arguments(args)

    def test_argument_types_and_nul_are_refused(self):
        for args in (None, ("-shared",), [True], [1], ["bad\0argument"], [b"-r"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.tool.effective_arguments(args)

    def test_duplicate_json_keys_are_refused(self):
        with self.assertRaises(ValueError):
            json.loads('{"key":1,"key":1}', object_pairs_hook=self.tool.unique)

    def test_file_full_bytes_physical_fields_and_exact_types_are_bound(self):
        path = self.fixture.base / "ordinary"
        path.write_bytes(b"a")
        raw, record = self.tool.read_file(path)
        self.assertEqual(raw, b"a")
        self.assertEqual(len(record["physical"]), 9)
        for field, value in (("bytes", True), ("path", path), ("physical", tuple(record["physical"]))):
            changed = dict(record)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.tool.read_file(path, changed)
        path.write_bytes(b"b")
        with self.assertRaises(ValueError):
            self.tool.read_file(path, record)

    def test_equal_bytes_new_inode_and_mode_changes_are_refused(self):
        path = self.fixture.base / "ordinary"
        path.write_bytes(b"same")
        _, original = self.tool.read_file(path)
        other = self.fixture.base / "other"
        other.write_bytes(b"same")
        other.replace(path)
        with self.assertRaises(ValueError):
            self.tool.read_file(path, original)
        _, replaced = self.tool.read_file(path)
        path.chmod(0o600 if path.stat().st_mode & 0o777 != 0o600 else 0o644)
        with self.assertRaises(ValueError):
            self.tool.read_file(path, replaced)

    def test_symlink_hardlink_and_special_file_are_refused(self):
        path = self.fixture.base / "ordinary"
        path.write_bytes(b"source")
        symbolic = self.fixture.base / "symbolic"
        symbolic.symlink_to(path)
        with self.assertRaises(ValueError):
            self.tool.read_file(symbolic)
        hard = self.fixture.base / "hard"
        os.link(path, hard)
        with self.assertRaises(ValueError):
            self.tool.read_file(path)
        fifo = self.fixture.base / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            self.tool.read_file(fifo)

    def test_real_shared_bytes_equal_explicit_gnu_and_original_argv_is_recorded(self):
        obj = self.fixture.assemble()
        real = Path(shutil.which("ld")).resolve(strict=True)
        arguments = ["-shared", "-Bsymbolic", "--no-undefined", "--fatal-warnings",
                     "--build-id=none", "-z", "noexecstack", "-o", "actual.so", obj.name]
        expected = subprocess.run([str(real), "--hash-style=gnu", *arguments],
                                  cwd=self.fixture.folder, capture_output=True, timeout=15)
        self.assertEqual(expected.returncode, 0, expected.stderr)
        expected_bytes = (self.fixture.folder / "actual.so").read_bytes()
        (self.fixture.folder / "actual.so").unlink()
        with self.fixture.context():
            actual = self.fixture.invoke(*arguments)
            self.assertEqual(actual.returncode, 0, actual.stderr)
            self.assertEqual((self.fixture.folder / "actual.so").read_bytes(), expected_bytes)
        calls = self.fixture.calls()
        self.assertEqual(len(calls), 1)
        call = json.loads(calls[0].read_bytes())
        self.assertEqual(call["original_argv"], ["ld", *arguments])
        self.assertEqual(call["effective_argv"], ["ld", "--hash-style=gnu", *arguments])
        self.assertEqual(call["added_arguments"], ["--hash-style=gnu"])
        closure = self.fixture.closure()
        self.assertEqual(closure["status"], "PASS")
        self.assertEqual(closure["scope"], "linker-custody-only")
        self.assertIs(closure["native_qualified"], False)
        self.assertIs(closure["product_qualified"], False)
        sections = subprocess.run(["readelf", "-d", str(self.fixture.folder / "actual.so")],
                                  capture_output=True, timeout=15, check=True).stdout
        self.assertIn(b"(GNU_HASH)", sections)
        self.assertNotIn(b"(HASH)", sections)

    def test_relocatable_link_vector_is_not_changed(self):
        obj = self.fixture.assemble()
        args = ["-r", "-o", "relocatable.o", obj.name]
        with self.fixture.context():
            result = self.fixture.invoke(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
        call = json.loads(self.fixture.calls()[0].read_bytes())
        self.assertEqual(call["original_argv"], call["effective_argv"])
        self.assertEqual(call["added_arguments"], [])

    def test_conflicting_actual_invocation_is_refused_before_real_linker(self):
        with self.fixture.context():
            result = self.fixture.invoke("-shared", "--hash-style=both", "--version")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"conflicting or ambiguous", result.stderr)
            self.assertEqual(self.fixture.calls(), [])

    def test_real_linker_error_propagates_and_is_not_replaced_by_success(self):
        with self.fixture.context():
            result = self.fixture.invoke("-shared", "missing-input.o")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"missing-input.o", result.stderr)
        call = json.loads(self.fixture.calls()[0].read_bytes())
        self.assertIs(call["link_exit_status_in_original_author_receipt"], True)
        self.assertNotIn("link_returncode", call)

    def test_descriptor_contains_complete_real_linker_and_version(self):
        with self.fixture.context() as area:
            data = json.loads((area / "descriptor.json").read_bytes())
            self.assertEqual(self.tool.read_file(data["linker"]["path"])[1], data["linker"])
            self.assertEqual(self.tool.linker_version(data["linker"]), data["linker_version"])
            self.assertTrue(data["linker_version"]["stdout"].startswith("GNU ld "))
            self.assertEqual(data["implementation"]["path"], str(self.fixture.source))
            self.assertEqual(data["binding"]["path"], str(self.fixture.binding_path))
            self.assertEqual(set(data["directories"]), {"area", "bin", "calls"})

    def test_missing_source_binding_is_refused_before_output_creation(self):
        self.fixture.binding["files"] = {}
        with self.assertRaises(ValueError), self.fixture.context():
            self.fail("unbound helper admitted")
        self.assertFalse((self.fixture.folder / "elf-toolchain").exists())

    def test_parent_source_and_binding_rewrites_are_refused(self):
        with self.assertRaises(ValueError), self.fixture.context():
            self.fixture.source.write_bytes(self.fixture.source.read_bytes() + b"\n")
        self.assertEqual(self.fixture.closure()["status"], "FAIL")

    def test_child_refuses_changed_source_before_exec(self):
        with self.assertRaises(ValueError), self.fixture.context():
            self.fixture.source.write_bytes(self.fixture.source.read_bytes() + b"\n")
            result = self.fixture.invoke("--version")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(self.fixture.calls(), [])

    def test_child_refuses_changed_binding_before_exec(self):
        with self.assertRaises(ValueError), self.fixture.context():
            self.fixture.binding_path.write_bytes(self.fixture.binding_path.read_bytes() + b"\n")
            result = self.fixture.invoke("--version")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(self.fixture.calls(), [])

    def test_child_refuses_changed_real_linker_before_exec(self):
        linker = self.fixture.private_linker()
        with self.assertRaises(ValueError), self.fixture.context():
            raw = linker.read_bytes()
            linker.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            result = self.fixture.invoke("--version")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(self.fixture.calls(), [])

    def test_child_refuses_changed_descriptor_before_exec(self):
        with self.assertRaises(ValueError), self.fixture.context() as area:
            path = area / "descriptor.json"
            path.write_bytes(path.read_bytes() + b"\n")
            result = self.fixture.invoke("--version")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(self.fixture.calls(), [])

    def test_launcher_full_bytes_are_rechecked_at_close(self):
        with self.assertRaises(ValueError), self.fixture.context() as area:
            path = area / "bin/ld"
            path.write_bytes(path.read_bytes() + b"\n")
        self.assertEqual(self.fixture.closure()["status"], "FAIL")

    def test_replaced_call_directory_is_refused_in_child_and_parent(self):
        with self.assertRaises(ValueError), self.fixture.context() as area:
            (area / "calls").rename(self.fixture.base / "previous-calls")
            (area / "calls").mkdir()
            result = self.fixture.invoke("--version")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(self.fixture.calls(), [])

    def test_directory_symlink_and_same_content_rebinding_are_refused(self):
        directory = self.fixture.base / "ordinary-directory"
        directory.mkdir()
        identity = self.tool.directory(directory)
        directory.rename(self.fixture.base / "old-directory")
        directory.mkdir()
        with self.assertRaises(ValueError):
            self.tool.directory(directory, identity)
        directory.rmdir()
        directory.symlink_to(self.fixture.base / "old-directory", target_is_directory=True)
        with self.assertRaises(ValueError):
            self.tool.directory(directory, identity)

    def test_nested_scope_is_refused_and_original_path_restored(self):
        before = os.environ.get("PATH")
        with self.fixture.context():
            with self.assertRaisesRegex(ValueError, "another ELF construction"):
                with self.fixture.context():
                    self.fail("nested scope admitted")
        self.assertEqual(os.environ.get("PATH"), before)

    def test_path_tampering_is_refused_and_original_path_restored(self):
        before = os.environ.get("PATH")
        with self.assertRaises(ValueError), self.fixture.context():
            os.environ["PATH"] = "/changed"
        self.assertEqual(os.environ.get("PATH"), before)

    def test_original_body_exception_keeps_priority_over_closure_failure(self):
        error = RuntimeError("original build refusal")
        with self.assertRaises(RuntimeError) as caught:
            with self.fixture.context():
                self.fixture.source.write_bytes(self.fixture.source.read_bytes() + b"\n")
                raise error
        self.assertIs(caught.exception, error)
        self.assertTrue(any("closure also refused" in note for note in error.__notes__))
        self.assertEqual(self.fixture.closure()["status"], "FAIL")
        self.assertEqual(os.environ.get("PATH"), self.fixture.old_path)

    def test_original_body_exception_is_recorded_without_native_pass(self):
        error = RuntimeError("original linker owner failure")
        with self.assertRaises(RuntimeError) as caught:
            with self.fixture.context():
                raise error
        self.assertIs(caught.exception, error)
        report = self.fixture.closure()
        self.assertEqual(report["status"], "BUILD_FAILED")
        self.assertIs(report["native_qualified"], False)

    def test_closure_failure_is_not_masked_by_existing_closed_artifact(self):
        with self.assertRaisesRegex(ValueError, "active construction"):
            with self.fixture.context() as area:
                (area / "CLOSED.json").write_bytes(b"unexpected")
        self.assertEqual(os.environ.get("PATH"), self.fixture.old_path)

    def test_closed_launcher_and_dangling_close_marker_are_refused(self):
        with self.fixture.context() as area:
            pass
        result = self.fixture.invoke("--version", executable=area / "bin/ld")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        (area / "CLOSED.json").unlink()
        (area / "CLOSING.json").unlink()
        (area / "CLOSED.json").symlink_to(self.fixture.base / "absent")
        result = self.fixture.invoke("--version", executable=area / "bin/ld")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")

    def test_call_argument_mutation_is_refused(self):
        with self.assertRaises(ValueError), self.fixture.context():
            result = self.fixture.invoke("--version")
            self.assertEqual(result.returncode, 0, result.stderr)
            path, = self.fixture.calls()
            data = json.loads(path.read_bytes())
            data["effective_argv"].append("--undeclared")
            path.write_bytes(self.tool.encode(data))
        self.assertEqual(self.fixture.closure()["status"], "FAIL")

    def test_call_pid_bool_and_extra_fields_are_refused(self):
        with self.assertRaises(ValueError), self.fixture.context():
            result = self.fixture.invoke("--version")
            self.assertEqual(result.returncode, 0, result.stderr)
            path, = self.fixture.calls()
            data = json.loads(path.read_bytes())
            data["pid"] = True
            data["unreviewed"] = "value"
            path.write_bytes(self.tool.encode(data))

    def test_unexpected_output_inventory_is_refused(self):
        with self.assertRaises(ValueError), self.fixture.context() as area:
            (area / "unreviewed").write_bytes(b"extra")
        self.assertEqual(self.fixture.closure()["status"], "FAIL")

    def test_owner_start_identity_and_exact_pid_type_are_required(self):
        value = self.tool.owner_identity(os.getpid())
        self.assertEqual(value["pid"], os.getpid())
        self.assertGreater(value["start_ticks"], 0)
        for bad in (True, False, 0, -1, str(os.getpid())):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.tool.owner_identity(bad)

    def test_descriptor_write_never_overwrites_existing_file(self):
        path = self.fixture.base / "existing"
        path.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            self.tool.write_new(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"original")

    def test_fork_does_not_reuse_live_context(self):
        with self.fixture.context():
            pid = os.fork()
            if pid == 0:
                try:
                    with self.fixture.context():
                        os._exit(22)
                except ValueError:
                    os._exit(0)
                except BaseException:
                    os._exit(23)
            waited, status = os.waitpid(pid, 0)
            self.assertEqual(waited, pid)
            self.assertTrue(os.WIFEXITED(status))
            self.assertEqual(os.WEXITSTATUS(status), 0)


    def test_product_wrapper_preserves_the_whole_original_builder(self):
        root = SOURCE.parents[1]
        current = (root / "scripts/public_nine_build.py").read_text()
        original = (root / "authoring/current_registry_source_v2/retained/scripts/public_nine_build.py").read_bytes()
        self.assertEqual(len(original), 78920)
        self.assertEqual(hashlib.sha256(original).hexdigest(),
                         "fcb150db82c1ee0d0d849bc89dd7c8c071fb5700619d852a1f0c06691a716fcb")
        prefix = ("    import public_linux_elf_toolchain as elf_toolchain\n"
                  "    with elf_toolchain.construction(root, folder, binding) as linker_evidence:\n")
        suffix = ("    result['elf_toolchain'] = {'closure': elf_toolchain.read_file(linker_evidence / 'CLOSED.json')[1],\n"
                  "                               'scope': 'linker-custody-only'}\n")
        self.assertEqual(current.count(prefix), 1)
        self.assertEqual(current.count(suffix), 1)
        start = current.index(prefix)
        end = current.index(suffix, start)
        body = current[start + len(prefix):end]
        self.assertTrue(all(not line or line.startswith("    ") for line in body.splitlines()))
        restored = current[:start] + "\n".join(line[4:] if line else line for line in body.split("\n")) + current[end + len(suffix):]
        self.assertEqual(restored.encode(), original)
        original_tree = ast.parse(original)
        current_tree = ast.parse(current)
        before, = [node for node in original_tree.body if isinstance(node, ast.FunctionDef)
                   and node.name == "build_runtime_mcp"]
        after, = [node for node in current_tree.body if isinstance(node, ast.FunctionDef)
                  and node.name == "build_runtime_mcp"]
        indices = [i for i, node in enumerate(after.body) if isinstance(node, ast.With)]
        self.assertEqual(len(indices), 1)
        index = indices[0]
        self.assertIsInstance(after.body[index - 1], ast.Import)
        self.assertIsInstance(after.body[index + 1], ast.Assign)
        after.body = after.body[:index - 1] + after.body[index].body + after.body[index + 2:]
        self.assertEqual(ast.dump(after, include_attributes=False), ast.dump(before, include_attributes=False))

    def registry_inverse(self):
        root = SOURCE.parents[1]
        area = root / "authoring/current_registry_source_v2"
        spec = importlib.util.spec_from_file_location("elf_registry_inverse_control", area / "source_controls.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module, (area / "integrate_source.py").read_text(), (area / "INPUTS.json").read_bytes(), (area / "BASELINE.json").read_bytes()

    def test_registry_metadata_has_a_complete_original_inverse(self):
        module, source, inputs, baseline = self.registry_inverse()
        restored, prior_inputs = module.inverse_elf_toolchain_author(source, self, inputs, baseline)
        self.assertEqual(hashlib.sha256(prior_inputs).hexdigest(),
                         "70f6b9c93dde4d2613bb6438124540de42054f08886c115fe86bbb6ad55b1af3")
        result = module.inverse_main_documentation_author(restored, self, prior_inputs)
        self.assertEqual(len(result.encode()), 49327)
        self.assertEqual(hashlib.sha256(result.encode()).hexdigest(),
                         "3d03b77d945bb423904fd913451d47d17c323189ca22a6c7c72540be765fbffd")

    def test_registry_inverse_refuses_unreviewed_input_and_baseline(self):
        module, source, inputs, baseline = self.registry_inverse()
        for name, mutated_inputs, mutated_baseline in (
            ("extra input bytes", inputs + b" ", baseline),
            ("extra baseline bytes", inputs, baseline + b" "),
            ("mixed inputs", baseline, baseline),
        ):
            with self.subTest(name=name), self.assertRaises((AssertionError, ValueError)):
                module.inverse_elf_toolchain_author(source, self, mutated_inputs, mutated_baseline)

    def test_registry_inverse_refuses_duplicate_or_changed_declarations(self):
        module, source, inputs, baseline = self.registry_inverse()
        tree = ast.parse(source)
        for name in ("INPUTS_PIN", "BASELINE_PIN", "CHANGED", "PRIMARY_RETAINED"):
            node, = [item for item in tree.body if isinstance(item, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == name for target in item.targets)]
            segment = ast.get_source_segment(source, node)
            for changed in (segment + "\n" + segment, name + " = None"):
                with self.subTest(name=name, changed=changed[:80]), self.assertRaises((AssertionError, ValueError)):
                    module.inverse_elf_toolchain_author(source.replace(segment, changed, 1),
                                                       self, inputs, baseline)

    def test_registry_inverse_refuses_unrelated_author_function_change(self):
        module, source, inputs, baseline = self.registry_inverse()
        original = 'def require(value, message):\n    if not value:\n'
        self.assertEqual(source.count(original), 1)
        altered = source.replace(original, 'def require(value, message):\n    if False:\n', 1)
        with self.assertRaises(AssertionError):
            module.inverse_elf_toolchain_author(altered, self, inputs, baseline)



if __name__ == "__main__":
    unittest.main()
