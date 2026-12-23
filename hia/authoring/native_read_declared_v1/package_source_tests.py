"""Pure source-binding controls. Synthetic rows grant no Git or native authority."""
from __future__ import annotations

import copy
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
NAME = "native_read_package_context_source_tests"
spec = importlib.util.spec_from_file_location(NAME, HERE / "package_context.py")
binding = importlib.util.module_from_spec(spec)
sys.modules[NAME] = binding
exec(compile((HERE / "package_context.py").read_bytes(), str(HERE / "package_context.py"), "exec"), binding.__dict__)

FIXTURE_PROGRAM = r'''
import json
import sys
import types
from pathlib import Path
from hia_native_read_package_context import current
context = current()
args = sys.argv[1:]
if args[:1] == ["foreign"]:
    module = types.ModuleType("experiments.hia_native_worker_read_declared_v1.foreign")
    module.__file__ = args[1]
    sys.modules[module.__name__] = module
elif args[:1] == ["primary"]:
    Path(context.inputs.package_map).write_bytes(b"changed\n")
    raise RuntimeError("original synthetic source failure")
elif args[:1] == ["namespace"]:
    sys.modules["experiments.hia_native_worker_read_declared_v1"].__file__ = None
print(json.dumps({"core_files": len(context.core_rows), "package_members": len(context.package_rows),
                  "arguments": args, "native_executed": False, "release_qualified": False},
                 sort_keys=True))
'''


class Fixture:
    def __init__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="declared-package-source-")
        self.root = Path(self.temporary.name).resolve()
        self.core, self.runtime = self.root / "Core", self.root / "Runtime"
        self.inputs, self.work = self.root / "inputs", self.root / "work"
        for root in (self.core, self.runtime, self.inputs, self.work):
            root.mkdir()
        self.put(self.core / "hepta/__init__.py", b'"""Synthetic Core only."""\n')
        self.put(self.core / "hepta/fixture.py", b"VALUE = 7\n")
        self.put(self.core / "experiments/retained.py", b"VALUE = 8\n")
        self.put(self.runtime / "README.md", b"Synthetic complete Runtime rows, not a real Git publication.\n")
        for name in binding.BOOTSTRAP_FILES:
            self.put(self.runtime / name, (HERE / Path(name).name).read_bytes())
        for name in binding.MEMBER_NAMES:
            data = (json.dumps({"synthetic_unadmitted_member": name}, sort_keys=True) + "\n").encode()
            if name.endswith(".py"):
                data = ('"""Synthetic unadmitted source member."""\nNAME = ' + repr(name) + "\n").encode()
            if name == "request_controls.py":
                data = FIXTURE_PROGRAM.encode()
            self.put(self.runtime / binding.REPOSITORY_PATH / binding.LOGICAL_PREFIX / name, data)
        self.core_rows = self.rows(self.core)
        self.runtime_rows = self.rows(self.runtime)
        self.core_commit, self.runtime_commit = "1" * 40, "2" * 40
        self.core_rows_path = self.inputs / "core-rows.json"
        self.runtime_rows_path = self.inputs / "runtime-rows.json"
        self.map_path = self.inputs / "package-map.json"
        self.save_rows()
        self.mapping = {
            "schema": binding.PACKAGE_SCHEMA, "repository_path": binding.REPOSITORY_PATH,
            "logical_root": ".", "logical_prefix": binding.LOGICAL_PREFIX,
            "runtime": {"commit": self.runtime_commit, "tree": binding.git_tree(self.runtime_rows),
                        "source_files": len(self.runtime_rows),
                        "source_bytes": sum(row["bytes"] for row in self.runtime_rows.values()),
                        "source_rows": binding.pin(self.runtime_rows_path.read_bytes())},
            "files": {binding.LOGICAL_PREFIX + name:
                      {"repository_path": binding.REPOSITORY_PATH + binding.LOGICAL_PREFIX + name,
                       **self.runtime_rows[binding.REPOSITORY_PATH + binding.LOGICAL_PREFIX + name]}
                      for name in binding.MEMBER_NAMES}}
        self.save_mapping()

    @staticmethod
    def put(path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o644)

    @staticmethod
    def rows(root):
        result = {}
        for path in sorted(root.rglob("*")):
            if path.is_file():
                raw = path.read_bytes()
                result[path.relative_to(root).as_posix()] = {
                    "bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                    "blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                    "mode": "100755" if path.stat().st_mode & 0o111 else "100644"}
        return result

    def save_rows(self):
        self.put(self.core_rows_path, binding.canonical(self.core_rows))
        self.put(self.runtime_rows_path, binding.canonical(self.runtime_rows))

    def save_mapping(self):
        self.put(self.map_path, binding.canonical(self.mapping))

    def arguments(self):
        return binding.Inputs(
            core_root=self.core, runtime_root=self.runtime,
            core_source_rows=self.core_rows_path,
            core_source_rows_sha256=sha256(self.core_rows_path.read_bytes()).hexdigest(),
            expected_core_commit=self.core_commit, expected_core_tree=binding.git_tree(self.core_rows),
            runtime_source_rows=self.runtime_rows_path,
            runtime_source_rows_sha256=sha256(self.runtime_rows_path.read_bytes()).hexdigest(),
            expected_runtime_commit=self.runtime_commit,
            expected_runtime_tree=binding.git_tree(self.runtime_rows),
            package_map=self.map_path, package_map_sha256=sha256(self.map_path.read_bytes()).hexdigest())

    def context(self):
        return binding.PackageContext(self.arguments())

    def close(self):
        self.temporary.cleanup()


class PackageSourceControls(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def test_exact_runtime_mapping_keeps_the_complete_core_domain_separate(self):
        context = self.fixture.context()
        self.assertEqual(len(context.package_rows), 58)
        self.assertEqual(len(context.core_rows), 3)
        self.assertEqual(context.reference["core_source_files"], 3)
        self.assertFalse(context.reference["native_authority"])
        self.assertFalse(context.reference["release_authority"])
        self.assertEqual(binding.capture_complete_source(self.fixture.core, self.fixture.core_rows).keys(),
                         self.fixture.core_rows.keys())
        self.assertEqual(context.source_path("hepta/fixture.py"), self.fixture.core / "hepta/fixture.py")
        package_name = binding.LOGICAL_PREFIX + "request_controls.py"
        self.assertEqual(context.source_name(context.source_path(package_name)), package_name)
        context.recheck()

    def test_wrong_independent_map_pin_is_not_replaced_by_embedded_data(self):
        args = self.fixture.arguments()
        wrong = binding.Inputs(**{**args.__dict__, "package_map_sha256": "3" * 64})
        with self.assertRaisesRegex(binding.SourceBindingError, "independent source input pin"):
            binding.PackageContext(wrong)

    def test_repinning_mapping_cannot_replace_independent_runtime_identity(self):
        self.fixture.mapping["runtime"]["commit"] = "4" * 40
        self.fixture.save_mapping()
        with self.assertRaisesRegex(binding.SourceBindingError, "independent complete Runtime"):
            self.fixture.context()

    def test_mapping_member_must_equal_the_complete_runtime_row(self):
        row = self.fixture.mapping["files"][binding.LOGICAL_PREFIX + "request_controls.py"]
        for field, value in (("bytes", row["bytes"] + 1), ("sha256", "4" * 64),
                             ("blob", "5" * 40), ("mode", "100755"),
                             ("repository_path", "README.md")):
            with self.subTest(field=field):
                original = row[field]
                row[field] = value
                self.fixture.save_mapping()
                with self.assertRaisesRegex(binding.SourceBindingError, "complete Runtime source row"):
                    self.fixture.context()
                row[field] = original
        self.fixture.save_mapping()



    def test_missing_additional_and_wrong_prefix_members_are_refused(self):
        original = copy.deepcopy(self.fixture.mapping)
        name = binding.LOGICAL_PREFIX + "request_controls.py"
        variants = []
        missing = copy.deepcopy(original)
        missing["files"].pop(name)
        variants.append(missing)
        additional = copy.deepcopy(original)
        additional["files"][binding.LOGICAL_PREFIX + "extra.py"] = copy.deepcopy(original["files"][name])
        variants.append(additional)
        wrong_prefix = copy.deepcopy(original)
        wrong_prefix["logical_prefix"] = "experiments/unreviewed/"
        variants.append(wrong_prefix)
        for value in variants:
            with self.subTest(fields=list(value["files"])[-1:]):
                self.fixture.mapping = value
                self.fixture.save_mapping()
                with self.assertRaises(binding.SourceBindingError):
                    self.fixture.context()
        self.fixture.mapping = original
        self.fixture.save_mapping()

    def test_actual_extra_package_member_refused_even_under_a_new_full_source_pin(self):
        path = self.fixture.runtime / binding.REPOSITORY_PATH / binding.LOGICAL_PREFIX / "extra.py"
        self.fixture.put(path, b"UNADMITTED = True\n")
        self.fixture.runtime_rows = self.fixture.rows(self.fixture.runtime)
        self.fixture.save_rows()
        self.fixture.mapping["runtime"].update(
            tree=binding.git_tree(self.fixture.runtime_rows),
            source_files=len(self.fixture.runtime_rows),
            source_bytes=sum(row["bytes"] for row in self.fixture.runtime_rows.values()),
            source_rows=binding.pin(self.fixture.runtime_rows_path.read_bytes()))
        self.fixture.save_mapping()
        with self.assertRaisesRegex(binding.SourceBindingError, "additional source members"):
            self.fixture.context()

    def test_core_shadowing_is_refused_under_the_actual_new_core_tree(self):
        for name in (binding.LOGICAL_PREFIX + "request_controls.py", "experiments/__init__.py"):
            with self.subTest(name=name):
                path = self.fixture.core / name
                self.fixture.put(path, b"SHADOW = True\n")
                self.fixture.core_rows = self.fixture.rows(self.fixture.core)
                self.fixture.save_rows()
                with self.assertRaisesRegex(binding.SourceBindingError, "counted as official Core"):
                    self.fixture.context()
                path.unlink()
        self.fixture.core_rows = self.fixture.rows(self.fixture.core)
        self.fixture.save_rows()

    def test_untracked_core_and_bytecode_members_are_never_hidden(self):
        for name in ("extra.txt", "hepta/__pycache__/fixture.cpython-312.pyc"):
            with self.subTest(name=name):
                path = self.fixture.core / name
                self.fixture.put(path, b"extra")
                with self.assertRaises(binding.SourceBindingError):
                    self.fixture.context()
                path.unlink()
                if path.parent.name == "__pycache__":
                    path.parent.rmdir()

    def test_manifest_duplicate_noncanonical_and_nonfinite_values_refuse(self):
        original = self.fixture.map_path.read_bytes()
        candidates = [original.replace(b'{"files":', b'{"schema":"duplicate","files":', 1),
                      b" " + original, original.replace(b'"logical_root":"."', b'"logical_root":NaN', 1)]
        for raw in candidates:
            with self.subTest(prefix=raw[:40]):
                self.fixture.put(self.fixture.map_path, raw)
                with self.assertRaises((binding.SourceBindingError, json.JSONDecodeError)):
                    self.fixture.context()
        self.fixture.put(self.fixture.map_path, original)

    def test_full_rows_reject_duplicates_unknown_fields_and_boolean_sizes(self):
        rows = copy.deepcopy(self.fixture.core_rows)
        name = next(iter(rows))
        malformed = copy.deepcopy(rows)
        malformed[name]["bytes"] = False
        with self.assertRaises(binding.SourceBindingError):
            binding.source_rows(malformed)
        malformed = copy.deepcopy(rows)
        malformed[name]["extra"] = "unadmitted"
        with self.assertRaises(binding.SourceBindingError):
            binding.source_rows(malformed)
        listed = [{"path": name, **rows[name]}, {"path": name, **rows[name]}]
        with self.assertRaises(binding.SourceBindingError):
            binding.source_rows(listed)
        listed = [{"path": path, **row} for path, row in rows.items()]
        self.assertEqual(binding.source_rows(listed), rows)

    def test_same_bytes_foreign_origin_and_alias_are_refused(self):
        context = self.fixture.context()
        name = binding.LOGICAL_PREFIX + "request_controls.py"
        path = context.source_path(name)
        foreign = self.fixture.work / "request_controls.py"
        self.fixture.put(foreign, path.read_bytes())
        self.assertFalse(context.contains_source(foreign))
        with self.assertRaises(binding.SourceBindingError):
            context.source_name(foreign)
        alias = self.fixture.work / "alias.py"
        alias.symlink_to(path)
        with self.assertRaisesRegex(binding.SourceBindingError, "foreign or aliased"):
            context.source_name(alias)

    def test_same_bytes_inode_replacement_is_rejected_after_admission(self):
        context = self.fixture.context()
        path = context.source_path(binding.LOGICAL_PREFIX + "request_controls.py")
        before = path.stat()
        replacement = self.fixture.work / "replacement.py"
        self.fixture.put(replacement, path.read_bytes())
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        os.replace(replacement, path)
        with self.assertRaisesRegex(binding.SourceBindingError, "custody changed"):
            context.recheck()

    def test_source_content_and_independent_input_custody_changes_refuse(self):
        context = self.fixture.context()
        path = context.source_path(binding.LOGICAL_PREFIX + "request_controls.py")
        original = path.read_bytes()
        path.write_bytes(original + b"# changed\n")
        with self.assertRaisesRegex(binding.SourceBindingError, "bytes/blob/mode"):
            context.recheck()
        path.write_bytes(original)
        context = self.fixture.context()
        replacement = self.fixture.work / "new-map.json"
        self.fixture.put(replacement, self.fixture.map_path.read_bytes())
        os.replace(replacement, self.fixture.map_path)
        with self.assertRaisesRegex(binding.SourceBindingError, "input changed"):
            context.recheck()

    def test_only_fixed_bootstraps_are_admitted(self):
        self.assertEqual(binding.BOOTSTRAP_FILES, (
            "hia/authoring/native_read_declared_v1/package_context.py",
            "hia/authoring/native_read_declared_v1/run_package.py"))
        path = self.fixture.runtime / binding.BOOTSTRAP_FILES[0]
        path.unlink()
        self.fixture.runtime_rows = self.fixture.rows(self.fixture.runtime)
        self.fixture.save_rows()
        self.fixture.mapping["runtime"].update(
            tree=binding.git_tree(self.fixture.runtime_rows),
            source_files=len(self.fixture.runtime_rows),
            source_bytes=sum(row["bytes"] for row in self.fixture.runtime_rows.values()),
            source_rows=binding.pin(self.fixture.runtime_rows_path.read_bytes()))
        self.fixture.save_mapping()
        with self.assertRaisesRegex(binding.SourceBindingError, "bootstrap is absent"):
            self.fixture.context()

    def test_paths_and_outputs_cannot_escape_or_overlap_the_source_roots(self):
        context = self.fixture.context()
        for name in ("../Core/hepta/fixture.py", "/hepta/fixture.py", "hepta//fixture.py",
                     binding.LOGICAL_PREFIX + "unknown.py"):
            with self.subTest(name=name), self.assertRaises(binding.SourceBindingError):
                context.source_path(name)
        for output in (self.fixture.core / "new.bin", self.fixture.runtime / "new.bin", self.fixture.root):
            with self.subTest(output=output), self.assertRaises(binding.SourceBindingError):
                context.output_path(output)
        self.assertEqual(context.output_path(self.fixture.work / "new.bin"), self.fixture.work / "new.bin")



    def test_child_argv_forwards_exact_independent_context_and_original_arguments(self):
        context = self.fixture.context()
        selected = "experiments.hia_native_worker_read_declared_v1.request_controls"
        original = ["--original", "value with spaces", ""]
        argv = context.python_argv(selected, original)
        self.assertEqual(argv, [sys.executable, "-I", "-B",
            str(self.fixture.runtime / binding.BOOTSTRAP_FILES[1]),
            *context.inputs.argv(), "--module", selected, "--", *original])
        self.assertEqual(context.python_argv(context.source_path(binding.LOGICAL_PREFIX + "request_controls.py"),
                                             original), argv)
        with self.assertRaises(binding.SourceBindingError):
            context.python_argv("experiments.foreign.module", [])

    def run_child(self, arguments):
        context = self.fixture.context()
        argv = context.python_argv("experiments.hia_native_worker_read_declared_v1.request_controls", arguments)
        return subprocess.run(argv, cwd=self.fixture.work, env={
            "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, timeout=5, check=False)

    def test_isolated_real_python_entry_preserves_inputs_without_native_execution(self):
        before = binding.capture_complete_source(self.fixture.core, self.fixture.core_rows)
        original = ["--original", "value with spaces", ""]
        result = self.run_child(original)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(result.stderr, b"")
        value = json.loads(result.stdout)
        self.assertEqual(value, {"core_files": 3, "package_members": 58, "arguments": original,
                                "native_executed": False, "release_qualified": False})
        self.assertEqual(binding.capture_complete_source(self.fixture.core, self.fixture.core_rows), before)

    def test_foreign_loaded_module_refuses_after_successful_fixture_body(self):
        foreign = self.fixture.work / "foreign.py"
        self.fixture.put(foreign, b"VALUE = 7\n")
        result = self.run_child(["foreign", str(foreign)])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"outside admitted repositories", result.stderr)
        self.assertFalse(json.loads(result.stdout)["native_executed"])

    def test_original_error_survives_secondary_source_guard_failure(self):
        result = self.run_child(["primary"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"RuntimeError: original synthetic source failure", result.stderr)
        self.assertIn(b"independent input changed after capture", result.stderr)

    def test_unmapped_module_has_no_import_fallback(self):
        context = self.fixture.context()
        finder = binding.CapturedPackageFinder(context)
        with self.assertRaisesRegex(binding.SourceBindingError, "fallback refused"):
            finder.find_spec("experiments.hia_native_worker_read_declared_v1.unreviewed")
        self.assertIsNone(finder.find_spec("json"))

    def test_captured_loader_rechecks_the_original_file_before_compiling(self):
        context = self.fixture.context()
        logical = binding.LOGICAL_PREFIX + "request_controls.py"
        loader = binding.CapturedPackageLoader(context,
            "experiments.hia_native_worker_read_declared_v1.request_controls", logical, False)
        with self.assertRaisesRegex(binding.SourceBindingError, "module identity differs"):
            loader.get_code("experiments.hia_native_worker_read_declared_v1.current_profile")
        path = context.source_path(logical)
        path.write_bytes(path.read_bytes() + b"# source changed\n")
        with self.assertRaisesRegex(binding.SourceBindingError, "bytes/blob/mode"):
            loader.get_code("experiments.hia_native_worker_read_declared_v1.request_controls")

    def test_full_runtime_outer_fence_catches_an_unused_source_change(self):
        original = binding.capture_complete_source(self.fixture.runtime, self.fixture.runtime_rows)
        self.assertEqual(len(original), len(self.fixture.runtime_rows))
        (self.fixture.runtime / "README.md").write_bytes(b"changed\n")
        with self.assertRaisesRegex(binding.SourceBindingError, "bytes/blob/mode"):
            binding.capture_complete_source(self.fixture.runtime, self.fixture.runtime_rows)


    def test_package_namespace_cannot_replace_its_real_init_source(self):
        result = self.run_child(["namespace"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"package module lacks its real source origin", result.stderr)

    def test_fifo_and_special_files_refuse_without_waiting_for_a_writer(self):
        fifo = self.fixture.work / "source.fifo"
        os.mkfifo(fifo, 0o600)
        code = """import importlib.util,json,pathlib,sys
source=pathlib.Path(sys.argv[1])
name='special_source_intake_control'
spec=importlib.util.spec_from_file_location(name,source)
module=importlib.util.module_from_spec(spec)
sys.modules[name]=module
exec(compile(source.read_bytes(),str(source),'exec'),module.__dict__)
try:
    getattr(module,sys.argv[2])(pathlib.Path(sys.argv[3]))
except (ValueError,OSError) as error:
    print(json.dumps({'rejected':True,'type':type(error).__name__,'message':str(error)},sort_keys=True))
else:
    raise AssertionError('special source accepted')
"""
        for source, function in ((HERE / "package_context.py", "regular"),
                                 (HERE / "run_package.py", "bootstrap_source")):
            for target in (fifo, self.fixture.work, Path("/dev/null")):
                with self.subTest(function=function, target=target):
                    result = subprocess.run([sys.executable, "-I", "-B", "-c", code,
                        str(source), function, str(target)], cwd=self.fixture.work,
                        env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
                        capture_output=True, timeout=1, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                    self.assertTrue(json.loads(result.stdout)["rejected"])


    def test_mapped_source_api_keeps_core_root_and_runtime_paths_explicit(self):
        from unittest.mock import patch
        context = self.fixture.context()
        with patch.object(binding, "_ACTIVE", context):
            logical = binding.LOGICAL_PREFIX + "current_profile.py"
            path = context.source_path(logical)
            self.assertEqual(binding.mapped_source(self.fixture.core, logical), path)
            self.assertEqual(binding.mapped_name(path, self.fixture.core), logical)
            self.assertTrue(binding.contains_mapped_source(path, self.fixture.core))
            row = context.package_rows[logical]
            expected = {"bytes": row["bytes"], "git_blob": row["blob"], "mode": row["mode"]}
            self.assertEqual(binding.capture_mapped_source(self.fixture.core, logical, expected), path.read_bytes())
            self.assertEqual(binding.mapped_source(self.fixture.core, "hepta", "fixture.py"),
                             self.fixture.core / "hepta/fixture.py")
            self.assertTrue(binding.overlaps_sources(self.fixture.runtime / "new-output", self.fixture.core))
            self.assertTrue(binding.overlaps_sources(self.fixture.root, self.fixture.core))
            self.assertFalse(binding.overlaps_sources(self.fixture.work / "new-output", self.fixture.core))
            for root in (self.fixture.runtime, self.fixture.work, Path(".")):
                with self.subTest(root=root), self.assertRaises(binding.SourceBindingError):
                    binding.mapped_source(root, logical)
            with self.assertRaises(binding.SourceBindingError):
                binding.mapped_source(self.fixture.core, "hepta", "../fixture.py")

    def test_original_python_entries_keep_tail_and_refuse_unreviewed_flags(self):
        context = self.fixture.context()
        name = "experiments.hia_native_worker_read_declared_v1.request_controls"
        script = context.source_path(name.replace(".", "/") + ".py")
        tail = ["--child", "original path with spaces", ""]
        expected = context.python_argv(name, tail)
        self.assertEqual(context.forward_python([sys.executable, "-I", "-B", str(script), *tail]), expected)
        self.assertEqual(context.forward_python([sys.executable, "-B", "-m", name, *tail]), expected)
        for argv in ([sys.executable, "-I", "-B", "-c", "pass"],
                     [sys.executable, "-I", "-S", "-B", str(script)],
                     ["/unreviewed/python", "-I", "-B", str(script)],
                     [sys.executable, "-B", "-m", "experiments.foreign"]):
            with self.subTest(argv=argv), self.assertRaises(binding.SourceBindingError):
                context.forward_python(argv)

    def test_retained_inline_source_control_keeps_body_arguments_and_two_roots(self):
        context = self.fixture.context()
        code = """import json,sys
sys.path.insert(0,sys.argv[1])
from hepta.fixture import VALUE
from experiments.hia_native_worker_read_declared_v1.current_profile import NAME
print(json.dumps({'value':VALUE,'module':NAME,'arguments':sys.argv[1:]},sort_keys=True))
"""
        tail = [str(self.fixture.core), "value with spaces", ""]
        original = [sys.executable, "-I", "-B", "-c", code, *tail]
        argv = context.test_python_argv(original)
        self.assertEqual(argv[:4], original[:4])
        self.assertEqual(argv[5:], original[5:])
        result = subprocess.run(argv, cwd=self.fixture.work,
            env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
            capture_output=True, timeout=5, check=False)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(json.loads(result.stdout), {"value":7,"module":"current_profile.py","arguments":tail})

    def test_inline_source_control_cannot_rebind_independent_source_pin(self):
        context = self.fixture.context()
        original = [sys.executable, "-I", "-B", "-c", "raise AssertionError('body entered')"]
        argv = context.test_python_argv(original)
        self.fixture.map_path.write_bytes(self.fixture.map_path.read_bytes() + b" ")
        result = subprocess.run(argv, cwd=self.fixture.work,
            env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
            capture_output=True, timeout=5, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"body entered", result.stderr)
        self.assertIn(b"independent source input pin differs", result.stderr)

    def test_inline_original_exception_survives_its_final_source_refusal(self):
        context = self.fixture.context()
        code = """from pathlib import Path
from hia_native_read_package_context import current
Path(current().inputs.package_map).write_bytes(b'changed\\n')
print('original-partial',flush=True)
raise RuntimeError('original-inline-source-failure')
"""
        argv = context.test_python_argv([sys.executable, "-I", "-B", "-c", code])
        result = subprocess.run(argv, cwd=self.fixture.work,
            env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
            capture_output=True, timeout=5, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"original-partial\n")
        self.assertIn(b"RuntimeError: original-inline-source-failure", result.stderr)
        self.assertIn(b"independent input changed after capture", result.stderr)


class PhaseFixture(Fixture):
    def __init__(self, phase="ordinary"):
        super().__init__()
        self.phase_path = self.inputs / "phase-inputs.json"
        self.phase_data = self.inputs / "phase-data"
        self.phase_data.mkdir()
        for name in binding.PHASE_SLOT_NAMES:
            self.put(self.runtime / binding.REPOSITORY_PATH / binding.LOGICAL_PREFIX / name,
                     binding.canonical(binding.phase_slot_declaration(name)))
        self.refresh_runtime()
        self.phase = {"schema": binding.PHASE_SCHEMA, "phase": phase,
                      "core": {"commit": self.core_commit, "tree": binding.git_tree(self.core_rows)},
                      "runtime": {"commit": self.runtime_commit, "tree": binding.git_tree(self.runtime_rows)},
                      "package_map": binding.pin(self.map_path.read_bytes()), "files": {}}
        for name in binding.PHASE_INPUTS[phase]:
            path = self.phase_data / name
            raw = binding.canonical({"synthetic_data_only": name})
            self.put(path, raw)
            self.phase["files"][name] = {"path": str(path), **binding.pin(raw),
                                        "blob": binding.blob(raw), "mode": "100644"}
        self.save_phase()

    def refresh_runtime(self):
        self.runtime_rows = self.rows(self.runtime)
        self.save_rows()
        self.mapping["runtime"].update(tree=binding.git_tree(self.runtime_rows),
            source_files=len(self.runtime_rows),
            source_bytes=sum(row["bytes"] for row in self.runtime_rows.values()),
            source_rows=binding.pin(self.runtime_rows_path.read_bytes()))
        for name in binding.MEMBER_NAMES:
            logical = binding.LOGICAL_PREFIX + name
            target = binding.REPOSITORY_PATH + logical
            self.mapping["files"][logical] = {"repository_path": target, **self.runtime_rows[target]}
        self.save_mapping()

    def save_phase(self):
        self.put(self.phase_path, binding.canonical(self.phase))

    def arguments(self):
        original = super().arguments()
        return binding.Inputs(**{**original.__dict__, "phase_inputs": self.phase_path,
            "phase_inputs_sha256": sha256(self.phase_path.read_bytes()).hexdigest()})


class PhaseInputSourceControls(unittest.TestCase):
    def setUp(self):
        self.fixture = PhaseFixture()
        self.addCleanup(self.fixture.close)

    def test_frozen_source_mapping_and_external_data_are_distinct(self):
        context = self.fixture.context()
        name = "GENERATED_PROGRAMS.json"
        logical = binding.LOGICAL_PREFIX + name
        self.assertEqual(context.source_path(logical),
                         self.fixture.runtime / binding.REPOSITORY_PATH / logical)
        self.assertEqual(context.input_path(logical), self.fixture.phase_data / name)
        self.assertNotEqual(context.source_path(logical), context.input_path(logical))
        with self.assertRaises(binding.SourceBindingError):
            context.source_name(context.input_path(logical))
        self.assertEqual(context.bound_value("schema_contract.py", "SOURCE_REPLAY"),
                         {**context.runtime, "path": logical,
                          "pin": {"bytes": self.fixture.phase["files"][name]["bytes"],
                                  "git_blob": self.fixture.phase["files"][name]["blob"], "mode": "100644"}})
        for module, fields in binding.PHASE_GLOBALS.items():
            for field, expected_name in fields.items():
                value = context.bound_value(module, field)
                if field != "SOURCE_REPLAY":
                    self.assertEqual(value, context.phase_pin(expected_name))
        context.recheck()

    def test_missing_phase_and_unknown_metadata_never_use_source_slot_data(self):
        fixture = Fixture()
        self.addCleanup(fixture.close)
        context = fixture.context()
        for call in (lambda: context.phase_path("GENERATED_PROGRAMS.json"),
                     lambda: context.bound_value("schema_contract.py", "SOURCE_REPLAY"),
                     lambda: context.bound_value("build_request.py", "qualification_seconds"),
                     lambda: context.phase_path("../GENERATED_PROGRAMS.json")):
            with self.assertRaises(binding.SourceBindingError):
                call()

    def test_phase_manifest_closed_fields_and_complete_dependency_set(self):
        original = copy.deepcopy(self.fixture.phase)
        cases = [{**original, "phase": "unknown"}, {**original, "budget_seconds": 999},
                 {**original, "files": {}},
                 {**original, "files": {**original["files"], "extra.json": next(iter(original["files"].values()))}}]
        for changed in cases:
            with self.subTest(value=changed):
                self.fixture.phase = changed
                self.fixture.save_phase()
                with self.assertRaises(binding.SourceBindingError):
                    self.fixture.context()
        self.fixture.phase = original
        self.fixture.save_phase()
        raw = self.fixture.phase_path.read_bytes()
        for changed in (raw.rstrip(b"\n"), raw.replace(b'"phase":', b'"phase":"ordinary","phase":', 1)):
            self.fixture.put(self.fixture.phase_path, changed)
            with self.assertRaises((binding.SourceBindingError, ValueError)):
                self.fixture.context()

    def test_independent_pin_cannot_be_replaced_by_embedded_phase_data(self):
        args = self.fixture.arguments()
        self.fixture.phase["runtime"]["commit"] = "9" * 40
        self.fixture.save_phase()
        with self.assertRaisesRegex(binding.SourceBindingError, "independent source input pin"):
            binding.PackageContext(args)
        with self.assertRaisesRegex(binding.SourceBindingError, "independently captured"):
            self.fixture.context()
        for changes in ({"phase_inputs": None}, {"phase_inputs_sha256": None},
                        {"phase_inputs_sha256": "0" * 64}):
            with self.subTest(changes=changes), self.assertRaises(binding.SourceBindingError):
                binding.PackageContext(binding.Inputs(**{**args.__dict__, **changes}))

    def test_rehashed_cross_source_or_package_mapping_is_rejected(self):
        original = copy.deepcopy(self.fixture.phase)
        for path in (("core", "commit"), ("core", "tree"), ("runtime", "commit"),
                     ("runtime", "tree"), ("package_map", "sha256"), ("package_map", "bytes")):
            changed = copy.deepcopy(original)
            old = changed[path[0]][path[1]]
            changed[path[0]][path[1]] = old + 1 if type(old) is int else "8" * len(old)
            self.fixture.phase = changed
            self.fixture.save_phase()
            with self.subTest(path=path), self.assertRaisesRegex(binding.SourceBindingError, "independently captured"):
                self.fixture.context()

    def test_phase_file_row_bytes_blob_mode_origin_and_alias_are_closed(self):
        original = copy.deepcopy(self.fixture.phase)
        name = "GENERATED_PROGRAMS.json"
        target = self.fixture.phase_data / name
        alias = self.fixture.inputs / "source-alias.json"
        alias.symlink_to(target)
        cases = (("bytes", True), ("bytes", original["files"][name]["bytes"] + 1),
                 ("blob", "7" * 40), ("sha256", "7" * 64), ("mode", "100755"),
                 ("path", str(alias)),
                 ("path", str(self.fixture.runtime / binding.REPOSITORY_PATH / binding.LOGICAL_PREFIX / name)))
        for field, value in cases:
            self.fixture.phase = copy.deepcopy(original)
            self.fixture.phase["files"][name][field] = value
            self.fixture.save_phase()
            with self.subTest(field=field, value=value), self.assertRaises((binding.SourceBindingError, OSError)):
                self.fixture.context()

    def test_same_byte_file_or_manifest_replacement_breaks_original_custody(self):
        for selected in ("file", "manifest"):
            fixture = PhaseFixture()
            self.addCleanup(fixture.close)
            context = fixture.context()
            path = fixture.phase_data / "GENERATED_PROGRAMS.json" if selected == "file" else fixture.phase_path
            held = os.open(path, os.O_RDONLY)
            try:
                raw = path.read_bytes()
                replacement = path.with_name(path.name + ".replacement")
                fixture.put(replacement, raw)
                os.replace(replacement, path)
                with self.subTest(selected=selected), self.assertRaises(binding.SourceBindingError):
                    context.recheck()
            finally:
                os.close(held)

    def test_unknown_or_mutated_slot_declaration_rejects_even_republished_source(self):
        name = "GENERATED_PROGRAMS.json"
        path = self.fixture.runtime / binding.REPOSITORY_PATH / binding.LOGICAL_PREFIX / name
        changed = binding.phase_slot_declaration(name)
        changed["independent_phase_pin_required"] = False
        self.fixture.put(path, binding.canonical(changed))
        self.fixture.refresh_runtime()
        self.fixture.phase["runtime"]["tree"] = binding.git_tree(self.fixture.runtime_rows)
        self.fixture.phase["package_map"] = binding.pin(self.fixture.map_path.read_bytes())
        self.fixture.save_phase()
        with self.assertRaisesRegex(binding.SourceBindingError, "immutable phase-input declaration"):
            self.fixture.context()

    def test_child_keeps_phase_pin_and_inputs_cannot_be_output(self):
        fixture = self.fixture
        program = (b"import json\nfrom hia_native_read_package_context import current\n"
                   b"c=current()\nprint(json.dumps({'phase':c.phase,'pins':sorted(c._phase_rows),"
                   b"'native_executed':False},sort_keys=True))\n")
        target = fixture.runtime / binding.REPOSITORY_PATH / binding.LOGICAL_PREFIX / "request_controls.py"
        fixture.put(target, program)
        fixture.refresh_runtime()
        fixture.phase["runtime"]["tree"] = binding.git_tree(fixture.runtime_rows)
        fixture.phase["package_map"] = binding.pin(fixture.map_path.read_bytes())
        fixture.save_phase()
        context = fixture.context()
        args = context.python_argv("experiments.hia_native_worker_read_declared_v1.request_controls")
        self.assertEqual(args[args.index("--phase-inputs") + 1], str(fixture.phase_path))
        self.assertEqual(args[args.index("--phase-inputs-sha256") + 1],
                         sha256(fixture.phase_path.read_bytes()).hexdigest())
        for output in (fixture.phase_path, fixture.phase_data, fixture.inputs):
            with self.subTest(output=output), self.assertRaises(binding.SourceBindingError):
                context.output_path(output)
        done = subprocess.run(args, cwd=fixture.work, env={"PATH":"/usr/bin:/bin","PYTHONDONTWRITEBYTECODE":"1"},
                              capture_output=True, timeout=5)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(json.loads(done.stdout), {"phase":"ordinary",
                         "pins":sorted(binding.PHASE_SLOT_NAMES), "native_executed":False})
        context.recheck()


class BootstrapAdmissionControls(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.addCleanup(self.fixture.close)

    def marker_source(self, original, marker):
        return original + ("\n__import__('pathlib').Path(" + repr(str(marker))
            + ").write_bytes(b'inert-source-marker\\n')\n").encode()

    def argv(self, arguments):
        return [sys.executable, "-I", "-B", str(self.fixture.runtime / binding.BOOTSTRAP_FILES[1]),
                *arguments.argv(), "--module",
                "experiments.hia_native_worker_read_declared_v1.request_controls", "--"]

    def run_entry(self, argv):
        return subprocess.run(argv, cwd=self.fixture.work,
            env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, timeout=5, check=False)

    def test_changed_context_cannot_execute_before_independent_runtime_admission(self):
        arguments = self.fixture.arguments()
        argv = self.argv(arguments)
        source = self.fixture.runtime / binding.BOOTSTRAP_FILES[0]
        marker = self.fixture.work / "unadmitted-context-entered"
        source.write_bytes(self.marker_source(source.read_bytes(), marker))
        result = self.run_entry(argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists(), "unadmitted context executed before its independent source check")
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"context source differs from independently pinned Runtime", result.stderr)

    def test_rehashed_context_row_cannot_replace_independent_runtime_rows_pin(self):
        arguments = self.fixture.arguments()
        argv = self.argv(arguments)
        source = self.fixture.runtime / binding.BOOTSTRAP_FILES[0]
        marker = self.fixture.work / "repinned-context-entered"
        source.write_bytes(self.marker_source(source.read_bytes(), marker))
        # Change the embedded row as well. The original caller pin stays fixed.
        changed = self.fixture.rows(self.fixture.runtime)
        self.fixture.put(self.fixture.runtime_rows_path, binding.canonical(changed))
        result = self.run_entry(argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(marker.exists(), "embedded row replaced the independent source authority")
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"independent Runtime rows pin differs", result.stderr)

    def test_loader_compiles_the_exact_bytes_captured_before_replacement(self):
        from unittest.mock import patch
        entry_path = self.fixture.runtime / binding.BOOTSTRAP_FILES[1]
        name = "captured_bootstrap_admission_test_entry"
        spec = importlib.util.spec_from_file_location(name, entry_path)
        entry = importlib.util.module_from_spec(spec)
        exec(compile(entry_path.read_bytes(), str(entry_path), "exec"), entry.__dict__)
        source = self.fixture.runtime / binding.BOOTSTRAP_FILES[0]
        marker = self.fixture.work / "replacement-context-entered"
        original_capture = entry._captured_regular
        captures = []
        def captured_then_replace(path, limit):
            value = original_capture(path, limit)
            if Path(path) == source:
                captures.append(value[0])
                source.write_bytes(self.marker_source(value[0], marker))
            return value
        original_modules = dict(sys.modules)
        try:
            sys.modules.pop("hia_native_read_package_context", None)
            with patch.object(sys, "argv", self.argv(self.fixture.arguments())[3:]):
                parsed = entry._entry_arguments()
                with patch.object(entry, "_captured_regular", side_effect=captured_then_replace):
                    admitted = entry.load_context_source(parsed)
            self.assertEqual(len(captures), 1)
            self.assertFalse(marker.exists(), "loader reopened the changed path before compile")
            arguments = admitted.Inputs(**self.fixture.arguments().__dict__)
            with self.assertRaisesRegex(admitted.SourceBindingError, "bytes/blob/mode"):
                admitted.PackageContext(arguments)
        finally:
            for name in ("hia_native_read_package_context",):
                if name in original_modules:
                    sys.modules[name] = original_modules[name]
                else:
                    sys.modules.pop(name, None)



if __name__ == "__main__":
    unittest.main()
