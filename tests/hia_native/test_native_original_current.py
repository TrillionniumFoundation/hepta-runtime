"""Fresh-process source/import custody controls, not native or Rust qualification.

Each case imports the complete original reader bodies against actual fixed
current derived-q bytes. Deliberate changes affect only its private source
fixture. The original CLI, tests, native compilation and Rust recipes are not
replaced by these controls.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import py_compile
import struct
import subprocess
import sys
import tempfile
import types
import unittest


ROOT = Path(__file__).resolve().parents[2]
ENTRY = ROOT / "scripts/hia_native_original_current.py"
FILES = ("scripts/hia_native_pipeline.py", "scripts/qualify_hia_runtime_native.py",
    "scripts/hia_native_build_source.py", "scripts/hia_native_build_lanes.py",
    ".github/scripts/hia_native_prepare.py", "scripts/compare_hia_runtime_rust.py",
    "scripts/hia_native_rust_pipeline.py")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def child(case):
    if case in ("partition_timestamp_pyc", "preparation_timestamp_pyc",
                "pipeline_timestamp_pyc", "qualifier_timestamp_pyc"):
        check = unittest.TestCase()
        with tempfile.TemporaryDirectory(prefix="current-original-pyc-") as directory:
            source = Path(directory) / "source"
            entry = source / "scripts/hia_native_original_current.py"
            entry.parent.mkdir(parents=True)
            entry.write_bytes(ENTRY.read_bytes())
            partition = source / ".github/scripts/hia_native_partition.py"
            partition.parent.mkdir(parents=True)
            partition.write_bytes(b'raise ValueError("ACTUAL_PARTITION_SOURCE_BEFORE_ADMISSION")\n')
            preparation = partition.with_name("hia_native_prepare.py")
            preparation.write_bytes((ROOT / ".github/scripts/hia_native_prepare.py").read_bytes())
            if case == "partition_timestamp_pyc":
                poisoned = partition
            elif case == "preparation_timestamp_pyc":
                poisoned = preparation
            else:
                name = ("scripts/hia_native_pipeline.py" if case == "pipeline_timestamp_pyc"
                        else "scripts/qualify_hia_runtime_native.py")
                poisoned = source / name
                poisoned.write_bytes((ROOT / name).read_bytes())
            source_code = poisoned.read_bytes()
            cached_code = b'raise ValueError("UNADMITTED_TIMESTAMP_PYC_EXECUTED")\n'
            size = max(len(source_code), len(cached_code))
            source_code = source_code.ljust(size, b" ")
            cached_code = cached_code.ljust(size, b" ")
            poisoned.write_bytes(cached_code)
            stamp = poisoned.stat()
            cache = Path(py_compile.compile(str(poisoned), doraise=True,
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP))
            poisoned.write_bytes(source_code)
            os.utime(poisoned, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            raw_cache = cache.read_bytes()
            check.assertEqual(raw_cache[:4], importlib.util.MAGIC_NUMBER)
            check.assertEqual(struct.unpack("<III", raw_cache[4:16]),
                (0, int(poisoned.stat().st_mtime) & 0xffffffff, len(source_code)))
            old_probe = ("import importlib.util,sys;"
                "spec=importlib.util.spec_from_file_location('old_partition',sys.argv[1]);"
                "module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)")
            old = subprocess.run([sys.executable, "-I", "-B", "-c", old_probe, str(poisoned)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            check.assertNotEqual(old.returncode, 0)
            check.assertIn(b"UNADMITTED_TIMESTAMP_PYC_EXECUTED", old.stderr)
            current = subprocess.run([sys.executable, "-I", "-B", str(entry), "--help"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            check.assertNotEqual(current.returncode, 0)
            check.assertIn(b"current import source contains bytecode cache", current.stderr)
            check.assertNotIn(b"UNADMITTED_TIMESTAMP_PYC_EXECUTED", current.stderr)
            check.assertEqual(poisoned.read_bytes(), source_code)
            check.assertEqual(cache.read_bytes(), raw_cache)
        print(json.dumps({"case": case, "fresh_process_control": True,
            "valid_timestamp_pyc_executed_by_original_loader": True,
            "current_entry_refused_cached_execution_sources": True, "native_qualification": False,
            "rust_qualification": False}, sort_keys=True))
        return
    original_files = {name: ((ROOT / name).read_bytes(), (ROOT / name).stat().st_mode & 0o777)
                      for name in FILES}
    with tempfile.TemporaryDirectory(prefix="current-original-import-") as directory:
        source = Path(directory) / "source"
        source.mkdir()
        for name, (raw, _mode) in original_files.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o400 if case == "readonly" else 0o644)
        sys.path.insert(0, str(ROOT / "scripts"))
        sys.path.insert(0, str(source / "scripts"))
        entry = load(ENTRY, "_current_original_entry_control")
        partition = load(ROOT / ".github/scripts/hia_native_partition.py", "_current_original_partition_control")
        check = unittest.TestCase()
        if case == "old_import":
            import hia_native_rust_pipeline as original
            pipeline = original.p
            pipeline.enable_current_native_builds()
            check.assertIsNot(original.q, pipeline.q)
            check.assertIsNot(original.r.sources, pipeline.q.sources)
            check.assertIs(original.r.sources, original.q.sources)
            with check.assertRaisesRegex(ValueError, "imported before current source selection"):
                entry.bind_original_readers(source, pipeline, partition._source_content)
        else:
            pipeline = load(source / "scripts/hia_native_pipeline.py", "_actual_current_pipeline_control")
            pipeline.enable_current_native_builds()
            if case == "preimported_compare":
                import compare_hia_runtime_rust
                with check.assertRaisesRegex(ValueError, "imported before current source selection"):
                    entry.bind_original_readers(source, pipeline, partition._source_content)
            elif case in ("foreign_pipeline", "foreign_qualifier"):
                name = "hia_native_pipeline" if case == "foreign_pipeline" else "qualify_hia_runtime_native"
                sys.modules[name] = types.ModuleType("_unadmitted_foreign_module")
                with check.assertRaisesRegex(ValueError, "another .* module"):
                    entry.bind_original_readers(source, pipeline, partition._source_content)
            elif case in ("comparison_bytes", "reader_bytes"):
                name = "compare_hia_runtime_rust.py" if case == "comparison_bytes" else "hia_native_rust_pipeline.py"
                path = source / "scripts" / name
                path.write_bytes(path.read_bytes() + b"\n# undeclared complete source\n")
                with check.assertRaisesRegex(ValueError, "complete original reader source differs"):
                    entry.bind_original_readers(source, pipeline, partition._source_content)
            else:
                original, state = entry.bind_original_readers(source, pipeline, partition._source_content)
                check.assertIs(original.p, pipeline)
                check.assertIs(original.q, pipeline.q)
                check.assertIs(original.r.sources, pipeline.q.sources)
                check.assertIs(original.r.MODULES, pipeline.q.MODULES)
                input_sha = entry.pin(original_files["scripts/qualify_hia_runtime_native.py"][0])["sha256"]
                profiles = {
                    "dec35bfe235c355cd4e6888f5e14c63a5219eccda964d943404345869bf1ec9c": "current_repository",
                    "12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f": "historical_public58"}
                check.assertEqual(state["descriptor"]["profile"], profiles[input_sha])
                check.assertTrue(all(state["descriptor"][name] is False for name in
                    ("physical_qualifiers_changed", "historical_pass_relabelled",
                     "current_qualifier_qualified", "current_workflow_qualified")))
                for row in entry.READERS.values():
                    check.assertEqual((source / row["path"]).read_bytes(), original_files[row["path"]][0])
                if case in ("positive", "readonly"):
                    if case == "readonly":
                        check.assertEqual({state["captured"][name][1]["mode"] for name in entry.READERS}, {0o400})
                    entry.unchanged(state)
                elif case == "original_cli":
                    sys.argv = [str(ENTRY), "--help"]
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output), check.assertRaises(SystemExit) as stopped:
                        original.main()
                    check.assertEqual(stopped.exception.code, 0)
                    check.assertIn("{prepare,shard,collect}", output.getvalue())
                    entry.unchanged(state)
                else:
                    path = source / "scripts/hia_native_rust_pipeline.py"
                    if case == "terminal_mode":
                        path.chmod(0o400)
                    elif case == "terminal_same_bytes":
                        before = path.stat()
                        path.write_bytes(path.read_bytes())
                        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                    elif case == "terminal_bytes":
                        path.write_bytes(path.read_bytes() + b"\n")
                    elif case == "terminal_symlink":
                        held = source.parent / "retained-original-reader"
                        path.rename(held)
                        path.symlink_to(held)
                    elif case == "terminal_parent":
                        scripts = source / "scripts"
                        held = source.parent / "retained-scripts"
                        scripts.rename(held)
                        scripts.mkdir()
                        for path in held.iterdir():
                            path.rename(scripts / path.name)
                    elif case == "terminal_module":
                        sys.modules["qualify_hia_runtime_native"] = types.ModuleType("_another_qualifier")
                    elif case == "terminal_alias":
                        original.r.sources = lambda: {}
                    elif case == "terminal_pipeline_alias":
                        original.p = types.SimpleNamespace(q=pipeline.q)
                    else:
                        raise AssertionError("unknown fixture case: " + case)
                    with check.assertRaises((ValueError, OSError)):
                        entry.unchanged(state)
    check.assertEqual({name: ((ROOT / name).read_bytes(), (ROOT / name).stat().st_mode & 0o777)
                       for name in FILES}, original_files)
    print(json.dumps({"case": case, "fresh_process_control": True,
        "original_reader_bodies_modified": False, "native_qualification": False,
        "rust_qualification": False}, sort_keys=True))


class FreshOriginalImportControls(unittest.TestCase):
    def run_case(self, name):
        process = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--case", name],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr.decode("utf-8", "replace"))
        self.assertEqual(json.loads(process.stdout)["case"], name)

    def test_current_selector_precedes_both_complete_original_imports(self):
        self.run_case("positive")

    def test_read_only_physical_modes_are_admitted_and_preserved(self):
        self.run_case("readonly")

    def test_original_cli_body_still_parses_all_three_phases(self):
        self.run_case("original_cli")

    def test_real_old_import_retains_the_wrong_q_even_after_pipeline_selection(self):
        self.run_case("old_import")

    def test_preimported_comparison_is_not_silently_replaced(self):
        self.run_case("preimported_compare")

    def test_another_pipeline_cannot_own_original_reader_imports(self):
        self.run_case("foreign_pipeline")

    def test_another_qualifier_cannot_own_original_reader_imports(self):
        self.run_case("foreign_qualifier")

    def test_complete_comparison_source_is_fixed(self):
        self.run_case("comparison_bytes")

    def test_complete_pipeline_reader_source_is_fixed(self):
        self.run_case("reader_bytes")

    def test_terminal_reader_mode_change_is_refused(self):
        self.run_case("terminal_mode")

    def test_terminal_same_bytes_rewrite_is_refused(self):
        self.run_case("terminal_same_bytes")

    def test_terminal_reader_byte_change_is_refused(self):
        self.run_case("terminal_bytes")

    def test_terminal_reader_symlink_is_refused(self):
        self.run_case("terminal_symlink")

    def test_terminal_parent_replacement_with_same_file_inodes_is_refused(self):
        self.run_case("terminal_parent")

    def test_terminal_module_registry_replacement_is_refused(self):
        self.run_case("terminal_module")

    def test_terminal_comparison_function_alias_is_refused(self):
        self.run_case("terminal_alias")

    def test_terminal_reader_pipeline_alias_is_refused(self):
        self.run_case("terminal_pipeline_alias")

    def test_optimized_or_unisolated_entry_is_refused_before_reader_loading(self):
        for flags in (("-B",), ("-I", "-B", "-O"), ("-I",)):
            with self.subTest(flags=flags):
                process = subprocess.run([sys.executable, *flags, str(ENTRY), "--help"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                self.assertNotEqual(process.returncode, 0)
                self.assertIn(b"requires -I -B and enabled assertions", process.stderr)

    def test_actual_valid_timestamp_pyc_cannot_replace_partition_source_before_admission(self):
        self.run_case("partition_timestamp_pyc")

    def test_actual_valid_timestamp_pyc_cannot_replace_preparation_source_before_admission(self):
        self.run_case("preparation_timestamp_pyc")

    def test_actual_valid_timestamp_pyc_cannot_replace_pipeline_source_before_admission(self):
        self.run_case("pipeline_timestamp_pyc")

    def test_actual_valid_timestamp_pyc_cannot_replace_physical_qualifier_before_admission(self):
        self.run_case("qualifier_timestamp_pyc")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--case":
        child(sys.argv[2])
    else:
        unittest.main(verbosity=2)
