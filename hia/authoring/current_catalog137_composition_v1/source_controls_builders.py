# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Strict source controls for the separate current137 catalog composition.

The original 28 custody controls are replayed against the new modules through
enumerated fixture-only domain changes. Producer fixtures are synthetic. Native
entry points and compilers are never invoked. Real file custody, child Python,
sealed RX mapping and cleanup are exercised without executing a HIA entry.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import zipfile

ORIGINAL_TEST = "tests/test_hia_current_full_catalog_g3.py"
ORIGINAL_TEST_PIN = {"bytes": 23714, "sha256": "a995a75c5a935f6e2a7cf677a2863f87bd486c8ebb52d341a99297a10a0518ca"}
FIXTURE_EDITS = (
    ('ROOT = Path(__file__).resolve().parents[1]', 'ROOT = _current137_source_root'),
    ('import public_current_full_catalog_g3 as catalog', 'import public_current_full_catalog137_g3 as catalog'),
    ('import public_current_full_catalog_controls_g3 as controls', 'import public_current_full_catalog137_controls_g3 as controls'),
    ('import public_current_full_catalog_qualify_g3 as qualification', 'import public_current_full_catalog137_qualify_g3 as qualification'),
    ('        owner.runtime_tuple = {"commit": "a" * 40, "tree": "b" * 40}\n',
     '        owner.runtime_tuple = {"commit": "a" * 40, "tree": "b" * 40}\n'
     '        owner._current137_metadata_report = {"synthetic_metadata_fixture": True}\n'),
    ('"hepta.runtime.full-catalog-capability-build.v2"', '"hepta.runtime.current137-catalog-capability-build.v1"'),
    ('"declaration": {"tools": 136}', '"declaration": {"tools": 137}'),
    ('self.assertEqual(record["complete_declaration_input_count"], 136)', 'self.assertEqual(record["complete_declaration_input_count"], 137)'),
    ('{"public_current_full_catalog_controls_g3": bad}', '{"public_current_full_catalog137_controls_g3": bad}'),
    ('{"details": {"raw_declarations": 136, "old_comparisons": 187,',
     '{"details": {"raw_declarations": 137, "old_comparisons": 187, "retired_full_profiles": 1,'),
    ('for number in range(492):', 'for number in range(493):'),
    ('(492, 1476, self.raw_bytes)', '(493, 1479, self.raw_bytes)'),
    ('self.document["details"].update(raw_declarations=137)', 'self.document["details"].update(raw_declarations=136)'),
)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def load_raw(name, path, raw, extra=None):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__dict__.update(extra or {})
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def fixture_module(root, support):
    raw = (support / ORIGINAL_TEST).read_bytes()
    assert pin(raw) == ORIGINAL_TEST_PIN
    text = raw.decode()
    for before, after in FIXTURE_EDITS:
        assert text.count(before) == 1, before
        text = text.replace(before, after, 1)
    restored = text
    for before, after in reversed(FIXTURE_EDITS):
        assert restored.count(after) == 1, after
        restored = restored.replace(after, before, 1)
    assert restored.encode() == raw
    before = [n.name for n in ast.walk(ast.parse(raw)) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    after = [n.name for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    assert before == after and len(before) == 28
    return load_raw("_current137_all_original_custody_controls", support / ORIGINAL_TEST,
        text.encode(), {"_current137_source_root": root}), pin(text.encode())


class Current137SourceControls(unittest.TestCase):
    def temporary(self):
        value = tempfile.TemporaryDirectory(prefix="hia-current137-control-")
        self.addCleanup(value.cleanup)
        return Path(value.name).resolve()

    def test_all_three_adapter_source_inverses_are_complete(self):
        value = json.loads((ROOT / "authoring/current_catalog137_composition_v1/BUILDERS_SOURCE_INVERSE.json").read_bytes())
        self.assertEqual(len(value["files"]), 3)
        for row in value["files"]:
            original = row["original_raw"]
            self.assertEqual(original.encode(), (SUPPORT / row["original_path"]).read_bytes())
            generated = original
            for edit in row["changes"]:
                self.assertEqual(generated.count(edit["before"]), edit["count"])
                generated = generated.replace(edit["before"], edit["after"])
            raw = (ROOT / row["current_path"]).read_bytes()
            self.assertEqual(generated.encode(), raw)
            self.assertEqual(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), row["current_git_blob"])
            for edit in reversed(row["changes"]):
                self.assertEqual(generated.count(edit["after"]), edit["count"])
                generated = generated.replace(edit["after"], edit["before"])
            self.assertEqual(generated, original)
        self.assertEqual((value["original_construction_seconds"], value["original_controls_seconds"]), (180, 600))
        self.assertEqual((value["original_test_cases"], value["original_calls"]), (6, 492))

    def test_retained_nonselector_body_is_unchanged_and_one_case_is_added(self):
        raw = (SUPPORT / controls.TESTS).read_bytes()
        derived, _ = controls.derive(controls.TESTS, raw)
        def methods(source):
            return {n.name: ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(source))
                    if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}
        before, after = methods(raw), methods(derived)
        self.assertEqual((len(before), len(after)), (6, 7))
        retained = [name for name in before if name.startswith("test_02_")]
        self.assertEqual(len(retained), 1)
        self.assertEqual(before[retained[0]], after[retained[0]])
        self.assertIn("test_07_retired_complete_profile_refuses_without_publication", after)

    def test_capture_repeated_read_never_adopts_a_replacement(self):
        path = self.temporary() / "source.py"
        path.write_bytes(b"original")
        held = replay.Capture()
        self.assertEqual(held.take(path), b"original")
        replacement = path.with_name("replacement")
        replacement.write_bytes(b"original")
        replacement.replace(path)
        with self.assertRaisesRegex(ValueError, "repeated read"):
            held.take(path)
        with self.assertRaisesRegex(ValueError, "retained source changed"):
            held.recheck()

    def test_capture_same_size_content_and_final_mode_mutation_refuse(self):
        for change in ("bytes", "mode"):
            path = self.temporary() / "source"
            path.write_bytes(b"original")
            held = replay.Capture()
            held.take(path)
            path.write_bytes(b"replaced") if change == "bytes" else path.chmod(0o600)
            with self.assertRaises(ValueError):
                held.recheck()

    def test_capture_rejects_symlink_hardlink_directory_and_fifo(self):
        area = self.temporary()
        original = area / "original"
        original.write_bytes(b"original")
        linked = area / "link"
        linked.symlink_to(original)
        folder = area / "folder"
        folder.mkdir()
        fifo = area / "fifo"
        os.mkfifo(fifo)
        hard = area / "hard"
        os.link(original, hard)
        for path in (linked, folder, fifo, hard):
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                replay.Capture().take(path)

    def test_fifo_substitution_at_open_is_bounded_and_rejected(self):
        area = self.temporary()
        script = '''import importlib.util,os,pathlib,sys
source=pathlib.Path(sys.argv[1]);area=pathlib.Path(sys.argv[2]);path=area/"before"
spec=importlib.util.spec_from_file_location("race_replay",source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
path.write_bytes(b"ordinary source");old=os.open
def replace(target,flags,*args,**kwargs):
 if pathlib.Path(target)==path:
  path.rename(area/"retained");os.mkfifo(path)
 return old(target,flags,*args,**kwargs)
os.open=replace
try:m.physical(path)
except ValueError:print("FIFO_REPLACEMENT_REFUSED")
else:raise AssertionError("replacement accepted")
'''
        result = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(ROOT / catalog.REPLAY), str(area)],
                                capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b"FIFO_REPLACEMENT_REFUSED\n")

    def replay_fixture(self):
        area = self.temporary()
        path = area / catalog.REPLAY
        path.parent.mkdir(parents=True)
        raw = b'import sys;print("CAPTURED_ORIGINAL",__hia_current137_replay_executed_raw__==b"".join([__hia_current137_replay_executed_raw__]))\n'
        path.write_bytes(raw)
        capture = replay.Capture()
        capture.take(path)
        owner = types.SimpleNamespace(runtime=area, hepta=area,
            binding={"sources": {catalog.REPLAY: pin(raw)}}, _current137_metadata=capture)
        return area, path, raw, owner

    def test_replay_executes_captured_bytes_and_rejects_changed_path(self):
        area, path, raw, owner = self.replay_fixture()
        observed = []
        def process(parent, label, argv, limit):
            self.assertEqual(limit, 60)
            self.assertEqual(argv[1:4], ["-I", "-B", "-c"])
            path.write_bytes(b'raise RuntimeError("replacement code executed")\n')
            result = subprocess.run(argv, capture_output=True, timeout=3)
            observed.append(result)
            return {"returncode": result.returncode}
        with mock.patch.object(catalog, "admit_compiler"), self.assertRaisesRegex(ValueError, "changed after execution"):
            catalog.replay_current_catalog(owner, area / "output", process)
        self.assertEqual(observed[0].returncode, 0, observed[0].stderr.decode())
        self.assertEqual(observed[0].stdout, b"CAPTURED_ORIGINAL True\n")

    def test_replay_rejects_same_bytes_inode_replacement_at_terminal_check(self):
        area, path, raw, owner = self.replay_fixture()
        def process(parent, label, argv, limit):
            replacement = area / "same-source"
            replacement.write_bytes(raw)
            replacement.replace(path)
            result = subprocess.run(argv, capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 0)
            return {"returncode": 0}
        with mock.patch.object(catalog, "admit_compiler"), self.assertRaisesRegex(ValueError, "retained source changed"):
            catalog.replay_current_catalog(owner, area / "output", process)

    def wire_fixture(self):
        area = self.temporary()
        raw = (ROOT / controls.WIRE_ARCHIVE).read_bytes()
        path = area / controls.WIRE_ARCHIVE
        path.parent.mkdir(parents=True)
        path.write_bytes(raw)
        capture = replay.Capture()
        capture.take(path)
        return types.SimpleNamespace(recheck=capture.recheck, captured={controls.WIRE_ARCHIVE: raw},
                                     compiler=types.SimpleNamespace(runtime=area)), path

    def test_actual_zip_crc_complete_wire_and_provenance_are_read(self):
        admission, path = self.wire_fixture()
        self.assertEqual(pin(path.read_bytes()), controls.WIRE_ARCHIVE_PIN)
        with zipfile.ZipFile(path) as archive:
            self.assertIsNone(archive.testzip())
            source = json.loads(archive.read("SOURCE.json"))
            self.assertEqual(set(archive.namelist()), {"ordinary.typed.json", "modern.typed.json", "SOURCE.json"})
            for label in ("ordinary", "modern"):
                raw = controls.actual_flags1_wire(admission, label)
                self.assertEqual(raw, archive.read(label + ".typed.json"))
                self.assertEqual(pin(raw), source["actual"][label]["wire"])

    def test_actual_wire_wrong_shape_changed_archive_and_late_swap_refuse(self):
        admission, path = self.wire_fixture()
        with self.assertRaises(ValueError):
            controls.actual_flags1_wire(admission, "unknown")
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaises(ValueError):
            controls.actual_flags1_wire(admission, "ordinary")
        admission, path = self.wire_fixture()
        original = admission.recheck
        count = 0
        def late():
            nonlocal count
            count += 1
            if count == 2:
                temp = path.with_name("same-bytes.zip")
                temp.write_bytes(path.read_bytes())
                temp.replace(path)
            original()
        admission.recheck = late
        with self.assertRaises(ValueError):
            controls.actual_flags1_wire(admission, "modern")
        self.assertEqual(count, 2)

    def metadata_fixture(self):
        area = self.temporary()
        names = ["Cargo.toml", "Cargo.lock", "build.rs", "src/mcp/server.rs", "src/mcp/hia_contract.rs", "src/mcp/hia_tool_catalog.json"]
        names.extend(f"src/fixture_{number}.rs" for number in range(591))
        files = {}
        for name in names:
            path = area / name
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = ("synthetic source " + name + "\n").encode()
            path.write_bytes(raw)
            path.chmod(0o644)
            files[name] = pin(raw)
        def git(*args):
            return subprocess.run(["git", "-C", str(area), *args], capture_output=True, check=True, timeout=10)
        git("init", "-q")
        git("add", "--all")
        git("-c", "user.name=HIA Source Control", "-c", "user.email=hia-source-control@users.noreply.github.com", "commit", "-qm", "Synthetic complete metadata source fixture")
        value = {"target_commit": replay.TARGET["commit"], "target_tree": replay.TARGET["tree"],
                 "original_functions_unchanged": True, "originals": files}
        return area, value

    def metadata_check(self, area, value, capture=None):
        raw = replay.encode(value)
        with mock.patch.object(replay, "METADATA_PIN", pin(raw)):
            return replay.metadata_inputs(area, raw, capture or replay.Capture())

    def test_actual_metadata_inventory_is_complete_and_not_names_only(self):
        raw = (ROOT / catalog.METADATA).read_bytes()
        self.assertEqual(pin(raw), replay.METADATA_PIN)
        value = replay.parse(raw)
        self.assertEqual(len(value["originals"]), 597)
        self.assertEqual(sum(row["bytes"] for row in value["originals"].values()), 12535036)
        self.assertEqual({key: value["target_" + key] for key in ("commit", "tree")}, replay.TARGET)

    def test_metadata_checks_all_git_bytes_and_modes_and_holds_identity(self):
        area, value = self.metadata_fixture()
        capture = replay.Capture()
        result = self.metadata_check(area, value, capture)
        self.assertEqual(result["files"], 597)
        self.assertEqual(len(capture.files), 597)
        path = area / "src/fixture_590.rs"
        replacement = path.with_name("replacement")
        replacement.write_bytes(path.read_bytes())
        replacement.replace(path)
        with self.assertRaises(ValueError):
            capture.recheck()

    def test_metadata_missing_mandatory_path_and_traversal_refuse(self):
        area, value = self.metadata_fixture()
        for operation in ("mandatory", "traversal"):
            mutated = copy.deepcopy(value)
            selected = mutated["originals"].pop("Cargo.lock" if operation == "mandatory" else "src/fixture_590.rs")
            mutated["originals"]["src/absent.rs" if operation == "mandatory" else "../outside.rs"] = selected
            with self.assertRaises(ValueError):
                self.metadata_check(area, mutated)

    def test_metadata_last_source_byte_and_mode_mutation_refuse(self):
        area, value = self.metadata_fixture()
        path = area / "src/fixture_590.rs"
        original = path.read_bytes()
        path.write_bytes(original[:-1] + b"!")
        with self.assertRaises(ValueError):
            self.metadata_check(area, value)
        path.write_bytes(original)
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "Git bytes or mode"):
            self.metadata_check(area, value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--support", type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o022)
    global ROOT, SUPPORT, catalog, controls, replay
    ROOT = args.source.resolve(strict=True)
    SUPPORT = (args.support or ROOT).resolve(strict=True)
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(ROOT / "scripts"), str(SUPPORT / "scripts"), str(SUPPORT / "tests")]
    import public_current_full_catalog137_g3 as catalog
    import public_current_full_catalog137_controls_g3 as controls
    replay = load_raw("_current137_replay_source_controls", ROOT / catalog.REPLAY, (ROOT / catalog.REPLAY).read_bytes())
    inherited, derived_pin = fixture_module(ROOT, SUPPORT)
    suite = unittest.TestSuite((unittest.defaultTestLoader.loadTestsFromModule(inherited),
                               unittest.defaultTestLoader.loadTestsFromTestCase(Current137SourceControls)))
    expected = suite.countTestCases()
    assert expected == 42
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    complete = (result.testsRun == expected and result.wasSuccessful() and
                not (result.errors or result.failures or result.skipped or result.expectedFailures or result.unexpectedSuccesses))
    report = {"schema": "hepta.runtime.current137-catalog-build-source-controls.v1", "status": "PASS" if complete else "FAIL",
        "expected": expected, "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses),
        "original_custody_test_count": 28, "additional_current137_source_test_count": 14,
        "original_controls_source": ORIGINAL_TEST_PIN, "derived_controls_source": derived_pin,
        "complete_original_controls_inverse_exact": True, "fixture_edits": FIXTURE_EDITS,
        "source_inputs": {name: pin((ROOT / name).read_bytes()) for name in sorted(catalog.CURRENT_INPUTS)},
        "native_compiler_calls": 0, "native_target_calls": 0, "rust_processes": 0,
        "synthetic_producer_fixtures": True, "actual_captured_python_child_and_rx_mapping": True,
        "current137_native_qualified": False, "whole_runtime_replaced": False}
    args.report.write_bytes(replay.encode(report))
    print(json.dumps(report, sort_keys=True), flush=True)
    raise SystemExit(0 if complete else 1)


if __name__ == "__main__":
    main()
