"""Run every retained preparation method in its explicit complete source domain.

Only the original six-control workflow-budget method needs the original 20094
launcher. The other historical relation controls use the current launcher with
their complete retained inputs. All process and snapshot methods run against
the physical current launcher. No historical result qualifies current code.
"""
from __future__ import annotations
import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SELF = ".github/scripts/hia_native_prepare_controls.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
TEST = ".github/scripts/test_hia_native_prepare.py"
CURRENT_TEST = ".github/scripts/test_hia_native_prepare_current_source.py"
REFERENCE = ".github/scripts/hia_native_prepare_controls_reference.json"
REFERENCE_PIN = {'bytes': 1076356, 'sha256': '8f80d1157e7b9238504a14ce6f9031720d0cb2c5f66d54affb19b5791e6ecf93', 'git_blob': '5d21cabbe8f7ec8a4a2b7cecbb3993a222cd422b', 'mode': 420}
LAUNCHER_PIN = {'bytes': 51732, 'sha256': '94ba9c4eb54398897f7938235f02a59cf6fe6c52e12288a7840ab64b0d928eb4', 'git_blob': '4e63e66c19c98003861378ee6b84e20d6bb885a3', 'mode': 420}
TEST_PIN = {'bytes': 32013, 'sha256': 'c716e7ee56be1a64828fcbbdeaa1bee11e1dcb76b292403cb527adfcf78293d8', 'git_blob': '880619bd50576fa1dbee440264385279b3d5de03', 'mode': 420}
SIX_CONTROL_METHOD = "HistoricalInputControls.test_complete_inverse_keeps_qualification_budgets_and_all_six_controls"


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    value = path.lstat()
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read(root, name):
    path = root / name
    require(not Path(name).is_absolute() and ".." not in Path(name).parts
            and path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
            "ordinary complete source input required")
    before = identity(path)
    raw = path.read_bytes()
    require(identity(path) == before, "source input changed during read")
    return raw, {**pin(raw), "mode": stat.S_IMODE(path.lstat().st_mode)}


def capture(root, names):
    files, directories = {}, {root}
    for name in sorted(names):
        raw, value = read(root, name)
        files[name] = {**value, "identity": identity(root / name)}
        parent = (root / name).parent
        while parent != root:
            require(parent.is_relative_to(root), "source parent escaped root")
            directories.add(parent)
            parent = parent.parent
    for path in directories:
        require(path.resolve(strict=True) == path and path.is_dir() and not path.is_symlink(),
                "source parent redirected")
    return {"files": files, "directories": {str(p): identity(p) for p in sorted(directories)}}


def methods(raw):
    text = raw.decode("utf-8")
    result = {}
    for cls in ast.parse(text).body:
        if isinstance(cls, ast.ClassDef):
            for node in cls.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                    name = cls.name + "." + node.name
                    require(name not in result, "duplicate test method")
                    result[name] = ast.get_source_segment(text, node).encode()
    return result


def load(root, name, label, expected=None):
    raw, value = read(root, name)
    if expected is not None:
        require(value == expected, "executing complete source input differs")
    spec = importlib.util.spec_from_file_location(label, root / name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[label] = module
    exec(compile(raw, str(root / name), "exec"), module.__dict__)
    return module


def materialize(root, files):
    root.mkdir(mode=0o700)
    for name, value in files.items():
        raw = base64.b64decode(value["base64"], validate=True)
        require(set(value) == {"base64", "bytes", "sha256", "git_blob", "mode"}
                and pin(raw) == {k: value[k] for k in ("bytes", "sha256", "git_blob")}
                and value["mode"] == 0o644, "complete retained source input differs")
        require(not Path(name).is_absolute() and ".." not in Path(name).parts, "retained path escaped source")
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(value["mode"])


def run_methods(root, selectors, label, verbosity, expected_test=None):
    module = load(root, TEST, label, expected_test)
    suite = unittest.defaultTestLoader.loadTestsFromNames(selectors, module)
    require(suite.countTestCases() == len(selectors), "original method selector inventory differs")
    result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
    require(result.testsRun == len(selectors), "not every original method executed")
    return {"domain": label, "root": str(root), "methods": selectors,
            "tests_run": result.testsRun, "pass": result.wasSuccessful(),
            "failures": len(result.failures), "errors": len(result.errors),
            "skipped": len(result.skipped)}


def main():
    require(sys.flags.isolated == 1 and not sys.flags.optimize and sys.dont_write_bytecode,
            "preparation controls require -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    reference_raw, reference_pin = read(ROOT, REFERENCE)
    require(reference_pin == REFERENCE_PIN, "complete retained controls reference changed")
    reference = json.loads(reference_raw)
    require(set(reference) == {"schema", "source_commit", "source_tree", "files", "scope"}
            and reference["schema"] == "hepta.runtime.preparation-original-controls-source.v1"
            and reference["source_commit"] == "20094a9de83904d7eed7e00ab7661f0885020c91"
            and reference["scope"] == {"historical_test_inputs_only": True,
                "current_workflow_qualified": False, "production_activated": False},
            "retained controls source scope differs")
    current_test, test_pin = read(ROOT, TEST)
    launcher, launcher_pin = read(ROOT, PREPARE)
    require(test_pin == TEST_PIN and launcher_pin == LAUNCHER_PIN,
            "complete current launcher or retained method source differs")
    original_methods = methods(current_test)
    require(len(original_methods) == 28, "complete original preparation method inventory differs")
    retained_test = base64.b64decode(reference["files"][TEST]["base64"], validate=True)
    retained_methods = methods(retained_test)
    require(len(retained_methods) == 28 and all(original_methods.get(n) == raw
            for n, raw in retained_methods.items()), "retained original method bodies changed")
    historical = sorted(n for n in original_methods if n.startswith(
        ("HistoricalInputControls.", "HelperProductInputControls.")) and n != SIX_CONTROL_METHOD)
    physical = sorted(n for n in original_methods if n.startswith(
        ("CurrentProcessControls.", "CompleteSnapshotControls.")))
    selection = [SIX_CONTROL_METHOD, *historical, *physical]
    require(len(historical) == 14 and len(physical) == 13
            and len(selection) == len(set(selection)) == 28
            and set(selection) == set(original_methods), "original source-domain partition differs")
    current_prepare = load(ROOT, PREPARE, "hia_controls_current_prepare", LAUNCHER_PIN)
    admitted = current_prepare._union_source_inputs(ROOT)
    require(admitted is not None, "physical current source tuple is not admitted")
    names = set(admitted[1]["files"]) | set(admitted[1]["retained_authorities"])
    names.update((SELF, PREPARE, TEST, CURRENT_TEST, REFERENCE, current_prepare.UNION_MAP))
    before = capture(ROOT, names)
    results = []
    with tempfile.TemporaryDirectory(prefix="hia-prepare-original-domains-") as temp:
        base = Path(temp)
        retained, current_inputs = base / "original-20094", base / "current-reader-original-inputs"
        materialize(retained, reference["files"])
        materialize(current_inputs, reference["files"])
        for name, raw in ((PREPARE, launcher), (TEST, current_test)):
            (current_inputs / name).write_bytes(raw)
            (current_inputs / name).chmod(0o644)
        retained_before = capture(retained, reference["files"])
        current_before = capture(current_inputs, reference["files"])
        results.append(run_methods(retained, [SIX_CONTROL_METHOD], "retained_20094_controls",
                                   2 if args.verbose else 1))
        results.append(run_methods(current_inputs, historical, "current_reader_retained_inputs",
                                   2 if args.verbose else 1, TEST_PIN))
        results.append(run_methods(ROOT, physical, "physical_current_controls",
                                   2 if args.verbose else 1, TEST_PIN))
        require(capture(retained, reference["files"]) == retained_before
                and capture(current_inputs, reference["files"]) == current_before,
                "explicit original source view changed during controls")
    current_module = load(ROOT, CURRENT_TEST, "current_union_source_controls")
    suite = unittest.defaultTestLoader.loadTestsFromModule(current_module)
    count = suite.countTestCases()
    require(count > 0, "current source controls are absent")
    result = unittest.TextTestRunner(verbosity=2 if args.verbose else 1).run(suite)
    current_result = {"tests_run": result.testsRun, "expected": count, "pass": result.wasSuccessful(),
                      "failures": len(result.failures), "errors": len(result.errors),
                      "skipped": len(result.skipped)}
    require(capture(ROOT, names) == before and current_prepare._union_source_inputs(ROOT) == admitted,
            "complete current source or parent changed during controls")
    passed = all(row["pass"] and row["skipped"] == 0 for row in results)
    passed = passed and current_result["pass"] and result.testsRun == count and not result.skipped
    report = {"schema": "hepta.runtime.preparation-explicit-controls.v1",
              "status": "PASS" if passed else "FAIL", "original_methods": 28,
              "original_domains": results, "current_source_controls": current_result,
              "original_method_body_sha256": {n: hashlib.sha256(raw).hexdigest()
                                               for n, raw in original_methods.items()},
              "complete_current_source_terminal_equal": True,
              "current_source": before, "retained_reference": reference_pin,
              "current_workflow_qualified": False, "native_or_rust_executed": False,
              "historical_pass_relabelled": False, "production_activated": False}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    print(json.dumps({k: v for k, v in report.items() if k != "current_source"}, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
