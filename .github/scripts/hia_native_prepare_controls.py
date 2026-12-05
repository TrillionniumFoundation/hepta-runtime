"""Execute every original preparation method once in its complete declared domain.

The original 28 methods, the legacy five Fusion and seven catalog methods, the
six scoped-proof methods, five joint methods and fourteen complete-Fusion
methods retain their full bodies and complete fixed reader/input domains.
The physical current reader separately executes its process/snapshot methods
and the complete-current-source custody controls. Historical PASS is not
current product or workflow qualification.
"""
from __future__ import annotations
import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
SELF = ".github/scripts/hia_native_prepare_controls.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
TEST = ".github/scripts/test_hia_native_prepare.py"
CURRENT_TEST = ".github/scripts/test_hia_native_prepare_current_source.py"
COMPLETE_TEST = ".github/scripts/test_hia_native_prepare_complete_source.py"
REFERENCE = ".github/scripts/hia_native_prepare_controls_reference.json"
DOMAINS = ".github/scripts/hia_native_prepare_retained_domains.json"
REFERENCE_PIN = {'bytes': 1076356, 'sha256': '8f80d1157e7b9238504a14ce6f9031720d0cb2c5f66d54affb19b5791e6ecf93', 'git_blob': '5d21cabbe8f7ec8a4a2b7cecbb3993a222cd422b', 'mode': 420}
DOMAINS_PIN = {'bytes': 1437836, 'sha256': '147927de5ea0bc9c568807fe5aaa61fa2a446c91c8ed7eba6ab0b92a988f7faf', 'git_blob': 'b244502642a3009c2c04e1b39d2e6e710f214627', 'mode': 420}
LAUNCHER_PIN = {'bytes': 86575, 'sha256': '75f82df820cc67cb8ac1fdef155efce770b2f4223b9a908b6a1bda283ee8d7af', 'git_blob': '89a125de78c52b34c66ca06532850ddda9d6fa06', 'mode': 420}
TEST_PIN = {'bytes': 186032, 'sha256': 'c8f9a24837e1ceab369b6368c41a012789114625d9dd8e8dd9e5e07993d4cf03', 'git_blob': '31bd0924984f22ef1d73c2c20c9115e743439d01', 'mode': 420}
COMPLETE_TEST_PIN = {'bytes': 19652, 'sha256': '145684be29a4c34d1957e69c0fd204773ebd5787308138583a95e2f83c8d559b', 'git_blob': '3ac848a9c07b1e879b4e27744d1045afb0bf7883', 'mode': 420}
SIX_CONTROL_METHOD = "HistoricalInputControls.test_complete_inverse_keeps_qualification_budgets_and_all_six_controls"
FIXED_READERS = {
    "previous96269": "96269b288b92f6c65d308566a1053deca258f8d7",
    "scoped_a724": "a724275e27d31aabd6a61ef6e4225364480d50b2",
    "joint_a10": "a10fd11a73b362a95f1efacb2a612fcb6db352d7",
    "complete_fusion_4cc": "4cc22e28509b27c368fa49bc4a3f03b12d15fcc6",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def stat_identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def identity(path):
    return stat_identity(path.lstat())


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read(root, name):
    parts = PurePosixPath(name).parts
    require(name and not PurePosixPath(name).is_absolute() and
            all(p not in {"", ".", ".."} for p in name.split("/")) and "\\" not in name,
            "ordinary retained source path required")
    directories = {}
    path = root
    try:
        for part in (None, *parts[:-1]):
            if part is not None:
                path = path / part
            before = identity(path)
            require(path.resolve(strict=True) == path and stat.S_ISDIR(before[2]),
                    "retained source parent is redirected")
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
            fd = os.open(path if part is None else part, flags,
                         **({} if part is None else {"dir_fd": directories[path.parent][0]}))
            directories[path] = (fd, before)
            require(stat_identity(os.fstat(fd)) == before and identity(path) == before,
                    "retained source opened parent identity differs")
        target = root / name
        before = identity(target)
        require(stat.S_ISREG(before[2]) and before[3] == 1 and 0 <= before[6] <= 16 * 1024 * 1024,
                "ordinary bounded single-link retained input required")
        fd = os.open(parts[-1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directories[target.parent][0])
        with os.fdopen(fd, "rb") as stream:
            require(stat_identity(os.fstat(stream.fileno())) == before,
                    "retained source opened file identity differs")
            raw = stream.read(16 * 1024 * 1024 + 1)
            require(len(raw) == before[6] and stat_identity(os.fstat(stream.fileno())) == before
                    and identity(target) == before, "retained source changed during complete read")
        for parent, (descriptor, value) in directories.items():
            require(stat_identity(os.fstat(descriptor)) == value and identity(parent) == value,
                    "retained source parent changed during read")
        return raw, {**pin(raw), "mode": stat.S_IMODE(before[2])}, before
    finally:
        for descriptor, _ in directories.values():
            os.close(descriptor)


def capture(root, names):
    parents = {root}
    for name in names:
        path = (root / name).parent
        while path != root:
            require(path.is_relative_to(root), "captured source escaped root")
            parents.add(path)
            path = path.parent
    before = {str(p): identity(p) for p in sorted(parents)}
    records = {}
    for name in sorted(names):
        raw, value, actual = read(root, name)
        records[name] = {**value, "identity": actual}
    require(before == {str(p): identity(p) for p in sorted(parents)},
            "captured source parent changed")
    return {"files": records, "directories": before}


def methods(raw):
    text = raw.decode("utf-8")
    result, classes = {}, set()
    for cls in ast.parse(text).body:
        if isinstance(cls, ast.ClassDef):
            require(cls.name not in classes, "duplicate test class would shadow original methods")
            classes.add(cls.name)
            for node in cls.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
                    name = cls.name + "." + node.name
                    require(name not in result, "duplicate original test method")
                    result[name] = ast.get_source_segment(text, node).encode()
    return result


def load(root, name, label, expected=None):
    raw, value, _ = read(root, name)
    if expected is not None:
        require(value == expected, "complete executing control source differs")
    spec = importlib.util.spec_from_file_location(label, root / name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[label] = module
    exec(compile(raw, str(root / name), "exec"), module.__dict__)
    return module


def original_files(reference):
    files = {}
    for name, row in reference["files"].items():
        raw = base64.b64decode(row["base64"], validate=True)
        require(set(row) == {"base64", "bytes", "sha256", "git_blob", "mode"}
                and pin(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")}
                and row["mode"] == 0o644, "complete original 20094 input differs")
        files[name] = (raw, row["mode"])
    return files


def retained_files(bundle):
    require(set(bundle) == {"schema", "views", "payloads", "scope"}
            and bundle["schema"] == "hepta.runtime.preparation-retained-complete-domains.v1"
            and bundle["scope"] == {"historical_test_inputs_only": True,
                "current_workflow_qualified": False, "production_activated": False}
            and set(bundle["views"]) == set(FIXED_READERS), "complete retained domain scope differs")
    used = {row["git_blob"] for view in bundle["views"].values() for row in view["files"].values()}
    require(used == set(bundle["payloads"]), "complete retained payload inventory differs")
    payloads = {}
    total = 0
    for oid, row in bundle["payloads"].items():
        require(set(row) == {"bytes", "sha256", "git_blob", "encoding", "data"}
                and row["encoding"] == "gzip+base64" and row["git_blob"] == oid
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= 16 * 1024 * 1024,
                "retained complete payload shape differs")
        compressed = base64.b64decode(row["data"], validate=True)
        decoder = zlib.decompressobj(31)
        raw = decoder.decompress(compressed, row["bytes"] + 1)
        require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                and pin(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                "retained complete payload bytes differ")
        total += len(raw)
        require(total <= 64 * 1024 * 1024, "retained complete source payload bound exceeded")
        payloads[oid] = raw
    views = {}
    for label, view in bundle["views"].items():
        require(view["reader_source_commit"] == FIXED_READERS[label]
                and view["scope"] == {"fixed_complete_reader_and_test_source": True,
                    "inputs_from_unchanged_fixed_authorities": True, "current_execution_credit": False},
                "retained reader source identity or qualification scope differs")
        files = {}
        for name, row in view["files"].items():
            raw = payloads[row["git_blob"]]
            require(set(row) == {"bytes", "sha256", "git_blob", "mode"}
                    and row["mode"] == 0o644
                    and pin(raw) == {k: row[k] for k in ("bytes", "sha256", "git_blob")},
                    "retained source view file differs")
            files[name] = (raw, row["mode"])
        views[label] = files
    return views


def materialize(root, files):
    root.mkdir(mode=0o700)
    for name, (raw, mode) in files.items():
        require(name and not Path(name).is_absolute() and ".." not in Path(name).parts
                and "\\" not in name, "retained source view path escaped")
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(mode)


def run_methods(root, name, selectors, label, verbosity, expected=None, aliases=None):
    module = load(root, name, label, expected)
    suite = unittest.defaultTestLoader.loadTestsFromNames(selectors, module)
    require(suite.countTestCases() == len(selectors), "retained method selector inventory differs")
    result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
    require(result.testsRun == len(selectors), "not every retained method executed")
    return {"domain": label, "root": str(root), "methods": selectors,
            "current_inventory_aliases": aliases or {n: n for n in selectors},
            "tests_run": result.testsRun, "pass": result.wasSuccessful(),
            "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped)}


def main():
    require(sys.flags.isolated == 1 and not sys.flags.optimize and sys.dont_write_bytecode,
            "preparation controls require -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    verbosity = 2 if args.verbose else 1
    first = capture(ROOT, {SELF, PREPARE, TEST, CURRENT_TEST, COMPLETE_TEST, REFERENCE, DOMAINS})
    reference_raw, reference_pin, _ = read(ROOT, REFERENCE)
    bundle_raw, bundle_pin, _ = read(ROOT, DOMAINS)
    launcher, launcher_pin, _ = read(ROOT, PREPARE)
    current_test, test_pin, _ = read(ROOT, TEST)
    complete_test, complete_pin, _ = read(ROOT, COMPLETE_TEST)
    require(reference_pin == REFERENCE_PIN and bundle_pin == DOMAINS_PIN
            and launcher_pin == LAUNCHER_PIN and test_pin == TEST_PIN
            and complete_pin == COMPLETE_TEST_PIN, "complete frozen control input differs")
    reference = json.loads(reference_raw)
    require(set(reference) == {"schema", "source_commit", "source_tree", "files", "scope"}
            and reference["schema"] == "hepta.runtime.preparation-original-controls-source.v1"
            and reference["source_commit"] == "20094a9de83904d7eed7e00ab7661f0885020c91"
            and reference["scope"] == {"historical_test_inputs_only": True,
                "current_workflow_qualified": False, "production_activated": False},
            "complete original control reference scope differs")
    bundle = json.loads(bundle_raw)
    views = retained_files(bundle)
    original = original_files(reference)
    original_methods = methods(original[TEST][0])
    current_methods = methods(current_test)
    previous_methods = methods(views["previous96269"][TEST][0])
    require(len(original_methods) == 28 and len(previous_methods) == 40 and len(current_methods) == 65
            and all(current_methods.get(n) == raw for n, raw in original_methods.items())
            and all(current_methods.get(n) == raw for n, raw in previous_methods.items()),
            "complete original preparation method bodies changed")
    physical = sorted(n for n in original_methods if n.startswith(("CurrentProcessControls.", "CompleteSnapshotControls.")))
    legacy = sorted(n for n in previous_methods if n not in physical and n != SIX_CONTROL_METHOD)
    require(len(physical) == 13 and len(legacy) == 26 and SIX_CONTROL_METHOD in original_methods,
            "complete retained 40-method partition differs")
    selection = [SIX_CONTROL_METHOD, *legacy, *physical]
    for label, count in (("scoped_a724", 6), ("joint_a10", 5), ("complete_fusion_4cc", 14)):
        view = bundle["views"][label]
        frozen_methods = methods(views[label][TEST][0])
        require(len(view["selectors"]) == count
                and set(view["current_method_aliases"]) == set(view["selectors"]),
                "complete retained domain selector inventory differs")
        for name, alias in view["current_method_aliases"].items():
            require(frozen_methods[name] == current_methods[alias],
                    "complete retained original method body differs")
            selection.append(alias)
    require(len(selection) == len(set(selection)) == 65 and set(selection) == set(current_methods),
            "complete 65-method partition is not exhaustive and disjoint")
    previous_current = methods(views["previous96269"][CURRENT_TEST][0])
    require(len(previous_current) == 14 and
            methods(read(ROOT, CURRENT_TEST)[0]) == previous_current,
            "retained twelve-input source control methods changed")
    actual_controls = methods(complete_test)
    require(len(actual_controls) == 20, "complete actual-current control inventory differs")
    current_prepare = load(ROOT, PREPARE, "physical_current_prepare_controls", LAUNCHER_PIN)
    admitted = current_prepare._union_source_inputs(ROOT)
    require(admitted is not None and len(admitted[1]["files"]) == 54,
            "physical complete current source is not admitted")
    names = (set(admitted[1]["files"]) | set(admitted[1]["retained_authorities"])
             | {SELF, PREPARE, TEST, CURRENT_TEST, COMPLETE_TEST, REFERENCE, DOMAINS,
                current_prepare.COMPLETE_SOURCE_MAP, current_prepare.COMPLETE_SOURCE_READER,
                current_prepare.UNION_MAP})
    before = capture(ROOT, names)
    require(capture(ROOT, set(first["files"])) == first, "control source changed before execution")
    results = []
    with tempfile.TemporaryDirectory(prefix="hia-prepare-complete-domains-") as temporary:
        base = Path(temporary)
        original_root = base / "original-20094"
        materialize(original_root, original)
        roots = {}
        for label, files in views.items():
            roots[label] = base / label
            materialize(roots[label], files)
        previous = load(roots["previous96269"], PREPARE, "previous_96269_reader",
                        bundle["views"]["previous96269"]["files"][PREPARE])
        legacy_files = dict(original)
        for name in (PREPARE, TEST, previous.FUSION_PRODUCT_MAP, previous.CATALOG,
                     previous.CATALOG_REFERENCE, previous.CATALOG_TESTS, previous.CATALOG_TESTS_REFERENCE):
            legacy_files[name] = views["previous96269"][name]
        legacy_root = base / "legacy-inputs-previous-reader"
        materialize(legacy_root, legacy_files)
        captures = {"original-20094": capture(original_root, original),
                    "legacy96269": capture(legacy_root, legacy_files)}
        captures.update({label: capture(roots[label], files) for label, files in views.items()})
        results.append(run_methods(original_root, TEST, [SIX_CONTROL_METHOD],
                                   "original_six_control_budget", verbosity))
        results.append(run_methods(legacy_root, TEST, legacy,
                                   "retained_legacy_fusion_catalog_methods", verbosity))
        results.append(run_methods(ROOT, TEST, physical, "physical_current_process_snapshot",
                                   verbosity, TEST_PIN))
        for label in ("scoped_a724", "joint_a10", "complete_fusion_4cc"):
            view = bundle["views"][label]
            results.append(run_methods(roots[label], TEST, view["selectors"], label,
                                       verbosity, view["files"][TEST], view["current_method_aliases"]))
        retained_controls = run_methods(roots["previous96269"], CURRENT_TEST,
            sorted(previous_current), "retained_twelve_input_source_controls", verbosity,
            bundle["views"]["previous96269"]["files"][CURRENT_TEST])
        require(capture(original_root, original) == captures["original-20094"]
                and capture(legacy_root, legacy_files) == captures["legacy96269"]
                and all(capture(roots[label], files) == captures[label] for label, files in views.items()),
                "complete retained source domain changed during execution")
    actual_result = run_methods(ROOT, COMPLETE_TEST, sorted(actual_controls),
                                "physical_current_complete_source_controls", verbosity, COMPLETE_TEST_PIN)
    require(capture(ROOT, names) == before and current_prepare._union_source_inputs(ROOT) == admitted,
            "physical complete source or parents changed during controls")
    passed = all(row["pass"] and not row["skipped"] for row in [*results, retained_controls, actual_result])
    report = {
        "schema": "hepta.runtime.preparation-explicit-controls.v2",
        "status": "PASS" if passed else "FAIL",
        "original_methods": 28, "complete_preparation_methods": 65,
        "additional_source_methods": 37, "original_and_additional_domains": results,
        "retained_twelve_source_controls": retained_controls, "current_source_controls": actual_result,
        "complete_method_body_sha256": {n: hashlib.sha256(b).hexdigest() for n, b in current_methods.items()},
        "complete_method_partition": selection,
        "complete_current_source_terminal_equal": True, "current_source": before,
        "retained_reference": reference_pin, "retained_domains": bundle_pin,
        "current_workflow_qualified": False, "native_or_rust_executed": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x") as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write("\n")
    print(json.dumps({k: v for k, v in report.items() if k != "current_source"}, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
