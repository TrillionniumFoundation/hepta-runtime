# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the six current137 catalog controls and one retired-profile refusal.

The historical files remain unchanged; explicit domain changes have whole-source inverses. The complete
loader and test files are derived by enumerated, exactly reversible boundary
changes. These controls do not replace the separate original legacy comparison.
"""
from __future__ import annotations
import ast
import gzip
import io
import json
import os
from pathlib import Path
import sys
import time
import types
import unittest
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
if "_captured_catalog" in globals():
    catalog = _captured_catalog
else:
    import public_current_full_catalog137_g3 as catalog

SELF = "scripts/public_current_full_catalog137_controls_g3.py"
LOADER = "tests/hia_native/full_catalog_loader.py"
TESTS = "tests/hia_native/test_full_catalog_capability.py"
PINS = {
    LOADER: {"bytes": 4763, "sha256": "0955bea8ed1426f39778cf0cdef5b75106639f74da4f2dfa451f93aef6464725"},
    TESTS: {"bytes": 15319, "sha256": "c5611c2eaacab1c1bfba067f21793606f9c604cc4b7476e2ca13a03a1f57e047"}}
LOADER_IMPORT = '''from hia_native_loader import (NativeModule,_read,F_ADD_SEALS,F_GET_SEALS,
    F_SEAL_SEAL,F_SEAL_SHRINK,F_SEAL_GROW,F_SEAL_WRITE)
'''
LOADER_EXPORTS = ("NativeModule", "_read", "F_ADD_SEALS", "F_GET_SEALS",
                  "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")
LOADER_CHANGES = (
    (LOADER_IMPORT, "# The admitted current loader is explicitly supplied.\n"),
    ('        report=root/"BUILD.json";raw=_read(report,4<<20)\n',
     '        _admit_current_build(root,build_sha256)\n        report=root/"BUILD.json";raw=_read(report,4<<20)\n'),
    ('"hepta.runtime.full-catalog-capability-build.v1"', '"hepta.runtime.current137-catalog-capability-build.v1"'),
    ('        finally:\n            os.close(descriptor)\n',
     '        finally:\n            os.close(descriptor)\n'
     '        try:\n            _admit_current_build(root,build_sha256)\n'
     '        except BaseException:\n            self.close()\n            raise\n'))
TEST_CHANGES = (
    ('from hia_native_loader import NativeModule\nfrom full_catalog_loader import CatalogCapability\n',
     '# The current member and composite loaders are explicitly supplied.\n'),)
CURRENT_TEST_CHANGES = (("def query(flags,modern,profile=136):", "def query(flags,modern,profile=137):"), ("        cls.raw_input=(cls.policy/\"catalog-input.json\").read_bytes()\n", "        cls.raw_input=(ROOT/\"native/public_current_catalog137_declarations_v1.json\").read_bytes()\n"), ("        assert cls.assertions[\"raw_declarations\"]==136\n", "        assert cls.assertions[\"raw_declarations\"]==137\n"), ("    def test_01_complete_136_input_all_18_policy_shapes_and_actual_flags1_wires(self):\n", "    def test_01_complete_137_input_all_18_policy_shapes_and_actual_flags1_wires(self):\n"), ("\"input_tools\":136", "\"input_tools\":137"), ("(ROOT/f\"authoring/public_extract/catalog_assets/actual/{label}.typed.json\").read_bytes()", "_actual_flags1_wire(label)"), ("        good=query(1,0,11)\n", "        good=query(1,0,12)\n"), ("((0,2,11),(1,2,11),(2,0,11),(16,0,136),\n            (2,0,136),(4,1,136),(14,0,136),(0,0,12)", "((0,2,12),(1,2,12),(2,0,12),(16,0,137),\n            (2,0,137),(4,1,137),(14,0,137),(0,0,11)"), ("        expected=self.expected[(1,0)];needed=32+len(expected);wire=query(1,0,11)\n", "        expected=self.expected[(1,0)];needed=32+len(expected);wire=query(1,0,12)\n"), ("self.suffix(query(0,1,11),\"legacy-no-config-modern\")", "self.suffix(query(0,1,12),\"legacy-no-config-modern\")"), ("        module=self.modules[\"owner\"];wire=query(1,0,11)\n", "        module=self.modules[\"owner\"];wire=query(1,0,12)\n"), ("(2,0,64,b\"HCATCR01\"+struct.pack(\"<7Q\",0,64,0,137,1,0,0)),", "(2,0,64,b\"HCATCR01\"+struct.pack(\"<7Q\",0,64,0,138,1,0,0)),"), ("    @classmethod\n    def tearDownClass(cls):\n", "    def test_07_retired_complete_profile_refuses_without_publication(self):\n        wire=query(0,0,136)\n        code,out,w=self.call(self.cap,\"retired-full-profile\",wire,64,128)\n        self.assertEqual(code,0xffffffff)\n        self.assertEqual(out,bytes([FILL])*64)\n        self.assertEqual(w,bytes([WORK_FILL])*128)\n        self.assertions[\"retired_full_profiles\"]=1\n    @classmethod\n    def tearDownClass(cls):\n"))
TEST_CHANGES = TEST_CHANGES + CURRENT_TEST_CHANGES
SOURCE_BYTES = catalog.read(Path(__file__).absolute())


def derive(name, raw):
    catalog.require(name in PINS and catalog.pin(raw) == PINS[name], "complete original catalog control source differs")
    source = raw.decode()
    changes = LOADER_CHANGES if name == LOADER else TEST_CHANGES
    for before, after in changes:
        catalog.require(source.count(before) == 1, "catalog control boundary differs")
        source = source.replace(before, after)
    normalized = source
    if name == TESTS:
        for before, after in reversed(CURRENT_TEST_CHANGES):
            catalog.require(normalized.count(after) == 1, "current137 control version inverse differs")
            normalized = normalized.replace(after, before)
    restored = source
    for before, after in reversed(changes):
        catalog.require(restored.count(after) == 1, "catalog control inverse boundary differs")
        restored = restored.replace(after, before)
    catalog.require(restored.encode() == raw and catalog.nodes(raw, ast.Assert) == catalog.nodes(normalized, ast.Assert),
                    "complete original catalog control inverse or assertion differs")
    if name == TESTS:
        catalog.require(catalog.nodes(raw, ast.FunctionDef) == catalog.nodes(normalized, ast.FunctionDef)
                        and catalog.nodes(raw, ast.Raise) == catalog.nodes(normalized, ast.Raise),
                        "whole original catalog test function or refusal differs")
    else:
        normalized = source.replace('"hepta.runtime.current137-catalog-capability-build.v1"',
                                    '"hepta.runtime.full-catalog-capability-build.v1"')
        catalog.require(catalog.calls(raw, "require") == catalog.calls(normalized, "require"),
                        "original catalog mapping, layout or sealing guard differs")
    return source.encode(), {"original": catalog.pin(raw), "derived": catalog.pin(source.encode()),
        "whole_original_source_inverse_exact": True, "all_original_assert_nodes_preserved_by_version_inverse": True,
        "all_six_original_test_functions_preserved_by_explicit_source_inverse": name == TESTS,
        "all_nonidentity_loader_guards_exact": name == LOADER}


def loaders(admission):
    catalog.require(type(admission) is catalog.CatalogAdmission, "actual catalog construction admission required")
    compiler = admission.compiler
    catalog.admit_compiler(compiler, compiler.runtime, compiler.hepta)
    catalog.require(Path(__file__).absolute() == compiler.runtime / SELF
                    and catalog.read(compiler.runtime / SELF) == SOURCE_BYTES
                    and catalog.pin(SOURCE_BYTES) == compiler.binding["sources"].get(SELF),
                    "catalog control adapter is not in the complete bound Runtime")
    raw = catalog.read(compiler.runtime / LOADER)
    catalog.require(raw == admission.captured[LOADER], "catalog complete loader changed after construction")
    derived, proof = derive(LOADER, raw)

    def admit_build(root, expected):
        record = admission.recheck()
        catalog.require(root == admission.output and record["build_manifest"]["sha256"] == expected,
                        "catalog loader is not the actually admitted complete build")

    module = types.ModuleType("_captured_current_composite_catalog_loader")
    module.__file__ = str(compiler.runtime / LOADER)
    module.__dict__.update({name: getattr(compiler._loader, name) for name in LOADER_EXPORTS})
    module._admit_current_build = admit_build
    exec(compile(derived, module.__file__, "exec", dont_inherit=True), module.__dict__)

    def member(manifest, *, manifest_sha256):
        return catalog.open_current(compiler, manifest, manifest_sha256=manifest_sha256)

    admission.recheck()
    return module.CatalogCapability, member, proof


def validate_raw(output, document):
    """Reopen every complete original input, output and workspace buffer."""
    output = Path(output).resolve(strict=True)
    details = document["details"]
    catalog.require(details["raw_declarations"] == 137 and details["old_comparisons"] == 187
                    and details["malformed_queries"] == 19 and details["capacity_controls"] == 12
                    and details["owner_controls"] == 12 and len(details["rows"]) == 18
                    and {(row["flags"], row["modern"]) for row in details["rows"]}
                        == {(flags, modern) for flags in (0, *range(1, 16, 2)) for modern in (0, 1)}
                    and details["retired_full_profiles"] == 1
                    and len(details["calls"]) == 493, "whole original catalog native case domain differs")
    names = {"result.json"}
    uncompressed = 0
    for number, row in enumerate(details["calls"]):
        catalog.require(row["number"] == number and type(row["code"]) is int and 0 <= row["code"] < 1 << 64
                        and type(row["label"]) is str and row["label"]
                        and Path(row["label"]).name == row["label"]
                        and set(row["buffers"]) == {"input", "output", "workspace"},
                        "complete catalog call identity or three-buffer domain differs")
        for kind, value in row["buffers"].items():
            expected_name = f"{number:03d}-{row['label']}.{kind}.gz"
            catalog.require(value["path"] == expected_name and expected_name not in names
                            and type(value["bytes"]) is int and 0 <= value["bytes"] <= (128 << 20)
                            and type(value["compressed"]["bytes"]) is int
                            and 0 < value["compressed"]["bytes"] <= (128 << 20),
                            "catalog raw buffer path or bounded extent differs")
            path = output / expected_name
            catalog.require(path.stat().st_size == value["compressed"]["bytes"], "catalog compressed buffer extent differs")
            encoded = catalog.read(path)
            catalog.require(catalog.pin(encoded) == value["compressed"], "catalog compressed buffer identity differs")
            with gzip.GzipFile(fileobj=io.BytesIO(encoded), mode="rb") as stream:
                raw = stream.read(value["bytes"] + 1)
            catalog.require(catalog.pin(raw) == {key: value[key] for key in ("bytes", "sha256")},
                            "catalog complete uncompressed buffer differs")
            names.add(expected_name)
            uncompressed += len(raw)
    actual = {path.relative_to(output).as_posix() for path in output.rglob("*") if path.is_file()}
    catalog.require(actual == names, "complete catalog raw evidence file domain differs")
    return {"calls": 493, "buffers": 1479, "original_calls": 492,
            "retired_full_profile_calls": 1, "raw_bytes": uncompressed,
            "complete_inputs_outputs_workspaces_read_again": True, "new_native_calls": 0}



WIRE_ARCHIVE = "authoring/current_catalog137_composition_v1/actual/Actual_Current137_Flags1_Wires.zip"
WIRE_ARCHIVE_PIN = {"bytes": 193622, "sha256": "72ae0ddee6a8ceeb54f1346f6c3b57818d6bc332b26dd01386b14846c118a285"}


def actual_flags1_wire(admission, label):
    import zipfile
    catalog.require(label in ("ordinary", "modern"), "one explicit actual wire shape required")
    admission.recheck()
    raw = admission.captured[WIRE_ARCHIVE]
    catalog.require(catalog.pin(raw) == WIRE_ARCHIVE_PIN
                    and catalog.read(admission.compiler.runtime / WIRE_ARCHIVE) == raw,
                    "complete original current137 wire archive differs")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        catalog.require(len(archive.infolist()) == 3
                        and set(archive.namelist()) == {"ordinary.typed.json", "modern.typed.json", "SOURCE.json"},
                        "whole original current137 wire domain differs")
        with archive.open("SOURCE.json") as source:
            provenance = source.read(65537)
        catalog.require(len(provenance) <= 65536, "bounded actual wire provenance required")
        value = json.loads(provenance, object_pairs_hook=catalog.current.unique)
        catalog.require(value["schema"] == "hia.current137.original-flags1-wires.v1"
                        and value["target"] == "ffce39e100f3d6d1faae7868f36de835e13ecd9e"
                        and value["new_native_calls"] == value["new_rust_calls"] == 0,
                        "actual current137 observation provenance differs")
        with archive.open(label + ".typed.json") as source:
            wire = source.read((2 << 20) + 1)
        catalog.require(len(wire) <= 2 << 20 and catalog.pin(wire) == value["actual"][label]["wire"],
                        "complete actual current137 Tool response differs")
    admission.recheck()
    return wire


def qualify(admission, output):
    """Run the unchanged original entry point and require all six real tests."""
    catalog.require(type(admission) is catalog.CatalogAdmission, "actual catalog construction admission required")
    compiler = admission.compiler
    admission.recheck()
    output = Path(output).absolute()
    catalog.require(output.parent.resolve(strict=True) == output.parent and not output.exists()
                    and not output.is_relative_to(admission.output)
                    and not output.is_relative_to(compiler.runtime), "fresh separate catalog control output required")
    composite, member, loader_proof = loaders(admission)
    raw = catalog.read(compiler.runtime / TESTS)
    catalog.require(raw == admission.captured[TESTS], "catalog whole original test source changed")
    derived, test_proof = derive(TESTS, raw)
    namespace = {"__name__": "__main__", "__file__": str(compiler.runtime / TESTS),
                 "NativeModule": member, "CatalogCapability": composite,
                 "_actual_flags1_wire": lambda label: actual_flags1_wire(admission, label)}
    environment = {key: os.environ.get(key) for key in ("HIA_FULL_CATALOG_BUILD", "HIA_FULL_CATALOG_EVIDENCE")}
    os.environ.update(HIA_FULL_CATALOG_BUILD=str(admission.output), HIA_FULL_CATALOG_EVIDENCE=str(output))
    exit_code = None
    try:
        try:
            exec(compile(derived, namespace["__file__"], "exec", dont_inherit=True), namespace)
        except SystemExit as exc:
            exit_code = exc.code
    finally:
        for key, value in environment.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    result = namespace.get("result")
    catalog.require(exit_code == 0 and isinstance(result, unittest.TestResult)
                    and result.testsRun == 7 and result.wasSuccessful()
                    and not (result.errors or result.failures or result.skipped
                             or result.expectedFailures or result.unexpectedSuccesses),
                    "all six original catalog native controls must pass without skipped or expected failures")
    tree = compiler._core.admission.EvidenceTree(output, compiler._core.context.selection)
    original_result = catalog.read(output / "result.json")
    document = json.loads(original_result, object_pairs_hook=catalog.current.unique)
    catalog.require(document == namespace["record"] and document["status"] == "PASS"
                    and document["tests_run"] == 7 and document["failures"] == document["errors"] == document["skipped"] == 0
                    and document["source_before"] == document["source_after"]
                    and document["artifact_before"] == document["artifact_after"]
                    and document["build"] == catalog.pin(admission.build_raw),
                    "complete original catalog behavior result differs")
    raw_summary = validate_raw(output, document)
    tree.recheck()
    admission.recheck()
    return {"schema": "hepta.runtime.current137-full-catalog-controls.v1",
        "status": "SIX_ORIGINAL_AND_ONE_CURRENT137_CATALOG_CONTROLS_PASS", "tests_run": 7,
        "original_test_count": 6, "new_retired_full_profile_tests": 1,
        "loader_relation": loader_proof, "test_relation": test_proof,
        "original_result": {"path": str(output / "result.json"), **catalog.pin(original_result)},
        "raw_readback": raw_summary, "raw_behavior_directory_retained": True,
        "current137_composite_metadata_behavior_qualified": True,
        "all_137_tool_bodies_qualified": False, "separate_legacy_differential_qualified": False,
        "public_dispatch_qualified": False}, tree
