# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Strict source gate; all native producer observations in its fixtures are synthetic."""
import json
from pathlib import Path
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
HIA = HERE.parents[1]
REPOSITORY = HIA.parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(HIA / "scripts"), str(HIA / "tests")]
import public_current_full_catalog_g3 as catalog
import public_current_full_catalog_controls_g3 as controls
import public_full_catalog_build as original

MODULES = {"test_hia_current_paired_audit": 30, "test_hia_current_public_g3": 15,
           "test_hia_current_build_custody": 12, "test_hia_current_pack_custody": 6,
           "test_hia_current_public_g3_entry": 12, "test_hia_current_public_build_entry": 26,
           "test_hia_current_full_catalog_g3": 28}


def inverses():
    relations = {catalog.ORIGINAL: catalog.derive((HIA / catalog.ORIGINAL).read_bytes())[1]}
    relations.update({name: controls.derive(name, (HIA / name).read_bytes())[1]
                      for name in (controls.LOADER, controls.TESTS)})
    return {"schema": "hepta.runtime.current-catalog-complete-original-inverses.v1",
            "files": relations, "all_original_sources_unchanged": True, "native_calls": 0}


def paths():
    result = {HIA / name for name in {*catalog.CURRENT_INPUTS, *original.source_paths(HIA)}}
    for root in ("scripts", "native", "authoring/public_hia_service_current",
                 "authoring/current_public_compiler", "asm"):
        result.update(path for path in (HIA / root).rglob("*") if path.is_file()
                      and "__pycache__" not in path.parts and path.suffix != ".pyc")
    result.update(HIA / "tests" / (name + ".py") for name in MODULES)
    result.update((Path(__file__).resolve(), HERE / "README.md", HERE / "SOURCE_INVERSE.json"))
    return result


def capture():
    return {path.relative_to(REPOSITORY).as_posix(): catalog.pin(catalog.read(path)) for path in sorted(paths())}


def main():
    catalog.require(sys.flags.optimize == 0, "source-control assertions must execute")
    proof = inverses()
    (HERE / "SOURCE_INVERSE.json").write_bytes(catalog.encode(proof))
    before = capture()
    suites = {name: unittest.defaultTestLoader.loadTestsFromName(name) for name in MODULES}
    counts = {name: suite.countTestCases() for name, suite in suites.items()}
    started = time.monotonic()
    log = HERE / "source-controls.stderr"
    with log.open("w") as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.TestSuite(suites.values()))
    after = capture()
    strict = (result.wasSuccessful() and counts == MODULES and result.testsRun == sum(MODULES.values())
              and not (result.errors or result.failures or result.skipped
                       or result.expectedFailures or result.unexpectedSuccesses)
              and before == after and inverses() == proof)
    report = {"schema": "hepta.runtime.current-catalog-source-controls.v1",
              "status": "PASS" if strict else "FAIL", "modules": counts,
              "tests_run": result.testsRun, "errors": len(result.errors), "failures": len(result.failures),
              "skips": len(result.skipped), "expected_failures": len(result.expectedFailures),
              "unexpected_successes": len(result.unexpectedSuccesses),
              "seconds": time.monotonic() - started, "source_inputs": before,
              "source_inputs_terminal_reread": before == after,
              "complete_original_source_inverses": proof,
              "actual_rx_mapping_and_cleanup_exercised": True,
              "native_compiler_calls": 0, "native_target_entries": 0,
              "native_catalog_behavior_qualified": False, "new_137_tool_catalog_qualified": False,
              "public_dispatch_qualified": False, "log": catalog.pin(catalog.read(log))}
    (HERE / "SOURCE_CONTROLS.json").write_bytes(catalog.encode(report))
    print(json.dumps({key: report[key] for key in ("status", "tests_run", "errors", "failures", "skips", "seconds")}))
    return 0 if strict else 1


if __name__ == "__main__":
    raise SystemExit(main())
