# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Root-owned qualification entry with mandatory pre/post source/plan bindings.
Definitions only. Root supplies the existing authorized Runtime environment;
no service discovery, profile replacement, fake native image, or retry loop.
"""
from __future__ import annotations
from hashlib import sha256
from pathlib import Path
import json
import os
import stat
import sys
import time
import f32_page
import word_patch
import leased_backend
import owner_metadata_v2
import paged_owner
import native_owner_integration
import offline_native_owner_harness
from offline_native_owner_harness import OfflineNativeEnvironment, run_suite
from owner_metadata_v2 import wire

FILES = {
    "root_qualify.py": lambda: __file__,
    "native_owner_integration.py": lambda: native_owner_integration.__file__,
    "offline_native_owner_harness.py": lambda: offline_native_owner_harness.__file__,
    "owner_metadata_v2.py": lambda: owner_metadata_v2.__file__,
    "paged_owner.py": lambda: paged_owner.__file__,
    "leased_backend.py": lambda: leased_backend.__file__,
    "f32_page.py": lambda: f32_page.__file__,
    "word_patch.py": lambda: word_patch.__file__,
}
ROOT_OBSERVED = {
    "transition_core_sha256": "920814750868a3e9d5b05b506f72f0504febe9b82ca8f9be556b2ee662e97b0a",
    "acceptance_core_sha256": "ec217a6ff2856819d8403c66cba03d1d4dee6e2fc69120a108dc914c605ac2e6",
    "installed_catalog_sha256": "61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8",
    "backend_sha256": "929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe",
    "worker_sha256": "7f767953145e722f4cf62cbb4e3617fa2f9b388f3940ad926b5bb9a7309ae642",
}

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def pin(data):
    return {"bytes": len(data), "sha256": sha256(data).hexdigest()}

def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "DUPLICATE_PLAN_KEY")
        result[key] = value
    return result

def read(path):
    p = Path(path)
    require(p.is_absolute(), "ABSOLUTE_FROZEN_PATH_REQUIRED")
    before = p.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 4 << 20,
            "BOUNDED_REGULAR_SOURCE_OR_PLAN_REQUIRED")
    data = p.read_bytes()
    after = p.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(data) == before.st_size
            and all(getattr(before, x) == getattr(after, x) for x in fields),
            "FROZEN_INPUT_CHANGED_DURING_READ")
    return data

def save(path, data):
    with Path(path).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

def qualify(plan_path, plan_sha256, environment: OfflineNativeEnvironment):
    """Only Root calls, after actual H request and callbacks are frozen."""
    if not __debug__ or sys.flags.optimize != 0:
        raise RuntimeError("QUALIFICATION_REQUIRES_OPTIMIZE_ZERO")
    require(type(environment) is OfflineNativeEnvironment, "EXACT_TYPED_NATIVE_ENVIRONMENT")
    original_plan = read(plan_path)
    require(sha256(original_plan).hexdigest() == plan_sha256, "ROOT_PLAN_SHA256")
    plan = json.loads(original_plan, object_pairs_hook=pairs)
    require(set(plan) == {"schema", "execute", "scope", "source_directory", "output_directory",
                         "files", "native_control_binding", "parameter_lease", "parameter_mode",
                         "root_binding", "root_observed", "automatic_retry", "automatic_adoption"},
            "EXACT_ROOT_PLAN_FIELDS")
    require(plan["schema"] == "hepta.wsp.native-owner.actual-plan.v1"
            and plan["execute"] is True and plan["scope"] == "OFFLINE_SYNTHETIC_ONLY"
            and plan["automatic_retry"] is False and plan["automatic_adoption"] is False,
            "EXPLICIT_SINGLE_OFFLINE_EVENT_REQUIRED")
    require(wire(plan["root_observed"]) == wire(ROOT_OBSERVED), "ROOT_OBSERVED_SOURCE_EPOCH_CHANGED")
    require(wire(plan["native_control_binding"]) == wire(environment.native_control.identity)
            and wire(plan["parameter_lease"]) == wire(environment.parameter_lease)
            and plan["parameter_mode"] == environment.parameter_mode
            and wire(plan["root_binding"]) == wire(environment.root_binding),
            "ROOT_NATIVE_ENVIRONMENT_DIFFERS_FROM_FROZEN_PLAN")
    require(set(plan["files"]) == set(FILES), "EXACT_LOADED_SOURCE_INVENTORY")
    source_root = Path(plan["source_directory"])
    require(source_root.is_absolute(), "ABSOLUTE_SOURCE_DIRECTORY")
    sources = {}
    for name, location in FILES.items():
        actual = Path(location()).absolute()
        require(actual == source_root / name, "LOADED_MODULE_FROM_DIFFERENT_FROZEN_DIRECTORY:" + name)
        data = read(actual)
        require(pin(data) == plan["files"][name], "EXACT_LOADED_SOURCE_PIN:" + name)
        sources[name] = data
    output = Path(plan["output_directory"])
    require(output.is_absolute() and not output.exists(), "FRESH_ABSOLUTE_OFFLINE_OUTPUT")
    output.mkdir(mode=0o700, parents=False)
    snapshots = output / "sources"
    snapshots.mkdir(mode=0o700)
    for name, data in sources.items():
        save(snapshots / name, data)
    save(output / "PLAN.original.json", original_plan)
    start = time.monotonic_ns()
    terminal = {"schema": "hepta.wsp.native-owner.qualification-attempt.v1",
                "complete": False, "status": "STARTED", "source_pins": plan["files"],
                "plan": pin(original_plan), "root_observed": ROOT_OBSERVED,
                "root_binding": plan["root_binding"], "production_applied": False,
                "Hepta_quality_gain": None}
    try:
        report = run_suite(output / "suite", environment)
        require(report["complete"] is True and report["cases_completed"] == 9,
                "NINE_FROZEN_OFFLINE_CASES_REQUIRED")
        require(read(plan_path) == original_plan, "PLAN_CHANGED_AFTER_EVENT")
        for name, data in sources.items():
            require(read(source_root / name) == data, "SOURCE_CHANGED_AFTER_EVENT:" + name)
        require(wire(environment.native_control.identity) == wire(plan["native_control_binding"])
                and wire(environment.parameter_lease) == wire(plan["parameter_lease"])
                and wire(environment.root_binding) == wire(plan["root_binding"]),
                "ROOT_NATIVE_BINDING_CHANGED_AFTER_EVENT")
        result_raw = read(output / "suite" / "RESULT.json")
        terminal.update(complete=True, status="COMPLETE_FROZEN_OFFLINE_NATIVE_OWNER_QUALIFICATION",
                        suite_result=pin(result_raw), cases_completed=9,
                        source_and_plan_postchecked=True)
    except BaseException as exc:
        terminal.update(status="FAILED_PARTIAL_NO_INTEGRATION_CLAIM",
                        error={"type": type(exc).__name__, "message": str(exc)})
        raise
    finally:
        terminal["wall_ns"] = time.monotonic_ns() - start
        save(output / "TERMINAL.json",
             json.dumps(terminal, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n")
    return terminal

if __name__ == "__main__":
    raise SystemExit("Root must import qualify() with its frozen actual NativeEnvironment; no implicit factory.")
