# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the original four-outcome ABI controls over complete build artifacts.

Build each artifact through its ordinary support entry first. This command
retains one 150/3 owner and the unchanged 20/3, CPU10, 256 MiB native child.
Its manager input is explicitly synthetic: qualification neither installs nor
invokes a manager and cannot produce an operator installation manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import os
from pathlib import Path
import sys
import time
import traceback
import types

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support

require = support.require
BASE = Path(__file__).resolve().parent
PACKAGE = "hia/authoring/worker_terminal_outcome_v1"
NATIVE_PIN = {"bytes": 23695, "sha256":
    "2ed306ce3c2dcbf0488714f1189bea6e735dbb30cd3999ae6bff793738d560d8"}
ENV = {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
OUTER_ENV = {**ENV, "PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"}
RUNTIME_INPUTS = (
    "hia/authoring/worker_terminal_failure_v1/author.py",
    "hia/authoring/worker_terminal_failure_v1/protocol.py",
    "hia/authoring/worker_terminal_failure_v1/source_profiles.py",
    "hia/native/worker_terminal_failure_policy_v1.hepta",
    "hia/native/worker_terminal_outcome_policy_v1.hepta",
    "hia/authoring/worker_terminal_success_v1/qualification_io.py",
    "hia/authoring/worker_terminal_success_v1/success_policy_cases.py",
    "src/mcp/runtime/hia_worker_terminal_native.py",
    "src/mcp/runtime/hia_native_read_success_protocol.py",
    "src/mcp/runtime/hia_worker_terminal_custody.py",
    "src/mcp/runtime/hia_worker_system_manager_custody.py",
    "src/mcp/runtime/hia_worker_system_manager.py",
    "src/mcp/runtime/jobs.rs",
    "src/mcp/runtime/hia_worker_installed_terminal.projection.json",
    "src/mcp/runtime/hia_worker_installed_terminal_policy.source.sha256",
    "src/mcp/runtime/hia_worker_installed_terminal_policy.image.sha256",
    *(PACKAGE + "/" + name for name in (
        "author.py", "transport_projection.py", "support.py", "qualify.py", "native_controls.py")),
)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def reference(path, capture):
    return {"path": str(path), **pin(capture(path, 4 << 20))}


def source_inputs(runtime, inputs):
    return {name: pin(inputs.capture(runtime / name, 4 << 20)) for name in RUNTIME_INPUTS}


def original_core(hepta):
    sys.path.insert(0, str(hepta))
    owner = importlib.import_module("tools.hia_selfhost_process_owner")
    compiler = importlib.import_module("tools.qualify_hia_selfhost")
    require(owner.__file__ == str(hepta / "tools/hia_selfhost_process_owner.py")
        and compiler.__file__ == str(hepta / "tools/qualify_hia_selfhost.py"),
        "original Core owner and compiler imports required")
    for name, module in tuple(sys.modules.items()):
        if name not in ("hepta", "tools") and not name.startswith(("hepta.", "tools.")):
            continue
        expected = hepta.joinpath(*name.split("."))
        filename = getattr(module, "__file__", None)
        if filename is None:
            require(name == "tools" and set(module.__path__) == {str(expected)},
                "foreign original Core namespace")
        else:
            require(Path(filename) in (expected.with_suffix(".py"), expected / "__init__.py"),
                "foreign original Core module")
    return owner, compiler


def core_state(compiler):
    # The native component keeps the original compiler contract. The enclosing
    # source/CI admission remains responsible for full repository/tool epochs.
    return {"manifest": compiler.source_manifest(), "checkout": compiler.checkout_identity()}


def save(io, path, value):
    raw = io.wire(value)
    result = io.write_new(path, raw, 0o600)
    require(io.retained_file(path.parent, path.name, 4 << 20) == raw,
        "complete new evidence readback differs")
    return {key: result[key] for key in ("path", "bytes", "sha256")}


def owner_result(result, stage, command, seconds, owner_sha, inputs, environment):
    io = inputs.io
    io.completed_owner(result, seconds)
    paths = ("owner.json", "owner.json.request.json", "owner.json.stdout.log",
        "owner.json.stderr.log", "stdout.bin", "stderr.bin")
    refs = {name: reference(stage / name, inputs.capture) for name in paths}
    raw = inputs.capture(stage / "owner.json", 4 << 20)
    request_raw = inputs.capture(stage / "owner.json.request.json")
    receipt, request = io.decode(raw), io.decode(request_raw)
    require(result == dict(receipt, supervisor_returncode=0, receipt_sha256=pin(raw)["sha256"])
        and type(result["returncode"]) is int and type(result["supervisor_returncode"]) is int
        and receipt["request_sha256"] == pin(request_raw)["sha256"]
        and request["command"] == command and request["cwd"] == str(stage)
        and request["env"] == environment and request["qualification_seconds"] == seconds
        and request["cleanup_seconds"] == 3
        and request["deadline_ns"] - request["started_ns"] == seconds * 10**9
        and request["parent_pid"] == receipt["parent_pid"]
        and request["implementation_sha256"] == receipt["implementation_sha256"] == owner_sha
        and request["stdout_path"] == str(stage / "stdout.bin")
        and request["stderr_path"] == str(stage / "stderr.bin")
        and request["receipt_path"] == str(stage / "owner.json"),
        "complete original owner request and receipt relation differs")
    require(all(inputs.capture(stage / name) == b"" for name in
        ("owner.json.stdout.log", "owner.json.stderr.log", "stderr.bin")),
        "original owner or child emitted diagnostics")
    return refs, io.decode(inputs.capture(stage / "stdout.bin"))


def prepare(args, inputs, state):
    """Create a pinned test plan; this function performs no native execution."""
    io, capture = inputs.io, inputs.capture
    artifacts = {}
    for label, path in (("failure", args.baseline_artifact), ("terminal", args.artifact)):
        value = support.validate_artifact(args.runtime, path, io, capture, baseline=label == "failure")
        document, _, _, members, values, source, image = value
        require(document["compiler_source_manifest"] == state["manifest"]
            and document["compiler_checkout"] == state["checkout"],
            "actual compile artifact belongs to another Core source epoch")
        artifacts[label] = {"document": document, "members": members, "values": values,
            "source": source, "image": image}
    selected = support.source_profiles.selected(support.source_profiles.CURRENT)
    require(state["checkout"].get("kind") == "git_checkout"
        and state["checkout"].get("worktree_clean") is True
        and state["checkout"].get("commit") == selected["core"],
        "exact clean current Core checkout required")
    terminal = artifacts["terminal"]
    declaration, projected, _ = support._projected_sources(args.runtime,
        pin(terminal["source"])["sha256"], pin(terminal["image"])["sha256"])
    output = args.output / "abi"
    output.mkdir(mode=0o700)
    projection = output / "projection"
    projection.mkdir(mode=0o700)
    projected_refs = {}
    for name in ("protocol", "native", "custody"):
        raw = projected[name].encode()
        ref = io.write_new(projection / (name + ".py"), raw)
        projected_refs[name] = {key: ref[key] for key in ("path", "bytes", "sha256")}
        require(capture(projection / (name + ".py")) == raw,
            "complete selected transport source differs")
    synthetic = save(io, output / "SYNTHETIC_MANAGER_INPUT.json", {
        "schema": "hepta.audit.synthetic-unified-terminal-manager-input.v1",
        "synthetic_inputs_only": True, "manager_invoked": False,
        "installation_qualified": False, "lease_authorized": False})
    manifests = {}
    for label, artifact in artifacts.items():
        new = label == "terminal"
        value = {"schema": support.MANIFEST_SCHEMA if new else "hepta.hia.worker-terminal-native-manifest.v1",
            "profile": support.PROFILE if new else "same-boot-native-terminal-development-v2",
            "compiler_sha256": selected["compiler_image_sha256"],
            "cold_qualified": False, "whole_stack_closure": False}
        for name, path in artifact["members"].items():
            value[name] = {"path": str(path), "sha256": pin(artifact["values"][name])["sha256"]}
        if new:
            value["manager_installation"] = {key: synthetic[key] for key in ("path", "sha256")}
        manifests[label] = save(io, output / (label + "-manifest.json"), value)
    originals = {name: reference(args.runtime / relative, capture) for name, relative in {
        "baseline_native": "src/mcp/runtime/hia_worker_terminal_native.py",
        "baseline_protocol": "hia/authoring/worker_terminal_failure_v1/protocol.py",
        "success_protocol": "src/mcp/runtime/hia_native_read_success_protocol.py",
        "original_fixtures": "hia/authoring/worker_terminal_success_v1/success_policy_cases.py"}.items()}
    plan = {"output": str(output / "NATIVE.json"), "baseline_manifest": manifests["failure"],
        "terminal_manifest": manifests["terminal"], "source_sha256": pin(terminal["source"])["sha256"],
        "image_sha256": pin(terminal["image"])["sha256"],
        "compiler_sha256": selected["compiler_image_sha256"],
        "terminal_native": projected_refs["native"], "terminal_protocol": projected_refs["protocol"],
        "terminal_custody": projected_refs["custody"], **originals}
    controls = BASE / "native_controls.py"
    require(pin(capture(controls)) == NATIVE_PIN, "entire previously executed native control body differs")
    plan_ref = save(io, output / "NATIVE_PLAN.json", plan)
    return {"plan": plan_ref, "projection": projected_refs, "synthetic_manager_input": synthetic,
        "artifact": reference(args.artifact, capture), "baseline_artifact": reference(args.baseline_artifact, capture),
        "projection_relation": declaration, "controls": reference(controls, capture)}


def validate_native(native, summary, inputs):
    require(native["passed"] is True and native["source_after"] is True and native["cleanup_errors"] == []
        and native["outcomes_observed"] == [1, 2, 3, 4] and native["original_failure_preserved"] is True
        and native["normal_nonzero_cannot_claim_success"] is True, "complete four-outcome ABI controls failed")
    require(len(native["native_calls"]) == len(native["complete_native_buffers"]) == 222
        and len(native["transport_controls"]) == 25 and len(native["manifest_controls"]) == 12,
        "complete bounded control counts differ")
    require(sum(row["accepted"] is True for row in native["native_calls"]) == 34
        and all(row["passed"] is True for row in native["native_calls"])
        and all(row["rejected"] is True for group in ("transport_controls", "manifest_controls")
            for row in native[group]), "actual control decisions differ")
    require(summary == {"passed": True, "native_calls": 222, "transport_controls": 25, "manifest_controls": 12,
        "source_after": True, "synthetic_inputs_only": True, "manager_invoked": False,
        "lease_released": False, "whole_stack_closure": False}, "complete native stdout differs")
    for row in native["complete_native_buffers"]:
        require(row["returned"] is True and row["result_u64"] in (256, 0xfffffffd),
            "complete native return differs")
        for name in ("input", "output", "workspace"):
            ref = row[name]
            require(pin(inputs.capture(ref["path"])) == {key: ref[key] for key in ("bytes", "sha256")},
                "complete native buffer differs")
    for group, member in (("transport_controls", "input"), ("manifest_controls", "manifest")):
        for row in native[group]:
            ref = row[member]
            require(pin(inputs.capture(ref["path"])) == {key: ref[key] for key in ("bytes", "sha256")},
                "complete refusal evidence differs")
    require(native["limits"] == {"wall_owner_seconds": 20, "cleanup_seconds": 3,
        "address_bytes": 268435456, "cpu_seconds": 10, "stack_bytes": 8388608, "core_dumpable": False},
        "original native resources differ")
    require(native["manager_installation_fixture_is_synthetic"] is True
        and all(native[key] is False for key in ("kernel_objects_observed", "manager_invoked",
            "lease_acquired", "lease_released", "actual_worker_executed", "live_qualified",
            "whole_stack_closure", "release_qualified")), "native component authority expanded")


def run(args):
    began = time.monotonic()
    seconds = 150 if args.inner else 570
    inputs = support.ArtifactInputs(args.runtime, began + seconds)
    io = inputs.io
    owner, compiler = original_core(args.hepta)
    source = source_inputs(args.runtime, inputs)
    before = core_state(compiler)
    owner_sha = pin(inputs.capture(args.hepta / "tools/hia_selfhost_process_owner.py"))["sha256"]
    report = {"schema": "hepta.hia.worker-terminal-outcome.finite-qualification.v1", "passed": False,
        "mode": "inner" if args.inner else "outer", "seconds": seconds,
        "inner_seconds": 150, "native_seconds": 20, "cleanup_seconds": 3,
        "runtime_inputs": source, "core_before": before, "source_after": False, "cleanup_errors": [],
        "synthetic_inputs_only": True, "actual_worker_executed": False, "manager_invoked": False,
        "installation_qualified": False, "lease_acquired": False, "lease_released": False,
        "live_qualified": False, "whole_stack_closure": False, "release_qualified": False}
    primary = None
    try:
        if args.inner:
            prepared = prepare(args, inputs, before)
            report["preparation"] = prepared
            stage = args.output / "native-owner"
            stage.mkdir(mode=0o700)
            command = [sys.executable, "-I", "-S", "-B", str(BASE / "native_controls.py"),
                "--plan", prepared["plan"]["path"], "--plan-bytes", str(prepared["plan"]["bytes"]),
                "--plan-sha256", prepared["plan"]["sha256"]]
            budget, environment = 20, ENV
        else:
            args.output.mkdir(mode=0o700)
            stage = args.output / "outer-owner"
            stage.mkdir(mode=0o700)
            command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                "--runtime", str(args.runtime), "--hepta", str(args.hepta),
                "--artifact", str(args.artifact), "--baseline-artifact", str(args.baseline_artifact),
                "--output", str(args.output), "--inner"]
            budget, environment = 150, OUTER_ENV
        require(time.monotonic() - began < seconds - budget - 3,
            "full original child and cleanup window unavailable")
        try:
            result = owner.run_owned(command, cwd=stage, env=environment,
                stdout_path=stage / "stdout.bin", stderr_path=stage / "stderr.bin",
                receipt_path=stage / "owner.json", qualification_seconds=budget, cleanup_seconds=3)
            report["owner"] = result
        except BaseException as error:
            if hasattr(error, "owner_result"): report["owner"] = error.owner_result
            raise
        finally:
            report["retained_owner_files"] = {name: reference(stage / name, inputs.capture)
                for name in ("owner.json", "owner.json.request.json", "owner.json.stdout.log",
                    "owner.json.stderr.log", "stdout.bin", "stderr.bin") if (stage / name).is_file()}
        refs, summary = owner_result(result, stage, command, budget, owner_sha, inputs, environment)
        report["owner_files"] = refs
        if args.inner:
            path = args.output / "abi/NATIVE.json"
            native = io.decode(inputs.capture(path))
            validate_native(native, summary, inputs)
            report["native_report"] = reference(path, inputs.capture)
        else:
            path = args.output / "INNER.json"
            inner = io.decode(inputs.capture(path, 4 << 20))
            require(summary == {"passed": True, "native_calls": 222, "source_after": True,
                "synthetic_inputs_only": True, "manager_invoked": False,
                "lease_released": False, "whole_stack_closure": False},
                "complete original inner stdout differs")
            require(inner["passed"] is True and inner["source_after"] is True
                and inner["cleanup_errors"] == [] and inner["mode"] == "inner"
                and inner["seconds"] == 150 and inner["native_seconds"] == 20
                and inner["cleanup_seconds"] == 3 and inner["runtime_inputs"] == source
                and inner["core_before"] == before and inner["core_after"] == before
                and all(inner[key] is False for key in ("actual_worker_executed", "manager_invoked",
                    "installation_qualified", "lease_acquired", "lease_released", "live_qualified",
                    "whole_stack_closure", "release_qualified")), "complete inner scope or source differs")
            report["inner_report"] = reference(path, inputs.capture)
            report["native_report"] = inner["native_report"]
            plan = inner["preparation"]["plan"]
            require(pin(inputs.capture(plan["path"])) == {key: plan[key] for key in ("bytes", "sha256")},
                "original inner native plan changed")
            native_command = [sys.executable, "-I", "-S", "-B", str(BASE / "native_controls.py"),
                "--plan", plan["path"], "--plan-bytes", str(plan["bytes"]),
                "--plan-sha256", plan["sha256"]]
            native_refs, native_summary = owner_result(inner["owner"], args.output / "native-owner",
                native_command, 20, owner_sha, inputs, ENV)
            require(native_refs == inner["owner_files"], "inner native owner files changed")
            native_ref = inner["native_report"]
            native_raw = inputs.capture(native_ref["path"])
            require(native_ref["path"] == str(args.output / "abi/NATIVE.json")
                and pin(native_raw) == {key: native_ref[key] for key in ("bytes", "sha256")},
                "complete inner native report changed")
            validate_native(io.decode(native_raw), native_summary, inputs)
        report["native_calls"] = 222
        report["passed"] = True
    except BaseException as error:
        primary = error
        report["failure"] = {"type": type(error).__name__, "message": str(error),
            "traceback": traceback.format_exc()}
    finally:
        try:
            require(source_inputs(args.runtime, inputs) == source, "original Runtime input bytes changed")
            after = core_state(compiler)
            require(after == before, "complete original compiler source or checkout changed")
            report["core_after"] = after
            inputs.check()
            report["source_after"] = True
        except BaseException as error:
            report["passed"] = False; report["cleanup_errors"].append(repr(error))
            if primary is None: primary = error
            else: primary.add_note("complete source closure: " + repr(error))
        try: inputs.close()
        except BaseException as error:
            report["passed"] = False; report["cleanup_errors"].append(repr(error))
            if primary is None: primary = error
            else: primary.add_note("input close: " + repr(error))
        report["elapsed_seconds"] = time.monotonic() - began
        if report["elapsed_seconds"] >= seconds:
            report["passed"] = False
            if primary is None: primary = ValueError("original qualification deadline expired")
        if args.output.is_dir():
            save(io, args.output / ("INNER.json" if args.inner else "REPORT.json"), report)
    if primary is not None: raise primary
    print(io.wire({"passed": True, "native_calls": 222, "source_after": True,
        "synthetic_inputs_only": True, "manager_invoked": False,
        "lease_released": False, "whole_stack_closure": False}).decode(), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime", "hepta", "artifact", "baseline-artifact", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
        "isolated -I -B finite qualifier required")
    require(os.environ.get("GIT_OPTIONAL_LOCKS") == "0", "readonly Git observation requires GIT_OPTIONAL_LOCKS=0")
    for name in ("runtime", "hepta", "artifact", "baseline_artifact"):
        value = getattr(args, name)
        require(value.is_absolute() and value.resolve(strict=True) == value, "canonical explicit input required")
    require(BASE == args.runtime / PACKAGE and Path(support.__file__).resolve() == BASE / "support.py",
        "ordinary qualifier and support must belong to the selected Runtime")
    args.output = args.output.absolute()
    require(args.output.parent.resolve(strict=True) == args.output.parent
        and not args.output.is_relative_to(args.runtime) and not args.output.is_relative_to(args.hepta)
        and not args.output.is_symlink(), "independent canonical private evidence required")
    require(args.output.is_dir() if args.inner else not args.output.exists(),
        "fresh outer output or original inner output required")
    os.umask(0o077)
    run(args)


if __name__ == "__main__":
    main()
