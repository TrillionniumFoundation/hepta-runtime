#!/usr/bin/env python3
"""Compile an explicitly partitioned v8 resource workspace; never execute the target.

The selected four HIA owners retain their existing capacities. One complete
pipeline shares a single 20-second owned deadline, CPU10 and cleanup3.
The ordinary compiler/MCP selectors and cold requirements are unchanged.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "hepta.audit.explicit-workspace-compile-request.v1"
PROFILE = "hia.explicit-resource-workspace.v5-linux-x86_64-development"
SOURCE_DIRECTORIES = (
    "hepta", "tools", "experiments/hia_compiler_modules_v4",
    "experiments/hia_compiler_modules_v5", "experiments/hia_compiler_modules_v5_workspace")
MAX_PIN_BYTES = 1 << 20
MAX_SOURCE_FILES = 2048


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def digest(raw):
    return sha256(raw).hexdigest()


def save(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)


def bootstrap(output):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "isolated Python without bytecode writes required")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ),
            "explicit workspace compiler refuses ambient native selectors")
    sys.path.insert(0, str(ROOT))
    from hepta.hia_module_import_scope import select_repository_namespaces, check_repository_imports
    select_repository_namespaces()
    # These two historical adapters require explicit experiment output roots;
    # they confer no installed-producer or cold qualification.
    for key in ("HIA_COMPILER_MODULE_V4_OUTPUT", "HIA_COMPILER_MODULE_V5_OUTPUT"):
        value = os.environ.get(key)
        require(value is None or value == str(output), "foreign experiment output selection")
        os.environ[key] = str(output)
    sys.path.insert(0, str(ROOT / "experiments/hia_compiler_modules_v5"))
    import native_transport_v5 as transport
    from hepta.hia_native_helpers import native_helpers_scope_active
    require(not native_helpers_scope_active(), "ambient native helper scope is active")
    from experiments.hia_compiler_modules_v5_workspace import owner_selection, pipeline
    check_repository_imports()
    return transport, owner_selection, pipeline


def source_snapshot(selection):
    paths = []
    for name in SOURCE_DIRECTORIES:
        directory = ROOT / name
        require(directory.is_dir() and directory.resolve(strict=True) == directory,
                "ordinary source directory required")
        paths.extend(directory.rglob("*.py"))
    paths.extend(ROOT / value[0] for value in selection.ROLES.values())
    paths = sorted(set(paths))
    require(0 < len(paths) <= MAX_SOURCE_FILES, "source inventory exceeds explicit profile")
    captured = tuple(selection.capture_file(path, 4 << 20) for path in paths)
    pins = {str(item.path.relative_to(ROOT)): {"bytes": len(item.raw), "sha256": digest(item.raw)}
            for item in captured}
    raw = canonical({"schema": "hepta.audit.explicit-workspace-source-map.v1", "files": pins})
    require(len(raw) <= MAX_PIN_BYTES, "source map exceeds its bound")
    return raw, captured


def check_import_origins(pin_raw):
    from hepta.hia_module_import_scope import check_repository_imports
    check_repository_imports()
    pins = json.loads(pin_raw)["files"]
    explicit = {"workspace", "workspace_v5", "native_transport_v5",
                "generate_compiler_module_v4", "generate_compiler_module_v4_transport",
                "generate_compiler_module_v5", "generate_compiler_module_v5_transport"}
    for name, module in tuple(sys.modules.items()):
        filename = getattr(module, "__file__", None)
        if filename is None:
            continue
        path = Path(filename)
        relevant = name in explicit or name.startswith(("hepta.", "tools.", "experiments.")) or name == "hepta"
        if relevant:
            require(path.is_absolute() and path.resolve(strict=True) == path
                    and path.is_relative_to(ROOT)
                    and str(path.relative_to(ROOT)) in pins, "imported source is outside the exact map: " + name)


def child(path, expected):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    output = path.parent
    require(path.is_absolute() and path.name == "request.json" and output == Path.cwd(),
            "fixed private workspace request location required")
    transport, selection, pipeline = bootstrap(output)
    request = selection.capture_file(path, 65536)
    require(digest(request.raw) == expected, "workspace request digest differs")
    value = json.loads(request.raw)
    require(set(value) == {"schema", "profile", "source_root", "source_map_sha256",
                "owner_copy_sha256", "workspace_sha256", "entry", "budgets", "target_execution"}
            and value["schema"] == SCHEMA and value["profile"] == PROFILE
            and value["source_root"] == str(ROOT)
            and canonical(value["budgets"]) == canonical({"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3})
            and value["target_execution"] is False, "closed compile-only request required")
    pins_file = selection.capture_file(output / "source-map.json", MAX_PIN_BYTES)
    require(digest(pins_file.raw) == value["source_map_sha256"], "selected source map differs")
    pin_raw, sources = source_snapshot(selection)
    require(pin_raw == pins_file.raw, "current sources differ from captured source map")
    check_import_origins(pin_raw)
    workspace = selection.capture_file(output / "workspace.json", 8 << 20)
    require(digest(workspace.raw) == value["workspace_sha256"], "captured workspace differs")
    images, owners = selection.capture_owner_copy(output / "owners", value["owner_copy_sha256"], ROOT)
    observations, events = [], []
    result = None
    error = None
    status = "HOLD"
    started = time.monotonic_ns()
    try:
        result = pipeline.compile_in_owner(workspace.raw, value["entry"], images, output,
                                           transport, observations, events)
        status = "NATIVE_WORKSPACE_COMPILED_UNEXECUTED"
    except pipeline.CompilationRefused as refused:
        status = "WORKSPACE_REJECTED"
        error = {"phase": refused.phase, "code": refused.status, "message": str(refused)}
    except BaseException as exception:
        error = {"phase": "pipeline_exception", "code": type(exception).__name__,
                 "message": str(exception), "traceback": traceback.format_exc()}
        raise
    finally:
        # A signal or timeout cannot reach this block; the parent keeps HOLD.
        # Rechecks also run for ordinary source/graph/producer refusals.
        for captured in (*sources, *owners, request, pins_file, workspace):
            captured.recheck()
        check_import_origins(pin_raw)
        report = {
            "schema": "hepta.audit.explicit-workspace-child.v1", "status": status,
            "request_sha256": expected, "source_map_sha256": value["source_map_sha256"],
            "owner_copy_sha256": value["owner_copy_sha256"], "workspace_sha256": value["workspace_sha256"],
            "entry": value["entry"], "budgets": value["budgets"], "result": result, "error": error,
            "events": events, "observations": observations,
            "completed_native_calls": len(observations), "started_ns": started,
            "finished_ns": time.monotonic_ns(), "retained_inputs_unchanged": True,
            "target_image_loaded": False, "target_image_executed": False,
            "host_whole_Core_and_process_bridge_retained": True,
            "copied_owners_restore_historical_process_or_inode_custody": False,
            "ordinary_MCP_workspace_entry_changed": False,
            "full_cold_qualification_passed": False, "all_input_refinement_proved": False}
        save(output / "native-result.json", canonical(report))
        print(json.dumps({"status": status, "completed_native_calls": len(observations)}, sort_keys=True), flush=True)


def owner_completed(owner):
    cleanup = owner.get("cleanup")
    return (owner.get("status") == "OWNED_PROCESS_COMPLETED"
            and type(owner.get("returncode")) is int and owner["returncode"] == 0
            and type(owner.get("supervisor_returncode")) is int and owner["supervisor_returncode"] == 0
            and owner.get("timed_out") is False and owner.get("exit_observed_before_deadline") is True
            and owner.get("qualification_seconds") == 20 and owner.get("cleanup_seconds") == 3
            and type(cleanup) is dict and cleanup.get("complete") is True
            and cleanup.get("observed_echild") is True and cleanup.get("leader_reaped") is True
            and cleanup.get("remaining_direct_children") == [] and cleanup.get("errors") == []
            and owner.get("event_overflow") is False)


def reconcile_mutable_files(output, report, selection):
    rows = report["observations"]
    require(type(rows) is list and len(rows) == report["completed_native_calls"] and len(rows) <= 192,
            "bounded completed native call inventory differs")
    requests = sorted(path.name for path in output.glob("call-*.request.json"))
    require(requests == ["call-" + str(i).zfill(3) + ".request.json" for i in range(len(rows))],
            "an unaccounted native call request remains")
    for index, row in enumerate(rows):
        stem = "call-" + str(index).zfill(3)
        require(row["sequence"] == index and row["role"] in selection.ROLES
                and row["image_sha256"] == selection.ROLES[row["role"]][2]
                and type(row["core_u32"]) is int and 0 <= row["core_u32"] <= 0xffffffff
                and all(row[key] is True for key in ("full_RAX_zero_extended_u32",
                    "source_unchanged", "guards_unchanged", "RX_bytes_unchanged", "actual_backings_disjoint")),
                "completed native call binding differs")
        before = json.loads(selection.capture_file(output / (stem + ".request.json"), 65536).raw)
        require(canonical({key: row[key] for key in before}) == canonical(before),
                "completed call changed its retained pre-entry request")
        source = selection.capture_file(output / (stem + ".input.bin"), 8 << 20)
        require(len(source.raw) == row["source_bytes"] and digest(source.raw) == row["source_sha256"],
                "actual compiler source bytes differ")
        for role in ("output", "workspace"):
            filename = "owned-workspace-" + str(index).zfill(3) + "-" + role + ".bin"
            require(row[role + "_storage"] == filename, "closed mutable storage name differs")
            captured = selection.capture_file(output / filename, (64 << 20) + 96)
            dev, ino, mode, uid, gid, nlink, size, _mtime, _ctime = captured.identity
            actual_identity = {"dev": dev, "ino": ino, "mode": mode, "uid": uid,
                               "gid": gid, "nlink": nlink, "size": size}
            require(canonical(actual_identity) == canonical(row[role + "_identity"])
                    and len(captured.raw) == row[role + "_bytes"] + 32
                    and captured.raw[:16] == b"\xa7" * 16 and captured.raw[-16:] == b"\x7a" * 16
                    and digest(captured.raw[16:-16]) == row[role + "_sha256"],
                    "actual owned mutable bytes or original physical identity changed")
    return len(rows) * 2


def reconcile_compiled_result(output, observed, selection, transport, entry, workspace_raw):
    """Bind published bytes to completed calls, after original-owner cleanup.

    A matching child summary or an ABI-valid payload cannot substitute for the
    exact prefix retained in that call's original guarded output file. This is
    read-only admission; neither this function nor its checks load the target.
    The caller must first reconcile all mutable files and their custody.
    """
    from experiments.hia_compiler_modules_v5_workspace.workspace_protocol import (
        capture_workspace, bind_graph_result,
    )
    from experiments.hia_compiler_modules_v5_workspace.pipeline import expected_packet

    calls, result = observed["observations"], observed["result"]
    modules = result["modules"]
    require(type(modules) is list and 1 <= len(modules) <= 64
            and len(calls) == observed["completed_native_calls"] == 2 * len(modules) + 2
            and type(result["graph_sequence"]) is int and result["graph_sequence"] == 0
            and type(result["linker_sequence"]) is int and result["linker_sequence"] == len(calls) - 1
            and result["workspace_sha256"] == digest(workspace_raw)
            and result["status"] == "NATIVE_WORKSPACE_COMPILED_UNEXECUTED"
            and result["target_image_loaded"] is False and result["target_image_executed"] is False,
            "completed workspace product inventory differs")

    def read(name, limit):
        return selection.capture_file(output / name, limit).raw

    def bind_call(index, role, source_raw, product):
        row = calls[index]
        require(type(row["sequence"]) is int and row["sequence"] == index and row["role"] == role
                and type(row["core_u32"]) is int and row["core_u32"] == len(product)
                and row["source_bytes"] == len(source_raw) and row["source_sha256"] == digest(source_raw),
                "native product call extent, role or input differs")
        stem = "call-" + str(index).zfill(3)
        require(read(stem + ".input.bin", 8 << 20) == source_raw,
                "native product input differs from the preceding phase")
        filename = "owned-workspace-" + str(index).zfill(3) + "-output.bin"
        require(row["output_storage"] == filename, "native product output name differs")
        actual = selection.capture_file(output / filename, (64 << 20) + 96)
        dev, ino, mode, uid, gid, nlink, size, _mtime, _ctime = actual.identity
        require(canonical({"dev": dev, "ino": ino, "mode": mode, "uid": uid,
                           "gid": gid, "nlink": nlink, "size": size}) == canonical(row["output_identity"])
                and len(actual.raw) == row["output_bytes"] + 32
                and actual.raw[:16] == b"\xa7" * 16 and actual.raw[-16:] == b"\x7a" * 16
                and digest(actual.raw[16:-16]) == row["output_sha256"],
                "native product original output backing differs")
        body = actual.raw[16:-16]
        require(0 < len(product) <= len(body) and body[:len(product)] == product,
                "retained product differs from actual native output bytes")
        if role in ("object", "linker"):
            require(body[len(product):] == b"\xa5" * (len(body) - len(product)),
                    "native product untouched output tail differs")

    captured = capture_workspace(workspace_raw, entry=entry)
    facts = read("graph.facts.bin", 8 << 20)
    graph_result = read("graph.result.bin", 1 << 20)
    require(facts == captured.facts, "native graph facts differ from captured workspace")
    bind_call(0, "graph", facts, graph_result)
    plan = bind_graph_result(captured, graph_result)
    require(len(plan.modules) == len(modules)
            and read("complete-core.json", 64 << 20) == plan.canonical_core
            and read("workspace-binding.json", 1 << 20) == plan.binding_json
            and canonical(result["graph"]) == canonical(json.loads(plan.binding_json)),
            "published workspace plan differs from actual graph output")
    objects = []
    for ordinal, (module, row) in enumerate(zip(plan.modules, modules, strict=True)):
        stem = "module-" + str(ordinal).zfill(3)
        module_wire = read(stem + ".wire.json", 8 << 20)
        packet = read(stem + ".packet", 1 << 20)
        obj = read(stem + ".o", 1 << 20)
        frontend_sequence, object_sequence = 2 * ordinal + 1, 2 * ordinal + 2
        require(type(row["frontend_sequence"]) is int and row["frontend_sequence"] == frontend_sequence
                and type(row["object_sequence"]) is int and row["object_sequence"] == object_sequence
                and row["source_index"] == module.source_index and row["module"] == module.module
                and row["public"] is module.public
                and canonical(row["declared_budget"]) == canonical(json.loads(module.budget_json))
                and module_wire == module.wire
                and row["wire_bytes"] == len(module_wire) and row["wire_sha256"] == digest(module_wire)
                and row["packet_bytes"] == len(packet) and row["packet_sha256"] == digest(packet)
                and row["object_bytes"] == len(obj) and row["object_sha256"] == digest(obj)
                and row["frontend_equals_independent_frame"] is True
                and packet == expected_packet(module.wire, transport.MAGIC),
                "retained module differs from admitted workspace plan")
        bind_call(frontend_sequence, "frontend", module_wire, packet)
        bind_call(object_sequence, "object", packet, obj)
        objects.append(obj)
    objects = tuple(objects)
    symbol = transport.public_entry_symbol(entry)
    frame = (struct.pack("<4Q", transport.LINK_MAGIC, len(objects), len(symbol), 3) + symbol
             + b"".join(struct.pack("<Q", len(obj)) + obj for obj in objects))
    require(read("linker.input.bin", 8 << 20) == frame,
            "retained linker input differs from actual native objects")
    payload = read("compiled.linked", 8 << 20)
    bind_call(len(calls) - 1, "linker", frame, payload)
    image = read("compiled.elf", 8 << 20)
    descriptor = read("compiled.abi", 256)
    actual_image, actual_descriptor, abi = transport.unpack_linked(payload, objects, symbol)
    require(image == actual_image and descriptor == actual_descriptor
            and canonical(abi) == canonical(result["entry"])
            and len(payload) == result["linked_payload_bytes"] and digest(payload) == result["linked_payload_sha256"]
            and len(image) == result["linked_image_bytes"] and digest(image) == result["linked_image_sha256"]
            and digest(descriptor) == result["descriptor_sha256"],
            "retained compiled target differs from its exact native output/object/descriptor binding")
    return len(calls)


def compile_workspace(workspace_path, entry, archive_path, output, *, owners_build=None, owners_build_sha256=None):
    require((archive_path is None) != (owners_build is None)
            and (owners_build is not None or owners_build_sha256 is None),
            "exactly one original archive or explicit source-build selection required")
    require(owners_build is None or type(owners_build_sha256) is str,
            "explicit source-build report digest required")
    output = output.resolve()
    require(output != ROOT and ROOT not in output.parents, "output must be outside the repository")
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    transport, selection, _pipeline = bootstrap(output)
    workspace = selection.capture_file(workspace_path.resolve(strict=True), 8 << 20)
    save(output / "workspace.json", workspace.raw)
    if owners_build is None:
        owner_pin = selection.prepare_owner_copy(archive_path.resolve(strict=True), output / "owners")
    else:
        from experiments.hia_compiler_modules_v5_workspace.owner_build import prepare_owner_copy
        owner_pin = prepare_owner_copy(owners_build.resolve(strict=True), output / "owners", owners_build_sha256)
    pin_raw, sources = source_snapshot(selection)
    check_import_origins(pin_raw)
    save(output / "source-map.json", pin_raw)
    request = {"schema": SCHEMA, "profile": PROFILE, "source_root": str(ROOT),
               "source_map_sha256": digest(pin_raw), "owner_copy_sha256": owner_pin,
               "workspace_sha256": digest(workspace.raw), "entry": entry,
               "budgets": {"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3},
               "target_execution": False}
    request_raw = canonical(request)
    save(output / "request.json", request_raw)
    from tools.hia_selfhost_process_owner import run_owned
    owner = run_owned(
        [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--child",
         str(output / "request.json"), "--request-sha256", digest(request_raw)],
        cwd=output, env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1",
                         "HIA_COMPILER_MODULE_V4_OUTPUT": str(output),
                         "HIA_COMPILER_MODULE_V5_OUTPUT": str(output)},
        stdout_path=output / "child.stdout.raw", stderr_path=output / "child.stderr.raw",
        receipt_path=output / "owner.json", qualification_seconds=20, cleanup_seconds=3)
    report = {"schema": "hepta.audit.explicit-workspace-compile.v1", "status": "HOLD",
              "profile": PROFILE, "owner": owner, "request_sha256": digest(request_raw),
              "source_map_sha256": digest(pin_raw), "owner_copy_sha256": owner_pin,
              "workspace_sha256": digest(workspace.raw), "entry": entry,
              "new_mutable_files_read_only_after_ECHILD": False,
              "target_image_loaded": False, "target_image_executed": False,
              "full_cold_qualification_passed": False, "ordinary_MCP_workspace_entry_changed": False}
    try:
        require(owner_completed(owner), "original owner did not confirm successful completion and cleanup")
        # No mutable buffer is opened before all owner-completion conditions.
        child_file = selection.capture_file(output / "native-result.json", 2 << 20)
        observed = json.loads(child_file.raw)
        require(observed["request_sha256"] == digest(request_raw)
                and observed["source_map_sha256"] == digest(pin_raw)
                and observed["owner_copy_sha256"] == owner_pin
                and observed["workspace_sha256"] == digest(workspace.raw)
                and observed["retained_inputs_unchanged"] is True
                and observed["target_image_loaded"] is False and observed["target_image_executed"] is False,
                "child observation differs from the owned compile request")
        checked = reconcile_mutable_files(output, observed, selection)
        for captured in sources:
            captured.recheck()
        current_pins, _current = source_snapshot(selection)
        require(current_pins == pin_raw, "source inventory changed during compilation")
        selection.capture_owner_copy(output / "owners", owner_pin, ROOT)
        require(selection.capture_file(output / "request.json", 65536).raw == request_raw
                and selection.capture_file(output / "workspace.json", 8 << 20).raw == workspace.raw,
                "private request or input capture changed")
        if observed["status"] == "NATIVE_WORKSPACE_COMPILED_UNEXECUTED":
            bound = reconcile_compiled_result(output, observed, selection, transport, entry, workspace.raw)
            report["native_products_bound_to_actual_owner_outputs"] = bound
            report["status"] = "COMPILE_ONLY_PASS"
        else:
            require(observed["status"] == "WORKSPACE_REJECTED" and observed["result"] is None,
                    "child returned an unqualified status")
            report["status"] = "WORKSPACE_REJECTED"
        report.update(child=observed, child_report_sha256=digest(child_file.raw),
                      owned_mutable_files_reconciled=checked,
                      new_mutable_files_read_only_after_ECHILD=True)
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        save(output / "report.json", canonical(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--entry")
    owners = parser.add_mutually_exclusive_group()
    owners.add_argument("--owners-archive", type=Path)
    owners.add_argument("--owners-build", type=Path)
    parser.add_argument("--owners-build-sha256")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--child", type=Path)
    parser.add_argument("--request-sha256")
    args = parser.parse_args()
    if args.child is not None:
        child(args.child, args.request_sha256)
        return
    require(args.workspace is not None and args.entry is not None
            and (args.owners_archive is not None or args.owners_build is not None) and args.output is not None,
            "explicit workspace, public entry, selected owners and new output are required")
    report = compile_workspace(args.workspace, args.entry, args.owners_archive, args.output,
                               owners_build=args.owners_build, owners_build_sha256=args.owners_build_sha256)
    print(json.dumps({"status": report["status"], "output": str(args.output.resolve())}, sort_keys=True))
    if report["status"] != "COMPILE_ONLY_PASS":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
