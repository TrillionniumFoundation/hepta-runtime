#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the exact 82-entry observation process table with cold admission.

The two public routing images use the same admitted compiler. Repeated table
entries borrow one immutable compiled image. This constructs source-bound
images; the separate installed/public execution gate establishes behavior.
"""
import argparse
import json
from pathlib import Path
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight_native_support as support

P, T = support.P, support.T
S = P + "staged/"
MODULES = {
    "startup": S + "public_process_controller_startup_v1.hepta",
    "role": S + "public_process_controller_role_file_v1.hepta",
    "manifest": S + "public_process_controller_manifest_v1.hepta",
    "sha256": "@hepta/examples/hia_bootstrap/sha256.hepta",
    "manifest_error": S + "public_process_controller_manifest_error_v1.hepta",
    "canonical": "native/local_canonical.hepta",
    "metadata": S + "public_process_statx_metadata_v1.hepta",
    "preflight": S + "public_process_observation_preflight_v1.hepta",
    "value": "native/serde_json_span.hepta",
    "params": S + "public_process_observation_params_v1.hepta",
    "binding": S + "public_process_observation_binding_v1.hepta",
    "directory": S + "public_process_observation_directory_native_v1.hepta",
    "mkdir": S + "public_process_observation_audit_mkdir_v1.hepta",
    "errno": "native/public_process_original_errno_v1.hepta",
    "record_io": "native/public_process_record_io_v1.hepta",
    "record": "native/public_process_record_v1.hepta",
    "profile": S + "public_process_observation_profile_v1.hepta",
    "operation": S + "public_process_observation_native_operation_v1.hepta",
    "materialize": S + "public_process_observation_materialize_v1.hepta",
    "command": S + "public_process_observation_direct_command_v1.hepta",
    "result": "native/public_read_transport_result.hepta",
    "serde_error": "native/serde_error.hepta",
    "prepare": S + "public_process_observation_prepare_v1.hepta",
    "admission": S + "public_process_observation_admission_v1.hepta",
    "wire": S + "public_process_observation_native_wire_v1.hepta",
    "project": S + "public_process_controller_release_v1.hepta",
    "capture": S + "public_process_observation_capture_v1.hepta",
    "finish": S + "public_process_observation_finish_v1.hepta",
    "completion": S + "public_process_observation_completion_v1.hepta",
    "pretty": "native/public_service_pretty.hepta",
    "audit_worker": S + "public_process_observation_audit_worker_v1.hepta",
    "audit_prepare": S + "public_process_observation_audit_prepare_v1.hepta",
    "helper": S + "public_process_helper_process_owner_v1.hepta",
    "helper_registry": S + "public_process_helper_process_registry_v1.hepta",
    "helper_shutdown": S + "public_process_helper_process_shutdown_v1.hepta",
    "helper_diagnostic": S + "public_process_helper_process_diagnostic_v1.hepta",
    "append": S + "public_process_observation_prepared_append_v1.hepta",
    "binary_codec": "native/binary_codec.hepta",
    "namespace": "native/jobs_audit_namespace.hepta",
    "directory_errno": "native/directory_errno.hepta",
    "status": S + "public_process_observation_status_owner_v1.hepta",
    "schedule": S + "public_process_observation_schedule_v1.hepta",
    "terminal": S + "public_process_observation_terminal_v1.hepta",
    "lifecycle": S + "public_process_observation_lifecycle_v1.hepta",
    "body": S + "public_process_observation_body_v1.hepta",
    "execution": S + "public_process_observation_execution_v1.hepta",
    "status_helpers": S + "public_process_observation_status_helpers_v1.hepta",
    "frontend": S + "public_process_observation_frontend_v1.hepta",
    "gateway": S + "public_process_observation_gateway_v1.hepta",
    "legacy_read": S + "public_process_observation_legacy_read_owner_v1.hepta",
    "legacy_wire": S + "public_process_observation_legacy_wire_v1.hepta",
    "legacy_materialize": S + "public_process_observation_legacy_read_materialize_v1.hepta",
    "legacy_helpers": S + "public_process_observation_legacy_helpers_v1.hepta",
    "legacy_status_operation": S + "public_process_observation_legacy_status_operation_v1.hepta",
    "legacy_status_materialize": S + "public_process_observation_legacy_status_materialize_v1.hepta",
    "legacy_status_materialize_tail": S + "public_process_observation_legacy_status_materialize_tail_v1.hepta",
    "legacy_status": S + "public_process_observation_legacy_status_owner_v1.hepta",
}

# Exact field order of the actual private C/assembly interfaces. In particular
# preflight.error is errno, operation.error is Serde, and release.sha256 is the
# real SHA image. The audit append SHA member is the original binary codec.
GROUPS = (
    ("startup", 0, ("startup", "role", "manifest", "sha256", "manifest_error", "canonical", "metadata")),
    ("preflight", 7, ("preflight", "value", "params", "binding", "directory", "mkdir", "errno", "record_io", "record", "profile", "metadata")),
    ("operation", 18, ("operation", "materialize", "command", "result", "value", "serde_error", "prepare", "admission", "wire", "project", "capture", "sha256", "errno")),
    ("finish", 31, ("finish", "completion", "pretty")),
    ("audit", 34, ("audit_worker", "audit_prepare", "mkdir", "metadata")),
    ("helper", 38, ("helper", "helper_registry", "helper_shutdown", "helper_diagnostic")),
    ("append", 42, ("append", "canonical", "binary_codec", "namespace", "directory_errno")),
    ("status", 47, ("status", "schedule", "terminal", "lifecycle", "value", "serde_error", "errno")),
    ("body", 54, ("body",)),
    ("execution", 55, ("execution",)),
    ("status_helpers", 56, ("status_helpers",)),
    ("legacy_read", 57, ("legacy_read", "legacy_wire", "legacy_materialize", "command", "result", "value", "serde_error")),
    ("legacy_helpers", 64, ("legacy_helpers", "sha256", "metadata")),
    ("legacy_status_operation", 67, ("legacy_status_operation", "legacy_wire", "legacy_status_materialize", "command", "result", "value", "serde_error", "legacy_status_materialize_tail")),
    ("legacy_status", 75, ("legacy_status", "schedule", "terminal", "lifecycle", "value", "serde_error", "errno")),
)
SLOTS = tuple(name for _, _, members in GROUPS for name in members)
assert len(SLOTS) == 82
assert set(SLOTS) | {"frontend", "gateway"} == set(MODULES)
assert all(start == sum(len(x[2]) for x in GROUPS[:i]) for i, (_, start, _) in enumerate(GROUPS))

INTERFACES = (
    "controller_startup_native_bridge.h", "observation_preflight_native_bridge.h",
    "observation_native_operation_bridge.h", "observation_prepare_native_bridge.h",
    "controller_release_native_bridge.h", "observation_finish_native_bridge.h",
    "observation_audit_worker_native_bridge.h", "helper_process_native_bridge.h",
    "observation_status_owner_native_bridge.h", "observation_process_native_bridge.h",
    "observation_status_helpers_native_bridge.h", "observation_legacy_read_native_bridge.h",
    "observation_legacy_status_helpers_native_bridge.h", "observation_legacy_status_operation_native_bridge.h",
    "observation_legacy_status_owner_native_bridge.h",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir()
    guard = support.Guard()
    started = time.monotonic()
    report = dict(schema="hepta.runtime.observation-process-images.v3", status="FAIL",
        public_route_qualified=False, whole_runtime_qualified=False,
        author_regeneration_performed_here=False, actual_ci=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        guard.capture(Path(__file__))
        guard.capture(Path(support.__file__))
        assert guard.capture(Path(__file__)) == guard.capture(args.runtime / (T + Path(__file__).name))
        assert guard.capture(Path(support.__file__)) == guard.capture(args.runtime / (T + "preflight_native_support.py"))
        closure = support.python_closure(args.runtime, [args.runtime / "scripts/public_hia_service_compiler.py"], guard)
        interfaces = {P + name: support.pin(guard.capture(args.runtime / (P + name))) for name in INTERFACES}
        sources = {}
        compositions = {}
        for name, relative in MODULES.items():
            path = args.hepta / relative[7:] if relative.startswith("@hepta/") else args.runtime / relative
            raw = guard.capture(path)
            sources[name] = dict(path=str(path), repository_source=relative, **support.pin(raw))
            if relative.startswith(S):
                composition = path.with_name(path.stem + "_composition.json")
                compositions[name] = dict(path=str(composition), **support.pin(guard.capture(composition)))
        sys.path.insert(0, str(args.runtime / "scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        compiler = CurrentServiceCompiler(args.runtime, args.hepta, args.cold, args.output)
        admission = support.pin(guard.capture(args.output / "COMPILER_ADMISSION.json"))
        assert json.loads((args.output / "COMPILER_ADMISSION.json").read_bytes()) == compiler.authority
        components = {}
        for name, relative in MODULES.items():
            source = Path(sources[name]["path"])
            manifest = compiler.compile("observation-process-" + name, source)
            raw = guard.capture(manifest)
            metadata = json.loads(raw)
            image = support.member(manifest.parent, metadata["image"])
            image_identity = support.pin(guard.capture(image))
            source_identity = {key: sources[name][key] for key in ("bytes", "sha256")}
            guard.capture(support.member(manifest.parent, metadata["source"]), source_identity)
            build = json.loads(guard.capture(manifest.parent / "build.json"))
            assert metadata["source_sha256"] == source_identity["sha256"]
            assert metadata["image_sha256"] == image_identity["sha256"]
            assert metadata["compiler_commit"] == compiler.authority["source_identity"]["commit"]
            assert metadata["compiler_sha256"] == compiler.authority["compiler"]["sha256"]
            assert build["compiler_dependency"] == compiler.identity
            components[name] = dict(source_path=relative, source=source_identity,
                manifest=str(manifest.relative_to(args.output)), manifest_identity=support.pin(raw),
                image=str(image.relative_to(args.output)), image_identity=image_identity)
            print(json.dumps(dict(compiled=name, image=image_identity)), flush=True)
        slots = [dict(slot=index, name=name, component=components[name]) for index, name in enumerate(SLOTS)]
        compiler._recheck()
        guard.recheck()
        loaded = support.check_loaded_modules(args.runtime, guard)
        report.update(status="PASS", compiler_admission=admission, complete_original_cold_admission=True,
            sources=sources, compositions=compositions, interfaces=interfaces, components=components,
            groups=[dict(name=name, start=start, members=list(members)) for name, start, members in GROUPS],
            process_slots=slots, routing_images={name: components[name] for name in ("frontend", "gateway")},
            actual_compiled_images=len(components), process_image_entries=82,
            immutable_repeated_image_entries=True, python_import_sources=closure,
            actual_loaded_runtime_modules=loaded, qualification_inputs=guard.identities(),
            all_inputs_terminal_reread=True)
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        support.write(args.output / "CONSTRUCTION.json", report)
        print(json.dumps(dict(status=report["status"], output=str(args.output),
            elapsed_seconds=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    main()
