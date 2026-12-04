# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add the complete Linux host-processes owner to the admitted public graph.

The predecessor is supplied by the actual default builder and recovered by the
original complete source inverse. New executable roles are compiled from source
in a separate current-compiler process; no image is taken from a prior service.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import types


SELF = "scripts/public_host_processes_build.py"
HERE = "authoring/host_processes_public"
HELPER = "authoring/host_processes_native"
TRANSPORT = "authoring/host_processes_transport"
PREFIX = {"bytes": 1059591,
          "sha256": "2ba35a2292f92a1dd095c6342861e246300633a7dcd1322ff544a00f70efb990"}
EXTRA = ["processes_gateway", "processes_capture", "processes_params", "processes_config",
         "processes_result", "processes_pretty", "processes_error", "processes_wire",
         "processes_helper", "processes_json", "processes_diagnostic"]
PURE = {
    "processes_gateway": "host_processes_call",
    "processes_params": "host_processes_params",
    "processes_config": "host_processes_config_native_jobs",
    "processes_result": "host_processes_result",
    "processes_pretty": "host_processes_result_pretty",
    "processes_error": "host_processes_result_error",
    "processes_json": "serde_json",
    "processes_diagnostic": "serde_error",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
            "host-processes source or artifact crosses an alias")
    before = path.stat()
    require(stat.S_ISREG(before.st_mode), "host-processes input is not a regular file")
    raw = path.read_bytes()
    after = path.stat()
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size,
                            value.st_mtime_ns, value.st_ctime_ns)
    require(stamp(before) == stamp(after), "host-processes input changed while reading")
    return raw


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def module_at(path, name):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(read(path), str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def extend_adapter(root, previous):
    root = Path(root).resolve(strict=True)
    require(identity(previous.encode()) == PREFIX,
            "complete actual preceding public graph differs")
    author = module_at(root / HERE / "author_integration.py", "public_host_processes_source_author")
    current, proof, _ = author.derive(root,
        root / "authoring/host_processes_public_leaves/generated/pure.S",
        root / HERE / "audit_generated",
        root / "authoring/host_processes_public_node_layout/generated-v1/node_layout.py")
    require(proof["baseline"] == PREFIX and proof["whole_current325_prefix_inverse_exact"]
            and proof["all_inputs_rechecked"] and proof["audit_await_intent_composed"]
            and proof["selector"] == 41 and proof["retained_global_slots"] == list(range(128))
            and len(proof["strict_node_layout"]["fields"]) == 86,
            "complete host-processes public composition or node layout differs")
    return current.decode()


def reproduce_frontend(root, hepta):
    """Execute the original source authoring and both complete inverse programs."""
    packet_raw = read(root / HERE / "current325-supplement.json.gz")
    require(identity(packet_raw) == {"bytes": 368469,
        "sha256": "763881a6bd94a3343a664cb77f5341bc7528796835e78a47269a349ede2a5094"},
        "complete frontend predecessor source packet differs")
    packet = json.loads(gzip.decompress(packet_raw))
    captures = {}
    for name, row in packet["files"].items():
        require(not Path(name).is_absolute() and ".." not in Path(name).parts,
                "frontend source escaped the current checkout")
        raw = base64.b64decode(row["base64"], validate=True)
        require(identity(raw) == {key: row[key] for key in ("bytes", "sha256")}
                and read(root / name) == raw, "complete current frontend predecessor differs: " + name)
        captures[name] = raw
    support = module_at(root / "authoring/public_publication_v1/source_support.py",
                        "public_host_processes_frontend_source_support")
    api = support.tools(hepta)
    previous = captures["native/public_service_frontend.hepta"]
    old_proof = json.loads(captures["native/public_service_frontend_composition.json"])
    retained = "authoring/public_service_status_v1/retained_frontend/"
    old_pseudo = captures[retained + "public_hia_worker_frontend_v1.pseudo"].decode()
    for before, after in old_proof["pseudo_edits"]:
        require(old_pseudo.count(before) == 1, "preceding frontend pseudo-source anchor differs")
        old_pseudo = old_pseudo.replace(before, after, 1)
    require(identity(old_pseudo.encode()) == old_proof["pseudo"],
            "complete preceding frontend pseudo-source differs")
    constants = json.loads(captures[retained + "constants.json"])
    source = read(root / "native/public_host_processes_frontend.hepta")
    proof = json.loads(read(root / "native/public_host_processes_frontend_composition.json"))
    pseudo = read(root / HERE / "public_host_processes_frontend.pseudo").decode()
    require(proof["source"] == identity(source) and proof["pseudo"] == identity(pseudo.encode())
            and proof["new_selector"] == 41 and proof["new_gateway_global"] == 128
            and proof["prior_service_selector"] == 40
            and proof["prior_hia_selectors"] == list(range(23, 34)),
            "exact host-processes frontend source tuple differs")
    transformed = old_pseudo
    for change in proof["pseudo_edits"]:
        require(transformed.count(change["before"]) == 1,
                "host-processes frontend forward anchor differs")
        transformed = transformed.replace(change["before"], change["after"], 1)
    require(transformed == pseudo, "complete host-processes frontend derivation differs")
    original_doc = api[3](previous).as_dict()
    rebuilt, _, _ = support.compile_delta(api, previous, old_proof["aliases"], old_pseudo,
                                         constants, original_doc["module"])
    require(rebuilt == previous, "complete preceding frontend reproduction differs")
    generated, names, generated_proof = support.compile_delta(api, previous,
        old_proof["aliases"], pseudo, constants, "runtime_public_host_processes_frontend")
    require(generated == source and names == proof["aliases"],
            "actual host-processes frontend authoring differs")
    inverse_pseudo = pseudo
    for change in reversed(proof["pseudo_edits"]):
        require(inverse_pseudo.count(change["after"]) == 1,
                "host-processes frontend inverse anchor differs")
        inverse_pseudo = inverse_pseudo.replace(change["after"], change["before"], 1)
    inverse, _, _ = support.compile_delta(api, generated, names, inverse_pseudo,
                                         constants, original_doc["module"])
    require(inverse_pseudo == old_pseudo and inverse == previous,
            "complete host-processes frontend inverse differs")
    allowed = {old_proof["aliases"][key] for key in
               ("tool_kind", "prepare", "binary_request_magic", "after_tool")}
    originals = {value["name"]: value for value in original_doc["functions"]}
    current_doc = api[3](source).as_dict()
    require(len(current_doc["functions"]) == len(originals), "frontend function inventory differs")
    for function in current_doc["functions"]:
        require(function["name"] in allowed or function == originals[function["name"]],
                "unrelated frontend function changed")
    require(all(read(root / name) == raw for name, raw in captures.items()),
            "frontend predecessor changed during authoring")
    return {"source": identity(source), "functions": generated_proof["functions"],
            "blocks": generated_proof["blocks"], "operations": generated_proof["operations"],
            "complete_predecessor_reproduced": True, "complete_frontend_inverse_exact": True,
            "original_128_function_1536_block_8192_operation_limits_retained": True}


def invoke_original(path, arguments):
    """Run an admitted original construction entry with its unmodified CLI."""
    value = module_at(path, "public_host_processes_original_" + path.parent.name)
    previous = sys.argv
    try:
        sys.argv = [str(path), *map(str, arguments)]
        value.main()
    finally:
        sys.argv = previous


def construct(root, hepta, cold, output):
    from hia_native_public_source import verify_current
    root, hepta, cold, output = (Path(value).absolute() for value in (root, hepta, cold, output))
    output.mkdir(mode=0o700)
    binding = verify_current(root)
    compiler_path = root / "scripts/public_hia_service_compiler.py"
    compiler_raw = read(compiler_path)
    module = module_at(compiler_path, "public_host_processes_current_compiler")
    area = output / "pure"
    area.mkdir(mode=0o700)
    compiler = module.CurrentServiceCompiler(root, hepta, cold, area)
    audit = output / "audit-reproduced"
    invoke_original(root / "authoring/jobs_audit_intent/author_outer.py",
                    ["--runtime", root, "--hepta", hepta, "--output", audit])
    audit_reference = root / HERE / "audit_generated"
    audit_names = {"REPRODUCTION.json", "native/jobs_audit_inode_append.hepta",
        "asm/jobs_audit_pump.S", "scripts/jobs_audit_public_bridge.S",
        "scripts/runtime_mcp_extra_engine.S", "scripts/runtime_mcp_task_policy.S",
        "scripts/runtime_mcp_task_read.S", "scripts/runtime_mcp_task_send.S",
        "scripts/runtime_mcp_task_storage.S"}
    require({str(path.relative_to(audit)) for path in audit.rglob("*") if path.is_file()} == audit_names,
            "complete current audit reproduction domain differs")
    for name in audit_names:
        require(read(audit / name) == read(audit_reference / name),
                "current audit authors did not reproduce the complete public input: " + name)
    require(read(root / "native/jobs_audit_await_intent.hepta") ==
            read(audit / "native/jobs_audit_inode_append.hepta"),
            "fresh current audit program and selected public member differ")
    frontend = reproduce_frontend(root, hepta)
    images, members = {}, {}
    for name, source in PURE.items():
        source_path = root / "native" / (source + ".hepta")
        source_raw = read(source_path)
        manifest_path = Path(compiler.compile(name.replace("_", "-"), source_path,
                                            standalone=None, buffer_profile="history.v1"))
        manifest_raw = read(manifest_path)
        manifest = json.loads(manifest_raw)
        image = manifest_path.parent / manifest["image"]
        require(read(manifest_path.parent / manifest["source"]) == source_raw
                and manifest["source_sha256"] == identity(source_raw)["sha256"]
                and manifest["image_sha256"] == identity(read(image))["sha256"],
                "fresh public host-processes member differs: " + name)
        images[name] = image
        members[name] = {"source": str(source_path.relative_to(root)), "source_pin": identity(source_raw),
            "manifest": str(manifest_path), "manifest_pin": identity(manifest_raw),
            "image": str(image), "image_pin": identity(read(image)), "fresh_compile": True}
    common = ["--runtime", root, "--compiler-adapter", compiler_path,
              "--compiler-adapter-sha256", identity(compiler_raw)["sha256"],
              "--hepta", hepta, "--cold-receipt", cold]
    helper = output / "helper"
    invoke_original(root / HELPER / "build.py", [*common,
        "--source", root / "native/host_processes_linux.hepta", "--output", helper])
    transport = output / "transport"
    invoke_original(root / TRANSPORT / "build.py", [*common, "--original-runtime", root,
        "--source", root / "native/host_processes_wire.hepta",
        "--composition", root / "native/host_processes_wire_composition.json",
        "--helper", helper / "host-processes.elf", "--helper-build-receipt", helper / "build.json",
        "--output", transport])
    transport_report = json.loads(read(transport / "build.json"))
    require(transport_report["status"] == "PASS"
            and transport_report["whole_original_ssh_mechanical_inverse_exact"]
            and transport_report["current_compiler_fresh_images"]
            and transport_report["captured_inputs_rechecked"]
            and len(transport_report["members"]) == 7,
            "complete original SSH owner construction differs")
    transport_source = root / "authoring/host_processes_public_transport/generated"
    composition = json.loads(read(transport_source / "composition.json"))
    bootstrap_slot = composition["layout"]["bootstrap_slot"]
    definitions = read(transport_source / "definitions.S").decode()
    require(type(bootstrap_slot) is int and bootstrap_slot == 79
            and re.findall(r"^\.equ\s+HP_BOOTSTRAP_SLOT\s*,\s*([0-9]+)\s*$", definitions, re.M)
                == [str(bootstrap_slot)],
            "complete shared bootstrap slot and mechanical source differ")
    constants = read(transport_source / "actor_constants.S").decode()
    expected_constants = dict((name, int(value)) for name, value in
        re.findall(r"^\.equ\s+(HPS_ACTOR_[A-Z_]+)\s*,\s*([0-9]+)\s*$", constants, re.M))
    require(expected_constants == transport_report["assembly_constants"],
            "fresh actual actor exports or memory differ from the source-bound public adapter")
    images["processes_capture"] = Path(transport_report["actor_elf"])
    images["processes_helper"] = Path(transport_report["fixed_helper_bundle"])
    wire = transport_report["members"]["host_processes_wire"]
    images["processes_wire"] = Path(wire["image_path"])
    require(set(images) == set(EXTRA) and len(set(images.values())) == 11,
            "complete separately owned host-processes physical image domain differs")
    compiler._recheck()
    require(read(compiler_path) == compiler_raw and verify_current(root) == binding,
            "complete runtime source changed during host-processes construction")
    report = {"schema": "hepta.runtime.public-host-processes.fresh-source-build.v1",
        "status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "source_binding": binding,
        "compiler_dependency": compiler.identity, "frontend": frontend, "members": members,
        "audit_current_sources_reproduced": True,
        "audit_reproduction": {"path": str(audit / "REPRODUCTION.json"),
                               **identity(read(audit / "REPRODUCTION.json"))},
        "images": {name: {"path": str(path), **identity(read(path))} for name, path in images.items()},
        "helper_report": {"path": str(helper / "build.json"), **identity(read(helper / "build.json"))},
        "transport_report": {"path": str(transport / "build.json"), **identity(read(transport / "build.json"))},
        "fresh_compile_count": 16, "runtime_hia_image_instances": 15, "physical_images": 11,
        "unused_qualification_bootstrap_compiled_from_source": True,
        "public_bootstrap_uses_existing_shared_slot": bootstrap_slot,
        "retained_global_slots": list(range(128)), "new_global_slots": list(range(128, 139)),
        "public_selector": 41, "original_process_deadline_seconds": 20,
        "public_route_qualified": False, "full_graph_qualified": False, "darwin_qualified": False,
        "all_sources_and_compiler_rechecked": True}
    (output / "RESULT.json").write_bytes(encoded(report))
    return report


def build_dependencies(root, folder, *, service_hepta, service_cold):
    """Keep current compiler imports separate from the retained legacy compiler."""
    root, folder = Path(root).resolve(strict=True), Path(folder).resolve(strict=True)
    from hia_native_public_source import verify_current
    binding = verify_current(root)
    area = folder / "public-host-processes"
    area.mkdir(mode=0o700)
    output = area / "construction"
    command = [sys.executable, "-I", "-B", str(root / SELF), "--runtime", str(root),
               "--hepta", str(service_hepta), "--cold", str(service_cold), "--output", str(output)]
    process = {"command": command, "status": "RUNNING", "isolated_current_compiler": True}
    started = time.monotonic_ns()
    try:
        # Every original native compile/owner retains its own original deadline;
        # the enclosing public graph remains subject to its original CI budget.
        with (area / "construction.stdout").open("xb") as stdout, \
                (area / "construction.stderr").open("xb") as stderr:
            result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, check=False)
        process["returncode"] = result.returncode
        require(result.returncode == 0, "fresh host-processes construction failed; see complete streams")
        raw = read(output / "RESULT.json")
        report = json.loads(raw)
        require(report["status"] == "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS"
                and report["fresh_compile_count"] == 16 and report["runtime_hia_image_instances"] == 15
                and report["physical_images"] == 11 and report["source_binding"] == binding
                and report["public_bootstrap_uses_existing_shared_slot"] == 79
                and set(report["images"]) == set(EXTRA) and set(report["members"]) == set(PURE),
                "complete fresh host-processes dependency domain differs")
        images = {}
        for name, row in report["images"].items():
            path = Path(row["path"])
            require(path.is_relative_to(output) and identity(read(path)) ==
                    {key: row[key] for key in ("bytes", "sha256")},
                    "complete fresh host-processes image differs: " + name)
            images[name] = path
        for name in ("helper_report", "transport_report", "audit_reproduction"):
            row = report[name]
            path = Path(row["path"])
            require(path.is_relative_to(output) and identity(read(path)) ==
                    {key: row[key] for key in ("bytes", "sha256")},
                    "complete original host-processes construction receipt differs")
        for row in report["members"].values():
            manifest_path = Path(row["manifest"])
            require(manifest_path.is_relative_to(output)
                    and identity(read(manifest_path)) == row["manifest_pin"]
                    and identity(read(root / row["source"])) == row["source_pin"],
                    "fresh host-processes member source or manifest differs")
            metadata = json.loads(read(manifest_path))
            require(read(manifest_path.parent / metadata["source"]) == read(root / row["source"])
                    and identity(read(manifest_path.parent / metadata["image"])) == row["image_pin"],
                    "fresh host-processes physical member custody differs")
        require(read(output / "RESULT.json") == raw and verify_current(root) == binding,
                "host-processes source or result changed at terminal readback")
        process["status"] = "PASS"
        return images, report
    except BaseException:
        process["status"] = "FAIL"
        process["error"] = traceback.format_exc()
        raise
    finally:
        process["elapsed_ns"] = time.monotonic_ns() - started
        (area / "process.json").write_bytes(encoded(process))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.runtime.resolve(strict=True) / "scripts"))
    report = construct(args.runtime, args.hepta, args.cold, args.output)
    print(json.dumps({key: report[key] for key in
        ("status", "fresh_compile_count", "runtime_hia_image_instances", "physical_images")}, sort_keys=True))


if __name__ == "__main__":
    main()
