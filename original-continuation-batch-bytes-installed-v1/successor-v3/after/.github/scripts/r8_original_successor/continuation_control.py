# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create a pinned private observer closure and data-only continuation inputs."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).absolute().parent))
import continuation_identity as identity
import batch_continuation_profile as batch

SCHEMA = "hepta.runtime.original-continuation-deployment.v1"
RUNTIME = "6f91f697f1025281f428267b1a871d46bc71fdec"
IMPLEMENTATIONS = ("continuation_control.py", "continuation_identity.py", "batch_continuation_profile.py",
    "hia_native_original_continuation.py", "hia_native_observer_pipeline.py",
    "hia_native_view_public_pipeline_profile.py", "hia_native_installed_continuation.py", "authority.json",
    "hia_native_batch_fixture_copy_profile.py")
SUPPORT = ("hia_native_prepare.py", "hia_shell_process_observer_profile.py",
    "hia_shell_process_observer_pipeline.py", "hia_native_filesystem_hex_profile.py",
    "hia_native_view_fixture_profile.py", "hia_native_shell_real_os_profile.py",
    "hia_native_shell_real_os_pipeline.py")


def same(actual, expected, label):
    identity.exact(actual, expected, "deployment: " + label)


def require(value, label):
    identity.require(value, "deployment: " + label)


def read_manifest(path, sha256):
    raw = identity.held_read(path, limit=1 << 20)
    same(hashlib.sha256(raw).hexdigest(), sha256, "whole frozen deployment manifest")
    value = identity.unique(raw)
    same(set(value), {"schema", "runtime", "runtime_tree", "historical_compiler", "native_invocation",
                     "observer", "runtime_support", "proof_members", "old_artifact_manifest", "budgets"},
         "complete deployment fields")
    same(value["schema"], SCHEMA, "explicit deployment schema")
    same(value["runtime"], RUNTIME, "exact admitted Runtime")
    same(value["runtime_tree"], "16636b86ff8632d18444d9ff1b61c54b88cd8726", "exact Runtime tree")
    same(value["historical_compiler"], "d3e2c90173cf733e42b299d0c4274df4b593a12f", "historical compiler")
    same(value["native_invocation"], "47239181793-1", "unchanged native producer")
    same(set(value["observer"]), set(IMPLEMENTATIONS), "complete new observer source closure")
    same(set(value["runtime_support"]), set(SUPPORT), "complete unchanged original observer closure")
    same(value["budgets"], {"original_group_minutes": 45, "original_recipe_seconds": 180,
         "original_aggregate_minutes": 60, "original_archive_seconds": 120,
         "installed_job_minutes": 360, "installed_owner_minutes": 330,
         "original_collector_rerun": False}, "original budgets and scope")
    return value, identity.pin(raw)


def create_directory(path):
    with batch.held_directory(path.parent) as parent:
        os.mkdir(path.name, 0o700, dir_fd=parent)


def write_all(root, values):
    create_directory(root)
    with batch.held_directory(root) as directory:
        for name, raw in values.items():
            require(Path(name).name == name and name not in (".", ".."), "flat fixed closure member")
            batch.write_member(directory, name, raw)
        os.fsync(directory)
        same(set(os.listdir(directory)), set(values), "exact private closure namespace")
    verify_written(root, values)
    return {name: identity.pin(raw) for name, raw in values.items()}


def verify_written(root, values):
    with batch.held_directory(root) as directory:
        same(stat.S_IMODE(os.fstat(directory).st_mode), 0o700, "private directory mode")
        same(set(os.listdir(directory)), set(values), "complete private closure namespace")
        for name, raw in values.items():
            same(stat.S_IMODE(os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode),
                 0o400, "private member mode")
            same(identity.held_read(root / name), raw, "full private closure readback")


def prepare(manifest, runtime, observer, reader, transport, control, proof, observed_checkout):
    same(os.environ.get("GITHUB_SHA"), observed_checkout, "actual observer checkout and current head")
    require(type(observed_checkout) is str and len(observed_checkout) == 40
            and all(ch in "0123456789abcdef" for ch in observed_checkout), "actual observer head")
    roots = {"observer": observer, "reader": reader, "transport": transport}
    inputs = (*roots.values(), runtime)
    require(all(path.is_absolute() and path == Path(os.path.abspath(path))
                and ".." not in path.parts for path in (*inputs, control, proof)),
            "canonical absolute deployment domains")
    require(all(not target.is_relative_to(source) for target in (control, proof) for source in inputs)
            and not control.is_relative_to(proof) and not proof.is_relative_to(control),
            "private closure and proof outputs must not modify any input domain")
    artifact = manifest["old_artifact_manifest"]
    same(set(artifact), {"path", "pin"}, "complete original artifact manifest descriptor")
    same(artifact["path"], "transport/manifest.json", "fixed artifact manifest path")
    artifact_raw = identity.held_read(observer / artifact["path"], artifact["pin"])
    new = {name: identity.held_read(observer / name, expected) for name, expected in manifest["observer"].items()}
    support = {name: identity.held_read(runtime / ".github/scripts" / name, expected)
               for name, expected in manifest["runtime_support"].items()}
    authority = identity.unique(new["authority.json"])
    same(hashlib.sha256(new["authority.json"]).hexdigest(), identity.AUTHORITY_SHA256, "frozen producer authority")
    same(set(manifest["proof_members"]), set(authority["proof_files"]), "complete seven proof members")
    data = {}
    for name, member in manifest["proof_members"].items():
        same(set(member), {"root", "path", "pin"}, "complete proof source descriptor")
        require(member["root"] in roots, "unknown proof source domain")
        relative = Path(member["path"])
        require(not relative.is_absolute() and ".." not in relative.parts and str(relative)==member["path"],
                "canonical relative proof source")
        same(member["pin"], authority["proof_files"][name], "frozen complete proof pin")
        data[name] = identity.held_read(roots[member["root"]] / relative, member["pin"])
    origin = identity.verify_origin(authority, data)
    private = write_all(control, {**support, **new})
    proof_pins = write_all(proof, data)
    for name, expected in manifest["observer"].items():
        same(identity.held_read(observer / name, expected), new[name], "new observer source unchanged")
    for name, expected in manifest["runtime_support"].items():
        same(identity.held_read(runtime / ".github/scripts" / name, expected), support[name],
             "original observer source unchanged")
    for name, member in manifest["proof_members"].items():
        same(identity.held_read(roots[member["root"]] / member["path"], member["pin"]), data[name],
             "original complete proof bytes unchanged")
    same(identity.held_read(observer / artifact["path"], artifact["pin"]), artifact_raw,
         "complete fixed artifact manifest unchanged")
    verify_written(control, {**support, **new})
    verify_written(proof, data)
    return {"schema": SCHEMA, "status": "COMPLETE_PRIVATE_SOURCE_AND_PROOFS", "current_head": observed_checkout,
        "control": str(control), "proof": str(proof), "implementation": private, "proof_files": proof_pins,
        "old_artifact_manifest": identity.pin(artifact_raw),
        "origin": origin, "original_runtime_source_rewritten": False,
        "original_native_evidence_rewritten": False, "original_results_relabelled": False,
        "new_gate_qualified": False}


def export_aggregate(output, destination):
    report_raw = identity.held_read(output / "result.json")
    receipt_raw = identity.held_read(output / "original-continuation/aggregate-reader.json")
    report, receipt = identity.unique(report_raw), identity.unique(receipt_raw)
    same(receipt["schema"], "hepta.runtime.original-continuation-aggregate.v1", "actual aggregate schema")
    same(receipt["original_report"], identity.pin(report_raw), "actual completed aggregate report")
    for key, expected in {"status": "PASS", "phase": "complete", "rust_comparison_status": "PASS"}.items():
        same(report.get(key), expected, "original aggregate " + key)
    same(receipt["native_invocation"], "47239181793-1", "unchanged producer invocation")
    same(receipt["installed_qualification_claimed"], False, "aggregate does not qualify installed consumers")
    same(receipt["native_gate_reexecuted"], False, "collector remains the prior completed gate")
    same(receipt["current_job"]["identity"]["invocation"],
         os.environ.get("GITHUB_RUN_ID", "") + "-" + os.environ.get("GITHUB_RUN_ATTEMPT", ""),
         "actual current aggregate invocation")
    same(receipt["current_job"]["identity"]["head"], os.environ.get("GITHUB_SHA"), "actual aggregate head")
    result = write_all(destination, {"aggregate-reader.json": receipt_raw, "result.json": report_raw})
    same(identity.held_read(output / "result.json"), report_raw, "original result changed during export")
    same(identity.held_read(output / "original-continuation/aggregate-reader.json"), receipt_raw,
         "complete aggregate receipt changed during export")
    verify_written(destination, {"aggregate-reader.json": receipt_raw, "result.json": report_raw})
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("prepare")
    for name in ("manifest", "runtime", "observer", "reader", "transport", "control", "proof", "report"):
        build.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "observed-checkout"):
        build.add_argument("--" + name, required=True)
    export = sub.add_parser("export-aggregate")
    for name in ("output", "destination", "github-output"):
        export.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "original isolated Python profile")
    if args.command == "prepare":
        manifest, whole = read_manifest(args.manifest, args.manifest_sha256)
        value = prepare(manifest, args.runtime, args.observer, args.reader, args.transport,
                        args.control, args.proof, args.observed_checkout)
        value["manifest"] = whole
        raw = identity.encoded(value)
        with batch.held_directory(args.report.parent) as directory:
            batch.write_member(directory, args.report.name, raw)
            os.fsync(directory)
        same(identity.held_read(args.report), raw, "complete deployment receipt")
    else:
        value = export_aggregate(args.output, args.destination)
        with args.github_output.open("a") as stream:
            stream.write("aggregate_sha256=" + value["aggregate-reader.json"]["sha256"] + "\n")
            stream.write("aggregate_report_sha256=" + value["result.json"]["sha256"] + "\n")
            stream.flush();os.fsync(stream.fileno())
    print(identity.encoded(value).decode(), end="", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
