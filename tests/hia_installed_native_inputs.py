#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Transfer admitted native cold inputs between two disposable CI jobs.

The original native report and location index remain byte-for-byte evidence.
Only a new location index describes copied physical files. Import executes the
selected Hepta's unchanged native gate and binds its complete Git source tree,
including hosted installation authors outside the native source contract.
Copying these inputs is not another cold execution or a new qualification.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import types


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "hepta.runtime.hia-installed-native-inputs.v1"
MAX_FILE = 64 * 1024 * 1024
MAX_MANIFEST = 16 * 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024 * 1024
MAX_SOURCE_FILES = 16384
FIELDS = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
SOURCE_CHECKS = ("inputs", "source_controls", "vm_component_build", "vm_component_boundaries",
                 "source_capture", "tracing", "preseed", "preparation", "preparation_products",
                 "construction", "frontend_images", "source_export", "cold", "current_readback")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def read_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate transfer JSON key")
            result[key] = value
        return result
    def invalid(value):
        raise RuntimeError("non-finite transfer JSON value: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def relative(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_./-]+", value) is not None
            and not value.startswith("/")
            and all(part not in {"", ".", ".."} for part in value.split("/")),
            "transfer path is not a normalized relative name")
    return value


def source_relative(value):
    """Git sources also include tracked npm @scope directories; payload names do not."""
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_@./-]+", value) is not None
            and not value.startswith("/")
            and all(part not in {"", ".", ".."} for part in value.split("/")),
            "source path is not a normalized relative name")
    return value


def read_regular(path, limit=MAX_FILE, *, allow_empty=False, expected_mode=None):
    """Observe bounded bytes and fresh absolute path bindings, without an atomic snapshot claim."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "absolute input path required")
    def directory_identity(descriptor):
        observed = os.fstat(descriptor)
        return observed.st_dev, observed.st_ino, observed.st_mode
    parent = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    descriptor = None
    try:
        directories = [directory_identity(parent)]
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
            directories.append(directory_identity(parent))
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode)
                and (0 if allow_empty else 1) <= before.st_size <= limit,
                "input must be a bounded regular file")
        require(expected_mode is None or before.st_mode == expected_mode,
                "physical source mode differs from its Git mode")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(descriptor)
        named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        require(len(raw) == before.st_size
                and all(getattr(before, field) == getattr(after, field) == getattr(named, field)
                        for field in FIELDS), "input changed during bounded capture")
        fresh = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(directory_identity(fresh) == directories[0],
                    "input absolute directory binding changed")
            for index, part in enumerate(path.parts[1:-1], 1):
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fresh)
                os.close(fresh)
                fresh = child
                require(directory_identity(fresh) == directories[index],
                        "input absolute directory binding changed")
            named = os.stat(path.name, dir_fd=fresh, follow_symlinks=False)
            final = os.fstat(descriptor)
            require(all(getattr(before, field) == getattr(final, field) == getattr(named, field)
                        for field in FIELDS), "input changed during fresh absolute capture")
        finally:
            os.close(fresh)
        return raw
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def publish(path, raw):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o400)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(read_regular(path, max(1, len(raw)), allow_empty=True) == raw,
            "published transport input differs from captured bytes")


def capture_committed_source(root, expected_head):
    """Capture every tracked file's bytes and exact regular-file mode (100644 or 100755)."""
    require(re.fullmatch(r"[0-9a-f]{40}", expected_head) is not None,
            "exact source commit required")
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0",
                       GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    def git(*arguments):
        return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C", str(root),
            *arguments], env=environment, timeout=30)
    require(git("rev-parse", "HEAD").decode().strip() == expected_head,
            "physical checkout differs from the selected source")
    tree = git("rev-parse", expected_head + "^{tree}").decode().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", tree) is not None, "invalid source tree")
    inventory = git("ls-tree", "-r", "-z", "--full-tree", expected_head)
    require(len(inventory) <= MAX_MANIFEST, "source Git inventory exceeds bound")
    files, total = {}, 0
    for item in inventory.split(b"\0"):
        if not item:
            continue
        metadata, raw_name = item.split(b"\t", 1)
        mode, kind, blob = metadata.split(b" ")
        name = source_relative(raw_name.decode("ascii"))
        require(name not in files and len(files) < MAX_SOURCE_FILES
                and mode in {b"100644", b"100755"} and kind == b"blob",
                "complete source must consist of unique tracked ordinary files")
        raw = read_regular(root / name, allow_empty=True, expected_mode=int(mode, 8))
        actual_blob = sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(actual_blob == blob.decode(), "physical source differs from its Git blob: " + name)
        total += len(raw)
        require(total <= MAX_SOURCE_BYTES, "complete source exceeds byte bound")
        files[name] = {"mode": mode.decode(), "git_blob": actual_blob, **pin(raw)}
    require(bool(files) and git("rev-parse", "HEAD").decode().strip() == expected_head,
            "source checkout changed during complete capture")
    return {"head": expected_head, "tree": tree, "files": files,
            "file_count": len(files), "total_bytes": total}


def check_payload_directory(directory, manifest):
    """Read exactly the declared flat payload set without following any link."""
    payload = manifest.get("payload")
    require(type(payload) is dict and 1 <= len(payload) <= 64,
            "bounded complete transfer payload required")
    require({path.name for path in directory.iterdir()} == {"manifest.json", *payload},
            "transfer directory has missing or undeclared members")
    actual = {}
    total = 0
    for name, row in payload.items():
        require(relative(name) == Path(name).name and type(row) is dict
                and set(row) == {"bytes", "sha256"} and type(row["bytes"]) is int
                and 0 < row["bytes"] <= MAX_FILE
                and type(row["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]),
                "invalid transfer payload binding")
        raw = read_regular(directory / name, row["bytes"])
        require(pin(raw) == row, "transfer payload bytes differ: " + name)
        total += len(raw)
        require(total <= 128 * 1024 * 1024, "transfer payload exceeds aggregate bound")
        actual[name] = raw
    return actual


def relocated_index(manifest, payload, destination):
    """Keep the original index as data; change only copied file locations."""
    rows = manifest.get("native_inputs")
    require(type(rows) is list and len(rows) == 5
            and [row.get("kind") for row in rows] == ["report", "location", "B1", "B2", "B3"],
            "native input closure does not match the complete admitted reader")
    require(len({row.get("artifact") for row in rows}) == 5
            and len({row.get("original_path") for row in rows}) == 5,
            "native input closure has duplicate physical bindings")
    for row in rows:
        require(type(row) is dict and set(row) == {"kind", "artifact", "original_path"}
                and type(row["artifact"]) is str and row["artifact"] in payload
                and type(row["original_path"]) is str
                and Path(row["original_path"]).is_absolute()
                and ".." not in Path(row["original_path"]).parts,
                "invalid original native input location")
    report_row, index_row, *generations = rows
    report_raw = payload[report_row["artifact"]]
    original = read_json(payload[index_row["artifact"]])
    require(type(original) is dict and set(original) == {"schema", "source_head", "native_report",
            "generations", "location_index_only", "hosted_qualification_claimed"}
            and original["schema"] == "hepta.hia.native-cold-generation-index.v1"
            and original["source_head"] == manifest["hepta_source"]["head"]
            and original["location_index_only"] is True
            and original["hosted_qualification_claimed"] is False,
            "original index has a different source or authority claim")
    require(original["native_report"] == {"path": report_row["original_path"], **pin(report_raw)},
            "original index lost its original report binding")
    require(type(original["generations"]) is list and len(original["generations"]) == 3,
            "original index omitted a generation")
    result = copy.deepcopy(original)
    result["native_report"]["path"] = str(destination / "cold-report.json")
    for index, (row, observed) in enumerate(zip(generations, original["generations"], strict=True), 1):
        raw = payload[row["artifact"]]
        require(observed == {"name": "B" + str(index), "produced_image": row["original_path"],
                "produced_bytes": len(raw), "produced_sha256": sha256(raw).hexdigest()},
                "original index lost a physical generation binding")
        result["generations"][index - 1]["produced_image"] = str(destination / ("B" + str(index) + ".flat"))
    return result


def validate_provenance(manifest, payload, expected_head, source, runtime):
    require(type(manifest) is dict and set(manifest) == {
        "schema", "runtime_source", "hepta_source", "native_contract_sources", "native_inputs",
        "payload", "native_binding", "observation", "qualification_granted_by_transfer"}
        and manifest["schema"] == SCHEMA
        and manifest["qualification_granted_by_transfer"] is False,
        "transfer manifest has an unexpected authority or shape")
    require(manifest["hepta_source"] == source and source["head"] == expected_head
            and manifest["runtime_source"] == runtime,
            "transfer source tree, physical files or Runtime client differ")
    original = read_json(payload["original-chain.json"])
    readback = read_json(payload["original-current-readback.json"])
    outcomes = read_json(payload["original-ci-outcomes.json"])
    require(original.get("schema") == "hepta.hia.current-native-production-chain.v1"
            and original.get("passed") is True and original.get("whole_cold_qualified") is True
            and original.get("source_head") == expected_head,
            "transfer lacks the successful original native cold chain")
    require(readback.get("passed") is True and readback.get("source_head") == expected_head
            and readback.get("scope") == "NATIVE_COLD_COMPILER_ONLY"
            and readback.get("qualification_wall_limit_seconds") == 180
            and readback.get("cleanup_wall_limit_seconds") == 3,
            "transfer lacks the original current-source readback")
    require(outcomes.get("expected_head") == expected_head
            and all(outcomes.get("steps", {}).get(name) == {"outcome": "success", "conclusion": "success"}
                    for name in SOURCE_CHECKS),
            "transfer lacks a successful complete original cold workflow")
    require(manifest["observation"] == {
        "original_cold_execution": True, "copied_files_are_new_cold_execution": False,
        "native_contract_covers_hosted_authors": False,
        "complete_committed_source_captured": True},
        "transfer scope does not distinguish original execution and copied inputs")


def selected_client(hepta, runtime_head, hepta_head, cache):
    raw = read_regular(ROOT / "tests/hia_installed_worker_mcp_integration.py", 512 * 1024)
    client = types.ModuleType("selected_installed_worker_client")
    client.__file__ = str(ROOT / "tests/hia_installed_worker_mcp_integration.py")
    exec(compile(raw, client.__file__, "exec"), client.__dict__)
    runtime = client.source_identity(ROOT, runtime_head)
    client.source_identity(hepta, hepta_head)
    client.prepare_source_imports([hepta, ROOT], cache)
    sys.path.insert(0, str(hepta))
    return client, runtime


def export_inputs(args, client, runtime):
    from tools.hia_native_cold_admission import read_json as native_json
    from tools.index_hia_native_cold_generations import index_generations
    from tools.generate_hia_native_observer import reference_image

    source = capture_committed_source(args.hepta, args.expected_hepta_source)
    chain_path = args.cold_chain / "qualification.json"
    chain_raw = read_regular(chain_path, MAX_MANIFEST)
    chain = native_json(chain_raw)
    cold = Path(chain["cold_storage"]) / "cold/final-cold.json"
    index_generations(chain_path, head=args.expected_hepta_source)
    admitted, binding = client.admit_installed_cold_compiler(args.hepta, cold, args.expected_hepta_source)
    # This is the actual reader's complete file closure, not a guessed subset.
    require(len(admitted.files) == 2 + len(admitted.generations) and len(admitted.generations) == 3,
            "the native reader's physical input ABI changed")
    files = list(admitted.files)
    kinds = ["report", "location", *("B" + str(i) for i in range(1, len(admitted.generations) + 1))]
    payload, rows = {}, []
    for index, ((path, raw), kind) in enumerate(zip(files, kinds, strict=True)):
        name = "native-input-" + str(index) + ".bin"
        payload[name] = raw
        rows.append({"kind": kind, "artifact": name, "original_path": str(path)})
    payload.update({"original-chain.json": chain_raw,
        "original-current-readback.json": read_regular(args.cold_chain.parent / "current-cold-readback.json"),
        "original-ci-outcomes.json": read_regular(args.cold_chain.parent / "ci-outcomes.json"),
        "observer-reference.bin": reference_image()})
    manifest = {"schema": SCHEMA, "runtime_source": runtime, "hepta_source": source,
        "native_contract_sources": admitted.sources, "native_inputs": rows,
        "payload": {name: pin(raw) for name, raw in payload.items()}, "native_binding": binding,
        "observation": {"original_cold_execution": True, "copied_files_are_new_cold_execution": False,
            "native_contract_covers_hosted_authors": False, "complete_committed_source_captured": True},
        "qualification_granted_by_transfer": False}
    validate_provenance(manifest, payload, args.expected_hepta_source, source, runtime)
    relocated_index(manifest, payload, args.output)  # Validate every original path binding before publication.
    admitted.unchanged()
    require(capture_committed_source(args.hepta, args.expected_hepta_source) == source
            and client.source_identity(ROOT, args.expected_runtime_source) == runtime,
            "complete export source changed during capture")
    require(read_regular(chain_path, MAX_MANIFEST) == chain_raw,
            "original cold chain changed before export")
    for name, raw in payload.items():
        publish(args.output / name, raw)
    publish(args.output / "manifest.json", encoded(manifest) + b"\n")
    check_payload_directory(args.output, manifest)
    return {"manifest_sha256": sha256(read_regular(args.output / "manifest.json", MAX_MANIFEST)).hexdigest(),
            "source_files": source["file_count"], "scope": "transport_only_original_cold_execution"}


def import_inputs(args, client, runtime):
    from tools.generate_hia_native_observer import reference_image

    require(re.fullmatch(r"[0-9a-f]{64}", args.expected_transfer_sha256 or "") is not None,
            "producer job's exact transfer digest is required")
    raw = read_regular(args.transfer / "manifest.json", MAX_MANIFEST)
    require(sha256(raw).hexdigest() == args.expected_transfer_sha256,
            "transfer manifest differs from the producer job output")
    manifest = read_json(raw)
    payload = check_payload_directory(args.transfer, manifest)
    source = capture_committed_source(args.hepta, args.expected_hepta_source)
    validate_provenance(manifest, payload, args.expected_hepta_source, source, runtime)
    require(payload["observer-reference.bin"] == reference_image(),
            "selected source observer differs from the original admitted observer")
    index = relocated_index(manifest, payload, args.output)
    rows = manifest["native_inputs"]
    publish(args.output / "cold-report.json", payload[rows[0]["artifact"]])
    publish(args.output / "original-generations.json", payload[rows[1]["artifact"]])
    for number, row in enumerate(rows[2:], 1):
        publish(args.output / ("B" + str(number) + ".flat"), payload[row["artifact"]])
    publish(args.output / "cold-report.generations.json", encoded(index) + b"\n")
    admitted, binding = client.admit_installed_cold_compiler(
        args.hepta, args.output / "cold-report.json", args.expected_hepta_source)
    require(admitted.sources == manifest["native_contract_sources"],
            "imported cold contract differs from the original complete native closure")
    for key in ("domain", "source_head", "source_closure_sha256", "source_files",
                "cold_report_sha256", "compiler_sha256", "compiler_bytes", "qualification_granted_by_client"):
        require(binding[key] == manifest["native_binding"].get(key),
                "imported native binding differs from original: " + key)
    admitted.unchanged()
    require(capture_committed_source(args.hepta, args.expected_hepta_source) == source
            and client.source_identity(ROOT, args.expected_runtime_source) == runtime,
            "complete import source changed during admission")
    require(read_regular(args.transfer / "manifest.json", MAX_MANIFEST) == raw
            and check_payload_directory(args.transfer, manifest) == payload,
            "original transfer changed during import")
    receipt = {"schema": "hepta.runtime.hia-installed-native-import.v1", "passed": True,
        "transfer_sha256": args.expected_transfer_sha256, "runtime_source": runtime,
        "hepta_source_head": source["head"], "hepta_source_tree": source["tree"],
        "complete_source_files": source["file_count"], "native_binding": binding,
        "original_index_sha256": sha256(payload[rows[1]["artifact"]]).hexdigest(),
        "copied_cold_executed_again": False, "qualification_granted_by_transfer": False}
    publish(args.output / "import-receipt.json", encoded(receipt) + b"\n")
    return receipt


def build_store(args, client, runtime):
    """Run the existing public Store builder after complete native admission."""
    from tools.build_hia_native_store_release import build
    from tools.generate_hia_worker_evaluate_launcher import inventory
    from tools.hia_native_cold_chain import package_members

    source = capture_committed_source(args.hepta, args.expected_hepta_source)
    receipt_path = args.cold_inputs / "import-receipt.json"
    import_raw = read_regular(receipt_path, MAX_MANIFEST)
    imported = read_json(import_raw)
    require(imported.get("schema") == "hepta.runtime.hia-installed-native-import.v1"
            and imported.get("passed") is True
            and imported.get("transfer_sha256") == args.expected_transfer_sha256
            and imported.get("runtime_source") == runtime
            and imported.get("hepta_source_head") == source["head"]
            and imported.get("hepta_source_tree") == source["tree"]
            and imported.get("complete_source_files") == source["file_count"]
            and imported.get("copied_cold_executed_again") is False
            and imported.get("qualification_granted_by_transfer") is False,
            "Store build requires the actual matching complete import receipt")
    cold_report = args.cold_inputs / "cold-report.json"
    admitted, binding = client.admit_installed_cold_compiler(
        args.hepta, cold_report, args.expected_hepta_source)
    require(binding == imported["native_binding"], "Store cold input differs from the admitted import")
    package = build(args.output / "package", admitted.compiler, cold_report)
    # The existing HIA package reader rejects extent, mode, ordering, duplicate,
    # magic and trailing-byte errors. Its original 256 MiB bound is retained.
    package_raw = read_regular(package, 268435456)
    members = package_members(package_raw)
    roles = inventory()
    require(type(roles) is tuple and bool(roles) and len(roles) == len(set(roles))
            and set(roles) <= members.keys(),
            "source-built Store omitted or duplicated a current full-Worker role")
    admitted.unchanged()
    _, after_binding = client.admit_installed_cold_compiler(
        args.hepta, cold_report, args.expected_hepta_source)
    require(after_binding == binding
            and capture_committed_source(args.hepta, args.expected_hepta_source) == source
            and client.source_identity(ROOT, args.expected_runtime_source) == runtime
            and read_regular(receipt_path, MAX_MANIFEST) == import_raw
            and read_regular(package, 268435456) == package_raw,
            "source-built Store or complete construction inputs changed")
    result = {"schema": "hepta.runtime.hia-installed-store-build.v1", "passed": True,
        "hepta_source_head": source["head"], "hepta_source_tree": source["tree"],
        "runtime_source": runtime, "transfer_sha256": args.expected_transfer_sha256,
        "import_receipt_sha256": sha256(import_raw).hexdigest(), "native_binding": binding,
        "package": {"path": str(package), **pin(package_raw)}, "package_members": members,
        "current_worker_roles": [{"ordinal": i, "name": name, **members[name]}
                                 for i, name in enumerate(roles, 1)],
        "current_worker_role_count": len(roles),
        "build_orchestration": "existing_public_python_native_store_builder",
        "pure_native_distribution_tail_executed": False,
        "installed_worker_or_mcp_qualified": False}
    publish(args.output / "store-build-receipt.json", encoded(result) + b"\n")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("export", "import", "build-store"))
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--cold-chain", type=Path)
    parser.add_argument("--transfer", type=Path)
    parser.add_argument("--cold-inputs", type=Path)
    parser.add_argument("--expected-transfer-sha256")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "native input transfer requires isolated no-bytecode Python")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "native input transfer requires a genuine disposable GitHub-hosted job")
    os.umask(0o077)
    args.hepta = args.hepta.resolve(strict=True)
    args.output = args.output.absolute()
    require(args.output.is_relative_to(Path(os.environ["RUNNER_TEMP"]).resolve()),
            "transport outputs must be in the disposable runner's temporary directory")
    args.output.mkdir(mode=0o700)
    cache = args.output.with_name(args.output.name + ".import-cache")
    client, runtime = selected_client(args.hepta, args.expected_runtime_source,
                                      args.expected_hepta_source, cache)
    if args.action == "export":
        require(args.cold_chain is not None and args.transfer is None,
                "export requires the actual completed native chain")
        args.cold_chain = args.cold_chain.resolve(strict=True)
        result = export_inputs(args, client, runtime)
    elif args.action == "import":
        require(args.transfer is not None and args.cold_chain is None,
                "import requires the actual transferred input directory")
        args.transfer = args.transfer.absolute()
        result = import_inputs(args, client, runtime)
    else:
        require(args.cold_inputs is not None and args.cold_chain is None and args.transfer is None
                and re.fullmatch(r"[0-9a-f]{64}", args.expected_transfer_sha256 or "") is not None,
                "Store build requires explicitly admitted cold inputs and their producer digest")
        args.cold_inputs = args.cold_inputs.absolute()
        result = build_store(args, client, runtime)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
