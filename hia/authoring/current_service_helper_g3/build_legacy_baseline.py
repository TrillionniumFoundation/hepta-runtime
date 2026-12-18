# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Collect one fresh legacy helper baseline for an exact current Runtime tree.

The retained NativeBuild and build_linux_helper run unchanged.  This collector
adds complete Git/source and raw-output custody; it does not select a different
compiler, relax a deadline, reuse a previous output directory, or publish a
current-G3 image profile.  Run in a fresh isolated Python process.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import time
import traceback

LEGACY = {"commit": "d3e2c90173cf733e42b299d0c4274df4b593a12f",
          "tree": "8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49"}
GENERATION = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
HELPER = {"bytes": 977536, "sha256": "71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21"}
REFERENCE = {"bytes": 6019, "sha256": "39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1"}
REFERENCE_PATH = "authoring/public_hia_service_default_v1/reference_service_inspect.py"
LAYOUTS = {
    "actor": {"child": "host_health_probe_child", "admission": "ssh_request_admission",
              "core": "ssh_shared_owner", "io": "service_status_capture_io", "future": "ssh_capture_future"},
    "helper": {name: "service_status_" + name for name in ("command", "controller", "observation")},
}


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def file_identity(path, *, content=False):
    """Read an unchanged canonical regular file, including empty original logs."""
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "regular canonical single-link file required: " + str(path))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: tuple(getattr(value, key) for key in fields)
    digest, blob = hashlib.sha256(), hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    chunks, length = [], 0
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), "file changed before capture")
        while True:
            raw = os.read(fd, 1 << 20)
            if not raw:
                break
            digest.update(raw); blob.update(raw); length += len(raw)
            if content:
                chunks.append(raw)
            require(length <= before.st_size, "file grew during capture")
        require(length == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "file changed during capture")
    finally:
        os.close(fd)
    row = {"bytes": length, "sha256": digest.hexdigest(), "git_blob": blob.hexdigest(),
           "mode": "100755" if before.st_mode & 0o111 else "100644"}
    return (row, b"".join(chunks)) if content else row


def read(path):
    return file_identity(path, content=True)[1]


def document(path):
    return json.loads(read(path), object_pairs_hook=unique)


def short_pin(path):
    value = file_identity(path)
    return {key: value[key] for key in ("bytes", "sha256")}


def write_new(path, value):
    raw = value if type(value) is bytes else encode(value)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {"path": str(path), **pin(raw)}


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True,
                          capture_output=True, timeout=30).stdout


def source_capture(runtime, expected):
    """Verify every tracked Runtime file against HEAD, ignoring no index flags."""
    require(set(expected) == {"commit", "tree"} and all(
        type(value) is str and re.fullmatch("[0-9a-f]{40}", value) for value in expected.values()),
        "exact Runtime commit and tree required")
    root = Path(git(runtime, "rev-parse", "--show-toplevel").decode().strip()).resolve(strict=True)
    actual = {"commit": git(root, "rev-parse", "HEAD").decode().strip(),
              "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}
    require(actual == expected, "Runtime Git identity differs")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "Runtime tracked or untracked source differs")
    files = {}
    for row in git(root, "ls-tree", "-rz", "HEAD").split(b"\0"):
        if not row:
            continue
        metadata, encoded_name = row.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        name = encoded_name.decode("utf-8")
        require(kind == "blob" and mode in ("100644", "100755")
                and not Path(name).is_absolute() and ".." not in Path(name).parts,
                "unsupported Runtime Git source entry")
        identity = file_identity(root / name)
        require(identity["git_blob"] == oid and identity["mode"] == mode,
                "Runtime physical bytes or mode differ: " + name)
        files[name] = identity
    require(files and runtime.is_relative_to(root), "complete Runtime source domain required")
    return {"schema": "hepta.runtime.legacy-helper.complete-runtime-source.v1",
            "runtime": actual, "git_root": str(root),
            "hia_root": runtime.relative_to(root).as_posix(), "files": files}


def raw_inventory(root):
    files = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            require(path.resolve(strict=True) == path, "raw output directory escaped")
            continue
        files[path.relative_to(root).as_posix()] = file_identity(path)
    return files


def inventory_unchanged(root, before, *, additions=()):
    """Bind the whole output domain before and after semantic validation."""
    after = raw_inventory(root)
    require(set(after) == set(before) | set(additions)
            and not set(before).intersection(additions)
            and all(after[name] == identity for name, identity in before.items()),
            "complete raw baseline outputs changed during validation")
    return after


def validate_qualifications(helper, expected_helper_pin=HELPER):
    """Reopen the actual original rows, preserving their original acceptance."""
    require(type(expected_helper_pin) is dict and set(expected_helper_pin) == {"bytes", "sha256"}
            and type(expected_helper_pin["bytes"]) is int and expected_helper_pin["bytes"] > 0
            and type(expected_helper_pin["sha256"]) is str
            and re.fullmatch("[0-9a-f]{64}", expected_helper_pin["sha256"])
            and short_pin(helper / "service-status-helper") == expected_helper_pin,
            "actual helper executable differs from the explicit expected pin")
    qualifications, results = {}, {}
    for name in ("policy", "observation", "actual"):
        path = helper / name / "RESULT.json"
        raw = read(path)
        results[name] = json.loads(raw, object_pairs_hook=unique)
        qualifications[name] = {"path": str(path), **pin(raw), "result": results[name]}
    policy, observation, actual = (results[name] for name in ("policy", "observation", "actual"))
    rows = document(helper / "policy/observations.json")
    require(type(rows) is list and len(rows) == 328 and policy.get("cases") == 328
            and policy.get("exact") is True and policy.get("native_image_executed") is True
            and policy.get("semantic_fallback") is False
            and all(row.get("exact") is True and row["actual"] == row["expected"] for row in rows)
            and policy["observations_sha256"] == short_pin(helper / "policy/observations.json")["sha256"],
            "complete original 328 policy rows differ")
    for name, count in (("observations.jsonl", 490), ("controls.jsonl", 36)):
        raw = read(helper / "observation" / name)
        require(pin(raw) == observation["files"][name], "original observation raw pin differs")
        observed = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
        require(len(observed) == count, "complete original observation count differs")
        if name == "observations.jsonl":
            require(all(row["exact_value"] is True and row["exact_canonical"] is True
                and json.loads(row["actual_utf8"], object_pairs_hook=unique) == row["expected"]
                and row["actual_utf8"] == json.dumps(row["expected"], ensure_ascii=False,
                    sort_keys=True, separators=(",", ":")) for row in observed),
                "actual original observation rows differ")
        else:
            require(all(row["returned"] == (0xfffffffe if row["case"] == "capacity" else 0xffffffff)
                for row in observed), "original observation refusal differs")
    require(set(observation["files"]) == {"observations.jsonl", "controls.jsonl"}
            and observation.get("exact_original_observations") == 490
            and observation.get("admission_controls") == 36 and observation.get("passed") is True
            and observation.get("native_image_executed") is True
            and observation.get("semantic_python_fallback") is False
            and observation.get("original_sha256") == REFERENCE["sha256"],
            "complete original observation qualification differs")
    actual_root = helper / "actual"
    differential_paths = sorted(path for path in actual_root.glob("*.json")
        if path.name not in ("RESULT.json", "cancel.json", "output-owner-closed.json", "invalid.json"))
    require(len(differential_paths) == 12, "complete twelve actual differentials required")
    for path in differential_paths:
        row = document(path)
        native, original = bytes.fromhex(row["native_stdout_hex"]), bytes.fromhex(row["original_stdout_hex"])
        expected = json.loads(original, object_pairs_hook=unique)
        require(row["exact_value"] is True and row["exact_canonical"] is True
                and row["original_return"] == row["native_return"] == 0
                and json.loads(native, object_pairs_hook=unique) == expected
                and native == json.dumps(expected, ensure_ascii=False,
                    sort_keys=True, separators=(",", ":")).encode(),
                "complete actual helper differential differs")
    invalid = document(actual_root / "invalid.json")
    require(type(invalid) is list and len(invalid) == 4
            and all(row["returncode"] == 64 and row["stdout_hex"] == "" for row in invalid),
            "all four original invalid requests must be retained")
    for key, name in (("cancellation", "cancel.json"), ("output_owner_closed", "output-owner-closed.json")):
        row = document(actual_root / name)
        require(row == actual[key] and row["original_child_gone"] is True
                and row["native_return"] == 130, "complete original helper lifecycle differs")
    require(actual.get("original_differentials") == 12 and actual.get("invalid_requests") == 4
            and actual.get("all_exact_values") is True and actual.get("all_exact_canonical") is True
            and actual.get("actual_systemctl_executed") is True and actual.get("dynamic_capture") is True
            and actual.get("application_capture_byte_cap") is None
            and actual.get("native_image_executed") is True and actual.get("semantic_python_fallback") is False
            and actual["pins"] == {"helper": expected_helper_pin["sha256"], "original": REFERENCE["sha256"]}
            and all(row.get("public_route_qualified") is False for row in results.values()),
            "complete original helper qualification or scope differs")
    return qualifications


def collect(args):
    require(sys.flags.optimize == 0 and platform.system() == "Linux" and platform.machine() == "x86_64",
            "original assertions and Linux x86-64 required")
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(hepta),
            "fresh baseline output outside both source trees required")
    expected = {"commit": args.expected_runtime_commit, "tree": args.expected_runtime_tree}
    before = source_capture(runtime, expected)
    collector_path = Path(__file__).resolve(strict=True)
    collector_bytes = read(collector_path)
    require(not output.is_relative_to(Path(before["git_root"])), "baseline output must be outside Runtime Git root")
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    report = {"schema": "hepta.runtime.service-helper.fresh-legacy-baseline.v1", "passed": False,
              "runtime": expected, "collector_source": {"path": str(collector_path), **pin(collector_bytes)},
              "scope": {"legacy_compiler": True, "current_G3_images": False,
              "matching_source_cold_qualified": False, "public_route_qualified": False,
              "whole_public_graph_current": False}}
    try:
        before_ref = write_new(output / "runtime-source.before.json", before)
        write_new(output / "collector.source.py", collector_bytes)
        require(short_pin(runtime / REFERENCE_PATH) == REFERENCE, "whole original reference differs")
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(runtime / "scripts"))
        import hia_native_build as native
        import public_hia_service_build as retained
        require(Path(native.__file__).resolve() == runtime / "scripts/hia_native_build.py"
                and Path(retained.__file__).resolve() == runtime / "scripts/public_hia_service_build.py"
                and {"commit": native.HEPTA_COMMIT, "tree": native.HEPTA_TREE} == LEGACY
                and native.HEPTA_GENERATION_SHA256 == GENERATION,
                "original legacy build owners differ")
        build = native.NativeBuild(hepta, output / "build")
        compiler = build.bootstrap()
        bootstrap_root = output / "build/bootstrap"
        initial_bootstrap = raw_inventory(bootstrap_root)
        bootstrap = document(bootstrap_root / "bootstrap.json")
        require(bootstrap["schema"] == "hepta.runtime.native-bootstrap.v1"
                and bootstrap["dependency"] == build.identity
                and bootstrap["qualification"] == "development_fixed_point"
                and bootstrap["matching_source_cold_qualified"] is False
                and bootstrap["generation_sha256"] == GENERATION
                and len(bootstrap["generation_receipts"]) == 3
                and compiler == bootstrap_root / "B3.image.bin"
                and all(short_pin(bootstrap_root / (name + ".image.bin"))["sha256"] == GENERATION
                        for name in ("B1", "B2", "B3")), "fresh original three generations differ")
        binary, construction = retained.build_linux_helper(runtime, build, output)
        initial_raw = raw_inventory(output)
        area = output / "public-service-helper-fresh"
        require(document(area / "BUILD.json") == construction and short_pin(binary) == HELPER
                and construction["fresh_module_compiles"] == construction["runtime_hia_image_instances"] == 8
                and construction["compiler_image_sha256"] == GENERATION
                and construction["public_route_qualified"] is False,
                "original complete eight-image helper construction differs")
        require(len(construction["processes"]) == 2, "original two constructor processes required")
        manifests = {}
        for index, (part, layout) in enumerate(LAYOUTS.items()):
            process = construction["processes"][index]
            require(document(area / (part + ".process.json")) == process
                    and process["timeout_seconds"] == 600 and process["returncode"] == 0
                    and process["timed_out"] is False
                    and all(short_pin(area / (part + "." + stream)) == process[stream]
                            for stream in ("stdout", "stderr")), "actual original constructor process differs")
            details = document(area / part / "BUILD.json")
            require(details == construction[part] and set(details["members"]) == set(layout),
                    "original complete constructor image domain differs")
            for name in ("B1.image.bin", "B2.image.bin", "B3.image.bin", "bootstrap.json"):
                require(read(area / part / "build/bootstrap" / name) == read(bootstrap_root / name),
                        "child constructor did not retain the complete original bootstrap")
            for label, stem in layout.items():
                member = details["members"][label]
                name = ("service-probe-" if part == "actor" else "service-status-") + label
                folder = area / part / "build/modules" / name
                manifest_path = folder / "manifest.json"
                manifest = document(manifest_path)
                image = folder / manifest["image"]
                source = folder / manifest["source"]
                require(short_pin(manifest_path) == member["manifest"]
                        and short_pin(source) == member["source"] == short_pin(runtime / "native" / (stem + ".hepta"))
                        and short_pin(image) == member["image"] == short_pin(area / part / (label + ".bin"))
                        and manifest["compiler_commit"] == LEGACY["commit"]
                        and manifest["compiler_sha256"] == GENERATION
                        and manifest["source_sha256"] == member["source"]["sha256"]
                        and manifest["image_sha256"] == member["image"]["sha256"]
                        and manifest["standalone"] is None and manifest["buffer_profile"] == "history.v1",
                        "actual original source/image/manifest relation differs")
                manifests[part + "/" + label] = {"path": str(manifest_path), **short_pin(manifest_path)}
        require(all(short_pin(runtime / name) == identity for name, identity in construction["source_inputs"].items()),
                "original copied inputs changed after construction")
        qualifications = validate_qualifications(area / "helper")
        policy = qualifications["policy"]["result"]
        observation = qualifications["observation"]["result"]
        require(policy["command_manifest"] == manifests["helper/command"]["sha256"]
                and policy["controller_manifest"] == manifests["helper/controller"]["sha256"]
                and observation["manifest_sha256"] == manifests["helper/observation"]["sha256"]
                and observation["native_image_sha256"] == construction["helper"]["members"]["observation"]["image"]["sha256"]
                and observation["source_sha256"] == construction["helper"]["members"]["observation"]["source"]["sha256"],
                "original policy or observation executed a different admitted member")
        build._recheck()
        after = source_capture(runtime, expected)
        require(after == before, "complete Runtime source changed during baseline")
        require(read(collector_path) == collector_bytes, "collector source changed during baseline")
        after_ref = write_new(output / "runtime-source.after.json", after)
        bootstrap_files = {name: {key: value[key] for key in ("bytes", "sha256")}
                           for name, value in inventory_unchanged(bootstrap_root, initial_bootstrap).items()}
        raw_files = inventory_unchanged(output, initial_raw, additions=("runtime-source.after.json",))
        inventory_ref = write_new(output / "RAW_OUTPUTS.json", {
            "schema": "hepta.runtime.legacy-helper.raw-output-inventory.v1", "files": raw_files,
            "excluded_self_and_final_receipt": ["RAW_OUTPUTS.json", "BASELINE.json"],
            "all_original_files_retained": True})
        # Reopen all captured outputs; summaries never substitute missing raw rows.
        inventory_unchanged(output, raw_files, additions=("RAW_OUTPUTS.json",))
        require(short_pin(output / "RAW_OUTPUTS.json") ==
                {key: inventory_ref[key] for key in ("bytes", "sha256")},
                "raw baseline inventory changed before publication")
        report.update(passed=True, compiler_dependency=build.identity,
            construction=construction, executable=short_pin(binary), bootstrap=bootstrap_files,
            qualifications=qualifications, original_manifests=manifests,
            runtime_source_before=before_ref, runtime_source_after=after_ref,
            raw_output_inventory=inventory_ref, fresh_output_directory=True,
            original_constructor_stage_timeouts_seconds=[600, 600],
            native_module_compile_count=8, fresh_bootstrap_generations=3,
            original_native_qualification_bodies_executed=True,
            elapsed_ns=time.monotonic_ns() - started)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        report["elapsed_ns"] = time.monotonic_ns() - started
        raise
    finally:
        write_new(output / "BASELINE.json", report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-commit", required=True)
    parser.add_argument("--expected-runtime-tree", required=True)
    report = collect(parser.parse_args())
    print(json.dumps({key: report[key] for key in ("schema", "passed", "runtime", "scope")}), flush=True)


if __name__ == "__main__":
    main()
