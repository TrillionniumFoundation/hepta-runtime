"""Select and admit an explicit current Runtime/Hepta tuple without inheriting a gate.

The control workflow and the Runtime under test have separate Git identities.
The legacy Runtime native jobs keep their original source and compiler profile.
The current installed consumers use the sole-parent F/D distribution profile.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback


RUNTIME_REPOSITORY = "TrillionniumFoundation/hepta-runtime"
HEPTA_REPOSITORY = "TrillionniumFoundation/Hepta"
PROFILE = "native-mode8-v1"
TUPLE_PATH = ".github/hia-current-native-source-tuple.json"
ORIGINAL_WORKFLOW = ".github/workflows/hia-runtime-native.yml"
ORIGINAL_WORKFLOW_PIN = "b4091144aa2af4400bf43140f94317d57f1d1aa76770b3f663dac5b626b9ba91"
ORIGINAL_JOBS_PIN = "06f955134e7253fc89eb4b20f5b5b1c73bc572b9cb9e76173f961f7bbae9187b"
ORIGINAL_SHARD = ".github/workflows/hia-runtime-original-shard.yml"
ORIGINAL_SHARD_BLOB = "eced676fc198d6e1c2c15868b5c920b9f270cc2d"
CURRENT_WRAPPER = ".github/workflows/hia-current-native-original-runtime.yml"
CURRENT_SHARD = ".github/workflows/hia-current-native-original-shard.yml"
TRANSPORT_DERIVATION = ".github/scripts/hia_native_collector_workflow.py"
TRANSPORT_DERIVATION_SHA256 = '51046106a61534faea8a69d053e6e500953c48700daee06724e04e5b5e821677'
ORIGINAL_HEAD = "${{ github.event.pull_request.head.sha || github.sha }}"
SELECTED_HEAD = "${{ inputs.runtime-source }}"
ORIGINAL_COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
DELIVERY = tuple("native/bootstrap/linux-x86_64/bin/" + name for name in (
    "hia-cold-build", "hia-cold-process-owner", "hia-cold-qualification-driver",
    "hia-independent-subprocess", "hia-seed-assembly", "hia-seed-backend",
    "hia-seed-filter-pack", "hia-seed-projector")) + (
    "native/bootstrap/linux-x86_64/manifest.json",
    "native/frontend/linux-x86_64/bin/hia-native-distribution",
    "native/frontend/linux-x86_64/bin/hia-subprocess-wheel",
    "native/frontend/linux-x86_64/manifest.json",
    "native/frontend/linux-x86_64/sources.hiasxm")
CONSUMERS = ("tests/hia_current_native_acceptance.py", "tests/hia_current_native_jobs_v1.py",
             "tests/hia_native_helper_mcp_integration.py", "tests/hia_installed_public_jobs_integration.py")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def hex_value(value, length):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None and set(value) != {"0"}


def read_file(path, maximum=1 << 30, *, keep=True):
    """Read one held regular FD; verify its entire no-follow parent chain again."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "absolute ordinary path required")
    directories, bindings, leaf = [], [], None
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                        s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    try:
        directories.append(os.open("/", flags | os.O_DIRECTORY))
        for name in path.parts[1:-1]:
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=directories[-1])
            before = os.fstat(fd)
            bindings.append((directories[-1], name, fd, (before.st_dev, before.st_ino, before.st_mode)))
            directories.append(fd)
        leaf = os.open(path.name, flags, dir_fd=directories[-1])
        before = os.fstat(leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.getuid() and 0 <= before.st_size <= maximum,
                "file kind, ownership, link count or complete-byte bound differs: " + str(path))
        sha, git = hashlib.sha256(), hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
        blocks, size = [], 0
        while data := os.read(leaf, 262144):
            size += len(data)
            require(size <= maximum, "file grew beyond its complete-byte bound")
            sha.update(data)
            git.update(data)
            if keep:
                blocks.append(data)
        require(size == before.st_size and fields(os.fstat(leaf)) == fields(before)
                and fields(os.stat(path.name, dir_fd=directories[-1], follow_symlinks=False)) == fields(before),
                "file changed during complete FD readback")
        for parent, name, fd, expected in bindings:
            actual = os.stat(name, dir_fd=parent, follow_symlinks=False)
            held = os.fstat(fd)
            require((actual.st_dev, actual.st_ino, actual.st_mode) == expected
                    and (held.st_dev, held.st_ino, held.st_mode) == expected,
                    "file parent path changed during complete FD readback")
        return {"bytes": size, "sha256": sha.hexdigest(), "git_blob": git.hexdigest(),
                "mode": stat.S_IMODE(before.st_mode)}, b"".join(blocks) if keep else None
    finally:
        if leaf is not None:
            os.close(leaf)
        for fd in reversed(directories):
            os.close(fd)


def save(path, value):
    path = Path(path)
    raw = encoded(value)
    temporary = path.with_name(path.name + ".pending")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        actual, readback = read_file(path, max(65536, len(raw)))
        require(readback == raw, "report physical readback differs")
        return actual
    except BaseException:
        # Retain the unpublished temporary if publication itself failed.
        raise


def git(root, *arguments, timeout=30):
    before = time.monotonic()
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *arguments],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"})
    require(time.monotonic() - before < timeout and result.returncode == 0,
            "Git command failed or returned after its observation deadline: " + repr(arguments))
    return result.stdout


def source_identity(root, expected):
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and hex_value(expected, 40), "invalid canonical source selection")
    identity = git(root, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    require(len(identity) == 2 and identity[0] == expected and hex_value(identity[1], 40), "selected source HEAD differs")
    require(not git(root, "status", "--porcelain=v1", "--untracked-files=all"), "selected source is not clean")
    return {"commit": expected, "tree": identity[1]}


def complete_source(root, expected):
    identity = source_identity(root, expected)
    rows, count, total = {}, 0, 0
    for entry in git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, kind, expected_blob = metadata.decode().split()
        name = name.decode("utf-8")
        require(kind == "blob" and mode in {"100644", "100755"} and not name.startswith("/")
                and all(part not in {"", ".", ".."} for part in name.split("/")), "nonordinary tracked source")
        actual, _ = read_file(Path(root) / name, keep=False)
        require(actual["git_blob"] == expected_blob and actual["mode"] == int(mode, 8) & 0o777,
                "actual source bytes or mode differ from Git: " + name)
        rows[name] = actual
        count += 1
        total += actual["bytes"]
        require(count <= 100000 and total <= 8 << 30, "complete source inventory exceeded its explicit bound")
    require(rows and source_identity(root, expected) == identity, "source identity changed during full inventory")
    return {**identity, "files": count, "bytes": total, "inventory_sha256": digest(encoded(rows)),
            "full_gitblob_sha256_mode_readback": True}, rows


def resolve_tuple(value, runtime_head):
    """Resolve the checked-in authoring marker to this exact control commit."""
    require(type(value) is dict and hex_value(runtime_head, 40), "invalid tuple resolution")
    result = dict(value)
    require(result.get("runtime_source") == "event-head", "current product must select its own event HEAD")
    result["runtime_source"] = runtime_head
    return result


def validate_tuple(value, *, allow_hold=False):
    require(type(value) is dict and set(value) == {"schema", "state", "runtime_repository", "hepta_repository",
        "runtime_source", "hepta_source", "hepta_distribution", "worker_install_result_profile",
        "hepta_source_tree", "hepta_distribution_tree", "catalog_relation", "runtime_catalog", "hepta_catalog", "delivery"},
            "current tuple has unknown or missing fields")
    require(value["schema"] == "hepta.runtime.current-native-ci-tuple.v1"
            and value["runtime_repository"] == RUNTIME_REPOSITORY and value["hepta_repository"] == HEPTA_REPOSITORY
            and value["worker_install_result_profile"] == PROFILE
            and value["catalog_relation"] == "identical-current-source-catalogs", "current tuple scope differs")
    for key in ("runtime_source", "hepta_source", "hepta_source_tree"):
        require(hex_value(value[key], 40), "current tuple needs a complete " + key)
    for key in ("runtime_catalog", "hepta_catalog"):
        row = value[key]
        require(type(row) is dict and set(row) == {"bytes", "sha256"} and type(row["bytes"]) is int
                and 0 < row["bytes"] <= 1 << 20 and hex_value(row["sha256"], 64), "invalid full catalog pin")
    require(encoded(value["runtime_catalog"]) == encoded(value["hepta_catalog"]),
            "current source catalogs must select identical complete bytes")
    if value["state"] == "HOLD_MISSING_DERIVED_DISTRIBUTION":
        require(value["hepta_distribution"] is None and value["hepta_distribution_tree"] is None
                and value["delivery"] == [] and allow_hold,
                "a missing current D cannot be inherited from an earlier qualification")
        return False
    require(value["state"] == "READY_FOR_EXECUTION" and hex_value(value["hepta_distribution"], 40)
            and hex_value(value["hepta_distribution_tree"], 40)
            and value["hepta_distribution"] != value["hepta_source"], "current F/D selection is not ready")
    require(type(value["delivery"]) is list and len(value["delivery"]) == len(DELIVERY), "all thirteen delivery inputs are required")
    names = set()
    for row in value["delivery"]:
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256", "git_blob", "git_mode"}, "invalid delivery input fields")
        name = row["path"]
        require(type(name) is str and name in DELIVERY and name not in names, "duplicate or foreign delivery input")
        require(type(row["bytes"]) is int and 0 < row["bytes"] <= 64 << 20
                and hex_value(row["sha256"], 64) and hex_value(row["git_blob"], 40)
                and row["git_mode"] == ("100755" if "/bin/" in name else "100644"), "delivery content or Git mode is invalid")
        names.add(name)
    require(names == set(DELIVERY), "delivery source set is incomplete")
    return True


def validate_requested(value, event, requested):
    require(event in {"push", "workflow_dispatch"}, "unsupported current-native trigger")
    keys = ("runtime_source", "hepta_source", "hepta_distribution")
    if event == "workflow_dispatch":
        require(all(hex_value(requested[key], 40) for key in keys), "manual dispatch requires all three complete commits")
        require(all(requested[key] == value[key] for key in keys), "manual selection must match the reviewed current tuple")
    else:
        require(all(requested[key] in {"", None} for key in keys), "automatic event supplied an unreviewed override")


def validate_original_wrapper(control, runtime):
    original_pin, original = read_file(Path(runtime) / ORIGINAL_WORKFLOW, 1 << 20)
    wrapper_pin, wrapper = read_file(Path(control) / CURRENT_WRAPPER, 1 << 20)
    derivation_pin, derivation = read_file(Path(control) / TRANSPORT_DERIVATION, 1 << 20)
    require(derivation_pin["sha256"] == TRANSPORT_DERIVATION_SHA256, "reviewed complete transport derivation differs")
    namespace = {"__name__": "_reviewed_complete_native_transport"}
    exec(compile(derivation, TRANSPORT_DERIVATION, "exec"), namespace)
    original, regular_selection = namespace["regular_materializer_original"](original)
    require(digest(original) == ORIGINAL_WORKFLOW_PIN, "Runtime original workflow differs from the reviewed baseline")
    original_wrapper = namespace["transform"]("runtime", wrapper, inverse=True)
    body = original_wrapper[original_wrapper.index(b"jobs:\n"):]
    require(body.count(SELECTED_HEAD.encode()) == original[original.index(b"jobs:\n"):].count(ORIGINAL_HEAD.encode()),
            "original source-parameter substitutions are incomplete")
    restored = body.replace(SELECTED_HEAD.encode(), ORIGINAL_HEAD.encode())
    require(digest(restored) == ORIGINAL_JOBS_PIN and restored == original[original.index(b"jobs:\n"):],
            "original Runtime jobs, budgets, assertions or retention changed")
    for root in (control, runtime):
        actual, original_shard = read_file(Path(root) / ORIGINAL_SHARD, 1 << 20)
        require(actual["git_blob"] == ORIGINAL_SHARD_BLOB, "nested original shard workflow changed")
        _, current_shard = read_file(Path(root) / CURRENT_SHARD, 1 << 20)
        require(namespace["transform"]("shard", current_shard, inverse=True) == original_shard,
                "complete transport changed nested original jobs, budgets or assertions")
    return {"original": original_pin, "wrapper": wrapper_pin, "original_jobs_sha256": ORIGINAL_JOBS_PIN,
            "regular_workflow_selection": regular_selection,
            "original_compiler_scope": ORIGINAL_COMPILER, "prepare_seconds": 900, "collect_seconds": 900,
            "original_native_partitions": 11, "original_rust_groups": 8,
            "original_pipeline_argv_and_assertions_preserved": True,
            "historical_observer_implementations_executed_unchanged": False,
            "observer_profile": "hepta.runtime.current-source-observers.v2",
            "whole_pipeline_qualified_by_source_admission": False,
            "transport_profile": "complete-native-transport-v1", "transport_derivation": derivation_pin,
            "complete_upstream_artifacts_still_required": 12}


def validate_distribution_delta(root, source, distribution):
    parents = git(root, "show", "-s", "--format=%P", distribution).decode().strip().split()
    require(parents == [source], "current distribution does not have exactly the selected F as its sole parent")
    fields = git(root, "diff-tree", "--no-commit-id", "--name-status", "-r", "-z", source, distribution).split(b"\0")
    require(fields[-1:] == [b""] and len(fields[:-1]) % 2 == 0, "invalid F/D Git delta")
    changed = {}
    for operation, raw_name in zip(fields[0:-1:2], fields[1:-1:2]):
        name = raw_name.decode("utf-8")
        require(operation in {b"A", b"M"} and name in DELIVERY and name not in changed,
                "current D changes source outside its explicit derived inputs")
        changed[name] = operation.decode()
    require({"native/bootstrap/linux-x86_64/manifest.json", "native/frontend/linux-x86_64/manifest.json"} <= set(changed),
            "current D did not refresh both actual source-bound manifests")
    return changed


def admit(control, runtime, hepta, selection):
    require(selection["status"] == "SELECTED_NOT_QUALIFIED", "the selection is not an executable current tuple")
    value = selection["tuple"]
    validate_tuple(value)
    require(source_identity(control, selection["control_source"]["commit"]) == selection["control_source"],
            "control workflow source changed after selection")
    tuple_pin, tuple_raw = read_file(Path(control) / TUPLE_PATH, 65536)
    require(tuple_pin == selection["tuple_pin"]
            and tuple_pin["git_blob"] == git(control, "rev-parse", "HEAD:" + TUPLE_PATH).decode().strip()
            and encoded(resolve_tuple(strict_json(tuple_raw), selection["control_source"]["commit"])) == encoded(value),
            "selection was not produced by this exact reviewed current tuple")
    runtime_identity, runtime_files = complete_source(runtime, value["runtime_source"])
    hepta_identity, hepta_files = complete_source(hepta, value["hepta_distribution"])
    changes = validate_distribution_delta(hepta, value["hepta_source"], value["hepta_distribution"])
    source_tree = git(hepta, "rev-parse", value["hepta_source"] + "^{tree}").decode().strip()
    require(source_tree == value["hepta_source_tree"]
            and hepta_identity["tree"] == value["hepta_distribution_tree"], "selected F/D tree differs")
    for row in value["delivery"]:
        actual = hepta_files[row["path"]]
        require(all(actual[key] == row[key] for key in ("bytes", "sha256", "git_blob"))
                and actual["mode"] == int(row["git_mode"], 8) & 0o777, "complete derived input differs: " + row["path"])
    for name, files, key in (("src/mcp/hia_tool_catalog.json", runtime_files, "runtime_catalog"),
                             ("docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", hepta_files, "hepta_catalog")):
        require({field: files[name][field] for field in ("bytes", "sha256")} == value[key], "explicit source catalog differs")
    runtime_catalog, runtime_catalog_bytes = read_file(Path(runtime) / "src/mcp/hia_tool_catalog.json", 1 << 20)
    hepta_catalog, hepta_catalog_bytes = read_file(Path(hepta) / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
    require(runtime_catalog == runtime_files["src/mcp/hia_tool_catalog.json"]
            and hepta_catalog == hepta_files["docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"]
            and runtime_catalog_bytes == hepta_catalog_bytes, "physical current catalog bytes changed or differ")
    require(all(name in runtime_files for name in CONSUMERS), "selected Runtime lacks an original current consumer")
    return {"schema": "hepta.runtime.current-native-ci-admission.v1", "status": "ADMITTED_NOT_QUALIFIED",
            "control_source": selection["control_source"], "tuple": value,
            "sources": {"runtime": runtime_identity, "hepta_distribution": hepta_identity,
                        "hepta_source": {"commit": value["hepta_source"], "tree": source_tree}},
            "distribution_changes": changes, "delivery": value["delivery"],
            "original_runtime_workflow": validate_original_wrapper(control, runtime),
            "runtime_consumers": {name: runtime_files[name] for name in CONSUMERS},
            "source_catalogs": {"runtime": value["runtime_catalog"], "hepta": value["hepta_catalog"],
                                "bytes_identical": True, "route_scopes_remain_distinct": True},
            "inherited_qualification": False}


def github_values(path, values):
    if path is None:
        return
    with Path(path).open("a", encoding="utf-8") as stream:
        for name, value in values.items():
            require(re.fullmatch("[a-z_]+", name) is not None and type(value) is str
                    and "\n" not in value and "\r" not in value, "unsafe GitHub output")
            stream.write(name + "=" + value + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    select = commands.add_parser("select")
    select.add_argument("--control-source", type=Path, required=True)
    select.add_argument("--expected-control-source", required=True)
    select.add_argument("--event", choices=("push", "workflow_dispatch"), required=True)
    for name in ("runtime-source", "hepta-source", "hepta-distribution"):
        select.add_argument("--requested-" + name, default="")
    select.add_argument("--github-output", type=Path)
    select.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("admit")
    for name in ("control-source", "runtime-source", "hepta", "selection", "output"):
        verify.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "current CI admission requires Python -I -B without optimized assertions")
    os.umask(0o077)
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not args.output.exists(), "retain the original admission outcome instead of replacing it")
    report = {"schema": "hepta.runtime.current-native-ci-selection.v1", "status": "HOLD", "qualified": False}
    try:
        if args.command == "select":
            identity = source_identity(args.control_source, args.expected_control_source)
            pin, raw = read_file(args.control_source.absolute() / TUPLE_PATH, 65536)
            require(pin["git_blob"] == git(args.control_source, "rev-parse", "HEAD:" + TUPLE_PATH).decode().strip(),
                    "tuple bytes are not from the actual control source")
            authored = strict_json(raw)
            value = resolve_tuple(authored, identity["commit"])
            ready = validate_tuple(value, allow_hold=True)
            report.update(control_source=identity, tuple=value, tuple_pin=pin, event=args.event,
                          runtime_selection="event-head resolved to the full current control commit")
            validate_requested(value, args.event, {key: getattr(args, "requested_" + key)
                               for key in ("runtime_source", "hepta_source", "hepta_distribution")})
            require(ready, "the actual current D and all thirteen derived pins are still missing")
            report["status"] = "SELECTED_NOT_QUALIFIED"
            github_values(args.github_output, {key: value[key] for key in
                          ("runtime_source", "hepta_source", "hepta_distribution")})
        else:
            _, raw = read_file(args.selection.absolute(), 1 << 20)
            report = admit(args.control_source.absolute(), args.runtime_source.absolute(),
                           args.hepta.absolute(), strict_json(raw))
    except BaseException as error:
        report.update(status="HOLD", error=repr(error), traceback=traceback.format_exc())
    actual = save(args.output.absolute(), report)
    print(json.dumps({"status": report["status"], "report": str(args.output), **actual}, sort_keys=True), flush=True)
    return int(report["status"] == "HOLD")


if __name__ == "__main__":
    raise SystemExit(main())
