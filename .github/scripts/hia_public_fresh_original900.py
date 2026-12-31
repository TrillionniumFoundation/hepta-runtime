#!/usr/bin/env python3
"""Schedule frozen original authors and the complete 900-second public build.

This controller is separate from the three immutable tested checkouts. Its
orchestration job includes fresh prerequisite production and artifact retention;
the public construction has its own unchanged absolute 900-second deadline.
It does not qualify the final current Core union, installation, or Rust runtime.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shlex
import stat
import subprocess
import sys
import time

SOURCES = {
    "runtime": ("dfde54117fe8193fd5f103963cc32adbf8abd282", "d9d142cd8a35dfc40fae7ccecc21ad00d81bca46"),
    "core": ("1419c7764ec2dbcb469ed55aa0055104289b3b2a", "85021805cc3e41da710240f8bab73e0318441852"),
    "legacy": ("d3e2c90173cf733e42b299d0c4274df4b593a12f", "8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49"),
}
B3_SHA256 = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
NATIVE_SECONDS = 900
CHILD_BUDGETS = {"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3}
PHYSICAL = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".next")
    with temporary.open("xb") as stream:
        stream.write(encoded(value))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def physical(info):
    return tuple(getattr(info, key) for key in PHYSICAL)


def captured(path, retain=None):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical ordinary file required")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "ordinary single-link file required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    copy = None
    try:
        require(physical(os.fstat(descriptor)) == physical(before), "file changed before full capture")
        sha256 = hashlib.sha256()
        git_blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + bytes([0]))
        size = 0
        if retain is not None:
            retain.parent.mkdir(parents=True, exist_ok=True)
            copy = retain.open("xb")
        while True:
            raw = os.read(descriptor, 1 << 20)
            if not raw:
                break
            size += len(raw)
            require(size <= before.st_size, "file grew during capture")
            sha256.update(raw)
            git_blob.update(raw)
            if copy is not None:
                copy.write(raw)
        require(size == before.st_size and physical(os.fstat(descriptor)) == physical(before)
                and physical(path.lstat()) == physical(before), "file changed during complete capture")
        if copy is not None:
            copy.flush()
            os.fsync(copy.fileno())
            os.fchmod(copy.fileno(), stat.S_IMODE(before.st_mode))
        return {"bytes": size, "sha256": sha256.hexdigest(), "git_blob": git_blob.hexdigest(),
                "native9": list(physical(before))}
    finally:
        if copy is not None:
            copy.close()
        os.close(descriptor)


def pin_file(path):
    row = captured(path)
    return {"path": str(path), "bytes": row["bytes"], "sha256": row["sha256"]}


def git(root, *args):
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
               GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args],
                                   env=env, stdin=subprocess.DEVNULL, timeout=30)


def snapshot(root, expected, retain=None):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root, "canonical source root required")
    commit = git(root, "rev-parse", "HEAD").decode().strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    require((commit, tree) == expected, "immutable source commit/tree differs")
    status = git(root, "status", "--porcelain=v1", "--untracked-files=all").decode()
    require(status == "", "complete source checkout must be clean")
    inventory = git(root, "ls-tree", "-rz", "HEAD")
    files = {}
    for item in inventory.split(bytes([0])):
        if not item:
            continue
        metadata, name = item.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        relative = name.decode("utf-8")
        require(mode in ("100644", "100755") and kind == "blob" and relative not in files,
                "ordinary unique complete tracked source required")
        row = captured(root / relative, None if retain is None else retain / "files" / relative)
        require(row["git_blob"] == oid and stat.S_IMODE(row["native9"][2]) == int(mode[-3:], 8),
                "tracked source bytes or exact Git mode differs: " + relative)
        files[relative] = {"mode": mode, **row}
    require(files and git(root, "ls-tree", "-rz", "HEAD") == inventory, "complete source inventory changed")
    require(git(root, "status", "--porcelain=v1", "--untracked-files=all") == b"", "source changed during capture")
    require(not list(root.rglob("__pycache__")), "cached project bytecode is not admitted")
    if retain is not None:
        (retain / "commit.raw").write_bytes(git(root, "cat-file", "commit", commit))
        (retain / "tree.raw").write_bytes(git(root, "cat-file", "tree", tree))
    result = {"commit": commit, "tree": tree, "status": status, "path": str(root), "files": files}
    binding = root / "hia/native/runtime_mcp_sources.json"
    if binding.exists():
        result["binding"] = pin_file(binding)
    return result


def load_formal(runtime):
    path = runtime / "scripts/hia_release_formal.py"
    spec = importlib.util.spec_from_file_location("_original_public_formal", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def controller_identity(retain=None):
    root = Path(__file__).resolve().parents[2]
    commit = git(root, "rev-parse", "HEAD").decode().strip()
    tree = git(root, "rev-parse", "HEAD^{tree}").decode().strip()
    if os.environ.get("GITHUB_SHA"):
        require(os.environ["GITHUB_SHA"] == commit, "actual workflow scheduling source differs")
    paths = (".github/scripts/hia_public_fresh_original900.py",
             ".github/scripts/test_hia_public_fresh_original900.py",
             ".github/workflows/hia-public-fresh-original900.yml")
    files = {}
    for name in paths:
        row = captured(root / name, None if retain is None else retain / name)
        require(git(root, "rev-parse", "HEAD:" + name).decode().strip() == row["git_blob"],
                "scheduling source must match its committed Git blob")
        files[name] = row
    return {"commit": commit, "tree": tree, "path": str(root), "files": files,
            "workflow": {key: os.environ.get(key) for key in
                         ("GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")}}


def execute(formal, root, output, name, command, deadline):
    output.mkdir(mode=0o700)
    (output / "steps").mkdir()
    (output / "logs").mkdir()
    step = {"index": 0, "name": name, "run": "exec " + shlex.join(command) + "\n", "env": {}}
    save(output / "command.json", {"command": command, "deadline_monotonic": deadline,
                                  "cleanup_seconds": 3,
                                  "owner_source": str(Path(formal.__file__).absolute().with_name("hia_release_formal_owner.py"))})
    row = formal.execute_step(step, root, output, dict(os.environ), SOURCES["core"][0],
                              output.parent, os.environ.get("GITHUB_RUN_ATTEMPT", "1"), deadline)
    save(output / "step.json", row)
    require(row["error"] is None and row["returncode"] == 0 and row["leader_reaped"] is True
            and row["observed_echild"] is True and row["group_remaining"] is False
            and row["interrupted"] is False, "original command/owner refused: " + name)
    return row


def legacy_default_command(python, roots, output):
    return [python, "-I", "-S", "-B", str(roots["runtime"] / "hia/scripts/hia_native_runtime_mcp_build.py"),
            "--source", str(roots["runtime"] / "hia"), "--hepta", str(roots["legacy"]),
            "--output", str(output / "native"), "--service-hepta", str(roots["core"]),
            "--service-cold", str(output / "core-cold.json"),
            "--bootstrap", str(output / "legacy-bootstrap/bootstrap"),
            "--service-compiler-profile", "native/public_hia_service_compiler_1419_v1.json",
            "--service-external-sources", "native/public_hia_service_current_1419_sources.json",
            "--service-g3-baseline", str(output / "modular-chain"),
            "--service-g3-generations", str(output / "recursive-bool-chain")]


FRESH_PROFILE = "native/public_hia_service_compiler_1419_fresh_v1.json"
ORIGINAL_PROFILE = "native/public_hia_service_compiler_1419_v1.json"
AUTHOR_DIRECTORY = "current-service-profile-author"


def unique_pairs(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate fresh author metadata key")
        result[name] = value
    return result


def document(raw):
    def constant(value):
        raise ValueError("nonfinite fresh author metadata number: " + value)
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=constant)


def author_inventory(root):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            "canonical fresh author product directory required")
    paths = []
    for path in root.rglob("*"):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                "nonordinary fresh author product")
        if stat.S_ISREG(info.st_mode):
            require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022
                    and info.st_nlink == 1 and info.st_size <= (64 << 20) + 96,
                    "original bounded nine-field author custody required")
            paths.append(path)
    require(0 < len(paths) <= 8192, "complete bounded fresh author inventory required")
    return {path.relative_to(root).as_posix(): captured(path) for path in sorted(paths)}


def profile_author_command(python, roots, output):
    return [python, "-I", "-B",
            str(roots["runtime"] / "hia/scripts/public_hia_service_compiler.py"),
            "--runtime", str(roots["runtime"] / "hia"), "--hepta", str(roots["core"]),
            "--cold", str(output / "core-cold.json"),
            "--output", str(output / AUTHOR_DIRECTORY), "--author-profile",
            "--expected-hepta-commit", SOURCES["core"][0],
            "--expected-hepta-tree", SOURCES["core"][1],
            "--g3-baseline", str(output / "modular-chain"),
            "--g3-generations", str(output / "recursive-bool-chain")]


def profile_author_snapshot(roots, output):
    """Retain real original-author products; the compiler still admits them fully."""
    root = output / AUTHOR_DIRECTORY
    before = author_inventory(root)
    required = {"candidate-profile.json", "public_hia_service_compiler.json", "PROFILE_AUTHOR.json"}
    require(required <= set(before), "complete original author outputs are missing")
    raw = {name: (root / name).read_bytes() for name in required}
    require(raw["candidate-profile.json"] == raw["public_hia_service_compiler.json"],
            "published profile differs from actual admitted candidate")
    original = document((roots["runtime"] / "hia" / ORIGINAL_PROFILE).read_bytes())
    expected = document(encoded(original))
    cold = document((output / "core-cold.json").read_bytes())
    expected["baseline"] = pin_file(output / "modular-chain/chain.json")
    expected["generations"] = pin_file(output / "recursive-bool-chain/chain.json")
    expected["cold"]["report"] = pin_file(output / "core-cold.json")
    expected["cold"]["qualification"] = pin_file(Path(cold["nested_report"]))
    require(raw["public_hia_service_compiler.json"] == encoded(expected),
            "fresh original author changed a fixed field or selected another producer")
    report = document(raw["PROFILE_AUTHOR.json"])
    require(type(report) is dict and encoded(report) == raw["PROFILE_AUTHOR.json"] and set(report) == {
                "schema", "status", "profile", "source_identity", "compiler_custody_inputs",
                "target_executed", "whole_public_runtime_qualified", "production_activated"}
            and report["schema"] == "hepta.runtime.current-service-compiler-profile-author.v2"
            and report["status"] == "COMPLETE_CURRENT_COLD_AND_G3_PROFILE_ADMITTED"
            and encoded(report["profile"]) == encoded(pin_file(root / "public_hia_service_compiler.json"))
            and report["source_identity"] == dict(zip(("commit", "tree"), SOURCES["core"]))
            and all(report[name] is False for name in
                    ("target_executed", "whole_public_runtime_qualified", "production_activated")),
            "complete original fresh-author receipt or scope differs")
    authority = report["compiler_custody_inputs"]
    require(type(authority) is dict
            and authority.get("schema") == "hepta.runtime.current-service-compiler-custody.v2"
            and authority.get("mode") == "cold-b3-and-recursive-bool-g3.v1"
            and authority.get("source_identity") == report["source_identity"]
            and encoded(authority.get("profile")) == encoded(pin_file(root / "candidate-profile.json"))
            and encoded(authority.get("baseline")) == encoded(expected["baseline"])
            and encoded(authority.get("generations")) == encoded(expected["generations"])
            and encoded(authority.get("original_owned_process_budgets")) == encoded(CHILD_BUDGETS)
            and type(authority.get("owner_memory_bytes")) is int
            and authority["owner_memory_bytes"] == 256 << 20
            and type(authority.get("owner_stack_bytes")) is int
            and authority["owner_stack_bytes"] == 8 << 20
            and authority.get("all_original_16_stages_160_calls_admitted") is True
            and authority.get("whole_public_runtime_qualified") is False
            and authority.get("production_activated") is False,
            "complete original author compiler custody differs")
    require(author_inventory(root) == before, "fresh author bytes, nine fields or inventory changed")
    return {"root": str(root), "files": before,
            "candidate": pin_file(root / "candidate-profile.json"),
            "profile": pin_file(root / "public_hia_service_compiler.json"),
            "author_report": pin_file(root / "PROFILE_AUTHOR.json"),
            "source_recipe": pin_file(roots["runtime"] / "hia" / FRESH_PROFILE),
            "consumer_full_admission_required": True,
            "native_qualification_transferred": False}


def native_command(python, roots, output):
    command = legacy_default_command(python, roots, output)
    command[command.index("--service-compiler-profile") + 1] = FRESH_PROFILE
    command += ["--current-public-compiler",
                "--expected-runtime-commit", SOURCES["runtime"][0],
                "--expected-runtime-tree", SOURCES["runtime"][1],
                "--expected-hepta-commit", SOURCES["core"][0],
                "--expected-hepta-tree", SOURCES["core"][1]]
    return command


def prepare(roots, output, python):
    output.mkdir(mode=0o700)
    (output / "commands").mkdir()
    report = {"schema": "hepta.audit.fresh-current-public-prerequisites.v2", "status": "RUNNING",
              "whole_runtime_qualified": False, "installation_qualified": False, "commands": []}
    save(output / "prepare.json", report)
    try:
        report["controller"] = controller_identity(output / "controller")
        before = {name: snapshot(root, SOURCES[name], output / "sources" / name) for name, root in roots.items()}
        save(output / "sources-before.json", before)
        formal = load_formal(roots["runtime"])
        commands = [
            ("legacy-fixed-point", [python, "-I", "-B", str(roots["runtime"] / "hia/scripts/hia_native_build.py"),
                                     "--hepta", str(roots["legacy"]), "--build-root", str(output / "legacy-bootstrap")]),
            ("current-cold", [python, "-I", "-B", str(roots["core"] / "tools/replay_hia_selfhost_cold.py"),
                              "--output", str(output / "core-cold.json")]),
            ("original-124", [python, "-I", "-B", str(roots["core"] / "experiments/hia_compiler_owners_modular/run_cold_chain.py"),
                              "--cold-report", str(output / "core-cold.json"), "--output", str(output / "modular-chain")]),
        ]
        for name, command in commands:
            report["commands"].append(execute(formal, roots["runtime"], output / "commands" / name,
                                              name, command, time.monotonic() + 900))
            save(output / "prepare.json", report)
        baseline = pin_file(output / "modular-chain/chain.json")
        command = [python, "-I", "-B", str(roots["core"] / "experiments/hia_compiler_owners_modular/run_recursive_bool_chain.py"),
                   "--baseline-chain", str(output / "modular-chain"), "--baseline-report-sha256", baseline["sha256"],
                   "--output", str(output / "recursive-bool-chain")]
        report["commands"].append(execute(formal, roots["runtime"], output / "commands/original-160",
                                          "original-160", command, time.monotonic() + 900))
        cold = json.loads((output / "core-cold.json").read_bytes())
        chain = json.loads((output / "modular-chain/chain.json").read_bytes())
        generations = json.loads((output / "recursive-bool-chain/chain.json").read_bytes())
        require(cold["status"] == "COLD_SELFHOST_REPLAY_PASS" and len(cold["checks"]) == 11
                and all(v is True for v in cold["checks"].values())
                and cold["qualification_wall_limit_seconds"] == 180 and cold["cleanup_wall_limit_seconds"] == 3,
                "original complete cold qualification refused")
        require(chain["status"] == "COMPLETE_MODULAR_OWNERS_THREE_GENERATIONS_PASS"
                and chain["completed_native_calls"] == 124 and len(chain["stages"]) == 13
                and chain["budgets_per_owned_stage"] == CHILD_BUDGETS, "complete original 124-call chain refused")
        require(generations["status"] == "RECURSIVE_BOOL_MODULAR_OWNERS_BOOTSTRAP_AND_THREE_GENERATIONS_PASS"
                and generations["completed_native_calls"] == 160 and len(generations["stages"]) == 16
                and generations["budgets_per_owned_stage"] == CHILD_BUDGETS, "complete original 160-call chain refused")
        require(pin_file(output / "legacy-bootstrap/bootstrap/B3.image.bin")["sha256"] == B3_SHA256,
                "original fixed D3 bootstrap differs")
        after = {name: snapshot(root, SOURCES[name]) for name, root in roots.items()}
        save(output / "sources-after-preparation.json", after)
        require(before == after, "complete source changed during prerequisite production")
        require(controller_identity() == report["controller"], "scheduling source changed during prerequisites")
        report.update(status="PASS", sources_unchanged=True, cold_checks=11, baseline_native_calls=124,
                      generation_native_calls=160, baseline_stages=13, generation_stages=16,
                      cold=pin_file(output / "core-cold.json"), baseline=baseline,
                      generations=pin_file(output / "recursive-bool-chain/chain.json"))
    except BaseException as error:
        report.update(status="FAIL", error=type(error).__name__ + ": " + str(error))
        raise
    finally:
        save(output / "prepare.json", report)


def native(roots, output, python):
    report = {"schema": "hepta.audit.complete-current-public-native-invocation.v1", "status": "RUNNING",
              "original_aggregate_limit_seconds": NATIVE_SECONDS,
              "all_original_native_and_author_deadlines_unchanged": True,
              "whole_runtime_qualified": False, "final_current_core_union_qualified": False,
              "installation_qualified": False, "production_activated": False, "old_path_removed": False,
              "returncode": None, "timed_out": False, "source_unchanged": False,
              "construction_mode": "explicit-current-public-with-fresh-original-author",
              "legacy_default_graph_qualified": False,
              "current_authority_and_helper_qualification_transferred": False}
    save(output / "native-invocation.json", report)
    started = time.monotonic()
    deadline = started + NATIVE_SECONDS
    try:
        prepared = json.loads((output / "prepare.json").read_bytes())
        require(prepared["status"] == "PASS", "fresh prerequisites did not pass")
        report["controller"] = controller_identity()
        require(report["controller"] == prepared["controller"], "scheduling source or workflow invocation changed")
        for key in ("cold", "baseline", "generations"):
            require(pin_file(Path(prepared[key]["path"])) == prepared[key], "fresh prerequisite record changed")
        before = {name: snapshot(root, SOURCES[name]) for name, root in roots.items()}
        require(before == json.loads((output / "sources-before.json").read_bytes()), "prepared source custody changed")
        report["before"] = before["runtime"]
        report["source_pairs_before"] = before
        formal = load_formal(roots["runtime"])
        report["profile_author_command"] = profile_author_command(python, roots, output)
        report["active_owner"] = "profile-author-original900"
        save(output / "native-invocation.json", report)
        report["profile_author_owner"] = execute(formal, roots["runtime"],
            output / "commands/profile-author-original900", "complete-fresh-original-profile-author",
            report["profile_author_command"], deadline)
        authored_before = profile_author_snapshot(roots, output)
        report["fresh_profile_author"] = authored_before
        command = native_command(python, roots, output)
        report["active_owner"] = "native-original900"
        report["command"] = command
        save(output / "native-invocation.json", report)
        row = execute(formal, roots["runtime"], output / "commands/native-original900",
                      "complete-166-220-388", command, deadline)
        report["returncode"] = row["returncode"]
        build_path = output / "native/BUILD.json"
        build = json.loads(build_path.read_bytes())
        require(build["status"] == "NATIVE_BUILD_PASS" and build["direct_hia_members"] == 166
                and build["physical_images"] == 220 and build["runtime_hia_images"] == 388
                and build["fresh_member_compiles"] == 166 and build["checked_reused_members"] == 0
                and build["fresh_embedded_service_compiles"] == 64
                and build["fresh_packed_member_compiles"] == 8
                and build["fresh_service_helper_compiles"] == 8,
                "complete original native construction did not pass")
        after = {name: snapshot(root, SOURCES[name]) for name, root in roots.items()}
        report.update(after=after["runtime"], source_pairs_after=after)
        require(before == after, "complete source changed during native construction")
        require(profile_author_snapshot(roots, output) == authored_before,
                "fresh original author product custody changed during construction")
        require(controller_identity() == report["controller"], "scheduling source changed during construction")
        require(time.monotonic() < deadline, "original 900-second aggregate deadline exhausted")
        report.update(status="PASS", source_unchanged=True, build_status=build["status"], build=pin_file(build_path))
    except BaseException as error:
        report.update(status="FAIL", error=type(error).__name__ + ": " + str(error))
        active_owner = report.get("active_owner", "native-original900")
        require(active_owner in ("profile-author-original900", "native-original900"), "unknown original owner stage")
        step = output / "commands" / active_owner / "owners/000.json"
        if step.exists():
            owner = json.loads(step.read_bytes())
            report.update(returncode=owner.get("returncode"), timed_out=owner.get("timed_out") is True)
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        if report["elapsed_seconds"] >= NATIVE_SECONDS:
            report.update(status="FAIL", timed_out=True)
        save(output / "native-invocation.json", report)
    require(report["status"] == "PASS", "native invocation did not finish within its original deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare", "native"))
    for name in (*SOURCES, "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:2] == (3, 14),
            "original isolated CPython 3.14 without bytecode required")
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "original Linux x86-64 host required")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "ambient native selectors refused")
    os.umask(0o022)
    roots = {name: getattr(args, name).resolve(strict=True) for name in SOURCES}
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent
            and all(output != root and root not in output.parents and output not in root.parents for root in roots.values()),
            "fresh evidence must be outside all tested source checkouts")
    python = str(Path(sys.executable).resolve(strict=True))
    if args.stage == "prepare":
        prepare(roots, output, python)
    else:
        native(roots, output, python)


if __name__ == "__main__":
    main()
