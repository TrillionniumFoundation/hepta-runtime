#!/usr/bin/env python3
# Copyright (c) 2026 Muvon Un Limited
"""Fixed Runtime catalog11, offline freezer and Source58; no live MCP or native qualification."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

START_NS = time.monotonic_ns()
DEADLINE_NS = START_NS + 120_000_000_000
CLEANUP_END_NS = DEADLINE_NS + 3_000_000_000
SIGNALS = []
COMMANDS = []
GIT_ENV = None
OUT = None
RAW_LIMIT = 4 << 20
INLINE_LIMIT = 256 << 10
SCHEMA = "runtime.catalog-source69-observation.v1"


class ObservationError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ObservationError(message)


def signal_seen(number, _frame):
    SIGNALS.append({"signal": number, "monotonic_ns": time.monotonic_ns()})


def remaining():
    now = time.monotonic_ns()
    require(not SIGNALS, "interrupted by outer supervisor")
    require(now < DEADLINE_NS, "whole source-only deadline exceeded")
    return (DEADLINE_NS - now) / 1_000_000_000


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")


def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def identity(info):
    return {"dev": info.st_dev, "ino": info.st_ino, "mode": info.st_mode,
            "uid": info.st_uid, "gid": info.st_gid, "nlink": info.st_nlink,
            "size": info.st_size, "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def read_regular(path, limit, *, with_raw=True, timed=True):
    if timed:
        remaining()
    path = Path(path)
    prior = path.lstat()
    require(stat.S_ISREG(prior.st_mode) and not path.is_symlink(), "regular file required: " + str(path))
    require(prior.st_size <= limit, "file size ceiling: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(identity(before) == identity(prior), "file changed while opening: " + str(path))
        sha = hashlib.sha256()
        blob = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        blocks = []
        count = 0
        while True:
            if timed:
                remaining()
            block = os.read(fd, 1 << 20)
            if not block:
                break
            count += len(block)
            require(count <= limit and count <= before.st_size, "file grew while reading: " + str(path))
            sha.update(block)
            blob.update(block)
            if with_raw:
                blocks.append(block)
        after = os.fstat(fd)
        require(count == before.st_size and identity(before) == identity(after)
                and identity(after) == identity(path.lstat()), "file read identity drift: " + str(path))
        return {"path": str(path), "bytes": count, "sha256": sha.hexdigest(),
                "git_blob": blob.hexdigest(), "before": identity(before), "after": identity(after)}, (
                    b"".join(blocks) if with_raw else None)
    finally:
        os.close(fd)


def save(name, raw):
    path = OUT / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
    return {"path": name, **digest(raw)}


def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def clean_group(process):
    started = time.monotonic_ns()
    bound = min(started + 3_000_000_000, CLEANUP_END_NS)
    record = {"started_monotonic_ns": started, "deadline_monotonic_ns": bound,
              "signals": [], "group_absent": False, "leader_reaped": process.poll() is not None,
              "scope": "original process group and leader; not an ECHILD or detached-descendant proof"}
    if group_exists(process.pid) and time.monotonic_ns() < bound:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            record["signals"].append("SIGTERM")
        except ProcessLookupError:
            pass
        soft_end = min(time.monotonic_ns() + 200_000_000, bound)
        while time.monotonic_ns() < soft_end and (process.poll() is None or group_exists(process.pid)):
            time.sleep(min(0.01, max(0.0, (soft_end - time.monotonic_ns()) / 1_000_000_000)))
    if group_exists(process.pid) and time.monotonic_ns() < bound:
        try:
            os.killpg(process.pid, signal.SIGKILL)
            record["signals"].append("SIGKILL")
        except ProcessLookupError:
            pass
    while time.monotonic_ns() < bound and (process.poll() is None or group_exists(process.pid)):
        time.sleep(min(0.01, max(0.0, (bound - time.monotonic_ns()) / 1_000_000_000)))
    record.update({"finished_monotonic_ns": time.monotonic_ns(),
                   "leader_reaped": process.poll() is not None,
                   "group_absent": not group_exists(process.pid), "returncode": process.returncode})
    record["within_cleanup_deadline"] = record["finished_monotonic_ns"] <= bound
    return record


def command(label, argv, cwd, cap_seconds=10, *, suite=False):
    remaining()
    if suite:
        require(remaining() > 60 + 3 + 15, "full original 60s child plus cleanup and final reserve unavailable")
        limit = 60.0
    else:
        limit = min(float(cap_seconds), remaining() - 3.0)
        require(limit > 0.05, "no bounded command admission time remains")
    number = len(COMMANDS)
    base = "commands/%02d-%s" % (number, label)
    stdout_path = OUT / (base + ".stdout")
    stderr_path = OUT / (base + ".stderr")
    stdout_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    record = {"label": label, "argv": list(argv), "cwd": str(cwd), "child_limit_seconds": limit,
              "whole_deadline_monotonic_ns": DEADLINE_NS, "start_monotonic_ns": None,
              "exit_observed_monotonic_ns": None, "returncode": None, "failure": None,
              "cleanup": None, "stdout": None, "stderr": None}
    COMMANDS.append(record)
    process = None
    problem = None
    with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
        try:
            remaining()
            record["start_monotonic_ns"] = time.monotonic_ns()
            child_end = min(record["start_monotonic_ns"] + int(limit * 1_000_000_000), DEADLINE_NS)
            record["child_deadline_monotonic_ns"] = child_end
            process = subprocess.Popen(list(argv), cwd=cwd, env=GIT_ENV, stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, start_new_session=True)
            record["pid"] = process.pid
            while True:
                code = process.poll()
                now = time.monotonic_ns()
                require(not SIGNALS, "command interrupted by outer supervisor")
                require(now < child_end, "command deadline exceeded")
                require(stdout_path.stat().st_size <= RAW_LIMIT and stderr_path.stat().st_size <= RAW_LIMIT,
                        "command raw output ceiling exceeded; original files retained without truncation")
                if code is not None:
                    record["returncode"] = code
                    record["exit_observed_monotonic_ns"] = now
                    require(not group_exists(process.pid), "leader exited while original process group remains")
                    break
                time.sleep(min(0.02, max(0.0, (child_end - now) / 1_000_000_000)))
        except BaseException as exc:
            problem = exc
            record["failure"] = {"type": type(exc).__name__, "message": str(exc)}
        finally:
            if process is not None:
                record["returncode"] = process.poll()
                record["cleanup"] = clean_group(process)
            stdout.flush()
            stderr.flush()
    for field, path in (("stdout", stdout_path), ("stderr", stderr_path)):
        try:
            info, _ = read_regular(path, RAW_LIMIT, timed=False)
            record[field] = {**info, "relative_path": path.relative_to(OUT).as_posix()}
        except BaseException as exc:
            record[field] = {"relative_path": path.relative_to(OUT).as_posix(),
                             "complete_hash": False, "diagnostic": type(exc).__name__ + ": " + str(exc)}
            if problem is None:
                problem = exc
    record["record"] = save(base + ".json", wire({key: value for key, value in record.items() if key != "record"}))
    if process is not None:
        cleanup = record["cleanup"]
        require(cleanup["leader_reaped"] and cleanup["group_absent"] and cleanup["within_cleanup_deadline"],
                "original child cleanup not complete within the existing cleanup endpoint")
    if problem is not None:
        raise ObservationError(record["failure"]["message"] if record["failure"] else str(problem))
    require(record["returncode"] == 0, "original command returned " + str(record["returncode"]) + ": " + label)
    remaining()
    return record


def captured(record, field):
    info, raw = read_regular(OUT / record[field]["relative_path"], RAW_LIMIT)
    require({key: info[key] for key in ("bytes", "sha256", "git_blob")}
            == {key: record[field][key] for key in ("bytes", "sha256", "git_blob")}, "original stream changed")
    return raw


def git(label, root, *arguments):
    record = command(label, [GIT_ENV["HIA_SOURCE58_GIT"], "-C", str(root), *arguments], root)
    require(captured(record, "stderr") == b"", "unexpected Git control stderr: " + label)
    return captured(record, "stdout"), record


def parse_tree(raw):
    require(raw.endswith(b"\0"), "complete ls-tree terminator required")
    rows = []
    seen = set()
    for entry in raw[:-1].split(b"\0"):
        head, path_raw = entry.split(b"\t", 1)
        mode, kind, oid, size = head.decode("ascii").split()
        path = path_raw.decode("utf-8", errors="strict")
        require(mode in ("100644", "100755") and kind == "blob" and re.fullmatch("[0-9a-f]{40}", oid),
                "unexpected source Git object")
        require(path and path not in seen and not path.startswith("/") and "\\" not in path
                and all(part not in ("", ".", "..") for part in path.split("/"))
                and not any(ord(char) < 32 or ord(char) == 127 for char in path), "unsafe/duplicate Git path")
        seen.add(path)
        rows.append({"path": path, "mode": mode, "git_blob": oid, "bytes": int(size)})
    return sorted(rows, key=lambda item: item["path"])


def checkout_snapshot(label, root, expected_commit, expected_tree=None, expected_parent=None,
                      expected_count=None, expected_bytes=None, required_files=None):
    head_raw, _ = git(label + "-head", root, "rev-parse", "--verify", "HEAD")
    require(head_raw == (expected_commit + "\n").encode(), "checkout HEAD differs")
    tree_raw, _ = git(label + "-tree", root, "rev-parse", "HEAD^{tree}")
    tree = tree_raw.decode("ascii").strip()
    require(re.fullmatch("[0-9a-f]{40}", tree) and (expected_tree is None or tree == expected_tree),
            "checkout tree differs")
    commit_raw, commit_record = git(label + "-commit", root, "cat-file", "-p", "HEAD")
    parents = re.findall(rb"^parent ([0-9a-f]{40})$", commit_raw.split(b"\n\n", 1)[0], re.M)
    if expected_parent is not None:
        require(parents == [expected_parent.encode()], "checkout sole parent differs")
    tree_list, tree_record = git(label + "-files", root, "ls-tree", "-r", "-l", "-z", "--full-tree", "HEAD")
    rows = parse_tree(tree_list)
    if expected_count is not None:
        require(len(rows) == expected_count, "checkout file count differs")
    if expected_bytes is not None:
        require(sum(row["bytes"] for row in rows) == expected_bytes, "checkout full byte count differs")
    index_raw, index_record = git(label + "-index", root, "ls-files", "--stage", "-z")
    expected_index = {(row["path"], row["mode"], row["git_blob"], "0") for row in rows}
    actual_index = []
    require(index_raw.endswith(b"\0"), "complete index required")
    for entry in index_raw[:-1].split(b"\0"):
        head, path_raw = entry.split(b"\t", 1)
        mode, oid, stage = head.decode("ascii").split()
        actual_index.append((path_raw.decode("utf-8", errors="strict"), mode, oid, stage))
    require(len(actual_index) == len(expected_index) and set(actual_index) == expected_index,
            "stage-0 index differs from original exact tree")
    status_raw, status_record = git(label + "-status", root, "status", "--porcelain=v1", "-z",
                                    "--untracked-files=all", "--ignored")
    require(status_raw == b"", "checkout contains tracked/untracked/ignored changes")
    observed = set()
    for directory, names, files in os.walk(root, followlinks=False):
        remaining()
        names.sort()
        if Path(directory) == root:
            require(".git" in names, "independent checkout needs a .git directory")
            names.remove(".git")
        for name in names:
            require(not (Path(directory) / name).is_symlink(), "directory symlink in checkout")
        for name in sorted(files):
            path = Path(directory) / name
            require(not path.is_symlink(), "file symlink in checkout")
            observed.add(path.relative_to(root).as_posix())
    require(observed == {row["path"] for row in rows}, "full working file set differs from tree")
    material = []
    selected = {}
    for row in rows:
        remaining()
        info, _ = read_regular(root / row["path"], max(row["bytes"], 1), with_raw=False)
        require(info["bytes"] == row["bytes"] and info["git_blob"] == row["git_blob"],
                "direct file bytes differ from Git blob: " + row["path"])
        actual_mode = "100755" if info["before"]["mode"] & 0o111 else "100644"
        require(actual_mode == row["mode"], "working file executable mode differs")
        material.append({**row, "sha256": info["sha256"]})
        if required_files and row["path"] in required_files:
            wanted = required_files[row["path"]]
            require(all(info[key] == wanted[key] for key in ("bytes", "sha256", "git_blob")),
                    "fixed required source file differs")
            selected[row["path"]] = info
    if required_files:
        require(set(selected) == set(required_files), "fixed source file missing")
    map_record = save(label + ".source-map.json", wire(material))
    return {"head": expected_commit, "tree": tree, "parents": [x.decode() for x in parents],
            "files": len(rows), "bytes": sum(row["bytes"] for row in rows), "source_map": map_record,
            "required_files": selected, "git_commit": commit_record["stdout"],
            "git_tree_listing": tree_record["stdout"], "git_index": index_record["stdout"],
            "git_status": status_record["stdout"]}


def same_snapshot(before, after):
    for key in ("head", "tree", "parents", "files", "bytes"):
        require(before[key] == after[key], "checkout before/after identity differs: " + key)
    for key in ("source_map", "git_index", "git_tree_listing", "git_commit", "git_status"):
        require(all(before[key][field] == after[key][field] for field in ("bytes", "sha256", "git_blob")),
                "checkout before/after raw identity differs: " + key)
    require(before["required_files"] == after["required_files"], "required source inode/bytes drift")


def source_result(record, expected):
    stdout = captured(record, "stdout")
    stderr = captured(record, "stderr")
    text = stderr.decode("utf-8", errors="strict")
    cases = []
    for name, cls, repeated, status in re.findall(
            r"^(test_[A-Za-z0-9_]+) \(__main__\.([A-Za-z0-9_]+)\.(test_[A-Za-z0-9_]+)\) \.\.\. (.+)$",
            text, flags=re.M):
        require(name == repeated and status == "ok", "non-OK or rebound original unittest case")
        cases.append(cls + "." + name)
    require(len(cases) == 58 and len(set(cases)) == 58 and sorted(cases) == sorted(expected),
            "actual unique original unittest IDs differ from fixed Source58")
    require(re.findall(r"^Ran ([0-9]+) tests in ([0-9]+(?:\.[0-9]+)?)s$", text, re.M)
            and len(re.findall(r"^Ran ", text, re.M)) == 1, "unique original unittest footer missing")
    require(re.findall(r"^Ran ([0-9]+) tests in ", text, re.M) == ["58"],
            "actual unittest denominator differs")
    require(text.rstrip().endswith("\nOK") and re.findall(r"^OK$", text, re.M) == ["OK"]
            and not re.search(r"^(?:FAILED|ERROR|FAIL|OK \(|skipped)", text, re.M),
            "original unittest success/skip footer differs")
    return {"actual_case_ids": cases, "tests_run": 58, "failed": 0, "errors": 0,
            "skipped": 0, "ignored": 0, "raw_stdout": record["stdout"], "raw_stderr": record["stderr"],
            "stdout_bytes": stdout, "stderr_bytes": stderr}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate input JSON field")
        result[key] = value
    return result


def catalog_result(record, expected):
    stdout = captured(record, "stdout")
    stderr = captured(record, "stderr")
    text = stderr.decode("utf-8", errors="strict")
    cases = []
    for name, cls, repeated, status in re.findall(
            r"^(test_[A-Za-z0-9_]+) \(__main__\.([A-Za-z0-9_]+)\.(test_[A-Za-z0-9_]+)\) \.\.\. (.+)$",
            text, flags=re.M):
        require(name == repeated and status == "ok", "non-OK or rebound original unittest case")
        cases.append(cls + "." + name)
    require(len(cases) == 11 and len(set(cases)) == 11 and sorted(cases) == sorted(expected),
            "actual unique original unittest IDs differ from fixed Catalog11")
    require(re.findall(r"^Ran ([0-9]+) tests in ([0-9]+(?:\.[0-9]+)?)s$", text, re.M)
            and len(re.findall(r"^Ran ", text, re.M)) == 1, "unique original unittest footer missing")
    require(re.findall(r"^Ran ([0-9]+) tests in ", text, re.M) == ["11"],
            "actual unittest denominator differs")
    require(text.rstrip().endswith("\nOK") and re.findall(r"^OK$", text, re.M) == ["OK"]
            and not re.search(r"^(?:FAILED|ERROR|FAIL|OK \(|skipped)", text, re.M),
            "original unittest success/skip footer differs")
    return {"actual_case_ids": cases, "tests_run": 11, "failed": 0, "errors": 0,
            "skipped": 0, "ignored": 0, "raw_stdout": record["stdout"], "raw_stderr": record["stderr"],
            "stdout_bytes": stdout, "stderr_bytes": stderr}


def freezer_result(record, source, output):
    info, raw = read_regular(output, 2 << 20)
    wanted_info, wanted = read_regular(source / "deploy/contracts/hepta-hia-agent-native-v1.json", 2 << 20)
    require(raw == wanted, "offline freezer bytes differ from the fixed product contract")
    require(info["bytes"] == 330064
            and info["sha256"] == "b970b744726afd0f5898f8429f68834f0afd23d49808ad4b0b92c52c14a75e40"
            and info["git_blob"] == "420bb44f3841e6d0526ae7fce1b7b14f035ac207",
            "offline freezer exact original identity differs")
    stdout, stderr = captured(record, "stdout"), captured(record, "stderr")
    require(stderr == b"", "unexpected offline freezer stderr")
    marker = json.loads(stdout.decode("utf-8", errors="strict"), object_pairs_hook=no_duplicates)
    require(type(marker) is dict
            and marker == {
                "contract_file_sha256": info["sha256"],
                "contract_catalog_sha256": "b229ee258b39943b02ad7a4d2d5f18e5efb7d0e6bb8a7c338e5e2d19554847d3",
                "hia_catalog_file_sha256": "ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29",
                "tool_count": 11,
                "actual_native_catalog_verified": False,
            }
            and type(marker["tool_count"]) is int
            and marker["actual_native_catalog_verified"] is False,
            "offline freezer marker differs or promotes an unobserved native catalog")
    return {"artifact": {**info, "relative_path": output.relative_to(OUT).as_posix()},
            "fixed_product_contract": wanted_info, "marker": marker,
            "actual_native_catalog_verified": False,
            "stdout_bytes": stdout, "stderr_bytes": stderr}


def main():
    global OUT, GIT_ENV
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    for path in (args.controller, args.source, args.output):
        require(path.is_absolute() and ".." not in path.parts, "explicit absolute path required")
    controller = args.controller.resolve(strict=True)
    source = args.source.resolve(strict=True)
    require(controller != source and not controller.is_relative_to(source) and not source.is_relative_to(controller),
            "controller and product checkouts must be independent")
    require(sys.platform == "linux" and sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "Linux isolated no-bytecode source observer required")
    require(sys.version_info[:2] == (3, 14), "same Python 3.14 minor as original common workflow required")
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "actual GitHub-hosted execution required")
    spec_info, spec_raw = read_regular(controller / "audit-controller/catalog-source-input.json", 64 << 10)
    require(spec_info["sha256"] == os.environ.get("PYTHON_CATALOG_INPUT_SHA256"), "fixed input digest differs")
    spec = json.loads(spec_raw.decode("utf-8", errors="strict"), object_pairs_hook=no_duplicates)
    require(spec["binding_finalized"] is True and spec["scope"] == "catalog11-freezer-source58", "disabled source-only input")
    require(spec["schema"] == "runtime.catalog-source69-fixed-input.v1", "input schema differs")
    require(spec["repository"] == "TrillionniumFoundation/hepta-runtime"
            and spec["source"]["commit"] == "4bc0f4e2e06e4372abb40f26530fe15b20509ee7"
            and spec["source"]["tree"] == "a47a59feaaf2c5d3bfb7741cbd5f95649185b26d"
            and spec["source"]["parent"] == "21df9ece5d33ae2267cb434e9152b456469d463d"
            and spec["source"]["files"] == 5365 and spec["source"]["bytes"] == 163509743
            and spec["controller_parent"] == spec["source"]["commit"],
            "actual fixed product and identical controller sole parent must be bound")
    require(len(spec["expected_test_ids"]) == len(set(spec["expected_test_ids"])) == 58
            and len(spec["expected_catalog_test_ids"]) == len(set(spec["expected_catalog_test_ids"])) == 11,
            "fixed two source test inventories required")
    require(spec["controller_branch"] == "audit/runtime-4bc0-catalog-source-a6095"
            and spec["workflow_name"] == "Fixed Runtime 4bc0 catalog and Source58 controls",
            "fixed independent workflow identity differs")
    require(os.environ.get("GITHUB_REPOSITORY") == spec["repository"]
            and os.environ.get("GITHUB_REF") == "refs/heads/" + spec["controller_branch"]
            and os.environ.get("GITHUB_WORKFLOW") == spec["workflow_name"], "actual workflow binding differs")
    require(spec["limits"] == {
        "new_source_owner_seconds": 120,
        "cleanup_seconds": 3,
        "source_command_seconds": 60,
        "control_command_seconds": 10,
        "reserve_before_source_command_seconds": 15,
        "source_admission_requires_seconds": 78,
        "raw_stream_bytes_each": 4194304,
        "inline_original_stream_bytes_each": 65536,
        "controlled_stdout_bytes": 262144,
        "external_timeout_seconds": 120,
        "external_kill_after_seconds": 3,
        "job_timeout_minutes": 8,
        "source_step_timeout_minutes": 3,
        "memory_cap_bytes": None,
        "memory_cap_claim": False,
        "catalog_command_seconds": 10,
        "freezer_command_seconds": 10,
        "freezer_bytes": 2097152
    }, "original limits or new offline command bounds differ")
    actual_commit = os.environ.get("GITHUB_SHA", "")
    require(re.fullmatch("[0-9a-f]{40}", actual_commit), "actual controller commit required")
    require(re.fullmatch("[1-9][0-9]*", os.environ.get("GITHUB_RUN_ID", ""))
            and re.fullmatch("[1-9][0-9]*", os.environ.get("GITHUB_RUN_ATTEMPT", "")), "actual run identity required")
    require(Path(__file__).resolve(strict=True) == controller / "audit-controller/run_catalog_source.py",
            "executed driver path differs from independent controller")
    driver_info, _ = read_regular(Path(__file__).resolve(strict=True), 128 << 10)
    require(all(driver_info[key] == spec["driver"][key] for key in ("bytes", "sha256", "git_blob")),
            "actual driver bytes differ")
    root_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(args.output.parent.resolve(strict=True) == root_temp
            and args.output.name == "runtime-catalog-source-" + os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"],
            "output must be a unique task directory under actual RUNNER_TEMP")
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    OUT = args.output.resolve(strict=True)
    (OUT / "temporary").mkdir(mode=0o700)
    python = Path(sys.executable).resolve(strict=True)
    git_path = Path(shutil.which("git") or "").resolve(strict=True)
    env_names = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TZ",
                 "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")
    GIT_ENV = {key: os.environ[key] for key in env_names if key in os.environ}
    GIT_ENV.update({"TMPDIR": str(OUT / "temporary"), "TMP": str(OUT / "temporary"),
                   "TEMP": str(OUT / "temporary"), "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_TERMINAL_PROMPT": "0", "HIA_SOURCE58_GIT": str(git_path)})
    tools_before = {"python": read_regular(python, 128 << 20, with_raw=False)[0],
                    "git": read_regular(git_path, 128 << 20, with_raw=False)[0]}
    report = {"schema": SCHEMA, "status": "RUNNING", "scope": "11 offline catalog controls, one offline freezer and 58 Source controls",
              "source_commit": spec["source"]["commit"], "source_tree": spec["source"]["tree"],
              "actual_controller_commit": actual_commit, "run_id": os.environ["GITHUB_RUN_ID"],
              "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "driver": driver_info, "input": spec_info,
              "python_version": sys.version, "python_minor_source": spec["python_minor_source"],
              "start_monotonic_ns": START_NS, "deadline_monotonic_ns": DEADLINE_NS,
              "cleanup_end_monotonic_ns": CLEANUP_END_NS, "limits": spec["limits"],
              "source": {}, "controller": {}, "tools_before": tools_before, "commands": COMMANDS,
              "actual_case_ids": [], "qualification": {"Rust": False, "MCP": False, "SSH": False,
                  "Hepta_installation": False, "native": False, "cold": False, "solver": False},
              "signals": SIGNALS, "failure": None, "phase": "source-before",
              "gates": [
                  {"label": "catalog11", "status": "NOT_RUN", "command": None, "result": None},
                  {"label": "offline-freezer", "status": "NOT_RUN", "command": None, "result": None},
                  {"label": "source58", "status": "NOT_RUN", "command": None, "result": None}],
              "first_failure": None, "aggregate_source_tests": None,
              "actual_native_catalog_verified": False, "qualified": False}
    try:
        save("fixed-input.json", spec_raw)
        version = command("git-version", [str(git_path), "--version"], controller)
        report["git_version"] = captured(version, "stdout").decode("utf-8", errors="strict")
        required_controller = {
            "audit-controller/catalog-source-input.json": {key: spec_info[key] for key in ("bytes", "sha256", "git_blob")},
            "audit-controller/run_catalog_source.py": spec["driver"]}
        report["controller"]["before"] = checkout_snapshot(
            "controller-before", controller, actual_commit, expected_parent=spec["controller_parent"],
            expected_count=3, required_files=required_controller)
        require({row["path"] for row in json.loads((OUT / "controller-before.source-map.json").read_bytes())}
                == set(spec["controller_paths"]), "controller full path set differs")
        report["source"]["before"] = checkout_snapshot(
            "source-before", source, spec["source"]["commit"], spec["source"]["tree"],
            spec["source"]["parent"], spec["source"]["files"], spec["source"]["bytes"], spec["source"]["required_files"])
        report["phase"] = "catalog11"
        catalog_record = command("catalog11",
            [str(python), "-I", "-B", "tests/hia_mcp_catalog_tests.py", "-v"], source, 10)
        catalog_controls = catalog_result(catalog_record, spec["expected_catalog_test_ids"])
        report["gates"][0].update({"status": "PASS", "command": catalog_record["record"],
            "result": {key: value for key, value in catalog_controls.items()
                       if key not in ("stdout_bytes", "stderr_bytes")}})
        report["phase"] = "offline-freezer"
        frozen_output = OUT / "offline-frozen-contract.json"
        require(not frozen_output.exists() and not frozen_output.is_symlink(),
                "offline freezer output must be new task evidence")
        freezer_record = command("offline-freezer",
            [str(python), "-s", "-B", "deploy/hia_mcp_catalog.py", "--output", str(frozen_output)], source, 10)
        freezer_controls = freezer_result(freezer_record, source, frozen_output)
        report["gates"][1].update({"status": "PASS", "command": freezer_record["record"],
            "result": {key: value for key, value in freezer_controls.items()
                       if key not in ("stdout_bytes", "stderr_bytes")}})
        report["phase"] = "source58"
        original = [str(python), "-I", "-B", "tests/test_hia_native_helper_mcp_integration.py", "-v"]
        report["original_invocation"] = "python -I -B tests/test_hia_native_helper_mcp_integration.py -v"
        test_record = command("source58", original, source, 60, suite=True)
        result = source_result(test_record, spec["expected_test_ids"])
        report["actual_case_ids"] = result["actual_case_ids"]
        report["counts"] = {key: result[key] for key in ("tests_run", "failed", "errors", "skipped", "ignored")}
        report["gates"][2].update({"status": "PASS", "command": test_record["record"],
            "result": {key: value for key, value in result.items()
                       if key not in ("stdout_bytes", "stderr_bytes")}})
        require(all(gate["status"] == "PASS" for gate in report["gates"]),
                "every original Python gate must complete")
        report["aggregate_source_tests"] = catalog_controls["tests_run"] + result["tests_run"]
        require(report["aggregate_source_tests"] == 69, "exact 11 plus 58 denominator differs")
        report["phase"] = "postchecks"
        report["source"]["after"] = checkout_snapshot(
            "source-after", source, spec["source"]["commit"], spec["source"]["tree"],
            spec["source"]["parent"], spec["source"]["files"], spec["source"]["bytes"], spec["source"]["required_files"])
        same_snapshot(report["source"]["before"], report["source"]["after"])
        report["controller"]["after"] = checkout_snapshot(
            "controller-after", controller, actual_commit, report["controller"]["before"]["tree"],
            spec["controller_parent"], expected_count=3, required_files=required_controller)
        same_snapshot(report["controller"]["before"], report["controller"]["after"])
        tools_after = {"python": read_regular(python, 128 << 20, with_raw=False)[0],
                       "git": read_regular(git_path, 128 << 20, with_raw=False)[0]}
        require(tools_before == tools_after, "Python/Git tool identity drift")
        report["tools_after"] = tools_after
        report["status"] = "CATALOG11_FREEZER_SOURCE58_PASS"
        report["finished_monotonic_ns"] = time.monotonic_ns()
        remaining()
        summary_raw = wire(report)
        summary = save("catalog-source-summary.json", summary_raw)
        items = []
        for label, observed in (("catalog11", catalog_controls), ("offline-freezer", freezer_controls),
                                ("source58", result)):
            for stream in ("stdout", "stderr"):
                raw = observed[stream + "_bytes"]
                require(len(raw) <= 64 << 10, "inline original test stream ceiling exceeded; archive retains full bytes")
                items.append(b"HIA_PYTHON_SOURCE_ORIGINAL_STREAM " + wire(
                    {"gate": label, "stream": stream, **digest(raw),
                     "base64": base64.b64encode(raw).decode("ascii")}))
        result_marker = {"schema": SCHEMA, "status": "CATALOG11_FREEZER_SOURCE58_PASS", "summary": summary,
                         "source_commit": spec["source"]["commit"], "source_tree": spec["source"]["tree"],
                         "controller_commit": actual_commit, "counts": report["counts"],
                         "qualified_scope": "11 offline catalog controls and 58 Source controls only",
                         "other_qualification": report["qualification"],
                         "aggregate_source_tests": 69, "gates": report["gates"],
                         "actual_native_catalog_verified": False,
                         "command": test_record["record"], "outer_terminal_required": True}
        items.append(b"HIA_PYTHON_SOURCE_RESULT " + wire(result_marker))
        encoded = b"".join(items)
        require(len(encoded) <= INLINE_LIMIT - 4096, "complete controlled stdout ceiling exceeded")
        remaining()
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        remaining()
        terminal = {"schema": SCHEMA, "status": "CATALOG11_FREEZER_SOURCE58_PASS", "exit_code": 0,
                    "summary": summary, "emitted_bytes": len(encoded), "emitted_sha256": hashlib.sha256(encoded).hexdigest(),
                    "monotonic_ns": time.monotonic_ns(), "deadline_monotonic_ns": DEADLINE_NS,
                    "outer_job_success_required": True}
        sys.stdout.buffer.write(b"HIA_PYTHON_SOURCE_TERMINAL " + wire(terminal))
        sys.stdout.buffer.flush()
        remaining()
        return 0
    except BaseException as exc:
        report["status"] = "CATALOG_SOURCE_FAILED"
        report["failure"] = {"type": type(exc).__name__, "message": str(exc)}
        report["first_failure"] = {"phase": report["phase"], **report["failure"]}
        for gate in report["gates"]:
            if gate["label"] == report["phase"] and gate["status"] == "NOT_RUN":
                gate["status"] = "FAILED"
                gate["failure"] = report["failure"]
        report["finished_monotonic_ns"] = time.monotonic_ns()
        failure = save("catalog-source-failure.json", wire(report))
        sys.stdout.buffer.write(b"HIA_PYTHON_SOURCE_TERMINAL " + wire(
            {"schema": SCHEMA, "status": "CATALOG_SOURCE_FAILED", "exit_code": 1,
             "failure": failure, "message": str(exc), "monotonic_ns": time.monotonic_ns(),
             "deadline_monotonic_ns": DEADLINE_NS, "cleanup_end_monotonic_ns": CLEANUP_END_NS,
             "prior_pass_markers_are_not_authority": True}))
        sys.stdout.buffer.flush()
        return 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal_seen)
    signal.signal(signal.SIGINT, signal_seen)
    try:
        raise SystemExit(main())
    except Exception as failure:
        print("HIA_PYTHON_SOURCE_BOOTSTRAP_ERROR " + json.dumps(
            {"type": type(failure).__name__, "message": str(failure)}, ensure_ascii=False), file=sys.stderr, flush=True)
        raise
