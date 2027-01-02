#!/usr/bin/env python3
"""Fresh fixed-13127 source23 only; this carrier has no Worker/native route."""
from __future__ import annotations
import argparse
import ast
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hia_worker_source23_owner import memory, pin, run as bounded, save

SOURCE_COMMIT = "13127dd99ee3b11cdf10e66e726b7d0dbb11132d"
SOURCE_TREE = "d4f4bf924684d6dd2272218e711586090f31d70c"
HISTORY_COMMIT = "8dadd4d2a2beb46cbe730bfeca941320ffdcf712"
HISTORY_TREE = "1f0a999685fd85e853d28cb5774e5f025bd49c38"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
BRANCH = "source/hia-worker-source23-13127-5ff1fe7-v1"
WORKFLOW = ".github/workflows/hia-worker-source23-13127.yml"
CLOUD = ".github/workflows/cloud-compute.yml"
INPUTS_SHA256 = "af10635c8053b13011235b5314ed1e8fcf2f678755b835683d0df64e9cbc3049"
AUDIT_SHA256 = "13ce351b0fb346a332aa683f93ac04ea098d588a7949162e023632098cf08545"
SOURCE_SECONDS, FIXTURE_SECONDS, GIT_SECONDS, CLEANUP_SECONDS = 9000, 90, 30, 3
MIN_MEMORY, MIN_DISK = 3 * 1024**3, 8 * 1024**3
FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
ADDED_PATHS = (
    WORKFLOW,
    ".github/scripts/hia_worker_source23_hosted.py",
    ".github/scripts/hia_worker_source23_owner.py",
    ".github/scripts/test_hia_worker_source23_hosted.py",
    ".github/scripts/hia_worker_source23_inputs.json",
    ".github/scripts/hia_worker_source23_old_workflows.json",
    "docs/audit/HIA_WORKER_SOURCE23_HOSTED_13127.md",
)


class Refusal(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def native9(st):
    return {key: getattr(st, key) for key in FIELDS}


def file_record(path):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "an independent ordinary source file is required")
    require(before.st_uid == os.geteuid(), "source owner differs")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    sha = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
    size = 0
    try:
        require(native9(os.fstat(fd)) == native9(before), "source open identity changed")
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            size += len(block)
            sha.update(block)
            git.update(block)
        require(size == before.st_size, "source size changed")
        require(native9(os.fstat(fd)) == native9(before), "source read identity changed")
        require(native9(path.lstat()) == native9(before), "source path identity changed")
    finally:
        os.close(fd)
    return {"bytes": size, "sha256": sha.hexdigest(), "git_blob": git.hexdigest(),
            "mode": format(stat.S_IMODE(before.st_mode), "04o"), "native9": native9(before)}


def frame(root):
    root = Path(root)
    require(root.resolve(strict=True) == root and root.is_dir(), "canonical source root required")
    rows = {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            require(not (Path(directory) / name).is_symlink(), "source directory symlink")
        for name in files:
            path = Path(directory) / name
            rows[path.relative_to(root).as_posix()] = file_record(path)
    return dict(sorted(rows.items()))


def portable(rows):
    return {path: {key: row[key] for key in ("bytes", "sha256", "mode")}
            for path, row in rows.items()}


def resources(path):
    disk = shutil.disk_usage(path)
    return {"memory": memory(), "disk": {"total": disk.total, "used": disk.used, "free": disk.free},
            "minimum_MemAvailable": MIN_MEMORY, "minimum_disk_free": MIN_DISK,
            "new_host_preparation_guards": True}


def check_resources(value):
    require(value["memory"]["MemAvailable"] >= MIN_MEMORY, "host RAM preparation guard")
    require(value["disk"]["free"] >= MIN_DISK, "host disk preparation guard")


def clean_env(tmp):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "PYTHON", "LD_"))
           and key not in ("GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "SSH_AUTH_SOCK")}
    env.update({"PYTHONDONTWRITEBYTECODE": "1", "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0", "TMPDIR": str(tmp), "LC_ALL": "C.UTF-8"})
    return env


def git_read(root, args, evidence, label, env):
    argv = ["/usr/bin/git", "--no-replace-objects", "-C", str(root), *args]
    record = bounded(evidence, label, argv, GIT_SECONDS, cwd=root, env=env)
    require(record["passed"], "ordinary Git identity read failed: " + label)
    return (Path(evidence) / (label + ".stdout")).read_bytes()


def check_context(context):
    require(context.get("GITHUB_ACTIONS") == "true", "hosted execution context required")
    require(context.get("GITHUB_REPOSITORY") == REPOSITORY, "repository differs")
    require(context.get("GITHUB_EVENT_NAME") == "push", "only the fixed branch push is allowed")
    require(context.get("GITHUB_REF") == "refs/heads/" + BRANCH, "branch differs")
    require(context.get("GITHUB_RUN_ATTEMPT") == "1", "a previous attempt must not be replayed")
    require(re.fullmatch(r"[0-9a-f]{40}", context.get("GITHUB_SHA", "")) is not None, "head identity missing")
    require(re.fullmatch(r"[0-9]+", context.get("GITHUB_RUN_ID", "")) is not None, "run identity missing")


def methods(raw):
    program = ast.parse(raw)
    selected = [node for node in program.body
                if isinstance(node, ast.ClassDef) and node.name == "CurrentServiceSourceControls"]
    require(len(selected) == 1, "source control class differs")
    return sorted(node.name for node in selected[0].body
                  if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"))


def source23_command(python, source, fixture):
    return [python, "-I", "-B", str(source / "authoring/current_registry_source_v2/source_controls.py"),
            "--historical-fixture", str(fixture / "MANIFEST.json")]


def fixture_command(python, source, fixture, donor):
    return [python, "-I", "-B", str(source / "authoring/current_registry_source_v2/integrate_source.py"),
            "--source", str(source), "--prepare-historical-fixture", str(fixture),
            "--historical-git-root", str(donor)]


def suite_completion(stderr):
    text = stderr.decode("utf-8", "strict")
    summaries = re.findall(r"^Ran ([0-9]+) tests? in ([0-9.]+)s$", text, re.MULTILINE)
    counts = [int(count) for count, _ in summaries]
    terminal_ok = re.search(r"\nOK\s*\Z", text) is not None
    bad = re.search(r"^(?:FAILED|ERROR:|FAIL:|UNEXPECTED SUCCESS:)|\bskipped=|\bexpected failures=", text, re.MULTILINE)
    return {"reported_test_summaries": summaries, "top_level": 23,
        "nested_predecessor": 16, "observed_counts_exact": counts == [16, 23],
        "terminal_ok": terminal_ok, "failure_or_skip_marker": bool(bad),
        "passed": counts == [16, 23] and terminal_ok and not bad}


def validate_delta(raw):
    actual = {}
    for line in raw.decode("utf-8").splitlines():
        status, path = line.split("\t", 1)
        require(path not in actual, "duplicate carrier delta")
        actual[path] = status
    expected = {path: "A" for path in ADDED_PATHS}
    expected[CLOUD] = "M"
    require(actual == expected, "carrier modifies a product input or unknown workflow")


def cloud_inverse(raw):
    addition = ("  push:\n    branches-ignore:\n      - '" + BRANCH + "'\n    paths:\n").encode()
    require(raw.count(addition) == 1, "cloud exclusion is not the one exact insertion")
    return raw.replace(addition, b"  push:\n    paths:\n", 1)


def check_git_source(rows, raw):
    entries = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, path = item.split(b"\t")
        mode, kind, oid = meta.decode("ascii").split()
        name = path.decode("utf-8")
        require(name.startswith("hia/") and kind == "blob" and mode in ("100644", "100755"),
                "unexpected source tree entry")
        require(name[4:] not in entries, "duplicate source entry")
        entries[name[4:]] = {"git_blob": oid, "mode": mode[2:]}
    require(set(entries) == set(rows), "complete Git/source domain differs")
    require(all(rows[name]["git_blob"] == item["git_blob"] and rows[name]["mode"] == item["mode"]
                for name, item in entries.items()), "complete Git/source bytes or mode differs")


def run(carrier, donor, out):
    carrier, donor, out = Path(carrier), Path(donor), Path(out)
    check_context(os.environ)
    require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 runner required")
    require(sys.version_info[:2] == (3, 12), "Python 3.12 source lane required")
    require(os.geteuid() != 0, "ordinary unprivileged hosted user required")
    for root in (carrier, donor):
        require(root.is_absolute() and root.resolve(strict=True) == root, "canonical checkout required")
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(out.parent == runner_temp and out.name == "hia-source23-" + os.environ["GITHUB_RUN_ID"] + "-1",
            "new task-private output identity differs")
    require(not out.exists(), "output already exists; do not resume an unknown attempt")
    out.mkdir(mode=0o700)
    evidence = out / "evidence"
    evidence.mkdir(mode=0o700)
    tmp = out / "tmp"
    tmp.mkdir(mode=0o700)
    env = clean_env(tmp)
    report = {"schema": "runtime.worker.source23.hosted.v1", "started_utc": utc(),
        "source_commit": SOURCE_COMMIT, "source_tree": SOURCE_TREE,
        "carrier_commit": os.environ["GITHUB_SHA"], "branch": BRANCH,
        "github_run_id": os.environ["GITHUB_RUN_ID"], "github_run_attempt": 1,
        "python": sys.version, "python_executable": sys.executable,
        "kernel_boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "platform": platform.platform(), "source_seconds": SOURCE_SECONDS,
        "fixture_seconds": FIXTURE_SECONDS, "git_seconds": GIT_SECONDS,
        "cleanup_seconds": CLEANUP_SECONDS, "new_host_verification_attempt": True,
        "old_source21_session16915": "UNKNOWN; not replayed",
        "worker_executed": False, "hia_compiler_executed": False, "hia_native_executed": False,
        "rust_executed": False, "ssh_calls": 0, "h_calls": 0, "source23_executed": False,
        "source23_launch_requested": False,
        "qualification_transferred": False, "worker_lifecycle_qualified": False,
        "whole_runtime_qualified": False, "passed": False}
    source_before = checkout_before = fixture_before = outside_before = None
    source = out / "runtime/hia"
    fixture = out / "history-fixture"
    try:
        precheck = resources(out)
        save(evidence / "resource-precheck.json", precheck)
        check_resources(precheck)
        manifest_raw = (carrier / ".github/scripts/hia_worker_source23_inputs.json").read_bytes()
        audit_raw = (carrier / ".github/scripts/hia_worker_source23_old_workflows.json").read_bytes()
        require(hashlib.sha256(manifest_raw).hexdigest() == INPUTS_SHA256, "input manifest changed")
        require(hashlib.sha256(audit_raw).hexdigest() == AUDIT_SHA256, "old workflow audit changed")
        manifest, audit = json.loads(manifest_raw), json.loads(audit_raw)
        require(manifest["source_commit"] == SOURCE_COMMIT and manifest["source_tree"] == SOURCE_TREE,
                "source manifest identity differs")
        require(len(manifest["hia"]) == 5052 and len(audit["workflows"]) == 32,
                "complete input or old workflow domain differs")
        (evidence / "inputs.json").write_bytes(manifest_raw)
        (evidence / "old-workflows.json").write_bytes(audit_raw)
        current = git_read(carrier, ["rev-parse", "HEAD"], evidence, "carrier-head", env).decode().strip()
        require(current == os.environ["GITHUB_SHA"], "carrier checkout head differs")
        parents = git_read(carrier, ["show", "-s", "--format=%P", "HEAD"], evidence, "carrier-parents", env).decode().strip()
        require(parents == SOURCE_COMMIT, "carrier is not a direct child of 13127")
        source_tree = git_read(carrier, ["rev-parse", SOURCE_COMMIT + "^{tree}"], evidence, "source-tree", env).decode().strip()
        require(source_tree == SOURCE_TREE, "fixed source tree differs")
        diff = git_read(carrier, ["diff", "--name-status", "--no-renames", SOURCE_COMMIT, "HEAD", "--"], evidence, "carrier-delta", env)
        validate_delta(diff)
        expected_workflows = {row["path"] for row in audit["workflows"]} | {WORKFLOW}
        actual_workflows = {path.relative_to(carrier).as_posix()
            for path in (carrier / ".github/workflows").iterdir() if path.is_file()}
        require(actual_workflows == expected_workflows, "workflow domain differs")
        for row in audit["workflows"]:
            raw = (carrier / row["path"]).read_bytes()
            if row["path"] == CLOUD:
                raw = cloud_inverse(raw)
            require(pin(raw) == row["identity"], "old workflow changed outside exact cloud exclusion")
            require(row["new_branch_push_eligible"] is False, "old workflow could trigger on this branch")
        history_head = git_read(donor, ["rev-parse", "HEAD"], evidence, "history-head", env).decode().strip()
        require(history_head == HISTORY_COMMIT, "historical checkout differs")
        history_tree = git_read(donor, ["rev-parse", "HEAD^{tree}"], evidence, "history-tree", env).decode().strip()
        require(history_tree == HISTORY_TREE, "historical tree differs")
        checkout_before = frame(carrier / "hia")
        require(portable(checkout_before) == manifest["hia"], "complete fixed HIA input differs")
        raw_tree = git_read(carrier, ["ls-tree", "-r", "-z", SOURCE_COMMIT, "--", "hia"], evidence, "fixed-hia-tree", env)
        check_git_source(checkout_before, raw_tree)
        save(evidence / "checkout-source-before.json", checkout_before)
        outside_before = {name: file_record(carrier / name) for name in manifest["outside_hia"]}
        require(portable(outside_before) == manifest["outside_hia"], "fixed pair or ancestry bytes differ")
        save(evidence / "outside-hia-before.json", outside_before)
        source.parent.mkdir(mode=0o700)
        shutil.copytree(carrier / "hia", source, copy_function=shutil.copyfile)
        for name, expected in manifest["hia"].items():
            (source / name).chmod(int(expected["mode"], 8))
        source_before = frame(source)
        require(portable(source_before) == manifest["hia"], "new independent source differs")
        require(all(source_before[name]["native9"]["st_ino"] != checkout_before[name]["native9"]["st_ino"]
                    or source_before[name]["native9"]["st_dev"] != checkout_before[name]["native9"]["st_dev"]
                    for name in source_before), "source copy shares an input inode")
        save(evidence / "source-before.json", source_before)
        program = (source / "authoring/current_registry_source_v2/source_controls.py").read_bytes()
        require(methods(program) == manifest["top_level_methods"] and len(methods(program)) == 23,
                "original complete23 entry changed")
        record = bounded(evidence, "original-fixture-preparer",
            fixture_command(sys.executable, source, fixture, donor), FIXTURE_SECONDS, cwd=out, env=env)
        report["fixture_owner"] = record
        require(record["passed"], "original historical fixture preparation failed")
        fixture_before = frame(fixture)
        require(portable({"summary.json": fixture_before["summary.json"]})["summary.json"]
                == manifest["historical_summary"], "original historical summary differs")
        save(evidence / "fixture-before.json", fixture_before)
        (evidence / "fixture").mkdir(mode=0o700)
        for name in ("MANIFEST.json", "summary.json", "PREPARATION.json"):
            shutil.copyfile(fixture / name, evidence / "fixture" / name)
        report["source23_launch_requested"] = True
        save(evidence / "STATE.json", report)
        record = bounded(evidence, "original-source23",
            source23_command(sys.executable, source, fixture), SOURCE_SECONDS, cwd=out, env=env)
        report["source23_owner"] = record
        report["source23_executed"] = record["pid"] is not None
        completion = suite_completion((evidence / "original-source23.stderr").read_bytes())
        report["suite_completion"] = completion
        require(record["passed"] and completion["passed"], "original complete source23 did not pass")
        report["passed"] = True
    except BaseException as exc:
        report["error"] = type(exc).__name__ + ": " + str(exc)
        report["passed"] = False
    finally:
        closure_errors = []
        for label, root, before in (("source", source, source_before),
                ("checkout-source", carrier / "hia", checkout_before),
                ("fixture", fixture, fixture_before)):
            if before is None:
                continue
            try:
                after = frame(root)
                save(evidence / (label + "-after.json"), after)
                same = before == after
                report[label + "_bytes_native9_unchanged"] = same
                if not same:
                    closure_errors.append(label + " changed")
            except BaseException as exc:
                closure_errors.append(label + ": " + repr(exc))
        if outside_before is not None:
            try:
                after = {name: file_record(carrier / name) for name in outside_before}
                save(evidence / "outside-hia-after.json", after)
                if outside_before != after:
                    closure_errors.append("outside HIA identity changed")
            except BaseException as exc:
                closure_errors.append("outside HIA: " + repr(exc))
        leftover = sorted(path.name for path in out.iterdir() if path.name.startswith("current-service-source-"))
        report["leftover_original_suite_directories"] = leftover
        if leftover:
            closure_errors.append("original suite temporary directory remains")
        report["closure_errors"] = closure_errors
        report["passed"] = bool(report["passed"] and not closure_errors)
        report["finished_utc"] = utc()
        report["resource_after"] = resources(out)
        save(evidence / "TERMINAL.json", report)
        files = {path.relative_to(evidence).as_posix(): file_record(path)
                 for path in sorted(evidence.rglob("*")) if path.is_file()}
        save(evidence / "EVIDENCE_MANIFEST.json", {"files": files,
             "manifest_self_excluded": True, "complete_streams_retained": True})
    print(json.dumps({key: report[key] for key in ("passed", "source_commit", "source23_executed",
        "worker_executed", "hia_native_executed", "whole_runtime_qualified")}, sort_keys=True))
    return 0 if report["passed"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--carrier", type=Path, required=True)
    parser.add_argument("--historical-donor", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    return run(args.carrier, args.historical_donor, args.output)


if __name__ == "__main__":
    raise SystemExit(main())
