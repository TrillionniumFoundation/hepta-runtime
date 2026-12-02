"""Own the original prerequisites and native preparation inside one 15-minute job.

Only independent commands overlap. The unchanged materializer and its full
terminal source checks must pass before pip reads its original requirements.
The unchanged native preparation starts after every prerequisite succeeds; it
still performs its original fresh source-map check before the 180+3 cold gate.
Every child stays owned through pidfds and ECHILD, including detached children.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import time

HERE = Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location("hia_prerequisite_current_owner", HERE / "hia_native_prepare.py")
prepare = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = prepare
SPEC.loader.exec_module(prepare)

JOB_SECONDS = 900
COMPILER_COMMIT = "d3e2c90173cf733e42b299d0c4274df4b593a12f"


@dataclass(frozen=True)
class Task:
    name: str
    command: tuple[str, ...]
    after: tuple[str, ...] = ()
    path_prefix: str | None = None


def require(value, message):
    if not value:
        raise ValueError(message)


def supervise(tasks, evidence, *, seconds=JOB_SECONDS, metadata=None, ready=None):
    """Run an explicit acyclic graph; failure/cancellation never opens a successor."""
    require(0 < seconds <= JOB_SECONDS, "the original 900-second job envelope is the upper bound")
    by_name = {task.name: task for task in tasks}
    require(tasks and len(by_name) == len(tasks), "nonempty unique commands required")
    for task in tasks:
        require(re.fullmatch(r"[a-z0-9-]+", task.name) and task.command
                and set(task.after) <= by_name.keys() and task.name not in task.after,
                "invalid owned dependency graph")
    pending = set(by_name)
    admitted = set()
    while pending:
        available = {name for name in pending if set(by_name[name].after) <= admitted}
        require(available, "cyclic owned dependency graph")
        admitted.update(available)
        pending -= available
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    owner = prepare.Owner()
    result = dict(schema="hepta.runtime.native-prerequisites-owner.v1", status="RUNNING",
                  started_at_ns=time.monotonic_ns(), work_seconds=seconds,
                  enclosing_job_seconds=JOB_SECONDS, cleanup_seconds=3, commands=[],
                  original_stage_budgets_changed=False, historical_pass_relabelled=False,
                  native_qualification_granted_by_scheduler=False, **(metadata or {}))
    deadline = time.monotonic() + seconds
    active, completed, records = {}, set(), {}
    error = None
    try:
        while len(completed) != len(tasks):
            owner.tick()
            require(not owner.interrupted, "owned native preparation interrupted")
            require(time.monotonic() < deadline, "owned native preparation exceeded its job envelope")
            for name, child in active.items():
                if child.returncode is not None and name not in completed:
                    records[name].update(returncode=child.returncode, finished_at_ns=time.monotonic_ns())
                    require(child.returncode == 0, "original command failed: " + name)
                    completed.add(name)
            for task in tasks:
                if task.name in active or not set(task.after) <= completed:
                    continue
                env = None
                if task.path_prefix is not None:
                    env = dict(os.environ, PATH=task.path_prefix + os.pathsep + os.environ.get("PATH", ""))
                child = owner.launch(task.name, task.command, evidence, env=env)
                active[task.name] = child
                record = dict(name=task.name, command=list(task.command), after=list(task.after),
                              pid=child.pid, started_at_ns=time.monotonic_ns(), returncode=None)
                if task.path_prefix is not None:
                    record["path_prefix"] = task.path_prefix
                records[task.name] = record
                result["commands"].append(record)
            if len(completed) != len(tasks):
                time.sleep(0.02)
        owner.tick()
        require(owner.observed_echild, "original commands left an owned descendant")
        if ready is not None:
            ready()
        require(time.monotonic() < deadline, "terminal admission exceeded the job envelope")
    except BaseException as caught:
        error = caught
        result["error"] = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        try:
            result["cleanup"] = owner.cleanup()
            for name, child in active.items():
                records[name]["returncode"] = child.returncode
                for suffix in ("stdout", "stderr"):
                    path = evidence / (name + "." + suffix)
                    raw = path.read_bytes()
                    records[name][suffix] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            result["interrupted_signal"] = owner.interrupted
            result["events"] = owner.events
            result["finished_at_ns"] = time.monotonic_ns()
            result["status"] = "PASS" if error is None and result["cleanup"]["complete"] else "FAIL"
            prepare.write_json(evidence / "result.json", result)
        finally:
            owner.close()
    return 128 + result["interrupted_signal"] if result["interrupted_signal"] else (0 if result["status"] == "PASS" else 1)


def command_graph(args):
    source, qualified, venv = args.source, args.qualification_source, args.venv
    python = sys.executable
    current = source / ".github/scripts/hia_native_prepare.py"
    common = ("--source", str(source))
    controls = (
        Task("source-controls", (python, "-I", "-B", str(source / ".github/scripts/test_hia_native_prepare.py"), "-v")),
        Task("transport-controls", (python, "-I", "-B", str(source / ".github/scripts/test_hia_native_prepare_transport.py"), "-v"),
             ("source-controls",)),
    )
    tasks = [
        Task("materialize", (python, "-I", "-B", str(current), "materialize", *common, "--output", str(qualified))),
        *controls,
        Task("venv", (python, "-m", "venv", str(venv))),
        Task("python-reference-libraries", (str(venv / "bin/python"), "-m", "pip", "install", "--only-binary=:all:",
             "-r", str(qualified / "tests/hia_native/python-reference-requirements.txt")), ("materialize", "venv")),
        Task("toolchain", (python, "-I", "-B", str(source / ".github/scripts/hia_native_toolchain.py"), "pack",
             *common, "--output", str(args.toolchain_output), "--invocation", args.invocation,
             "--github-output", str(args.github_output))),
    ]
    tasks.append(Task("native-prepare", (str(venv / "bin/python3"), "-I", "-B", str(current), "prepare",
        *common, "--qualification-source", str(qualified), "--hepta", str(args.hepta),
        "--output", str(args.output), "--evidence", str(args.prepare_evidence),
        "--source-transport", str(args.source_transport), "--invocation", args.invocation,
        "--github-output", str(args.github_output)),
        tuple(task.name for task in tasks), str(venv / "bin")))
    return tasks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "qualification-source", "hepta", "venv", "toolchain-output", "output",
                 "evidence", "prepare-evidence", "source-transport", "github-output", "github-env", "github-path"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--invocation", required=True)
    parser.add_argument("--expected-runtime-sha", required=True)
    args = parser.parse_args()
    for key, value in vars(args).items():
        if isinstance(value, Path):
            value = value.absolute()
            require(all(char not in str(value) for char in "\r\n\0"), "newline or NUL in workflow path")
            setattr(args, key, value)
    require(re.fullmatch(r"[0-9a-f]{40}", args.expected_runtime_sha), "exact Runtime commit required")
    require(re.fullmatch(r"[0-9]+-[0-9]+", args.invocation), "exact workflow invocation required")
    for path in (args.source, args.hepta):
        require(path.resolve(strict=True) == path and path.is_dir(), "ordinary exact source directory required")
    for path in (args.qualification_source, args.venv, args.toolchain_output, args.output,
                 args.evidence, args.prepare_evidence, args.source_transport):
        require(path.parent.resolve(strict=True) == path.parent and not path.exists() and not path.is_symlink(),
                "fresh independent command output required: " + str(path))
        require(not path.is_relative_to(args.source) and not path.is_relative_to(args.hepta),
                "command output must remain outside source")
    # These exact identity commands are also owned and retained. They cannot be
    # replaced by a remembered profile or a previously successful source tuple.
    git = "git"
    tasks = [
        Task("runtime-head", (git, "-C", str(args.source), "rev-parse", "HEAD")),
        Task("compiler-head", (git, "-C", str(args.hepta), "rev-parse", "HEAD")),
    ]
    graph = command_graph(args)
    # A small fixed verifier consumes the two captured Git outputs before any
    # source command, with no shell parsing and no credentials in arguments.
    check = ("import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
             "a=(p/'runtime-head.stdout').read_bytes(); b=(p/'compiler-head.stdout').read_bytes(); "
             "sys.exit(0 if a==sys.argv[2].encode()+b'\\n' and b==sys.argv[3].encode()+b'\\n' else 1)")
    tasks.append(Task("exact-source-identities", (sys.executable, "-I", "-B", "-c", check,
        str(args.evidence), args.expected_runtime_sha, COMPILER_COMMIT), ("runtime-head", "compiler-head")))
    tasks += [Task(task.name, task.command, task.after or ("exact-source-identities",), task.path_prefix) for task in graph]
    def terminal():
        profile = (args.evidence / "materialize.stdout").read_bytes()
        json.loads(profile)
        target = args.qualification_source.with_name(args.qualification_source.name + "-profile.json")
        with target.open("xb") as stream:
            stream.write(profile)
        # The original preparation already performed fresh complete map/head
        # verification after every native command and source transport seal.
        with args.github_env.open("a") as stream:
            stream.write("HIA_QUALIFICATION_SOURCE=" + str(args.qualification_source) + "\n")
        with args.github_path.open("a") as stream:
            stream.write(str(args.venv / "bin") + "\n")
    return supervise(tasks, args.evidence, metadata={
        "current_runtime_sha": args.expected_runtime_sha, "compiler_commit": COMPILER_COMMIT,
        "source": str(args.source), "qualification_source": str(args.qualification_source),
        "native_cold_seconds": 180, "native_cold_cleanup_seconds": 3,
        "cold_waits_for_all_original_prerequisites": True,
    }, ready=terminal)


if __name__ == "__main__":
    raise SystemExit(main())
