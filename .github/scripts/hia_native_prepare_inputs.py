"""Overlap only unprivileged fixed-package download and source materialization.

The original APT refresh finishes before the existing pidfd owner is created.
The original materializer and every package verifier remain unchanged. Both
children, all their descendants and the original three-second cleanup must
finish before the workflow may start its separate 180-second cold owner.
This input receipt does not qualify native, Rust or installed behavior.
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
import types

SELF = ".github/scripts/hia_native_prepare_inputs.py"
PREPARATION = ".github/scripts/hia_native_prepare.py"
TOOLCHAIN = ".github/scripts/hia_native_toolchain.py"
INPUTS = (SELF, PREPARATION, TOOLCHAIN,
          ".github/scripts/hia_native_prepare_projection.json",
          ".github/workflows/hia-runtime-native.yml")
PREPARATION_PIN = {"bytes": 57999,
    "sha256": "386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f"}
TOOLCHAIN_PIN = {"bytes": 14040,
    "sha256": "84c525e062cc7323b6a742487754689e544317e07ac826ffc0c4e1ad2318b7be"}
MAX_WORK_SECONDS = 900


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def git(source, *arguments):
    return subprocess.run(["git", "--no-replace-objects", "-C", str(source), *arguments],
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def source_head(source):
    head = git(source, "rev-parse", "HEAD").decode().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", head), "complete current source HEAD required")
    return head


def compile_module(name, path, raw):
    require(name not in sys.modules, "foreign input-owner module is already loaded")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    # -B alone would still read a valid timestamp pyc. Execute captured bytes.
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def load_sources(source, expected_head):
    """Bind current Git bytes and terminal physical custody before any APT work."""
    source = source.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source required")
    require(re.fullmatch(r"[0-9a-f]{40}", expected_head)
            and source_head(source) == expected_head, "current source HEAD differs")
    path = source / PREPARATION
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
            "ordinary original preparation owner required")
    raw = path.read_bytes()
    require(pin(raw) == PREPARATION_PIN and raw == git(source, "show", expected_head + ":" + PREPARATION),
            "complete original preparation owner changed")
    preparation = compile_module("hia_native_inputs_original_preparation", path, raw)
    captured = {name: preparation._main_source_content(source, name) for name in INPUTS}
    require(captured[PREPARATION][0] == raw
            and captured[SELF][0] == Path(__file__).read_bytes(), "executing input owners differ from source")
    tree = {}
    for row in git(source, "ls-tree", "-z", expected_head, "--", *INPUTS).split(b"\0"):
        if row:
            identity, name = row.split(b"\t", 1)
            mode, kind, digest = identity.decode().split()
            require(kind == "blob" and mode == "100644", "input-owner Git mode differs")
            tree[name.decode()] = digest
    require(set(tree) == set(INPUTS), "complete input-owner source domain differs")
    for name, (data, identity, _physical) in captured.items():
        require(identity["git_blob"] == tree[name] and identity["mode"] == 0o644
                and data == git(source, "show", expected_head + ":" + name),
                "complete committed input-owner bytes differ: " + name)
    require(pin(captured[TOOLCHAIN][0]) == TOOLCHAIN_PIN, "complete split toolchain owner changed")
    toolchain = compile_module("hia_native_inputs_toolchain", source / TOOLCHAIN, captured[TOOLCHAIN][0])

    def terminal():
        require(source_head(source) == expected_head, "source HEAD changed during input preparation")
        for name, original in captured.items():
            require(preparation._main_source_content(source, name) == original,
                    "input-owner source, mode or physical directory changed: " + name)

    terminal()
    return preparation, toolchain, terminal, {
        name: {"content": row[1], "physical": row[2]} for name, row in captured.items()}


def independent_destinations(source, qualification, packages, evidence, profile):
    roots = [source, qualification, packages, evidence, profile,
             qualification.with_name(qualification.name + ".preparation-input"),
             qualification.with_name(qualification.name + ".preparation-evidence")]
    require(all(path.is_absolute() for path in roots), "absolute input destinations required")
    for index, first in enumerate(roots):
        for second in roots[index + 1:]:
            require(not first.is_relative_to(second) and not second.is_relative_to(first),
                    "input source and all output namespaces must be independent")
    for path in roots[1:]:
        require(path.parent.resolve(strict=True) == path.parent and not path.exists() and not path.is_symlink(),
                "fresh ordinary input output required: " + str(path))
    for path in (packages, evidence, profile):
        require(path.parent != qualification.parent
                or not path.name.startswith(qualification.name + "."),
                "input output overlaps the materializer's retained sibling namespace")


def own_inputs(preparation, commands, evidence, *, work_seconds=MAX_WORK_SECONDS):
    """One original owner covers the two fixed unprivileged subprocess trees."""
    require(type(work_seconds) in (int, float) and 0 < work_seconds <= MAX_WORK_SECONDS,
            "input work cannot exceed the original 900-second job bound")
    require(len(commands) == 2 and {row[0] for row in commands} == {"source", "packages"},
            "exactly the source and package children are required")
    owner = preparation.Owner()
    started = time.monotonic_ns()
    deadline = time.monotonic() + work_seconds
    children = {}
    error = None
    cleanup = None
    interrupted = None
    try:
        for name, command, cwd in commands:
            children[name] = owner.launch(name, command, evidence, cwd=cwd)
        while True:
            owner.tick()
            require(not owner.interrupted, "input preparation was cancelled")
            require(time.monotonic() < deadline, "input preparation exceeded its unchanged job bound")
            require(all(child.returncode in (None, 0) for child in children.values()),
                    "original source materializer or fixed package download failed")
            if all(child.returncode == 0 for child in children.values()):
                require(owner.observed_echild, "input preparation left an owned descendant")
                break
            time.sleep(0.02)
    except BaseException as caught:
        error = caught
    finally:
        try:
            cleanup = owner.cleanup()
            interrupted = owner.interrupted
            result = {"status": "PASS" if error is None and cleanup["complete"] else "FAIL",
                      "started_monotonic_ns": started, "finished_monotonic_ns": time.monotonic_ns(),
                      "work_seconds": work_seconds, "cleanup": cleanup,
                      "interrupted_signal": interrupted, "events": owner.events,
                      "returncodes": {name: child.returncode for name, child in children.items()},
                      "error": str(error) if error else None}
        finally:
            owner.close()
    return result


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "input preparation requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "qualification-source", "packages", "evidence", "profile-output", "github-output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--invocation", required=True)
    args = parser.parse_args()
    source, qualification, packages, evidence, profile = (
        getattr(args, name).absolute() for name in
        ("source", "qualification_source", "packages", "evidence", "profile_output"))
    independent_destinations(source, qualification, packages, evidence, profile)
    preparation, toolchain, terminal, inputs = load_sources(source, args.expected_head)
    evidence.mkdir(mode=0o700)
    result = {"schema": "hepta.runtime.native-input-overlap.v1", "status": "FAIL",
              "source_head": args.expected_head, "invocation": args.invocation,
              "source": str(source), "qualification_source": str(qualification),
              "packages": str(packages), "input_owners": inputs,
              "original_job_seconds": 900, "cold_original_seconds": 180,
              "cold_original_cleanup_seconds": 3, "native_or_rust_executed": False,
              "historical_pass_relabelled": False, "current_workflow_qualified_by_source_mapping": False}
    code = 1
    try:
        # Synchronous original sudo commands finish before the owner or either
        # concurrent child exists. No privileged command is sent to Owner.
        capture = toolchain.prepare_pack(source, packages, args.invocation)
        terminal()
        require(os.getuid() == os.geteuid() and os.geteuid() != 0,
                "overlapped package download must run as the ordinary CI user")
        source_command = [sys.executable, "-I", "-B", str(source / PREPARATION), "materialize",
                          "--source", str(source), "--output", str(qualification)]
        commands = [("source", source_command, None),
                    ("packages", toolchain.download_command(capture), packages)]
        result["owned_children"] = own_inputs(preparation, commands, evidence)
        require(result["owned_children"]["status"] == "PASS", "owned input preparation failed")
        terminal()
        digest = toolchain.finish_pack(capture)
        original = toolchain.verify(source, packages, args.invocation, digest)
        package_names = sorted(path.name for path in packages.iterdir())
        package_capture = {name: preparation._main_source_content(packages, name) for name in package_names}
        require(toolchain.verify(source, packages, args.invocation, digest) == original
                and toolchain.installed_packages() == capture["packages"]
                and toolchain.tool_identities() == capture["tools_before"],
                "complete packages or actual tools changed after owned preparation")
        profile_capture = preparation._main_source_content(evidence, "source.stdout")
        profile_raw = profile_capture[0]
        require(type(json.loads(profile_raw)) is dict, "original materializer did not return its complete report")
        with profile.open("xb") as stream:
            stream.write(profile_raw)
        require(profile.read_bytes() == profile_raw, "original materializer profile changed while copying")
        terminal()
        require(sorted(path.name for path in packages.iterdir()) == package_names
                and all(preparation._main_source_content(packages, name) == before
                        for name, before in package_capture.items())
                and preparation._main_source_content(evidence, "source.stdout") == profile_capture,
                "complete prepared input bytes, modes or physical custody changed at terminal readback")
        result.update(status="CURRENT_INPUT_PREPARATION_PASS", toolchain_sha256=digest,
                      toolchain_manifest=pin((packages / "manifest.json").read_bytes()),
                      source_profile=pin(profile_raw), source_profile_path=str(profile),
                      complete_input_readback=True, original_cold_started=False)
        with args.github_output.open("a") as stream:
            stream.write("toolchain_sha256=" + digest + "\n")
        code = 0
    except BaseException as error:
        result["error"] = type(error).__name__ + ": " + str(error)
        interrupted = result.get("owned_children", {}).get("interrupted_signal")
        if interrupted:
            code = 128 + interrupted
    preparation.write_json(evidence / "input-result.json", result)
    print(json.dumps({"status": result["status"], "returncode": code,
                      "evidence": str(evidence), "source_head": args.expected_head}, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
