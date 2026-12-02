#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe the unchanged current-native consumers on an authorized physical host.

Product source, the separate observer, resource ceilings and physical host are
recorded independently. The GitHub-only campaign CLI is not invoked. Its
existing-source admission and existing-endpoint consumer composition are reused.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import time
import traceback


def require(value, message):
    if not value:
        raise ValueError(message)


def git(root, *arguments):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "-C", str(root), *arguments],
        stderr=subprocess.PIPE, timeout=30)


def exact_module(root, commit, name):
    path = root / "tests" / name
    require(path.is_file() and not path.is_symlink(), "ordinary observer source required")
    raw = path.read_bytes()
    require(raw == git(root, "show", commit + ":tests/" + name),
            "observer differs from the selected product source")
    specification = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(specification)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def preexisting_user_scope():
    user = pwd.getpwuid(os.getuid())
    require(user.pw_uid != 0, "a non-root physical operator is required")
    checks = [
        (["loginctl", "show-user", user.pw_name, "-p", "Linger", "--value"], b"yes"),
        (["systemctl", "is-active", "user@" + str(user.pw_uid) + ".service"], b"active"),
    ]
    rows = []
    for command, expected in checks:
        result = subprocess.run(command, capture_output=True, timeout=15)
        require(result.returncode == 0 and result.stdout.strip() == expected,
                "physical execution requires the pre-existing active user scope")
        rows.append({"argv": command, "returncode": result.returncode,
                     "stdout": result.stdout.decode(), "stderr": result.stderr.decode()})
    require(Path("/run/user/" + str(user.pw_uid) + "/bus").exists()
            and Path("/run/sshd").is_dir(), "pre-existing SSH and user bus directories required")
    return {"user": user.pw_name, "uid": user.pw_uid, "checks": rows,
            "linger_enable_required": False, "user_service_start_required": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "host-label", "observer-commit", "observer-blob"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "physical observer requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "this physical campaign requires Linux x86-64")
    require(os.environ.get("GITHUB_ACTIONS") != "true"
            and os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted",
            "physical observation must not impersonate a hosted runner")
    own = Path(__file__).read_bytes()
    require(hashlib.sha1(b"blob " + str(len(own)).encode() + b"\0" + own).hexdigest() == args.observer_blob,
            "physical observer differs from its separately published Git blob")
    runtime, source, output = (value.absolute() for value in (args.runtime_source, args.hepta, args.output))
    require(all(path.resolve(strict=True) == path for path in (runtime, source)),
            "canonical product source directories required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source), "a fresh independent physical output is required")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    diagnostics = output / "physical-diagnostics"
    diagnostics.mkdir(mode=0o700)
    report = {
        "schema": "hepta.runtime.physical-current-native-campaign.v1", "status": "HOLD",
        "observer": {"commit": args.observer_commit, "blob": args.observer_blob,
                     "sha256": hashlib.sha256(own).hexdigest(), "path": str(Path(__file__).absolute())},
        "physical_host": args.host_label, "commands": {}, "cleanup_errors": [],
        "claims": {"product_sources_changed": False, "original_stage_budgets_changed": False,
                   "historical_add_only_profile_qualified": False, "production_activated": False,
                   "github_hosted_profile_qualified": False, "whole_worker_qualified": False},
        "outer_resource_request": {"cpu_quota_percent": 400, "memory_max_bytes": 8589934592, "nice": 5},
    }
    started = time.monotonic_ns()
    ssh = progress = None
    progress_streams = []

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        for name in ("acceptance", "lifecycle"):
            path = output / (name + ".command.json")
            if path.exists():
                report["commands"][name] = json.loads(path.read_bytes())
        (output / "physical-campaign.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def interrupted(signum, frame):
        raise InterruptedError("physical observer received signal " + str(signum))

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        save()
        require(git(runtime, "rev-parse", "HEAD").decode().strip() == args.expected_runtime_source,
                "selected Runtime source differs")
        campaign = exact_module(runtime, args.expected_runtime_source, "hia_current_native_campaign.py")
        admission = campaign.select_source(runtime, args.expected_runtime_source)
        common = campaign.load_observer(runtime, args.expected_runtime_source, "hia_native_helper_mcp_integration.py")
        consumer = campaign.load_observer(runtime, args.expected_runtime_source, "hia_current_native_acceptance.py")
        lifecycle = campaign.load_observer(runtime, args.expected_runtime_source, "hia_current_native_lifecycle.py")
        expected_hepta = admission["hepta_source"]["commit"]
        observed = common.source_identity(source, expected_hepta)
        require(observed["tree"] == admission["hepta_source"]["tree"], "selected Hepta tree differs")
        catalog = campaign.tracked_bytes(source, expected_hepta, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
        require(campaign.pin(catalog) == admission["catalog"]
                and len(campaign.strict_json(catalog)["tools"]) == 11, "complete source catalog differs")
        report["source_admission"] = admission
        report["sources"] = {"runtime": admission["runtime_source"], "hepta": observed}
        report["preexisting_user_scope"] = preexisting_user_scope()
        report["host"] = {"uname": list(os.uname()), "load_average": list(os.getloadavg()),
                          "python": sys.version, "executable": sys.executable,
                          "cpu_count": os.cpu_count(), "cgroup": Path("/proc/self/cgroup").read_text()}
        for name in ("cpuinfo", "meminfo", "stat"):
            (diagnostics / ("proc-" + name + ".txt")).write_bytes(Path("/proc", name).read_bytes())
        result = subprocess.run(["lscpu", "--json"], capture_output=True, timeout=15)
        require(result.returncode == 0, "physical CPU inventory failed")
        (diagnostics / "lscpu.json").write_bytes(result.stdout)
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                cgroup = Path("/sys/fs/cgroup") / line[3:].lstrip("/")
                for name in ("cpu.max", "cpu.stat", "cpuset.cpus.effective", "memory.max"):
                    path = cgroup / name
                    if path.is_file():
                        (diagnostics / ("own-cgroup-" + name + ".txt")).write_bytes(path.read_bytes())
        environment = {key: value for key, value in common.clean_environment().items()
                       if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        ssh_output = output / "ssh"
        ssh_output.mkdir(mode=0o700)
        private = ssh_output / "private"
        private.mkdir(mode=0o700)
        ssh = common.DisposableSSH(private, ssh_output, environment)
        ssh.start()
        require(not ssh.linger_enabled_here, "physical owner must not enable user linger")
        report["ssh_target"] = ssh.target
        progress_path = runtime / ".github/scripts/hia_current_native_progress.py"
        campaign.tracked_bytes(runtime, args.expected_runtime_source,
                               ".github/scripts/hia_current_native_progress.py")
        progress_streams = [(diagnostics / name).open("xb") for name in ("progress.stdout", "progress.stderr")]
        progress = subprocess.Popen([sys.executable, "-I", "-B", progress_path,
            "--campaign-output", output, "--diagnostics", diagnostics],
            cwd=runtime, env=environment, stdout=progress_streams[0], stderr=progress_streams[1])
        save()
        report["result"] = campaign.run_profiles(runtime, source, output, args.expected_runtime_source,
            expected_hepta, ssh.env, ssh.target, consumer, lifecycle, save, catalog)
        require(common.source_identity(runtime, args.expected_runtime_source) == admission["runtime_source"]
                and common.source_identity(source, expected_hepta) == observed
                and campaign.select_source(runtime, args.expected_runtime_source) == admission,
                "source identity changed across physical execution")
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if progress is not None:
            (diagnostics / "native-progress.stop").touch()
            try:
                progress.wait(timeout=20)
                require(progress.returncode == 0, "physical phase observer failed")
            except BaseException as exc:
                report["cleanup_errors"].append("phase observer: " + str(exc))
                if progress.poll() is None:
                    progress.terminate()
                    try:
                        progress.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        progress.kill()
                        progress.wait(timeout=5)
        for stream in progress_streams:
            stream.close()
        if ssh is not None:
            try:
                report["cleanup_errors"].extend(ssh.close())
            except BaseException as exc:
                report["cleanup_errors"].append("SSH owner: " + str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "physical-campaign.json")}))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
