#!/usr/bin/env python3
"""Own one current-source installed acceptance and its original-job lifecycle.

The temporary SSH endpoint outlives both independent consumers. Their source,
installation and report checks remain unchanged; only this outer process owns
the temporary transport and its cleanup. The historical F/D profile is separate.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import traceback


SCHEMA = "hepta.runtime.current-native-candidate.v1"
PROFILE = "committed_seven_roots_and_derived_native_frontend"
HIA_TOOLS = frozenset(("hia_describe", "hia_artifact", "hia_read", "hia_context",
    "hia_inspect", "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate",
    "hia_adopt", "hia_rollback"))
PIN_PATH = ".github/hia-current-native-candidate.json"
# Aggregate observers include the existing public default/false builds, native
# installation, and original full launch/cancel producers. Every inner native
# deadline remains in its unchanged consumer, including cold 180 + 3 seconds.
ACCEPTANCE_OBSERVER_SECONDS = 43200
LIFECYCLE_OBSERVER_SECONDS = 8100


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_json(raw):
    def fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def candidate(document):
    require(type(document) is dict and set(document) == {"schema", "profile", "target", "hepta"},
            "current candidate must contain the complete explicit profile")
    require(document["schema"] == SCHEMA and document["profile"] == PROFILE
            and document["target"] == "linux-x86_64", "unsupported current native profile")
    selected = document["hepta"]
    require(type(selected) is dict and set(selected) == {"commit", "tree", "catalog_sha256"},
            "current candidate source identity is incomplete")
    for name, length in (("commit", 40), ("tree", 40), ("catalog_sha256", 64)):
        require(type(selected[name]) is str
                and re.fullmatch("[0-9a-f]{" + str(length) + "}", selected[name]) is not None,
                "invalid complete current candidate " + name)
    return selected


def catalogs(selected, native_raw, runtime_raw, deploy_raw):
    require(native_raw == runtime_raw and pin(native_raw)["sha256"] == selected["catalog_sha256"],
            "current Runtime and Hepta catalog bytes must match the frozen digest")
    catalog, deploy = read_json(native_raw), read_json(deploy_raw)
    tools = catalog.get("tools")
    require(type(tools) is list and len(tools) == 11
            and {row.get("name") for row in tools if type(row) is dict} == HIA_TOOLS,
            "current catalog must contain exactly the eleven HIA tools")
    deployed = deploy.get("tools")
    require(type(deployed) is list and len(deployed) == 11
            and all(type(row) is dict and row.get("name") in HIA_TOOLS
                    and row.get("title") == row["name"].replace("_", " ").upper() for row in deployed)
            and len({row["name"] for row in deployed}) == 11,
            "deployment catalog must contain each named tool and its fixed title once")
    native_by_name = {row["name"]: row for row in tools}
    deployed_by_name = {row["name"]: {key: value for key, value in row.items() if key != "title"}
                        for row in deployed}
    require(deploy.get("schema") == "hepta-native-tool-contract-v1"
            and type(deploy.get("tool_count")) is int and deploy["tool_count"] == 11
            and deploy.get("catalog_sha256") == selected["catalog_sha256"]
            and deployed_by_name == native_by_name,
            "deployment contract differs from the complete catalog")
    return {"native": pin(native_raw), "runtime": pin(runtime_raw), "deployment": pin(deploy_raw),
            "tools": sorted(HIA_TOOLS)}


def acceptance_parent(parent, sources, catalog_sha256):
    require(parent.get("schema") == "hepta.runtime.current-native-installed-consumer.v1"
            and parent.get("status") == "PASS" and parent.get("cleanup_errors") == [],
            "installed acceptance did not pass with confirmed cleanup")
    require(parent.get("sources") == sources
            and parent.get("legacy_runtime_catalog_identical") is True
            and parent.get("native_catalog_sha256") == catalog_sha256
            and parent.get("legacy_runtime_catalog_sha256") == catalog_sha256,
            "installed acceptance changed the common source or catalog")


def capture_current_runtime(root, expected):
    """Bootstrap only the selected, captured source helper; never read bytecode."""
    name = "tests/hia_current_runtime_source_scope.py"
    path = root / name
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                   "show", expected + ":" + name], timeout=20,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1"))
    if not 0 < len(raw) <= 512 << 10:
        raise RuntimeError("current Runtime scope helper exceeds its source bound")
    descriptors = []
    try:
        descriptors.append(os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC))
        for component in root.parts[1:]:
            descriptors.append(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                       dir_fd=descriptors[-1]))
        descriptors.append(os.open("tests", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                   dir_fd=descriptors[-1]))
        parent_before = os.fstat(descriptors[-1])
        descriptors.append(os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                   dir_fd=descriptors[-1]))
        before = os.fstat(descriptors[-1])
        actual = bytearray()
        while len(actual) <= len(raw):
            part = os.read(descriptors[-1], min(65536, len(raw) + 1 - len(actual)))
            if not part:
                break
            actual.extend(part)
        after = os.fstat(descriptors[-1])
        parent_after = os.fstat(descriptors[-2])
        stamp = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid,
                              item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        if not (before.st_mode & 0o170000 == 0o100000 and before.st_mode & 0o7777 == 0o644
                and before.st_nlink == 1 and bytes(actual) == raw
                and stamp(before) == stamp(after) and stamp(parent_before) == stamp(parent_after)
                and stamp(path.lstat()) == stamp(before)):
            raise RuntimeError("current Runtime scope helper differs from its captured Git source")
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    spec = importlib.util.spec_from_file_location("hia_current_runtime_source_scope", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.SourceScope.capture(root, expected)


def retain_installed_images(output, parent, public):
    """Export only admitted image bytes, never the private SSH material."""
    binding = parent["installed_binding"]
    controller = Path(binding["controller_directory"])
    installation = controller.parent.parent
    selected = {name: (controller / name, expected)
                for name, expected in binding["roles"].items()}
    for name, field in (("hia-agent-worker", "worker_entry_sha256"),
                        ("worker.json", "worker_profile_sha256")):
        path = installation / name
        raw = public.ordinary(path, 64 << 20)
        require(pin(raw)["sha256"] == binding[field], "installed export input changed: " + name)
        selected[name] = (path, pin(raw))
    service = Path(parent["distribution_inputs"][0]["depot"]) / "hia-mcp-service"
    service_pin = parent["distribution_inputs"][0]["members"]["hia-mcp-service"]
    selected["hia-mcp-service"] = (service, {key: service_pin[key] for key in ("bytes", "sha256")})
    destination = output / "installed-images"
    destination.mkdir(mode=0o700)
    retained = {}
    for name, (path, expected) in selected.items():
        require(Path(name).name == name and name not in (".", ".."), "unsafe installed image name")
        raw = public.ordinary(path, 64 << 20)
        require(pin(raw) == expected, "complete installed export input changed: " + name)
        target = destination / name
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o400)
        retained[name] = {"original_path": str(path), **expected}
    (destination / "manifest.json").write_text(json.dumps(retained, indent=2, sort_keys=True) + "\n")
    return retained


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    connection = parser.add_mutually_exclusive_group(required=True)
    connection.add_argument("--ssh-target")
    connection.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "current campaign requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "current campaign requires a non-root Linux x86-64 operator")
    if args.allow_disposable_sshd:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "disposable sshd is restricted to the selected GitHub-hosted runner")
    else:
        require(args.ssh_target and not args.ssh_target.startswith("-")
                and not any(ord(ch) < 32 for ch in args.ssh_target), "invalid existing SSH endpoint")
    os.umask(0o077)
    runtime, source, output = (path.absolute() for path in (args.runtime_source, args.hepta, args.output))
    require(runtime.resolve(strict=True) == runtime and source.resolve(strict=True) == source,
            "source paths must be canonical")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source), "campaign output must be a new independent directory")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-campaign.v1", "status": "HOLD",
        "profile": PROFILE, "commands": [], "checks": {}, "cleanup_errors": [],
        "claims": {"production_activated": False, "general_136_routes_replaced": False,
                   "historical_F_D_qualified": False, "historical_1146_protocol_qualified": False,
                   "whole_worker_qualified": False}}
    ssh = None
    original_term = signal.getsignal(signal.SIGTERM)
    def terminate(signum, frame):
        raise InterruptedError("campaign received SIGTERM")
    signal.signal(signal.SIGTERM, terminate)
    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    save()
    try:
        require(Path(__file__).absolute() == runtime / "tests/hia_current_native_campaign.py"
                and Path(__file__).read_bytes() == subprocess.check_output(["git", "--no-replace-objects",
                    "-C", str(runtime), "show", args.expected_runtime_source + ":tests/hia_current_native_campaign.py"]),
                "campaign differs from the exact Runtime source")
        require(subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                    "rev-parse", "HEAD"], text=True).strip() == args.expected_runtime_source,
                "Runtime HEAD differs before loading campaign dependencies")
        runtime_scope = capture_current_runtime(runtime, args.expected_runtime_source)
        report["runtime_source_scope"] = runtime_scope.binding
        report["hepta_source_root_boundary"] = runtime_scope.admit_hepta(source, args.expected_hepta_source)
        common = runtime_scope.load("hia_native_helper_mcp_integration.py")
        consumer = runtime_scope.load("hia_current_native_acceptance.py")
        public = runtime_scope.load("hia_installed_public_jobs_integration.py")
        report["sources"] = {"runtime": runtime_scope.identity,
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        raw = (runtime / PIN_PATH).read_bytes()
        selected = candidate(read_json(raw))
        require(selected["commit"] == args.expected_hepta_source
                and selected["tree"] == subprocess.check_output(["git", "--no-replace-objects",
                    "-C", str(source), "rev-parse", "HEAD^{tree}"], text=True).strip(),
                "selected Hepta commit or tree differs from the current candidate")
        report["candidate"] = {"path": PIN_PATH, **pin(raw), "selection": selected}
        report["catalogs"] = catalogs(selected,
            (source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes(),
            (runtime / "src/mcp/hia_tool_catalog.json").read_bytes(),
            (runtime / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        environment = common.clean_environment()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        if args.allow_disposable_sshd:
            ssh = common.DisposableSSH(private, output, environment)
            ssh.start()
            target, environment = ssh.target, ssh.env
        else:
            target = args.ssh_target
        report["ssh"] = {"target": target, "disposable_owned_by_campaign": ssh is not None,
                         "shared_by_original_consumers": True}
        save()
        common_args = ["--runtime-source", runtime, "--hepta", source,
                       "--expected-runtime-source", args.expected_runtime_source,
                       "--expected-hepta-source", args.expected_hepta_source]
        acceptance = output / "acceptance"
        lifecycle = output / "lifecycle"
        for label, script, arguments, timeout in (
            ("acceptance", "hia_current_native_acceptance.py",
             [*common_args, "--output", acceptance, "--ssh-target", target], ACCEPTANCE_OBSERVER_SECONDS),
            ("lifecycle", "hia_current_native_lifecycle.py", None, LIFECYCLE_OBSERVER_SECONDS)):
            if label == "lifecycle":
                parent_raw = (acceptance / "report.json").read_bytes()
                parent = read_json(parent_raw)
                acceptance_parent(parent, report["sources"], selected["catalog_sha256"])
                report["parent_acceptance"] = pin(parent_raw)
                arguments = [*common_args, "--parent-report", acceptance / "report.json",
                    "--parent-report-sha256", pin(parent_raw)["sha256"], "--output", lifecycle]
            try:
                consumer.capture_owned([sys.executable, "-I", "-B", runtime / "tests" / script, *arguments],
                    output, label, cwd=runtime, env=environment, timeout=timeout)
            finally:
                captured = output / (label + ".command.json")
                if captured.exists():
                    report["commands"].append(read_json(captured.read_bytes()))
                save()
            actual = read_json(((acceptance if label == "acceptance" else lifecycle) / "report.json").read_bytes())
            require(actual.get("status") == "PASS" and actual.get("cleanup_errors") == [],
                    label + " did not pass with confirmed cleanup")
            require(actual["sources"] == report["sources"], label + " source tuple changed")
            require(actual.get("runtime_source_scope") == report["runtime_source_scope"],
                    label + " selected Runtime execution-source closure changed")
            report["checks"][label] = True
            save()
        require(pin((acceptance / "report.json").read_bytes()) == report["parent_acceptance"],
                "parent report changed during lifecycle qualification")
        report["installed_images"] = retain_installed_images(output, parent, public)
        require(runtime_scope.admit_hepta(source, args.expected_hepta_source)
                == report["hepta_source_root_boundary"], "Hepta source root boundary changed")
        require(runtime_scope.verify() == report["runtime_source_scope"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "source tuple changed after the complete campaign")
        report["checks"]["same_parent_and_complete_installed_images_retained"] = True
        report["lifecycle_report"] = pin((lifecycle / "report.json").read_bytes())
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if ssh is not None:
            try:
                report["cleanup_errors"].extend(ssh.close())
            except BaseException as exc:
                report["cleanup_errors"].append(str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        try:
            save()
        finally:
            signal.signal(signal.SIGTERM, original_term)
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
