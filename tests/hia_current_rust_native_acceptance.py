#!/usr/bin/env python3
"""Exercise the real Rust MCP entry with one already qualified native installation.

The original eleven-tool scenario is imported unchanged. Its actual adoption
is followed by a new Rust process before the original rollback is submitted.
The native service campaign, public builds and private Rust release keep their
own source-bound producers and gates; this consumer cannot manufacture them.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import sys
import time
import traceback


SCHEMA = "hepta.runtime.current-rust-native-installed-consumer.v2"
SELF = "tests/hia_current_rust_native_acceptance.py"
RUST_RELEASE_SCHEMA = "hepta-runtime-release-manifest-v1"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def strict_json(raw):
    def fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def digest_argument(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None,
            "a complete lowercase SHA256 is required")
    return value


def load_runtime(root, name, expected):
    path = root / "tests" / name
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                   "show", expected + ":tests/" + name])
    require(path.read_bytes() == raw, "Runtime consumer dependency changed: " + name)
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def checkout_inventory(root, expected, ordinary):
    """Read every tracked file independently of Git's mutable index flags."""
    require(subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
            "rev-parse", "HEAD"], text=True).strip() == expected, "source HEAD changed")
    tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                   "ls-tree", "-r", "-z", expected])
    files = {}
    for entry in tree.split(b"\0"):
        if not entry:
            continue
        metadata, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = metadata.split(b" ")
        name = raw_name.decode()
        require(kind == b"blob" and mode in (b"100644", b"100755")
                and not name.startswith("/") and all(part not in ("", ".", "..")
                    for part in name.split("/")), "ordinary tracked source required")
        raw = ordinary(root / name, 512 << 20, mode=0o755 if mode == b"100755" else 0o644)
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(actual == blob.decode(), "complete tracked file differs: " + name)
        info = (root / name).stat(follow_symlinks=False)
        files[name] = {**pin(raw), "git_blob": actual, "mode": stat.S_IMODE(info.st_mode),
                       "device": info.st_dev, "inode": info.st_ino,
                       "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}
    require(files, "empty source inventory")
    return files


def private_rust_release(document, source_identity, cargo_lock_sha256, deploy_names):
    """Admit the existing private-release schema without relaxing its source."""
    require(type(document) is dict and set(document) == {
        "schema", "source_commit", "source_tree", "cargo_lock_sha256", "rustc_version",
        "cargo_version", "build_command", "files"}, "complete private Rust release manifest required")
    require(document["schema"] == RUST_RELEASE_SCHEMA
            and document["source_commit"] == source_identity["commit"]
            and document["source_tree"] == source_identity["tree"]
            and document["cargo_lock_sha256"] == cargo_lock_sha256
            and document["build_command"] == "cargo +1.95.0 build --locked --release"
            and type(document["rustc_version"]) is str
            and document["rustc_version"].startswith("rustc 1.95.0 ")
            and type(document["cargo_version"]) is str
            and document["cargo_version"].startswith("cargo 1.95.0 "),
            "private release is not the pinned official Rust build of this exact source")
    files = document["files"]
    expected = set(deploy_names) | {"bin/hepta-runtime", "bin/hepta-runtime-jobctl"}
    require(type(files) is dict and set(files) == expected, "private release file inventory differs")
    for name, row in files.items():
        require(type(row) is dict and set(row) == {"bytes", "sha256", "mode"}
                and type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["mode"]) is str and row["mode"] in ("0644", "0755")
                and digest_argument(row["sha256"]), "invalid private release file: " + name)
        if name.startswith("bin/"):
            require(row["mode"] == "0755", "private release executable mode differs")
    return files


def selected_release_package(path, expected_sha256, lifecycle):
    """Use the existing publisher-aware reader only for the pinned package."""
    return lifecycle.release_package(Path(path), expected_sha256)


def current_installation(mode8, *, parent, acceptance_output, runtime, source,
                         public, common, consumer, expected=None, runtime_config=None,
                         expected_profile=None):
    """Re-admit the original complete mode-8 output and private runtime profile."""
    require(type(parent) is dict and parent.get("schema") ==
            "hepta.runtime.current-native-installed-consumer.v2",
            "the original current installation parent is required")
    original = parent.get("worker_installation_admission")
    require(type(original) is dict and original.get("schema") ==
            "hepta.runtime.current-mode8-installation.v1", "complete current admission missing")
    if expected is not None:
        require(encoded(original) == encoded(expected), "original complete admission changed")
    admission = mode8.admit_installation(acceptance=parent, acceptance_output=acceptance_output,
        runtime=runtime, source=source, public=public, common=common, consumer=consumer,
        expected=original)
    require(encoded(admission) == encoded(original), "current reader returned another admission")
    profile = None
    if runtime_config is not None:
        profile = mode8.bind_runtime_config(admission=admission, runtime_config=runtime_config,
                                           source=source, public=public)
        if expected_profile is not None:
            require(encoded(profile) == encoded(expected_profile), "private installed profile changed")
    return admission, profile


def wait_original_terminal(observed, wait, *, deadline, clock=time.monotonic):
    """Keep the original ninety-second bound through the last real poll."""
    require(clock() < deadline, "original Rust/native job remains unconfirmed")
    while observed.get("terminal_publication_confirmed") is not True:
        require(clock() < deadline, "original Rust/native job remains unconfirmed")
        observed = wait()
        require(clock() < deadline, "original Rust/native job remains unconfirmed")
    return observed


def owner_keys(intents, profile):
    # These installed fields are all explicit, so serde's defaults and omitted
    # optional fields cannot silently change the canonical profile identity.
    require(type(profile) is dict and set(profile) == {
        "host", "python_executable", "working_directory", "state_root", "artifact_roots",
        "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_manifest",
        "native_helpers_sha256", "timeout_seconds", "memory_max_bytes"},
        "the installed native Worker profile must be complete")
    profile_digest = hashlib.sha256(encoded(profile)).hexdigest()
    keys = set()
    for row in intents:
        arguments, tool = row["arguments"], row["tool"]
        key = arguments.get("request_key")
        if type(key) is str:
            identity = {"tool": tool, "key": key}
        else:
            body = {"schema": "hia-agent-worker-request-v1", "tool": tool,
                "arguments": arguments, "profile_sha256": profile_digest,
                "catalog_sha256": profile["catalog_sha256"]}
            identity = {"tool": tool, "readonly_request_sha256": hashlib.sha256(encoded(body)).hexdigest()}
        keys.add("hia-agent-" + hashlib.sha256(encoded(identity)).hexdigest())
    return keys


def worker_arguments(profile):
    result = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"],
        "--expected-worker-sha256", profile["worker_sha256"],
        "--expected-backend-sha256", profile["backend_sha256"],
        "--expected-catalog-sha256", profile["catalog_sha256"]]
    for root in profile["artifact_roots"]:
        result.extend(["--artifact-root", root])
    result.extend(["--native-helpers-manifest", profile["native_helpers_manifest"],
        "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"])
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "parent-report", "runtime-release-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source"):
        parser.add_argument("--" + name, required=True)
    for name in ("parent-report-sha256", "runtime-release-manifest-sha256"):
        parser.add_argument("--" + name, required=True, type=digest_argument)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "Rust/native acceptance requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "Rust/native acceptance requires a non-root Linux x86-64 operator")
    os.umask(0o077)
    runtime, source, parent_path, release_path = (path.resolve(strict=True) for path in (
        args.runtime_source, args.hepta, args.parent_report, args.runtime_release_manifest))
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(source)
            and not output.is_relative_to(parent_path.parent)
            and not output.is_relative_to(release_path.parent), "new output must be outside original inputs")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "HOLD", "checks": {}, "cleanup_errors": [],
        "transport_sessions": [], "commands": [], "intents": [],
        "claims": {"actual_rust_mcp_entry": False, "all_eleven_native_hia_tools": False,
            "rollback_after_rust_restart": False, "original_request_recovery": False,
            "real_fresh_agent": False, "final_loaded_candidate_bytes_proved": False,
            "general_runtime_host_replacement": False, "NDU_advantage_qualified": False,
            "production_activated": False}}
    captured, source_files, package_digests = {}, {}, {}
    common = consumer = public = campaign = lifecycle = mode8 = None
    admission = current_profile = config_path = None
    transport = config = binding = installation = binary = None
    client = None
    restart_before_rollback = False
    started = time.monotonic_ns()
    journal = (output / "calls.jsonl").open("xb")

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - started
        (output / "report.json").write_bytes(encoded(report) + b"\n")

    def keep(path, maximum=64 << 20, mode=None, *, package_sha256=None):
        path = Path(path)
        if package_sha256 is None:
            raw = public.ordinary(path, maximum, mode=mode)
        else:
            raw = selected_release_package(path, package_sha256, lifecycle)
            require(path not in package_digests or package_digests[path] == package_sha256,
                    "selected package authority changed")
            package_digests[path] = package_sha256
        identity = {**pin(raw), "mode": stat.S_IMODE(path.stat(follow_symlinks=False).st_mode)}
        require(path not in captured or captured[path] == identity, "bound physical input changed: " + str(path))
        captured[path] = identity
        return raw

    def unchanged(*, complete_sources=False):
        for path, expected in captured.items():
            raw = (selected_release_package(path, package_digests[path], lifecycle)
                   if path in package_digests else
                   public.ordinary(path, max(1, expected["bytes"]), mode=expected["mode"]))
            require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")},
                    "bound input changed: " + str(path))
        require(public.installed_binding(installation, base, catalog_raw)[3] == binding,
                "the original native installation changed")
        current_installation(mode8, parent=parent, acceptance_output=parent_path.parent,
            runtime=runtime, source=source, public=public, common=common, consumer=consumer,
            expected=admission, runtime_config=config_path, expected_profile=current_profile)
        inputs.unchanged()
        if complete_sources:
            for name, root, head in (("runtime", runtime, args.expected_runtime_source),
                                    ("hepta", source, args.expected_hepta_source)):
                require(checkout_inventory(root, head, public.ordinary) == source_files[name],
                        "complete source identity changed: " + name)
            require([common.source_import_inventory(root) for root in (source, runtime)]
                    == report["source_imports"], "source import inventory changed")

    def close_transport():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        descriptor = os.dup(current.stderr_file.fileno())
        row = {"pid": current.process.pid, "initialize": current.initialized,
               "protocol": current.protocol_records}
        try:
            current.close()
            size = os.fstat(descriptor).st_size
            require(size <= 4 << 20, "Rust MCP stderr exceeded its capture bound")
            raw = os.pread(descriptor, size + 1, 0)
            require(len(raw) == size, "Rust MCP stderr readback was incomplete")
            name = "rust-session-" + str(len(report["transport_sessions"])) + ".stderr"
            (output / name).write_bytes(raw)
            row.update(returncode=current.process.returncode, stderr={"path": name, **pin(raw)})
        finally:
            os.close(descriptor)
            report["transport_sessions"].append(row)
            save()
        require(row.get("returncode") == 0, "Rust MCP did not exit cleanly")

    def open_transport():
        nonlocal transport
        unchanged()
        require(transport is None, "another Rust MCP process is still owned")
        transport = MCPStdio(command, cwd=runtime, env=environment, timeout=180)
        actual = Path("/proc") / str(transport.process.pid) / "exe"
        with actual.open("rb") as stream:
            observed = pin(stream.read())
            info = os.fstat(stream.fileno())
        disk = binary.stat(follow_symlinks=False)
        require(observed == runtime_image and (info.st_dev, info.st_ino) == (disk.st_dev, disk.st_ino),
                "actual running Rust executable differs from the admitted release")
        report.setdefault("rust_executions", []).append({"pid": transport.process.pid,
            "command": command, "actual_proc_exe": observed, "device": info.st_dev, "inode": info.st_ino})
        save()

    def generic(tool, arguments):
        return common.generic_call(transport, tool, arguments, journal)

    def jobs():
        directory = Path(config["state_dir"]) / "jobs"
        if not directory.exists():
            return {}
        require(directory.is_dir() and not directory.is_symlink(), "private Rust job namespace changed")
        names = sorted(path.name for path in directory.iterdir())
        require(len(names) <= 4096 and all(name.endswith(".json") for name in names),
                "private Rust job inventory is incomplete")
        rows = {}
        profile = config["hia_worker"]
        allowed = owner_keys(report["intents"], profile)
        for name in names:
            raw = public.ordinary(directory / name, 4 << 20, mode=0o600)
            record = strict_json(raw)
            identifier = record.get("id")
            require(type(identifier) is str and re.fullmatch("[A-Za-z0-9_.-]{1,160}", identifier)
                    and name == identifier + ".json" and record.get("host") == consumer.HOST
                    and record.get("idempotency_key") in allowed
                    and record.get("executable") == str(installation / "hia-agent-worker")
                    and record.get("cwd") == str(installation)
                    and record.get("args") == worker_arguments(profile),
                    "Rust job was not created by this consumer's original HIA intent")
            remote = Path(config["hosts"][consumer.HOST]["remote_state_dir"]) / "jobs" / identifier
            require(record.get("remote_job_dir") == str(remote), "Rust job remote binding changed")
            rows[identifier] = {"pin": pin(raw), "record": record, "directory": str(remote)}
        require(sorted(path.name for path in directory.iterdir()) == names, "Rust job inventory changed during capture")
        return rows

    def reconcile(*, cancelling=False):
        rows = jobs()
        for identifier, row in rows.items():
            try:
                observed = generic("process_status", {"host": consumer.HOST, "job_id": identifier})
                if cancelling and observed.get("terminal_publication_confirmed") is not True:
                    row["cancellation"] = generic("process_cancel", {
                        "host": consumer.HOST, "job_id": identifier, "grace_seconds": 1})
                deadline = time.monotonic() + 90
                observed = wait_original_terminal(observed, lambda: generic("process_wait", {
                    "host": consumer.HOST, "job_id": identifier, "timeout_seconds": 10}), deadline=deadline)
                public.validate_observation(observed, identifier)
                remote = Path(row["directory"])
                request_raw = public.ordinary(remote / "request.json", 16 << 20, mode=0o600)
                request = strict_json(request_raw)
                require(request.get("request_digest") == row["record"].get("request_digest"),
                        "original Rust request digest differs from native owner")
                terminal_raw = public.ordinary(remote / "exit.json", 1 << 20, mode=0o600)
                witness_raw = public.ordinary(remote / "exit.witness.json", 4096, mode=0o600)
                terminal = public.validate_witness(request, terminal_raw, strict_json(witness_raw), identifier)
                require(terminal["exit_code"] == observed["exit_code"], "actual native terminal and Rust status disagree")
                row.update(observation=observed, request=pin(request_raw),
                           terminal=pin(terminal_raw), witness=pin(witness_raw))
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                if not cancelling:
                    raise
                report["cleanup_errors"].append(identifier + ": " + str(exc))
            finally:
                report["original_rust_native_jobs"] = rows
                save()
        return jobs()

    def replay(row, before):
        response = transport.call(row["tool"], row["arguments"])
        require(response == row["response"]
                and {key: value["pin"] for key, value in jobs().items()} == before,
                "cold recovery changed an original response, created a job or rewrote a durable record")
        return {"tool": row["tool"], "arguments": row["arguments"], "response": response,
                "jobs_before_and_after": before}

    def hia_call(tool, arguments):
        nonlocal restart_before_rollback
        common.record(journal, {"phase": "original_hia_intent", "tool": tool, "arguments": arguments})
        report["intents"].append({"tool": tool, "arguments": copy.deepcopy(arguments)})
        save()
        if tool == "hia_rollback":
            require(not restart_before_rollback, "original scenario unexpectedly requested a second rollback")
            adoption, = [row for row in client.records if row["tool"] == "hia_adopt"
                         and row.get("response", {}).get("status") == "completed"]
            before = {key: value["pin"] for key, value in reconcile().items()}
            require(before, "adoption created no actual durable native jobs")
            old_pid = transport.process.pid
            close_transport()
            open_transport()
            require(transport.process.pid != old_pid, "rollback did not start a new Rust process")
            report["adoption_recovery_before_rollback"] = replay(adoption, before)
            restart_before_rollback = True
            save()
        return transport.call(tool, arguments)

    def interrupted(_signum, _frame):
        raise InterruptedError("Rust/native consumer interrupted")

    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, interrupted)
    try:
        save()
        require(Path(__file__).resolve() == runtime / SELF and Path(__file__).read_bytes()
            == subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                "show", args.expected_runtime_source + ":" + SELF]), "consumer is not from the selected Runtime commit")
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py", args.expected_runtime_source)
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py", args.expected_runtime_source)
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py", args.expected_runtime_source)
        campaign = load_runtime(runtime, "hia_current_native_campaign.py", args.expected_runtime_source)
        lifecycle = load_runtime(runtime, "hia_current_native_lifecycle.py", args.expected_runtime_source)
        mode8 = load_runtime(runtime, "hia_current_native_installation.py", args.expected_runtime_source)
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        source_files = {name: checkout_inventory(root, head, public.ordinary) for name, root, head in (
            ("runtime", runtime, args.expected_runtime_source), ("hepta", source, args.expected_hepta_source))}
        source_raw = encoded(source_files) + b"\n"
        (output / "complete-source-inventory.json").write_bytes(source_raw)
        report["complete_source_inventory"] = pin(source_raw)
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_agent_native_transport import MCPStdio
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import collection_members

        parent_raw = keep(parent_path)
        require(pin(parent_raw)["sha256"] == args.parent_report_sha256, "complete parent report pin differs")
        parent = lifecycle.validate_parent(strict_json(parent_raw), args.expected_runtime_source, args.expected_hepta_source)
        catalog_raw = keep(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        campaign.acceptance_parent(parent, report["sources"], pin(catalog_raw)["sha256"])
        selected_pin = campaign.candidate(strict_json(keep(runtime / campaign.PIN_PATH, 1 << 20)))
        require(selected_pin["commit"] == args.expected_hepta_source
                and selected_pin["tree"] == report["sources"]["hepta"]["tree"], "candidate source pair differs")
        report["catalogs"] = campaign.catalogs(selected_pin, catalog_raw,
            keep(runtime / "src/mcp/hia_tool_catalog.json", 1 << 20),
            keep(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json", 1 << 20))
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        default_raw = keep(parent_path.parent / "default-distribution/result.json")
        require(pin(default_raw) == parent["public_default_report"], "original public-build receipt changed")
        defaults = consumer.validate_default_report(strict_json(default_raw), args.expected_hepta_source)

        release_raw = keep(release_path, 16 << 20)
        require(pin(release_raw)["sha256"] == args.runtime_release_manifest_sha256, "private Rust release pin differs")
        release = strict_json(release_raw)
        deploy_names = [name for name in source_files["runtime"] if name.startswith("deploy/")]
        release_files = private_rust_release(release, report["sources"]["runtime"],
            pin(keep(runtime / "Cargo.lock"))["sha256"], deploy_names)
        for name, expected in release_files.items():
            raw = keep(release_path.parent / name, 512 << 20, int(expected["mode"], 8))
            require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}, "private release member changed: " + name)
            if name.startswith("deploy/"):
                require(raw == keep(runtime / name), "release deployment source differs: " + name)
            else:
                require(raw[:7] == b"\x7fELF\x02\x01\x01" and raw[18:20] == b"\x3e\x00", "Rust release is not Linux x86-64 ELF")
        binary = release_path.parent / "bin/hepta-runtime"
        runtime_image = pin(keep(binary, 512 << 20, 0o755))
        report["private_rust_release"] = {"manifest": {"path": str(release_path), **pin(release_raw)},
            "source_commit": release["source_commit"], "source_tree": release["source_tree"],
            "build_command": release["build_command"], "runtime_image": runtime_image,
            "files": release_files}

        selected = parent["distribution_inputs"][0]
        package = keep(Path(selected["package"]), 512 << 20, package_sha256=selected["package_sha256"])
        require(pin(package)["sha256"] == selected["package_sha256"], "installed native package changed")
        members, _ = collection_members(package, selected["package_sha256"])
        require({name: consumer.content(row) for name, row in members.items()} == selected["members"], "package member inventory differs")
        depot = Path(selected["depot"])
        require({path.name for path in depot.iterdir()} == set(members), "installed native depot inventory changed")
        for name, row in members.items():
            require(pin(keep(depot / name, 512 << 20, row["mode"])) == consumer.content(row), "native installed member changed: " + name)
        require(pin(keep(Path(selected["compiler"]))) == consumer.content(defaults[0]["actual_compiler"])
                and pin(keep(Path(selected["cold_report"]))) == consumer.content(defaults[0]["actual_cold"]),
                "the exact parent compiler or completed cold report changed")
        inputs = read_cold_build_inputs(Path(selected["cold_report"]))
        require(inputs.source_head == args.expected_hepta_source and inputs.compiler == Path(selected["compiler"]), "original cold/compiler source differs")
        for path, raw in inputs.files:
            require(keep(path) == raw, "complete original cold input changed")
        base = strict_json(keep(parent_path.parent / "private/input-runtime-config.json", mode=0o600))
        installation = parent_path.parent / "private/native-installation"
        _, original_config, manifest, binding = public.installed_binding(installation, base, catalog_raw)
        require(binding == parent["installed_binding"], "nineteen-role installed binding changed")
        keep(manifest, 1 << 20)
        for name in ("runtime-config.json", "worker.json", "hia-agent-worker"):
            keep(installation / name)
        for name, expected in binding["roles"].items():
            require(pin(keep(Path(binding["controller_directory"]) / name,
                public.ROLE_LIMITS.get(name, 1 << 20))) == expected, "controller role changed")
        admission, _ = current_installation(mode8, parent=parent,
            acceptance_output=parent_path.parent, runtime=runtime, source=source,
            public=public, common=common, consumer=consumer)
        require(encoded(admission["installed_binding"]) == encoded(binding),
                "current admission and installed binding differ")
        keep(parent_path.parent / "native-worker-install.stdout")
        keep(parent_path.parent / "native-worker-install.exec.trace")
        require(original_config["hia_worker"]["timeout_seconds"] == 120, "original native Worker deadline changed")
        config = copy.deepcopy(original_config)
        config["state_dir"] = str(private / "controller-state")
        config_path = private / "runtime-config.json"
        public.write_json(config_path, config)
        keep(config_path, 1 << 20, 0o600)
        require({key: value for key, value in config.items() if key != "state_dir"}
                == {key: value for key, value in original_config.items() if key != "state_dir"}, "fresh controller changed installed authority")
        admission, current_profile = current_installation(mode8, parent=parent,
            acceptance_output=parent_path.parent, runtime=runtime, source=source,
            public=public, common=common, consumer=consumer, expected=admission,
            runtime_config=config_path)
        report["worker_installation_admission"] = admission
        report["current_installed_profile"] = current_profile
        report["checks"]["current_mode8_and_complete_installed_profile_retained"] = True
        report["installed_binding"] = binding
        report["native_package"] = {"path": selected["package"], **pin(package)}
        report["configuration"] = {"path": str(config_path), **pin(keep(config_path)),
                                    "only_state_dir_changed": True}
        environment = {key: value for key, value in common.clean_environment().items()
            if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        target = config["hosts"][consumer.HOST]["ssh_target"]
        require(type(target) is str and target and not target.startswith("-")
                and not any(ord(ch) < 32 for ch in target), "invalid existing SSH target")
        sentinel = private / "same-host-sentinel"
        sentinel.write_bytes(os.urandom(32))
        probe = consumer.capture_owned(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no", target,
            "/usr/bin/cat -- /proc/sys/kernel/random/boot_id " + shlex.quote(str(sentinel))],
            output, "same-host", cwd=private, env=environment, timeout=15)
        report["commands"].append(probe)
        require((output / "same-host.stdout").read_bytes() == Path("/proc/sys/kernel/random/boot_id").read_bytes()
                + sentinel.read_bytes(), "existing SSH target no longer reaches this same kernel and filesystem")
        command = [str(binary), "mcp", "--path", str(parent_path.parent), "--runtime-config", str(config_path),
            "--hia-controller-manifest", str(manifest), "--hia-controller-sha256", binding["controller_manifest_sha256"]]
        report["checks"]["same_sources_private_rust_release_cold_package_and_installation"] = True
        open_transport()
        listing = transport.list_tools()
        sys.path.insert(0, str(runtime / "deploy"))
        from hia_mcp_catalog import freeze, verify_native
        verify_native(listing)
        require(strict_json(keep(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json")) == freeze(), "Rust registered HIA family differs")
        expected_hia = {row["name"] for row in strict_json(catalog_raw)["tools"]}
        require(len(expected_hia) == 11 and expected_hia <= {row["name"] for row in listing}, "Rust tools/list omitted HIA tools")
        report["tools_list"] = listing
        report["claims"]["actual_rust_mcp_entry"] = True
        namespace = campaign_binding("rust-native-" + args.expected_runtime_source[:12] + "-"
            + args.expected_hepta_source[:12] + "-" + hashlib.sha256(str(output).encode()).hexdigest()[:16])
        report["campaign"] = namespace
        client = ToolClient(hia_call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                            journal=lambda row: common.record(journal, row))
        scenario = scripted_loop(Session(client, prefix=namespace["request_prefix"]), target_slot=namespace["target_slot"])
        report["scenario"], report["calls"] = scenario, client.records
        require({row["tool"] for row in client.records} == expected_hia and restart_before_rollback,
                "unchanged scenario did not execute all eleven tools and cold rollback")
        report["checks"]["original_eleven_tool_scenario_with_rollback_after_rust_restart"] = True
        report["claims"].update(all_eleven_native_hia_tools=True, rollback_after_rust_restart=True)
        before = {key: value["pin"] for key, value in reconcile().items()}
        require(before, "Rust/native scenario created no durable jobs")
        close_transport()
        open_transport()
        report["final_recoveries"] = []
        for tool in ("hia_artifact", "hia_adopt", "hia_rollback"):
            original = next(row for row in client.records if row["tool"] == tool
                            and row.get("response", {}).get("status") == "completed")
            report["final_recoveries"].append(replay(original, before))
            save()
        close_transport()
        unchanged(complete_sources=True)
        report["checks"].update(original_responses_recovered_without_new_or_rewritten_jobs=True,
                                final_complete_sources_and_installation_unchanged=True)
        report["claims"]["original_request_recovery"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if report["status"] != "PASS" and transport is not None and config is not None:
            try:
                reconcile(cancelling=True)
            except BaseException as exc:
                report["cleanup_errors"].append("original Rust/native job reconciliation: " + str(exc))
        try:
            close_transport()
        except BaseException as exc:
            report["cleanup_errors"].append(str(exc))
        if client is not None:
            report["calls"] = client.records
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        journal.close()
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
