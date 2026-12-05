#!/usr/bin/env python3
"""Keep one real SSH transport through native installation and Rust MCP recovery.

The original native campaign and the independently source-bound Rust consumer
remain separate child processes. This owner admits the complete private Rust
release before any native work and closes its disposable SSH endpoint only after
both consumers and their original-job cleanup have returned. Existing SSH
endpoints are consumed without modifying their configuration.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tarfile
import traceback


SELF = "tests/hia_current_rust_native_campaign.py"
SCHEMA = "hepta.runtime.current-rust-native-campaign.v1"
RUST_OBSERVER_SECONDS = 3600


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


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


def archive_name(name):
    require(type(name) is str and name and not name.startswith("/")
            and "\\" not in name and not any(ord(ch) < 32 for ch in name)
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "unsafe private release member name")
    return name


def unpack_release(raw, manifest_raw, files, destination):
    """Read every regular payload; never use tar's link or extraction semantics."""
    require(not destination.exists() and not destination.is_symlink()
            and destination.parent.resolve(strict=True) == destination.parent,
            "release extraction destination must be new and canonical")
    require(0 < len(raw) <= 512 << 20 and type(files) is dict and files
            and sum(row["bytes"] for row in files.values()) <= 1 << 30,
            "private release exceeds the complete transport bounds")
    expected = {"hepta-runtime/" + archive_name(name): row for name, row in files.items()}
    expected["hepta-runtime/manifest.json"] = {**pin(manifest_raw), "mode": "0644"}
    directories = {str(parent) for name in expected for parent in PurePosixPath(name).parents
                   if str(parent) != "."}
    seen = set()
    payloads = {}
    # Admission of the whole archive precedes all executable writes.
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as archive:
        for member in archive:
            name = archive_name(member.name)
            require(name not in seen, "duplicate private release member: " + name)
            seen.add(name)
            require(not member.sparse and set(member.pax_headers) <= {"mtime", "atime", "ctime", "path"},
                    "unsupported private release sparse or extended metadata")
            if member.isdir():
                require(name in directories and member.size == 0 and member.mode == 0o755,
                        "unexpected private release directory: " + name)
                continue
            require(member.isfile() and name in expected,
                    "private release member is linked, special or unexpected: " + name)
            row = expected[name]
            require(type(row["bytes"]) is int and 0 <= row["bytes"] <= 512 << 20
                    and member.size == row["bytes"] and member.mode == int(row["mode"], 8),
                    "private release declared size or mode differs: " + name)
            stream = archive.extractfile(member)
            require(stream is not None, "private release payload is unavailable")
            data = stream.read(row["bytes"] + 1)
            require(pin(data) == {key: row[key] for key in ("bytes", "sha256")},
                    "complete private release payload differs: " + name)
            if name == "hepta-runtime/manifest.json":
                require(data == manifest_raw, "inside and outside release manifests differ")
            payloads[name] = data
    require(seen == set(expected) | directories and set(payloads) == set(expected),
            "private release archive is incomplete")
    destination.mkdir(mode=0o700)
    for name, data in payloads.items():
        path = destination / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(int(expected[name]["mode"], 8))
    return destination / "hepta-runtime/manifest.json", expected


def release_inventory(root, expected, ordinary):
    found = {}
    expected_directories = {str(parent) for name in expected for parent in PurePosixPath(name).parents
                            if str(parent) != "."}
    directories = set()
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            directories.add(path.relative_to(root).as_posix())
            continue
        name = path.relative_to(root).as_posix()
        require(name in expected, "extra or nonregular extracted release entry: " + name)
        row = expected[name]
        raw = ordinary(path, max(1, row["bytes"]), mode=int(row["mode"], 8))
        require(pin(raw) == {key: row[key] for key in ("bytes", "sha256")},
                "extracted private release member changed: " + name)
        found[name] = {**pin(raw), "mode": stat.S_IMODE(info.st_mode),
                       "device": info.st_dev, "inode": info.st_ino,
                       "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}
    require(set(found) == set(expected) and directories == expected_directories,
            "extracted private release inventory is incomplete or has extra directories")
    return found


def native_result(value, sources, profile):
    checks = {"acceptance", "lifecycle", "same_parent_and_complete_installed_images_retained"}
    require(type(value) is dict and value.get("schema") == "hepta.runtime.current-native-campaign.v1"
            and value.get("status") == "PASS" and value.get("cleanup_errors") == []
            and value.get("sources") == sources and value.get("profile") == profile
            and set(value.get("checks", {})) == checks
            and all(value["checks"][name] is True for name in checks),
            "the complete original native campaign did not qualify this source pair")


def rust_result(value, sources, parent_pin, release_pin):
    required = {"same_sources_private_rust_release_cold_package_and_installation",
        "original_eleven_tool_scenario_with_rollback_after_rust_restart",
        "original_responses_recovered_without_new_or_rewritten_jobs",
        "final_complete_sources_and_installation_unchanged"}
    claims = {"actual_rust_mcp_entry", "all_eleven_native_hia_tools",
              "rollback_after_rust_restart", "original_request_recovery"}
    require(type(value) is dict and value.get("schema") == "hepta.runtime.current-rust-native-installed-consumer.v1"
            and value.get("status") == "PASS" and value.get("cleanup_errors") == []
            and value.get("sources") == sources and set(value.get("checks", {})) == required
            and all(value["checks"][name] is True for name in required)
            and all(value.get("claims", {}).get(name) is True for name in claims)
            and {key: value.get("parent", {}).get(key) for key in ("bytes", "sha256")} == parent_pin
            and {key: value.get("private_rust_release", {}).get("manifest", {}).get(key)
                 for key in ("bytes", "sha256")} == release_pin,
            "the complete Rust/native consumer did not qualify the same installation and release")


def current_rust_result(value, sources, parent_pin, release_pin):
    required = {"same_sources_private_rust_release_cold_package_and_installation",
        "original_eleven_tool_scenario_with_rollback_after_rust_restart",
        "original_responses_recovered_without_new_or_rewritten_jobs",
        "final_declared_source_scopes_and_installation_unchanged"}
    claims = {"actual_rust_mcp_entry", "all_eleven_native_hia_tools",
              "rollback_after_rust_restart", "original_request_recovery"}
    require(type(value) is dict and value.get("schema") == "hepta.runtime.current-rust-native-installed-consumer.v2"
            and value.get("status") == "PASS" and value.get("cleanup_errors") == []
            and type(value.get("runtime_source_scope")) is dict
            and value["runtime_source_scope"].get("schema") == "hepta.runtime.current-runtime-source-scope.v1"
            and value["runtime_source_scope"].get("profile") == "current-native-workspace-artifact-execution-closure-v1"
            and value["runtime_source_scope"].get("whole_runtime_physical_inventory") is False
            and value.get("sources") == sources and set(value.get("checks", {})) == required
            and all(value["checks"][name] is True for name in required)
            and all(value.get("claims", {}).get(name) is True for name in claims)
            and {key: value.get("parent", {}).get(key) for key in ("bytes", "sha256")} == parent_pin
            and {key: value.get("private_rust_release", {}).get("manifest", {}).get(key)
                 for key in ("bytes", "sha256")} == release_pin,
            "the complete Rust/native consumer did not qualify the same installation and release")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "runtime-release-archive", "runtime-release-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source",
                 "runtime-release-archive-sha256", "runtime-release-manifest-sha256"):
        parser.add_argument("--" + name, required=True)
    connection = parser.add_mutually_exclusive_group(required=True)
    connection.add_argument("--ssh-target")
    connection.add_argument("--allow-disposable-sshd", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize
            and sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "the common campaign requires non-root Linux x86-64 and Python -I -B")
    for name in ("expected_runtime_source", "expected_hepta_source"):
        require(re.fullmatch("[0-9a-f]{40}", getattr(args, name)) is not None, "complete source commit required")
    for name in ("runtime_release_archive_sha256", "runtime_release_manifest_sha256"):
        require(re.fullmatch("[0-9a-f]{64}", getattr(args, name)) is not None, "complete artifact digest required")
    if args.allow_disposable_sshd:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "disposable SSH is restricted to the actual selected GitHub-hosted runner")
    else:
        require(args.ssh_target and not args.ssh_target.startswith("-")
                and not any(ord(ch) < 32 for ch in args.ssh_target), "invalid existing SSH endpoint")
    runtime, source, archive_path, manifest_path = (path.absolute() for path in (
        args.runtime_source, args.hepta, args.runtime_release_archive, args.runtime_release_manifest))
    require(all(path.resolve(strict=True) == path for path in (runtime, source, archive_path, manifest_path)),
            "all source and release paths must be canonical")
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists() and not output.is_symlink()
            and all(not output.is_relative_to(path) and not path.is_relative_to(output)
                    for path in (runtime, source, archive_path.parent, manifest_path.parent)),
            "campaign output must be a new independent directory")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "HOLD", "checks": {}, "commands": [], "cleanup_errors": [],
        "claims": {"same_source_installed_rust_native_mcp_recovery": False,
                   "real_fresh_agent": False, "final_loaded_candidate_bytes_proved": False,
                   "general_runtime_host_replacement": False, "NDU_advantage_qualified": False,
                   "historical_F_D_qualified": False, "production_activated": False}}
    ssh = None
    previous = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}

    def interrupted(_number, _frame):
        raise InterruptedError("common campaign interrupted; original outcomes must be retained")

    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")

    for number in previous:
        signal.signal(number, interrupted)
    save()
    try:
        require(Path(__file__).absolute() == runtime / SELF and Path(__file__).read_bytes()
                == subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                    "show", args.expected_runtime_source + ":" + SELF]), "outer campaign source differs")
        runtime_scope = capture_current_runtime(runtime, args.expected_runtime_source)
        report["runtime_source_scope"] = runtime_scope.binding
        report["hepta_source_root_boundary"] = runtime_scope.admit_hepta(source, args.expected_hepta_source)
        rust = runtime_scope.load("hia_current_rust_native_acceptance.py")
        common = runtime_scope.load("hia_native_helper_mcp_integration.py")
        original = runtime_scope.load("hia_current_native_campaign.py")
        consumer = runtime_scope.load("hia_current_native_acceptance.py")
        public = runtime_scope.load("hia_installed_public_jobs_integration.py")
        report["sources"] = {"runtime": runtime_scope.identity,
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        snapshots = {"runtime": runtime_scope.inventory,
                     "hepta": rust.checkout_inventory(source, args.expected_hepta_source, public.ordinary)}
        inventory_raw = rust.encoded({"runtime_selected_scope": runtime_scope.binding,
                                      "hepta_complete_inventory": snapshots["hepta"]}) + b"\n"
        (output / "declared-source-scopes.json").write_bytes(inventory_raw)
        report["declared_source_scopes"] = pin(inventory_raw)
        selected = original.candidate(rust.strict_json(public.ordinary(runtime / original.PIN_PATH, 1 << 20)))
        require(selected["commit"] == args.expected_hepta_source
                and selected["tree"] == report["sources"]["hepta"]["tree"], "selected Hepta source pair differs")
        report["catalogs"] = original.catalogs(selected,
            public.ordinary(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20),
            public.ordinary(runtime / "src/mcp/hia_tool_catalog.json", 1 << 20),
            public.ordinary(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json", 1 << 20))
        manifest_raw = public.ordinary(manifest_path, 16 << 20)
        archive_raw = public.ordinary(archive_path, 512 << 20)
        require(pin(manifest_raw)["sha256"] == args.runtime_release_manifest_sha256
                and pin(archive_raw)["sha256"] == args.runtime_release_archive_sha256,
                "downloaded complete private release digest differs")
        manifest = rust.strict_json(manifest_raw)
        release_files = rust.private_rust_release(manifest, report["sources"]["runtime"],
            pin(public.ordinary(runtime / "Cargo.lock", 16 << 20))["sha256"],
            [name for name in snapshots["runtime"] if name.startswith("deploy/")])
        release_root = output / "release"
        release_manifest, extracted = unpack_release(archive_raw, manifest_raw, release_files, release_root)
        release_before = release_inventory(release_root, extracted, public.ordinary)
        for name in release_files:
            if name.startswith("deploy/"):
                require(public.ordinary(release_manifest.parent / name, 512 << 20)
                        == public.ordinary(runtime / name, 512 << 20), "release deployment differs: " + name)
        report["private_rust_release"] = {"archive": pin(archive_raw), "manifest": pin(manifest_raw),
            "source_commit": manifest["source_commit"], "source_tree": manifest["source_tree"],
            "members": release_before}
        report["checks"]["complete_same_source_private_rust_release_admitted"] = True
        environment = common.clean_environment()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        if args.allow_disposable_sshd:
            ssh = common.DisposableSSH(private, output, environment)
            ssh.start()
            target, environment = ssh.target, ssh.env
        else:
            target = args.ssh_target
        report["ssh"] = {"target": target, "disposable_owned_by_outer_campaign": ssh is not None,
            "shared_by_original_native_campaign_and_rust_consumer": True}
        save()
        common_args = ["--runtime-source", runtime, "--hepta", source,
            "--expected-runtime-source", args.expected_runtime_source,
            "--expected-hepta-source", args.expected_hepta_source]
        native_output, rust_output = output / "native", output / "rust"
        parent_path = native_output / "acceptance/report.json"
        for label, script, arguments, timeout in (
            ("native", "hia_current_native_campaign.py", [*common_args, "--output", native_output,
                "--ssh-target", target], original.ACCEPTANCE_OBSERVER_SECONDS + original.LIFECYCLE_OBSERVER_SECONDS),
            ("rust", "hia_current_rust_native_acceptance.py", None, RUST_OBSERVER_SECONDS)):
            if label == "rust":
                parent_raw = public.ordinary(parent_path, 64 << 20)
                original.acceptance_parent(rust.strict_json(parent_raw), report["sources"], selected["catalog_sha256"])
                report["parent_acceptance"] = pin(parent_raw)
                arguments = [*common_args, "--output", rust_output, "--parent-report", parent_path,
                    "--parent-report-sha256", pin(parent_raw)["sha256"],
                    "--runtime-release-manifest", release_manifest,
                    "--runtime-release-manifest-sha256", pin(manifest_raw)["sha256"]]
            try:
                consumer.capture_owned([sys.executable, "-I", "-B", runtime / "tests" / script, *arguments],
                    output, label, cwd=runtime, env=environment, timeout=timeout)
            finally:
                captured = output / (label + ".command.json")
                if captured.exists():
                    report["commands"].append(rust.strict_json(captured.read_bytes()))
                save()
            raw = public.ordinary((native_output if label == "native" else rust_output) / "report.json", 64 << 20)
            actual = rust.strict_json(raw)
            require(actual.get("runtime_source_scope") == report["runtime_source_scope"],
                    "child selected Runtime execution-source closure differs")
            if label == "native":
                native_result(actual, report["sources"], original.PROFILE)
                require(actual.get("ssh", {}).get("target") == target
                        and actual["ssh"].get("disposable_owned_by_campaign") is False,
                        "the original native campaign did not use the outer transport")
            else:
                current_rust_result(actual, report["sources"], report["parent_acceptance"], pin(manifest_raw))
            report["checks"][label + "_complete_consumer_passed"] = True
            report[label + "_report"] = pin(raw)
            save()
        require(pin(public.ordinary(parent_path, 64 << 20)) == report["parent_acceptance"]
                and pin(public.ordinary(native_output / "report.json", 64 << 20)) == report["native_report"]
                and pin(public.ordinary(rust_output / "report.json", 64 << 20)) == report["rust_report"]
                and public.ordinary(manifest_path, 16 << 20) == manifest_raw
                and public.ordinary(archive_path, 512 << 20) == archive_raw
                and release_inventory(release_root, extracted, public.ordinary) == release_before,
                "original parent or complete private release changed during the common campaign")
        require(runtime_scope.admit_hepta(source, args.expected_hepta_source)
                == report["hepta_source_root_boundary"], "Hepta source root boundary changed")
        require(runtime_scope.verify() == report["runtime_source_scope"],
                "selected Runtime execution-source bytes, modes or physical custody changed")
        require(rust.checkout_inventory(source, args.expected_hepta_source, public.ordinary) == snapshots["hepta"],
                "complete Hepta source bytes, modes or physical custody changed")
        report["checks"]["terminal_declared_source_scopes_parent_and_release_unchanged"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        for number in previous:
            signal.signal(number, signal.SIG_IGN)
        if ssh is not None:
            try:
                report["cleanup_errors"].extend(ssh.close())
            except BaseException as exc:
                report["cleanup_errors"].append(type(exc).__name__ + ": " + str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        report["claims"]["same_source_installed_rust_native_mcp_recovery"] = report["status"] == "PASS"
        try:
            save()
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
    print(json.dumps({"status": report["status"], "checks": report["checks"],
                      "report": str(output / "report.json")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
