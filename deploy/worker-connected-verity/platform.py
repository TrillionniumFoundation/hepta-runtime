#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Explicit Ubuntu 24.04 installation selection; never an execution fallback.

This entry consumes a selected installed package and an existing administrator
installation. It creates a new configuration, never changes policy, initializes
a Worker namespace, starts a job, or rewrites an existing configuration.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import types

# This literal is the single platform description. Package consumers read this
# literal with ast.literal_eval; importing a payload is not package admission.
PLATFORM = {
    "schema": "hepta.hia.worker-platform.v1",
    "profile": "ubuntu-24.04-connected-fsverity-v1",
    "distribution": {"id": "ubuntu", "version_id": "24.04"},
    "default_scope": "explicit-new-ubuntu-24.04-installation",
    "mode": "connected-fsverity-v1",
    "installation_schema": "hepta.hia.worker-connected-fsverity.installation.v1",
    "runtime_field": "hia_worker_connected_verity",
    "terminal_profile": "same-boot-native-terminal-development-v2",
    "platform_payload": [
        "deploy/worker-connected-verity/README.md",
        "deploy/worker-connected-verity/install.py",
        "deploy/worker-connected-verity/platform.py",
        "deploy/worker-connected-verity/policy.py",
        "deploy/worker-connected-verity/preflight.py",
    ],
    "required_tool_roles": [
        "apparmor_parser", "dbus", "dpkg_query", "executor",
        "python", "systemctl", "systemd", "systemd_run",
    ],
    "required_runtime_sources": [
        "src/mcp/runtime/hia_release_ledger_transport.py",
        "src/mcp/runtime/hia_release_terminal.py",
        "src/mcp/runtime/hia_worker_connected_exec_v2.py",
        "src/mcp/runtime/hia_worker_entry.py",
        "src/mcp/runtime/hia_worker_terminal.py",
        "src/mcp/runtime/hia_worker_terminal_custody.py",
        "src/mcp/runtime/hia_worker_terminal_native.py",
        "src/mcp/runtime/hia_worker_verity_exec_v1.py",
        "src/mcp/runtime/hia_worker_verity_image_v1.py",
    ],
    "required_evidence": [
        "selected-package-manifest-and-both-release-binaries",
        "root-owned-canonical-installation-manifest",
        "exact-kernel-systemd-apparmor-versions",
        "complete-eight-tool-byte-pins",
        "same-boot-initial-user-namespace-and-operator-credentials",
        "active-named-enforcing-user-manager",
        "root-owned-exact-inodes-and-sha256-fs-verity",
        "read-only-nosuid-nodev-image-mount",
        "unchanged-original-policy-and-manager-template",
    ],
    "recovery": {
        "same_boot": "observe-original-frozen-key",
        "new_start_after_unknown": False,
        "cross_boot": False,
        "convert_existing_namespace": False,
    },
    "legacy_memfd": {
        "generic_api_unchanged": True,
        "ubuntu_24_04_disconnected_memfd_qualified": False,
        "failure_record": "preserved-separate-from-connected-fsverity",
    },
    "automatic_fallback": False,
    "configuration_qualifies_worker": False,
    "configuration_qualifies_release_binary_consumer": False,
}
FIELDS = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
          "st_size", "st_mtime_ns", "st_ctime_ns")
MAX_JSON = 16 * 1024 * 1024
PACKAGE_LOADERS = (
    "deploy/release_package.py", "deploy/release_package_v2.py",
    "deploy/mcp_tool_contract.py", "deploy/hia_mcp_catalog.py",
)

def require(value, message):
    if not value:
        raise ValueError("Ubuntu Worker installation: " + message)

def guard(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("Ubuntu Worker installation configuration300 expired")

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()

def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: require(False, "non-finite JSON"))

def sha(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
            and value != "0" * 64, "complete nonzero SHA256 required")
    return value

def absolute(value):
    require(type(value) is str and re.fullmatch("/[A-Za-z0-9_./:+@-]+", value)
            and value != "/" and not value.endswith("/") and "//" not in value
            and all(p not in ("", ".", "..") for p in value.split("/")[1:]),
            "canonical absolute path required")
    return value

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def physical(info):
    return {key: getattr(info, key) for key in FIELDS}

def module(raw, name, filename):
    value = types.ModuleType(name)
    value.__file__ = str(filename)
    exec(compile(raw, str(filename), "exec", dont_inherit=True, optimize=0),
         value.__dict__)
    return value

def description(profile):
    require(profile == PLATFORM["profile"], "explicit supported platform profile required")
    return copy.deepcopy(PLATFORM)

def support_matrix(profile):
    value = description(profile)
    return {
        "schema": "hepta.hia.worker-platform-support.v1",
        "platform": value,
        "installation_entry": "deploy/worker-connected-verity/platform.py",
        "configuration": "explicit-existing-Runtime-OperatorImage",
        "same_boot_recovery": value["recovery"]["same_boot"],
        "cross_boot_recovery": value["recovery"]["cross_boot"],
        "automatic_fallback": value["automatic_fallback"],
        "worker_qualification": "requires-original-worker-and-consumer-gates",
        "legacy_memfd_qualification": "separate-original-failure-preserved",
    }

class Inputs:
    """Retain exact input descriptors and check names/bytes on every exit."""
    def __init__(self, deadline):
        self.deadline = deadline
        self.items = []

    def read(self, filename, expected_sha256, *, maximum=1 << 20,
             root_readonly=False):
        filename = absolute(str(filename))
        sha(expected_sha256)
        opened = []
        try:
            parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            opened.append(parent)
            parts = filename.split("/")[1:]
            for index, name in enumerate(parts):
                guard(self.deadline)
                ancestor = os.fstat(parent)
                require(stat.S_ISDIR(ancestor.st_mode), "input ancestor is not a directory")
                if root_readonly:
                    require(ancestor.st_uid == ancestor.st_gid == 0
                            and not stat.S_IMODE(ancestor.st_mode) & 0o022,
                            "administrator input ancestor is not protected")
                flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
                if index + 1 < len(parts):
                    flags |= os.O_DIRECTORY
                parent = os.open(name, flags, dir_fd=parent)
                opened.append(parent)
            before = physical(os.fstat(parent))
            require(stat.S_ISREG(before["st_mode"]) and before["st_nlink"] == 1
                    and 0 < before["st_size"] <= maximum
                    and before["st_uid"] in (0, os.geteuid())
                    and not stat.S_IMODE(before["st_mode"]) & 0o022,
                    "input type, owner, mode, extent or link count differs")
            if root_readonly:
                require(before["st_uid"] == before["st_gid"] == 0
                        and stat.S_IMODE(before["st_mode"]) == 0o444,
                        "administrator input is not root-owned mode0444")
            record = {"path": filename, "fd": parent, "opened": opened,
                      "parts": parts, "physical": before}
            raw = self._bytes(record)
            require(pin(raw)["sha256"] == expected_sha256, "input digest differs")
            record["raw"] = raw
            self.items.append(record)
            opened = []
            return raw
        finally:
            for fd in reversed(opened):
                os.close(fd)

    def _bytes(self, record):
        guard(self.deadline)
        require(physical(os.fstat(record["fd"])) == record["physical"],
                "input changed while held")
        chunks, offset = [], 0
        while offset < record["physical"]["st_size"]:
            guard(self.deadline)
            data = os.pread(record["fd"], min(1 << 20, record["physical"]["st_size"] - offset), offset)
            require(data, "input ended before its admitted extent")
            chunks.append(data)
            offset += len(data)
        require(not os.pread(record["fd"], 1, offset)
                and physical(os.fstat(record["fd"])) == record["physical"],
                "input changed while read")
        for index, name in enumerate(record["parts"]):
            held = os.fstat(record["opened"][index + 1])
            named = os.stat(name, dir_fd=record["opened"][index], follow_symlinks=False)
            require(physical(held) == physical(named), "input name was replaced")
        return b"".join(chunks)

    def check(self):
        for item in self.items:
            require(self._bytes(item) == item["raw"], "input bytes changed while held")
        guard(self.deadline)

    def close(self):
        try:
            self.check()
        finally:
            for item in reversed(self.items):
                for fd in reversed(item["opened"]):
                    os.close(fd)
            self.items = []

def beneath(path, root):
    path, root = Path(absolute(path)), Path("/") if root == "/" else Path(absolute(root))
    return path == root or root in path.parents

def fresh_path(path):
    """Read names only; no namespace is created or repaired here."""
    path = absolute(path)
    parts, opened = path.split("/")[1:], []
    try:
        parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        opened.append(parent)
        for index, name in enumerate(parts):
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return
            require(index + 1 < len(parts), "existing namespace cannot be converted")
            require(stat.S_ISDIR(info.st_mode), "namespace ancestor is not a directory")
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                            dir_fd=parent)
            opened.append(child)
            require(physical(os.fstat(child)) == physical(info), "namespace ancestor changed")
            parent = child
        raise ValueError("Ubuntu Worker installation: existing namespace cannot be converted")
    finally:
        for fd in reversed(opened):
            os.close(fd)

def selected_configuration(base, manifest, manifest_path, manifest_sha256, profile):
    """Only the existing optional OperatorImage is added to the caller's base."""
    contract = description(profile)
    require(type(base) is dict and contract["runtime_field"] not in base,
            "base configuration already selects an immutable-image mode")
    require(base.get("hia_native_read") is None and base.get("android_scalar") is None,
            "another execution entry is already selected")
    worker, terminal = base.get("hia_worker"), base.get("hia_worker_terminal")
    require(type(worker) is dict and type(terminal) is dict
            and set(terminal) == {"profile", "manifest", "manifest_sha256"}
            and terminal["profile"] == contract["terminal_profile"],
            "original user-manager terminal v2 and Worker are required")
    require(worker.get("execution_mode") is None and worker.get("linux_owned") is None
            and worker.get("macos_clang") is None and worker.get("macos_sdk") is None,
            "another Worker execution route is selected")
    name, hosts = worker.get("host"), base.get("hosts")
    require(type(name) is str and type(hosts) is dict and name in hosts
            and type(hosts[name]) is dict, "configured Worker host is absent")
    host = hosts[name]
    require(host.get("platform", "linux") == "linux"
            and host.get("execution_mode", "isolated") == "operator"
            and host.get("allow_execute") is True
            and host.get("allow_job_network") is True
            and host.get("allow_detached_fallback", False) is False,
            "explicit durable Linux operator host is required")
    for field in ("protected_path_prefixes", "protected_argument_substrings",
                  "denied_executables", "allowed_cwd_prefixes", "allowed_dangerous_executables"):
        require(host.get(field, []) == [],
                "operator authority cannot claim command/path sandboxing")
    require(manifest.get("schema") == contract["installation_schema"]
            and manifest.get("mode") == contract["mode"]
            and {key: manifest["distribution"].get(key) for key in ("id", "version_id")}
                == contract["distribution"]
            and sorted(manifest.get("tools", {})) == contract["required_tool_roles"]
            and sorted(manifest.get("runtime_sources", {})) == contract["required_runtime_sources"],
            "installation differs from the platform description")
    manifest_path = absolute(manifest_path)
    sha(manifest_sha256)
    require(manifest_path == "/etc/hepta-worker-connected-verity/"
            + manifest["deployment"] + "/manifest.json", "installation placement differs")
    reads = host.get("allowed_read_path_prefixes", [])
    require(type(reads) is list and any(beneath(manifest_path, item) for item in reads),
            "administrator manifest is outside the configured read policy")
    roots = [absolute(base.get("state_dir")), absolute(worker.get("state_root")),
             absolute(host.get("remote_state_dir"))]
    require(len(set(roots)) == 3 and not any(beneath(a, b)
            for i, a in enumerate(roots) for j, b in enumerate(roots) if i != j),
            "new controller, Worker and transport namespaces must be distinct")
    require(not beneath(manifest_path, roots[1]),
            "administrator manifest is inside the mutable Worker namespace")
    require(worker.get("python_executable") == manifest["tools"]["python"]["path"],
            "Worker interpreter differs from the installed tool pin")
    for key in ("worker_release_manifest", "worker_release_ledger_config"):
        absolute(worker.get(key))
    for key in ("worker_release_sha256", "worker_release_ledger_sha256"):
        sha(worker.get(key))
    absolute(terminal.get("manifest"))
    sha(terminal.get("manifest_sha256"))
    for name in ("worker_release_manifest", "worker_release_ledger_config"):
        require(not beneath(worker[name], worker["state_root"]),
                "immutable Worker input is inside its mutable namespace")
    require(not beneath(terminal["manifest"], worker["state_root"]),
            "terminal input is inside its mutable namespace")
    result = copy.deepcopy(base)
    result[contract["runtime_field"]] = {
        "mode": contract["mode"], "manifest": manifest_path,
        "manifest_sha256": manifest_sha256,
    }
    original = copy.deepcopy(result)
    del original[contract["runtime_field"]]
    require(original == base, "configuration generation changed the operator base")
    return result, roots

def package_admission(root, expected_sha256, inputs):
    """Call the original package verifier from the same pinned installed root."""
    root = Path(absolute(str(root)))
    require(Path(__file__).absolute() == root / "deploy/worker-connected-verity/platform.py",
            "platform entry must be invoked from the selected installed package")
    raw = inputs.read(root / "manifest.json", expected_sha256, maximum=MAX_JSON)
    manifest = parse(raw)
    require(type(manifest) is dict and type(manifest.get("files")) is dict,
            "selected package manifest is absent")
    files = manifest["files"]
    needed = set(PLATFORM["platform_payload"]) | set(PACKAGE_LOADERS)
    needed |= set(PLATFORM["required_runtime_sources"])
    needed |= {
        "src/mcp/runtime/jobs.rs", "src/mcp/runtime/hia_reviewed_program.py",
        "src/mcp/runtime/hia_reviewed_program_host.py",
        "deploy/worker-connected-verity/reviewed_program.py",
        "tests/hia_reviewed_program_integration.py",
    }
    require(needed <= set(files), "selected package lacks the complete platform entry closure")
    captured = {}
    for path in sorted(needed):
        row = files[path]
        require(type(row) is dict and set(row) == {"bytes", "sha256", "mode"}
                and type(row["bytes"]) is int and 0 < row["bytes"] <= 1 << 20,
                "platform source descriptor differs")
        captured[path] = inputs.read(root / path, row["sha256"])
        require(len(captured[path]) == row["bytes"], "platform source extent differs")
    consumer = module(captured["deploy/release_package.py"], "_platform_package_consumer",
                      root / "deploy/release_package.py")
    selected = consumer.verify_release(root, root / "manifest.json",
                                       expected_sha256, root / "bin/hepta-runtime")
    guard(inputs.deadline)
    return consumer, manifest, captured, selected

def installation_admission(manifest_path, manifest_sha256, captured, inputs):
    """Read the original installed preflight; no policy/manager changes."""
    raw = inputs.read(manifest_path, manifest_sha256, maximum=65536, root_readonly=True)
    value = parse(raw)
    contract = module(captured["src/mcp/runtime/hia_worker_verity_image_v1.py"],
                      "_platform_image_contract", "<selected-package:verity-image>")
    contract.validate_manifest(value)
    require(raw == contract.canonical(value), "installation manifest is not canonical")
    require(value["runtime_sources"] == {
        name: pin(captured[name]) for name in PLATFORM["required_runtime_sources"]},
        "installation sources differ from the selected package")
    row = value["installed_support"]["preflight"]
    expected = captured["deploy/worker-connected-verity/preflight.py"]
    require(pin(expected) == {key: row[key] for key in ("bytes", "sha256")},
            "installed preflight differs from the selected package")
    support = inputs.read(row["path"], row["sha256"], root_readonly=True)
    require(support == expected, "installed preflight source differs")
    preflight = module(support, "_platform_root_preflight", row["path"])
    # Original observe owns its unchanged 20-second budget. The outer
    # configuration300 deadline is checked before and after; it is never reset.
    guard(inputs.deadline)
    require(inputs.deadline - time.monotonic() >= 20,
            "complete original preflight20 window is unavailable")
    report = preflight.observe(manifest_path, manifest_sha256,
                               before_manager=False, require_active=True)
    guard(inputs.deadline)
    require(report.get("status") == "PASS_EXPLICIT_IMMUTABLE_IMAGE_PREFLIGHT"
            and report.get("closure_errors") == [],
            "original installed platform preflight refused: " + repr(report))
    require(report["installation_before"]["manifest_json"].encode() == raw,
            "preflight consumed another installation")
    return value, report

def publish(output, config, receipt, deadline):
    """Create one new private result; partial files are retained on failure."""
    output = Path(absolute(str(output)))
    parent = output.parent
    require(parent.resolve(strict=True) == parent, "output parent contains a path alias")
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    child = None
    try:
        before = physical(os.fstat(fd))
        require(before["st_uid"] == os.geteuid()
                and stat.S_IMODE(before["st_mode"]) == 0o700,
                "output requires an existing private operator parent")
        guard(deadline)
        os.mkdir(output.name, 0o700, dir_fd=fd)
        child = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                        dir_fd=fd)
        info = os.fstat(child)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "new output directory differs")
        for name, value in (("runtime.json", config), ("PLATFORM_SELECTION.json", receipt)):
            guard(deadline)
            raw = canonical(value)
            item = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                           0o600, dir_fd=child)
            try:
                offset = 0
                while offset < len(raw):
                    guard(deadline)
                    count = os.write(item, raw[offset:])
                    require(count > 0, "configuration write made no progress")
                    offset += count
                os.fsync(item)
                require(os.fstat(item).st_nlink == 1 and os.fstat(item).st_size == len(raw),
                        "configuration publication differs")
            finally:
                os.close(item)
        os.fsync(child)
        os.fsync(fd)
        named = os.stat(output.name, dir_fd=fd, follow_symlinks=False)
        require(physical(named) == physical(os.fstat(child)), "output directory was replaced")
        named_parent = os.stat(parent, follow_symlinks=False)
        require((named_parent.st_dev, named_parent.st_ino, named_parent.st_uid, named_parent.st_mode)
                == (before["st_dev"], before["st_ino"], before["st_uid"], before["st_mode"]),
                "output parent was replaced")
        guard(deadline)
    finally:
        if child is not None:
            os.close(child)
        os.close(fd)

def configure(*, profile, package_root, package_sha256, installation_manifest,
              installation_sha256, base_config, base_sha256, output):
    started = time.monotonic()
    deadline = started + 300
    selected = description(profile)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated unoptimized Python with bytecode disabled is required")
    inputs = Inputs(deadline)
    receipt = {"schema": "hepta.hia.worker-platform-configuration.v1",
               "status": "FAIL", "platform": selected, "support": support_matrix(profile),
               "worker_qualified": False, "installed_rust_consumer_qualified": False,
               "policy_changes": False, "worker_jobs_created": 0,
               "existing_keys_reissued": 0, "configuration_seconds": 300,
               "output": absolute(str(output)), "closure_errors": []}
    primary = None
    try:
        base_raw = inputs.read(base_config, base_sha256)
        base = parse(base_raw)
        consumer, package, captured, package_before = package_admission(
            package_root, package_sha256, inputs)
        manifest, preflight = installation_admission(
            installation_manifest, installation_sha256, captured, inputs)
        config, roots = selected_configuration(
            base, manifest, installation_manifest, installation_sha256, profile)
        worker, terminal = config["hia_worker"], config["hia_worker_terminal"]
        for filename, wanted in (
                (worker["worker_release_manifest"], worker["worker_release_sha256"]),
                (worker["worker_release_ledger_config"], worker["worker_release_ledger_sha256"]),
                (terminal["manifest"], terminal["manifest_sha256"])):
            inputs.read(filename, wanted, maximum=MAX_JSON)
        for root in roots:
            require(not beneath(root, str(package_root)), "new namespace lies in the selected package")
            fresh_path(root)
        fresh_path(str(output))
        inputs.check()
        package_after = consumer.verify_release(Path(package_root), Path(package_root) / "manifest.json",
                                                package_sha256, Path(package_root) / "bin/hepta-runtime")
        require(package_after == package_before, "selected package changed during platform admission")
        guard(deadline)
        receipt.update(
            status="SELECTION_INPUTS_VERIFIED",
            package=package_after, package_manifest_sha256=package_sha256,
            installation={"path": installation_manifest, **pin(canonical(manifest)),
                          "boot_id": manifest["boot_id"], "distribution": manifest["distribution"],
                          "tools": manifest["tools"], "profile": manifest["profile"]},
            preflight=preflight, base_config={"path": str(base_config), **pin(base_raw)},
            generated_config=pin(canonical(config)), fresh_namespaces=roots,
            authority_note="operator retains the configured SSH login authority; no command sandbox claim",
            recovery_note="existing configurations and keys remain with their original frozen owner; observation only",
        )
        for root in roots:
            fresh_path(root)
        inputs.check()
        # All package, kernel, manifest and tool checks precede the first write.
        publish(output, config, receipt, deadline)
    except BaseException as error:
        primary = error
        receipt["status"] = "FAIL"
        receipt["error"] = repr(error)
    finally:
        try:
            inputs.close()
        except BaseException as error:
            receipt["closure_errors"].append(repr(error))
            receipt["status"] = "FAIL"
            if primary is None:
                primary = error
        if time.monotonic() >= deadline:
            receipt["status"] = "FAIL"
            receipt["closure_errors"].append("configuration300 expired")
        receipt["elapsed_seconds"] = time.monotonic() - started
        receipt["published_output_may_exist"] = os.path.lexists(output)
    if primary is None and not receipt["closure_errors"]:
        receipt["status"] = "PASS_EXPLICIT_PLATFORM_CONFIGURATION"
    return receipt

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("describe", "configure"))
    parser.add_argument("--profile", required=True, choices=(PLATFORM["profile"],))
    parser.add_argument("--package-root")
    parser.add_argument("--package-manifest-sha256")
    parser.add_argument("--installation-manifest")
    parser.add_argument("--installation-manifest-sha256")
    parser.add_argument("--base-config")
    parser.add_argument("--base-config-sha256")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    fields = ("package_root", "package_manifest_sha256", "installation_manifest",
              "installation_manifest_sha256", "base_config", "base_config_sha256", "output")
    if args.action == "describe":
        require(all(getattr(args, name) is None for name in fields),
                "describe accepts no admission inputs")
        print(canonical(support_matrix(args.profile)).decode(), end="")
        return 0
    require(all(getattr(args, name) is not None for name in fields),
            "all package, installation and base-config pins plus new output are required")
    result = configure(profile=args.profile, package_root=args.package_root,
                       package_sha256=args.package_manifest_sha256,
                       installation_manifest=args.installation_manifest,
                       installation_sha256=args.installation_manifest_sha256,
                       base_config=args.base_config, base_sha256=args.base_config_sha256,
                       output=args.output)
    print(canonical(result).decode(), end="")
    return 0 if result["status"] == "PASS_EXPLICIT_PLATFORM_CONFIGURATION" else 1

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, TimeoutError) as error:
        print("Ubuntu Worker installation refused: " + str(error), file=sys.stderr)
        raise SystemExit(1)
