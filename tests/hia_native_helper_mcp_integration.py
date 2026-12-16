#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify a fixed Runtime/Hepta candidate through real stdio MCP and loopback SSH.

This is an explicitly disposable GitHub-hosted-runner integration. The worker
journal and JSON adapter remain hosted Python; the scalar identity helper and
emitted workload images execute actual HIA machine code. It does not establish
production deployment, unfamiliar-model learning, or net optimization benefit.
The optional seven-field Typed workspace scenario builds an unexecuted ELF only;
it does not enable the separate borrowed-resource profile or execution routes.
"""
from __future__ import annotations

import argparse
import zipfile
import tarfile
import struct
import base64
import ast
import copy
from contextlib import ExitStack
from hashlib import sha1, sha256
from importlib.machinery import PathFinder
from importlib.util import module_from_spec
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import traceback


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    with Path(path).open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, ensure_ascii=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def record(stream, event):
    stream.write(encoded(event) + b"\n")
    stream.flush()
    os.fsync(stream.fileno())


def clean_environment():
    return {key: value for key, value in os.environ.items()
            if not key.startswith(("HEPTA_HIA_", "HIA_TRANSPORT_"))
            and key not in {"PYTHONPATH", "PYTHONHOME"}}


def source_import_inventory(root):
    """Refuse cache/extension shadows and bind importable source to Git bytes."""
    root = root.resolve()
    top = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                    "ls-tree", "-z", "HEAD"])
    tracked_directories = set()
    for entry in top.split(b"\0"):
        if entry:
            metadata, name = entry.split(b"\t", 1)
            if metadata.split(b" ")[1] == b"tree":
                tracked_directories.add(name.decode("utf-8"))
    subtrees = {"hepta", "tools", "deploy", "tests"}
    for path in root.iterdir():
        if path.name.isidentifier() and path.is_dir():
            require(not path.is_symlink(), "root Python package directories cannot be symbolic links")
            # These build outputs are never inserted as import roots. All new
            # package names and explicit packages can otherwise shadow imports.
            if path.name not in {"target", "build", "dist"}:
                initializer = any(item.name.startswith("__init__.")
                                  and item.suffix.lower() in {".py", ".pyc", ".pyo", ".so", ".pyd"}
                                  for item in path.iterdir())
                if path.name not in tracked_directories or initializer:
                    subtrees.add(path.name)
    entries = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                       "ls-tree", "-r", "-z", "HEAD", "--", *sorted(subtrees)])
    entries += top
    tracked = {}
    for entry in entries.split(b"\0"):
        if entry:
            metadata, raw_name = entry.split(b"\t", 1)
            mode, kind, blob = metadata.split(b" ")
            name = raw_name.decode("utf-8")
            if kind == b"blob" and name.endswith(".py"):
                require(mode in {b"100644", b"100755"}, "Python source must be a tracked ordinary file")
                tracked[name] = blob.decode("ascii")
    candidates = [path for path in root.iterdir() if not path.is_dir()]
    for name in subtrees:
        directory = root / name
        require(not directory.is_symlink(), "source import directories cannot be symbolic links")
        if directory.is_dir():
            candidates.extend(directory.rglob("*"))
    actual, identities = {}, {}
    for path in candidates:
        require(not path.is_symlink(), "source import paths cannot be symbolic links")
        if path.is_dir():
            continue
        require(path.suffix.lower() not in {".pyc", ".pyo", ".so", ".pyd"},
                "compiled Python cache or extension shadow in source tree: " + str(path.relative_to(root)))
        if path.suffix == ".py":
            name = path.relative_to(root).as_posix()
            raw = path.read_bytes()
            actual[name] = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
            identities[name] = sha256(raw).hexdigest()
    require(actual == tracked, "importable Python source differs from the selected Git commit")
    return {"files": len(identities), "source_sha256": sha256(encoded(identities)).hexdigest()}


def prepare_source_imports(roots, cache):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "joint qualification and consumer require Python -I -B")
    require(not any(name in {"hepta", "tools", "hia_mcp_catalog"}
                    or name.startswith(("hepta.", "tools.")) for name in sys.modules),
            "repository Python modules were loaded before source admission")
    inventories = [source_import_inventory(root) for root in roots]
    # -B prevents writes but still reads timestamp-valid bytecode. A fresh
    # private prefix also prevents reuse of caches outside the selected trees.
    cache.mkdir(mode=0o700)
    sys.pycache_prefix = str(cache.resolve())
    # The first root is the explicitly selected Hepta checkout. Runtime's
    # tools directory is inventoried too, but never becomes a tools fallback.
    tool_root = roots[0].resolve()
    if (tool_root / "tools").is_dir() and not (tool_root / "tools/__init__.py").exists():
        # A later regular site package beats an earlier namespace directory in
        # Python's default search. Select this namespace before any tool code.
        spec = PathFinder.find_spec("tools", [str(tool_root)])
        require(spec is not None and spec.loader is None
                and list(spec.submodule_search_locations or []) == [str(tool_root / "tools")],
                "selected tools namespace differs from the admitted source")
        sys.modules["tools"] = module_from_spec(spec)
    return inventories


def source_identity(root, expected):
    require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None,
            "source identity must be a complete commit")
    actual = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), "rev-parse", "HEAD"],
                                     text=True).strip()
    require(actual == expected, "checked-out source differs from the frozen candidate")
    dirty = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],
        text=True)
    require(not dirty, "tracked source changed during qualification")
    tree = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "rev-parse", "HEAD^{tree}"], text=True).strip()
    source_import_inventory(root)
    return {"commit": actual, "tree": tree}


def admit_cold_compiler(hepta, cold_report):
    """Bind the original cold export and B3 to the actual selected Hepta files."""
    contract_name = "docs/HIA_SELFHOST_CORE_SUPPORT.json"
    contract_bytes = (hepta / contract_name).read_bytes()
    contract = json.loads(contract_bytes)
    require(type(contract) is dict
            and contract.get("schema") == "hepta.hia.selfhost-core-support.v1"
            and type(contract.get("profile")) is str
            and type(contract.get("source_identity")) is dict
            and type(contract["source_identity"].get("files")) is dict
            and bool(contract["source_identity"]["files"]),
            "selected Hepta source contract is incomplete")
    sources = dict(contract["source_identity"]["files"])
    require(contract_name not in sources, "source contract cannot recursively pin itself")
    sources[contract_name] = sha256(contract_bytes).hexdigest()
    actual_blobs = {}
    for name, expected in sources.items():
        require(type(name) is str and re.fullmatch(r"[A-Za-z0-9_./-]+", name) is not None
                and not name.startswith("/")
                and all(part not in {"", ".", ".."} for part in name.split("/"))
                and type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected) is not None,
                "selected Hepta source contract contains an invalid source identity")
        raw = (hepta / name).read_bytes()
        require(sha256(raw).hexdigest() == expected,
                "selected Hepta file differs from its source contract: " + name)
        actual_blobs[name] = sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    # Git status deliberately trusts assume-unchanged/skip-worktree entries.
    # Compare the actual source closure with the selected immutable Git objects.
    tree = subprocess.check_output(["git", "--no-replace-objects", "-C", str(hepta),
                                    "ls-tree", "-r", "-z", "HEAD", "--", *sorted(sources)])
    expected_blobs = {}
    for entry in tree.split(b"\0"):
        if entry:
            metadata, name = entry.split(b"\t", 1)
            mode, kind, blob = metadata.split(b" ")
            require(mode in {b"100644", b"100755"} and kind == b"blob",
                    "selected Hepta source closure must contain tracked ordinary files")
            expected_blobs[name.decode("ascii")] = blob.decode("ascii")
    require(actual_blobs == expected_blobs,
            "actual Hepta source closure differs from its selected Git commit")

    cold_bytes = cold_report.read_bytes()
    cold = json.loads(cold_bytes)
    required_checks = {
        "export_manifest_matches_qualification", "isolated_python_without_site",
        "nested_full_qualification_pass", "nested_process_exit_zero", "no_ancestor_git_identity",
        "no_bytecode_cache_created", "no_inherited_home_or_python_cache",
        "no_inherited_seed_or_successor_images", "origin_hashes_preserved",
        "owned_process_tree_cleanup_confirmed", "source_export_hashes_preserved"}
    require(type(cold) is dict and cold.get("schema") == "hepta.hia.selfhost-cold-replay.v1"
            and cold.get("status") == "COLD_SELFHOST_REPLAY_PASS"
            and type(cold.get("returncode")) is int and cold["returncode"] == 0
            and cold.get("qualification_wall_limit_seconds") == 180
            and cold.get("cleanup_wall_limit_seconds") == 3
            and type(cold.get("checks")) is dict and set(cold["checks"]) == required_checks
            and all(value is True for value in cold["checks"].values()),
            "unchanged-budget cold qualification is incomplete; native integration remains HOLD")
    require(cold.get("profile") == contract["profile"] and cold.get("source_manifest") == sources,
            "cold qualification belongs to different Hepta source or support profile")
    cold_directory = cold_report.resolve().with_suffix(".cold")
    nested_path = Path(cold["nested_report"]).resolve()
    require(nested_path.is_relative_to(cold_directory),
            "cold report does not name its own source-only qualification")
    nested_bytes = nested_path.read_bytes()
    require(sha256(nested_bytes).hexdigest() == cold["nested_report_sha256"],
            "cold nested report drifted")
    nested = json.loads(nested_bytes)
    require(type(nested) is dict and nested.get("schema") == "hepta.hia.selfhost-qualification.v6"
            and nested.get("status") == "SELF_HOSTED_FIXED_CORE_PASS"
            and nested.get("profile") == contract["profile"] and nested.get("source_manifest") == sources
            and type(nested.get("generations")) is list and len(nested["generations"]) == 3,
            "cold nested qualification belongs to different source or an incomplete generation chain")
    compiler = Path(nested["generations"][-1]["produced_image"]).resolve()
    require(compiler.is_relative_to(cold_directory),
            "B3 must come from the original cold qualification")
    compiler_sha = digest(compiler)
    require(cold.get("generation_sha256") == [compiler_sha] * 3
            and all(row.get("produced_sha256") == compiler_sha for row in nested["generations"]),
            "cold compiler bytes differ from the retained fixed-point generation chain")
    binding = {"profile": contract["profile"], "source_manifest_sha256": sha256(encoded(sources)).hexdigest(),
               "support_contract_sha256": sources[contract_name], "compiler_sha256": compiler_sha,
               "nested_report_sha256": cold["nested_report_sha256"]}
    return compiler, cold_bytes, binding


def consumer_main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--bundle-sha256")
    parser.add_argument("--selfhost-compiler-manifest", type=Path)
    parser.add_argument("--selfhost-compiler-sha256")
    parser.add_argument("--selfhost-scalar-shared-execution", action="store_true")
    parser.add_argument("--selfhost-scalar-leaf-execution", action="store_true")
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--import-cache", type=Path, required=True)
    args = parser.parse_args(argv)
    prepare_source_imports([args.hepta], args.import_cache)
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_native_helpers import native_helpers_scope
    from hepta.hia_agent_service import HIAAgentService
    with ExitStack() as selection:
        require(not (args.selfhost_scalar_shared_execution and args.selfhost_scalar_leaf_execution),
                "consumer execution selection must be explicit and unique")
        if args.selfhost_scalar_shared_execution or args.selfhost_scalar_leaf_execution:
            require(args.bundle is None and args.bundle_sha256 is None
                    and args.selfhost_compiler_manifest is not None
                    and args.selfhost_compiler_sha256 is not None,
                    "execution consumer requires only its paired compiler selection")
            from hepta.hia_compiler_producer import compiler_producer_scope
            selection.enter_context(compiler_producer_scope(
                args.selfhost_compiler_manifest, args.selfhost_compiler_sha256,
                delivery_profile=(SELFHOST_SCALAR_LEAF_DELIVERY if args.selfhost_scalar_leaf_execution
                                  else SELFHOST_SCALAR_SHARED_DELIVERY),
                execution_profile=(SELFHOST_SCALAR_LEAF_EXECUTION if args.selfhost_scalar_leaf_execution
                                   else SELFHOST_SCALAR_SHARED_EXECUTION)))
        else:
            require(args.bundle is not None and args.bundle_sha256 is not None
                    and args.selfhost_compiler_manifest is None
                    and args.selfhost_compiler_sha256 is None,
                    "identity consumer requires only its paired native-helper selection")
            selection.enter_context(native_helpers_scope(str(args.bundle), args.bundle_sha256))
        service = HIAAgentService(args.state_root, artifact_roots=[args.artifact_root])
        try:
            for raw in sys.stdin.buffer:
                request = json.loads(raw)
                try:
                    action = request["action"]
                    if action == "probe":
                        from hepta.hia_agent_identity_native import installed_agent_identity
                        image = installed_agent_identity(os.environ["HEPTA_HIA_AGENT_IDENTITY_MANIFEST"])
                        result = {"u64_max": image.uint64("18446744073709551615"),
                                  "u64_overflow": image.uint64("18446744073709551616"),
                                  "lowercase_digest": image.digest("a" * 64),
                                  "uppercase_digest": image.digest("A" * 64),
                                  "installation": service.identities}
                    elif action == "installation":
                        result = service.identities
                    elif action == "acquire":
                        result = service.acquire_slot(request["slot"])
                    elif action == "invoke":
                        result = service.invoke_lease(request["lease"], "transform", request.get("arguments", [9]))
                    elif action == "release":
                        result = service.release_slot(request["lease"])
                    elif action == "inspect":
                        result = service.inspect_slot(request["slot"])
                    elif action == "exit":
                        break
                    else:
                        raise ValueError("unknown consumer action")
                    response = {"ok": True, "result": result}
                except Exception as exc:
                    response = {"ok": False, "error": {"type": type(exc).__name__,
                                "code": getattr(exc, "code", None), "message": str(exc)}}
                sys.stdout.buffer.write(encoded(response) + b"\n")
                sys.stdout.buffer.flush()
        finally:
            service.close()


class Consumer:
    def __init__(self, command, *, cwd, env, output, journal):
        self.log = (output / "consumer.stderr.log").open("xb")
        self.process = subprocess.Popen(command, cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
            bufsize=0, start_new_session=True)
        self.pending = b""
        self.journal = journal

    def call(self, action, **arguments):
        request = {"action": action, **arguments}
        record(self.journal, {"phase": "consumer_intent", "request": request})
        self.process.stdin.write(encoded(request) + b"\n")
        self.process.stdin.flush()
        deadline = time.monotonic() + 30
        while b"\n" not in self.pending:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "consumer observation timed out; preserve the original lease")
            ready, _, _ = select.select([self.process.stdout], [], [], min(remaining, 1))
            if ready:
                chunk = os.read(self.process.stdout.fileno(), 65536)
                require(bool(chunk), "consumer exited without a complete response")
                self.pending += chunk
                require(len(self.pending) <= 1024 * 1024, "consumer response exceeds bound")
            elif self.process.poll() is not None:
                raise RuntimeError("consumer exited before its response")
        line, self.pending = self.pending.split(b"\n", 1)
        response = json.loads(line)
        record(self.journal, {"phase": "consumer_response",
                             "request": request, "response": response})
        return response

    def result(self, action, **arguments):
        response = self.call(action, **arguments)
        require(response["ok"] is True, "consumer rejected: " + json.dumps(response))
        return response["result"]

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.write(encoded({"action": "exit"}) + b"\n")
            self.process.stdin.flush()
            self.process.stdin.close()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                self.process.wait(timeout=10)
        self.log.close()


class DisposableSSH:
    """Own only this runner's temporary agent, localhost daemon and host-key entry."""

    def __init__(self, private, output, environment):
        self.private = private
        self.output = output
        self.env = dict(environment)
        self.agent = self.daemon = None
        self.streams = []
        self.known = None
        self.known_before = None
        self.known_after = None
        self.known_mode = None
        self.created_ssh_dir = False
        self.linger_enabled_here = False
        self.commands = []

    def run(self, argv, *, timeout=30, check=True):
        result = subprocess.run([str(x) for x in argv], env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        event = {"argv": [str(x) for x in argv], "returncode": result.returncode,
                 "stdout": result.stdout.decode("utf-8", "replace"),
                 "stderr": result.stderr.decode("utf-8", "replace")}
        self.commands.append(event)
        write_json(self.output / "ssh-setup.json", self.commands)
        if check:
            require(result.returncode == 0, "disposable SSH setup failed: " + json.dumps(event))
        return result

    def start(self):
        user = pwd.getpwuid(os.getuid())
        require(user.pw_uid != 0, "the integration requires a non-root runner identity")
        for name in ("client_key", "host_key"):
            self.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                      "-f", self.private / name])
        authorized = self.private / "authorized_keys"
        authorized.write_bytes((self.private / "client_key.pub").read_bytes())
        authorized.chmod(0o600)
        with socket.socket() as bound:
            bound.bind(("127.0.0.1", 0))
            self.port = bound.getsockname()[1]
        self.target = "ssh://" + user.pw_name + "@127.0.0.1:" + str(self.port)

        ssh_dir = Path(user.pw_dir) / ".ssh"
        require(not ssh_dir.is_symlink(), "refuse a linked SSH configuration directory")
        if not ssh_dir.exists():
            ssh_dir.mkdir(mode=0o700)
            self.created_ssh_dir = True
        self.known = ssh_dir / "known_hosts"
        require(not self.known.is_symlink(), "refuse a linked known_hosts file")
        if self.known.exists():
            require(stat.S_ISREG(self.known.stat().st_mode), "known_hosts must be a regular file")
            self.known_before = self.known.read_bytes()
            self.known_mode = stat.S_IMODE(self.known.stat().st_mode)
        original = self.known_before or b""
        hostkey = (self.private / "host_key.pub").read_text().split()
        entry = ("[127.0.0.1]:" + str(self.port) + " " + " ".join(hostkey[:2]) + "\n").encode()
        self.known_after = original + (b"\n" if original and not original.endswith(b"\n") else b"") + entry
        self.known.write_bytes(self.known_after)
        self.known.chmod(0o600)

        agent_log = (self.output / "ssh-agent.log").open("xb")
        self.streams.append(agent_log)
        self.env["SSH_AUTH_SOCK"] = str(self.private / "agent.sock")
        self.env.pop("SSH_AGENT_PID", None)
        self.agent = subprocess.Popen(
            ["ssh-agent", "-D", "-a", self.env["SSH_AUTH_SOCK"]],
            stdout=agent_log, stderr=subprocess.STDOUT, env=self.env)
        deadline = time.monotonic() + 10
        while not Path(self.env["SSH_AUTH_SOCK"]).exists():
            require(self.agent.poll() is None and time.monotonic() < deadline,
                    "disposable ssh-agent did not start")
            time.sleep(0.05)
        self.run(["ssh-add", self.private / "client_key"])

        linger = self.run(["loginctl", "show-user", user.pw_name, "-p", "Linger", "--value"],
                          check=False)
        if linger.returncode != 0 or linger.stdout.strip() != b"yes":
            self.run(["sudo", "-n", "loginctl", "enable-linger", user.pw_name])
            self.linger_enabled_here = True
        self.run(["sudo", "-n", "systemctl", "start", "user@" + str(user.pw_uid) + ".service"])
        self.run(["sudo", "-n", "mkdir", "-p", "/run/sshd"])

        config = self.private / "sshd_config"
        config.write_text("\n".join([
            "Port " + str(self.port), "ListenAddress 127.0.0.1",
            "HostKey " + str(self.private / "host_key"),
            "AuthorizedKeysFile " + str(authorized),
            "PidFile " + str(self.private / "sshd.pid"),
            "AllowUsers " + user.pw_name, "PermitRootLogin no",
            "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PubkeyAuthentication yes", "AuthenticationMethods publickey",
            "UsePAM yes", "StrictModes yes", "AllowTcpForwarding no",
            "AllowAgentForwarding no", "X11Forwarding no", "PermitTunnel no",
            "LogLevel VERBOSE", "PrintMotd no", "PrintLastLog no", "UseDNS no",
        ]) + "\n")
        self.run(["sudo", "-n", "/usr/sbin/sshd", "-t", "-f", config])
        daemon_log = (self.output / "sshd.log").open("xb")
        self.streams.append(daemon_log)
        self.daemon = subprocess.Popen(
            ["sudo", "-n", "/usr/sbin/sshd", "-D", "-e", "-f", str(config)],
            stdout=daemon_log, stderr=subprocess.STDOUT, env=self.env,
            start_new_session=True)
        deadline = time.monotonic() + 10
        while True:
            require(self.daemon.poll() is None and time.monotonic() < deadline,
                    "disposable sshd did not listen")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        self.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                  "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
                  self.target, "/usr/bin/true"])
        # Exercise the same user-systemd resource controls required by the
        # existing owner, without enabling its detached fallback.
        unit = "hia-integration-probe-" + str(user.pw_uid) + "-" + str(self.port)
        probe = ("env XDG_RUNTIME_DIR=/run/user/" + str(user.pw_uid)
                 + " DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + str(user.pw_uid)
                 + "/bus /usr/bin/systemd-run --user --quiet --collect --wait --unit="
                 + unit + " --property=CPUQuota=100% --property=MemoryMax=67108864"
                 + " /usr/bin/true")
        self.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                  "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
                  self.target, probe])
        return self

    def close(self):
        errors = []
        for process, privileged in ((self.daemon, True), (self.agent, False)):
            if process is not None and process.poll() is None:
                try:
                    if privileged:
                        self.run(["sudo", "-n", "/bin/kill", "-TERM", str(process.pid)])
                    else:
                        process.terminate()
                    process.wait(timeout=10)
                except Exception as exc:
                    errors.append(type(exc).__name__ + ": " + str(exc))
        if self.daemon is not None and self.daemon.poll() is not None:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    errors.append("the disposable SSH listener still accepts connections")
            except OSError:
                pass
        if self.known_after is not None:
            if self.known.exists() and self.known.read_bytes() == self.known_after:
                if self.known_before is None:
                    self.known.unlink()
                else:
                    self.known.write_bytes(self.known_before)
                    self.known.chmod(self.known_mode)
            else:
                errors.append("known_hosts changed outside this test; preserved instead of overwriting")
        if self.created_ssh_dir:
            try:
                self.known.parent.rmdir()
            except OSError:
                pass
        if self.linger_enabled_here:
            result = self.run(["sudo", "-n", "loginctl", "disable-linger",
                               pwd.getpwuid(os.getuid()).pw_name], check=False)
            if result.returncode:
                errors.append("unable to restore the runner's original linger setting")
        for stream in self.streams:
            stream.close()
        return errors


def generic_call(transport, name, arguments, journal):
    record(journal, {"phase": "owner_intent", "tool": name, "arguments": arguments})
    result = transport.rpc("tools/call", {"name": name, "arguments": arguments})
    record(journal, {"phase": "owner_response", "tool": name, "result": result})
    require(result.get("isError") is not True, "owner tool rejected " + name + ": " + json.dumps(result))
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    for item in result.get("content", []):
        if item.get("type") == "text":
            try:
                value = json.loads(item["text"])
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    raise RuntimeError("owner tool returned no complete JSON observation")


FAILED_WORKER_CAPTURE_BYTES = 512 * 1024


def retain_failed_worker_output(transport, job_id, output, journal, *,
                                directory_name="failed-worker-output"):
    """Read the existing operation only; retain binary bytes and original cursors."""
    require(type(job_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job_id),
            "failed worker has an invalid original job identity")
    directory = output / directory_name
    directory.mkdir(mode=0o700, exist_ok=True)
    captured = {name: bytearray() for name in ("stdout", "stderr")}
    observed = {name: None for name in captured}
    receipt = {"job_id": job_id, "host": "loopback", "status": "HOLD",
               "limit_per_stream": FAILED_WORKER_CAPTURE_BYTES, "read_calls": 0}
    try:
        for _ in range(FAILED_WORKER_CAPTURE_BYTES // 16384):
            offsets = {name: len(raw) for name, raw in captured.items()}
            reply = generic_call(transport, "process_read",
                {"host": "loopback", "job_id": job_id, "limit": 16384,
                 "stdout_offset": offsets["stdout"], "stderr_offset": offsets["stderr"]}, journal)
            receipt["read_calls"] += 1
            require(reply.get("job_id") == job_id, "failed worker read changed its original job")
            progressed = False
            for name in captured:
                row = reply.get(name)
                require(type(row) is dict and type(row.get("bytes_hex")) is str
                        and len(row["bytes_hex"]) <= 32768,
                        "failed worker read omitted complete binary stream bytes")
                raw = bytes.fromhex(row["bytes_hex"])
                require(len(raw) <= 16384 and type(row.get("offset")) is int
                        and row["offset"] == offsets[name]
                        and type(row.get("next_offset")) is int
                        and row["next_offset"] == offsets[name] + len(raw)
                        and type(row.get("size")) is int and row["size"] >= row["next_offset"]
                        and type(row.get("eof")) is bool
                        and (not row["eof"] or row["size"] == row["next_offset"]),
                        "failed worker read changed its lossless stream cursor")
                captured[name].extend(raw)
                observed[name] = {key: row[key] for key in ("next_offset", "size", "eof")}
                progressed = progressed or bool(raw)
            if all(row["eof"] for row in observed.values()):
                receipt["status"] = "COMPLETE"
                break
            require(progressed, "failed worker stream made no progress before EOF")
        else:
            receipt["status"] = "BOUNDED_PREFIX"
    except Exception as exc:
        receipt["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        receipt["streams"] = {}
        for name, raw in captured.items():
            path = directory / (job_id + "." + name)
            with path.open("xb") as stream:
                stream.write(raw)
            receipt["streams"][name] = {"path": path.name, "retained_bytes": len(raw),
                "sha256": sha256(raw).hexdigest(), "observation": observed[name]}
        write_json(directory / (job_id + ".json"), receipt)
    return receipt


def job_ids(transport, journal):
    result = generic_call(transport, "process_list", {"host": "loopback"}, journal)
    require(result.get("inventory_complete") is True, "job inventory was incomplete")
    return sorted(job["id"] for job in result["jobs"])


def invocation_matches(result, lease):
    require(result.get("status") == "returned" and result.get("values") == [16]
            and result.get("termination_confirmed") is True
            and result.get("generation") == lease["generation"]
            and result.get("artifact") == lease["artifact"],
            "native consumer did not execute the exact retained generation")


def validate_selfhost_object_capture(build, receipt, encoding, data, *, pins, producer,
                                     manifest, manifest_sha256, cold_report_sha256):
    """Check one tool-returned object observation against its admitted producer."""
    require(build.get("codegen_backend") == "hia-selfhost"
            and all(build.get(field) is False for field in (
                "llvm_codegen_used", "external_assembler_used", "linker_used",
                "native_execution_observed", "adopted")),
            "selfhost object emission changed its declared scope")
    expected = {"compiler_manifest_sha256": manifest_sha256,
                "compiler_executable_sha256": manifest["executable_sha256"],
                "compiler_source_sha256": manifest["source_sha256"],
                "compiler_cold_report_sha256": cold_report_sha256,
                "compiler_provenance": {key: manifest[key] for key in
                    ("compiler_sha256", "frontend_sha256", "packer_sha256")}}
    require(producer.get("kind") == "selfhost"
            and producer.get("whole_worker_self_hosted") is False
            and all(producer.get(key) == value for key, value in expected.items())
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "selfhost discovery differs from the pinned compiler or installed backend")
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    artifact_sha = sha256(data).hexdigest()
    require(receipt.get("schema") == "hepta.hia.agent.build.v2"
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("installation") == pins
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("output_kind") == "object"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and native.get("schema") == "hepta.hia.agent.selfhost-build.v1"
            and raw.get("schema") == "hepta.hia.program.selfhost-native.v1"
            and raw.get("ok") is True and raw.get("kind") == "object"
            and raw.get("status") == "native_emitted_not_executed"
            and all(raw.get(key) == value for key, value in expected.items())
            and raw.get("artifact_sha256") == raw.get("object_sha256")
                == receipt.get("object_sha256") == build["native_artifact"]["sha256"] == artifact_sha
            and type(raw.get("artifact_bytes")) is int and raw["artifact_bytes"] == len(data),
            "selfhost build receipt changed its actual object or selected producer")
    capture = raw.get("capture", {})
    require(capture.get("execution") == "sealed-memfd-exec"
            and type(capture.get("returncode")) is int and capture["returncode"] == 0
            and all(capture.get(key) is True for key in
                    ("leader_reaped", "stdout_complete", "stderr_complete"))
            and capture.get("stdout_sha256") == artifact_sha
            and type(capture.get("stdout_bytes")) is int and capture["stdout_bytes"] == len(data)
            and type(capture.get("stderr_bytes")) is int and capture["stderr_bytes"] == 0,
            "selfhost compiler lacks its completed native execution observation")
    required_claims = {"native_representation_and_codegen": True, "python_emitter_used": False,
        "external_linker_used": False, "fallback_used": False, "compiler_executed": True,
        "generated_program_executed": False, "hosted_cli_and_publication": True,
        "operator_pin_is_correctness_proof": False, "whole_native_delivery_qualified": False,
        "production_activated": False}
    require(encoded(raw.get("claims")) == encoded(required_claims),
            "selfhost producer receipt changed its bounded claims")
    checks = encoding.get("checks")
    require(type(checks) is list and len(checks) == 1
            and checks[0].get("claim") == "encoding_check"
            and checks[0].get("status") == "proved"
            and checks[0].get("subject", {}).get("native_artifact") == build["native_artifact"]
            and checks[0].get("subject", {}).get("build_receipt") == build["build_receipt"]
            and checks[0].get("checker", {}).get("installation") == pins,
            "selfhost encoding replay did not prove this installed producer's object")



SELFHOST_SCALAR_SHARED_DELIVERY = "selfhost-scalar-shared-v1"
SELFHOST_SCALAR_SHARED_METHOD = "independent_selfhost_scalar_shared_validation"
SELFHOST_SCALAR_OBLIGATIONS = (
    ("caller_contract_nonvacuous", "sat"),
    ("machine_memory_access_bounds", "unsat"),
    ("sysv_stack_alignment_and_preservation", "unsat"),
    ("all_inputs_reach_a_terminal_model_outcome", "unsat"),
    ("core_to_final_image_return_abort_and_caller_bytes", "unsat"),
)


def validate_selfhost_scalar_shared_capture(build, receipt, linked, proof, evidence,
        object_data, final_data, query_data, *, pins, producer, manifest,
        manifest_sha256, cold_report_sha256):
    """Bind the tool-returned shared observation without granting execution."""
    require(build.get("codegen_backend") == "hia-selfhost"
            and build.get("selfhost_delivery_profile") == SELFHOST_SCALAR_SHARED_DELIVERY
            and build.get("linker_used") is True
            and all(build.get(key) is False for key in ("llvm_codegen_used",
                "external_assembler_used", "native_execution_observed", "adopted")),
            "scalar shared emission changed its selected nonexecution scope")
    expected = {"compiler_manifest_sha256": manifest_sha256,
        "compiler_executable_sha256": manifest["executable_sha256"],
        "compiler_source_sha256": manifest["source_sha256"],
        "compiler_cold_report_sha256": cold_report_sha256,
        "compiler_provenance": {key: manifest[key] for key in
            ("compiler_sha256", "frontend_sha256", "packer_sha256")}}
    require(producer.get("kind") == "selfhost"
            and producer.get("delivery_profile") == SELFHOST_SCALAR_SHARED_DELIVERY
            and producer.get("whole_worker_self_hosted") is False
            and all(encoded(producer.get(key)) == encoded(value) for key, value in expected.items())
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "scalar shared discovery changed its pinned compiler selection")
    object_sha, final_sha = sha256(object_data).hexdigest(), sha256(final_data).hexdigest()
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    require(receipt.get("schema") == "hepta.hia.agent.build.v3"
            and receipt.get("installation") == pins
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("output_kind") == "shared"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("delivery_profile") == native.get("delivery_profile")
                == SELFHOST_SCALAR_SHARED_DELIVERY
            and native.get("schema") == "hepta.hia.agent.selfhost-shared-build.v1"
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and native.get("build_deadline_met") is True
            and receipt.get("object_artifact") == native.get("object_artifact")
            and native.get("object_artifact", {}).get("sha256") == object_sha
            and raw.get("schema") == "hepta.hia.program.selfhost-native.v1"
            and raw.get("ok") is True and raw.get("kind") == "object"
            and raw.get("status") == "native_emitted_not_executed"
            and all(encoded(raw.get(key)) == encoded(value) for key, value in expected.items())
            and raw.get("artifact_sha256") == raw.get("object_sha256")
                == native.get("object_sha256") == object_sha
            and type(raw.get("artifact_bytes")) is int and raw["artifact_bytes"] == len(object_data)
            and build["native_artifact"]["sha256"] == native.get("artifact_sha256") == final_sha,
            "scalar shared receipt does not bind its actual object and final image")
    capture = raw.get("capture", {})
    require(capture.get("execution") == "sealed-memfd-exec"
            and type(capture.get("returncode")) is int and capture["returncode"] == 0
            and all(capture.get(key) is True for key in ("leader_reaped", "stdout_complete", "stderr_complete"))
            and capture.get("stdout_sha256") == object_sha
            and type(capture.get("stdout_bytes")) is int and capture["stdout_bytes"] == len(object_data),
            "scalar shared compiler observation is incomplete")
    require(linked.get("schema") == "hepta.hia.selfhost-scalar-shared-build.v1"
            and linked.get("ok") is True and linked.get("kind") == "shared"
            and linked.get("status") == "independently_smt_validated_not_executed"
            and linked.get("object_bytes_hex") == object_data.hex()
            and linked.get("object_sha256") == object_sha
            and linked.get("artifact_sha256") == final_sha
            and encoded(linked.get("producer_receipt")) == encoded(raw)
            and linked.get("producer") == producer
            and linked.get("claims", {}).get("fresh_independent_actual_byte_validation") is True
            and linked.get("claims", {}).get("mcp_profile_enabled") is True
            and linked.get("claims", {}).get("generated_program_executed") is False
            and linked.get("claims", {}).get("actual_loaded_bytes_observed") is False
            and linked.get("claims", {}).get("serialized_receipt_authorizes_execution") is False,
            "scalar shared linked observation exceeds its retained proof scope")
    checks = proof.get("checks")
    require(type(checks) is list and len(checks) == 1, "scalar shared proof must have exactly one requested check")
    check = checks[0]
    require(check.get("claim") == "lowering_refinement" and check.get("status") == "proved"
            and check.get("checker", {}).get("method") == SELFHOST_SCALAR_SHARED_METHOD
            and check.get("checker", {}).get("installation") == pins
            and check.get("subject", {}).get("native_artifact") == build["native_artifact"]
            and check.get("subject", {}).get("build_receipt") == build["build_receipt"]
            and check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False,
            "scalar shared result is not the requested independent finite proof")
    binding = evidence.get("artifact_binding", {})
    require(evidence.get("method") == SELFHOST_SCALAR_SHARED_METHOD
            and evidence.get("outcome") == "proved" and evidence.get("deadline_met") is True
            and evidence.get("delivery_profile") == SELFHOST_SCALAR_SHARED_DELIVERY
            and binding.get("native_artifact") == build["native_artifact"]
            and binding.get("build_receipt") == build["build_receipt"]
            and binding.get("object_artifact") == native.get("object_artifact")
            and binding.get("object_sha256") == object_sha and binding.get("final_image_sha256") == final_sha,
            "scalar shared proof evidence changed its retained bytes or original deadline")
    for validation, queries in ((linked.get("validation", {}), native.get("linked_validation_queries")),
                               (evidence.get("validation", {}), evidence.get("queries"))):
        rows = validation.get("obligations")
        require(validation.get("ok") is True and validation.get("complete") is True
                and validation.get("status") == "smt_validated"
                and validation.get("validation_mode") == "independent_supplied_bytes"
                and validation.get("subject", {}).get("object_sha256") == object_sha
                and validation.get("subject", {}).get("final_image_sha256") == final_sha
                and type(rows) is list and len(rows) == 5
                and type(queries) is list and len(queries) == 5,
                "scalar shared proof lacks the complete original finite obligations")
        for index, (row, query, (name, expected_result)) in enumerate(zip(rows, queries, SELFHOST_SCALAR_OBLIGATIONS)):
            require(row.get("name") == name and row.get("expected") == row.get("result") == expected_result
                    and row.get("query_file") == query.get("name") == f"{index:02d}-{name}.smt2"
                    and row.get("query_sha256") == query.get("sha256") == query.get("artifact", {}).get("sha256")
                    and query["sha256"] in query_data
                    and sha256(query_data[query["sha256"]]).hexdigest() == query["sha256"],
                    "scalar shared original query inventory or retained bytes differ")



SELFHOST_SCALAR_LEAF_DELIVERY = "selfhost-scalar-leaf-v1"
SELFHOST_SCALAR_LEAF_EXECUTION = "selfhost-scalar-leaf-execution-v1"
SELFHOST_SCALAR_LEAF_METHOD = "independent_selfhost_scalar_leaf_validation"
SELFHOST_SCALAR_LEAF_LAYOUT = "hia.safe-core.pure-u8-scalar-leaf.elf.x86_64.v1"


def validate_selfhost_scalar_leaf_capture(build, receipt, linked, proof, evidence,
        object_data, final_data, query_data, *, pins, producer, manifest,
        manifest_sha256, cold_report_sha256, plan):
    """Retain actual native leaf bytes and finite proof without granting a load."""
    require(build.get("codegen_backend") == "hia-selfhost"
            and build.get("selfhost_delivery_profile") == SELFHOST_SCALAR_LEAF_DELIVERY
            and build.get("linker_used") is True
            and all(build.get(key) is False for key in ("llvm_codegen_used",
                "external_assembler_used", "native_execution_observed", "adopted")),
            "native leaf emission changed its explicit nonexecution scope")
    selected = {"producer_manifest_sha256": manifest_sha256,
        "producer_executable_sha256": manifest["executable_sha256"],
        "producer_image_sha256": manifest["image_sha256"],
        "producer_source_sha256": manifest["source_sha256"],
        "compiler_sha256": manifest["compiler_sha256"],
        "cold_report_sha256": cold_report_sha256}
    require(manifest.get("schema") == "hepta.hia.native-scalar-leaf-producer.v1"
            and manifest.get("cold_report_sha256") == cold_report_sha256
            and producer.get("schema") == "hepta.hia.agent.scalar-leaf-producer.v1"
            and producer.get("kind") == "selfhost"
            and producer.get("manifest_schema") == manifest["schema"]
            and producer.get("profile") == "hepta.hia.native-pure-u8-leaf-producer.x86_64.v1"
            and producer.get("target") == "x86_64-unknown-linux-gnu"
            and producer.get("delivery_profile") == SELFHOST_SCALAR_LEAF_DELIVERY
            and producer.get("whole_worker_self_hosted") is False
            and all(encoded(producer.get(key)) == encoded(value) for key, value in selected.items())
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "native leaf discovery differs from its exact operator-pinned producer")
    plan_sha = sha256(encoded(plan)).hexdigest()
    object_sha, final_sha = sha256(object_data).hexdigest(), sha256(final_data).hexdigest()
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    require(plan.get("schema") == "hepta.hia.scalar-leaf-plan.v1"
            and plan.get("profile") == "hepta.hia.pure-u8-sysv-leaf.x86_64.v1"
            and receipt.get("schema") == "hepta.hia.agent.build.v3"
            and receipt.get("installation") == pins
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("output_kind") == native.get("kind") == "shared"
            and receipt.get("codegen", {}).get("kind") == "explicit_scalar_leaf"
            and receipt["codegen"].get("plan", {}).get("sha256") == plan_sha
            and encoded(receipt.get("machine_plan")) == encoded(plan)
            and receipt.get("delivery_profile") == native.get("delivery_profile")
                == SELFHOST_SCALAR_LEAF_DELIVERY
            and native.get("schema") == "hepta.hia.agent.selfhost-leaf-build.v1"
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and native.get("build_deadline_met") is True
            and native.get("machine_plan_sha256") == raw.get("machine_plan_sha256") == plan_sha
            and native.get("core_sha256") == raw.get("core_sha256") == plan["core_sha256"]
            and native.get("input_sha256") == raw.get("input_sha256")
            and receipt.get("object_artifact") == native.get("object_artifact")
            and native.get("object_artifact", {}).get("sha256") == object_sha
            and native.get("foreign_buffer_exports") == []
            and native.get("object_sha256") == raw.get("object_sha256") == object_sha
            and native.get("artifact_sha256") == build["native_artifact"]["sha256"] == final_sha,
            "native leaf build lost its immutable Core, explicit plan, object or final image")
    require(raw.get("schema") == "hepta.hia.native-scalar-leaf-emission.v1"
            and raw.get("status") == "native_emitted_not_executed"
            and raw.get("profile") == producer["profile"]
            and all(encoded(raw.get(key)) == encoded(value) for key, value in selected.items())
            and type(raw.get("object_bytes")) is int and raw["object_bytes"] == len(object_data)
            and type(raw.get("kernel_executable_seals")) is int
            and raw["kernel_executable_seals"] & 15 == 15,
            "native leaf receipt lost its selected producer or sealed actual object")
    require(all(type(raw.get(key)) is str and re.fullmatch(r"[0-9a-f]{64}", raw[key])
                for key in ("core_sha256", "input_sha256", "machine_plan_sha256", "frame_sha256")),
            "native leaf capture omitted an immutable input digest")
    capture = raw.get("capture", {})
    require(capture.get("execution") == "sealed-memfd-exec"
            and type(capture.get("returncode")) is int and capture["returncode"] == 0
            and all(capture.get(key) is True for key in ("leader_reaped", "stdout_complete", "stderr_complete"))
            and type(capture.get("stderr_bytes")) is int and capture["stderr_bytes"] == 0
            and capture.get("stdin_sha256") == raw.get("frame_sha256")
            and type(capture.get("stdin_written_bytes")) is int and capture["stdin_written_bytes"] >= 64
            and capture.get("stdout_sha256") == object_sha
            and type(capture.get("stdout_bytes")) is int and capture["stdout_bytes"] == len(object_data),
            "native leaf capture is incomplete or belongs to different supplied bytes")
    require(encoded(raw.get("claims")) == encoded({
            "native_frame_and_plan_admission": True, "native_instruction_and_elf_bytes": True,
            "python_emitter_used": False, "external_assembler_used": False, "external_linker_used": False,
            "fallback_used": False, "compiler_executed": True, "generated_program_executed": False,
            "independent_final_byte_proof": False, "operator_pin_is_correctness_proof": False,
            "whole_language_soundness_proved": False, "production_mcp_activated": False}),
            "native leaf producer claims exceed its actual byte-generation role")
    require(linked.get("schema") == "hepta.hia.native-scalar-leaf-shared-build.v1"
            and linked.get("ok") is True and linked.get("kind") == "shared"
            and linked.get("status") == "independently_smt_validated_not_executed"
            and linked.get("artifact_layout") == SELFHOST_SCALAR_LEAF_LAYOUT
            and linked.get("core_sha256") == plan["core_sha256"]
            and linked.get("input_sha256") == native.get("input_sha256")
            and linked.get("machine_plan_sha256") == plan_sha
            and linked.get("object_bytes_hex") == object_data.hex()
            and linked.get("object_sha256") == object_sha
            and linked.get("object_bytes") == len(object_data)
            and linked.get("artifact_sha256") == final_sha
            and linked.get("artifact_bytes") == len(final_data)
            and encoded(linked.get("producer_receipt")) == encoded(raw)
            and linked.get("producer") == producer
            and all(linked.get("claims", {}).get(key) is True for key in
                ("explicit_complete_register_plan", "fresh_independent_actual_byte_validation", "mcp_profile_enabled"))
            and all(linked.get("claims", {}).get(key) is False for key in
                ("implicit_profitability_optimizer_used", "python_emitter_used", "fallback_used",
                 "generated_program_executed", "actual_loaded_bytes_observed",
                 "serialized_receipt_authorizes_execution", "whole_worker_self_hosted",
                 "whole_language_soundness_proved", "production_activated")),
            "native leaf linked observation exceeds its explicit finite proof scope")
    checks = proof.get("checks")
    require(type(checks) is list and len(checks) == 1,
            "native leaf proof must have exactly one requested check")
    check = checks[0]
    require(check.get("claim") == "lowering_refinement" and check.get("status") == "proved"
            and check.get("checker", {}).get("method") == SELFHOST_SCALAR_LEAF_METHOD
            and check.get("checker", {}).get("installation") == pins
            and check.get("subject", {}).get("native_artifact") == build["native_artifact"]
            and check.get("subject", {}).get("build_receipt") == build["build_receipt"]
            and check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False,
            "native leaf result is not the requested independent finite proof")
    binding = evidence.get("artifact_binding", {})
    require(evidence.get("method") == SELFHOST_SCALAR_LEAF_METHOD
            and evidence.get("outcome") == "proved" and evidence.get("deadline_met") is True
            and evidence.get("delivery_profile") == SELFHOST_SCALAR_LEAF_DELIVERY
            and binding.get("native_artifact") == build["native_artifact"]
            and binding.get("build_receipt") == build["build_receipt"]
            and binding.get("object_artifact") == native.get("object_artifact")
            and binding.get("object_sha256") == object_sha and binding.get("final_image_sha256") == final_sha
            and binding.get("machine_plan_sha256") == plan_sha
            and binding.get("artifact_layout") == SELFHOST_SCALAR_LEAF_LAYOUT,
            "native leaf proof evidence changed its bytes, plan, layout or original deadline")
    for validation, queries in ((linked.get("validation", {}), native.get("linked_validation_queries")),
                               (evidence.get("validation", {}), evidence.get("queries"))):
        rows = validation.get("obligations")
        require(validation.get("ok") is True and validation.get("complete") is True
                and validation.get("status") == "smt_validated"
                and validation.get("validation_mode") == "independent_supplied_bytes"
                and validation.get("subject", {}).get("core_sha256") == plan["core_sha256"]
                and validation.get("subject", {}).get("object_sha256") == object_sha
                and validation.get("subject", {}).get("final_image_sha256") == final_sha
                and validation.get("subject", {}).get("artifact_layout") == SELFHOST_SCALAR_LEAF_LAYOUT
                and validation.get("image_binding", {}).get("layout") == SELFHOST_SCALAR_LEAF_LAYOUT
                and type(rows) is list and len(rows) == 5
                and type(queries) is list and len(queries) == 5,
                "native leaf proof lacks the complete supplied-byte obligations")
        for index, (row, query, (name, expected)) in enumerate(zip(rows, queries, SELFHOST_SCALAR_OBLIGATIONS)):
            require(row.get("name") == name and row.get("expected") == row.get("result") == expected
                    and row.get("query_file") == query.get("name") == f"{index:02d}-{name}.smt2"
                    and row.get("query_sha256") == query.get("sha256") == query.get("artifact", {}).get("sha256")
                    and query["sha256"] in query_data
                    and sha256(query_data[query["sha256"]]).hexdigest() == query["sha256"],
                    "native leaf original query inventory or retained bytes differ")


SELFHOST_SCALAR_SHARED_EXECUTION = "selfhost-scalar-shared-execution-v1"


def validate_selfhost_scalar_execution_run(run, *, artifact, cases, query_data,
        execution_profile=SELFHOST_SCALAR_SHARED_EXECUTION):
    """Observe one original proof/load/call result; never authorize a future load."""
    require(run.get("status") == "returned" and run.get("termination_confirmed") is True
            and run.get("started") is True and type(run.get("returncode")) is int
            and run["returncode"] == 0
            and run.get("selfhost_execution_profile") == execution_profile,
            "selfhost execution lacks a completed selected-profile child")
    require(execution_profile in {SELFHOST_SCALAR_SHARED_EXECUTION, SELFHOST_SCALAR_LEAF_EXECUTION},
            "execution observer requires an explicit supported profile")
    subject = run.get("execution_subject")
    require(type(subject) is dict and set(subject) == {"id", "sha256", "uri"}
            and type(subject.get("id")) is str and bool(subject["id"])
            and type(subject.get("sha256")) is str and re.fullmatch(r"[0-9a-f]{64}", subject["sha256"])
            and type(subject.get("uri")) is str and subject["uri"].startswith("hia://artifacts/"),
            "selfhost execution lost its immutable execution subject")
    report = run.get("report")
    require(type(report) is dict
            and report.get("artifact_sha256") == artifact["sha256"]
            and report.get("selfhost_execution_profile") == execution_profile
            and encoded(report.get("execution_subject")) == encoded(run.get("execution_subject"))
            and type(report.get("worker_pid")) is int and report["worker_pid"] > 0
            and all(report.get(key) is True for key in
                ("fresh_execution_process", "core_dump_disabled", "fresh_supplied_byte_validation",
                 "complete", "admitted", "native_code_executed", "original_child_deadline_met",
                 "full_rax_observed"))
            and report.get("successor_process_reuse") is False
            and report.get("retained_receipt_authorizes_execution") is False
            and report.get("memory_observation") == "read-only-current-process-descriptor"
            and report.get("planned_cases") == report.get("completed_cases") == len(cases)
            and report.get("warmup") == 0 and report.get("repetitions") == 1
            and report.get("measured_calls") == len(cases)
            and report.get("abi_probe_calls") == 4 * len(cases),
            "selfhost execution lost its exact image, full-RAX or original child observations")
    before, after = report.get("loaded_before"), report.get("loaded_after")
    validation = report.get("validation", {})
    require(type(before) is dict and encoded(before) == encoded(after)
            and before.get("exact_sealed_file_bytes_observed") is True
            and before.get("exact_live_executable_bytes_observed") is True
            and before.get("serialized_evidence_is_authority") is False
            and encoded(before.get("image_binding")) == encoded(validation.get("image_binding"))
            and validation.get("ok") is True and validation.get("complete") is True
            and validation.get("status") == "smt_validated"
            and validation.get("subject", {}).get("final_image_sha256") == artifact["sha256"],
            "selfhost execution lost its sealed/live-byte binding to the fresh proof")
    if execution_profile == SELFHOST_SCALAR_LEAF_EXECUTION:
        require(report.get("schema") == "hepta.hia.agent.selfhost-scalar-leaf-execution-observation.v1"
                and validation.get("subject", {}).get("artifact_layout") == SELFHOST_SCALAR_LEAF_LAYOUT
                and validation.get("image_binding", {}).get("layout") == SELFHOST_SCALAR_LEAF_LAYOUT
                and report.get("argument_high_bit_patterns") ==
                    ["0", "256", "9223372036854775808", "18446744073709551360"],
                "native leaf execution has the wrong layout, schema or high-word probes")
    obligations, queries = validation.get("obligations"), run.get("execution_queries")
    require(type(obligations) is list and len(obligations) == 5
            and type(queries) is list and len(queries) == 5,
            "selfhost execution proof query inventory is incomplete")
    for index, (row, query, (name, expected)) in enumerate(zip(
            obligations, queries, SELFHOST_SCALAR_OBLIGATIONS)):
        require(row.get("name") == name and row.get("expected") == row.get("result") == expected
                and row.get("query_file") == query.get("name") == f"{index:02d}-{name}.smt2"
                and row.get("query_sha256") == query.get("sha256") == query.get("artifact", {}).get("sha256")
                and query["sha256"] in query_data
                and sha256(query_data[query["sha256"]]).hexdigest() == query["sha256"],
                "selfhost execution did not retain the original fresh proof queries")
    rows = report.get("observations")
    require(type(rows) is list and len(rows) == len(cases),
            "selfhost execution omitted frozen workload observations")
    elapsed = 0
    for case, row in zip(cases, rows):
        expected = case["expected"]["values"]
        probes = row.get("abi_probe_rax")
        require(row.get("status") == "returned" and row.get("mismatch") is False
                and type(row.get("values")) is list and len(row["values"]) == 1
                and type(row["values"][0]) is int and 0 <= row["values"][0] < 256
                and row["values"] == expected and type(probes) is list and len(probes) == 4
                and all(type(word) is str and re.fullmatch(r"0|[1-9][0-9]*", word)
                        and int(word) == expected[0] for word in probes)
                and type(row.get("elapsed_ns")) is str
                and re.fullmatch(r"0|[1-9][0-9]*", row["elapsed_ns"]),
                "selfhost execution full-RAX observations differ from the frozen pure-u8 results")
        elapsed += int(row["elapsed_ns"])
    require(report.get("total_native_ns") == str(elapsed),
            "selfhost execution call-time total omitted a measured case")
    return report["worker_pid"]


def retain_execution_query_bytes(directory, query_data):
    directory.mkdir(exist_ok=True)
    for claimed, data in sorted(query_data.items()):
        observed = sha256(data).hexdigest()
        require(claimed == observed, "execution query bytes differ before evidence retention")
        destination = directory / (observed + ".smt2")
        if destination.exists():
            require(destination.read_bytes() == data, "retained execution query bytes changed")
        else:
            with destination.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())


def retain_shared_execution_images(directory, session, *, builds, subjects, measured):
    """Retain the original evaluated bytes after the business lifecycle completes.

    These are immutable observer exports, not a rebuild or execution permission.
    Their identities must agree with the build, captured subject and fresh proof.
    """
    require(set(builds) == set(subjects) == {"baseline", "candidate"},
            "shared image export requires both original evaluated sides")
    pending = []
    for label in ("baseline", "candidate"):
        build, captured = builds[label], subjects[label]
        subject = captured["subject"]
        run = measured["native_runs"][label]["normal"]
        validation = run["report"]["validation"]
        native = subject["native_build"]
        object_ref, final_ref = subject["object_artifact"], build["native_artifact"]
        require(subject.get("schema") == "hepta.hia.agent.selfhost-scalar-execution-subject.v1"
                and subject.get("execution_profile") == SELFHOST_SCALAR_SHARED_EXECUTION
                and subject.get("delivery_profile") == SELFHOST_SCALAR_SHARED_DELIVERY
                and encoded(subject.get("candidate")) == encoded(build.get("candidate"))
                and encoded(captured.get("reference")) == encoded(run.get("execution_subject"))
                and encoded(native.get("object_artifact")) == encoded(object_ref),
                "shared image export changed its evaluated source or subject")
        object_sha, final_sha = object_ref.get("sha256"), final_ref.get("sha256")
        require(all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in (object_sha, final_sha))
                and object_sha == subject.get("object_sha256") == native.get("object_sha256")
                and object_sha == validation.get("subject", {}).get("object_sha256")
                and object_sha == validation.get("image_binding", {}).get("object_sha256")
                and final_sha == subject.get("final_image_sha256") == native.get("artifact_sha256")
                and final_sha == validation.get("subject", {}).get("final_image_sha256")
                and final_sha == validation.get("image_binding", {}).get("final_image_sha256"),
                "shared image export differs from the original build and fresh proof")
        object_data, final_data = session.read(object_ref), session.read(final_ref)
        require(type(object_data) is bytes and type(final_data) is bytes
                and sha256(object_data).hexdigest() == object_sha
                and sha256(final_data).hexdigest() == final_sha,
                "shared image export did not return the exact original bytes")
        pending.append((label, object_ref, final_ref, object_data, final_data))
    directory.mkdir()
    retained = {}
    for label, object_ref, final_ref, object_data, final_data in pending:
        paths = {}
        for suffix, data in (("object.o", object_data), ("final.so", final_data)):
            destination = directory / (label + "-" + suffix)
            with destination.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            require(destination.read_bytes() == data, "shared image changed during retention")
            paths[suffix] = destination.name
        retained[label] = {"object_artifact": object_ref, "native_artifact": final_ref,
            "object_sha256": sha256(object_data).hexdigest(),
            "final_image_sha256": sha256(final_data).hexdigest(),
            "object_bytes": len(object_data), "final_image_bytes": len(final_data),
            "object_file": paths["object.o"], "final_image_file": paths["final.so"]}
    return {"directory": directory.name, "images": retained,
        "original_evaluated_bytes": True, "rebuilt": False,
        "serialized_receipt_authorizes_execution": False}


def validate_selfhost_scalar_execution_capture(evaluation, measured, costs, *,
        baseline, candidate, cases, query_data, execution_profile=SELFHOST_SCALAR_SHARED_EXECUTION):
    require(evaluation.get("selfhost_execution_profile") == execution_profile
            and encoded(evaluation.get("baseline_artifact")) == encoded(baseline["native_artifact"])
            and encoded(evaluation.get("candidate_artifact")) == encoded(candidate["native_artifact"])
            and all(evaluation.get(key) is True for key in
                ("report_complete", "planned_workload_complete", "termination_confirmed"))
            and evaluation.get("outcome") in {"improved", "unchanged"}
            and evaluation.get("adopted") is False,
            "selfhost evaluation changed its profile, pair or completion scope")
    require(costs.get("future_execution_count") == "3"
            and costs.get("external_costs") == {
                "model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None}
            and costs.get("full_search_cost_complete") is False
            and costs.get("net_optimization_benefit_proved") is False
            and type(costs.get("native_child_wall_ns")) is str
            and re.fullmatch(r"[1-9][0-9]*", costs["native_child_wall_ns"]),
            "selfhost evaluation lost its measured child costs or promoted unknown external costs")
    pids = set()
    for label, build in (("baseline", baseline), ("candidate", candidate)):
        run = measured.get("native_runs", {}).get(label, {}).get("normal", {})
        pid = validate_selfhost_scalar_execution_run(run,
            artifact=build["native_artifact"], cases=cases, query_data=query_data, execution_profile=execution_profile)
        require(pid not in pids, "baseline and candidate did not use distinct execution children")
        pids.add(pid)
    return pids


def selfhost_identity_expected(core):
    """Fix the consumer ABI and expected values to the reviewed discovery example."""
    params = [{"name": "value", "type": "u8"}]
    expected = {"schema": "hepta.hia.program.v8", "module": "discovery_identity",
        "functions": [{"name": "identity", "params": params, "returns": ["u8"],
            "effects": [], "entry": "entry", "blocks": [{"id": "entry", "params": params,
                "ops": [], "term": {"op": "ret", "values": ["value"]}}]}]}
    require(encoded(core) == encoded(expected),
            "native consumer requires the reviewed scalar u8 identity discovery example")
    return bytes(range(256))


def validate_selfhost_identity_execution(core, returncode, stdout, stderr):
    expected = selfhost_identity_expected(core)
    require(type(returncode) is int and returncode == 0
            and stdout == expected.hex().encode("ascii") and stderr == b"",
            "native consumer did not return every expected u8 identity result")


def selfhost_cli_main(argv):
    """Enter the public CLI only after admitting the selected source in this child."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--import-cache", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args(argv)
    prepare_source_imports([args.hepta], args.import_cache)
    sys.path.insert(0, str(args.hepta))
    from hepta.cli import hia_main
    return hia_main(["build", str(args.source), "--backend", "selfhost",
        "--selfhost-manifest", str(args.manifest), "--selfhost-manifest-sha256",
        args.manifest_sha256, "-o", str(args.output)])


def retained_selfhost_command(argv, *, directory, label, environment, timeout,
                              stdout_limit=1024 * 1024, working_directory=None):
    """Retain this single command's result; an incomplete command is never retried."""
    from hepta import clang_capture
    event = {"argv": [str(part) for part in argv], "wall_limit_seconds": timeout,
        "stdout_limit_bytes": stdout_limit, "stderr_limit_bytes": 65536,
        "capture_source_sha256": digest(clang_capture.__file__),
        "capture_implementation": "hepta.clang_capture.run_bounded",
        "capture_scope": "owned_process_group_and_direct_leader",
        "detached_descendant_containment": False,
        "status": "STARTED", "returncode": None}
    if working_directory is not None:
        event["working_directory"] = str(working_directory)
    write_json(directory / (label + ".json"), event)
    started = time.monotonic()
    stdout = stderr = b""
    try:
        remaining = timeout - (time.monotonic() - started)
        require(remaining > 0, "command exhausted its original observation budget before launch")
        result = clang_capture.run_bounded(event["argv"],
            cwd=directory if working_directory is None else working_directory, env=environment,
            timeout=remaining, stdout_limit=stdout_limit, stderr_limit=65536, stdin_limit=0)
        require(type(result.raw_stdout) is bytes and type(result.raw_stderr) is bytes,
                "bounded native capture did not retain exact stream bytes")
        stdout, stderr = result.raw_stdout, result.raw_stderr
        event.update(returncode=result.returncode, leader_reaped=True,
                     owned_process_group_cleanup_returned=True)
        require(time.monotonic() - started <= timeout,
                "command observation exceeded its original wall-time budget")
        event["status"] = "COMPLETED"
        return subprocess.CompletedProcess(event["argv"], result.returncode, stdout, stderr)
    except BaseException as exc:
        event.update(status="REJECTED", error={"type": type(exc).__name__,
            "code": getattr(exc, "code", None), "message": str(exc)})
        capture = getattr(exc, "capture", None)
        if capture is not None:
            stdout, stderr = capture.stdout, capture.stderr
            event.update(returncode=capture.returncode, stdout_total_bytes=capture.stdout_total_bytes,
                         stderr_total_bytes=capture.stderr_total_bytes)
        event["capture_error"] = getattr(exc, "capture_error", None)
        raise
    finally:
        event["wall_seconds"] = time.monotonic() - started
        for name, data in (("stdout", stdout), ("stderr", stderr)):
            path = directory / (label + "." + name)
            path.write_bytes(data)
            event[name] = {"path": path.name, "bytes": len(data), "sha256": sha256(data).hexdigest()}
        write_json(directory / (label + ".json"), event)


def execute_selfhost_identity_object(core, data, *, object_path, output, private,
                                     hepta, manifest_path, manifest_sha256, receipt, environment):
    """Consume the exact MCP object separately from the object-only emit API."""
    expected = selfhost_identity_expected(core)
    require(object_path.read_bytes() == data, "MCP object changed before its native consumer")
    directory = output / "selfhost-object-consumer"
    directory.mkdir(mode=0o700)
    source, cli_object = directory / "identity.core.json", directory / "cli.o"
    write_json(source, core)
    cli = retained_selfhost_command([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
        "--selfhost-cli", "--hepta", hepta, "--import-cache", private / "selfhost-cli-import-cache",
        "--source", source, "--output", cli_object, "--manifest", manifest_path,
        "--manifest-sha256", manifest_sha256], directory=directory, label="public-cli",
        environment=environment, timeout=45)
    require(cli.returncode == 0 and cli.stderr == b"", "public selfhost CLI failed")
    cli_receipt = json.loads(cli.stdout)
    raw = receipt["native_build"]["producer_receipt"]
    require(cli_object.read_bytes() == data and all(encoded(cli_receipt.get(key)) == encoded(raw.get(key)) for key in (
                "schema", "ok", "status", "kind", "profile", "target", "core_sha256",
                "compiler_wire_sha256", "compiler_manifest_sha256", "compiler_executable_sha256",
                "compiler_source_sha256", "compiler_cold_report_sha256", "compiler_provenance",
                "artifact_sha256", "artifact_bytes", "object_sha256", "exports", "claims")),
            "public CLI did not reproduce the MCP object with the same compiler selection")
    write_json(directory / "public-cli-receipt.json", cli_receipt)
    caller = directory / "caller.c"
    caller.write_text("#include <stdint.h>\n#include <stdio.h>\nextern uint8_t identity(uint8_t);\n"
        "int main(void) { int mismatch=0; for(unsigned x=0; x<256; ++x) {\n"
        "uint8_t value=identity((uint8_t)x); if(printf(\"%02x\", (unsigned)value)<0) return 2;\n"
        "if(value!=(uint8_t)x) mismatch=1; } return mismatch; }\n", encoding="utf-8")
    cc = shutil.which("cc", path=environment.get("PATH"))
    require(cc is not None, "the hosted native consumer requires the installed C compiler")
    cc = Path(cc).resolve()
    cc_sha256 = digest(cc)
    executable = directory / "caller"
    linked = retained_selfhost_command([cc, "-std=c11", "-Werror", caller, object_path,
        "-Wl,-z,defs,-z,noexecstack", "-o", executable], directory=directory, label="link",
        environment=environment, timeout=20, stdout_limit=65536)
    require(linked.returncode == 0, "C consumer could not link the exact MCP object")
    executable_sha256 = digest(executable)
    ran = retained_selfhost_command([executable], directory=directory, label="execute",
        environment=environment, timeout=5, stdout_limit=512)
    try:
        actual = list(bytes.fromhex(ran.stdout.decode("ascii")))
    except (UnicodeError, ValueError):
        actual = None
    observed = {"status": "OBSERVED", "scope": "reviewed_discovery_identity_all_u8_inputs", "function": "identity",
        "object_sha256": sha256(data).hexdigest(), "object_bytes": len(data),
        "cli_object_sha256": digest(cli_object), "cli_receipt": cli_receipt,
        "compiler_manifest_sha256": manifest_sha256,
        "harness_c_compiler": {"path": str(cc), "sha256": cc_sha256},
        "caller_source_sha256": digest(caller), "executable_sha256": executable_sha256,
        "harness_external_linker_used": True, "selfhost_emit_linker_used": False,
        "inputs": list(range(256)), "expected_outputs": list(expected),
        "actual_outputs": actual, "native_returncode": ran.returncode,
        "stdout_sha256": sha256(ran.stdout).hexdigest(), "stderr_sha256": sha256(ran.stderr).hexdigest(),
        "expected_cases": 256, "independent_machine_refinement_proved": False,
        "selfhost_shared_or_evaluate_api_qualified": False}
    write_json(directory / "observation.json", observed)
    validate_selfhost_identity_execution(core, ran.returncode, ran.stdout, ran.stderr)
    require(object_path.read_bytes() == cli_object.read_bytes() == data
            and digest(manifest_path) == manifest_sha256 and digest(cc) == cc_sha256
            and digest(executable) == executable_sha256,
            "native consumer inputs or linked executable changed during execution")
    observed.update(status="PASS", cases_passed=256)
    write_json(directory / "observation.json", observed)
    return observed


REVIEWED_CATALOG_CHECKER_COMMIT = "02c390876d4681ddfb90bb9dd6269bbf4e6f6419"
REVIEWED_CATALOG_CHECKER_BLOB = "148f2f4eb5407d215c474ad9dbc1c851ecd5700f"


def freeze_observed_context(session, workload, *, state_root, label, **fields):
    """Observe the unchanged server budget clock without modifying its state.

    This qualifier-only read uses the exact returned context identity. It is
    evidence, never an execution receipt or a replacement deadline.
    """
    dispatched = time.time_ns()
    result = session.freeze(workload, **fields)
    observed = time.time_ns()
    budget_ms = fields.get("budget", {}).get("max_total_wall_ms", 600000)
    require(type(budget_ms) is int and budget_ms > 0, "context budget must be explicit")
    database = (Path(state_root) / "state.sqlite3").resolve()
    connection = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        connection.execute("PRAGMA query_only=ON")
        row = connection.execute("SELECT created_ns FROM contexts WHERE id=? AND sha256=?",
            (result["context"]["id"], result["context"]["sha256"])).fetchone()
    finally:
        connection.close()
    require(row is not None, "budget observation lacks the exact created context")
    created = int(row[0])
    require(dispatched <= created <= observed,
            "context creation clock lies outside its observed request")
    return result, {"label": label, "context": result["context"], "budget_ms": budget_ms,
        "context_dispatch_unix_ns": str(dispatched), "context_created_unix_ns": str(created),
        "context_observed_unix_ns": str(observed),
        "clock_source": "read-only exact-context state.sqlite3 created_ns",
        "observer_is_execution_authority": False}


def runtime_catalog_crosscheck(runtime_source, catalog_bytes):
    """Replay the original three design controls with both exact checker sources."""
    checker_path = "deploy/mcp_tool_contract.py"
    original = subprocess.run(["git", "-C", str(runtime_source), "show",
        REVIEWED_CATALOG_CHECKER_COMMIT + ":" + checker_path],
        check=True, capture_output=True, timeout=10).stdout
    def blob(data):
        return sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()
    require(blob(original) == REVIEWED_CATALOG_CHECKER_BLOB,
            "original reviewed runtime checker differs from its frozen Git object")
    current = (runtime_source / checker_path).read_bytes()
    require(catalog_bytes == (runtime_source / "src/mcp/hia_tool_catalog.json").read_bytes(),
            "Hepta and Runtime catalog source bytes differ")
    catalog_value = json.loads(catalog_bytes)
    tools = catalog_value["tools"]
    records = {}
    for label, source, source_commit in (
            ("original_reviewed", original, REVIEWED_CATALOG_CHECKER_COMMIT),
            ("current_runtime", current, subprocess.run(
                ["git", "-C", str(runtime_source), "rev-parse", "HEAD"],
                check=True, capture_output=True, text=True, timeout=10).stdout.strip())):
        namespace = {"__name__": "hia_runtime_catalog_crosscheck_" + label}
        exec(compile(source.decode("utf-8"), source_commit + ":" + checker_path, "exec"), namespace)
        contract = namespace["ToolContract"](namespace["make_contract"](tools))
        contract.verify(copy.deepcopy(tools))
        checks = [{"case": "runtime_catalog.reviewed_checker_accepts_catalog", "passed": True}]
        missing_annotation = copy.deepcopy(tools)
        del missing_annotation[0]["annotations"]["openWorldHint"]
        try:
            namespace["catalog"](missing_annotation)
        except ValueError:
            checks.append({"case": "runtime_catalog.missing_annotation_rejected", "passed": True})
        else:
            raise RuntimeError("runtime checker accepted missing annotation")
        changed = copy.deepcopy(tools)
        changed[0]["description"] += " fixture drift"
        try:
            contract.verify(changed)
        except ValueError:
            checks.append({"case": "runtime_catalog.schema_drift_rejected", "passed": True})
        else:
            raise RuntimeError("runtime checker accepted catalog drift")
        records[label] = {"source_commit": source_commit, "source_path": checker_path,
            "source_sha256": sha256(source).hexdigest(), "git_blob": blob(source),
            "checks": checks, "status": "passed"}
    return {"schema": "hepta.runtime.hia-runtime-catalog-crosscheck.v1",
        "catalog_sha256": sha256(catalog_bytes).hexdigest(), "tool_count": len(tools),
        "status": "passed", "checkers": records,
        "scope": "Original three catalog shape/integrity controls, for the reviewed historical and current sources; actual router and native execution observations remain separate."}


def retain_selected_worker_report(transport, config, original, pins, output, journal, *,
                                  directory_name="selfhost-shared-worker-output"):
    """Retain one actual Rust-routed worker identity, without repeating its call."""
    owner_key = "hia-agent-" + sha256(encoded(
        {"tool": original["tool"], "key": original["arguments"]["request_key"]})).hexdigest()
    records = [json.loads(path.read_bytes())
               for path in (Path(config["state_dir"]) / "jobs").glob("*.json")]
    matching = [row for row in records if row.get("idempotency_key") == owner_key]
    require(len(matching) == 1, "selected request lacks one original durable owner record")
    owner = matching[0]
    require(owner["id"] in job_ids(transport, journal), "selected worker is absent from its owner inventory")
    status = generic_call(transport, "process_status", {"host": "loopback", "job_id": owner["id"]}, journal)
    require(status.get("job_id") == owner["id"] and status.get("state") == "succeeded"
            and type(status.get("exit_code")) is int and status["exit_code"] == 0
            and status.get("terminal_publication_confirmed") is True,
            "selected worker lacks its original confirmed terminal observation")
    captured = retain_failed_worker_output(transport, owner["id"], output, journal,
                                          directory_name=directory_name)
    require(captured["status"] == "COMPLETE"
            and captured["streams"]["stderr"]["retained_bytes"] == 0,
            "selected worker report must have complete stdout and empty stderr")
    worker = json.loads((output / directory_name /
                         captured["streams"]["stdout"]["path"]).read_bytes())
    profile_sha = sha256(encoded(config["hia_worker"])).hexdigest()
    request = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
        "arguments": original["arguments"], "profile_sha256": profile_sha,
        "catalog_sha256": pins["catalog_sha256"]}
    require(worker.get("schema") == "hia-agent-worker-report-v1" and worker.get("complete") is True
            and worker.get("profile_sha256") == profile_sha
            and worker.get("request_sha256") == sha256(encoded(request)).hexdigest()
            and worker.get("tool") == original["tool"] and worker.get("response") == original["response"]
            and all(worker.get(key) == value for key, value in pins.items()),
            "actual selected worker lost its complete request/profile/source binding")
    return {"owner": owner, "status": status, "capture": captured, "worker": worker}


HOSTED_ARM64_OBJECTS = (
    {"label": "macos", "profile": "hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
     "target": "arm64-apple-macos13", "format": "MACHO64", "machine": 0x0100000c},
    {"label": "android", "profile": "hepta.hia.program.android-arm64-scalar-object-hosted.v1",
     "target": "aarch64-linux-android", "format": "ELF64", "machine": 183},
)


HOSTED_ARM64_OBJECT_PROOF_PROFILE = "hepta.hia.arm64-scalar-supplied-object-semantics.v1"


HOSTED_ARM64_OBJECT_PROOF_METHOD = "arm64-scalar-supplied-object-smt-v1"


HOSTED_ARM64_OBJECT_PROOF_CHECKER = "hepta.hia_arm64_object_validation._validate"


HOSTED_ARM64_OBJECT_OBLIGATIONS = (
    ("caller_precondition_is_satisfiable", "sat"),
    ("stack_accesses_within_owned_initialized_frame", "unsat"),
    ("integer_callee_state_and_sp_preserved", "unsat"),
    ("complete_straight_line_returns_to_restored_lr", "unsat"),
    ("full_x0_equals_zero_extended_core_result", "unsat"),
)


def validate_hosted_arm64_supplied_queries(validation, query_contents):
    """Read back original supplied-object queries; never launch or replay a solver."""
    require(type(validation) is dict and validation.get("schema") == "hepta.hia.arm64-scalar-object-validation.v1"
            and validation.get("profile") == HOSTED_ARM64_OBJECT_PROOF_PROFILE
            and validation.get("ok") is True and validation.get("status") == "smt_validated_not_executed",
            "supplied ARM object validation lacks its original successful finite conclusion")
    rows = validation.get("obligations")
    require(type(rows) is list and len(rows) == 5
            and type(query_contents) is list and len(query_contents) == 5,
            "supplied ARM object proof requires all five original ordered obligations")
    total = 0
    for row, raw, (name, expected) in zip(rows, query_contents, HOSTED_ARM64_OBJECT_OBLIGATIONS):
        require(type(row) is dict and row.get("name") == name
                and row.get("expected") == row.get("result") == expected
                and type(raw) is bytes and 0 < len(raw) <= 16 * 1024 * 1024
                and type(row.get("bytes")) is int and row["bytes"] == len(raw)
                and row.get("smt2_sha256") == sha256(raw).hexdigest(),
                "retained ARM SMT text, identity or solver conclusion differs")
        if "smt2" in row:
            require(type(row["smt2"]) is str and row["smt2"].encode("utf-8") == raw,
                    "original ARM inline query differs from its separately retained text")
        total += len(raw)
    require(total <= 16 * 1024 * 1024, "retained ARM query set exceeds its original aggregate cap")
    claims = {"core_result_equivalent": True, "bounded_private_stack_only": True,
        "integer_callee_state_preserved": True, "finite_normal_return": True,
        "nonvacuous_caller_precondition": True}
    require(encoded(validation.get("claims")) == encoded(claims),
            "supplied ARM proof changed its five finite model conclusions")
    return {"queries": 5, "total_query_bytes": total, "solver_reexecuted": False}


def validate_hosted_arm64_proof_capture(emission, build, result, receipt, evidence, records,
        core_bytes, object_bytes, *, selection, pins, context, installed, installed_inventory,
        checker_sources, assumptions, solver_identity, object_binding, native_owner=None,
        native_core_owner=None, canonical_core_bytes=None, native_json_core_owner=None):
    """Bind an original owned proof and raw queries; never invoke a checker or solver."""
    fields = {"hosted_scalar_object_proof_profile": HOSTED_ARM64_OBJECT_PROOF_PROFILE,
              "target_triple": selection["target"], "object_format": selection["format"]}
    require(sum(value is not None for value in
                (native_owner, native_core_owner, native_json_core_owner)) <= 1,
            "supplied-object proof cannot select multiple owner versions")
    selected_owner = (native_json_core_owner if native_json_core_owner is not None else
                      native_core_owner if native_core_owner is not None else native_owner)
    owner_profile = (NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE if native_json_core_owner is not None
                     else NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE if native_core_owner is not None
                     else NATIVE_ARM64_OBJECT_OWNER_PROFILE)
    if selected_owner is None:
        require(all("hosted_scalar_object_owner_profile" not in container
                    for container in (emission, result, receipt)),
                "the original hosted proof path unexpectedly selected a native ARM owner")
    else:
        fields["hosted_scalar_object_owner_profile"] = owner_profile
        require(emission.get("codegen_backend") == "hia-native-arm64",
                "native-owner supplied proof lost its selected emission backend")
    subject = {"kind": "native_artifact", "backend_profile": emission["backend_profile"],
               "native_artifact": emission["native_artifact"], "build_receipt": emission["build_receipt"]}
    require(all(container.get(key) == value for container in (emission, result, receipt)
                for key, value in fields.items())
            and result.get("candidate") == receipt.get("candidate") == emission["candidate"]
            and result.get("subject") == receipt.get("subject") == subject
            and result.get("adopted") is False
            and receipt.get("schema") == "hepta.hia.agent.verification.v1"
            and receipt.get("context") == context and receipt.get("installation") == pins
            and receipt.get("candidate_core_sha256") == build["core_sha256"]
            and receipt.get("base_program") is None and receipt.get("base_core_sha256") is None
            and encoded(receipt.get("checks")) == encoded(result.get("checks"))
            and type(result.get("checks")) is list and len(result["checks"]) == 1,
            "ARM proof result lost its exact selected target, context or native subject")
    check = result["checks"][0]
    checker = check.get("checker", {})
    require(check.get("claim") == "lowering_refinement" and check.get("status") == "proved"
            and checker.get("method") == HOSTED_ARM64_OBJECT_PROOF_METHOD
            and checker.get("name") == HOSTED_ARM64_OBJECT_PROOF_CHECKER
            and checker.get("installation") == pins
            and check.get("global_safety_proved") is False and check.get("execution_authority_granted") is False
            and all(check.get("subject", {}).get(key) == value for key, value in subject.items())
            and check["subject"].get("candidate") == emission["candidate"]
            and check["subject"].get("candidate_core_sha256") == build["core_sha256"]
            and evidence.get("proof_binding") == {key: value for key, value in check.items()
                if key not in {"evidence_artifact", "assumptions_artifact"}},
            "ARM refinement did not retain its one scoped proof and checker identity")
    binding = {"candidate": emission["candidate"], "candidate_core_sha256": build["core_sha256"],
        "input_sha256": sha256(core_bytes).hexdigest(), "build_input_sha256": build["native_build"]["input_sha256"],
        "native_artifact": emission["native_artifact"], "build_receipt": emission["build_receipt"],
        "object_artifact": build["object_artifact"], "object_sha256": sha256(object_bytes).hexdigest(),
        "output_kind": "object", "foreign_buffer_exports": [], "entry_symbol": "identity",
        "target": selection["target"], "object_format": selection["format"],
        "hosted_scalar_object_profile": selection["profile"], **{
            "hosted_scalar_object_proof_profile": HOSTED_ARM64_OBJECT_PROOF_PROFILE}}
    if selected_owner is not None:
        binding.update(hosted_scalar_object_owner_profile=owner_profile,
            lowering_identity=selected_owner["lowering_identity"],
            container_identity=selected_owner["container_identity"],
            compiler_sha256=selected_owner["compiler_sha256"])
    if native_core_owner is not None:
        raw = build["native_build"]["producer_receipt"]
        require(build.get("schema") == "hepta.hia.agent.build.native-arm64-object.v2"
                and raw.get("schema") == "hepta.hia.arm64-scalar-native-lowering-object-build.v2"
                and type(canonical_core_bytes) is bytes
                and sha256(canonical_core_bytes).hexdigest() == build["core_sha256"]
                and raw.get("core_admission_identity") == native_core_owner["core_admission_identity"],
                "Core-composed proof lacks its original versioned builder and canonical input")
        validate_native_core_arm64_admission_observation(
            raw.get("core_admission_observation"), canonical_core_bytes, native_core_owner)
        binding.update(core_admission_identity=native_core_owner["core_admission_identity"],
            original_core_admission_observation=raw["core_admission_observation"])
    if native_json_core_owner is not None:
        raw = build["native_build"]["producer_receipt"]
        require(build.get("schema") == "hepta.hia.agent.build.native-arm64-object.v3"
                and raw.get("schema") == "hepta.hia.arm64-scalar-native-lowering-object-build.v3"
                and type(canonical_core_bytes) is bytes
                and sha256(canonical_core_bytes).hexdigest() == build["core_sha256"]
                and all(raw.get(role) == native_json_core_owner[role]
                        for role in JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES),
                "six-owner proof lacks its actual versioned builder, canonical input or selected identities")
        validate_native_json_core_arm64_admission_observation(
            raw.get("core_admission_observation"), canonical_core_bytes, native_json_core_owner)
        validate_native_json_core_intake_observation(
            build.get("raw_core_intake_observation"), core_bytes, canonical_core_bytes,
            emission["candidate"], native_json_core_owner, caller="agent_program")
        require(raw.get("packet_input_core_sha256") == build["core_sha256"]
                and type(raw.get("packet_input_bytes")) is int
                and raw["packet_input_bytes"] == len(canonical_core_bytes)
                and type(raw.get("packet_sha256")) is str
                and re.fullmatch("[0-9a-f]{64}", raw["packet_sha256"]) is not None
                and type(raw.get("packet_bytes")) is int and 0 < raw["packet_bytes"] <= 30432,
                "six-owner proof lost the original producer's canonical-input packet observation")
        binding.update(core_admission_identity=native_json_core_owner["core_admission_identity"],
            original_core_admission_observation=raw["core_admission_observation"],
            json_decode_identity=native_json_core_owner["json_decode_identity"],
            json_canonical_identity=native_json_core_owner["json_canonical_identity"],
            packet_identity=native_json_core_owner["packet_identity"],
            original_packet_sha256=raw["packet_sha256"], original_packet_bytes=raw["packet_bytes"],
            original_raw_core_intake_observation=build["raw_core_intake_observation"])
    require(evidence.get("method") == HOSTED_ARM64_OBJECT_PROOF_METHOD
            and evidence.get("profile") == HOSTED_ARM64_OBJECT_PROOF_PROFILE
            and evidence.get("service_profile") == "hia.agent.arm64.scalar-supplied-object.v1"
            and evidence.get("artifact_binding") == binding and evidence.get("outcome") == "proved"
            and evidence.get("deadline_met") is True and evidence.get("retention_complete") is True,
            "ARM raw proof evidence changed its supplied Core/object binding or finality")
    expected_locations = {"hepta": str(installed / "hepta/__init__.py"), **{
        "hepta." + name: str(installed / "hepta" / (name + ".py")) for name in
        ("clang_capture", "hia_arm64_object_validation", "hia_arm64_object_format", "hia_arm64_object_machine")}}
    checker_files = {name: installed_inventory["hepta/" + name] for name in checker_sources}
    checker_identity = {"files": checker_files, "sha256": sha256(encoded(checker_files)).hexdigest()}
    cli = installed / "hepta/_data/tools/check_hia_arm64_scalar_object.py"
    owner_identity = {"tool": installed_inventory["hepta/_data/tools/check_hia_arm64_scalar_object.py"],
        "process_capture": installed_inventory["hepta/clang_capture.py"],
        "validation_owner_helpers": installed_inventory["hepta/hia_arm64_object_validation.py"]}
    identity = {"checker": checker_identity, "owner": owner_identity,
        "adapter": installed_inventory["hepta/hia_arm64_object_proof.py"],
        "cli_path": str(cli), "import_locations": expected_locations}
    require(evidence.get("source_identity") == identity
            and evidence.get("checker_sha256") == checker.get("auxiliary_checker_sha256")
                == sha256(encoded(identity)).hexdigest(),
            "ARM owner/checker source was not the inspected installed package")
    owner = evidence.get("owner", {})
    require(owner.get("started") is True and owner.get("launch_state") == "completed"
            and owner.get("terminal_accepted") is True and owner.get("returncode") == 0
            and owner.get("leader_reaped") is True and owner.get("cleanup_confirmed") is True
            and owner.get("workspace_retained") is False
            and owner.get("detached_descendant_containment") is False
            and type(owner.get("internal_timeout_ms")) is int and 100 <= owner["internal_timeout_ms"] <= 15000,
            "ARM outer CLI lacks an original complete terminal and cleanup")
    workspace = Path(owner["workspace"])
    argv = [sys.executable, "-B", str(cli), "--source", str(workspace / "source.core.hepta"),
        "--object", str(workspace / "candidate.o"), "--target", selection["target"],
        "--output", str(workspace / "owner"), "--timeout-ms", str(owner["internal_timeout_ms"]),
        "--source-sha256", binding["input_sha256"], "--object-sha256", binding["object_sha256"]]
    require(owner.get("argv") == argv, "ARM outer invocation differs from its original input and installed CLI")
    attempt = json.loads(records["owner/attempt.json"])
    worker = json.loads(records["owner/worker.json"])
    stdout = json.loads(records["outer.stdout"])
    request = json.loads(records["owner/request.json"])
    require(records["outer.stderr"] == b""
            and stdout.get("receipt_sha256") == sha256(records["owner/attempt.json"]).hexdigest()
            and stdout.get("output") == str(workspace / "owner") and stdout.get("ok") is True
            and stdout.get("status") == "smt_validated_not_executed"
            and type(stdout.get("elapsed_seconds")) in (int, float)
            and 0 <= stdout["elapsed_seconds"] < owner["internal_timeout_ms"] / 1000
            and attempt.get("schema") == "hepta.hia.arm64-scalar-object-check.v1"
            and worker.get("schema") == "hepta.hia.arm64-scalar-object-worker.v1"
            and attempt.get("ok") is worker.get("ok") is True
            and attempt.get("status") == worker.get("status") == stdout["status"]
            and attempt.get("target") == selection["target"]
            and attempt.get("timeout_ms") == owner["internal_timeout_ms"]
            and attempt.get("owner_before") == attempt.get("owner_after") == owner_identity
            and attempt.get("import_locations") == worker.get("import_locations") == expected_locations,
            "ARM raw public stdout, owner, child or installed imports differ")
    require(attempt.get("finality") == {"requires_command_exit_zero": True,
                "requires_stdout_receipt_sha256_match": True, "isolated_file_is_execution_authority": False}
            and all(attempt.get(key) is False for key in ("compiler_invoked", "linker_invoked",
                "native_execution_observed", "adopted", "final_image_checked", "loaded_image_checked")),
            "ARM owned proof exceeded its supplied-object authority")
    process = attempt.get("process", {})
    require(process.get("started") is True and process.get("launch_state") == "completed"
            and process.get("returncode") == 0 and process.get("leader_reaped") is True
            and process.get("cleanup_confirmed") is True and process.get("detached_descendant_containment") is False
            and process.get("argv") == [sys.executable, "-B", str(cli), "--worker"]
            and attempt.get("worker_report") == {"bytes": len(records["owner/worker.json"]),
                "sha256": sha256(records["owner/worker.json"]).hexdigest(), "path": "worker.json"},
            "ARM inner worker lacks its complete original owned process record")
    for name in ("stdout", "stderr"):
        raw = records["owner/worker." + name]
        require(process.get(name) == {"bytes": len(raw), "sha256": sha256(raw).hexdigest(), "total_bytes": len(raw)},
                "ARM original inner process stream differs")
    require(request.get("source") == str(workspace / "source.core.hepta")
            and request.get("object") == str(workspace / "candidate.o")
            and request.get("output") == str(workspace / "owner") and request.get("target") == selection["target"]
            and request.get("timeout_ms") == owner["internal_timeout_ms"]
            and request.get("expected_sha256") == {"source": binding["input_sha256"], "object": binding["object_sha256"]},
            "ARM original child request differs from the actual supplied bytes")
    for kind, name, raw in (("source", "source.core.hepta", core_bytes), ("object", "candidate.o", object_bytes)):
        expected = {"bytes": len(raw), "sha256": sha256(raw).hexdigest(), "snapshot": name}
        require(records[name] == records["owner/" + name] == raw
                and attempt.get("inputs", {}).get(kind) == worker.get("inputs", {}).get(kind) == expected,
                "ARM owner and child did not capture the exact emitted bytes")
    require(stdout.get("inputs") == attempt.get("inputs"), "ARM public stdout lost original input identities")
    original_validation = attempt.get("validation")
    require(type(original_validation) is dict and worker.get("validation") == original_validation,
            "ARM owner and child model reports differ")
    compact = copy.deepcopy(original_validation)
    for row in compact.get("obligations", []):
        row.pop("smt2", None)
    require(encoded(compact) == encoded(evidence.get("validation")),
            "ARM compact projection changed more than the inline query text")
    validation = evidence["validation"]
    require(validation.get("target") == selection["target"] and validation.get("input_sha256") == binding["input_sha256"]
            and validation.get("object_sha256") == binding["object_sha256"]
            and validation.get("core_sha256") == build["core_sha256"]
            and validation.get("object_binding") == object_binding and validation.get("assumptions") == list(assumptions)
            and validation.get("checker_before") == validation.get("checker_after") == checker_identity
            and validation.get("solver_before") == validation.get("solver_after") == solver_identity,
            "ARM original model or solver does not bind its inspected inputs and implementation")
    solver = {"name": "Z3", "version": "4.15.4", "binding_sha256": sha256(encoded(solver_identity["binding_files"])).hexdigest(),
              "library_sha256": solver_identity["library"]["sha256"]}
    require(solver_identity.get("name") == "Z3" and solver_identity.get("version") == "4.15.4"
            and evidence.get("solver") == checker.get("solver") == solver,
            "ARM compact solver projection differs from the original pinned implementation")
    scope = {"supplied_object_only": True, **dict.fromkeys(("re_emission_used", "final_image_checked",
        "loaded_image_checked", "native_execution_observed", "adopted", "whole_isa_proved", "whole_abi_proved",
        "fp_simd_proved", "lean_kernel_proved", "loaded_python_correspondence_proved", "mcp_arm_proof_enabled"), False)}
    require(encoded(validation.get("scope")) == encoded(scope), "ARM model scope was broadened")
    queries = evidence.get("queries")
    require(type(queries) is list and len(queries) == 5, "ARM proof lost original query artifacts")
    by_name = {row["name"]: row for row in evidence["raw_artifacts"]}
    raw_queries = []
    for index, (query, row, original) in enumerate(zip(queries, validation["obligations"],
                                                     original_validation["obligations"], strict=True), 1):
        name = f"{index:02d}-{row['name']}.smt2"
        raw = records["owner/queries/" + name]
        retained = by_name["owner/queries/" + name]
        require(set(query) == {"name", "bytes", "sha256", "artifact"}
                and query["name"] == row.get("query_file") == name
                and query["artifact"] == retained["artifact"]
                and query["sha256"] == row.get("smt2_sha256") == sha256(raw).hexdigest()
                and type(query["bytes"]) is int and query["bytes"] == len(raw)
                and original.get("smt2", "").encode() == raw,
                "ARM original SMT file, compact row and public artifact are not identical")
        raw_queries.append(raw)
    query_summary = validate_hosted_arm64_supplied_queries(validation, raw_queries)
    witness = validation["obligations"][0].get("witness", {})
    require(set(witness) == {"sp", *("x" + str(i) for i in range(31))}
            and all(type(value) is int and 0 <= value < 1 << 64 for value in witness.values())
            and 576 <= witness["sp"] <= (1 << 64) - 16 and witness["sp"] % 16 == 0
            and witness["x30"] != 0 and witness["x30"] % 4 == 0,
            "ARM caller precondition lacks its complete original witness")
    return {**query_summary, "outer_cli_terminal_verified": True, "inner_worker_terminal_verified": True,
        "installed_imports_verified": True, "original_owner_receipt_sha256": stdout["receipt_sha256"],
        "input_sha256": binding["input_sha256"], "object_sha256": binding["object_sha256"],
        "generated_target_calls": 0, "global_safety_proved": False, "execution_authority_granted": False}


def validate_hosted_arm64_object_capture(build, receipt, data, *, selection, pins, producer,
                                        core_sha256, input_sha256, source_snapshot_sha256,
                                        inventory, context, verification_receipt, proof_profile=None):
    """Bind actual retained target bytes and receipts; never execute or prove an ARM image."""
    require(selection in HOSTED_ARM64_OBJECTS and type(data) is bytes and 0 < len(data) <= 65536,
            "hosted object differs from the closed target or finite byte limit")
    fields = {"hosted_scalar_object_profile": selection["profile"],
              "target_triple": selection["target"], "object_format": selection["format"]}
    require(proof_profile in {None, HOSTED_ARM64_OBJECT_PROOF_PROFILE},
            "unknown explicit ARM object proof selection")
    if proof_profile is not None:
        fields["hosted_scalar_object_proof_profile"] = proof_profile
    require(all(container.get("hosted_scalar_object_proof_profile") == proof_profile
                for container in (build, receipt, receipt.get("native_build", {}), producer))
            and (proof_profile is not None or all("hosted_scalar_object_proof_profile" not in container
                for container in (build, receipt, receipt.get("native_build", {}), producer))),
            "object emission proof selection differs or appeared in the default profile")
    require(build.get("codegen_backend") == "hia-direct"
            and all(build.get(key) is False for key in ("llvm_codegen_used",
                "external_assembler_used", "linker_used", "native_execution_observed", "adopted")),
            "hosted object emission changed its non-execution scope")
    require(producer.get("schema") == "hepta.hia.agent.hosted-scalar-object-producer.v1"
            and producer.get("kind") == "hosted-scalar-object"
            and producer.get("profile") == selection["profile"]
            and producer.get("target") == selection["target"]
            and producer.get("format") == selection["format"]
            and producer.get("verification_claims") == (["core_admission"] if proof_profile is None
                else ["core_admission", "lowering_refinement"])
            and producer.get("lowering_refinement_supported") is (proof_profile is not None)
            and all(producer.get(key) is False for key in ("encoding_check_supported",
                "behavior_equivalence_supported",
                "evaluate_supported", "adopt_supported", "rollback_supported"))
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "hosted discovery differs from its installed target and source-bound backend")
    if proof_profile is not None:
        require(producer.get("lowering_refinement_subject") == "exact retained supplied scalar object only"
                and producer.get("proof_requires_fresh_owned_cli_terminal") is True,
                "ARM proof selection lacks its exact supplied-object and fresh-owner scope")
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    artifact_sha = sha256(data).hexdigest()
    require(all(container.get(key) == value for container in (build, receipt, native)
                for key, value in fields.items())
            and receipt.get("schema") == "hepta.hia.agent.build.hosted-scalar-object.v1"
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("installation") == pins
            and receipt.get("context") == context
            and receipt.get("verification_receipts") == [verification_receipt]
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("target_profile") == build["target_profile"]
            and receipt.get("output_kind") == "object"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("machine_plan") is None and receipt.get("foreign_buffer_exports") == []
            and native.get("schema") == "hepta.hia.agent.hosted-scalar-object-build.v1"
            and native.get("kind") == "object" and native.get("machine_plan_sha256") is None
            and native.get("commands") == [] and native.get("foreign_buffer_exports") == []
            and native.get("target_execution_observed") is False
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and receipt.get("core_sha256") == native.get("core_sha256") == raw.get("core_sha256") == core_sha256
            and native.get("input_sha256") == raw.get("input_sha256") == input_sha256
            and receipt.get("object_artifact") == native.get("object_artifact")
            and receipt["object_artifact"]["sha256"] == receipt.get("object_sha256")
                == native.get("object_sha256") == native.get("artifact_sha256")
                == raw.get("artifact_sha256") == build["native_artifact"]["sha256"] == artifact_sha,
            "hosted receipt changed its context, admitted Core, selected target or actual object")
    label = selection["label"]
    require(raw.get("schema") == "hepta.hia." + label + "-arm64-scalar-object-build.v1"
            and raw.get("status") == "hosted_direct_" + label + "_arm64_scalar_object_published"
            and raw.get("profile") == selection["profile"] and raw.get("target") == selection["target"]
            and raw.get("format") == selection["format"] and raw.get("kind") == "object"
            and raw.get("source_snapshot_sha256") == source_snapshot_sha256
            and type(raw.get("artifact_bytes")) is int and raw["artifact_bytes"] == len(data)
            and raw.get("publication_receipt") == {"sha256": artifact_sha, "bytes": len(data)}
            and raw.get("exports") == ["identity"]
            and raw.get("ok") is True and raw.get("source_files_stable") is True
            and all(raw.get(key) is False for key in ("llvm_ir_used", "external_assembler_used",
                "external_linker_used", "fallback_used", "self_hosted", "backend_refinement_proved",
                "native_execution_established", "loaded_python_correspondence_proved")),
            "hosted public producer receipt changed its finite claims or byte publication")
    require(inventory.get("defined") == frozenset({"identity"}) and inventory.get("undefined") == frozenset()
            and native.get("object_inventory") == {"format": selection["format"],
                "machine": selection["machine"], "defined": ["identity"], "undefined": []},
            "actual hosted object imports or exports differ from the admitted scalar example")
    if selection["format"] == "MACHO64":
        require(len(data) >= 32 and struct.unpack_from("<I", data)[0] == 0xfeedfacf
                and struct.unpack_from("<I", data, 4)[0] == selection["machine"]
                and struct.unpack_from("<I", data, 12)[0] == 1,
                "actual bytes are not an ARM64 Mach-O relocatable object")
    else:
        require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<HH", data, 16) == (1, selection["machine"]),
                "actual bytes are not an AArch64 ELF64 relocatable object")


def validate_hosted_arm64_proof_rejection(response):
    require(response.get("status") == "rejected" and "result" not in response
            and response.get("error", {}).get("code") == "E_HIA_HOSTED_SCALAR_PROFILE"
            and response.get("error", {}).get("phase") == "verification",
            "unsupported ARM proof must be refused by its selected profile, not an unrelated failure")


def hosted_arm64_installed_inventory(installed):
    """Bind ordinary installed bytes, including package metadata, without imports."""
    entries = {}
    for path in sorted(installed.rglob("*")):
        require(not path.is_symlink(), "installed proof tree contains a symbolic link")
        if path.is_dir():
            continue
        require(path.is_file() and path.suffix not in {".pyc", ".pyo", ".pth"},
                "installed proof tree contains a cache or an import-path substitute")
        raw = path.read_bytes()
        entries[path.relative_to(installed).as_posix()] = {
            "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    require(bool(entries), "installed proof inventory is empty")
    return entries


def prepare_hosted_arm64_proof_install(hepta, output, private, environment):
    """Build a real sdist/wheel and bind its installed package to admitted source."""
    started = time.monotonic()
    deadline = started + 60
    evidence = output / "hosted-arm64-proof-install"
    evidence.mkdir(mode=0o700)
    scratch = private / "hosted-arm64-proof-install"
    scratch.mkdir(mode=0o700)
    source, installed = scratch / "source", scratch / "installed"
    source.mkdir(mode=0o700)
    names = subprocess.check_output(["git", "--no-replace-objects", "-C", str(hepta),
                                     "ls-tree", "-r", "-z", "HEAD"])
    copied = {}
    for row in names.split(b"\0"):
        if not row:
            continue
        require(time.monotonic() < deadline, "package preparation exhausted its original deadline")
        header, name = row.split(b"\t", 1)
        mode, kind, blob = header.split(b" ")
        name = name.decode("utf-8")
        require(kind == b"blob" and mode in {b"100644", b"100755"}
                and not Path(name).is_absolute() and ".." not in Path(name).parts,
                "package source must contain ordinary tracked files")
        original = hepta / name
        require(not original.is_symlink() and original.is_file(), "package source changed file type")
        raw = original.read_bytes()
        require(sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob.decode(),
                "package source differs from its admitted Git object")
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        target.chmod(0o755 if mode == b"100755" else 0o644)
        copied[name] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    write_json(evidence / "source-copy.json", copied)
    collections = ("DISCOVERY_FILES", "NATIVE_SOURCE_FILES", "SOURCE_BUILD_FILES", "COMPILER_BUILD_FILES",
        "SCALAR_LEAF_BUILD_FILES", "PUBLICATION_BUILD_FILES", "BACKEND_BUILD_FILES", "EMITTER_BUILD_FILES", "BYTE_WRAPPER_BUILD_FILES",
        "MACHINE_OBJECT_BUILD_FILES", "EXECUTION_OBSERVATION_BUILD_FILES", "CONTINUATION_BUILD_FILES",
        "OBJECT_VALIDATION_FILES")
    declarations = {}
    for node in ast.parse((source / "hepta/hia_agent_contract.py").read_text()).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in collections:
                    require(target.id not in declarations, "duplicate installed resource declaration")
                    declarations[target.id] = ast.literal_eval(node.value)
    require(set(declarations) == set(collections)
            and all(type(value) is tuple and all(type(name) is str for name in value)
                    for value in declarations.values()), "installed resource declarations changed shape")
    resources = ["docs/" + name for name in declarations["DISCOVERY_FILES"]]
    resources += [name for key in collections[1:] for name in declarations[key]]
    require(len(resources) == len(set(resources)) and all(name in copied for name in resources)
            and "tools/check_hia_arm64_scalar_object.py" in resources,
            "owned ARM CLI is absent from the explicit source resources")
    modules = {name: identity for name, identity in copied.items()
               if name.startswith("hepta/") and name.endswith(".py")}
    expected = {**modules, **{"hepta/_data/" + name: copied[name] for name in resources}}
    temporary = scratch / "tmp"
    temporary.mkdir(mode=0o700)
    env = {**environment, "TMPDIR": str(temporary)}

    def run(label, arguments):
        remaining = deadline - time.monotonic() - 3
        require(remaining > 0, "no package command cleanup reserve remains")
        completed = retained_selfhost_command([sys.executable, "-B", *map(str, arguments)],
            directory=evidence, label=label, environment=env, timeout=remaining,
            working_directory=source)
        require(completed.returncode == 0, "real ARM proof package stage failed: " + label)

    run("sdist", ["setup.py", "sdist", "--dist-dir", evidence / "sdist"])
    archives = list((evidence / "sdist").glob("*.tar.gz"))
    require(len(archives) == 1, "package did not publish exactly one source distribution")
    archive = archives[0]
    with tarfile.open(archive) as bundle:
        members = bundle.getmembers()
        require(all(member.isfile() or member.isdir() for member in members),
                "source distribution contains a nonordinary member")
        roots = {Path(member.name).parts[0] for member in members}
        require(len(roots) == 1, "source distribution has more than one package root")
        prefix = next(iter(roots)) + "/"
        for name in (*modules, *resources):
            raw = bundle.extractfile(prefix + name).read()
            require({"bytes": len(raw), "sha256": sha256(raw).hexdigest()} == copied[name],
                    "source distribution omitted or changed an installed input")
    run("wheel", ["-m", "pip", "wheel", "--no-index", "--no-deps", "--no-build-isolation",
                   "--wheel-dir", evidence / "wheels", archive])
    wheels = list((evidence / "wheels").glob("*.whl"))
    require(len(wheels) == 1, "package did not publish exactly one wheel")
    wheel = wheels[0]
    with zipfile.ZipFile(wheel) as bundle:
        require(bundle.testzip() is None, "wheel CRC differs")
        actual = {name: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                  for name in bundle.namelist() if name.startswith("hepta/") and not name.endswith("/")
                  for raw in (bundle.read(name),)}
        require(actual == expected, "wheel modules/resources differ from the complete source-owned inventory")
    run("install", ["-m", "pip", "install", "--no-index", "--no-deps", "--no-compile",
                     "--target", installed, wheel])
    inventory = hosted_arm64_installed_inventory(installed)
    require({name: value for name, value in inventory.items() if name.startswith("hepta/")} == expected,
            "actual installed package differs from its inspected wheel and selected source")
    require(time.monotonic() < deadline, "package readback exceeded its original preparation deadline")
    result = {"schema": "hepta.runtime.arm64-proof-installed-package.v1", "status": "PASS",
        "source": str(hepta), "installed_root": str(installed), "modules": len(modules),
        "resources": len(resources), "installed_before": inventory,
        "sdist": {"file": str(archive.relative_to(output)), "bytes": archive.stat().st_size, "sha256": digest(archive)},
        "wheel": {"file": str(wheel.relative_to(output)), "bytes": wheel.stat().st_size, "sha256": digest(wheel)},
        "wall_budget_seconds": 60, "elapsed_seconds": time.monotonic() - started,
        "generated_code_executed": False, "proof_solver_executed": False}
    write_json(evidence / "package.json", result)
    return installed, result


def retain_hosted_arm64_raw_proof(session, evidence, directory):
    """Read bounded raw artifacts through MCP pages, separately from compact JSON."""
    rows = evidence.get("raw_artifacts")
    require(type(rows) is list and 1 <= len(rows) <= 64, "ARM proof lacks its bounded original file inventory")
    records, total, captured = {}, 0, {}
    for row in rows:
        require(type(row) is dict and set(row) == {"name", "bytes", "sha256", "artifact"}
                and type(row["name"]) is str and row["name"] not in records
                and re.fullmatch(r"[A-Za-z0-9_./-]+", row["name"]) is not None
                and all(part not in {"", ".", ".."} for part in row["name"].split("/"))
                and type(row["bytes"]) is int and 0 <= row["bytes"] <= 36 * 1024 * 1024,
                "ARM raw evidence identity or size is invalid")
        total += row["bytes"]
        require(total <= 128 * 1024 * 1024, "ARM raw evidence exceeds its original total limit")
        reference = row["artifact"]
        require(reference.get("sha256") == row["sha256"], "ARM raw reference hash differs")
        cache_key = encoded(reference)
        if cache_key not in captured:
            result, cursor, seen = bytearray(), None, set()
            while True:
                args = {"catalog_sha256": session.catalog_sha256, "artifact": reference, "max_bytes": 65536}
                if cursor is not None:
                    args["cursor"] = cursor
                page = session.client.result("hia_read", args)
                require(page["artifact"] == reference, "ARM raw page changed its artifact identity")
                chunk = (page["content"].encode("utf-8") if page["encoding"] == "utf8"
                         else base64.b64decode(page["content"], validate=True))
                result.extend(chunk)
                require(len(result) <= row["bytes"], "ARM raw pages exceed their declared original length")
                cursor = page["next_cursor"]
                if cursor is None:
                    break
                require(len(chunk) > 0 and cursor not in seen, "ARM raw pagination did not advance")
                seen.add(cursor)
            captured[cache_key] = bytes(result)
        raw = captured[cache_key]
        require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"],
                "complete ARM raw artifact differs from its exact retained identity")
        path = directory / "raw" / row["name"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        records[row["name"]] = raw
    write_json(directory / "raw-readback.json", {"artifacts": rows, "total_bytes": total,
        "unique_artifact_reads": len(captured), "solver_reexecuted": False})
    return records


NATIVE_ARM64_OBJECT_OWNER_PROFILE = "hepta.hia.program.arm64-scalar-hia-lowering-object.v1"


NATIVE_ARM64_OWNER_COMPONENTS = (
    {"role": "lowering", "module": "tools.build_hia_arm64_scalar_lowering",
     "schema": "hepta.hia.arm64-scalar-lowering-native.v1",
     "build_schema": "hepta.hia.arm64-scalar-lowering-build.v1",
     "source": "examples/hia_bootstrap/arm64_scalar_lowering.hepta"},
    {"role": "container", "module": "tools.build_hia_arm64_object_container",
     "schema": "hepta.hia.arm64-object-container-native.v1",
     "build_schema": "hepta.hia.arm64-object-container-build.v1",
     "source": "examples/hia_bootstrap/arm64_object_container.hepta"},
)


def inspect_native_arm64_owner_components(directory, *, compiler_sha256,
                                          cold_report_sha256, cold_profile, source_manifest, source_inputs):
    """Read exact public-builder outputs; this helper never loads either image."""
    identities, inventory = {}, {}
    for component in NATIVE_ARM64_OWNER_COMPONENTS:
        role = component["role"]
        root = directory / role
        manifest_path = root / "manifest.json"
        require(not root.is_symlink() and root.is_dir()
                and not manifest_path.is_symlink() and manifest_path.is_file(),
                "native ARM owner lacks an ordinary explicit manifest")
        manifest_raw = manifest_path.read_bytes()
        require(0 < len(manifest_raw) <= 16384, "native ARM manifest exceeds its original limit")
        manifest = json.loads(manifest_raw)
        require(type(manifest) is dict and set(manifest) == {
                    "schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                and manifest["schema"] == component["schema"]
                and manifest["source_sha256"] == source_manifest[component["source"]]
                and manifest["compiler_sha256"] == compiler_sha256
                and type(manifest["image_path"]) is str
                and Path(manifest["image_path"]).name == manifest["image_path"]
                and manifest["image_path"] not in {"", ".", ".."},
                "native ARM manifest changed its source, compiler or relative image selection")
        image_path = root / manifest["image_path"]
        require(not image_path.is_symlink() and image_path.is_file()
                and image_path.resolve() == image_path,
                "native ARM owner image is not an ordinary file in its private component directory")
        image_raw = image_path.read_bytes()
        require(bool(image_raw) and digest(image_path) == manifest["image_sha256"],
                "native ARM selected image differs from its original manifest")
        build_path = root / "build.json"
        require(not build_path.is_symlink() and build_path.is_file(),
                "native ARM public builder omitted its original receipt")
        build_raw = build_path.read_bytes()
        build = json.loads(build_raw)
        require(type(build) is dict and build.get("schema") == component["build_schema"]
                and build.get("status") == "NATIVE_CANDIDATE_BUILT"
                and build.get("manifest") == manifest
                and build.get("cold_report_sha256") == cold_report_sha256
                and build.get("profile") == cold_profile
                and build.get("source_manifest") == source_manifest
                and type(build.get("native_compile_receipt")) is dict
                and build["native_compile_receipt"]
                and build.get("production_activated") is False
                and build.get("all_input_equivalence_proved") is False
                and build.get("whole_stack_rewritten_in_hia") is False,
                "native ARM component was not built by the public matching-source cold builder")
        compile_receipt = build["native_compile_receipt"]
        require(compile_receipt.get("status") == "returned"
                and type(compile_receipt.get("abi_status")) is int and compile_receipt["abi_status"] == 0
                and type(compile_receipt.get("core_u32")) is int and compile_receipt["core_u32"] == len(image_raw)
                and compile_receipt.get("source_unchanged") is True
                and compile_receipt.get("forbidden_compiler_modules_loaded") == []
                and compile_receipt.get("input_sha256") == source_inputs[role]["sha256"] == manifest["source_sha256"]
                and type(compile_receipt.get("input_bytes")) is int
                and compile_receipt["input_bytes"] == source_inputs[role]["bytes"]
                and compile_receipt.get("artifact_sha256") == compiler_sha256
                and compile_receipt.get("format") == "flat-x86-64"
                and compile_receipt.get("produced_image") == str(image_path)
                and type(compile_receipt.get("produced_bytes")) is int
                and compile_receipt["produced_bytes"] == len(image_raw)
                and compile_receipt.get("produced_sha256") == manifest["image_sha256"],
                "original native component compile receipt differs from its supplied source, compiler or actual image")
        identities[role + "_identity"] = {
            "schema": component["schema"], "host": "linux-x86_64-lp64",
            "manifest_path": str(manifest_path), "manifest_sha256": sha256(manifest_raw).hexdigest(),
            "source_sha256": manifest["source_sha256"], "image_path": str(image_path),
            "image_sha256": manifest["image_sha256"], "compiler_sha256": compiler_sha256}
        for label, path, raw in (("manifest", manifest_path, manifest_raw),
                                 ("image", image_path, image_raw), ("build", build_path, build_raw)):
            inventory[role + "/" + label] = {
                "path": str(path), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    require(identities["lowering_identity"]["compiler_sha256"]
            == identities["container_identity"]["compiler_sha256"] == compiler_sha256,
            "the two actual native ARM owners selected different compiler bytes")
    return {**identities, "compiler_sha256": compiler_sha256, "files": inventory}


def prepare_native_arm64_owner_components(hepta, output, compiler, cold_report, environment):
    """Build both explicit host components once from the admitted current cold B3."""
    started = time.monotonic()
    deadline = started + 60
    directory = output / "hosted-arm64-native-owners"
    directory.mkdir(mode=0o700)
    compiler_sha256 = digest(compiler)
    cold_bytes = cold_report.read_bytes()
    qualification = json.loads(cold_bytes)
    source_manifest = qualification["source_manifest"]
    source_inputs = {component["role"]: {"bytes": (hepta / component["source"]).stat().st_size,
        "sha256": digest(hepta / component["source"])} for component in NATIVE_ARM64_OWNER_COMPONENTS}
    require(all(source_inputs[component["role"]]["sha256"] == source_manifest[component["source"]]
                for component in NATIVE_ARM64_OWNER_COMPONENTS),
            "selected HIA component source differs from the admitted current-source cold map")
    code = (
        "import json,sys; from pathlib import Path; "
        "sys.path.insert(0,sys.argv[1]); "
        "from tools.build_hia_arm64_scalar_lowering import build as lower; "
        "from tools.build_hia_arm64_object_container import build as wrap; "
        "root,compiler,cold=map(Path,sys.argv[2:]); "
        "a=lower(root/'lowering',compiler,cold); "
        "b=wrap(root/'container',compiler,cold); "
        "print(json.dumps({'lowering_manifest':str(a),'container_manifest':str(b)},sort_keys=True))"
    )
    completed = retained_selfhost_command(
        [sys.executable, "-B", "-I", "-c", code, str(hepta), str(directory),
         str(compiler), str(cold_report)],
        directory=directory, label="matching-cold-components", environment=environment,
        timeout=deadline - time.monotonic() - 3, working_directory=hepta)
    require(type(completed.stdout) is bytes and type(completed.stderr) is bytes
            and completed.returncode == 0 and completed.stderr == b"",
            "actual native ARM component preparation failed; original request is not retried")
    published = json.loads(completed.stdout)
    require(published == {role + "_manifest": str(directory / role / "manifest.json")
                           for role in ("lowering", "container")},
            "native ARM builders returned different explicit component paths")
    require(digest(compiler) == compiler_sha256 and cold_report.read_bytes() == cold_bytes,
            "original matching-cold compiler inputs changed during component construction")
    inspected = inspect_native_arm64_owner_components(directory, compiler_sha256=compiler_sha256,
        cold_report_sha256=sha256(cold_bytes).hexdigest(),
        cold_profile=qualification["profile"], source_manifest=source_manifest, source_inputs=source_inputs)
    require(time.monotonic() < deadline, "native ARM component preparation exhausted its original 60-second cap")
    result = {"schema": "hepta.runtime.arm64-native-owner-preparation.v1", "status": "PASS",
        "owner_profile": NATIVE_ARM64_OBJECT_OWNER_PROFILE, **inspected,
        "cold_report_sha256": sha256(cold_bytes).hexdigest(), "cold_profile": qualification["profile"],
        "source_manifest": source_manifest, "source_inputs": source_inputs,
        "wall_budget_seconds": 60, "elapsed_seconds": time.monotonic() - started,
        "host_component_compilation_performed": True, "arm_target_execution_performed": False,
        "proof_solver_executed": False, "production_activated": False}
    write_json(directory / "preparation.json", result)
    return directory, result


def native_arm64_owner_operator_fields(preparation):
    """Construct operator-only selection; no model-facing argument is added."""
    return {
        "hosted_scalar_object_owner_profile": NATIVE_ARM64_OBJECT_OWNER_PROFILE,
        "hosted_scalar_object_lowering_manifest": preparation["lowering_identity"]["manifest_path"],
        "hosted_scalar_object_lowering_manifest_sha256": preparation["lowering_identity"]["manifest_sha256"],
        "hosted_scalar_object_container_manifest": preparation["container_identity"]["manifest_path"],
        "hosted_scalar_object_container_manifest_sha256": preparation["container_identity"]["manifest_sha256"],
    }


def native_arm64_owner_worker_argv(preparation):
    fields = native_arm64_owner_operator_fields(preparation)
    return [item for key, value in fields.items() for item in ("--" + key.replace("_", "-"), value)]


def validate_native_arm64_owner_object_capture(build, receipt, data, *, selection, pins, producer,
        core_sha256, input_sha256, source_snapshot_sha256, inventory, context, verification_receipt,
        preparation, text_bytes, proof_profile=None):
    """Read actual two-owner receipts and target bytes without re-emitting or executing them."""
    require(selection in HOSTED_ARM64_OBJECTS and type(data) is bytes and 0 < len(data) <= 4096
            and type(text_bytes) is bytes and 0 < len(text_bytes) <= 2464 and len(text_bytes) % 4 == 0,
            "native ARM object or parsed text exceeds the closed finite target limits")
    fields = {"hosted_scalar_object_profile": selection["profile"],
        "hosted_scalar_object_owner_profile": NATIVE_ARM64_OBJECT_OWNER_PROFILE,
        "target_triple": selection["target"], "object_format": selection["format"]}
    require(proof_profile in {None, HOSTED_ARM64_OBJECT_PROOF_PROFILE},
            "native ARM owner does not grant an implicit proof selection")
    if proof_profile is not None:
        fields["hosted_scalar_object_proof_profile"] = proof_profile
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    require(all(container.get("hosted_scalar_object_proof_profile") == proof_profile
                for container in (build, receipt, native, producer))
            and (proof_profile is not None or all("hosted_scalar_object_proof_profile" not in container
                for container in (build, receipt, native, producer))),
            "native ARM emission changed the independent proof selection or added it to Core-only delivery")
    require(build.get("codegen_backend") == "hia-native-arm64"
            and all(build.get(key) is False for key in ("llvm_codegen_used",
                "external_assembler_used", "linker_used", "native_execution_observed", "adopted")),
            "native ARM emission changed its target non-execution scope")
    require(producer.get("schema") == "hepta.hia.agent.native-arm64-object-producer.v1"
            and producer.get("kind") == "native-arm64-object"
            and producer.get("profile") == selection["profile"]
            and producer.get("target") == selection["target"]
            and producer.get("format") == selection["format"]
            and producer.get("hosted_scalar_object_owner_profile") == NATIVE_ARM64_OBJECT_OWNER_PROFILE
            and producer.get("codegen_backend") == "hia-native-arm64"
            and producer.get("source_identity_scope") == "installed-worker-source-and-two-native-owner-selections.v1"
            and producer.get("verification_claims") == (["core_admission"] if proof_profile is None
                else ["core_admission", "lowering_refinement"])
            and producer.get("lowering_refinement_supported") is (proof_profile is not None)
            and all(producer.get(key) is False for key in ("encoding_check_supported",
                "behavior_equivalence_supported", "evaluate_supported", "adopt_supported", "rollback_supported"))
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "native ARM discovery changed its selected identities, target, source binding or proof scope")
    if proof_profile is not None:
        require(producer.get("lowering_refinement_subject") == "exact retained supplied scalar object only"
                and producer.get("proof_requires_fresh_owned_cli_terminal") is True,
                "native ARM proof selection lost its original supplied-object and fresh-owner boundary")
    for key in ("lowering_identity", "container_identity", "compiler_sha256"):
        require(producer.get(key) == raw.get(key) == preparation[key],
                "native ARM public builder and selected installation name different " + key)
    artifact_sha = sha256(data).hexdigest()
    require(all(container.get(key) == value for container in (build, receipt, native)
                for key, value in fields.items())
            and receipt.get("schema") == "hepta.hia.agent.build.native-arm64-object.v1"
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("installation") == pins and receipt.get("context") == context
            and receipt.get("verification_receipts") == [verification_receipt]
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("target_profile") == build["target_profile"]
            and receipt.get("output_kind") == "object"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("machine_plan") is None and receipt.get("foreign_buffer_exports") == []
            and native.get("schema") == "hepta.hia.agent.native-arm64-object-build.v1"
            and native.get("kind") == "object" and native.get("machine_plan_sha256") is None
            and native.get("commands") == [] and native.get("foreign_buffer_exports") == []
            and native.get("target_execution_observed") is False
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and receipt.get("core_sha256") == native.get("core_sha256") == raw.get("core_sha256") == core_sha256
            and native.get("input_sha256") == raw.get("input_sha256") == input_sha256
            and receipt.get("object_artifact") == native.get("object_artifact")
            and receipt["object_artifact"]["sha256"] == receipt.get("object_sha256")
                == native.get("object_sha256") == native.get("artifact_sha256")
                == raw.get("artifact_sha256") == build["native_artifact"]["sha256"] == artifact_sha,
            "native ARM agent receipt changed its selected producer, admitted Core or actual retained object")
    require(raw.get("schema") == "hepta.hia.arm64-scalar-native-lowering-object-build.v1"
            and raw.get("status") == "native_lowered_arm64_scalar_object_published"
            and raw.get("profile") == NATIVE_ARM64_OBJECT_OWNER_PROFILE
            and raw.get("target") == selection["target"] and raw.get("format") == selection["format"]
            and raw.get("host") == "linux-x86_64-lp64" and raw.get("kind") == "object"
            and raw.get("source_snapshot_sha256") == source_snapshot_sha256
            and type(raw.get("artifact_bytes")) is int and raw["artifact_bytes"] == len(data)
            and type(raw.get("text_bytes")) is int and raw["text_bytes"] == len(text_bytes)
            and raw.get("text_sha256") == sha256(text_bytes).hexdigest()
            and raw.get("publication_receipt") == {"sha256": artifact_sha, "bytes": len(data)}
            and raw.get("exports") == ["identity"] and raw.get("ok") is True
            and raw.get("source_files_stable") is True
            and raw.get("native_owners_share_compiler_sha256") is True
            and type(raw.get("frame_bytes")) is int and 16 <= raw["frame_bytes"] <= 560
            and raw["frame_bytes"] % 16 == 0
            and all(raw.get(key) == "HIA" for key in ("instruction_encoding_owner", "object_container_owner",
                "ssa_name_resolution_owner", "stack_slot_owner", "frame_layout_owner", "instruction_traversal_owner"))
            and raw.get("core_admission_owner") == raw.get("core_packet_marshalling_owner") == "hosted-python"
            and raw.get("native_host_image_mapping") == "anonymous-immutable-RX"
            and all(raw.get(key) is False for key in ("llvm_ir_used", "external_assembler_used",
                "external_linker_used", "fallback_used", "native_host_image_sealed",
                "whole_backend_self_hosted", "arm_hosted_compiler", "backend_refinement_proved",
                "target_execution_established", "whole_native_delivery_qualified",
                "loaded_python_correspondence_proved")),
            "native ARM public receipt broadened ownership, target execution or proof claims")
    require(inventory.get("defined") == frozenset({"identity"}) and inventory.get("undefined") == frozenset()
            and native.get("object_inventory") == {"format": selection["format"],
                "machine": selection["machine"], "defined": ["identity"], "undefined": []},
            "actual native ARM object imports or exports differ from the admitted scalar example")
    if selection["format"] == "MACHO64":
        require(len(data) >= 32 and struct.unpack_from("<I", data)[0] == 0xfeedfacf
                and struct.unpack_from("<I", data, 4)[0] == selection["machine"]
                and struct.unpack_from("<I", data, 12)[0] == 1,
                "native owner bytes are not an ARM64 Mach-O relocatable object")
    else:
        require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<HH", data, 16) == (1, selection["machine"]),
                "native owner bytes are not an AArch64 ELF64 relocatable object")


NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE = "hepta.hia.program.arm64-scalar-hia-lowering-object.v2"


CORE_NATIVE_ARM64_COMPONENT = {
    "role": "core_admission", "schema": "hepta.hia.core-admission-native.v1",
    "build_schema": "hepta.hia.core-admission-build.v1",
    "source": "examples/hia_bootstrap/core_admission.hepta",
}


def inspect_native_core_arm64_owner_components(directory, *, base_directory, compiler_sha256,
                                          cold_report_sha256, cold_profile, source_manifest, source_inputs):
    """Read all three actual builder receipts; never load or execute their images."""
    base = inspect_native_arm64_owner_components(base_directory, compiler_sha256=compiler_sha256,
        cold_report_sha256=cold_report_sha256, cold_profile=cold_profile,
        source_manifest=source_manifest, source_inputs=source_inputs)
    identities = {key: value for key, value in base.items() if key != "files"}
    inventory = dict(base["files"])
    for component in (CORE_NATIVE_ARM64_COMPONENT,):
        role = component["role"]
        root = directory / role
        manifest_path = root / "manifest.json"
        require(not root.is_symlink() and root.is_dir()
                and not manifest_path.is_symlink() and manifest_path.is_file(),
                "native ARM owner lacks an ordinary explicit manifest")
        manifest_raw = manifest_path.read_bytes()
        require(0 < len(manifest_raw) <= 16384, "native ARM manifest exceeds its original limit")
        manifest = json.loads(manifest_raw)
        require(type(manifest) is dict and set(manifest) == {
                    "schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                and manifest["schema"] == component["schema"]
                and manifest["source_sha256"] == source_manifest[component["source"]]
                and manifest["compiler_sha256"] == compiler_sha256
                and type(manifest["image_path"]) is str
                and Path(manifest["image_path"]).name == manifest["image_path"]
                and manifest["image_path"] not in {"", ".", ".."},
                "native ARM manifest changed its source, compiler or relative image selection")
        image_path = root / manifest["image_path"]
        require(not image_path.is_symlink() and image_path.is_file()
                and image_path.resolve() == image_path,
                "native ARM owner image is not an ordinary file in its private component directory")
        image_raw = image_path.read_bytes()
        require(bool(image_raw) and digest(image_path) == manifest["image_sha256"],
                "native ARM selected image differs from its original manifest")
        build_path = root / "build.json"
        require(not build_path.is_symlink() and build_path.is_file(),
                "native ARM public builder omitted its original receipt")
        build_raw = build_path.read_bytes()
        build = json.loads(build_raw)
        require(type(build) is dict and build.get("schema") == component["build_schema"]
                and build.get("status") == "NATIVE_CANDIDATE_BUILT"
                and build.get("manifest") == manifest
                and build.get("cold_report_sha256") == cold_report_sha256
                and build.get("profile") == cold_profile
                and build.get("source_manifest") == source_manifest
                and type(build.get("native_compile_receipt")) is dict
                and build["native_compile_receipt"]
                and build.get("production_activated") is False
                and build.get("all_input_equivalence_proved") is False
                and build.get("whole_stack_rewritten_in_hia") is False,
                "native ARM component was not built by the public matching-source cold builder")
        compile_receipt = build["native_compile_receipt"]
        require(compile_receipt.get("status") == "returned"
                and type(compile_receipt.get("abi_status")) is int and compile_receipt["abi_status"] == 0
                and type(compile_receipt.get("core_u32")) is int and compile_receipt["core_u32"] == len(image_raw)
                and compile_receipt.get("source_unchanged") is True
                and compile_receipt.get("forbidden_compiler_modules_loaded") == []
                and compile_receipt.get("input_sha256") == source_inputs[role]["sha256"] == manifest["source_sha256"]
                and type(compile_receipt.get("input_bytes")) is int
                and compile_receipt["input_bytes"] == source_inputs[role]["bytes"]
                and compile_receipt.get("artifact_sha256") == compiler_sha256
                and compile_receipt.get("format") == "flat-x86-64"
                and compile_receipt.get("produced_image") == str(image_path)
                and type(compile_receipt.get("produced_bytes")) is int
                and compile_receipt["produced_bytes"] == len(image_raw)
                and compile_receipt.get("produced_sha256") == manifest["image_sha256"],
                "original native component compile receipt differs from its supplied source, compiler or actual image")
        identities[role + "_identity"] = {
            "schema": component["schema"], "host": "linux-x86_64-lp64",
            "manifest_path": str(manifest_path), "manifest_sha256": sha256(manifest_raw).hexdigest(),
            "source_sha256": manifest["source_sha256"], "image_path": str(image_path),
            "image_sha256": manifest["image_sha256"], "compiler_sha256": compiler_sha256}
        for label, path, raw in (("manifest", manifest_path, manifest_raw),
                                 ("image", image_path, image_raw), ("build", build_path, build_raw)):
            inventory[role + "/" + label] = {
                "path": str(path), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    require(identities["core_admission_identity"]["compiler_sha256"]
            == identities["lowering_identity"]["compiler_sha256"]
            == identities["container_identity"]["compiler_sha256"] == compiler_sha256,
            "the three actual native Core ARM owners selected different compiler bytes")
    return {**identities, "compiler_sha256": compiler_sha256, "files": inventory}


def prepare_native_core_arm64_owner_components(hepta, output, compiler, cold_report, environment, *,
                                                base_directory, base_preparation):
    """Build only the additional Core owner; retain the two original matching-cold images."""
    started = time.monotonic()
    deadline = started + 60
    directory = output / "hosted-arm64-native-core-owner"
    directory.mkdir(mode=0o700)
    compiler_sha256 = digest(compiler)
    cold_bytes = cold_report.read_bytes()
    qualification = json.loads(cold_bytes)
    source_manifest = qualification["source_manifest"]
    require(base_preparation["owner_profile"] == NATIVE_ARM64_OBJECT_OWNER_PROFILE
            and base_preparation["compiler_sha256"] == compiler_sha256
            and base_preparation["cold_report_sha256"] == sha256(cold_bytes).hexdigest()
            and base_preparation["cold_profile"] == qualification["profile"]
            and base_preparation["source_manifest"] == source_manifest,
            "Core composition must extend the exact current cold and original two-owner preparation")
    base_before = inspect_native_arm64_owner_components(base_directory,
        compiler_sha256=compiler_sha256, cold_report_sha256=sha256(cold_bytes).hexdigest(),
        cold_profile=qualification["profile"], source_manifest=source_manifest,
        source_inputs=base_preparation["source_inputs"])
    require(all(base_before[key] == base_preparation[key] for key in base_before),
            "the original two-owner components changed before Core composition")
    source_inputs = copy.deepcopy(base_preparation["source_inputs"])
    source = hepta / CORE_NATIVE_ARM64_COMPONENT["source"]
    source_inputs["core_admission"] = {"bytes": source.stat().st_size, "sha256": digest(source)}
    require(source_inputs["core_admission"]["sha256"]
            == source_manifest[CORE_NATIVE_ARM64_COMPONENT["source"]],
            "Core admission source differs from the exact current-source cold map")
    code = (
        "import json,sys; from pathlib import Path; "
        "sys.path.insert(0,sys.argv[1]); "
        "from tools.build_hia_core_admission import build; "
        "root,compiler,cold=map(Path,sys.argv[2:]); "
        "path=build(root/'core_admission',compiler,cold); "
        "print(json.dumps({'core_admission_manifest':str(path)},sort_keys=True))"
    )
    completed = retained_selfhost_command(
        [sys.executable, "-B", "-I", "-c", code, str(hepta), str(directory),
         str(compiler), str(cold_report)],
        directory=directory, label="matching-cold-core-admission", environment=environment,
        timeout=deadline - time.monotonic() - 3, working_directory=hepta)
    require(type(completed.stdout) is bytes and type(completed.stderr) is bytes
            and completed.returncode == 0 and completed.stderr == b"",
            "actual Core component preparation failed; the original request is not retried")
    require(json.loads(completed.stdout)
            == {"core_admission_manifest": str(directory / "core_admission/manifest.json")},
            "the Core builder returned a different explicit component path")
    require(digest(compiler) == compiler_sha256 and cold_report.read_bytes() == cold_bytes,
            "the original matching-cold compiler inputs changed during Core construction")
    inspected = inspect_native_core_arm64_owner_components(directory, base_directory=base_directory,
        compiler_sha256=compiler_sha256, cold_report_sha256=sha256(cold_bytes).hexdigest(),
        cold_profile=qualification["profile"], source_manifest=source_manifest, source_inputs=source_inputs)
    require(all(inspected[key] == base_before[key] for key in
                ("lowering_identity", "container_identity", "compiler_sha256"))
            and all(inspected["files"][key] == value for key, value in base_before["files"].items()),
            "adding the Core component changed an original lowerer/container input")
    require(time.monotonic() < deadline, "Core component preparation exhausted its declared 60-second cap")
    result = {"schema": "hepta.runtime.arm64-native-owner-preparation.v2", "status": "PASS",
        "owner_profile": NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE, **inspected,
        "base_directory": str(base_directory),
        "cold_report_sha256": sha256(cold_bytes).hexdigest(), "cold_profile": qualification["profile"],
        "source_manifest": source_manifest, "source_inputs": source_inputs,
        "wall_budget_seconds": 60, "elapsed_seconds": time.monotonic() - started,
        "additional_host_component_compilation_performed": True,
        "original_lowering_and_container_rebuilt": False,
        "arm_target_execution_performed": False, "proof_solver_executed": False,
        "production_activated": False}
    write_json(directory / "preparation.json", result)
    return directory, result


def native_core_arm64_owner_operator_fields(preparation):
    fields = native_arm64_owner_operator_fields(preparation)
    fields.update(
        hosted_scalar_object_owner_profile=NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
        hosted_scalar_object_core_admission_manifest=preparation["core_admission_identity"]["manifest_path"],
        hosted_scalar_object_core_admission_manifest_sha256=preparation["core_admission_identity"]["manifest_sha256"])
    return fields


def native_core_arm64_owner_worker_argv(preparation):
    return [item for key, value in native_core_arm64_owner_operator_fields(preparation).items()
            for item in ("--" + key.replace("_", "-"), value)]


def validate_native_core_arm64_admission_observation(observation, canonical_core_bytes, preparation):
    """Consume an original entry observation; this function never invokes a Core owner."""
    fields = {"schema", "observation_scope", "invocation", "canonical_core_sha256",
        "canonical_bytes", "native_entry_completed", "return_status", "owner_binding"}
    owners = {key: preparation[key] for key in (
        "core_admission_identity", "lowering_identity", "container_identity", "compiler_sha256")}
    require(type(observation) is dict and set(observation) == fields
            and observation["schema"] == "hepta.hia.core-admission-observation.v1"
            and type(observation["observation_scope"]) is str
            and re.fullmatch("[0-9a-f]{32}", observation["observation_scope"]) is not None
            and type(observation["invocation"]) is int and 1 <= observation["invocation"] < 1 << 64
            and type(canonical_core_bytes) is bytes
            and observation["canonical_core_sha256"] == sha256(canonical_core_bytes).hexdigest()
            and type(observation["canonical_bytes"]) is int
            and observation["canonical_bytes"] == len(canonical_core_bytes)
            and observation["native_entry_completed"] is True
            and type(observation["return_status"]) is int and observation["return_status"] == 0
            and observation["owner_binding"] == owners
            and all(owners[role]["compiler_sha256"] == owners["compiler_sha256"]
                    for role in ("core_admission_identity", "lowering_identity", "container_identity")),
            "native Core admission does not bind a completed original entry, exact canonical bytes and all three owners")
    return {"observation_scope": observation["observation_scope"], "invocation": observation["invocation"],
        "canonical_core_sha256": observation["canonical_core_sha256"],
        "canonical_bytes": observation["canonical_bytes"], "capture_invoked_owner": False}


def validate_native_core_arm64_admission_capture(result, receipt, evidence, *, selection, pins,
        context, candidate, validation_profile, core_sha256, input_sha256, canonical_core_bytes,
        preparation, proof_profile=None):
    """Verify Core-only evidence separately from object production or supplied-byte proof."""
    require(proof_profile in {None, HOSTED_ARM64_OBJECT_PROOF_PROFILE},
            "Core admission received an unknown independent proof selection")
    marker = {"hosted_scalar_object_owner_profile": NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
        "target_triple": selection["target"], "object_format": selection["format"]}
    if proof_profile is not None:
        marker["hosted_scalar_object_proof_profile"] = proof_profile
    require(all(value.get(key) == expected for value in (result, receipt) for key, expected in marker.items())
            and (proof_profile is not None or all("hosted_scalar_object_proof_profile" not in value
                                                  for value in (result, receipt)))
            and result.get("candidate") == receipt.get("candidate") == candidate
            and result.get("subject") == receipt.get("subject") == {"kind": "core"}
            and result.get("adopted") is False
            and receipt.get("schema") == "hepta.hia.agent.verification.v1"
            and receipt.get("context") == context and receipt.get("installation") == pins
            and receipt.get("candidate_core_sha256") == core_sha256 == sha256(canonical_core_bytes).hexdigest()
            and receipt.get("base_program") is None and receipt.get("base_core_sha256") is None
            and receipt.get("validation_profile") == validation_profile
            and type(result.get("checks")) is list and len(result["checks"]) == 1
            and encoded(receipt.get("checks")) == encoded(result["checks"]),
            "Core composition evidence lost its exact version, target, subject or request binding")
    check = result["checks"][0]
    require(check.get("claim") == "core_admission" and check.get("status") == "proved"
            and check.get("property", {}).get("id") == "core_admission"
            and check.get("profile") == check.get("validator") == validation_profile
            and check.get("checker", {}).get("method") == "core_admission"
            and check["checker"].get("installation") == pins
            and check.get("subject", {}).get("kind") == "core"
            and check["subject"].get("candidate") == candidate
            and check["subject"].get("candidate_core_sha256") == core_sha256
            and check["subject"].get("context") == context
            and check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False
            and evidence.get("checker") == "hepta.hia_program.verify_program"
            and evidence.get("core_sha256") == core_sha256 and evidence.get("input_sha256") == input_sha256
            and evidence.get("canonical_bytes") == str(len(canonical_core_bytes))
            and evidence.get("core_admission_owner") == "HIA"
            and evidence.get("proof_binding") == {key: value for key, value in check.items()
                    if key not in {"evidence_artifact", "assumptions_artifact"}},
            "Core admission evidence broadened its scope or lost its current native observation")
    return validate_native_core_arm64_admission_observation(
        evidence.get("core_admission_observation"), canonical_core_bytes, preparation)


def validate_native_core_arm64_owner_object_capture(build, receipt, data, *, selection, pins, producer,
        core_sha256, input_sha256, source_snapshot_sha256, inventory, context, verification_receipt,
        preparation, text_bytes, canonical_core_bytes, proof_profile=None):
    """Read actual three-owner receipts and target bytes without re-emitting or executing them."""
    require(selection in HOSTED_ARM64_OBJECTS and type(data) is bytes and 0 < len(data) <= 4096
            and type(text_bytes) is bytes and 0 < len(text_bytes) <= 2464 and len(text_bytes) % 4 == 0,
            "native ARM object or parsed text exceeds the closed finite target limits")
    fields = {"hosted_scalar_object_profile": selection["profile"],
        "hosted_scalar_object_owner_profile": NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
        "target_triple": selection["target"], "object_format": selection["format"]}
    require(proof_profile in {None, HOSTED_ARM64_OBJECT_PROOF_PROFILE},
            "native ARM owner does not grant an implicit proof selection")
    if proof_profile is not None:
        fields["hosted_scalar_object_proof_profile"] = proof_profile
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    require(all(container.get("hosted_scalar_object_proof_profile") == proof_profile
                for container in (build, receipt, native, producer))
            and (proof_profile is not None or all("hosted_scalar_object_proof_profile" not in container
                for container in (build, receipt, native, producer))),
            "native ARM emission changed the independent proof selection or added it to Core-only delivery")
    require(build.get("codegen_backend") == "hia-native-arm64"
            and all(build.get(key) is False for key in ("llvm_codegen_used",
                "external_assembler_used", "linker_used", "native_execution_observed", "adopted")),
            "native ARM emission changed its target non-execution scope")
    require(producer.get("schema") == "hepta.hia.agent.native-arm64-object-producer.v2"
            and producer.get("kind") == "native-arm64-object"
            and producer.get("profile") == selection["profile"]
            and producer.get("target") == selection["target"]
            and producer.get("format") == selection["format"]
            and producer.get("hosted_scalar_object_owner_profile") == NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
            and producer.get("codegen_backend") == "hia-native-arm64"
            and producer.get("source_identity_scope") == "installed-worker-source-and-three-native-owner-selections.v2"
            and producer.get("verification_claims") == (["core_admission"] if proof_profile is None
                else ["core_admission", "lowering_refinement"])
            and producer.get("lowering_refinement_supported") is (proof_profile is not None)
            and all(producer.get(key) is False for key in ("encoding_check_supported",
                "behavior_equivalence_supported", "evaluate_supported", "adopt_supported", "rollback_supported"))
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "native ARM discovery changed its selected identities, target, source binding or proof scope")
    if proof_profile is not None:
        require(producer.get("lowering_refinement_subject") == "exact retained supplied scalar object only"
                and producer.get("proof_requires_fresh_owned_cli_terminal") is True,
                "native ARM proof selection lost its original supplied-object and fresh-owner boundary")
    for key in ("core_admission_identity", "lowering_identity", "container_identity", "compiler_sha256"):
        require(producer.get(key) == raw.get(key) == preparation[key],
                "native ARM public builder and selected installation name different " + key)
    require(type(canonical_core_bytes) is bytes
            and sha256(canonical_core_bytes).hexdigest() == core_sha256,
            "Core admission canonical bytes differ from the emitted program identity")
    validate_native_core_arm64_admission_observation(
        raw.get("core_admission_observation"), canonical_core_bytes, preparation)
    artifact_sha = sha256(data).hexdigest()
    require(all(container.get(key) == value for container in (build, receipt, native)
                for key, value in fields.items())
            and receipt.get("schema") == "hepta.hia.agent.build.native-arm64-object.v2"
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("installation") == pins and receipt.get("context") == context
            and receipt.get("verification_receipts") == [verification_receipt]
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("target_profile") == build["target_profile"]
            and receipt.get("output_kind") == "object"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("machine_plan") is None and receipt.get("foreign_buffer_exports") == []
            and native.get("schema") == "hepta.hia.agent.native-arm64-object-build.v2"
            and native.get("kind") == "object" and native.get("machine_plan_sha256") is None
            and native.get("commands") == [] and native.get("foreign_buffer_exports") == []
            and native.get("target_execution_observed") is False
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and receipt.get("core_sha256") == native.get("core_sha256") == raw.get("core_sha256") == core_sha256
            and native.get("input_sha256") == raw.get("input_sha256") == input_sha256
            and receipt.get("object_artifact") == native.get("object_artifact")
            and receipt["object_artifact"]["sha256"] == receipt.get("object_sha256")
                == native.get("object_sha256") == native.get("artifact_sha256")
                == raw.get("artifact_sha256") == build["native_artifact"]["sha256"] == artifact_sha,
            "native ARM agent receipt changed its selected producer, admitted Core or actual retained object")
    require(raw.get("schema") == "hepta.hia.arm64-scalar-native-lowering-object-build.v2"
            and raw.get("status") == "native_core_lowered_arm64_scalar_object_published"
            and raw.get("profile") == NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
            and raw.get("target") == selection["target"] and raw.get("format") == selection["format"]
            and raw.get("host") == "linux-x86_64-lp64" and raw.get("kind") == "object"
            and raw.get("source_snapshot_sha256") == source_snapshot_sha256
            and type(raw.get("artifact_bytes")) is int and raw["artifact_bytes"] == len(data)
            and type(raw.get("text_bytes")) is int and raw["text_bytes"] == len(text_bytes)
            and raw.get("text_sha256") == sha256(text_bytes).hexdigest()
            and raw.get("publication_receipt") == {"sha256": artifact_sha, "bytes": len(data)}
            and raw.get("exports") == ["identity"] and raw.get("ok") is True
            and raw.get("source_files_stable") is True
            and raw.get("native_owners_share_compiler_sha256") is True
            and type(raw.get("frame_bytes")) is int and 16 <= raw["frame_bytes"] <= 560
            and raw["frame_bytes"] % 16 == 0
            and all(raw.get(key) == "HIA" for key in ("instruction_encoding_owner", "object_container_owner",
                "ssa_name_resolution_owner", "stack_slot_owner", "frame_layout_owner", "instruction_traversal_owner"))
            and raw.get("core_admission_owner") == "HIA"
            and raw.get("core_packet_marshalling_owner") == "hosted-python"
            and all(raw.get(key) == "hosted-python" for key in (
                "core_json_decoding_owner", "core_detached_snapshot_owner", "core_target_domain_owner"))
            and raw.get("core_admission_selection") == "explicit-pinned-worker-composition"
            and type(raw.get("native_owner_count")) is int and raw["native_owner_count"] == 3
            and raw.get("selection_implies_admission_execution") is False
            and raw.get("core_admission_is_machine_refinement") is False
            and raw.get("native_host_image_mapping") == "anonymous-immutable-RX"
            and all(raw.get(key) is False for key in ("llvm_ir_used", "external_assembler_used",
                "external_linker_used", "fallback_used", "native_host_image_sealed",
                "whole_backend_self_hosted", "arm_hosted_compiler", "backend_refinement_proved",
                "target_execution_established", "whole_native_delivery_qualified",
                "loaded_python_correspondence_proved")),
            "native ARM public receipt broadened ownership, target execution or proof claims")
    require(inventory.get("defined") == frozenset({"identity"}) and inventory.get("undefined") == frozenset()
            and native.get("object_inventory") == {"format": selection["format"],
                "machine": selection["machine"], "defined": ["identity"], "undefined": []},
            "actual native ARM object imports or exports differ from the admitted scalar example")
    if selection["format"] == "MACHO64":
        require(len(data) >= 32 and struct.unpack_from("<I", data)[0] == 0xfeedfacf
                and struct.unpack_from("<I", data, 4)[0] == selection["machine"]
                and struct.unpack_from("<I", data, 12)[0] == 1,
                "native owner bytes are not an ARM64 Mach-O relocatable object")
    else:
        require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<HH", data, 16) == (1, selection["machine"]),
                "native owner bytes are not an AArch64 ELF64 relocatable object")


NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE = "hepta.hia.program.arm64-scalar-hia-lowering-object.v3"


JSON_CORE_NATIVE_ARM64_COMPONENTS = (
    {"role": "json_decode", "module": "tools.build_hia_json_decode",
     "schema": "hepta.hia.json-decode-native.v1", "build_schema": "hepta.hia.json-decode-build.v1",
     "source": "examples/hia_bootstrap/json_decode.hepta"},
    {"role": "json_canonical", "module": "tools.build_hia_json_canonical",
     "schema": "hepta.hia.json-canonical-native.v1", "build_schema": "hepta.hia.json-canonical-build.v1",
     "source": "examples/hia_bootstrap/json_canonical.hepta"},
    {"role": "packet", "module": "tools.build_hia_arm64_scalar_packet",
     "schema": "hepta.hia.arm64-scalar-packet-native.v1",
     "build_schema": "hepta.hia.arm64-scalar-packet-build.v1",
     "source": "examples/hia_bootstrap/arm64_scalar_packet.hepta"},
)


JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES = (
    "core_admission_identity", "lowering_identity", "container_identity",
    "json_decode_identity", "json_canonical_identity", "packet_identity",
)


def inspect_native_json_core_arm64_owner_components(directory, *, core_directory, base_directory, compiler_sha256,
                                          cold_report_sha256, cold_profile, source_manifest, source_inputs):
    """Read all six exact public-builder receipts; never map, invoke or rebuild an image."""
    base = inspect_native_core_arm64_owner_components(core_directory, base_directory=base_directory,
        compiler_sha256=compiler_sha256,
        cold_report_sha256=cold_report_sha256, cold_profile=cold_profile,
        source_manifest=source_manifest, source_inputs=source_inputs)
    identities = {key: value for key, value in base.items() if key != "files"}
    inventory = dict(base["files"])
    for component in JSON_CORE_NATIVE_ARM64_COMPONENTS:
        role = component["role"]
        root = directory / role
        manifest_path = root / "manifest.json"
        require(not root.is_symlink() and root.is_dir()
                and not manifest_path.is_symlink() and manifest_path.is_file(),
                "native ARM owner lacks an ordinary explicit manifest")
        manifest_raw = manifest_path.read_bytes()
        require(0 < len(manifest_raw) <= 16384, "native ARM manifest exceeds its original limit")
        manifest = json.loads(manifest_raw)
        require(type(manifest) is dict and set(manifest) == {
                    "schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                and manifest["schema"] == component["schema"]
                and manifest["source_sha256"] == source_manifest[component["source"]]
                and manifest["compiler_sha256"] == compiler_sha256
                and type(manifest["image_path"]) is str
                and Path(manifest["image_path"]).name == manifest["image_path"]
                and manifest["image_path"] not in {"", ".", ".."},
                "native ARM manifest changed its source, compiler or relative image selection")
        image_path = root / manifest["image_path"]
        require(not image_path.is_symlink() and image_path.is_file()
                and image_path.resolve() == image_path,
                "native ARM owner image is not an ordinary file in its private component directory")
        image_raw = image_path.read_bytes()
        require(bool(image_raw) and digest(image_path) == manifest["image_sha256"],
                "native ARM selected image differs from its original manifest")
        build_path = root / "build.json"
        require(not build_path.is_symlink() and build_path.is_file(),
                "native ARM public builder omitted its original receipt")
        build_raw = build_path.read_bytes()
        build = json.loads(build_raw)
        require(type(build) is dict and build.get("schema") == component["build_schema"]
                and build.get("status") == "NATIVE_CANDIDATE_BUILT"
                and build.get("manifest") == manifest
                and build.get("cold_report_sha256") == cold_report_sha256
                and build.get("profile") == cold_profile
                and build.get("source_manifest") == source_manifest
                and type(build.get("native_compile_receipt")) is dict
                and build["native_compile_receipt"]
                and build.get("production_activated") is False
                and build.get("all_input_equivalence_proved") is False
                and build.get("whole_stack_rewritten_in_hia") is False,
                "native ARM component was not built by the public matching-source cold builder")
        compile_receipt = build["native_compile_receipt"]
        require(compile_receipt.get("status") == "returned"
                and type(compile_receipt.get("abi_status")) is int and compile_receipt["abi_status"] == 0
                and type(compile_receipt.get("core_u32")) is int and compile_receipt["core_u32"] == len(image_raw)
                and compile_receipt.get("source_unchanged") is True
                and compile_receipt.get("forbidden_compiler_modules_loaded") == []
                and compile_receipt.get("input_sha256") == source_inputs[role]["sha256"] == manifest["source_sha256"]
                and type(compile_receipt.get("input_bytes")) is int
                and compile_receipt["input_bytes"] == source_inputs[role]["bytes"]
                and compile_receipt.get("artifact_sha256") == compiler_sha256
                and compile_receipt.get("format") == "flat-x86-64"
                and compile_receipt.get("produced_image") == str(image_path)
                and type(compile_receipt.get("produced_bytes")) is int
                and compile_receipt["produced_bytes"] == len(image_raw)
                and compile_receipt.get("produced_sha256") == manifest["image_sha256"],
                "original native component compile receipt differs from its supplied source, compiler or actual image")
        identities[role + "_identity"] = {
            "schema": component["schema"], "host": "linux-x86_64-lp64",
            "manifest_path": str(manifest_path), "manifest_sha256": sha256(manifest_raw).hexdigest(),
            "source_sha256": manifest["source_sha256"], "image_path": str(image_path),
            "image_sha256": manifest["image_sha256"], "compiler_sha256": compiler_sha256}
        for label, path, raw in (("manifest", manifest_path, manifest_raw),
                                 ("image", image_path, image_raw), ("build", build_path, build_raw)):
            inventory[role + "/" + label] = {
                "path": str(path), "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    require(set(identities) == {*JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES, "compiler_sha256"}
            and all(identities[role]["compiler_sha256"] == compiler_sha256
                    for role in JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES),
            "the six actual native Core/packet/ARM owners selected different compiler bytes")
    return {**identities, "compiler_sha256": compiler_sha256, "files": inventory}


def prepare_native_json_core_arm64_owner_components(hepta, output, compiler, cold_report, environment, *,
                                                     core_directory, base_directory, core_preparation):
    """Build three additional host components once; keep the earlier three original images.

    This new setup has its own declared 60-second boundary, including capture
    cleanup. It does not enlarge any older setup, compiler, worker or proof cap.
    """
    started = time.monotonic()
    deadline = started + 60
    directory = output / "hosted-arm64-native-json-core-owners"
    directory.mkdir(mode=0o700)
    compiler_sha256 = digest(compiler)
    cold_bytes = cold_report.read_bytes()
    qualification = json.loads(cold_bytes)
    source_manifest = qualification["source_manifest"]
    require(core_preparation["owner_profile"] == NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
            and core_preparation["compiler_sha256"] == compiler_sha256
            and core_preparation["cold_report_sha256"] == sha256(cold_bytes).hexdigest()
            and core_preparation["cold_profile"] == qualification["profile"]
            and core_preparation["source_manifest"] == source_manifest,
            "six-owner preparation must extend the current cold and original three components")
    core_before = inspect_native_core_arm64_owner_components(core_directory, base_directory=base_directory,
        compiler_sha256=compiler_sha256, cold_report_sha256=sha256(cold_bytes).hexdigest(),
        cold_profile=qualification["profile"], source_manifest=source_manifest,
        source_inputs=core_preparation["source_inputs"])
    require(all(core_before[key] == core_preparation[key] for key in core_before),
            "the three original components changed before six-owner setup")
    source_inputs = copy.deepcopy(core_preparation["source_inputs"])
    for component in JSON_CORE_NATIVE_ARM64_COMPONENTS:
        source = hepta / component["source"]
        source_inputs[component["role"]] = {"bytes": source.stat().st_size, "sha256": digest(source)}
        require(source_inputs[component["role"]]["sha256"] == source_manifest[component["source"]],
                "additional component source differs from the current matching-cold closure")
    code = (
        "import json,sys; from pathlib import Path; "
        "sys.path.insert(0,sys.argv[1]); "
        "from tools.build_hia_json_decode import build as decode; "
        "from tools.build_hia_json_canonical import build as canonical; "
        "from tools.build_hia_arm64_scalar_packet import build as packet; "
        "root,compiler,cold=map(Path,sys.argv[2:]); "
        "a=decode(root/'json_decode',compiler,cold); "
        "b=canonical(root/'json_canonical',compiler,cold); "
        "c=packet(root/'packet',compiler,cold); "
        "print(json.dumps({'json_decode_manifest':str(a),'json_canonical_manifest':str(b),"
        "'packet_manifest':str(c)},sort_keys=True))"
    )
    completed = retained_selfhost_command(
        [sys.executable, "-B", "-I", "-c", code, str(hepta), str(directory),
         str(compiler), str(cold_report)],
        directory=directory, label="matching-cold-json-packet-components", environment=environment,
        timeout=deadline - time.monotonic() - 3, working_directory=hepta)
    require(type(completed.stdout) is bytes and type(completed.stderr) is bytes
            and completed.returncode == 0 and completed.stderr == b"",
            "original six-owner component setup did not complete; it is not retried")
    require(json.loads(completed.stdout) == {component["role"] + "_manifest":
                str(directory / component["role"] / "manifest.json")
                for component in JSON_CORE_NATIVE_ARM64_COMPONENTS},
            "additional public builders returned a different explicit selection")
    require(digest(compiler) == compiler_sha256 and cold_report.read_bytes() == cold_bytes,
            "the current compiler or complete cold input changed during additional setup")
    inspected = inspect_native_json_core_arm64_owner_components(
        directory, core_directory=core_directory, base_directory=base_directory,
        compiler_sha256=compiler_sha256, cold_report_sha256=sha256(cold_bytes).hexdigest(),
        cold_profile=qualification["profile"], source_manifest=source_manifest, source_inputs=source_inputs)
    require(all(inspected[key] == core_before[key] for key in
                ("core_admission_identity", "lowering_identity", "container_identity", "compiler_sha256"))
            and all(inspected["files"][key] == value for key, value in core_before["files"].items())
            and time.monotonic() < deadline,
            "additional setup changed an earlier image or exhausted its declared 60-second cap")
    result = {"schema": "hepta.runtime.arm64-native-owner-preparation.v3", "status": "PASS",
        "owner_profile": NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE, **inspected,
        "core_directory": str(core_directory), "base_directory": str(base_directory),
        "cold_report_sha256": sha256(cold_bytes).hexdigest(), "cold_profile": qualification["profile"],
        "source_manifest": source_manifest, "source_inputs": source_inputs,
        "wall_budget_seconds": 60, "elapsed_seconds": time.monotonic() - started,
        "additional_host_components_built": ["json_decode", "json_canonical", "packet"],
        "original_core_lowering_container_rebuilt": False,
        "arm_target_execution_performed": False, "proof_solver_executed": False,
        "production_activated": False}
    write_json(directory / "preparation.json", result)
    return directory, result


def native_json_core_arm64_owner_operator_fields(preparation):
    fields = native_core_arm64_owner_operator_fields(preparation)
    fields["hosted_scalar_object_owner_profile"] = NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
    for role in ("json_decode", "json_canonical", "packet"):
        identity = preparation[role + "_identity"]
        fields["hosted_scalar_object_" + role + "_manifest"] = identity["manifest_path"]
        fields["hosted_scalar_object_" + role + "_manifest_sha256"] = identity["manifest_sha256"]
    require(len(fields) == 13, "six-owner configuration lost its closed administrator inventory")
    return fields


def native_json_core_arm64_owner_worker_argv(preparation):
    return [item for key, value in native_json_core_arm64_owner_operator_fields(preparation).items()
            for item in ("--" + key.replace("_", "-"), value)]


def validate_native_json_core_arm64_admission_observation(observation, canonical_core_bytes, preparation):
    """Consume an original entry observation; this function never invokes a Core owner."""
    fields = {"schema", "observation_scope", "invocation", "canonical_core_sha256",
        "canonical_bytes", "native_entry_completed", "return_status", "owner_binding"}
    owners = {key: preparation[key] for key in (*JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES, "compiler_sha256")}
    require(type(observation) is dict and set(observation) == fields
            and observation["schema"] == "hepta.hia.core-admission-observation.v1"
            and type(observation["observation_scope"]) is str
            and re.fullmatch("[0-9a-f]{32}", observation["observation_scope"]) is not None
            and type(observation["invocation"]) is int and 1 <= observation["invocation"] < 1 << 64
            and type(canonical_core_bytes) is bytes
            and observation["canonical_core_sha256"] == sha256(canonical_core_bytes).hexdigest()
            and type(observation["canonical_bytes"]) is int
            and observation["canonical_bytes"] == len(canonical_core_bytes)
            and observation["native_entry_completed"] is True
            and type(observation["return_status"]) is int and observation["return_status"] == 0
            and observation["owner_binding"] == owners
            and all(owners[role]["compiler_sha256"] == owners["compiler_sha256"]
                    for role in JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES),
            "native Core admission does not bind a completed original entry, exact canonical bytes and all six owners")
    return {"observation_scope": observation["observation_scope"], "invocation": observation["invocation"],
        "canonical_core_sha256": observation["canonical_core_sha256"],
        "canonical_bytes": observation["canonical_bytes"], "capture_invoked_owner": False}


def validate_native_json_core_intake_observation(observation, raw_bytes, canonical_core_bytes,
                                                artifact_reference, preparation, *, caller):
    """Read an issued raw-intake observation; no parser, owner or solver is invoked."""
    fields = {"schema", "owner_profile", "observation_scope", "invocation", "caller_kind",
        "original_artifact_reference", "raw_input_sha256", "raw_input_bytes",
        "canonical_core_sha256", "canonical_bytes", "stages", "completed_owner_calls_by_role",
        "core_admission_observation", "owner_binding"}
    owners = {key: preparation[key] for key in (*JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES, "compiler_sha256")}
    require(type(observation) is dict and set(observation) == fields
            and observation["schema"] == "hepta.hia.core-json-intake-observation.v1"
            and observation["owner_profile"] == NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
            and caller in {"agent_program", "agent_candidate_import"}
            and observation["caller_kind"] == caller
            and type(raw_bytes) is bytes and 0 < len(raw_bytes) <= 8388608
            and type(canonical_core_bytes) is bytes and 0 < len(canonical_core_bytes) <= 8388608
            and type(artifact_reference) is dict and set(artifact_reference) == {"id", "sha256", "uri"}
            and artifact_reference["sha256"] == sha256(raw_bytes).hexdigest()
            and observation["original_artifact_reference"] == artifact_reference
            and observation["raw_input_sha256"] == sha256(raw_bytes).hexdigest()
            and type(observation["raw_input_bytes"]) is int and observation["raw_input_bytes"] == len(raw_bytes)
            and observation["canonical_core_sha256"] == sha256(canonical_core_bytes).hexdigest()
            and type(observation["canonical_bytes"]) is int
            and observation["canonical_bytes"] == len(canonical_core_bytes)
            and type(observation["observation_scope"]) is str
            and re.fullmatch("[0-9a-f]{32}", observation["observation_scope"]) is not None
            and type(observation["invocation"]) is int and 1 <= observation["invocation"] < 1 << 64
            and observation["owner_binding"] == owners,
            "raw Core intake lost its original artifact bytes, caller, canonical output or six-owner selection")
    counts = {"json_decode_identity": 3, "json_canonical_identity": 1, "core_admission_identity": 1,
              "packet_identity": 0, "lowering_identity": 0, "container_identity": 0}
    require(type(observation["completed_owner_calls_by_role"]) is dict
            and observation["completed_owner_calls_by_role"] == counts
            and all(type(value) is int for value in observation["completed_owner_calls_by_role"].values()),
            "raw intake did not record its exact decode/canonical/Core completions and zero byte owners")
    stages = observation["stages"]
    require(type(stages) is list and len(stages) == 5,
            "raw intake omitted an original stage or supplied an extra completion")
    names = ("edit_decode", "core_submitted_decode", "core_canonicalize",
             "core_detached_decode", "primitive_core_admission")
    roles = ("json_decode_identity", "json_decode_identity", "json_canonical_identity",
             "json_decode_identity", "core_admission_identity")
    for index, (row, name, role) in enumerate(zip(stages, names, roles, strict=True)):
        actual = raw_bytes if index < 3 else canonical_core_bytes
        expected = {"stage": name, "owner_role": role, "input_sha256": sha256(actual).hexdigest(),
            "input_bytes": len(actual), "max_nodes": 262144 if index < 4 else None,
            "max_depth": (128 if index == 0 else 64) if index < 4 else None,
            "api_completed": True,
            "output_sha256": sha256(canonical_core_bytes).hexdigest() if index == 2 else None,
            "output_bytes": len(canonical_core_bytes) if index == 2 else None}
        require(type(row) is dict and row == expected and row.get("api_completed") is True
                and type(row["input_bytes"]) is int
                and (index >= 4 or type(row["max_nodes"]) is type(row["max_depth"]) is int)
                and (index != 2 or type(row["output_bytes"]) is int),
                "raw intake changed its original byte chain, 128/64 depth limits or native completion order")
    core = validate_native_json_core_arm64_admission_observation(
        observation["core_admission_observation"], canonical_core_bytes, preparation)
    require(core["observation_scope"] == observation["observation_scope"],
            "raw intake embedded a Core entry from another composition scope")
    return {"caller_kind": caller, "observation_scope": observation["observation_scope"],
        "invocation": observation["invocation"], "raw_input_sha256": sha256(raw_bytes).hexdigest(),
        "canonical_core_sha256": sha256(canonical_core_bytes).hexdigest(),
        "completed_owner_calls_by_role": copy.deepcopy(counts), "stages": 5,
        "capture_invoked_owner": False, "parser_refinement_proved": False}


def validate_native_json_core_import_capture(original_call, diagnostics, raw_bytes, canonical_core_bytes,
                                             preparation, *, candidate, context):
    """Bind the real candidate-import response and its original raw artifact."""
    arguments = original_call.get("arguments", {})
    response = original_call.get("response", {})
    change = arguments.get("change", {})
    result = response.get("result", {})
    require(original_call.get("tool") == "hia_candidate" and response.get("status") == "completed"
            and arguments.get("context") == context
            and change.get("kind") == "import" and change.get("format") == "core-json"
            and result.get("candidate") == candidate and result.get("base_program") is None
            and result.get("core_admitted") is True
            and type(candidate) is dict and candidate.get("sha256") == sha256(canonical_core_bytes).hexdigest()
            and diagnostics.get("schema") == "hepta.hia.agent.candidate-diagnostics.v1"
            and diagnostics.get("whole_program_checked") is True
            and diagnostics.get("core_sha256") == sha256(canonical_core_bytes).hexdigest()
            and diagnostics.get("input_sha256") == sha256(raw_bytes).hexdigest(),
            "actual raw candidate import lost its original request, issued candidate or diagnostics")
    return validate_native_json_core_intake_observation(
        diagnostics.get("raw_core_intake_observation"), raw_bytes, canonical_core_bytes,
        change.get("source"), preparation, caller="agent_candidate_import")


def validate_native_json_core_arm64_admission_capture(result, receipt, evidence, *, selection, pins,
        context, candidate, validation_profile, core_sha256, input_sha256, canonical_core_bytes,
        preparation, raw_core_bytes, proof_profile=None):
    """Verify Core-only evidence separately from object production or supplied-byte proof."""
    require(proof_profile in {None, HOSTED_ARM64_OBJECT_PROOF_PROFILE},
            "Core admission received an unknown independent proof selection")
    marker = {"hosted_scalar_object_owner_profile": NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE,
        "target_triple": selection["target"], "object_format": selection["format"]}
    if proof_profile is not None:
        marker["hosted_scalar_object_proof_profile"] = proof_profile
    require(all(value.get(key) == expected for value in (result, receipt) for key, expected in marker.items())
            and (proof_profile is not None or all("hosted_scalar_object_proof_profile" not in value
                                                  for value in (result, receipt)))
            and result.get("candidate") == receipt.get("candidate") == candidate
            and result.get("subject") == receipt.get("subject") == {"kind": "core"}
            and result.get("adopted") is False
            and receipt.get("schema") == "hepta.hia.agent.verification.v1"
            and receipt.get("context") == context and receipt.get("installation") == pins
            and receipt.get("candidate_core_sha256") == core_sha256 == sha256(canonical_core_bytes).hexdigest()
            and receipt.get("base_program") is None and receipt.get("base_core_sha256") is None
            and receipt.get("validation_profile") == validation_profile
            and type(result.get("checks")) is list and len(result["checks"]) == 1
            and encoded(receipt.get("checks")) == encoded(result["checks"]),
            "Core composition evidence lost its exact version, target, subject or request binding")
    check = result["checks"][0]
    require(check.get("claim") == "core_admission" and check.get("status") == "proved"
            and check.get("property", {}).get("id") == "core_admission"
            and check.get("profile") == check.get("validator") == validation_profile
            and check.get("checker", {}).get("method") == "core_admission"
            and check["checker"].get("installation") == pins
            and check.get("subject", {}).get("kind") == "core"
            and check["subject"].get("candidate") == candidate
            and check["subject"].get("candidate_core_sha256") == core_sha256
            and check["subject"].get("context") == context
            and check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False
            and evidence.get("checker") == "hepta.hia_program.verify_program"
            and evidence.get("core_sha256") == core_sha256 and evidence.get("input_sha256") == input_sha256
            and evidence.get("canonical_bytes") == str(len(canonical_core_bytes))
            and evidence.get("core_admission_owner") == "HIA"
            and evidence.get("proof_binding") == {key: value for key, value in check.items()
                    if key not in {"evidence_artifact", "assumptions_artifact"}},
            "Core admission evidence broadened its scope or lost its current native observation")
    admitted = validate_native_json_core_arm64_admission_observation(
        evidence.get("core_admission_observation"), canonical_core_bytes, preparation)
    intake = validate_native_json_core_intake_observation(
        evidence.get("raw_core_intake_observation"), raw_core_bytes, canonical_core_bytes,
        candidate, preparation, caller="agent_program")
    return {**admitted, "raw_intake": intake,
        "whole_request_native_entry_count_claimed": False}


def validate_native_json_core_arm64_owner_object_capture(build, receipt, data, *, selection, pins, producer,
        core_sha256, input_sha256, source_snapshot_sha256, inventory, context, verification_receipt,
        preparation, text_bytes, canonical_core_bytes, raw_core_bytes, proof_profile=None):
    """Read actual six-owner receipts and target bytes without re-emitting or executing them."""
    require(selection in HOSTED_ARM64_OBJECTS and type(data) is bytes and 0 < len(data) <= 4096
            and type(text_bytes) is bytes and 0 < len(text_bytes) <= 2464 and len(text_bytes) % 4 == 0,
            "native ARM object or parsed text exceeds the closed finite target limits")
    fields = {"hosted_scalar_object_profile": selection["profile"],
        "hosted_scalar_object_owner_profile": NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE,
        "target_triple": selection["target"], "object_format": selection["format"]}
    require(proof_profile in {None, HOSTED_ARM64_OBJECT_PROOF_PROFILE},
            "native ARM owner does not grant an implicit proof selection")
    if proof_profile is not None:
        fields["hosted_scalar_object_proof_profile"] = proof_profile
    native = receipt.get("native_build", {})
    raw = native.get("producer_receipt", {})
    require(all(container.get("hosted_scalar_object_proof_profile") == proof_profile
                for container in (build, receipt, native, producer))
            and (proof_profile is not None or all("hosted_scalar_object_proof_profile" not in container
                for container in (build, receipt, native, producer))),
            "native ARM emission changed the independent proof selection or added it to Core-only delivery")
    require(build.get("codegen_backend") == "hia-native-arm64"
            and all(build.get(key) is False for key in ("llvm_codegen_used",
                "external_assembler_used", "linker_used", "native_execution_observed", "adopted")),
            "native ARM emission changed its target non-execution scope")
    require(producer.get("schema") == "hepta.hia.agent.native-arm64-object-producer.v3"
            and producer.get("kind") == "native-arm64-object"
            and producer.get("profile") == selection["profile"]
            and producer.get("target") == selection["target"]
            and producer.get("format") == selection["format"]
            and producer.get("hosted_scalar_object_owner_profile") == NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
            and producer.get("codegen_backend") == "hia-native-arm64"
            and producer.get("source_identity_scope") == "installed-worker-source-and-six-native-owner-selections.v3"
            and producer.get("verification_claims") == (["core_admission"] if proof_profile is None
                else ["core_admission", "lowering_refinement"])
            and producer.get("lowering_refinement_supported") is (proof_profile is not None)
            and all(producer.get(key) is False for key in ("encoding_check_supported",
                "behavior_equivalence_supported", "evaluate_supported", "adopt_supported", "rollback_supported"))
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "native ARM discovery changed its selected identities, target, source binding or proof scope")
    if proof_profile is not None:
        require(producer.get("lowering_refinement_subject") == "exact retained supplied scalar object only"
                and producer.get("proof_requires_fresh_owned_cli_terminal") is True,
                "native ARM proof selection lost its original supplied-object and fresh-owner boundary")
    for key in (*JSON_CORE_NATIVE_ARM64_IDENTITY_ROLES, "compiler_sha256"):
        require(producer.get(key) == raw.get(key) == preparation[key],
                "native ARM public builder and selected installation name different " + key)
    require(type(canonical_core_bytes) is bytes
            and sha256(canonical_core_bytes).hexdigest() == core_sha256,
            "Core admission canonical bytes differ from the emitted program identity")
    validate_native_json_core_arm64_admission_observation(
        raw.get("core_admission_observation"), canonical_core_bytes, preparation)
    artifact_sha = sha256(data).hexdigest()
    require(all(container.get(key) == value for container in (build, receipt, native)
                for key, value in fields.items())
            and receipt.get("schema") == "hepta.hia.agent.build.native-arm64-object.v3"
            and receipt.get("producer") == native.get("producer") == producer
            and receipt.get("installation") == pins and receipt.get("context") == context
            and receipt.get("verification_receipts") == [verification_receipt]
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("candidate") == build["candidate"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("target_profile") == build["target_profile"]
            and receipt.get("output_kind") == "object"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("machine_plan") is None and receipt.get("foreign_buffer_exports") == []
            and native.get("schema") == "hepta.hia.agent.native-arm64-object-build.v3"
            and native.get("kind") == "object" and native.get("machine_plan_sha256") is None
            and native.get("commands") == [] and native.get("foreign_buffer_exports") == []
            and native.get("target_execution_observed") is False
            and native.get("implementation_sha256") == pins["backend_sha256"]
            and receipt.get("core_sha256") == native.get("core_sha256") == raw.get("core_sha256") == core_sha256
            and native.get("input_sha256") == raw.get("input_sha256") == input_sha256
            and receipt.get("object_artifact") == native.get("object_artifact")
            and receipt["object_artifact"]["sha256"] == receipt.get("object_sha256")
                == native.get("object_sha256") == native.get("artifact_sha256")
                == raw.get("artifact_sha256") == build["native_artifact"]["sha256"] == artifact_sha,
            "native ARM agent receipt changed its selected producer, admitted Core or actual retained object")
    require(raw.get("schema") == "hepta.hia.arm64-scalar-native-lowering-object-build.v3"
            and raw.get("status") == "native_core_json_selected_arm64_scalar_object_published"
            and raw.get("profile") == NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
            and raw.get("target") == selection["target"] and raw.get("format") == selection["format"]
            and raw.get("host") == "linux-x86_64-lp64" and raw.get("kind") == "object"
            and raw.get("source_snapshot_sha256") == source_snapshot_sha256
            and type(raw.get("artifact_bytes")) is int and raw["artifact_bytes"] == len(data)
            and type(raw.get("text_bytes")) is int and raw["text_bytes"] == len(text_bytes)
            and raw.get("text_sha256") == sha256(text_bytes).hexdigest()
            and raw.get("publication_receipt") == {"sha256": artifact_sha, "bytes": len(data)}
            and raw.get("exports") == ["identity"] and raw.get("ok") is True
            and raw.get("source_files_stable") is True
            and raw.get("native_owners_share_compiler_sha256") is True
            and type(raw.get("frame_bytes")) is int and 16 <= raw["frame_bytes"] <= 560
            and raw["frame_bytes"] % 16 == 0
            and all(raw.get(key) == "HIA" for key in ("instruction_encoding_owner", "object_container_owner",
                "ssa_name_resolution_owner", "stack_slot_owner", "frame_layout_owner", "instruction_traversal_owner"))
            and raw.get("core_admission_owner") == "HIA"
            and raw.get("core_packet_marshalling_owner") == "HIA"
            and raw.get("scalar_packet_owner") == "HIA-original-fields-from-admitted-canonical-Core"
            and raw.get("host_ffi_buffer_marshalling") is True
            and raw.get("core_json_decoding_owner") == "HIA-only-in-raw-artifact-scope"
            and raw.get("core_canonicalization_owner") == "HIA-only-in-raw-artifact-scope"
            and raw.get("core_detached_snapshot_owner") == "HIA-decode-with-host-value-materialization-in-raw-scope"
            and raw.get("core_target_domain_owner") == "hosted-python"
            and raw.get("public_dict_snapshot_owner") == "hosted-python"
            and raw.get("raw_core_intake_selection") == "explicit-service-artifact-scope"
            and raw.get("public_object_api_implies_raw_intake") is False
            and raw.get("owner_selection_implies_execution_or_proof") is False
            and raw.get("core_admission_selection") == "explicit-pinned-worker-composition"
            and type(raw.get("native_owner_count")) is int and raw["native_owner_count"] == 6
            and raw.get("selection_implies_admission_execution") is False
            and raw.get("core_admission_is_machine_refinement") is False
            and raw.get("native_host_image_mapping") == "anonymous-immutable-RX"
            and all(raw.get(key) is False for key in ("llvm_ir_used", "external_assembler_used",
                "external_linker_used", "fallback_used", "native_host_image_sealed",
                "whole_backend_self_hosted", "arm_hosted_compiler", "backend_refinement_proved",
                "target_execution_established", "whole_native_delivery_qualified",
                "loaded_python_correspondence_proved")),
            "native ARM public receipt broadened ownership, target execution or proof claims")
    require(inventory.get("defined") == frozenset({"identity"}) and inventory.get("undefined") == frozenset()
            and native.get("object_inventory") == {"format": selection["format"],
                "machine": selection["machine"], "defined": ["identity"], "undefined": []},
            "actual native ARM object imports or exports differ from the admitted scalar example")
    if selection["format"] == "MACHO64":
        require(len(data) >= 32 and struct.unpack_from("<I", data)[0] == 0xfeedfacf
                and struct.unpack_from("<I", data, 4)[0] == selection["machine"]
                and struct.unpack_from("<I", data, 12)[0] == 1,
                "native owner bytes are not an ARM64 Mach-O relocatable object")
    else:
        require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
                and struct.unpack_from("<HH", data, 16) == (1, selection["machine"]),
                "native owner bytes are not an AArch64 ELF64 relocatable object")


    intake = validate_native_json_core_intake_observation(
        receipt.get("raw_core_intake_observation"), raw_core_bytes, canonical_core_bytes,
        build["candidate"], preparation, caller="agent_program")
    require(raw.get("packet_input_core_sha256") == core_sha256
            and type(raw.get("packet_input_bytes")) is int
            and raw["packet_input_bytes"] == len(canonical_core_bytes)
            and type(raw.get("packet_sha256")) is str
            and re.fullmatch("[0-9a-f]{64}", raw["packet_sha256"]) is not None
            and type(raw.get("packet_bytes")) is int and 0 < raw["packet_bytes"] <= 30432,
            "original packet observation lost its admitted canonical input or bounded output identity")
    # Packet bytes are not a separately retained artifact in this API. The
    # complete issued build receipt preserves the original producer's digest.
    # Do not regenerate a packet to turn that history into independent proof.
    return {"raw_intake": intake, "packet_input_core_sha256": raw["packet_input_core_sha256"],
        "original_packet_sha256": raw["packet_sha256"], "original_packet_bytes": raw["packet_bytes"],
        "packet_digest_source": "original producer observation in the issued complete build receipt",
        "packet_bytes_independently_recovered": False, "packet_refinement_proved": False,
        "capture_reemitted_object": False, "capture_invoked_owner": False}



TYPED_WORKSPACE_LEGACY_TOOLS = (
    "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
    "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback",
)
TYPED_WORKSPACE_SLOT_TOOLS = (*TYPED_WORKSPACE_LEGACY_TOOLS, "hia_slot_status")


def validate_typed_workspace_tool_catalog(raw, expected_sha256):
    """Keep the actual catalogue pin and the two reviewed ordered tool domains."""
    require(type(raw) is bytes and sha256(raw).hexdigest() == expected_sha256,
            "Typed discovery changed its installed tool catalog digest")
    value = json.loads(raw)
    require(type(value) is dict and type(value.get("tools")) is list,
            "Typed discovery requires its complete installed tool catalog")
    tools = value["tools"]
    require(all(type(tool) is dict and type(tool.get("name")) is str for tool in tools),
            "Typed discovery contains an invalid tool catalog row")
    names = tuple(tool["name"] for tool in tools)
    require(names in (TYPED_WORKSPACE_LEGACY_TOOLS, TYPED_WORKSPACE_SLOT_TOOLS),
            "Typed discovery leaves the reviewed eleven or slot tool catalog")
    return names


TYPED_WORKSPACE_PROFILE = "hepta.hia.agent.typed-scalar-workspace-elf.v1"
TYPED_WORKSPACE_FIELDS = (
    "typed_scalar_workspace_profile",
    "typed_scalar_workspace_graph_manifest", "typed_scalar_workspace_graph_manifest_sha256",
    "typed_scalar_workspace_object_manifest", "typed_scalar_workspace_object_manifest_sha256",
    "typed_scalar_workspace_linker_manifest", "typed_scalar_workspace_linker_manifest_sha256",
)
TYPED_WORKSPACE_ROLES = ("graph", "object", "linker")
TYPED_WORKSPACE_IMAGE_SCHEMAS = (
    "hepta.hia.core-module-graph-native.v1",
    "hepta.hia.scalar-module-object-native.v1",
    "hepta.hia.elf-linker-native.v1",
)


def typed_workspace_selection(args):
    """Seven explicit operator values; absence leaves every original scenario unchanged."""
    values = {field: getattr(args, field, None) for field in TYPED_WORKSPACE_FIELDS}
    if all(value is None for value in values.values()):
        return None
    require(all(type(value) is str and value for value in values.values()),
            "Typed workspace qualification requires all seven operator fields")
    require(values["typed_scalar_workspace_profile"] == TYPED_WORKSPACE_PROFILE,
            "Typed workspace qualification requires its exact three-owner profile")
    for role in TYPED_WORKSPACE_ROLES:
        path = values["typed_scalar_workspace_" + role + "_manifest"]
        pin = values["typed_scalar_workspace_" + role + "_manifest_sha256"]
        require(not any(ord(char) < 32 or ord(char) == 127 for char in path)
                and Path(path).is_absolute() and ".." not in Path(path).parts
                and Path(path).as_posix() == path,
                "Typed manifest must be explicit canonical absolute path text")
        require(re.fullmatch(r"[0-9a-f]{64}", pin) is not None,
                "Typed manifest requires its exact lowercase SHA256")
    return values


def typed_workspace_manifest_snapshot(selection):
    """Read the three supplied manifests, without entering a native image or inventing pins."""
    snapshots = {}
    for role, schema in zip(TYPED_WORKSPACE_ROLES, TYPED_WORKSPACE_IMAGE_SCHEMAS):
        path = Path(selection["typed_scalar_workspace_" + role + "_manifest"])
        pin = selection["typed_scalar_workspace_" + role + "_manifest_sha256"]
        require(path.resolve(strict=True) == path, "Typed manifest path traverses a symbolic link")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 16384,
                    "Typed manifest is not a bounded ordinary file")
            raw = bytearray()
            while len(raw) <= before.st_size:
                part = os.read(fd, before.st_size + 1 - len(raw))
                if not part:
                    break
                raw.extend(part)
            after = os.fstat(fd)
            identity = lambda value: tuple(getattr(value, name) for name in (
                "st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                "st_size", "st_mtime_ns", "st_ctime_ns"))
            require(identity(before) == identity(after) and len(raw) == before.st_size
                    and sha256(raw).hexdigest() == pin,
                    "Typed manifest changed or differs from its supplied pin")
            value = json.loads(bytes(raw).decode("utf-8"))
            require(type(value) is dict and set(value) == {
                        "schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                    and value["schema"] == schema and type(value["image_path"]) is str
                    and bool(value["image_path"])
                    and all(type(value[key]) is str and re.fullmatch(r"[0-9a-f]{64}", value[key])
                            for key in ("source_sha256", "image_sha256", "compiler_sha256")),
                    "Typed manifest changed its fixed graph/object/linker schema")
            snapshots[role] = {"path": str(path), "bytes": len(raw), "sha256": pin,
                "stat": [str(part) for part in identity(before)],
                "raw_utf8": bytes(raw).decode("utf-8"), "manifest": value}
        finally:
            os.close(fd)
    return snapshots


def validate_typed_workspace_discovery(backend, *, selection, snapshots, pins, compiler_sha256):
    """Bind public discovery to the actual selected installation and all three supplied images."""
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in pins.values()),
            "Typed installation must contain exactly its actual worker/backend/catalog digests")
    require(backend.get("profile") == TYPED_WORKSPACE_PROFILE
            and backend.get("candidate_import_format") == "core-workspace-json.v1"
            and backend.get("workspace_schema") == "hepta.hia.core-workspace.v1"
            and backend.get("workload_schema") == "hepta.hia.agent.compile-only-workload.v1"
            and backend.get("target") == "x86_64-unknown-linux-gnu"
            and backend.get("object_format") == "elf"
            and backend.get("output_kinds") == ["executable"]
            and backend.get("codegen_kinds") == ["canonical"]
            and backend.get("runtime_imports") == []
            and all(backend.get(field) is False for field in (
                "foreign_buffer_exports", "machine_plans", "external_assembler_used",
                "evaluate_supported", "adopt_supported", "rollback_supported",
                "slot_invocation_supported", "selection_implies_native_entry",
                "whole_worker_self_hosted", "whole_native_delivery_qualified",
                "universal_backend_refinement_proved")),
            "Typed discovery changed its three-owner compile-only scope")
    producer = backend.get("producer")
    require(type(producer) is dict
            and producer.get("schema") == "hepta.hia.agent.typed-scalar-workspace-producer.v1"
            and producer.get("profile") == selection["typed_scalar_workspace_profile"]
            and producer.get("kind") == "typed-scalar-workspace-elf"
            and producer.get("codegen_backend") == "hia-native-typed-modules"
            and producer.get("source_scope") == "installed-worker-and-three-typed-module-owners.v1"
            and producer.get("module_object_profile") == "hia.scalar-module-slots.v1-linux-x86_64"
            and producer.get("compiler_sha256") == backend.get("compiler_sha256") == compiler_sha256
            and producer.get("verification_claims") == ["core_admission"]
            and all(producer.get(field) is False for field in (
                "encoding_check_supported", "behavior_equivalence_supported",
                "lowering_refinement_supported", "evaluate_supported", "adopt_supported",
                "rollback_supported", "slot_invocation_supported", "generated_program_executed",
                "whole_worker_native", "selection_implies_native_entry", "selection_is_correctness_proof"))
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "Typed discovery differs from its installed producer identity")
    images = producer.get("native_images")
    require(type(images) is list and len(images) == 3 and images == backend.get("native_images"),
            "Typed discovery must retain exactly graph, object and linker")
    for role, schema, image in zip(TYPED_WORKSPACE_ROLES, TYPED_WORKSPACE_IMAGE_SCHEMAS, images):
        manifest = snapshots[role]["manifest"]
        require(type(image) is dict and image.get("role") == role and image.get("schema") == schema
                and image.get("host") == "linux-x86_64-lp64"
                and image.get("manifest_path") == selection["typed_scalar_workspace_" + role + "_manifest"]
                and image.get("manifest_sha256") == selection["typed_scalar_workspace_" + role + "_manifest_sha256"]
                and image.get("source_sha256") == manifest["source_sha256"]
                and image.get("image_sha256") == manifest["image_sha256"]
                and image.get("image_path") == os.path.normpath(os.path.join(
                    str(Path(snapshots[role]["path"]).parent), manifest["image_path"]))
                and image.get("compiler_sha256") == manifest["compiler_sha256"] == compiler_sha256,
                "Typed discovery changed a supplied owner, source, image or cold compiler")
    return {"schema": "hepta.hia.typed-scalar-installed-source.v1",
        "source_scope": "installed-worker-and-three-typed-module-owners.v1",
        "producer_profile": TYPED_WORKSPACE_PROFILE,
        "module_object_profile": "hia.scalar-module-slots.v1-linux-x86_64",
        "target_triple": "x86_64-unknown-linux-gnu", "object_format": "elf",
        "installation": pins, "native_images": images, "compiler_sha256": compiler_sha256}


def validate_typed_workspace_capture(build, receipt, inventory, files, *, pins, binding,
                                     context, candidate, workspace, workspace_bytes,
                                     canonical, verification, entry, modules, graph, workspace_binding):
    """Validate retained data only. No ELF loading, invocation or proof is performed."""
    require(type(modules) is list and len(modules) == 2,
            "this Typed MCP scenario uses the issued two-module scalar example")
    expected_names = {"workspace.json", "linked-core.json", "build.json", "linked.elf"}
    for index in range(len(modules)):
        expected_names.update("module-" + str(index) + suffix for suffix in (".hepta", ".packet.bin", ".o"))
    require(type(inventory) is dict
            and inventory.get("schema") == "hepta.hia.agent.typed-workspace-build-files.v1"
            and inventory.get("installation") == pins
            and type(inventory.get("files")) is dict
            and set(inventory["files"]) == set(files) == expected_names,
            "Typed build omitted or changed its complete original file inventory")
    for name, raw in files.items():
        row = inventory["files"][name]
        require(type(raw) is bytes and type(row) is dict
                and row.get("byte_length") == str(len(raw))
                and row.get("sha256") == row.get("artifact", {}).get("sha256") == sha256(raw).hexdigest(),
                "Typed retained raw file differs from its original digest or length")
    require(files["workspace.json"] == workspace_bytes
            and files["linked-core.json"] == canonical
            and sha256(workspace_bytes).hexdigest() == workspace["sha256"]
            and sha256(canonical).hexdigest() == candidate["sha256"]
            and files["linked.elf"].startswith(b"\x7fELF"),
            "Typed original workspace, canonical Core or unexecuted ELF differs")
    require(build.get("candidate") == candidate
            and build.get("codegen_backend") == "hia-native-typed-modules"
            and build.get("typed_scalar_workspace_profile") == TYPED_WORKSPACE_PROFILE
            and build.get("target_triple") == "x86_64-unknown-linux-gnu"
            and build.get("object_format") == "elf" and build.get("linker_used") is True
            and build.get("native_artifact", {}).get("sha256") == sha256(files["linked.elf"]).hexdigest()
            and all(build.get(field) is False for field in (
                "llvm_codegen_used", "external_assembler_used", "native_execution_observed", "adopted")),
            "Typed emission changed its selected unexecuted ELF scope")
    actual_build = json.loads(files["build.json"])
    require(receipt.get("schema") == "hepta.hia.agent.build.typed-workspace-elf.v1"
            and receipt.get("installation") == pins and receipt.get("context") == context
            and receipt.get("candidate") == candidate and receipt.get("workspace") == workspace
            and receipt.get("entry") == entry and receipt.get("core_sha256") == candidate["sha256"]
            and receipt.get("workspace_binding") == workspace_binding
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("output_kind") == "executable"
            and receipt.get("typed_scalar_workspace_profile") == TYPED_WORKSPACE_PROFILE
            and receipt.get("target_triple") == "x86_64-unknown-linux-gnu"
            and receipt.get("object_format") == "elf"
            and receipt.get("codegen_backend") == "hia-native-typed-modules"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("verification_receipts") == [verification]
            and receipt.get("producer_receipt") == actual_build
            and receipt.get("producer_receipt_artifact") == inventory["files"]["build.json"]["artifact"]
            and receipt.get("machine_refinement_proved") is False
            and receipt.get("native_execution_observed") is False and receipt.get("adopted") is False,
            "Typed service receipt lost its original request, installation or raw producer receipt")
    require(actual_build.get("schema") == "hepta.hia.typed-scalar-module-installed-build.v1"
            and actual_build.get("status") == "NATIVE_MODULE_OBJECTS_LINKED_UNEXECUTED"
            and actual_build.get("profile") == "hia.scalar-module-slots.v1-linux-x86_64"
            and actual_build.get("producer_profile") == TYPED_WORKSPACE_PROFILE
            and actual_build.get("installed_binding") == binding
            and actual_build.get("native_images") == binding["native_images"]
            and actual_build.get("compiler_sha256") == binding["compiler_sha256"]
            and actual_build.get("workspace_sha256") == workspace["sha256"]
            and actual_build.get("core_sha256") == candidate["sha256"]
            and actual_build.get("executable_sha256") == build["native_artifact"]["sha256"]
            and actual_build.get("entry") == entry
            and actual_build.get("native_graph_receipt") == graph
            and actual_build.get("ordinary_mcp_producer_selected") is True
            and actual_build.get("native_entries") == {"graph": 1, "module_object": 2, "linker": 1}
            and all(type(value) is int for value in actual_build["native_entries"].values())
            and "source_manifest" not in actual_build
            and all(actual_build.get(field) is False for field in (
                "target_executed", "all_input_refinement_proved", "general_module_ABI",
                "fake_import_bodies", "host_instruction_or_relocation_emission",
                "default_MCP_or_compiler_activated")),
            "Typed installed build changed its three owners, bytes or limited claims")
    rows = actual_build.get("modules")
    require(type(rows) is list and len(rows) == len(modules), "Typed module receipt inventory differs")
    for index, (row, module) in enumerate(zip(rows, modules)):
        prefix = "module-" + str(index)
        require(type(row) is dict and type(row.get("module_index")) is int
                and row["module_index"] == index and row.get("module") == module["core"]["module"]
                and row.get("object_path") == prefix + ".o"
                and type(row.get("object_bytes")) is int and row["object_bytes"] == len(files[prefix + ".o"]),
                "Typed module row is not its original workspace position")
        for suffix, field in ((".hepta", "source_sha256"), (".packet.bin", "packet_sha256"),
                              (".o", "object_sha256")):
            require(row.get(field) == sha256(files[prefix + suffix]).hexdigest(),
                    "Typed module source/packet/object byte lineage differs")
    return actual_build


def validate_typed_worker_report(worker_report, *, profile, tool, arguments, response, pins):
    profile_sha = sha256(encoded(profile)).hexdigest()
    body = {"schema": "hia-agent-worker-request-v1", "tool": tool, "arguments": arguments,
            "profile_sha256": profile_sha, "catalog_sha256": pins["catalog_sha256"]}
    require(worker_report.get("schema") == "hia-agent-worker-report-v1"
            and worker_report.get("complete") is True
            and worker_report.get("tool") == tool
            and worker_report.get("profile_sha256") == profile_sha
            and worker_report.get("request_sha256") == sha256(encoded(body)).hexdigest()
            and worker_report.get("response") == response
            and all(worker_report.get(field) == value for field, value in pins.items()),
            "Typed retained worker report changed its original seven-field request or installation")



def typed_workspace_installation(command, *, hepta, environment, directory):
    """One public manifest query with the existing bounded capture, never a fallback or retry."""
    from hepta import clang_capture
    event = {"argv": command, "cwd": str(hepta), "timeout_seconds": 30,
             "stdout_limit_bytes": 131072, "stderr_limit_bytes": 65536,
             "capture_source_sha256": digest(clang_capture.__file__),
             "status": "STARTED", "returncode": None,
             "capture_scope": "owned_process_group_and_direct_leader",
             "detached_descendant_containment": False}
    write_json(directory / "installation-command.json", event)
    stdout = stderr = b""
    started = time.monotonic()
    try:
        result = clang_capture.run_bounded(command, cwd=hepta, env=environment,
            timeout=30, stdout_limit=131072, stderr_limit=65536, stdin_limit=0)
        stdout, stderr = result.raw_stdout, result.raw_stderr
        event.update(returncode=result.returncode, leader_reaped=True,
                     owned_process_group_cleanup_returned=True)
        require(time.monotonic() - started <= 30 and result.returncode == 0,
                "actual worker rejected the supplied Typed installation or exceeded its deadline")
        event["status"] = "COMPLETED"
        return json.loads(stdout)
    except BaseException as exc:
        capture = getattr(exc, "capture", None)
        if capture is not None:
            stdout, stderr = capture.stdout, capture.stderr
            event["returncode"] = capture.returncode
        event.update(status="HOLD", error={"type": type(exc).__name__, "message": str(exc)},
                     capture_error=getattr(exc, "capture_error", None))
        raise
    finally:
        event["wall_seconds"] = time.monotonic() - started
        for name, raw in (("stdout", stdout), ("stderr", stderr)):
            path = directory / ("installation." + name)
            with path.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            event[name] = {"path": path.name, "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        write_json(directory / "installation-command.json", event)


def typed_workspace_mcp_scene(session, *, selection, snapshots, pins, compiler_sha256, directory, target_slot):
    """Use issued data and actual MCP calls; retain the linked ELF without loading it."""
    client = session.client
    retained, total = [], 0

    def read(ref, label):
        nonlocal total
        raw = session.read(ref, max_bytes=16384)
        require(len(raw) <= 8 * 1024 * 1024, "Typed retained artifact exceeded the existing read bound")
        total += len(raw)
        require(total <= 64 * 1024 * 1024, "Typed scenario retained bytes exceeded its declared bound")
        name = "read-%03d-%s.bin" % (len(retained) + 1, label)
        require(Path(name).name == name, "Typed capture name is not a single local filename")
        with (directory / name).open("xb") as stream:
            stream.write(raw)
        retained.append({"artifact": ref, "path": name, "bytes": len(raw),
                         "sha256": sha256(raw).hexdigest()})
        write_json(directory / "readback.json", retained)
        return raw

    def read_json(ref, label):
        return json.loads(read(ref, label))

    manifest = read_json(session.discovery["manifest"], "manifest")
    require(manifest == session.manifest and manifest["installation"] == pins,
            "Typed actual MCP discovery changed its installation")
    backend = read_json(manifest["profile_manifests"]["backend"], "backend")
    binding = validate_typed_workspace_discovery(backend, selection=selection,
        snapshots=snapshots, pins=pins, compiler_sha256=compiler_sha256)
    catalog = read(manifest["resources"]["tool_catalog"], "catalog")
    validate_typed_workspace_tool_catalog(catalog, pins["catalog_sha256"])
    guide = read(manifest["resources"]["typed_workspace_elf_guide"], "guide")
    require(b"core-workspace-json.v1" in guide, "Typed discovery omitted its workspace guide")
    examples = read_json(manifest["resources"]["examples"], "examples")
    require(examples.get("schema") == "hepta.hia.agent.typed-workspace-examples.v1"
            and examples.get("workload") == {
                "schema": "hepta.hia.agent.compile-only-workload.v1", "entry": "entry"}
            and examples.get("change_format") == "core-workspace-json.v1"
            and examples.get("output_kind") == "executable"
            and examples.get("codegen_kind") == "canonical"
            and examples.get("examples_admitted_or_executed") is False
            and examples["workspace"]["schema"] == "hepta.hia.core-workspace.v1"
            and len(examples["workspace"]["modules"]) == 2
            and examples["objective"]["required_claims"] == ["core_admission"]
            and examples["objective"]["require_net_benefit"] is False,
            "Typed scenario requires the issued finite two-module compile-only example")
    context_result = session.freeze(examples["workload"], objective=examples["objective"],
        budget={"max_candidates": 16, "max_model_tokens": 0, "max_total_wall_ms": 60000,
                "max_native_wall_ms": 10000, "max_memory_bytes": str(256 << 20)})
    context = read_json(context_result["manifest"], "context")
    require(context.get("installation") == pins
            and context.get("typed_scalar_workspace_profile") == TYPED_WORKSPACE_PROFILE
            and context.get("typed_workspace_entry") == "entry"
            and context.get("compile_only") is True and context.get("execution_workload") is False
            and context.get("baseline_program") is None and context.get("foreign_buffer_exports") == []
            and context_result.get("context_is_execution_authority") is False,
            "Typed context gained execution authority or a different installation")
    costs = read_json(context["budget"]["cost_policy"], "cost-policy")
    require(costs.get("external_costs_complete") is False and costs.get("expected_invocations") == "0"
            and costs.get("external_costs") == {
                "model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
            "Typed context invented a measured cost or future execution")
    workspace_bytes = encoded(examples["workspace"])
    workspace = session.artifact(workspace_bytes.decode("utf-8"))
    candidate_args = session.arguments(change={"kind": "import",
        "format": "core-workspace-json.v1", "source": workspace})
    admitted = client.result("hia_candidate", candidate_args)
    require(admitted.get("core_admitted") is True
            and admitted.get("behavior_equivalence_proved") is False
            and admitted.get("adopted") is False, "Typed candidate overstated its admission")
    candidate = admitted["candidate"]
    canonical = read(candidate, "canonical-core")
    require(json.loads(canonical)["schema"] == "hepta.hia.program.v8"
            and read(workspace, "original-workspace") == workspace_bytes,
            "Typed candidate lost its canonical Core or original workspace")
    diagnostic = read_json(admitted["diagnostics"], "candidate-diagnostic")
    issued = read_json(diagnostic["typed_workspace_binding"], "workspace-binding")
    graph = read_json(issued["graph_receipt"], "graph-receipt")
    require(diagnostic.get("object_or_linker_called") is False
            and issued.get("schema") == "hepta.hia.agent.typed-workspace-binding.v1"
            and issued.get("context") == session.context and issued.get("entry") == "entry"
            and issued.get("installation") == pins
            and issued.get("producer_profile") == TYPED_WORKSPACE_PROFILE
            and issued.get("workspace") == workspace
            and issued.get("workspace_sha256") == workspace["sha256"]
            and issued.get("canonical_core_sha256") == candidate["sha256"]
            and issued.get("installed_binding") == binding
            and issued.get("target_executed") is False
            and issued.get("independent_refinement_proved") is False
            and graph.get("schema") == "hepta.hia.core-workspace-link.v1"
            and graph.get("status") == "VERIFIED_UNPUBLISHED"
            and graph.get("workspace_sha256") == workspace["sha256"]
            and graph.get("linked_core_sha256") == candidate["sha256"]
            and graph.get("native_image_sha256") == binding["native_images"][0]["image_sha256"],
            "Typed candidate's original graph or installed binding differs")
    verified = session.verify(candidate, subject={"kind": "core"}, claims=["core_admission"])
    checks = verified.get("checks")
    require(type(checks) is list and len(checks) == 1
            and checks[0].get("claim") == "core_admission" and checks[0].get("status") == "proved"
            and checks[0].get("checker", {}).get("method") == "core_admission"
            and checks[0].get("subject", {}).get("kind") == "core"
            and checks[0].get("checker", {}).get("installation") == pins
            and verified.get("typed_scalar_workspace_profile") == TYPED_WORKSPACE_PROFILE,
            "Typed MCP verification must remain its single Core-admission observation")
    verification = verified["verification_receipt"]
    verified_raw = read_json(verification, "verification")
    evidence = read_json(checks[0]["evidence_artifact"], "verification-evidence")
    require(verified_raw.get("schema") == "hepta.hia.agent.verification.v1"
            and verified_raw.get("installation") == pins and verified_raw.get("candidate") == candidate
            and verified_raw.get("context") == session.context
            and verified_raw.get("subject") == {"kind": "core"}
            and verified_raw.get("checks") == checks
            and verified_raw.get("candidate_core_sha256") == candidate["sha256"]
            and verified_raw.get("base_program") is None
            and evidence["typed_workspace_admission"]["workspace"] == workspace
            and evidence["typed_workspace_admission"]["installed_binding"] == binding
            and evidence["typed_workspace_admission"]["original_graph_receipt"] == issued["graph_receipt"]
            and evidence["typed_workspace_admission"]["completed_graph_receipt"] == graph,
            "Typed Core verification lost its original workspace or installation")
    emit_args = session.arguments(candidate=candidate, backend_profile=session.backend,
        output_kind="executable",
        codegen={"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
        verification_receipts=[verification])
    emitted_response = client.call("hia_emit", emit_args)
    emitted = emitted_response["result"]
    # Keep context-bound refusals inside the original budget. Complete artifact
    # readback below has no context authority and must not delay these requests.
    refusals = []
    requests = [
        ("hia_verify", session.arguments(candidate=candidate, base_program=None,
            validation_profile=session.profiles["validation"],
            subject={"kind": "native_artifact", "backend_profile": session.backend,
                     "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]},
            claims=["lowering_refinement"])),
        ("hia_evaluate", session.arguments(baseline_artifact=emitted["native_artifact"],
            candidate_artifact=emitted["native_artifact"], build_receipt=emitted["build_receipt"],
            verification_receipts=[verification])),
        ("hia_adopt", session.arguments(target_slot=target_slot,
            expected_current={"generation": "0", "epoch": "0"},
            candidate_artifact=emitted["native_artifact"], evaluation_receipt=verification,
            verification_receipts=[verification])),
        ("hia_rollback", session.arguments(target_slot=target_slot,
            expected_current={"generation": "0", "epoch": "0"}, retained_generation="0",
            reason="Typed ELF remains unexecuted")),
    ]
    for tool, arguments in requests:
        response = client.call(tool, arguments, expected_status="rejected")
        require(response.get("error", {}).get("code") == "E_HIA_TYPED_WORKSPACE_PROFILE"
                and "result" not in response,
                "Typed profile refusal differs: " + json.dumps({
                    "tool": tool, "expected_status": "rejected", "actual_status": response.get("status"),
                    "expected_code": "E_HIA_TYPED_WORKSPACE_PROFILE",
                    "actual_code": response.get("error", {}).get("code"),
                    "result_present": "result" in response}, sort_keys=True))
        refusals.append({"tool": tool, "arguments": arguments, "response": response})
    receipt = read_json(emitted["build_receipt"], "build-receipt")
    inventory = read_json(receipt["raw_build_files"], "raw-build-inventory")
    expected_names = {"workspace.json", "linked-core.json", "build.json", "linked.elf"}
    for index in range(2):
        expected_names.update("module-" + str(index) + suffix for suffix in (".hepta", ".packet.bin", ".o"))
    require(set(inventory.get("files", {})) == expected_names,
            "Typed publication omitted or added an original build member")
    files = {name: read(row["artifact"], "raw-" + name)
             for name, row in sorted(inventory["files"].items())}
    actual_build = validate_typed_workspace_capture(emitted, receipt, inventory, files,
        pins=pins, binding=binding, context=session.context, candidate=candidate, workspace=workspace,
        workspace_bytes=workspace_bytes, canonical=canonical, verification=verification,
        entry="entry", modules=examples["workspace"]["modules"], graph=graph,
        workspace_binding=diagnostic["typed_workspace_binding"])
    require(read(emitted["native_artifact"], "native-artifact") == files["linked.elf"],
            "Typed MCP native artifact differs from the retained unexecuted ELF")
    return {"schema": "hepta.runtime.typed-workspace-mcp-observation.v1",
        "installation": pins, "operator_selection": selection, "discovery": session.discovery,
        "manifest": manifest, "backend": backend, "context": session.context,
        "workspace": workspace, "candidate": candidate, "candidate_result": admitted,
        "workspace_binding": issued, "core_admission": verified, "verification_receipt": verified_raw,
        "emission": emitted, "emission_arguments": emit_args, "emission_response": emitted_response,
        "build_receipt": receipt, "original_build": actual_build, "raw_build_inventory": inventory,
        "refusals": refusals, "readback": retained,
        "scope": {"target_executed": False, "independent_machine_proof_executed": False,
                  "borrowed_resource_profile_selected": False,
                  "overall_native_entry_counts_independently_measured": False,
                  "builder_receipt_entry_count_scope": "builder only; excludes prior graph admissions",
                  "model_learning_or_net_benefit_measured": False}}




INSTALLED_NATIVE_SCENE_SCHEMA = "hepta.runtime.installed-native-worker-inputs.v1"
INSTALLED_NATIVE_ROWS = (
    "runtime_config", "compiler", "cold_report", "installation_receipt",
    "package", "ledger_build",
)
INSTALLED_NATIVE_TOOLS = (
    "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
    "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
    "hia_rollback", "hia_slot_status",
)


def installed_native_selection(arguments):
    """Select one explicit input pair; never infer this mode from a catalogue."""
    path = getattr(arguments, "installed_native_inputs", None)
    pin = getattr(arguments, "installed_native_inputs_sha256", None)
    if path is None and pin is None:
        return None
    require(path is not None and type(pin) is str
            and re.fullmatch(r"[0-9a-f]{64}", pin) is not None,
            "installed-native inputs and their complete raw SHA256 are required together")
    extra = (
        "selfhost_object_producer", "selfhost_scalar_shared_producer",
        "selfhost_scalar_shared_execution", "selfhost_scalar_leaf_execution",
        "hosted_arm64_objects", "hosted_arm64_object_proofs",
        "hosted_arm64_native_owners", "hosted_arm64_native_core_owners",
        "hosted_arm64_native_json_core_owners",
    )
    require(not any(getattr(arguments, name, False) for name in extra)
            and not any(getattr(arguments, name, None) is not None
                        for name in TYPED_WORKSPACE_FIELDS),
            "installed-native selection cannot combine hosted or component overrides")
    return {"path": str(path), "sha256": pin}


def validate_installed_native_binding(config, subject, ledger, receipt, ledger_build,
                                      *, locators, pins, catalog_bytes,
                                      runtime_catalog_bytes, authority_sha256):
    """Cross-bind actual captured data; this is not an installation certificate."""
    require(type(config) is dict and type(config.get("hia_worker")) is dict
            and type(config.get("hosts")) is dict,
            "installed-native requires the actual configured Worker and host")
    profile = config["hia_worker"]
    require(profile.get("host") == "loopback"
            and type(config["hosts"].get("loopback")) is dict,
            "the existing integration admits only its explicit loopback host")
    host = config["hosts"]["loopback"]
    require(host.get("platform") == "linux" and host.get("execution_mode") == "operator"
            and host.get("allow_execute") is True and host.get("allow_write") is True
            and host.get("allow_detached_fallback") is False,
            "installed-native requires the unchanged Linux operator execution lane")
    require(not any(value is not None for name, value in profile.items()
                    if name.startswith(("selfhost_", "hosted_scalar_", "typed_scalar_workspace_"))),
            "selected native Worker cannot carry another component producer")
    require(type(subject) is dict
            and subject.get("schema") == "hepta.hia.worker-release-subject.v1"
            and subject.get("profile") == "linux-x86_64-native-worker-operator-snapshot-v1"
            and subject.get("selection_kind") == "operator-pinned-manifest-v1",
            "original selected native Worker subject required")
    require(type(ledger) is dict and set(ledger) == {
                "schema", "subject", "policy_image", "policy_source", "helper",
                "authority_sha256", "journal_root", "modules"}
            and ledger["schema"] == "hepta.hia.installed-release-ledger-helper-config.v1",
            "complete original private ledger configuration required")
    require(profile.get("worker_release_manifest") == locators["subject"]
            and profile.get("worker_release_sha256") == pins["subject"]["sha256"]
            and profile.get("worker_release_ledger_config") == locators["ledger"]
            and profile.get("worker_release_ledger_sha256") == pins["ledger"]["sha256"]
            and ledger["subject"] == {
                "path": locators["subject"], "sha256": pins["subject"]["sha256"]}
            and ledger["authority_sha256"] == authority_sha256,
            "subject, ledger and original Runtime authority are not the same selection")
    identity = subject.get("identity")
    require(type(identity) is dict and set(identity) == {
                "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
            and all(profile.get(name) == value for name, value in identity.items()),
            "selected Runtime installation pins differ from the whole Worker subject")
    require(catalog_bytes == runtime_catalog_bytes
            and sha256(catalog_bytes).hexdigest() == identity["catalog_sha256"],
            "Hepta, the selected Runtime C703 catalogue and Worker capsule must match")
    catalog = json.loads(catalog_bytes)
    require(type(catalog) is dict and type(catalog.get("tools")) is list
            and tuple(row.get("name") for row in catalog["tools"]) == INSTALLED_NATIVE_TOOLS,
            "installed-native requires the exact ordered current twelve-tool domain")
    overrides = subject.get("profile_overrides")
    require(type(overrides) is dict
            and set(overrides) == set(identity) | {"python_executable", "native_helpers_manifest"}
            and all(profile.get(name) == value for name, value in overrides.items())
            and overrides["python_executable"] == subject["worker"]["installation_root"] + "/hia-agent-worker"
            and overrides["native_helpers_manifest"] == subject["worker"]["installation_root"] + "/worker.json",
            "selected executable and profile must be the original native installation")
    require(subject.get("artifact_roots") == profile.get("artifact_roots")
            and type(profile.get("artifact_roots")) is list
            and len(profile["artifact_roots"]) == 1,
            "the retained lease consumer requires its one unchanged artifact root")
    require(receipt.get("schema") == "hepta.hia.native-worker-install.v1"
            and receipt.get("installed") is True and receipt.get("source_attested") is True
            and receipt.get("production_activated") is False
            and subject.get("installation_receipt") == {
                "schema": receipt["schema"], "bytes": pins["installation_receipt"]["bytes"],
                "sha256": pins["installation_receipt"]["sha256"]},
            "the subject must retain the complete original native installation receipt")
    collection = subject["collection"]
    require(collection["format"] == "HIASET01"
            and collection["sha256"] == pins["package"]["sha256"] == receipt["package_sha256"]
            and collection["bytes"] == pins["package"]["bytes"],
            "the original collection differs from the subject or installation receipt")
    for field, expected in (
            ("python_executable", overrides["python_executable"]),
            ("native_helpers_manifest", overrides["native_helpers_manifest"]),
            ("native_helpers_sha256", identity["native_helpers_sha256"]),
            ("native_worker_executable_sha256", subject["worker"]["entry"]["sha256"])):
        require(receipt.get(field) == expected,
                "original native installation receipt binding differs: " + field)
    build = ledger_build
    require(type(build) is dict
            and build.get("schema") == "hepta.hia.installed-release-ledger-candidate-build.v1"
            and build.get("status") == "NATIVE_CANDIDATE_BUILT"
            and type(build.get("manifest")) is dict
            and type(build.get("native_compile_receipt")) is dict,
            "retain the actual normal ledger policy build report")
    manifest = build["manifest"]
    require(manifest.get("schema") == "hepta.hia.installed-release-ledger-candidate.v1"
            and manifest.get("compiler_sha256") == pins["compiler"]["sha256"]
            and manifest.get("source_sha256") == pins["policy_source"]["sha256"]
            and manifest.get("image_sha256") == pins["policy_image"]["sha256"]
            and type(manifest.get("image_bytes")) is int
            and manifest["image_bytes"] == pins["policy_image"]["bytes"]
            and build["native_compile_receipt"].get("produced_sha256") == manifest["image_sha256"],
            "ledger policy bytes must bind the same admitted B3 and actual source")
    # The candidate builder explicitly does not grant policy semantic or Worker
    # qualification. A true field here would be a different report contract.
    require(all(build.get(name) is False for name in (
                "new_program_in_existing_cold_source_contract",
                "candidate_semantic_qualification", "installed_worker_selection",
                "whole_stack_closure")),
            "normal ledger build scope must remain distinct from actual execution")
    return {
        "build_contract_profile": "c703-native-v1",
        "catalog_sha256": identity["catalog_sha256"],
        "installation": identity,
        "subject_sha256": pins["subject"]["sha256"],
        "ledger_config_sha256": pins["ledger"]["sha256"],
        "authority_sha256": authority_sha256,
        "package_sha256": pins["package"]["sha256"],
        "compiler_sha256": pins["compiler"]["sha256"],
        "installation_receipt_sha256": pins["installation_receipt"]["sha256"],
        "ledger_initialized_by_this_scene": False,
        "runtime_build_profile_verified_by_tools_list": False,
        "whole_worker_qualification": False,
    }


def admit_installed_native_inputs(hepta, runtime_source, cold_report, selection,
                                  *, runner_root):
    """Read actual originals and call the existing complete native-v2 admission.

    The installation is never created, copied, rebuilt or initialized here.
    The Runtime still performs its own per-request subject/image/ledger custody.
    """
    from tools import hia_worker_release_subject as release
    from tools import hia_installed_release_ledger_helper as helper
    from tools import build_hia_json_preflight as preflight
    from tools.bind_hia_installed_worker_provider import _release_ledger_authority
    from hepta.hia_agent_contract_profile import installed_contract, NATIVE_C703
    require(Path(preflight.ROOT).resolve() == hepta.resolve()
            and Path(release.__file__).resolve() == hepta.resolve() / "tools/hia_worker_release_subject.py"
            and Path(helper.__file__).resolve() == hepta.resolve() / "tools/hia_installed_release_ledger_helper.py",
            "normal admission and capture must come from the selected actual Hepta")
    deadline = time.monotonic() + 120
    captured, locators, payloads = {}, {}, {}
    held = []
    with ExitStack() as stack:
        def take(label, row, maximum=1 << 20, *, retain=True):
            require(type(row) is dict and set(row) == {"path", "sha256"},
                    "closed actual input locator and pin required: " + label)
            path = release._absolute(row["path"])
            require(release._pin(row["sha256"]), "complete actual input SHA256 required")
            source_input = label in {"helper", "policy_source", *helper.MODULES}
            require(Path(path).is_relative_to(runner_root)
                    or (source_input and Path(path).is_relative_to(hepta)),
                    "installed-native originals must remain in this runner or its selected source")
            parent = stack.enter_context(release.directory(str(Path(path).parent)))
            fd = stack.enter_context(release.ordinary(parent, Path(path).name))
            info = os.fstat(fd)
            require(info.st_nlink == 1, "installed-native originals may not be hardlink aliases")
            identity, raw, stamp = release._read(fd, maximum, deadline, retain=retain)
            require(identity["sha256"] == row["sha256"], "actual input changed: " + label)
            locators[label] = path
            captured[label] = {**identity, "physical": list(stamp)}
            held.append((label, fd, parent, Path(path).name, maximum, stamp, retain, raw))
            if retain:
                payloads[label] = raw
            return fd

        take("inputs", selection, 65536)
        inputs = helper._json(payloads["inputs"])
        require(type(inputs) is dict and set(inputs) == {"schema", *INSTALLED_NATIVE_ROWS}
                and inputs["schema"] == INSTALLED_NATIVE_SCENE_SCHEMA
                and helper._wire(inputs) == payloads["inputs"],
                "one complete canonical installed-native scene input document required")
        for name in INSTALLED_NATIVE_ROWS:
            take(name, inputs[name], release.MAX_PACKAGE_BYTES if name == "package" else 1 << 20,
                 retain=name != "package")
        require(locators["cold_report"] == str(cold_report),
                "the existing cold-report argument and pinned original must be identical")
        config = release._json(payloads["runtime_config"])
        profile = config.get("hia_worker")
        require(type(profile) is dict, "actual configured selected Worker required")
        take("subject", {"path": profile.get("worker_release_manifest"),
                         "sha256": profile.get("worker_release_sha256")})
        take("ledger", {"path": profile.get("worker_release_ledger_config"),
                        "sha256": profile.get("worker_release_ledger_sha256")}, 65536)
        subject = helper._subject(payloads["subject"])
        ledger = helper._json(payloads["ledger"])
        require(type(ledger) is dict and set(ledger) == helper.CONFIG_FIELDS
                and ledger.get("schema") == helper.CONFIG_SCHEMA
                and helper._wire(ledger) == payloads["ledger"]
                and type(ledger.get("modules")) is dict
                and set(ledger["modules"]) == set(helper.MODULES),
                "complete canonical private ledger and exact seven-module closure required")
        for name in ("policy_image", "policy_source", "helper"):
            take(name, ledger[name])
        for name in helper.MODULES:
            take(name, ledger["modules"][name])
            current = hepta / (name.replace(".", "/") + ".py")
            require(payloads[name] == current.read_bytes(),
                    "captured private module differs from selected actual source: " + name)
        require(payloads["helper"] == (hepta / "tools/hia_installed_release_ledger_helper.py").read_bytes()
                and payloads["policy_source"] ==
                    (hepta / "examples/hia_bootstrap/installed_release_ledger.hepta").read_bytes(),
                "private helper or policy source differs from the selected actual source")
        paths = list(locators.values())
        require(len(set(paths)) == len(paths)
                and len({(row["physical"][0], row["physical"][1]) for row in captured.values()})
                    == len(captured),
                "original scene inputs must have distinct physical identities and paths")
        require(release._json(payloads["cold_report"]).get("schema") ==
                    "hepta.hia.selfhost-cold-replay.v2",
                "installed-native mode requires its explicit native-v2 cold report")
        # This real existing function checks the actual source domain, complete
        # contract/source map, exact 14 checks, 60 phases, B3/M chains and 180+3.
        sources = preflight.admit_cold_build(payloads["compiler"], payloads["cold_report"])
        current_contract = installed_contract()
        require(current_contract.profile == NATIVE_C703,
                "actual selected Hepta installation must already be C703")
        runtime_catalog = (runtime_source / "src/mcp/hia_tool_catalog_c703_native_v1.json").read_bytes()
        receipt = release._receipt(payloads["installation_receipt"])
        binding = validate_installed_native_binding(
            config, subject, ledger, receipt, release._json(payloads["ledger_build"]),
            locators=locators, pins=captured,
            catalog_bytes=current_contract.catalog_bytes,
            runtime_catalog_bytes=runtime_catalog,
            authority_sha256=_release_ledger_authority(config))
        root = release._absolute(subject["worker"]["installation_root"])
        require(Path(root).is_relative_to(runner_root),
                "the existing native installation must be on the authorized runner")
        with release.directory(root) as directory_fd:
            actual_inventory = release.inventory(directory_fd, deadline)
            require(actual_inventory == subject["worker"]["inventory"]
                    and sha256(release.encoded(actual_inventory)).hexdigest()
                        == subject["worker"]["inventory_sha256"],
                    "actual complete installed inventory differs from its original subject")
            def member(label, relative, maximum):
                require(subject["worker"][label]["path"] == relative,
                        "original installed member path differs: " + label)
                with release.ordinary(directory_fd, relative) as fd:
                    row, raw, _ = release._read(fd, maximum, deadline)
                require(row == {key: subject["worker"][label][key]
                                for key in ("bytes", "mode", "sha256")},
                        "actual original installed member differs: " + label)
                return raw
            entry = member("entry", "hia-agent-worker", 1 << 20)
            worker_profile = member("profile", "worker.json", 1 << 20)
            capsule = member("capsule", "evaluate-full-worker-capsule.bin", 2 << 20)
            descriptor = member("descriptor", "evaluate-full-worker.json", 1 << 20)
            launcher = member("launcher", "store/" + subject["collection"]["sha256"]
                              + "/hia-agent-evaluate-full-launcher", 1 << 20)
            frame, sections = release.entry_configuration(entry)
            require(sha256(frame).hexdigest() == subject["worker"]["entry_configuration_sha256"]
                    and sections[0] == b"worker.json\0" and sections[1] == worker_profile
                    and sections[2] == ("store/" + subject["collection"]["sha256"]).encode() + b"\0"
                    and sections[3] == b"evaluate-full-worker-capsule.bin\0"
                        + subject["worker"]["capsule"]["sha256"].encode() + b"\0"
                    and sections[4] == launcher
                    and release._json(sections[5], 4096) == subject["identity"]
                    and release._capsule_roots(capsule) == subject["artifact_roots"],
                    "actual entry/capsule and selected catalogue are not the same native Worker")
            decoded = release._json(descriptor)
            require(decoded["capsule_sha256"] == subject["worker"]["capsule"]["sha256"]
                    and decoded["launcher_sha256"] == subject["worker"]["launcher"]["sha256"],
                    "actual installed descriptor differs from its original capsule or launcher")
            require(release.inventory(directory_fd, deadline) == actual_inventory,
                    "installed inventory changed during source/data admission")
        package_fd = next(row[1] for row in held if row[0] == "package")
        header = os.pread(package_fd, 64, 0)
        require(len(header) == 64, "complete original HIASET01 header required")
        magic, version, volumes, members, manifest_size, extent, payload, reserved = struct.unpack("<8s7Q", header)
        collection = subject["collection"]
        require(magic == b"HIASET01" and version == 1 and reserved == 0
                and 1 <= volumes <= 4 and 1 <= members <= 384
                and 64 + volumes * 64 + members * 73 <= manifest_size <= 131072
                and manifest_size <= extent == captured["package"]["bytes"]
                and (volumes, members, manifest_size) ==
                    (collection["volumes"], collection["members"], collection["manifest_bytes"]),
                "actual original collection remains outside the existing Worker package domain")
        manifest_raw = os.pread(package_fd, manifest_size, 0)
        require(len(manifest_raw) == manifest_size
                and sha256(manifest_raw).hexdigest() == collection["manifest_sha256"],
                "original complete collection manifest differs from the subject")
        host = config["hosts"]["loopback"]
        from urllib.parse import urlsplit
        target = urlsplit(host["ssh_target"])
        require(target.scheme == "ssh" and target.hostname == "127.0.0.1"
                and target.username == pwd.getpwuid(os.getuid()).pw_name
                and target.password is None and type(target.port) is int
                and 1 <= target.port <= 65535
                and host["ssh_target"] == f"ssh://{target.username}@127.0.0.1:{target.port}",
                "this existing integration may only use its own explicit loopback SSH target")
        for name, value in (("controller", config["state_dir"]),
                            ("owner", host["remote_state_dir"]),
                            ("Worker", profile["state_root"]),
                            ("ledger", ledger["journal_root"]),
                            ("artifact", profile["artifact_roots"][0])):
            require(Path(release._absolute(value)).is_relative_to(runner_root),
                    name + " state must remain inside the authorized disposable runner")
        # Do not open, initialize, repair, release or infer readiness of the
        # mutable journal. Real Runtime admission owns its original protocol.
        for label, fd, parent, name, maximum, stamp, retain, raw in held:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            row, again, after = release._read(fd, maximum, deadline, retain=retain)
            require(release._stamp(named) == stamp == after
                    and row == {key: captured[label][key] for key in ("bytes", "mode", "sha256")}
                    and (not retain or again == raw),
                    "actual original input changed during admission: " + label)
        return {
            "binding": binding, "inputs": captured, "locators": locators,
            "config": config, "subject": subject,
            "cold_source_map_sha256": sha256(encoded(sources)).hexdigest(),
            "cold_profile": release._json(payloads["cold_report"])["profile"],
            "catalog_sha256": sha256(current_contract.catalog_bytes).hexdigest(),
            "installation_inventory_sha256": subject["worker"]["inventory_sha256"],
            "journal_readiness_observed": False,
            "project_or_native_executed_by_admission": False,
        }


def open_installed_native_transport(runtime, runtime_source, hepta, output,
                                    admission, environment, check_sources):
    """Use the original MCP transport and complete selected-family verifier."""
    check_sources()
    from tools.hia_agent_native_transport import MCPStdio
    sys.path.insert(0, str(runtime_source / "deploy"))
    from hia_mcp_catalog import freeze, verify_native
    transport = MCPStdio(
        [str(runtime), "mcp", "--path", str(output),
         "--runtime-config", admission["locators"]["runtime_config"]],
        cwd=runtime_source, env=environment, timeout=180)
    try:
        listing = transport.list_tools()
        verify_native(listing, "c703-native-v1")
        frozen = json.loads((runtime_source / "deploy/contracts/hepta-hia-c703-native-v1.json").read_bytes())
        require(frozen == freeze("c703-native-v1"),
                "the fixed C703 family differs from the registered actual tools")
        require(digest(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
                == admission["catalog_sha256"]
                == digest(runtime_source / "src/mcp/hia_tool_catalog_c703_native_v1.json"),
                "actual Worker and complete Runtime selected catalogue changed")
        check_sources()
        return transport, {"actual_tools_list": listing, "frozen_family": frozen,
                           "build_contract_profile": "c703-native-v1"}
    except BaseException:
        transport.close()
        raise


def installed_native_service_configuration(raw):
    """Read the existing HIASCE01 entry; this is not a Worker HIAWEC01 frame."""
    require(184 <= len(raw) <= 1 << 20 and raw[:8] == b"\x7fELF\x02\x01\x01\x00",
            "bounded native Service ELF required")
    require(struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
                == (2, 62, 1, 0x4000b0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
            and struct.unpack_from("<IIQQQQQQ", raw, 64)
                == (1, 5, 0, 0x400000, 0x400000, len(raw), len(raw), 4096)
            and struct.unpack_from("<IIQQQQQQ", raw, 120)
                == (0x6474e551, 6, 0, 0, 0, 0, 0, 16),
            "native Service complete ELF header, RX image or stack declaration differs")
    size, = struct.unpack_from("<Q", raw, len(raw) - 8)
    require(104 <= size <= len(raw) - 184, "native Service configuration extent differs")
    frame = raw[-8-size:-8]
    require(frame[:8] == b"HIASCE01" and struct.unpack_from("<Q", frame, 8)[0] == len(frame),
            "native Service configuration header differs")
    at, sections = 104, []
    for index in range(11):
        offset, = struct.unpack_from("<Q", frame, 16 + index * 8)
        require(offset == at and len(frame) - at >= 8,
                "native Service configuration sections differ")
        count, = struct.unpack_from("<Q", frame, at)
        at += 8
        require(count <= len(frame) - at, "truncated native Service configuration section")
        sections.append(frame[at:at + count])
        at += count
    require(at == len(frame), "native Service configuration has trailing bytes")
    return frame, sections


def installed_native_service_capsule(raw, *, catalog, identity, roots, roles, members):
    """Bind the real mode-5 Service frame to its catalogue, roots and installed roles.

    This checks immutable data links, not the semantics of any executable. The
    complete raw capsule is independently pinned by the original inventory and
    entry. Bootstrap/documents remain their original retained byte segments.
    """
    require(56 <= len(raw) <= 2 << 20 and len(roles) == 45
            and len(set(roles)) == len(roles), "bounded native Service capsule and 45 roles required")
    magic, version, count, dossier_bytes, bootstrap_bytes, document_bytes, artifact_bytes = \
        struct.unpack_from("<8s6Q", raw)
    require(magic == b"HIASCP01" and version == 1 and count == len(roles)
            and 56 + count * 48 + dossier_bytes + bootstrap_bytes + document_bytes + artifact_bytes == len(raw),
            "Service capsule kind, role count or complete extents differ")
    rows = []
    for index, role in enumerate(roles):
        ordinal, size, pin = struct.unpack_from("<QQ32s", raw, 56 + 48 * index)
        require(ordinal == index + 1 and 64 <= size <= 8 << 20
                and role in members and members[role]["bytes"] == size
                and members[role]["sha256"] == pin.hex(),
                "native Service role differs from its actual installed member: " + role)
        rows.append({"ordinal": ordinal, "role": role, "bytes": size, "sha256": pin.hex()})
    at = 56 + count * 48
    parts = []
    for size in (dossier_bytes, bootstrap_bytes, document_bytes, artifact_bytes):
        parts.append(raw[at:at + size])
        at += size
    dossier, bootstrap, documents, artifact = parts
    require(len(dossier) >= 312, "complete original Service dossier required")
    magic, operation, version, catalog_bytes, first_bytes, second_bytes, reserved = \
        struct.unpack_from("<8s6Q", dossier)
    require(magic == b"HIARWD01" and operation == 4300 and version == 1 and reserved == 0
            and catalog_bytes == len(catalog)
            and 312 + catalog_bytes + first_bytes + second_bytes == len(dossier),
            "Service dossier header or complete source extents differ")
    pins = b"".join(identity[name].encode("ascii") for name in (
        "catalog_sha256", "backend_sha256", "worker_sha256", "native_helpers_sha256"))
    require(dossier[56:312] == pins and dossier[312:312 + catalog_bytes] == catalog,
            "Service dossier does not contain this complete selected catalogue and identity")
    first = dossier[312 + catalog_bytes:312 + catalog_bytes + first_bytes]
    second = dossier[312 + catalog_bytes + first_bytes:]
    require(first == second == encoded(identity),
            "Service dossier identities do not match the installed Worker")
    require(len(artifact) >= 88 and artifact[:8] == b"HIARAC01",
            "complete native Service artifact capture required")
    config_bytes, root_count = struct.unpack_from("<QQ", artifact, 72)
    require(root_count == len(roots) and root_count <= 32
            and config_bytes <= len(artifact) - 88,
            "Service artifact-root count or configuration extent differs")
    manifest_pin = artifact[8:72].decode("ascii", errors="strict")
    require(re.fullmatch(r"[0-9a-f]{64}", manifest_pin) is not None
            and artifact[88:88 + config_bytes] == encoded({
                "id": "hia-artifact-v1", "sha256": manifest_pin}),
            "Service discovery artifact and its configuration do not bind the same body")
    at, actual_roots = 88 + config_bytes, []
    for _ in range(root_count):
        require(len(artifact) - at >= 8, "truncated Service artifact root")
        size, = struct.unpack_from("<Q", artifact, at)
        at += 8
        require(1 <= size <= 4095 and size <= len(artifact) - at,
                "Service artifact root extent differs")
        path = artifact[at:at + size].decode("utf-8", errors="strict")
        require(path.startswith("/") and "\0" not in path,
                "absolute native Service artifact root required")
        actual_roots.append(path)
        at += size
    require(at == len(artifact) and actual_roots == roots,
            "Service and Worker do not use the same actual artifact roots")
    return {"roles": rows, "catalog_sha256": sha256(catalog).hexdigest(),
        "identity": identity, "artifact_roots": actual_roots,
        "sections": {name: {"bytes": len(value), "sha256": sha256(value).hexdigest()}
                     for name, value in zip(("dossier", "bootstrap", "documents", "artifact"), parts)},
        "native_semantics_executed_by_capture": False}


def capture_installed_native_service(hepta, admission, stack):
    """Hold the installed Service's actual inputs through the existing nofollow reader."""
    from tools import hia_worker_release_subject as release
    subject = admission["subject"]
    root = release._absolute(subject["worker"]["installation_root"])
    root_fd = stack.enter_context(release.directory(root))
    root_stamp = release._stamp(os.fstat(root_fd))
    expected_inventory = subject["worker"]["inventory"]
    deadline = time.monotonic() + 120
    require(release.inventory(root_fd, deadline) == expected_inventory,
            "complete original installation changed before Service capture")
    inventory = {row["path"]: row for row in expected_inventory["files"]}
    require(len(inventory) == len(expected_inventory["files"]),
            "duplicate installed member paths")
    author_path = hepta / "tools/generate_hia_worker_install_service_slot_lease.py"
    author = author_path.read_bytes()
    nodes = [node for node in ast.parse(author).body if isinstance(node, ast.Assign)
             and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
             and node.targets[0].id == "ROLES"]
    require(len(nodes) == 1, "selected normal Service author must declare its one ordered role domain")
    roles = ast.literal_eval(nodes[0].value)
    require(type(roles) is list and len(roles) == 45
            and all(type(name) is str and re.fullmatch(r"hia-[a-z0-9-]+", name) for name in roles)
            and len(set(roles)) == len(roles), "selected native Service role domain differs")
    held, members, payloads = [], {}, {}
    package = subject["collection"]["sha256"]
    store = "store/" + package + "/"

    def take(label, relative, maximum, mode, *, retain=True):
        require(relative in inventory, "same original installation lacks Service member: " + relative)
        fd = stack.enter_context(release.ordinary(root_fd, relative))
        info = os.fstat(fd)
        require(info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode,
                "Service member must retain its original sole file identity and mode")
        row, raw, stamp = release._read(fd, maximum, deadline, retain=retain)
        require({"path": relative, **row} == inventory[relative],
                "actual Service member differs from the complete original inventory: " + relative)
        held.append((relative, fd, stamp))
        members[label] = {"path": relative, **row, "physical": list(stamp)}
        if retain:
            payloads[label] = raw

    take("hia-service-slot-lease", "hia-service-slot-lease", 1 << 20, 0o500)
    take("capsule", "service-slot-lease-capsule.bin", 2 << 20, 0o400)
    take("descriptor", "service-slot-lease.json", 1 << 20, 0o400)
    take("launcher", store + "hia-service-slot-lease-launcher", 1 << 20, 0o400)
    take("profile", "worker.json", 1 << 20, subject["worker"]["profile"]["mode"])
    for role in roles:
        take(role, store + role, 8 << 20, 0o400, retain=False)
    require(len({(stamp[0], stamp[1]) for _, _, stamp in held}) == len(held),
            "Service members must retain distinct original physical file identities")
    frame, sections = installed_native_service_configuration(payloads["hia-service-slot-lease"])
    require(sections == [b"worker.json\0", payloads["profile"], store.encode()[:-1] + b"\0",
                b"service-slot-lease-capsule.bin\0" + members["capsule"]["sha256"].encode() + b"\0",
                payloads["launcher"], encoded(subject["identity"]) + b"\n",
                b"--request-stdin\0", b"", b"--state-root\0", b"", b"--installation-manifest\0"],
            "Service entry configuration is not paired with this original native installation")
    require(subject["worker"]["profile"]["path"] == "worker.json"
            and all(members["profile"][name] == subject["worker"]["profile"][name]
                    for name in ("bytes", "mode", "sha256")),
            "Service and Worker use different installed native profiles")
    descriptor = {"capsule": "service-slot-lease-capsule.bin",
        "capsule_sha256": members["capsule"]["sha256"], "json_maximum": 8388608,
        "launcher": store + "hia-service-slot-lease-launcher",
        "launcher_sha256": members["launcher"]["sha256"],
        "methods": ["inspect_slot", "acquire_slot", "invoke_lease", "release_slot"],
        "release": store[:-1], "schema": "hepta.hia.service-slot-lease-installation.v1",
        "typed_magic": "HIASLT01", "typed_maximum": 1025166312}
    require(payloads["descriptor"] == encoded(descriptor) + b"\n",
            "actual Service mode-7 descriptor differs from its original capsule, launcher or release")
    catalogue = (hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes()
    require(sha256(catalogue).hexdigest() == admission["catalog_sha256"],
            "selected actual native catalogue changed")
    capsule = installed_native_service_capsule(payloads["capsule"], catalog=catalogue,
        identity=subject["identity"], roots=subject["artifact_roots"], roles=roles, members=members)

    def verify(*, full_inventory=False):
        with release.directory(root) as named_root:
            require(release._stamp(os.fstat(named_root)) == root_stamp
                    == release._stamp(os.fstat(root_fd)),
                    "original installation root physical identity changed")
        for relative, fd, stamp in held:
            with release.ordinary(root_fd, relative) as named:
                require(release._stamp(os.fstat(fd)) == stamp
                        == release._stamp(os.fstat(named)),
                        "original installed Service input changed: " + relative)
        require(author_path.read_bytes() == author,
                "selected Service normal author changed after its role declaration was captured")
        if full_inventory:
            require(release.inventory(root_fd, time.monotonic() + 120) == expected_inventory,
                    "complete original installed inventory changed during the Session")

    verify()
    return {"executable": str(Path(root) / "hia-service-slot-lease"),
        "normal_author": {"path": str(author_path), "bytes": len(author),
                          "sha256": sha256(author).hexdigest()},
        "configuration_sha256": sha256(frame).hexdigest(), "members": members,
        "descriptor": descriptor, "capsule": capsule,
        "source_data_capture_only": True}, verify


def installed_native_profile_bytes(profile):
    """Match this selected Rust profile's existing serde defaults, not its locator JSON."""
    selected = {name: value for name, value in profile.items() if value is not None}
    selected.setdefault("artifact_roots", [])
    selected.setdefault("timeout_seconds", 120)
    selected.setdefault("memory_max_bytes", 1 << 30)
    return encoded(selected)


def installed_native_lease_request(admission, service, campaign, sequence, action, arguments):
    """Use one stable logical owner key; changed bodies collide at Runtime's full digest."""
    require(type(sequence) is int and sequence > 0 and type(campaign) is str
            and re.fullmatch(r"[0-9a-f]{64}", campaign) is not None,
            "fixed installed-native campaign and positive request sequence required")
    fields = {"inspect": {"slot"}, "acquire": {"slot"},
              "invoke": {"lease", "arguments"}, "release": {"lease"}}
    require(action in fields and type(arguments) is dict and set(arguments) == fields[action],
            "closed native Service action and complete original arguments required")
    operations = {"inspect": "inspect_slot", "acquire": "acquire_slot",
                  "invoke": "invoke_lease", "release": "release_slot"}
    request = {"operation": operations[action]}
    if action in {"inspect", "acquire"}:
        request["target_slot"] = arguments["slot"]
    else:
        request["lease"] = copy.deepcopy(arguments["lease"])
    if action == "invoke":
        request.update(function="transform", arguments=copy.deepcopy(arguments["arguments"]))
    profile = admission["config"]["hia_worker"]
    owner_key = "hia-native-lease-" + sha256(encoded({
        "schema": "hepta.runtime.installed-native-lease-owner.v1",
        "campaign": campaign, "sequence": sequence})).hexdigest()
    # Match all fields in Rust's RequestBinding, including absent options. The
    # key excludes the body so a changed retry cannot obtain another owner.
    params = {"host": "loopback", "executable": service["executable"],
        "args": ["--state-root", profile["state_root"], "--request-stdin"],
        "cwd": admission["subject"]["worker"]["installation_root"], "env": {},
        "stdin": (encoded(request) + b"\n").decode("utf-8"),
        "timeout_seconds": 30, "nice": None, "cpu_quota_percent": None,
        "memory_max_bytes": profile.get("memory_max_bytes", 1 << 30),
        "idempotency_key": owner_key}
    binding = {name: value for name, value in params.items() if name != "idempotency_key"}
    return {"sequence": sequence, "action": action, "request": request,
        "params": params, "request_digest": sha256(encoded(binding)).hexdigest(),
        "subject_sha256": admission["binding"]["subject_sha256"],
        "ledger_config_sha256": admission["binding"]["ledger_config_sha256"],
        "authority_sha256": admission["binding"]["authority_sha256"],
        "entry_sha256": service["members"]["hia-service-slot-lease"]["sha256"]}


class InstalledNativeLeaseConsumer:
    """The existing installed native Service, through the existing durable owner.

    One call makes one process_start, then observes only that original job. A
    lost start/terminal/reply blocks further calls; no cleanup effect is issued
    on exception. Runtime's operator lane itself forbids relaunching an
    uncertain existing process_start key. This does not initialize state.
    """

    def __init__(self, transport, admission, service, campaign, output, journal, verify):
        self.transport = transport
        self.admission = admission
        self.service = service
        self.campaign = campaign
        self.output = output
        self.journal = journal
        self.verify = verify
        self.records = []
        self.blocked = False

    def call(self, action, **arguments):
        require(not self.blocked, "native Service outcome is unresolved; observe the original owner")
        original = installed_native_lease_request(
            self.admission, self.service, self.campaign, len(self.records) + 1,
            action, arguments)
        self.records.append(original)
        self.blocked = True
        original["outcome"] = "unknown"
        record(self.journal, {"phase": "native_service_intent", "original": original})
        try:
            self.verify()
            started = generic_call(self.transport, "process_start", original["params"], self.journal)
            original["start"] = started
            job = started.get("job")
            params = original["params"]
            require(type(started.get("reused")) is bool
                    and (started.get("retried_launch") is None
                         or started.get("retried_launch") is False)
                    and type(job) is dict and type(job.get("id")) is str
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job["id"]) is not None
                    and job.get("execution_mode") == "operator"
                    and job.get("system_jobctl") is False
                    and job.get("idempotency_key") == params["idempotency_key"]
                    and job.get("request_digest") == original["request_digest"]
                    and job.get("ssh_target") == self.admission["config"]["hosts"]["loopback"]["ssh_target"]
                    and all(job.get(name) == params[name] for name in ("host", "executable", "args", "cwd")),
                    "native Service start did not retain the exact original operator owner")
            original["job_id"] = job["id"]
            terminal = generic_call(self.transport, "process_wait", {
                "host": "loopback", "job_id": job["id"], "timeout_seconds": 30}, self.journal)
            original["terminal"] = terminal
            require(terminal.get("job_id") == job["id"]
                    and terminal.get("state") == "succeeded"
                    and type(terminal.get("exit_code")) is int and terminal["exit_code"] == 0
                    and terminal.get("terminal_publication_confirmed") is True,
                    "native Service lacks a successful original terminal; preserve its owner and lease")
            captured = retain_failed_worker_output(self.transport, job["id"], self.output,
                self.journal, directory_name="native-service-output")
            original["capture"] = captured
            require(captured["status"] == "COMPLETE"
                    and captured["streams"]["stderr"]["retained_bytes"] == 0,
                    "native Service reply is incomplete or has unexpected stderr")
            raw = (self.output / "native-service-output" /
                   captured["streams"]["stdout"]["path"]).read_bytes()
            require(raw.endswith(b"\n") and raw.count(b"\n") == 1,
                    "native Service must retain one complete original JSON response line")
            response = json.loads(raw)
            require(type(response) is dict and type(response.get("ok")) is bool
                    and ((response["ok"] is True and "value" in response and "error" not in response)
                         or (response["ok"] is False and type(response.get("error")) is dict
                             and type(response["error"].get("code")) is str)),
                    "process success is not a complete native Service domain response")
            original["response"] = response
            self.verify()
            original["outcome"] = "completed" if response["ok"] else "domain_rejected"
            self.blocked = False
            return response
        except BaseException as exc:
            original["error"] = {"type": type(exc).__name__, "message": str(exc)}
            raise
        finally:
            record(self.journal, {"phase": "native_service_observation", "original": original})
            write_json(self.output / "native-service-calls.json", self.records)

    def result(self, action, **arguments):
        response = self.call(action, **arguments)
        require(response["ok"] is True, "native Service rejected: " + json.dumps(response))
        return response["value"]


def installed_native_slot_result(response, arguments, *, delivery, original=None):
    """Distinguish a fresh snapshot from delivery of the exact earlier observation."""
    require(response.get("status") == "completed" and type(response.get("result")) is dict,
            "slot observation is not complete; preserve this observation ID and original owner")
    value = response["result"]
    require(set(value) == {"observation_id", "target_slot", "current", "active_artifact",
                "context", "in_flight_leases", "snapshot_is_adoption_authority",
                "snapshot_replayed", "observation_delivery", "observation_operation"}
            and value["observation_id"] == arguments["observation_id"]
            and value["target_slot"] == arguments["target_slot"]
            and value["snapshot_is_adoption_authority"] is False
            and type(value["snapshot_replayed"]) is bool
            and type(value["in_flight_leases"]) is int
            and 0 <= value["in_flight_leases"] < 1 << 64
            and value["observation_delivery"] == delivery
            and type(value["current"]) is dict
            and set(value["current"]) == {"generation", "epoch"},
            "slot snapshot changed its identity, domain or non-authority contract")
    for number in value["current"].values():
        require(type(number) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", number) is not None
                and int(number) < 1 << 64, "slot current must retain canonical u64 text")
    operation = value["observation_operation"]
    require(type(operation) is dict and set(operation) == {
                "host", "job_id", "request_sha256", "report_artifact"}
            and operation["host"] == "loopback"
            and type(operation["job_id"]) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", operation["job_id"]) is not None
            and type(operation["request_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", operation["request_sha256"]) is not None,
            "slot snapshot lacks its actual original Runtime operation")
    if delivery == "new_observation":
        require(value["snapshot_replayed"] is False and original is None,
                "a retained Worker observation cannot be claimed as fresh")
    else:
        require(delivery == "original_observation" and type(original) is dict,
                "an original observation must name its previously retained response")
        normalized = copy.deepcopy(response)
        normalized["result"]["observation_delivery"] = original["result"]["observation_delivery"]
        require(normalized == original,
                "same observation ID changed its original snapshot, request or operation")
    return value




def installed_native_slot_process_binding(admission, request):
    """Rebuild the selected native-only process request, not a Worker self-report."""
    profile = json.loads(installed_native_profile_bytes(admission["config"]["hia_worker"]))
    require(not any(value is not None for name, value in profile.items()
                    if name.startswith(("selfhost_", "hosted_scalar_", "typed_scalar_workspace_"))),
            "original native-only snapshot profile required")
    body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_slot_status",
        "arguments": request, "profile_sha256": sha256(encoded(profile)).hexdigest(),
        "catalog_sha256": admission["catalog_sha256"]}
    worker = {**body, "request_sha256": sha256(encoded(body)).hexdigest()}
    key = "hia-agent-" + sha256(encoded({"tool": "hia_slot_status",
        "observation_id": request["observation_id"]})).hexdigest()
    args = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"],
        "--expected-worker-sha256", profile["worker_sha256"],
        "--expected-backend-sha256", profile["backend_sha256"],
        "--expected-catalog-sha256", profile["catalog_sha256"]]
    for root in profile["artifact_roots"]:
        args.extend(["--artifact-root", root])
    args.extend(["--native-helpers-manifest", profile["native_helpers_manifest"],
        "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"])
    params = {"host": profile["host"], "executable": profile["python_executable"], "args": args,
        "cwd": profile["working_directory"],
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": sha256(encoded(request)).hexdigest()},
        "stdin": (encoded(worker) + b"\n").decode("utf-8"),
        "timeout_seconds": profile["timeout_seconds"], "idempotency_key": key,
        "nice": 0, "cpu_quota_percent": 100, "memory_max_bytes": profile["memory_max_bytes"]}
    request_digest = sha256(encoded({name: value for name, value in params.items()
                                    if name != "idempotency_key"})).hexdigest()
    return {"params": params, "worker": worker, "profile": profile}, request_digest


def validate_installed_slot_owner(admission, request, response, job, frozen):
    """Cross-check retained controller facts; this does not attest execution by itself."""
    prepared, request_digest = installed_native_slot_process_binding(admission, request)
    params, worker = prepared["params"], prepared["worker"]
    config, subject = admission["config"], admission["subject"]
    host = config["hosts"][params["host"]]
    operation = response["result"]["observation_operation"]
    job_id = operation["job_id"]
    require(type(job_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job_id),
            "snapshot original job identity is not a bounded name")
    require(operation == {"host": params["host"], "job_id": job_id,
                          "request_sha256": worker["request_sha256"], "report_artifact": None},
            "snapshot operation differs from its original complete Worker request")
    expected_job = {"id": job_id, "host": params["host"], "ssh_target": host["ssh_target"],
        "execution_mode": "operator", "system_jobctl": False, "launch_state": "launched",
        "unit": "hepta-runtime-job-" + job_id,
        "remote_job_dir": host["remote_state_dir"].rstrip("/") + "/jobs/" + job_id,
        "idempotency_key": params["idempotency_key"], "request_digest": request_digest,
        "request_fingerprint": int(request_digest[:16], 16), "executable": params["executable"],
        "args": params["args"], "cwd": params["cwd"], "env_keys": sorted(params["env"])}
    require(type(job) is dict and set(expected_job) <= set(job)
            and encoded({key: job[key] for key in expected_job}) == encoded(expected_job),
            "snapshot JobRecord differs from its complete original process binding")
    authority = {"host": params["host"], "ssh_target": host["ssh_target"],
        "remote_state_dir": host["remote_state_dir"], "execution_mode": "operator",
        "controller_state_dir": config["state_dir"], "worker_state_root": prepared["profile"]["state_root"]}
    require(sha256(encoded(authority)).hexdigest() == admission["binding"]["authority_sha256"],
            "snapshot authority differs from the admitted actual Runtime authority")
    expected = {"schema": "hepta.hia.worker-release-request-owner.v1",
        "owner_key": params["idempotency_key"], "job_id": job_id, "authority": authority,
        "tool": "hia_slot_status", "transport_arguments": request, "prepared": prepared,
        "capture": {"subject_json": (encoded(subject) + b"\n").decode("utf-8"),
                    "subject_sha256": admission["binding"]["subject_sha256"],
                    "profile_json": installed_native_profile_bytes(config["hia_worker"]).decode("utf-8")},
        "lease_subject": {"subject_sha256": admission["binding"]["subject_sha256"],
            "collection_sha256": subject["collection"]["sha256"],
            "inventory_sha256": subject["worker"]["inventory_sha256"],
            "authority_sha256": admission["binding"]["authority_sha256"]}}
    require(type(frozen) is dict and set(frozen) == set(expected) | {"ledger"}
            and encoded({key: frozen[key] for key in expected}) == encoded(expected),
            "snapshot retained release owner differs from request, subject, capture or lease")
    ledger = frozen["ledger"]
    require(type(ledger) is dict and set(ledger) == {"config_path", "config_sha256", "config_json"}
            and ledger["config_path"] == prepared["profile"]["worker_release_ledger_config"]
            and ledger["config_sha256"] == admission["binding"]["ledger_config_sha256"]
                == prepared["profile"]["worker_release_ledger_sha256"]
            and type(ledger["config_json"]) is str
            and sha256(ledger["config_json"].encode("utf-8")).hexdigest() == ledger["config_sha256"],
            "snapshot retained ledger differs from its complete admitted configuration")
    return {"request_digest": request_digest, "request_sha256": worker["request_sha256"],
        "owner_key": params["idempotency_key"], "job_id": job_id,
        "complete_original_process_binding_matched": True,
        "worker_self_report_is_execution_image_proof": False}


def capture_installed_slot_owner_records(admission, job_id, owner_key):
    """Read both original files with no lock creation, initialization or recovery."""
    from tools import hia_worker_release_subject as release
    require(type(job_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job_id)
            and type(owner_key) is str and re.fullmatch(r"hia-agent-[0-9a-f]{64}", owner_key),
            "complete original slot owner names required")
    root = admission["config"]["state_dir"]
    rows, payloads = {}, {}
    deadline = time.monotonic() + 30
    with release.directory(root) as parent:
        root_info = os.fstat(parent)
        for label, path, maximum in (
                ("job", "jobs/" + job_id + ".json", 1 << 20),
                ("release-owner", "hia-worker-release-owners/" + owner_key + ".json", 4 << 20)):
            with release.ordinary(parent, path) as fd:
                row, raw, physical = release._read(fd, maximum, deadline)
                info = os.fstat(fd)
                require(stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                        and info.st_uid == os.geteuid(), "snapshot owner file is not private original storage")
                with release.ordinary(parent, path) as named:
                    require(release._stamp(os.fstat(named)) == physical,
                            "snapshot original owner pathname changed during capture")
            rows[label] = {"path": path, **row, "physical": list(physical)}
            payloads[label] = raw
        with release.directory(root) as named:
            current = os.fstat(named)
            require((current.st_dev, current.st_ino, current.st_mode, current.st_uid) ==
                    (root_info.st_dev, root_info.st_ino, root_info.st_mode, root_info.st_uid),
                    "snapshot original controller directory changed during capture")
    return rows, payloads


def retain_installed_slot_report(transport, admission, request, response, output, journal):
    """Read the original snapshot owner and full Worker stdout; never repeat its call."""
    from tools import hia_worker_release_subject as release
    operation = response["result"]["observation_operation"]
    job_id = operation["job_id"]
    config = admission["config"]
    owner_key = "hia-agent-" + sha256(encoded({
        "tool": "hia_slot_status", "observation_id": request["observation_id"]})).hexdigest()
    rows, payloads = capture_installed_slot_owner_records(admission, job_id, owner_key)
    directory = output / "slot-observation-output"
    directory.mkdir(mode=0o700, exist_ok=True)
    for label, raw in payloads.items():
        with (directory / (job_id + "." + label + ".json")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    write_json(directory / (job_id + ".OWNER_BEFORE.json"), rows)
    owner = release._json(payloads["job"], 1 << 20)
    frozen = release._json(payloads["release-owner"], 4 << 20)
    binding = validate_installed_slot_owner(admission, request, response, owner, frozen)
    status = generic_call(transport, "process_status", {"host": "loopback", "job_id": job_id}, journal)
    require(status.get("job_id") == job_id and status.get("state") == "succeeded"
            and type(status.get("exit_code")) is int and status["exit_code"] == 0
            and status.get("terminal_publication_confirmed") is True,
            "snapshot owner lacks its original confirmed terminal")
    capture = retain_failed_worker_output(transport, job_id, output, journal,
                                         directory_name="slot-observation-output")
    require(capture["status"] == "COMPLETE" and capture["streams"]["stderr"]["retained_bytes"] == 0,
            "original snapshot Worker stdout must be complete and stderr empty")
    worker = json.loads((output / "slot-observation-output" /
                        capture["streams"]["stdout"]["path"]).read_bytes())
    profile_sha = sha256(installed_native_profile_bytes(config["hia_worker"])).hexdigest()
    body = {"schema": "hia-agent-worker-request-v1", "tool": "hia_slot_status",
        "arguments": request, "profile_sha256": profile_sha,
        "catalog_sha256": admission["catalog_sha256"]}
    request_sha = sha256(encoded(body)).hexdigest()
    raw_response = copy.deepcopy(response)
    raw_response["result"]["observation_delivery"] = "worker_observation"
    raw_response["result"]["observation_operation"] = None
    require(worker.get("schema") == "hia-agent-worker-report-v1" and worker.get("complete") is True
            and worker.get("tool") == "hia_slot_status" and worker.get("profile_sha256") == profile_sha
            and worker.get("request_sha256") == request_sha == operation["request_sha256"]
            and worker.get("response") == raw_response
            and all(worker.get(name) == pin for name, pin in admission["subject"]["identity"].items()),
            "original snapshot Worker bytes lost request, installation or delivery binding")
    after_rows, after_payloads = capture_installed_slot_owner_records(admission, job_id, owner_key)
    write_json(directory / (job_id + ".OWNER_AFTER.json"), after_rows)
    for label, raw in after_payloads.items():
        with (directory / (job_id + "." + label + ".after.json")).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    require(after_rows == rows and after_payloads == payloads,
            "snapshot original owner or JobRecord changed across full output retention")
    return {"owner": owner, "release_owner": frozen, "owner_binding": binding,
            "owner_capture": rows, "status": status, "capture": capture, "worker": worker}


def run_installed_native_scene(args, selection):
    """Run the original tool Session against one already-installed native release.

    This is an explicit mode of this existing integration entry. It does not
    install a package, initialize a ledger, create an SSH service, repair an
    uncertain owner, or activate a provider. Its data controls never enter it.
    """
    os.umask(0o077)
    runner_root = Path(os.environ["RUNNER_TEMP"]).resolve()
    output = args.output.resolve()
    require(output.parent == runner_root,
            "installed-native evidence must use a new direct child of RUNNER_TEMP")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    runtime, hepta, runtime_source = (path.resolve() for path in (
        args.runtime, args.hepta, args.runtime_source))
    report = {"schema": "hepta.runtime.installed-native-worker-scene.v1",
        "status": "STARTED", "checks": {}, "transport_sessions": [],
        "scope": {"entry": "existing_native_Worker_and_local_Service",
            "transport": "original_stdio_MCP_and_operator_process_owner",
            "installation_performed": False, "ledger_initialized": False,
            "production_deployed": False, "whole_worker_qualification": False,
            "current_Core_compiler_activated": False,
            "fresh_model_learning_test": False, "net_optimization_benefit_proved": False}}
    started = time.monotonic_ns()
    journal = (output / "calls.jsonl").open("xb")
    held = ExitStack()
    transport = client = slot_client = consumer = None
    environment = clean_environment()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    snapshots = {}

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        if client is not None:
            report["calls"] = client.records
        if slot_client is not None:
            report["slot_calls"] = slot_client.records
        if consumer is not None:
            report["native_service_calls"] = consumer.records
            report["native_service_outcome_unresolved"] = consumer.blocked
        write_json(output / "report.json", report)

    def check_sources():
        require([source_import_inventory(root) for root in (hepta, runtime_source)]
                == report["python_source_imports"]
                and digest(runtime) == report["runtime_binary_sha256"],
                "selected source imports or the Runtime binary changed")

    def raw_call(tool, arguments):
        check_sources()
        verify_service()
        record(journal, {"phase": "installed_native_rpc_intent", "tool": tool,
                         "arguments": copy.deepcopy(arguments)})
        response = transport.call(tool, arguments)
        record(journal, {"phase": "installed_native_rpc_response", "tool": tool,
                         "arguments": copy.deepcopy(arguments), "response": response})
        verify_service()
        check_sources()
        return response

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({"initialize": transport.initialized,
                "protocol": transport.protocol_records, "stderr": transport.stderr()})
            transport.close()
            transport = None

    try:
        save()
        report["sources"] = {
            "runtime": source_identity(runtime_source, args.expected_runtime_source),
            "hepta": source_identity(hepta, args.expected_hepta_source)}
        report["runtime_binary_sha256"] = digest(runtime)
        report["client_sha256"] = digest(__file__)
        report["python"] = {"executable": sys.executable, "version": sys.version}
        report["python_source_imports"] = prepare_source_imports(
            [hepta, runtime_source], private / "qualification-import-cache")
        sys.path.insert(0, str(hepta))
        admission = admit_installed_native_inputs(hepta, runtime_source,
            args.cold_report.resolve(), selection, runner_root=runner_root)
        report["admission"] = admission
        profile = admission["config"]["hia_worker"]
        for path in (admission["subject"]["worker"]["installation_root"],
                     admission["config"]["state_dir"], profile["state_root"],
                     *profile["artifact_roots"]):
            selected_path = Path(path)
            require(not any(selected_path.is_relative_to(owned)
                            or owned.is_relative_to(selected_path)
                            for owned in (output, private)),
                    "evidence and its private import cache cannot alias release or mutable state")
        service, verify_service = capture_installed_native_service(hepta, admission, held)
        report["native_service"] = service
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        campaign = sha256(encoded({"schema": "hepta.runtime.installed-native-campaign.v1",
            "sources": report["sources"], "runtime_binary_sha256": report["runtime_binary_sha256"],
            "inputs_sha256": selection["sha256"], "binding": admission["binding"]})).hexdigest()
        binding = campaign_binding("installed-native-" + campaign)
        report["campaign"] = binding
        transport, report["tools_list_binding"] = open_installed_native_transport(
            runtime, runtime_source, hepta, output, admission, environment, check_sources)
        catalog = hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        slot_client = ToolClient(raw_call, catalog_path=catalog,
                                 journal=lambda item: record(journal, {"lane": "slot", **item}))
        consumer = InstalledNativeLeaseConsumer(transport, admission, service, campaign,
                                               output, journal, verify_service)

        def snapshot(label, *, original=None):
            observation_id = "installed-slot/" + sha256(encoded({
                "campaign": campaign, "observation": label})).hexdigest()
            arguments = {"catalog_sha256": admission["catalog_sha256"],
                "observation_id": observation_id, "target_slot": binding["target_slot"]}
            response = slot_client.call("hia_slot_status", arguments)
            value = installed_native_slot_result(response, arguments,
                delivery="original_observation" if original is not None else "new_observation",
                original=original)
            if original is None:
                snapshots[label] = {"arguments": arguments, "response": copy.deepcopy(response)}
            report["snapshots"] = snapshots
            save()
            return value, response

        initial, initial_response = snapshot("before-adoption")
        require(initial["current"] == {"generation": "0", "epoch": "0"}
                and initial["active_artifact"] is None and initial["context"] is None
                and initial["in_flight_leases"] == 0,
                "fixed campaign slot is not initially empty; observe its existing requests")
        service_initial = consumer.result("inspect", slot=binding["target_slot"])
        require(service_initial == {name: initial[name] for name in (
                    "target_slot", "current", "active_artifact", "context",
                    "in_flight_leases", "snapshot_is_adoption_authority")},
                "actual local Service and public slot ledger disagree")
        rollback_seen = False

        def checked_call(tool, arguments):
            nonlocal rollback_seen
            if tool != "hia_rollback":
                return raw_call(tool, arguments)
            require(not rollback_seen and arguments["target_slot"] == binding["target_slot"],
                    "only the original Session rollback is selected")
            rollback_seen = True
            # Original Session supplies the actual adoption receipt's CAS. The
            # new observations are cross-checks and never create that authority.
            adopted, _ = snapshot("after-adoption")
            require(adopted["current"] == arguments["expected_current"]
                    and adopted["active_artifact"] is not None
                    and adopted["in_flight_leases"] == 0,
                    "adopted slot does not match the original rollback CAS")
            old = consumer.result("acquire", slot=binding["target_slot"])
            require(type(old) is dict and set(old) == {"id", "slot", "generation", "artifact"}
                    and old["slot"] == binding["target_slot"]
                    and old["generation"] == adopted["current"]["generation"]
                    and old["artifact"] == adopted["active_artifact"],
                    "native acquired lease is not bound to the adopted generation")
            invocation_matches(consumer.result("invoke", lease=old, arguments=[9]), old)
            current, _ = snapshot("lease-held")
            require(current["current"] == adopted["current"]
                    and current["active_artifact"] == old["artifact"]
                    and current["in_flight_leases"] == 1,
                    "actual held lease is absent from the native slot snapshot")
            snapshot("before-adoption", original=initial_response)
            response = raw_call(tool, arguments)
            report["original_rollback_response"] = copy.deepcopy(response)
            save()
            # An UNKNOWN reply returns directly to the original ToolClient,
            # which records it and stops. No later invoke/release is attempted.
            if response.get("status") != "completed":
                return response
            rollback = response["result"]
            require(rollback["current"]["generation"] == arguments["retained_generation"],
                    "rollback did not select its original retained generation")
            invocation_matches(consumer.result("invoke", lease=old, arguments=[9]), old)
            following = consumer.result("acquire", slot=binding["target_slot"])
            require(type(following) is dict
                    and set(following) == {"id", "slot", "generation", "artifact"}
                    and following["slot"] == old["slot"] and following["id"] != old["id"]
                    and following["generation"] == rollback["current"]["generation"]
                    and following["artifact"] != old["artifact"],
                    "new native lease did not follow the actual rollback")
            invocation_matches(consumer.result("invoke", lease=following, arguments=[9]), following)
            rolled, _ = snapshot("after-rollback")
            require(rolled["current"] == rollback["current"]
                    and rolled["active_artifact"] == following["artifact"]
                    and rolled["in_flight_leases"] == 2,
                    "native snapshot lost one of the two retained-generation leases")
            released = [consumer.result("release", lease=lease) for lease in (old, following)]
            require(all(value.get("released") is True and value.get("artifact_retained") is True
                        and value.get("generation") == lease["generation"]
                        for value, lease in zip(released, (old, following))),
                    "original lease release must retain both native artifacts")
            refused = consumer.call("invoke", lease=old, arguments=[9])
            require(refused["ok"] is False and refused["error"]["code"] == "E_HIA_LEASE",
                    "released native lease was accepted or failed in a different domain")
            final, _ = snapshot("after-release")
            require(final["current"] == rollback["current"]
                    and final["active_artifact"] == following["artifact"]
                    and final["in_flight_leases"] == 0,
                    "completed release is not reflected by the native slot ledger")
            report["native_leases"] = {"held": old, "following": following,
                "releases": released, "released_invoke": refused}
            report["checks"]["native_old_lease_survives_and_new_lease_follows_rollback"] = True
            return response

        client = ToolClient(checked_call, catalog_path=catalog,
                            journal=lambda item: record(journal, {"lane": "session", **item}))
        session = Session(client, prefix=binding["request_prefix"])
        require(session.catalog_sha256 == admission["catalog_sha256"],
                "actual installed manifest does not match its selected C703 catalogue")
        report["scenario"] = scripted_loop(session, target_slot=binding["target_slot"])
        require(rollback_seen and report["checks"].get(
                    "native_old_lease_survives_and_new_lease_follows_rollback") is True,
                "original tool Session did not finish the selected lease/rollback route")
        held_snapshot = snapshots["lease-held"]
        report["held_observation_original"] = retain_installed_slot_report(
            transport, admission, held_snapshot["arguments"], held_snapshot["response"], output, journal)
        before_restart = job_ids(transport, journal)
        close_transport()
        transport, restarted = open_installed_native_transport(runtime, runtime_source,
            hepta, output, admission, environment, check_sources)
        consumer.transport = transport
        retained, original_response = snapshot("lease-held", original=held_snapshot["response"])
        after_restart = job_ids(transport, journal)
        require(retained["in_flight_leases"] == 1 and before_restart == after_restart,
                "controller restart changed the original snapshot or launched another owner")
        report["restart"] = {"tools_list_binding": restarted,
            "job_inventory_before": before_restart, "job_inventory_after": after_restart,
            "original_observation": original_response}
        names = sorted({row["tool"] for row in client.records + slot_client.records})
        require(names == sorted(INSTALLED_NATIVE_TOOLS),
                "this exact installed-native scene did not consume all twelve tools")
        report["tool_names_observed"] = names
        verify_service(full_inventory=True)
        check_sources()
        after_admission = admit_installed_native_inputs(hepta, runtime_source,
            args.cold_report.resolve(), selection, runner_root=runner_root)
        require(after_admission == admission, "immutable original release inputs changed during the scene")
        require({"runtime": source_identity(runtime_source, args.expected_runtime_source),
                 "hepta": source_identity(hepta, args.expected_hepta_source)} == report["sources"],
                "selected full Git source changed during the scene")
        report["checks"].update(actual_twelve_tools_same_installed_release=True,
            original_snapshot_and_owner_preserved_after_restart=True,
            complete_original_admission_inputs_unchanged=True)
        report["status"] = "PASS"
    except BaseException as exc:
        report.update(status="HOLD", error_type=type(exc).__name__, error=str(exc),
                      traceback=traceback.format_exc())
    finally:
        # This mode borrows a real installation/controller. In particular it
        # never cancels jobs, releases uncertain leases, retires generations or
        # initializes/reconciles a journal as exception cleanup.
        errors = []
        for label, close in (("MCP", close_transport), ("input descriptors", held.close)):
            try:
                close()
            except BaseException as exc:
                errors.append(label + ": " + str(exc))
        report["cleanup_errors"] = errors
        if errors:
            report["status"] = "HOLD"
        save()
        journal.close()
    print(json.dumps({"status": report["status"], "output": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--runtime-source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--cold-report", type=Path, required=True)
    parser.add_argument("--installed-native-inputs", type=Path,
                        help="Explicit existing native installation input manifest; no install/init")
    parser.add_argument("--installed-native-inputs-sha256",
                        help="Complete raw SHA256 of the original installed-native input manifest")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--selfhost-object-producer", action="store_true",
                        help="Also qualify the pinned standalone selfhost object path")
    parser.add_argument("--selfhost-scalar-shared-producer", action="store_true",
                        help="Also qualify explicit pure-u8 scalar shared delivery and independent proof")
    parser.add_argument("--selfhost-scalar-shared-execution", action="store_true",
                        help="Also qualify explicit scalar shared evaluate/adopt/lease/rollback execution")
    parser.add_argument("--selfhost-scalar-leaf-execution", action="store_true",
                        help="Also qualify explicit HIA-owned leaf plans, proof and bounded execution")
    parser.add_argument("--hosted-arm64-objects", action="store_true",
                        help="Also qualify both administrator-selected ARM64 object-only MCP paths")
    parser.add_argument("--hosted-arm64-object-proofs", action="store_true",
                        help="Also qualify installed, explicitly selected ARM64 supplied-object proofs")
    parser.add_argument("--hosted-arm64-native-owners", action="store_true",
                        help="Also qualify explicit HIA scalar lowering/container owners and optional supplied-object proofs")
    parser.add_argument("--hosted-arm64-native-core-owners", action="store_true",
                        help="Also qualify explicit v2 HIA Core admission plus the two retained ARM byte owners")
    parser.add_argument("--hosted-arm64-native-json-core-owners", action="store_true",
                        help="Also qualify explicit v3 raw JSON/Core/packet plus the three retained native ARM owners")
    for field in TYPED_WORKSPACE_FIELDS:
        parser.add_argument("--" + field.replace("_", "-"),
            help="Explicit three-owner Typed compile-only selection; all seven fields are required")
    args = parser.parse_args(argv)
    typed_selection = typed_workspace_selection(args)
    require(not args.selfhost_scalar_leaf_execution or args.selfhost_scalar_shared_execution,
            "native leaf qualification retains every original object/shared/execution control")
    require(not args.selfhost_scalar_shared_execution or args.selfhost_scalar_shared_producer,
            "execution qualification retains the original compile/prove-only shared control")
    require(not args.selfhost_scalar_shared_producer or args.selfhost_object_producer,
            "shared qualification retains the original object-only control scenario")
    require(not args.hosted_arm64_object_proofs or args.hosted_arm64_objects,
            "ARM object proof qualification requires both original Core-only target scenarios")
    require(not args.hosted_arm64_native_owners or args.hosted_arm64_object_proofs,
            "native ARM owner qualification retains all original hosted Core-only and installed proof scenarios")
    require(not args.hosted_arm64_native_core_owners or args.hosted_arm64_native_owners,
            "Core composition qualification retains the original v1 two-owner and hosted scenarios")
    require(not args.hosted_arm64_native_json_core_owners or args.hosted_arm64_native_core_owners,
            "six-owner qualification retains every original v2, v1 and hosted ARM scenario")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "joint qualification requires Python -I -B")
    require(args.allow_disposable_sshd and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "this test requires an explicitly authorized disposable GitHub-hosted runner")
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "the selected image contract is Linux x86_64 LP64")
    installed_selection = installed_native_selection(args)
    if installed_selection is not None:
        return run_installed_native_scene(args, installed_selection)
    os.umask(0o077)
    output = args.output.resolve()
    require(output.is_relative_to(Path(os.environ["RUNNER_TEMP"]).resolve()),
            "evidence must live in this runner's temporary directory")
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.hia-native-helper-integration.v1",
              "status": "STARTED", "checks": {}, "transport_sessions": [],
              "scope": {"transport": "actual_stdio_mcp_to_existing_owner_over_loopback_openssh",
                        "native_helpers": ["HEPTA_HIA_AGENT_IDENTITY_MANIFEST"],
                        "worker_json_and_journal": "hosted_python",
                        "production_deployed": False,
                        "whole_worker_native": False,
                        "fresh_model_learning_test": False,
                        "net_optimization_benefit_proved": False}}
    journal = (output / "calls.jsonl").open("xb")
    ssh = transport = consumer = client = None
    selfhost_client = None
    selfhost_shared_client = None
    selfhost_execution_client = None
    typed_workspace_client = None
    execution_consumer = None
    selfhost_leaf_client = None
    selfhost_leaf_execution_client = None
    leaf_execution_consumer = None
    hosted_clients = []
    config_path = None
    cleanup_errors = []
    started = time.monotonic_ns()
    env = clean_environment()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    runtime = args.runtime.resolve()
    hepta = args.hepta.resolve()
    runtime_source = args.runtime_source.resolve()
    state_root = private / "worker-state"
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        if client is not None:
            report["calls"] = client.records
        write_json(output / "report.json", report)

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({
                "initialize": transport.initialized, "protocol": transport.protocol_records,
                "stderr": transport.stderr()})
            transport.close()
            transport = None
            save()

    def open_transport(config_path):
        check_import_sources()
        from tools.hia_agent_native_transport import MCPStdio
        return MCPStdio([str(runtime), "mcp", "--path", str(output),
                         "--runtime-config", str(config_path)],
                        cwd=runtime_source, env=ssh.env, timeout=180)

    def check_import_sources():
        observed = [source_import_inventory(root) for root in (hepta, runtime_source)]
        require(observed == report["python_source_imports"],
                "Python import sources changed during qualification")

    def checked_call(tool, arguments):
        check_import_sources()
        response = transport.call(tool, arguments)
        check_import_sources()
        return response

    try:
        save()
        report["sources"] = {
            "runtime": source_identity(runtime_source, args.expected_runtime_source),
            "hepta": source_identity(hepta, args.expected_hepta_source)}
        report["runtime_binary_sha256"] = digest(runtime)
        report["client_sha256"] = digest(__file__)
        report["python"] = {"executable": sys.executable, "version": sys.version}
        report["python_source_imports"] = prepare_source_imports(
            [hepta, runtime_source], private / "qualification-import-cache")
        sys.path.insert(0, str(hepta))
        compiler, cold_bytes, report["cold_source_binding"] = admit_cold_compiler(
            hepta, args.cold_report)
        from tools.build_hia_agent_identity import build
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        manifest = build(output / "native-helper", compiler, args.cold_report.resolve())
        bundle = output / "native-helpers.json"
        write_json(bundle, {"schema": "hepta.hia.native-helpers.v1",
            "target": "linux-x86_64-lp64", "abi": "hia-byte-six-argument-v1",
            "helpers": [{"selector": "HEPTA_HIA_AGENT_IDENTITY_MANIFEST",
                         "manifest_path": str(manifest), "manifest_sha256": digest(manifest)}]})
        bundle_sha = digest(bundle)
        worker_command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--installation-manifest", "--native-helpers-manifest", str(bundle),
            "--expected-native-helpers-sha256", bundle_sha]
        installed = subprocess.run(worker_command, cwd=hepta, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        (output / "installation.stdout.json").write_bytes(installed.stdout)
        (output / "installation.stderr.log").write_bytes(installed.stderr)
        require(installed.returncode == 0, "real worker rejected the installed native helper")
        pins = json.loads(installed.stdout)
        require(pins["native_helpers_sha256"] == bundle_sha, "installation omitted selected helper")
        require(pins["catalog_sha256"] == digest(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
                == digest(runtime_source / "src/mcp/hia_tool_catalog.json"),
                "Runtime and Hepta do not share exactly the same catalog bytes")
        report["installation"] = pins
        report["cold_report_sha256"] = sha256(cold_bytes).hexdigest()
        report["native_build"] = json.loads((manifest.parent / "build.json").read_bytes())
        report["checks"]["common_catalog_and_native_installation"] = True
        save()

        ssh = DisposableSSH(private, output, env)
        ssh.start()
        config = {"state_dir": str(private / "controller-state"),
            "controller_workspace_roots": [str(output)],
            "hosts": {"loopback": {
                "execution_mode": "operator", "ssh_target": ssh.target,
                "platform": "linux", "remote_state_dir": str(private / "owner-state"),
                "allow_execute": True, "allow_write": True, "allow_job_network": True,
                "allow_detached_fallback": False,
                "allowed_read_path_prefixes": [str(hepta), str(output), str(private),
                                                str(Path(sys.executable).parent), "/usr/bin"],
                "allowed_write_path_prefixes": [str(private), str(output)]}},
            "hia_worker": {"host": "loopback", "python_executable": sys.executable,
                "working_directory": str(hepta), "state_root": str(state_root),
                "artifact_roots": [str(inputs)], **pins,
                "native_helpers_manifest": str(bundle),
                "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        config_path = output / "runtime-config.json"
        write_json(config_path, config)
        consumer = Consumer(
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--consumer",
             "--hepta", str(hepta), "--bundle", str(bundle), "--bundle-sha256", bundle_sha,
             "--state-root", str(state_root), "--artifact-root", str(inputs),
             "--import-cache", str(private / "consumer-import-cache")],
            cwd=hepta, env=ssh.env, output=output, journal=journal)
        probe = consumer.result("probe")
        require(probe == {"u64_max": 18446744073709551615, "u64_overflow": None,
                          "lowercase_digest": True, "uppercase_digest": False,
                          "installation": pins}, "native identity byte guards did not execute as specified")
        report["native_identity_probe"] = probe
        report["checks"]["actual_identity_image_accept_and_reject"] = True
        transport = open_transport(config_path)
        listing = transport.list_tools()
        report["tools_list"] = listing
        sys.path.insert(0, str(runtime_source / "deploy"))
        from hia_mcp_catalog import freeze, verify_native
        verify_native(listing)
        frozen_contract = json.loads(
            (runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        require(frozen_contract == freeze(), "frozen HIA family contract differs from registered tools")
        report["checks"]["actual_tools_list_and_frozen_family_contract_match"] = True
        catalog_path = hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        report["runtime_catalog_crosscheck"] = runtime_catalog_crosscheck(runtime_source, catalog_path.read_bytes())
        report["runtime_catalog_crosscheck"]["source_pair"] = report["sources"]
        write_json(output / "runtime-catalog-crosscheck.json", report["runtime_catalog_crosscheck"])
        report["checks"]["reviewed_and_current_runtime_catalog_original_controls"] = True
        save()
        expected_tools = {tool["name"] for tool in json.loads(catalog_path.read_bytes())["tools"]}
        require(expected_tools <= {tool["name"] for tool in listing}, "MCP omitted registered HIA tools")
        lease_evidence = {}

        def qualified_call(tool, arguments):
            if tool != "hia_rollback":
                return checked_call(tool, arguments)
            lease = consumer.result("acquire", slot=arguments["target_slot"])
            require(lease["generation"] == arguments["expected_current"]["generation"],
                    "consumer did not pin the currently adopted generation")
            before = consumer.result("invoke", lease=lease)
            invocation_matches(before, lease)
            response = checked_call(tool, arguments)
            require(response["status"] == "completed", "MCP rollback was not completed")
            retained = consumer.result("invoke", lease=lease)
            invocation_matches(retained, lease)
            following = consumer.result("acquire", slot=arguments["target_slot"])
            require(following["generation"] == arguments["retained_generation"]
                    and following["artifact"] != lease["artifact"],
                    "new lease did not observe the retained baseline after rollback")
            after = consumer.result("invoke", lease=following)
            invocation_matches(after, following)
            released = consumer.result("release", lease=lease)
            following_released = consumer.result("release", lease=following)
            require(released["released"] is True and following_released["released"] is True,
                    "consumer lease release was not durable")
            refused = consumer.call("invoke", lease=lease)
            require(refused.get("ok") is False
                    and refused.get("error", {}).get("code") == "E_HIA_LEASE",
                    "released lease remained callable")
            lease_evidence.update(before=before, retained_after_rollback=retained,
                                  following_generation=after, released=released,
                                  released_lease_refusal=refused)
            report["lease_consumption"] = lease_evidence
            save()
            return response

        client = ToolClient(qualified_call, catalog_path=catalog_path,
                            journal=lambda event: record(journal, event))
        campaign = campaign_binding("native-helper-" + args.expected_runtime_source[:12]
                                    + "-" + args.expected_hepta_source[:12])
        report["campaign"] = campaign
        session = Session(client, prefix=campaign["request_prefix"])
        report["scenario"] = scripted_loop(session, target_slot=campaign["target_slot"])
        require(len(lease_evidence) > 0, "scripted qualification did not exercise a consumer lease")
        report["checks"]["eleven_tool_scripted_loop"] = True
        report["checks"]["native_lease_survives_rollback_and_release_refuses"] = True
        save()

        original = next(row for row in client.records if row["tool"] == "hia_artifact"
                        and row.get("response", {}).get("status") == "completed")
        ids_before = job_ids(transport, journal)
        owner_key = "hia-agent-" + sha256(encoded(
            {"tool": original["tool"], "key": original["arguments"]["request_key"]})).hexdigest()
        records = [json.loads(path.read_bytes())
                   for path in (private / "controller-state" / "jobs").glob("*.json")]
        matching = [row for row in records if row.get("idempotency_key") == owner_key]
        require(len(matching) == 1, "original mutation must have one durable owner record")
        owner = matching[0]
        require(owner["id"] in ids_before, "MCP inventory omitted the original operation")
        report["original_operation"] = owner
        retained_output = generic_call(transport, "process_read",
            {"host": "loopback", "job_id": owner["id"], "limit": 16384}, journal)
        require(retained_output.get("job_id") == owner["id"]
                and retained_output.get("stdout", {}).get("eof") is True
                and retained_output["stdout"].get("offset") == 0,
                "original worker report was not retained completely")
        retained_report = json.loads(bytes.fromhex(retained_output["stdout"]["bytes_hex"]))
        expected_profile_sha = sha256(encoded(config["hia_worker"])).hexdigest()
        bound_request = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
                         "arguments": original["arguments"], "profile_sha256": expected_profile_sha,
                         "catalog_sha256": pins["catalog_sha256"]}
        expected_request_sha = sha256(encoded(bound_request)).hexdigest()
        require(retained_report.get("schema") == "hia-agent-worker-report-v1"
                and retained_report.get("complete") is True
                and retained_report.get("request_sha256") == expected_request_sha
                and retained_report.get("profile_sha256") == expected_profile_sha
                and retained_report.get("tool") == original["tool"]
                and retained_report.get("response") == original["response"]
                and all(retained_report.get(key) == value for key, value in pins.items()),
                "retained worker report lost its original request, profile or native-image binding")
        report["retained_original_worker_report"] = retained_report
        report["checks"]["actual_request_profile_and_helper_bound_report_retained"] = True
        close_transport()
        transport = open_transport(config_path)
        replay = checked_call(original["tool"], original["arguments"])
        require(replay == original["response"], "restart replay changed the original domain response")
        require(job_ids(transport, journal) == ids_before, "restart replay launched a second job")
        observation = generic_call(transport, "process_status",
            {"host": "loopback", "job_id": owner["id"]}, journal)
        require(observation.get("job_id") == owner["id"]
                and observation.get("state") == "succeeded"
                and observation.get("exit_code") == 0
                and observation.get("terminal_publication_confirmed") is True,
                "the original completed job lacks a bound terminal owner observation")
        report["old_operation_observation"] = observation
        report["replayed_response"] = replay
        report["checks"]["restart_exact_replay_without_new_job"] = True
        report["checks"]["old_operation_observed_through_native_owner"] = True
        save()

        close_transport()
        wrong = copy.deepcopy(config)
        wrong["hia_worker"]["native_helpers_sha256"] = "0" * 64 if bundle_sha != "0" * 64 else "1" * 64
        wrong_path = output / "wrong-native-pin-config.json"
        write_json(wrong_path, wrong)
        transport = open_transport(wrong_path)
        wrong_arguments = {"section": "manifest"}
        unknown = checked_call("hia_describe", wrong_arguments)
        require(unknown.get("status") == "unknown"
                and unknown.get("error", {}).get("retry_action") == "observe_original"
                and isinstance(unknown.get("operation", {}).get("job_id"), str),
                "wrong helper pin must retain an UNKNOWN original operation")
        unknown_ids = job_ids(transport, journal)
        repeated = checked_call("hia_describe", wrong_arguments)
        require(repeated.get("operation") == unknown["operation"]
                and repeated.get("status") == "unknown"
                and job_ids(transport, journal) == unknown_ids,
                "same failed request launched another job or lost UNKNOWN")
        close_transport()
        transport = open_transport(wrong_path)
        after_restart = checked_call("hia_describe", wrong_arguments)
        require(after_restart.get("operation") == unknown["operation"]
                and after_restart.get("status") == "unknown"
                and job_ids(transport, journal) == unknown_ids,
                "UNKNOWN operation identity changed across runtime restart")
        failed_observation = generic_call(transport, "process_status",
            {"host": "loopback", "job_id": unknown["operation"]["job_id"]}, journal)
        require(failed_observation.get("job_id") == unknown["operation"]["job_id"]
                and failed_observation.get("state") == "failed"
                and failed_observation.get("exit_code") == 2
                and failed_observation.get("terminal_publication_confirmed") is True,
                "wrong-pin failure lacks a confirmed original worker exit")
        failed_output = generic_call(transport, "process_read",
            {"host": "loopback", "job_id": unknown["operation"]["job_id"], "limit": 16384},
            journal)
        report["wrong_pin_original_failure"] = {"response": unknown,
            "repeat": repeated, "after_restart": after_restart,
            "owner_status": failed_observation, "owner_output": failed_output}
        report["checks"]["wrong_pin_unknown_keeps_original_job_across_restart"] = True

        if args.selfhost_object_producer:
            close_transport()
            check_import_sources()
            from tools.build_hia_core_json_cli import build as build_selfhost_compiler
            executable = build_selfhost_compiler(output / "selfhost-compiler", compiler,
                args.cold_report.resolve(), output_profile="elf")
            compiler_manifest_path = executable.parent / "compiler-manifest.json"
            compiler_manifest = json.loads(compiler_manifest_path.read_bytes())
            compiler_manifest_sha = digest(compiler_manifest_path)
            require(compiler_manifest["cold_report_sha256"] == report["cold_report_sha256"]
                    and compiler_manifest["compiler_sha256"] == report["cold_source_binding"]["compiler_sha256"]
                    and compiler_manifest["executable_sha256"] == digest(executable),
                    "selfhost compiler was not built from this admitted cold B3")
            selected_command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                "--installation-manifest", "--selfhost-compiler-manifest", str(compiler_manifest_path),
                "--selfhost-compiler-sha256", compiler_manifest_sha]
            selected = subprocess.run(selected_command, cwd=hepta, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            (output / "selfhost-installation.stdout.json").write_bytes(selected.stdout)
            (output / "selfhost-installation.stderr.log").write_bytes(selected.stderr)
            require(selected.returncode == 0, "real worker rejected the cold-built selfhost compiler")
            selected_pins = json.loads(selected.stdout)
            require(set(selected_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and selected_pins["worker_sha256"] == pins["worker_sha256"]
                    and selected_pins["catalog_sha256"] == pins["catalog_sha256"]
                    and selected_pins["backend_sha256"] != pins["backend_sha256"],
                    "selfhost selection lost the common source or separate producer identity")
            selfhost_config = copy.deepcopy(config)
            selfhost_config["state_dir"] = str(private / "selfhost-controller-state")
            selfhost_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "selfhost-owner-state")
            selfhost_config["hia_worker"].update(selected_pins,
                state_root=str(private / "selfhost-worker-state"),
                selfhost_compiler_manifest=str(compiler_manifest_path),
                selfhost_compiler_sha256=compiler_manifest_sha)
            selfhost_config["hia_worker"].pop("native_helpers_manifest")
            selfhost_config["hia_worker"].pop("native_helpers_sha256")
            selfhost_config_path = output / "selfhost-runtime-config.json"
            write_json(selfhost_config_path, selfhost_config)
            transport = open_transport(selfhost_config_path)
            verify_native(transport.list_tools())
            selfhost_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            selfhost = {"installation": selected_pins, "compiler_manifest_sha256": compiler_manifest_sha,
                "compiler_manifest": compiler_manifest,
                "compiler_build": json.loads((executable.parent / "build.json").read_bytes()),
                "calls": selfhost_client.records,
                "scope": {"output_kind": "object", "codegen": "canonical",
                    "independent_machine_refinement_proved": False,
                    "mcp_shared_evaluate_or_adopt_qualified": False}}
            report["selfhost_object"] = selfhost
            selected_session = Session(selfhost_client, prefix=campaign["request_prefix"] + "-selfhost")
            require(selected_session.manifest["installation"] == selected_pins,
                    "MCP discovery lost the selfhost installation selection")
            backend = selected_session.read_json(selected_session.manifest["profile_manifests"]["backend"])
            require(backend["output_kinds"] == ["object"]
                    and backend["core_schemas"] == ["hepta.hia.program.v8"]
                    and backend["object_emission_external_tool"] is True
                    and backend["object_emission_tool"] == "operator-pinned HIA selfhost compiler"
                    and backend["external_assembler_used"] is False,
                    "selfhost discovery advertised a different producer scope")
            example = selected_session.read_json(selected_session.manifest["resources"]["examples"])
            require(example["core"]["schema"] == "hepta.hia.program.v8",
                    "selfhost discovery did not supply an explicit v8 example")
            selected_session.freeze(example["workload"])
            candidate = selected_session.import_program(example["core"])
            admitted = selected_session.verify(candidate)
            require(len(admitted["checks"]) == 1 and admitted["checks"][0]["claim"] == "core_admission"
                    and admitted["checks"][0]["status"] == "proved",
                    "selfhost discovery example did not receive Core admission")
            emitted = selected_session.emit(candidate,
                receipts=[admitted["verification_receipt"]], kind="object")
            encoded_object = selected_session.encoding(candidate, emitted)
            receipt = selected_session.read_json(emitted["build_receipt"])
            data = selected_session.read(emitted["native_artifact"])
            validate_selfhost_object_capture(emitted, receipt, encoded_object, data,
                pins=selected_pins, producer=backend["producer"], manifest=compiler_manifest,
                manifest_sha256=compiler_manifest_sha, cold_report_sha256=report["cold_report_sha256"])
            require(selected_session.read(receipt["object_artifact"]) == data,
                    "selfhost retained object differs from its emitted artifact")
            selfhost.update(discovery=selected_session.discovery, backend=backend,
                example=example, candidate=candidate, core_admission=admitted,
                emission=emitted, encoding=encoded_object, build_receipt=receipt,
                object_sha256=sha256(data).hexdigest(), object_bytes=len(data))
            object_path = output / "selfhost-object.o"
            object_path.write_bytes(data)
            report["checks"]["selfhost_cold_B3_installed_through_actual_MCP_and_SSH"] = True
            report["checks"]["selfhost_object_receipt_and_same_producer_encoding"] = True
            save()
            check_import_sources()
            selfhost["object_consumer"] = execute_selfhost_identity_object(example["core"], data,
                object_path=object_path, output=output, private=private, hepta=hepta,
                manifest_path=compiler_manifest_path, manifest_sha256=compiler_manifest_sha,
                receipt=receipt, environment=env)
            report["checks"]["selfhost_MCP_object_matches_public_CLI_object"] = True
            report["checks"]["selfhost_MCP_object_executed_all_256_u8_inputs"] = True
            save()


        if args.selfhost_scalar_shared_producer:
            close_transport()
            check_import_sources()
            shared_command = [*selected_command, "--selfhost-delivery-profile", SELFHOST_SCALAR_SHARED_DELIVERY]
            selected = subprocess.run(shared_command, cwd=hepta, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            (output / "selfhost-shared-installation.stdout.json").write_bytes(selected.stdout)
            (output / "selfhost-shared-installation.stderr.log").write_bytes(selected.stderr)
            require(selected.returncode == 0, "worker rejected the explicit scalar shared selection")
            shared_pins = json.loads(selected.stdout)
            require(set(shared_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and shared_pins["worker_sha256"] == selected_pins["worker_sha256"]
                    and shared_pins["catalog_sha256"] == selected_pins["catalog_sha256"]
                    and shared_pins["backend_sha256"] != selected_pins["backend_sha256"],
                    "shared delivery did not retain source pins and distinct selected backend")
            shared_config = copy.deepcopy(selfhost_config)
            shared_config["state_dir"] = str(private / "selfhost-shared-controller-state")
            shared_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "selfhost-shared-owner-state")
            shared_config["hia_worker"].update(shared_pins,
                state_root=str(private / "selfhost-shared-worker-state"),
                selfhost_delivery_profile=SELFHOST_SCALAR_SHARED_DELIVERY)
            shared_config_path = output / "selfhost-shared-runtime-config.json"
            write_json(shared_config_path, shared_config)
            transport = open_transport(shared_config_path)
            verify_native(transport.list_tools())
            selfhost_shared_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            shared = {"installation": shared_pins, "compiler_manifest_sha256": compiler_manifest_sha,
                "calls": selfhost_shared_client.records,
                "scope": {"output_kind": "shared", "codegen": "canonical",
                    "delivery_profile": SELFHOST_SCALAR_SHARED_DELIVERY,
                    "whole_worker_self_hosted": False, "generated_program_executed": False,
                    "evaluation_or_adoption_qualified": False, "production_deployed": False}}
            report["selfhost_scalar_shared"] = shared
            shared_session = Session(selfhost_shared_client, prefix=campaign["request_prefix"] + "-scalar-shared")
            require(shared_session.manifest["installation"] == shared_pins,
                    "shared MCP discovery changed the selected installation")
            backend = shared_session.read_json(shared_session.manifest["profile_manifests"]["backend"])
            validation = shared_session.read_json(shared_session.manifest["profile_manifests"]["validation"])
            require(backend["output_kinds"] == ["shared"] and backend["max_exports"] == 1
                    and backend["runtime_imports"] == [] and backend["machine_plans"] is False
                    and backend["delivery_profile"] == SELFHOST_SCALAR_SHARED_DELIVERY
                    and backend["evaluate_supported"] is False and backend["adopt_supported"] is False
                    and backend["fresh_independent_proof_before_publication"] is True
                    and validation["independent_native_refinement"]["method"] == SELFHOST_SCALAR_SHARED_METHOD,
                    "shared discovery changed its finite compiler/proof scope")
            example = shared_session.read_json(shared_session.manifest["resources"]["examples"])
            shared_session.freeze(example["workload"])
            candidate = shared_session.import_program(example["core"])
            admitted = shared_session.verify(candidate)
            require(len(admitted["checks"]) == 1 and admitted["checks"][0]["status"] == "proved",
                    "shared discovery example did not receive Core admission")
            emitted = shared_session.emit(candidate, receipts=[admitted["verification_receipt"]])
            subject = {"kind": "native_artifact", "backend_profile": shared_session.backend,
                "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
            proof_arguments = shared_session.arguments(candidate=candidate, base_program=None,
                validation_profile=shared_session.profiles["validation"], subject=subject,
                claims=["lowering_refinement"])
            proved = selfhost_shared_client.result("hia_verify", proof_arguments)
            require(selfhost_shared_client.result("hia_verify", proof_arguments) == proved,
                    "shared proof retry changed its original retained result")
            encoded_shared = shared_session.encoding(candidate, emitted)
            require(len(encoded_shared["checks"]) == 1
                    and encoded_shared["checks"][0]["status"] == "proved"
                    and encoded_shared["checks"][0]["checker"]["method"] == "complete_native_rederivation",
                    "same-producer shared replay did not remain a separate encoding observation")
            receipt = shared_session.read_json(emitted["build_receipt"])
            native = receipt["native_build"]
            linked = shared_session.read_json(native["linked_receipt"])
            object_data = shared_session.read(native["object_artifact"])
            final_data = shared_session.read(emitted["native_artifact"])
            evidence = shared_session.read_json(proved["checks"][0]["evidence_artifact"])
            queries = native["linked_validation_queries"] + evidence["queries"]
            query_data = {row["sha256"]: shared_session.read(row["artifact"]) for row in queries}
            validate_selfhost_scalar_shared_capture(emitted, receipt, linked, proved, evidence,
                object_data, final_data, query_data, pins=shared_pins, producer=backend["producer"],
                manifest=compiler_manifest, manifest_sha256=compiler_manifest_sha,
                cold_report_sha256=report["cold_report_sha256"])
            for suffix, data in (("object.o", object_data), ("final.so", final_data)):
                (output / ("selfhost-scalar-shared-" + suffix)).write_bytes(data)
            refused_evaluation = selfhost_shared_client.call("hia_evaluate", shared_session.arguments(
                baseline_artifact=emitted["native_artifact"], candidate_artifact=emitted["native_artifact"],
                build_receipt=emitted["build_receipt"], verification_receipts=[admitted["verification_receipt"]]),
                expected_status="rejected")
            refused_adoption = selfhost_shared_client.call("hia_adopt", shared_session.arguments(
                target_slot=campaign["target_slot"] + "-shared-disabled",
                expected_current={"generation": "0", "epoch": "0"}, candidate_artifact=emitted["native_artifact"],
                evaluation_receipt=admitted["verification_receipt"], verification_receipts=[admitted["verification_receipt"]]),
                expected_status="rejected")
            require(refused_evaluation["error"]["code"] == refused_adoption["error"]["code"] == "E_HIA_EXECUTION_PROFILE",
                    "scalar shared profile did not preserve closed execution/adoption routes")
            shared.update(discovery=shared_session.discovery, backend=backend, validation_profile=validation,
                example=example, candidate=candidate, core_admission=admitted, emission=emitted,
                proof=proved, proof_evidence=evidence, encoding=encoded_shared, build_receipt=receipt,
                linked_receipt=linked, object_sha256=sha256(object_data).hexdigest(),
                final_image_sha256=sha256(final_data).hexdigest(), query_sha256=sorted(query_data),
                evaluation_refusal=refused_evaluation, adoption_refusal=refused_adoption)
            report["checks"]["selfhost_scalar_shared_through_actual_MCP_and_SSH"] = True
            report["checks"]["selfhost_scalar_shared_five_queries_bind_actual_object_and_final"] = True
            report["checks"]["selfhost_scalar_shared_proof_replay_preserves_original_result"] = True
            report["checks"]["selfhost_scalar_shared_evaluation_and_adoption_refused"] = True
            save()


        if args.selfhost_scalar_shared_execution:
            close_transport()
            check_import_sources()
            execution_command = [*shared_command, "--selfhost-execution-profile",
                                 SELFHOST_SCALAR_SHARED_EXECUTION]
            selected = subprocess.run(execution_command, cwd=hepta, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            (output / "selfhost-execution-installation.stdout.json").write_bytes(selected.stdout)
            (output / "selfhost-execution-installation.stderr.log").write_bytes(selected.stderr)
            require(selected.returncode == 0, "worker rejected the explicit shared execution selection")
            execution_pins = json.loads(selected.stdout)
            require(set(execution_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and execution_pins["worker_sha256"] == shared_pins["worker_sha256"]
                    and execution_pins["catalog_sha256"] == shared_pins["catalog_sha256"]
                    and execution_pins["backend_sha256"] != shared_pins["backend_sha256"],
                    "execution selection lost source pins or its separate backend identity")
            execution_config = copy.deepcopy(shared_config)
            execution_config["state_dir"] = str(private / "selfhost-execution-controller-state")
            execution_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "selfhost-execution-owner-state")
            execution_state = private / "selfhost-execution-worker-state"
            execution_config["hia_worker"].update(execution_pins, state_root=str(execution_state),
                selfhost_execution_profile=SELFHOST_SCALAR_SHARED_EXECUTION)
            execution_config_path = output / "selfhost-execution-runtime-config.json"
            write_json(execution_config_path, execution_config)
            transport = open_transport(execution_config_path)
            verify_native(transport.list_tools())
            selfhost_execution_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            execution = {"installation": execution_pins, "compiler_manifest_sha256": compiler_manifest_sha,
                "calls": selfhost_execution_client.records,
                "scope": {"delivery_profile": SELFHOST_SCALAR_SHARED_DELIVERY,
                    "execution_profile": SELFHOST_SCALAR_SHARED_EXECUTION,
                    "whole_worker_self_hosted": False, "production_deployed": False,
                    "net_optimization_benefit_proved": False, "fresh_model_learning_test": False}}
            report["selfhost_scalar_shared_execution"] = execution
            execution_session = Session(selfhost_execution_client,
                prefix=campaign["request_prefix"] + "-scalar-execution")
            require(execution_session.manifest["installation"] == execution_pins,
                    "execution MCP discovery lost the exact selected installation")
            execution_backend = execution_session.read_json(
                execution_session.manifest["profile_manifests"]["backend"])
            require(execution_backend.get("delivery_profile") == SELFHOST_SCALAR_SHARED_DELIVERY
                    and execution_backend.get("execution_profile") == SELFHOST_SCALAR_SHARED_EXECUTION
                    and execution_backend.get("evaluate_supported") is True
                    and execution_backend.get("adopt_supported") is True
                    and execution_backend.get("output_kinds") == ["shared"]
                    and execution_backend.get("machine_plans") is False,
                    "execution discovery changed its finite selected scope")

            from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
            workload = exhaustive_u8_workload()
            execution_session.freeze(workload, budget={"max_total_wall_ms": 120000})
            before, after = add_program(), add_program(optimized=True)
            before["schema"] = after["schema"] = "hepta.hia.program.v8"
            baseline_program = execution_session.import_program(before)
            cost_policy = execution_session.artifact({"schema": "hepta.hia.agent.cost-policy.v1",
                "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
                "external_costs_complete": False, "expected_invocations": "3"})
            execution_session.freeze(workload, baseline=baseline_program,
                objective={"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                    "required_claims": ["core_admission", "behavior_equivalence", "lowering_refinement"],
                    "allow_unchanged": True, "min_improvement_ratio": 0.0, "require_net_benefit": False},
                budget={"max_total_wall_ms": 120000, "cost_policy": cost_policy})
            candidate_program = execution_session.import_program(after)
            baseline_check = execution_session.verify(baseline_program)
            candidate_check = execution_session.verify(candidate_program, base=baseline_program,
                claims=["core_admission", "behavior_equivalence"])
            require(all(row["status"] == "proved" for row in
                    baseline_check["checks"] + candidate_check["checks"]),
                    "execution pair did not establish Core admission and behavior equivalence")
            baseline_build = execution_session.emit(baseline_program,
                receipts=[baseline_check["verification_receipt"]])
            candidate_build = execution_session.emit(candidate_program,
                receipts=[candidate_check["verification_receipt"]])
            refined = execution_session.verify(candidate_program,
                subject={"kind": "native_artifact", "backend_profile": execution_session.backend,
                    "native_artifact": candidate_build["native_artifact"],
                    "build_receipt": candidate_build["build_receipt"]},
                claims=["lowering_refinement"])
            require(len(refined["checks"]) == 1 and refined["checks"][0]["status"] == "proved"
                    and refined["checks"][0]["checker"]["method"] == SELFHOST_SCALAR_SHARED_METHOD,
                    "execution candidate lacks its separate final-byte refinement proof")
            receipts = [candidate_check["verification_receipt"], refined["verification_receipt"]]
            evaluation = execution_session.evaluate(baseline_build, candidate_build, receipts=receipts)
            measured = execution_session.read_json(evaluation["measurements"])
            costs = execution_session.read_json(evaluation["full_cost_ledger"])
            execution_query_data = {}
            execution_subjects = {}
            for label, build in (("baseline", baseline_build), ("candidate", candidate_build)):
                run = measured["native_runs"][label]["normal"]
                subject = execution_session.read_json(run["execution_subject"])
                require(subject.get("execution_profile") == SELFHOST_SCALAR_SHARED_EXECUTION
                        and subject.get("final_image_sha256") == build["native_artifact"]["sha256"],
                        "execution subject differs from the immutable evaluated side")
                execution_subjects[label] = {"reference": run["execution_subject"], "subject": subject}
                for query in run["execution_queries"]:
                    execution_query_data[query["sha256"]] = execution_session.read(query["artifact"])
            execution_pids = validate_selfhost_scalar_execution_capture(evaluation, measured, costs,
                baseline=baseline_build, candidate=candidate_build, cases=workload["cases"],
                query_data=execution_query_data)
            execution_queries_directory = output / "selfhost-execution-queries"
            retain_execution_query_bytes(execution_queries_directory, execution_query_data)
            execution.update(discovery=execution_session.discovery, backend=execution_backend,
                execution_subjects=execution_subjects,
                execution_query_directory=execution_queries_directory.name,
                workload=workload, baseline_program=baseline_program, candidate_program=candidate_program,
                baseline_build=baseline_build, candidate_build=candidate_build,
                core_and_behavior=candidate_check, refinement=refined, evaluation=evaluation,
                measurements=measured, full_cost_ledger=costs)
            report["checks"]["selfhost_execution_pair_actual_MCP_evaluated_all_256_inputs"] = True
            report["checks"]["selfhost_execution_fresh_proof_full_RX_and_full_RAX_observed"] = True
            report["checks"]["selfhost_execution_unknown_external_costs_not_promoted"] = True
            save()

            execution_slot = campaign["target_slot"] + "-scalar-execution"
            adoption_arguments = execution_session.arguments(target_slot=execution_slot,
                expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=candidate_build["native_artifact"],
                evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts)
            adoption = selfhost_execution_client.result("hia_adopt", adoption_arguments)
            require(adoption.get("selfhost_execution_profile") == SELFHOST_SCALAR_SHARED_EXECUTION
                    and adoption["current"] == {"generation": "1", "epoch": "1"}
                    and adoption["active_artifact"] == candidate_build["native_artifact"],
                    "execution adoption lost its selected profile or immutable candidate")
            ids_before_replay = job_ids(transport, journal)
            require(selfhost_execution_client.result("hia_adopt", adoption_arguments) == adoption
                    and job_ids(transport, journal) == ids_before_replay,
                    "execution adoption retry created another operation or changed its original result")
            consumer_output = output / "selfhost-execution-consumer"
            consumer_output.mkdir()
            execution_consumer = Consumer(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--consumer",
                 "--hepta", str(hepta), "--selfhost-compiler-manifest", str(compiler_manifest_path),
                 "--selfhost-compiler-sha256", compiler_manifest_sha, "--selfhost-scalar-shared-execution",
                 "--state-root", str(execution_state), "--artifact-root", str(inputs),
                 "--import-cache", str(private / "execution-consumer-import-cache")],
                cwd=hepta, env=ssh.env, output=consumer_output, journal=journal)
            require(execution_consumer.result("installation") == execution_pins,
                    "execution consumer and MCP worker selected different installations")
            held = execution_consumer.result("acquire", slot=execution_slot)
            require(held["generation"] == "1" and held["artifact"] == candidate_build["native_artifact"],
                    "execution lease did not pin the adopted candidate")
            lease_observations = []

            def observe_execution_lease(lease, argument):
                observation = execution_consumer.result("invoke", lease=lease, arguments=[argument])
                require(observation.get("status") == "returned"
                        and observation.get("values") == [(argument + 7) & 255]
                        and observation.get("generation") == lease["generation"]
                        and observation.get("artifact") == lease["artifact"]
                        and observation.get("termination_confirmed") is True
                        and observation.get("selfhost_execution_profile") == SELFHOST_SCALAR_SHARED_EXECUTION,
                        "execution lease changed its full result, profile or retained generation")
                receipt = execution_session.read_json(observation["execution_receipt"])
                require(receipt["schema"] == "hepta.hia.agent.lease-execution.v1"
                        and receipt["lease"] == lease and receipt["function"] == "transform"
                        and receipt["arguments"] == [argument],
                        "lease execution receipt changed its exact invocation subject")
                outcome = receipt["outcome"]
                side = "candidate" if lease["artifact"] == candidate_build["native_artifact"] else "baseline"
                require(outcome.get("execution_subject") == execution_subjects[side]["reference"],
                        "future lease changed the evaluated immutable execution subject")
                for query in outcome["execution_queries"]:
                    execution_query_data[query["sha256"]] = execution_session.read(query["artifact"])
                pid = validate_selfhost_scalar_execution_run(outcome, artifact=lease["artifact"],
                    cases=[{"function": "transform", "arguments": [argument],
                            "expected": {"status": "returned", "values": [(argument + 7) & 255]}}],
                    query_data=execution_query_data)
                retain_execution_query_bytes(execution_queries_directory, execution_query_data)
                require(pid not in execution_pids, "future lease reused an earlier execution child")
                execution_pids.add(pid)
                lease_observations.append({"lease": lease, "argument": argument,
                    "observation": observation, "receipt": receipt})

            observe_execution_lease(held, 255)
            rollback = selfhost_execution_client.result("hia_rollback", execution_session.arguments(
                target_slot=execution_slot, expected_current=adoption["current"],
                retained_generation="0", reason="retain original scalar execution baseline"))
            require(rollback["current"] == {"generation": "0", "epoch": "2"}
                    and rollback["active_artifact"] == baseline_build["native_artifact"],
                    "execution rollback did not retain the original immutable baseline")
            observe_execution_lease(held, 128)
            following = execution_consumer.result("acquire", slot=execution_slot)
            require(following["generation"] == "0" and following["artifact"] == baseline_build["native_artifact"],
                    "new execution lease did not observe the rolled-back baseline")
            observe_execution_lease(following, 0)
            released = [execution_consumer.result("release", lease=lease) for lease in (held, following)]
            require(all(row["released"] is True for row in released),
                    "execution lease release was not durable")
            refused = execution_consumer.call("invoke", lease=held, arguments=[255])
            require(refused.get("ok") is False and refused.get("error", {}).get("code") == "E_HIA_LEASE",
                    "released execution lease remained callable")
            execution.update(adoption=adoption, rollback=rollback,
                lease_observations=lease_observations, released=released,
                released_lease_refusal=refused, execution_child_pids=sorted(execution_pids),
                query_sha256=sorted(execution_query_data))
            report["checks"]["selfhost_execution_MCP_adoption_replay_keeps_original_owner"] = True
            report["checks"]["selfhost_execution_held_and_future_leases_survive_rollback"] = True
            report["checks"]["selfhost_execution_released_lease_refused"] = True
            save()

            # Keep artifact paging outside the original bounded adoption/rollback
            # lifecycle. A successful joint report must retain the exact images
            # observed by its fresh execution children, not a separate demo build.
            execution["retained_images"] = retain_shared_execution_images(
                output / "selfhost-execution-images", execution_session,
                builds={"baseline": baseline_build, "candidate": candidate_build},
                subjects=execution_subjects, measured=measured)
            report["checks"]["selfhost_execution_original_object_and_final_bytes_retained"] = True
            save()

        if args.selfhost_scalar_leaf_execution:
            close_transport()
            check_import_sources()
            from tools.build_hia_scalar_leaf_native import build as build_native_leaf_producer
            leaf_manifest_path = build_native_leaf_producer(output / "native-leaf-producer",
                compiler, args.cold_report.resolve())
            leaf_manifest = json.loads(leaf_manifest_path.read_bytes())
            leaf_manifest_sha = digest(leaf_manifest_path)
            require(leaf_manifest["cold_report_sha256"] == report["cold_report_sha256"]
                    and leaf_manifest["compiler_sha256"] == report["cold_source_binding"]["compiler_sha256"],
                    "native leaf producer was not built from this admitted cold B3")
            leaf_delivery_command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                "--installation-manifest", "--selfhost-compiler-manifest", str(leaf_manifest_path),
                "--selfhost-compiler-sha256", leaf_manifest_sha,
                "--selfhost-delivery-profile", SELFHOST_SCALAR_LEAF_DELIVERY]
            selected = subprocess.run(leaf_delivery_command, cwd=hepta, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            (output / "selfhost-leaf-delivery-installation.stdout.json").write_bytes(selected.stdout)
            (output / "selfhost-leaf-delivery-installation.stderr.log").write_bytes(selected.stderr)
            require(selected.returncode == 0, "worker rejected the explicit scalar shared selection")
            leaf_delivery_pins = json.loads(selected.stdout)
            require(set(leaf_delivery_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and leaf_delivery_pins["worker_sha256"] == selected_pins["worker_sha256"]
                    and leaf_delivery_pins["catalog_sha256"] == selected_pins["catalog_sha256"]
                    and leaf_delivery_pins["backend_sha256"] != selected_pins["backend_sha256"],
                    "shared delivery did not retain source pins and distinct selected backend")
            leaf_delivery_config = copy.deepcopy(selfhost_config)
            leaf_delivery_config["state_dir"] = str(private / "selfhost-leaf-delivery-controller-state")
            leaf_delivery_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "selfhost-leaf-delivery-owner-state")
            leaf_delivery_config["hia_worker"].update(leaf_delivery_pins,
                state_root=str(private / "selfhost-leaf-delivery-worker-state"),
                selfhost_compiler_manifest=str(leaf_manifest_path),
                selfhost_compiler_sha256=leaf_manifest_sha,
                selfhost_delivery_profile=SELFHOST_SCALAR_LEAF_DELIVERY)
            leaf_delivery_config_path = output / "selfhost-leaf-delivery-runtime-config.json"
            write_json(leaf_delivery_config_path, leaf_delivery_config)
            transport = open_transport(leaf_delivery_config_path)
            verify_native(transport.list_tools())
            selfhost_leaf_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            leaf_delivery = {"installation": leaf_delivery_pins, "producer_manifest_sha256": leaf_manifest_sha,
                "calls": selfhost_leaf_client.records,
                "scope": {"output_kind": "shared", "codegen": "explicit_scalar_leaf",
                    "delivery_profile": SELFHOST_SCALAR_LEAF_DELIVERY,
                    "whole_worker_self_hosted": False, "generated_program_executed": False,
                    "evaluation_or_adoption_qualified": False, "production_deployed": False}}
            report["selfhost_scalar_leaf"] = leaf_delivery
            leaf_delivery_session = Session(selfhost_leaf_client, prefix=campaign["request_prefix"] + "-scalar-leaf-delivery")
            require(leaf_delivery_session.manifest["installation"] == leaf_delivery_pins,
                    "shared MCP discovery changed the selected installation")
            backend = leaf_delivery_session.read_json(leaf_delivery_session.manifest["profile_manifests"]["backend"])
            validation = leaf_delivery_session.read_json(leaf_delivery_session.manifest["profile_manifests"]["validation"])
            require(backend["output_kinds"] == ["shared"] and backend["max_exports"] == 1
                    and backend["runtime_imports"] == [] and backend["machine_plans"] is True
                    and backend["codegen_kinds"] == ["explicit_scalar_leaf"]
                    and backend["delivery_profile"] == SELFHOST_SCALAR_LEAF_DELIVERY
                    and backend["evaluate_supported"] is False and backend["adopt_supported"] is False
                    and backend["fresh_independent_proof_before_publication"] is True
                    and validation["independent_native_refinement"]["method"] == SELFHOST_SCALAR_LEAF_METHOD,
                    "shared discovery changed its finite compiler/proof scope")
            discovered_example = leaf_delivery_session.read_json(
                leaf_delivery_session.manifest["resources"]["examples"])
            from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
            from hepta.hia_program import verify_program
            leaf_core = add_program(optimized=True)
            leaf_core["schema"] = "hepta.hia.program.v8"
            leaf_plan = {"schema": "hepta.hia.scalar-leaf-plan.v1",
                "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
                "core_sha256": verify_program(leaf_core).sha256,
                "value_registers": {"x": "r8", "increment": "r9", "answer": "rdx"}}
            example = {"core": leaf_core, "workload": exhaustive_u8_workload(), "machine_plan": leaf_plan,
                "discovered_example": discovered_example}
            _, leaf_delivery_timing = freeze_observed_context(
                leaf_delivery_session, example["workload"],
                state_root=Path(leaf_delivery_config["hia_worker"]["state_root"]),
                label="native-leaf-delivery")
            leaf_delivery["context_timing"] = leaf_delivery_timing
            candidate = leaf_delivery_session.import_program(example["core"])
            admitted = leaf_delivery_session.verify(candidate)
            require(len(admitted["checks"]) == 1 and admitted["checks"][0]["status"] == "proved",
                    "shared discovery example did not receive Core admission")
            emitted = leaf_delivery_session.emit(candidate, receipts=[admitted["verification_receipt"]],
                codegen={"kind": "explicit_scalar_leaf", "plan_profile": leaf_delivery_session.profiles["plan"],
                         "plan": leaf_delivery_session.artifact(leaf_plan)})
            subject = {"kind": "native_artifact", "backend_profile": leaf_delivery_session.backend,
                "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
            proof_arguments = leaf_delivery_session.arguments(candidate=candidate, base_program=None,
                validation_profile=leaf_delivery_session.profiles["validation"], subject=subject,
                claims=["lowering_refinement"])
            proved = selfhost_leaf_client.result("hia_verify", proof_arguments)
            require(selfhost_leaf_client.result("hia_verify", proof_arguments) == proved,
                    "shared proof retry changed its original retained result")
            encoded_shared = leaf_delivery_session.encoding(candidate, emitted)
            require(len(encoded_shared["checks"]) == 1
                    and encoded_shared["checks"][0]["status"] == "proved"
                    and encoded_shared["checks"][0]["checker"]["method"] == "complete_native_rederivation",
                    "same-producer shared replay did not remain a separate encoding observation")
            receipt = leaf_delivery_session.read_json(emitted["build_receipt"])
            native = receipt["native_build"]
            linked = leaf_delivery_session.read_json(native["linked_receipt"])
            object_data = leaf_delivery_session.read(native["object_artifact"])
            final_data = leaf_delivery_session.read(emitted["native_artifact"])
            evidence = leaf_delivery_session.read_json(proved["checks"][0]["evidence_artifact"])
            queries = native["linked_validation_queries"] + evidence["queries"]
            query_data = {row["sha256"]: leaf_delivery_session.read(row["artifact"]) for row in queries}
            validate_selfhost_scalar_leaf_capture(emitted, receipt, linked, proved, evidence,
                object_data, final_data, query_data, pins=leaf_delivery_pins, producer=backend["producer"],
                manifest=leaf_manifest, manifest_sha256=leaf_manifest_sha,
                cold_report_sha256=report["cold_report_sha256"], plan=leaf_plan)
            retain_execution_query_bytes(output / "selfhost-leaf-delivery-queries", query_data)
            for suffix, data in (("object.o", object_data), ("final.so", final_data)):
                (output / ("selfhost-scalar-leaf-" + suffix)).write_bytes(data)
            refused_evaluation = selfhost_leaf_client.call("hia_evaluate", leaf_delivery_session.arguments(
                baseline_artifact=emitted["native_artifact"], candidate_artifact=emitted["native_artifact"],
                build_receipt=emitted["build_receipt"], verification_receipts=[admitted["verification_receipt"]]),
                expected_status="rejected")
            refused_adoption = selfhost_leaf_client.call("hia_adopt", leaf_delivery_session.arguments(
                target_slot=campaign["target_slot"] + "-leaf-disabled",
                expected_current={"generation": "0", "epoch": "0"}, candidate_artifact=emitted["native_artifact"],
                evaluation_receipt=admitted["verification_receipt"], verification_receipts=[admitted["verification_receipt"]]),
                expected_status="rejected")
            require(refused_evaluation["error"]["code"] == refused_adoption["error"]["code"] == "E_HIA_EXECUTION_PROFILE",
                    "scalar shared profile did not preserve closed execution/adoption routes")
            leaf_delivery.update(discovery=leaf_delivery_session.discovery, backend=backend, validation_profile=validation,
                example=example, candidate=candidate, core_admission=admitted, emission=emitted,
                proof=proved, proof_evidence=evidence, encoding=encoded_shared, build_receipt=receipt,
                linked_receipt=linked, object_sha256=sha256(object_data).hexdigest(),
                final_image_sha256=sha256(final_data).hexdigest(), query_sha256=sorted(query_data),
                evaluation_refusal=refused_evaluation, adoption_refusal=refused_adoption)
            report["checks"]["selfhost_scalar_leaf_through_actual_MCP_and_SSH"] = True
            report["checks"]["selfhost_scalar_leaf_five_queries_bind_actual_object_and_final"] = True
            report["checks"]["selfhost_scalar_leaf_proof_replay_preserves_original_result"] = True
            report["checks"]["selfhost_scalar_leaf_evaluation_and_adoption_refused"] = True
            save()


        if args.selfhost_scalar_leaf_execution:
            close_transport()
            check_import_sources()
            leaf_execution_command = [*leaf_delivery_command, "--selfhost-execution-profile",
                                 SELFHOST_SCALAR_LEAF_EXECUTION]
            selected = subprocess.run(leaf_execution_command, cwd=hepta, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            (output / "selfhost-leaf-execution-installation.stdout.json").write_bytes(selected.stdout)
            (output / "selfhost-leaf-execution-installation.stderr.log").write_bytes(selected.stderr)
            require(selected.returncode == 0, "worker rejected the explicit shared execution selection")
            leaf_execution_pins = json.loads(selected.stdout)
            require(set(leaf_execution_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and leaf_execution_pins["worker_sha256"] == leaf_delivery_pins["worker_sha256"]
                    and leaf_execution_pins["catalog_sha256"] == leaf_delivery_pins["catalog_sha256"]
                    and leaf_execution_pins["backend_sha256"] != leaf_delivery_pins["backend_sha256"],
                    "execution selection lost source pins or its separate backend identity")
            leaf_execution_config = copy.deepcopy(leaf_delivery_config)
            leaf_execution_config["state_dir"] = str(private / "selfhost-leaf-execution-controller-state")
            leaf_execution_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "selfhost-leaf-execution-owner-state")
            leaf_execution_state = private / "selfhost-leaf-execution-worker-state"
            leaf_execution_config["hia_worker"].update(leaf_execution_pins, state_root=str(leaf_execution_state),
                selfhost_execution_profile=SELFHOST_SCALAR_LEAF_EXECUTION)
            leaf_execution_config_path = output / "selfhost-leaf-execution-runtime-config.json"
            write_json(leaf_execution_config_path, leaf_execution_config)
            transport = open_transport(leaf_execution_config_path)
            verify_native(transport.list_tools())
            selfhost_leaf_execution_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            leaf_execution = {"installation": leaf_execution_pins, "producer_manifest_sha256": leaf_manifest_sha,
                "calls": selfhost_leaf_execution_client.records,
                "scope": {"delivery_profile": SELFHOST_SCALAR_LEAF_DELIVERY,
                    "execution_profile": SELFHOST_SCALAR_LEAF_EXECUTION,
                    "whole_worker_self_hosted": False, "production_deployed": False,
                    "net_optimization_benefit_proved": False, "fresh_model_learning_test": False}}
            report["selfhost_scalar_leaf_execution"] = leaf_execution
            leaf_execution_session = Session(selfhost_leaf_execution_client,
                prefix=campaign["request_prefix"] + "-scalar-leaf-execution")
            require(leaf_execution_session.manifest["installation"] == leaf_execution_pins,
                    "execution MCP discovery lost the exact selected installation")
            leaf_execution_backend = leaf_execution_session.read_json(
                leaf_execution_session.manifest["profile_manifests"]["backend"])
            require(leaf_execution_backend.get("delivery_profile") == SELFHOST_SCALAR_LEAF_DELIVERY
                    and leaf_execution_backend.get("execution_profile") == SELFHOST_SCALAR_LEAF_EXECUTION
                    and leaf_execution_backend.get("evaluate_supported") is True
                    and leaf_execution_backend.get("adopt_supported") is True
                    and leaf_execution_backend.get("output_kinds") == ["shared"]
                    and leaf_execution_backend.get("machine_plans") is True
                    and leaf_execution_backend.get("codegen_kinds") == ["explicit_scalar_leaf"],
                    "execution discovery changed its finite selected scope")

            from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
            workload = exhaustive_u8_workload()
            _, leaf_setup_timing = freeze_observed_context(
                leaf_execution_session, workload, state_root=leaf_execution_state,
                label="native-leaf-execution-setup", budget={"max_total_wall_ms": 120000})
            leaf_execution["context_timing"] = [leaf_setup_timing]
            before = add_program(optimized=True, redundant_additions=1)
            after = add_program(optimized=True)
            before["schema"] = after["schema"] = "hepta.hia.program.v8"
            baseline_program = leaf_execution_session.import_program(before)
            cost_policy = leaf_execution_session.artifact({"schema": "hepta.hia.agent.cost-policy.v1",
                "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
                "external_costs_complete": False, "expected_invocations": "3"})
            _, leaf_business_timing = freeze_observed_context(
                leaf_execution_session, workload, state_root=leaf_execution_state,
                label="native-leaf-execution-comparison", baseline=baseline_program,
                objective={"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                    "required_claims": ["core_admission", "behavior_equivalence", "lowering_refinement"],
                    "allow_unchanged": True, "min_improvement_ratio": 0.0, "require_net_benefit": False},
                budget={"max_total_wall_ms": 120000, "cost_policy": cost_policy})
            leaf_execution["context_timing"].append(leaf_business_timing)
            leaf_critical_call_start = len(selfhost_leaf_execution_client.records)
            candidate_program = leaf_execution_session.import_program(after)
            baseline_check = leaf_execution_session.verify(baseline_program)
            candidate_check = leaf_execution_session.verify(candidate_program, base=baseline_program,
                claims=["core_admission", "behavior_equivalence"])
            require(all(row["status"] == "proved" for row in
                    baseline_check["checks"] + candidate_check["checks"]),
                    "execution pair did not establish Core admission and behavior equivalence")
            before_plan = {"schema": "hepta.hia.scalar-leaf-plan.v1",
                "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
                "core_sha256": verify_program(before).sha256,
                "value_registers": {"x": "r8", "increment": "r9",
                    "initial_answer": "rdx", "zero": "r8", "answer": "r9"}}
            after_plan = {"schema": "hepta.hia.scalar-leaf-plan.v1",
                "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
                "core_sha256": verify_program(after).sha256,
                "value_registers": {"x": "r8", "increment": "r9", "answer": "rdx"}}
            baseline_build = leaf_execution_session.emit(baseline_program,
                receipts=[baseline_check["verification_receipt"]],
                codegen={"kind": "explicit_scalar_leaf", "plan_profile": leaf_execution_session.profiles["plan"],
                         "plan": leaf_execution_session.artifact(before_plan)})
            candidate_build = leaf_execution_session.emit(candidate_program,
                receipts=[candidate_check["verification_receipt"]],
                codegen={"kind": "explicit_scalar_leaf", "plan_profile": leaf_execution_session.profiles["plan"],
                         "plan": leaf_execution_session.artifact(after_plan)})
            refined = leaf_execution_session.verify(candidate_program,
                subject={"kind": "native_artifact", "backend_profile": leaf_execution_session.backend,
                    "native_artifact": candidate_build["native_artifact"],
                    "build_receipt": candidate_build["build_receipt"]},
                claims=["lowering_refinement"])
            require(len(refined["checks"]) == 1 and refined["checks"][0]["status"] == "proved"
                    and refined["checks"][0]["checker"]["method"] == SELFHOST_SCALAR_LEAF_METHOD,
                    "execution candidate lacks its separate final-byte refinement proof")
            receipts = [candidate_check["verification_receipt"], refined["verification_receipt"]]
            baseline_refined = leaf_execution_session.verify(baseline_program,
                subject={"kind": "native_artifact", "backend_profile": leaf_execution_session.backend,
                    "native_artifact": baseline_build["native_artifact"],
                    "build_receipt": baseline_build["build_receipt"]}, claims=["lowering_refinement"])
            evaluation = leaf_execution_session.evaluate(baseline_build, candidate_build, receipts=receipts)
            leaf_execution_slot = campaign["target_slot"] + "-scalar-leaf-execution"
            adoption_arguments = leaf_execution_session.arguments(target_slot=leaf_execution_slot,
                expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=candidate_build["native_artifact"],
                evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts)
            leaf_business_timing["adopt_dispatch_unix_ns"] = str(time.time_ns())
            adoption = selfhost_leaf_execution_client.result("hia_adopt", adoption_arguments)
            leaf_business_timing["adopt_observed_unix_ns"] = str(time.time_ns())
            require(adoption.get("selfhost_execution_profile") == SELFHOST_SCALAR_LEAF_EXECUTION
                    and adoption["current"] == {"generation": "1", "epoch": "1"}
                    and adoption["active_artifact"] == candidate_build["native_artifact"],
                    "execution adoption lost its selected profile or immutable candidate")
            ids_before_replay = job_ids(transport, journal)
            require(selfhost_leaf_execution_client.result("hia_adopt", adoption_arguments) == adoption
                    and job_ids(transport, journal) == ids_before_replay,
                    "execution adoption retry created another operation or changed its original result")
            consumer_output = output / "selfhost-leaf-execution-consumer"
            consumer_output.mkdir()
            leaf_execution_consumer = Consumer(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--consumer",
                 "--hepta", str(hepta), "--selfhost-compiler-manifest", str(leaf_manifest_path),
                 "--selfhost-compiler-sha256", leaf_manifest_sha, "--selfhost-scalar-leaf-execution",
                 "--state-root", str(leaf_execution_state), "--artifact-root", str(inputs),
                 "--import-cache", str(private / "leaf-execution-consumer-import-cache")],
                cwd=hepta, env=ssh.env, output=consumer_output, journal=journal)
            require(leaf_execution_consumer.result("installation") == leaf_execution_pins,
                    "execution consumer and MCP worker selected different installations")
            held = leaf_execution_consumer.result("acquire", slot=leaf_execution_slot)
            require(held["generation"] == "1" and held["artifact"] == candidate_build["native_artifact"],
                    "execution lease did not pin the adopted candidate")
            lease_observations = []

            def observe_leaf_execution_lease(lease, argument):
                observation = leaf_execution_consumer.result("invoke", lease=lease, arguments=[argument])
                require(observation.get("status") == "returned"
                        and observation.get("values") == [(argument + 7) & 255]
                        and observation.get("generation") == lease["generation"]
                        and observation.get("artifact") == lease["artifact"]
                        and observation.get("termination_confirmed") is True
                        and observation.get("selfhost_execution_profile") == SELFHOST_SCALAR_LEAF_EXECUTION,
                        "execution lease changed its full result, profile or retained generation")
                lease_observations.append({"lease": lease, "argument": argument,
                    "observation": observation})

            observe_leaf_execution_lease(held, 255)
            leaf_business_timing["rollback_dispatch_unix_ns"] = str(time.time_ns())
            rollback = selfhost_leaf_execution_client.result("hia_rollback", leaf_execution_session.arguments(
                target_slot=leaf_execution_slot, expected_current=adoption["current"],
                retained_generation="0", reason="retain original scalar execution baseline"))
            leaf_business_timing["rollback_observed_unix_ns"] = str(time.time_ns())
            require(rollback["current"] == {"generation": "0", "epoch": "2"}
                    and rollback["active_artifact"] == baseline_build["native_artifact"],
                    "execution rollback did not retain the original immutable baseline")
            observe_leaf_execution_lease(held, 128)
            following = leaf_execution_consumer.result("acquire", slot=leaf_execution_slot)
            require(following["generation"] == "0" and following["artifact"] == baseline_build["native_artifact"],
                    "new execution lease did not observe the rolled-back baseline")
            observe_leaf_execution_lease(following, 0)
            released = [leaf_execution_consumer.result("release", lease=lease) for lease in (held, following)]
            require(all(row["released"] is True for row in released),
                    "execution lease release was not durable")
            refused = leaf_execution_consumer.call("invoke", lease=held, arguments=[255])
            require(refused.get("ok") is False and refused.get("error", {}).get("code") == "E_HIA_LEASE",
                    "released execution lease remained callable")
            leaf_business_timing["business_completed_unix_ns"] = str(time.time_ns())
            leaf_business_timing["critical_client_artifact_reads"] = sum(
                row["tool"] == "hia_read"
                for row in selfhost_leaf_execution_client.records[leaf_critical_call_start:])
            require(leaf_business_timing["critical_client_artifact_reads"] == 0,
                    "observer artifact pages entered the bounded native-leaf business phase")
            for stage in ("adopt_dispatch", "adopt_observed", "rollback_dispatch", "rollback_observed"):
                leaf_business_timing[stage + "_elapsed_ns"] = str(
                    int(leaf_business_timing[stage + "_unix_ns"])
                    - int(leaf_business_timing["context_created_unix_ns"]))
            require(0 <= int(leaf_business_timing["adopt_dispatch_elapsed_ns"]) < 120000 * 1_000_000
                    and 0 <= int(leaf_business_timing["rollback_dispatch_elapsed_ns"]) < 120000 * 1_000_000,
                    "native-leaf lifecycle exceeded the unchanged context budget")
            leaf_execution["business_timing"] = leaf_business_timing
            save()

            # The real worker has already enforced proof, exact subject pairing,
            # cost policy, ABI and CAS admission before the business operations.
            # Export every immutable observer artifact after the bounded lifecycle.
            leaf_publication_queries = {}
            leaf_publication = {}
            for label, build, plan, proof in (
                    ("baseline", baseline_build, before_plan, baseline_refined),
                    ("candidate", candidate_build, after_plan, refined)):
                retained = leaf_execution_session.read_json(build["build_receipt"])
                native = retained["native_build"]
                linked = leaf_execution_session.read_json(native["linked_receipt"])
                object_data = leaf_execution_session.read(native["object_artifact"])
                final_data = leaf_execution_session.read(build["native_artifact"])
                evidence = leaf_execution_session.read_json(proof["checks"][0]["evidence_artifact"])
                for query in native["linked_validation_queries"] + evidence["queries"]:
                    leaf_publication_queries[query["sha256"]] = leaf_execution_session.read(query["artifact"])
                validate_selfhost_scalar_leaf_capture(build, retained, linked, proof, evidence,
                    object_data, final_data, leaf_publication_queries,
                    pins=leaf_execution_pins, producer=leaf_execution_backend["producer"],
                    manifest=leaf_manifest, manifest_sha256=leaf_manifest_sha,
                    cold_report_sha256=report["cold_report_sha256"], plan=plan)
                for suffix, data in (("object.o", object_data), ("final.so", final_data)):
                    (output / ("selfhost-leaf-execution-" + label + "-" + suffix)).write_bytes(data)
                leaf_publication[label] = {"plan": plan, "build_receipt": retained,
                    "linked_receipt": linked, "proof": proof, "proof_evidence": evidence,
                    "object_sha256": sha256(object_data).hexdigest(),
                    "final_image_sha256": sha256(final_data).hexdigest()}
            retain_execution_query_bytes(output / "selfhost-leaf-publication-queries", leaf_publication_queries)
            leaf_execution["publication"] = leaf_publication
            report["checks"]["native_leaf_explicit_plans_and_HIA_object_final_bytes_bound"] = True
            measured = leaf_execution_session.read_json(evaluation["measurements"])
            costs = leaf_execution_session.read_json(evaluation["full_cost_ledger"])
            leaf_execution_query_data = {}
            leaf_execution_subjects = {}
            for label, build in (("baseline", baseline_build), ("candidate", candidate_build)):
                run = measured["native_runs"][label]["normal"]
                subject = leaf_execution_session.read_json(run["execution_subject"])
                expected_plan = before_plan if label == "baseline" else after_plan
                require(subject.get("schema") == "hepta.hia.agent.selfhost-scalar-leaf-execution-subject.v1"
                        and subject.get("execution_profile") == SELFHOST_SCALAR_LEAF_EXECUTION
                        and encoded(subject.get("machine_plan")) == encoded(expected_plan)
                        and subject.get("native_build", {}).get("machine_plan_sha256") ==
                            sha256(encoded(expected_plan)).hexdigest()
                        and subject.get("final_image_sha256") == build["native_artifact"]["sha256"],
                        "execution subject differs from the immutable evaluated side")
                leaf_execution_subjects[label] = {"reference": run["execution_subject"], "subject": subject}
                for query in run["execution_queries"]:
                    leaf_execution_query_data[query["sha256"]] = leaf_execution_session.read(query["artifact"])
            leaf_execution_pids = validate_selfhost_scalar_execution_capture(evaluation, measured, costs,
                baseline=baseline_build, candidate=candidate_build, cases=workload["cases"],
                query_data=leaf_execution_query_data, execution_profile=SELFHOST_SCALAR_LEAF_EXECUTION)
            leaf_execution_queries_directory = output / "selfhost-leaf-execution-queries"
            retain_execution_query_bytes(leaf_execution_queries_directory, leaf_execution_query_data)
            leaf_execution.update(discovery=leaf_execution_session.discovery, backend=leaf_execution_backend,
                execution_subjects=leaf_execution_subjects,
                execution_query_directory=leaf_execution_queries_directory.name,
                workload=workload, baseline_program=baseline_program, candidate_program=candidate_program,
                baseline_build=baseline_build, candidate_build=candidate_build,
                core_and_behavior=candidate_check, refinement=refined, evaluation=evaluation,
                measurements=measured, full_cost_ledger=costs)
            report["checks"]["native_leaf_execution_pair_actual_MCP_evaluated_all_256_inputs"] = True
            report["checks"]["native_leaf_execution_fresh_proof_full_RX_and_full_RAX_observed"] = True
            report["checks"]["native_leaf_execution_unknown_external_costs_not_promoted"] = True
            save()

            def validate_retained_leaf_lease(item):
                lease, argument, observation = item["lease"], item["argument"], item["observation"]
                receipt = leaf_execution_session.read_json(observation["execution_receipt"])
                require(receipt["schema"] == "hepta.hia.agent.lease-execution.v1"
                        and receipt["lease"] == lease and receipt["function"] == "transform"
                        and receipt["arguments"] == [argument],
                        "lease execution receipt changed its exact invocation subject")
                outcome = receipt["outcome"]
                side = "candidate" if lease["artifact"] == candidate_build["native_artifact"] else "baseline"
                require(outcome.get("execution_subject") == leaf_execution_subjects[side]["reference"],
                        "future lease changed the evaluated immutable execution subject")
                for query in outcome["execution_queries"]:
                    leaf_execution_query_data[query["sha256"]] = leaf_execution_session.read(query["artifact"])
                pid = validate_selfhost_scalar_execution_run(outcome, artifact=lease["artifact"],
                    cases=[{"function": "transform", "arguments": [argument],
                            "expected": {"status": "returned", "values": [(argument + 7) & 255]}}],
                    query_data=leaf_execution_query_data, execution_profile=SELFHOST_SCALAR_LEAF_EXECUTION)
                retain_execution_query_bytes(leaf_execution_queries_directory, leaf_execution_query_data)
                require(pid not in leaf_execution_pids, "future lease reused an earlier execution child")
                leaf_execution_pids.add(pid)
                item["receipt"] = receipt

            for item in lease_observations:
                validate_retained_leaf_lease(item)
            leaf_business_timing["observer_export_completed_unix_ns"] = str(time.time_ns())
            leaf_execution.update(adoption=adoption, rollback=rollback,
                lease_observations=lease_observations, released=released,
                released_lease_refusal=refused, execution_child_pids=sorted(leaf_execution_pids),
                query_sha256=sorted(leaf_execution_query_data))
            report["checks"]["native_leaf_execution_MCP_adoption_replay_keeps_original_owner"] = True
            report["checks"]["native_leaf_execution_held_and_future_leases_survive_rollback"] = True
            report["checks"]["native_leaf_execution_released_lease_refused"] = True
            save()

        if args.hosted_arm64_objects:
            hosted_scenes = []
            report["hosted_arm64_objects"] = hosted_scenes
            observed_hosted_backends = {pins["backend_sha256"]}
            for selection in HOSTED_ARM64_OBJECTS:
                close_transport()
                check_import_sources()
                label = "hosted-arm64-" + selection["label"]
                directory = output / label
                directory.mkdir(mode=0o700)
                scene = {"selection": selection, "status": "STARTED",
                    "scope": {"output_kind": "object", "codegen": "canonical",
                        "worker_platform": "linux-x86_64", "target_native_calls": 0,
                        "target_hardware_observed": False, "independent_machine_proof": False,
                        "target_linked_or_loaded": False, "activation_attempted": False}}
                hosted_scenes.append(scene)
                save()
                command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                    "--installation-manifest", "--hosted-scalar-object-profile", selection["profile"]]
                write_json(directory / "installation-command.json", {"argv": command,
                    "cwd": str(hepta), "timeout_seconds": 30})
                try:
                    installation = subprocess.run(command, cwd=hepta, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                except subprocess.TimeoutExpired as exc:
                    (directory / "installation.stdout").write_bytes(exc.stdout or b"")
                    (directory / "installation.stderr").write_bytes(exc.stderr or b"")
                    raise
                (directory / "installation.stdout").write_bytes(installation.stdout)
                (directory / "installation.stderr").write_bytes(installation.stderr)
                require(installation.returncode == 0 and installation.stderr == b"",
                        "real worker refused the selected hosted ARM64 installation")
                hosted_pins = json.loads(installation.stdout)
                require(set(hosted_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                        and hosted_pins["worker_sha256"] == pins["worker_sha256"]
                        and hosted_pins["catalog_sha256"] == pins["catalog_sha256"]
                        and hosted_pins["backend_sha256"] not in observed_hosted_backends,
                        "hosted target selection lost its distinct source-bound backend")
                observed_hosted_backends.add(hosted_pins["backend_sha256"])
                hosted_config = copy.deepcopy(config)
                hosted_config["state_dir"] = str(private / (label + "-controller-state"))
                hosted_config["hosts"]["loopback"]["remote_state_dir"] = str(private / (label + "-owner-state"))
                hosted_config["hia_worker"].pop("native_helpers_manifest")
                hosted_config["hia_worker"].pop("native_helpers_sha256")
                hosted_config["hia_worker"].update(hosted_pins,
                    state_root=str(private / (label + "-worker-state")),
                    hosted_scalar_object_profile=selection["profile"])
                hosted_config_path = output / (label + "-runtime-config.json")
                write_json(hosted_config_path, hosted_config)
                transport = open_transport(hosted_config_path)
                hosted_listing = transport.list_tools()
                verify_native(hosted_listing)
                hosted_client = ToolClient(checked_call, catalog_path=catalog_path,
                    journal=lambda event: record(journal, event))
                hosted_clients.append(hosted_client)
                scene.update(installation=hosted_pins, tools_list=hosted_listing, calls=hosted_client.records)
                hosted_session = Session(hosted_client, prefix=campaign["request_prefix"] + "-" + label)
                require(hosted_session.manifest["installation"] == hosted_pins,
                        "hosted MCP discovery lost the administrator-selected source pins")
                backend = hosted_session.read_json(hosted_session.manifest["profile_manifests"]["backend"])
                target = hosted_session.read_json(hosted_session.manifest["profile_manifests"]["target"])
                validation = hosted_session.read_json(hosted_session.manifest["profile_manifests"]["validation"])
                require(backend["profile"] == selection["profile"]
                        and backend["target"] == target["triple"] == selection["target"]
                        and backend["object_format"] == selection["format"]
                        and backend["output_kinds"] == ["object"]
                        and backend["codegen_kinds"] == ["canonical"]
                        and backend["core_schemas"] == ["hepta.hia.program.v8"]
                        and backend["runtime_imports"] == []
                        and all(backend[key] is False for key in ("machine_plans", "evaluate_supported",
                            "adopt_supported", "rollback_supported", "object_emission_external_tool"))
                        and target["target_hardware_observed"] is False
                        and validation["supported_claims"] == ["core_admission"]
                        and validation["supported_subjects"] == ["core"]
                        and validation["independent_native_refinement"]["available"] is False,
                        "hosted ARM64 discovery changed its object-only or Core-only scope")
                example = hosted_session.read_json(hosted_session.manifest["resources"]["examples"])
                selfhost_identity_expected(example["core"])
                require(example["objective"]["required_claims"] == ["core_admission"],
                        "hosted example requests an unsupported target proof")
                frozen = hosted_session.freeze(example["workload"], objective=example["objective"],
                    budget={"max_total_wall_ms": 60000})
                candidate = hosted_session.import_program(example["core"])
                admitted = hosted_session.verify(candidate)
                require(len(admitted["checks"]) == 1 and admitted["checks"][0]["claim"] == "core_admission"
                        and admitted["checks"][0]["status"] == "proved",
                        "hosted discovery example did not receive scoped Core admission")
                emitted = hosted_session.emit(candidate,
                    receipts=[admitted["verification_receipt"]], kind="object")
                emission_call = copy.deepcopy(hosted_client.records[-1])
                receipt = hosted_session.read_json(emitted["build_receipt"])
                data = hosted_session.read(emitted["native_artifact"])
                require(hosted_session.read(receipt["object_artifact"]) == data,
                        "hosted retained object differs from the actual MCP native artifact")
                check_import_sources()
                from hepta.hia_program import verify_program
                from hepta.hia_arm64_scalar import _source_snapshot
                from hepta.object_symbols import inspect_object_symbols
                program = verify_program(example["core"])
                inventory = inspect_object_symbols(data, selection["format"], selection["machine"])
                validate_hosted_arm64_object_capture(emitted, receipt, data, selection=selection,
                    pins=hosted_pins, producer=backend["producer"], core_sha256=program.sha256,
                    input_sha256=program.input_sha256, source_snapshot_sha256=_source_snapshot(),
                    inventory=inventory, context=frozen["context"],
                    verification_receipt=admitted["verification_receipt"])
                (directory / "object.o").write_bytes(data)
                write_json(directory / "build-receipt.json", receipt)
                replay = hosted_client.call("hia_emit", emission_call["arguments"])
                require(replay == emission_call["response"], "hosted completed replay changed its original response")
                worker = retain_selected_worker_report(transport, hosted_config, emission_call,
                    hosted_pins, output, journal, directory_name=label + "-worker-output")
                denied = hosted_client.call("hia_verify", hosted_session.arguments(candidate=candidate,
                    base_program=None, validation_profile=hosted_session.profiles["validation"],
                    subject={"kind": "native_artifact", "backend_profile": hosted_session.backend,
                        "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]},
                    claims=["encoding_check"]), expected_status="rejected")
                validate_hosted_arm64_proof_rejection(denied)
                scene.update(status="PASS", discovery=hosted_session.discovery, backend=backend,
                    target=target, validation_profile=validation, example=example, context=frozen,
                    candidate=candidate, core_admission=admitted, emission=emitted, build_receipt=receipt,
                    replay=replay, emission_worker=worker, unsupported_encoding_response=denied,
                    object_sha256=sha256(data).hexdigest(), object_bytes=len(data),
                    actual_inventory={"defined": sorted(inventory["defined"]),
                                      "undefined": sorted(inventory["undefined"])})
                report["checks"][label + "_actual_MCP_SSH_object_and_original_worker"] = True
                report["checks"][label + "_target_bytes_receipt_replay_and_Core_only_scope"] = True
                save()

        if args.hosted_arm64_object_proofs:
            close_transport()
            check_import_sources()
            installed_root, package = prepare_hosted_arm64_proof_install(hepta, output, private, env)
            report["hosted_arm64_proof_package"] = package
            report["checks"]["hosted_arm64_proof_actual_sdist_wheel_and_installed_source_binding"] = True
            proof_scenes = []
            report["hosted_arm64_object_proofs"] = proof_scenes
            from hepta.hia_arm64_object_validation import CHECKER_SOURCE_FILES, ASSUMPTIONS, Budget, _solver_identity
            from hepta.hia_arm64_object_format import bind_arm64_scalar_object
            import z3
            # This reads the pinned dependency files and version only; fresh
            # solving belongs exclusively to each actual installed MCP owner.
            solver_before = _solver_identity(z3, Budget())
            for selection in HOSTED_ARM64_OBJECTS:
                close_transport()
                check_import_sources()
                require(hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                        "installed ARM proof bytes changed before the next target")
                label = "hosted-arm64-proof-" + selection["label"]
                directory = output / label
                directory.mkdir(mode=0o700)
                scene = {"selection": selection, "proof_profile": HOSTED_ARM64_OBJECT_PROOF_PROFILE,
                    "status": "STARTED", "scope": {"output_kind": "object", "target_native_calls": 0,
                        "target_hardware_observed": False, "target_linked_or_loaded": False,
                        "global_safety_proved": False, "execution_authority_granted": False,
                        "activation_attempted": False}}
                proof_scenes.append(scene)
                save()
                installation = retained_selfhost_command([sys.executable, "-B", "-E", "-s", "-m",
                    "hepta.hia_agent_worker", "--installation-manifest",
                    "--hosted-scalar-object-profile", selection["profile"],
                    "--hosted-scalar-object-proof-profile", HOSTED_ARM64_OBJECT_PROOF_PROFILE],
                    directory=directory, label="installation", environment=env, timeout=30,
                    working_directory=installed_root)
                require(installation.returncode == 0 and installation.stderr == b"",
                        "installed worker refused its exact explicit ARM proof selection")
                proof_pins = json.loads(installation.stdout)
                require(set(proof_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                        and proof_pins["worker_sha256"] == pins["worker_sha256"]
                        and proof_pins["catalog_sha256"] == pins["catalog_sha256"]
                        and proof_pins["backend_sha256"] not in observed_hosted_backends,
                        "installed proof option lost its distinct complete source/backend identity")
                observed_hosted_backends.add(proof_pins["backend_sha256"])
                proof_config = copy.deepcopy(config)
                proof_config["state_dir"] = str(private / (label + "-controller-state"))
                proof_config["hosts"]["loopback"]["remote_state_dir"] = str(private / (label + "-owner-state"))
                proof_config["hia_worker"].pop("native_helpers_manifest")
                proof_config["hia_worker"].pop("native_helpers_sha256")
                proof_config["hia_worker"].update(proof_pins, working_directory=str(installed_root),
                    state_root=str(private / (label + "-worker-state")),
                    hosted_scalar_object_profile=selection["profile"],
                    hosted_scalar_object_proof_profile=HOSTED_ARM64_OBJECT_PROOF_PROFILE)
                proof_config_path = output / (label + "-runtime-config.json")
                write_json(proof_config_path, proof_config)
                transport = open_transport(proof_config_path)
                listing = transport.list_tools()
                verify_native(listing)
                proof_client = ToolClient(checked_call, catalog_path=catalog_path,
                    journal=lambda event: record(journal, event))
                hosted_clients.append(proof_client)
                scene.update(installation=proof_pins, tools_list=listing, calls=proof_client.records)
                proof_session = Session(proof_client, prefix=campaign["request_prefix"] + "-" + label)
                require(proof_session.manifest["installation"] == proof_pins,
                        "installed proof discovery returned another administrator selection")
                backend = proof_session.read_json(proof_session.manifest["profile_manifests"]["backend"])
                target = proof_session.read_json(proof_session.manifest["profile_manifests"]["target"])
                validation = proof_session.read_json(proof_session.manifest["profile_manifests"]["validation"])
                refinement = validation.get("independent_native_refinement", {})
                require(backend["profile"] == selection["profile"]
                        and backend["target"] == target["triple"] == selection["target"]
                        and backend["object_format"] == selection["format"]
                        and backend["output_kinds"] == ["object"] and backend["codegen_kinds"] == ["canonical"]
                        and backend["core_schemas"] == ["hepta.hia.program.v8"]
                        and all(backend[key] is False for key in ("machine_plans", "evaluate_supported",
                            "adopt_supported", "rollback_supported", "object_emission_external_tool"))
                        and target["target_hardware_observed"] is False
                        and validation["hosted_scalar_object_proof_profile"] == HOSTED_ARM64_OBJECT_PROOF_PROFILE
                        and validation["supported_claims"] == ["core_admission", "lowering_refinement"]
                        and validation["supported_subjects"] == ["core", "native_artifact"]
                        and refinement.get("available") is True
                        and refinement.get("method") == HOSTED_ARM64_OBJECT_PROOF_METHOD
                        and refinement.get("artifact_profile") == HOSTED_ARM64_OBJECT_PROOF_PROFILE
                        and refinement.get("target") == selection["target"]
                        and refinement.get("object_format") == selection["format"]
                        and refinement.get("claims_per_native_request") == ["lowering_refinement"]
                        and refinement.get("maximum_owned_cli_timeout_ms") == 15000
                        and refinement.get("raw_owner_and_queries_retained") is True
                        and all(refinement.get(key) is False for key in ("producer_reemission_used",
                            "target_execution_observed", "execution_authority_granted")),
                        "installed ARM discovery broadened the finite explicit supplied-object proof")
                example = proof_session.read_json(proof_session.manifest["resources"]["examples"])
                selfhost_identity_expected(example["core"])
                require(example["objective"]["required_claims"] == ["core_admission"],
                        "object proof profile must not authorize a target execution objective")
                frozen = proof_session.freeze(example["workload"], objective=example["objective"],
                    budget={"max_total_wall_ms": 60000})
                candidate = proof_session.import_program(example["core"])
                admitted = proof_session.verify(candidate)
                require(len(admitted["checks"]) == 1 and admitted["checks"][0]["claim"] == "core_admission"
                        and admitted["checks"][0]["status"] == "proved",
                        "explicit proof profile lost scoped Core admission")
                emitted = proof_session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
                emission_call = copy.deepcopy(proof_client.records[-1])
                subject = {"kind": "native_artifact", "backend_profile": proof_session.backend,
                    "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
                arguments = proof_session.arguments(candidate=candidate, base_program=None,
                    validation_profile=proof_session.profiles["validation"], subject=subject,
                    claims=["lowering_refinement"])
                response = proof_client.call("hia_verify", arguments, expected_status=None)
                proof_call = copy.deepcopy(proof_client.records[-1])
                scene["fresh_refinement_response"] = response
                save()
                if response.get("status") != "completed":
                    diagnostic_ref = response.get("error", {}).get("details_artifact")
                    if isinstance(diagnostic_ref, dict):
                        diagnostic = proof_session.read_json(diagnostic_ref)
                        write_json(directory / "original-failure-diagnostic.json", diagnostic)
                        if isinstance(diagnostic.get("evidence", {}).get("raw_artifacts"), list):
                            retain_hosted_arm64_raw_proof(proof_session, diagnostic["evidence"], directory)
                    require(False, "original ARM proof did not complete; retained identity is not retried")
                proved = response["result"]
                checks = proved.get("checks")
                require(type(checks) is list and len(checks) == 1, "ARM proof returned a different check count")
                if checks[0].get("status") != "proved":
                    incomplete = proof_session.read_json(checks[0]["evidence_artifact"])
                    write_json(directory / "original-incomplete-evidence.json", incomplete)
                    if incomplete.get("raw_artifacts"):
                        retain_hosted_arm64_raw_proof(proof_session, incomplete, directory)
                    require(False, "original ARM model result did not prove refinement; no new key is issued")
                jobs_before = job_ids(transport, journal)
                replay = proof_client.call("hia_verify", arguments)
                jobs_after = job_ids(transport, journal)
                require(replay == response and jobs_before == jobs_after,
                        "completed ARM proof replay changed its original result or launched another owner")
                proof_worker = retain_selected_worker_report(transport, proof_config, proof_call,
                    proof_pins, output, journal, directory_name=label + "-proof-worker")
                emission_worker = retain_selected_worker_report(transport, proof_config, emission_call,
                    proof_pins, output, journal, directory_name=label + "-emission-worker")
                denied = proof_client.call("hia_verify", proof_session.arguments(candidate=candidate,
                    base_program=None, validation_profile=proof_session.profiles["validation"],
                    subject=subject, claims=["encoding_check"]), expected_status="rejected")
                validate_hosted_arm64_proof_rejection(denied)
                build_receipt = proof_session.read_json(emitted["build_receipt"])
                verification_receipt = proof_session.read_json(proved["verification_receipt"])
                proof_evidence = proof_session.read_json(checks[0]["evidence_artifact"])
                data = proof_session.read(emitted["native_artifact"])
                core_bytes = proof_session.read(candidate)
                require(proof_session.read(build_receipt["object_artifact"]) == data,
                        "installed MCP proof does not retain its actual emitted object")
                raw = retain_hosted_arm64_raw_proof(proof_session, proof_evidence, directory)
                program = verify_program(example["core"])
                inventory = inspect_object_symbols(data, selection["format"], selection["machine"])
                validate_hosted_arm64_object_capture(emitted, build_receipt, data, selection=selection,
                    pins=proof_pins, producer=backend["producer"], core_sha256=program.sha256,
                    input_sha256=program.input_sha256, source_snapshot_sha256=_source_snapshot(),
                    inventory=inventory, context=frozen["context"], verification_receipt=admitted["verification_receipt"],
                    proof_profile=HOSTED_ARM64_OBJECT_PROOF_PROFILE)
                captured = validate_hosted_arm64_proof_capture(emitted, build_receipt, proved,
                    verification_receipt, proof_evidence, raw, core_bytes, data, selection=selection,
                    pins=proof_pins, context=frozen["context"], installed=installed_root,
                    installed_inventory=package["installed_before"], checker_sources=CHECKER_SOURCE_FILES,
                    assumptions=ASSUMPTIONS, solver_identity=solver_before,
                    object_binding=bind_arm64_scalar_object(data, "identity", selection["target"]).binding)
                (directory / "object.o").write_bytes(data)
                (directory / "candidate.core").write_bytes(core_bytes)
                write_json(directory / "build-receipt.json", build_receipt)
                write_json(directory / "verification-receipt.json", verification_receipt)
                write_json(directory / "verification-evidence.json", proof_evidence)
                scene.update(status="PASS", discovery=proof_session.discovery, backend=backend, target=target,
                    validation_profile=validation, example=example, context=frozen, candidate=candidate,
                    core_admission=admitted, emission=emitted, proof=proved, replay=replay,
                    replay_owner_inventory_before=jobs_before, replay_owner_inventory_after=jobs_after,
                    proof_worker=proof_worker, emission_worker=emission_worker, capture=captured,
                    unsupported_encoding_response=denied, object_sha256=sha256(data).hexdigest(), object_bytes=len(data),
                    raw_evidence_directory=str((directory / "raw").relative_to(output)))
                report["checks"][label + "_actual_installed_MCP_SSH_owned_refinement"] = True
                report["checks"][label + "_original_queries_terminal_and_replay_scope"] = True
                save()
            installed_after = hosted_arm64_installed_inventory(installed_root)
            require(installed_after == package["installed_before"]
                    and _solver_identity(z3, Budget()) == solver_before,
                    "installed proof implementation or solver files changed across the actual two-target campaign")
            package["installed_after"] = installed_after
            write_json(output / "hosted-arm64-proof-install/package.json", package)


        if args.hosted_arm64_native_owners:
            close_transport()
            check_import_sources()
            owner_directory, owner_preparation = prepare_native_arm64_owner_components(
                hepta, output, compiler, args.cold_report.resolve(), env)
            report["native_arm64_owner_preparation"] = owner_preparation
            report["checks"]["native_arm64_two_actual_matching_cold_components"] = True
            owner_scenes = []
            report["native_arm64_owner_objects"] = owner_scenes
            operator_fields = native_arm64_owner_operator_fields(owner_preparation)
            for proof_profile in (None, HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                for selection in HOSTED_ARM64_OBJECTS:
                    close_transport()
                    check_import_sources()
                    require(hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                            "installed source changed before native ARM owner selection")
                    owner_before = inspect_native_arm64_owner_components(owner_directory,
                        compiler_sha256=owner_preparation["compiler_sha256"],
                        cold_report_sha256=owner_preparation["cold_report_sha256"],
                        cold_profile=owner_preparation["cold_profile"],
                        source_manifest=owner_preparation["source_manifest"],
                        source_inputs=owner_preparation["source_inputs"])
                    require(all(owner_before[key] == owner_preparation[key] for key in owner_before),
                            "native ARM component inputs changed before the actual route")
                    label = "native-arm64-owner-" + ("core-" if proof_profile is None else "proof-") + selection["label"]
                    directory = output / label
                    directory.mkdir(mode=0o700)
                    scene = {"selection": selection, "owner_profile": NATIVE_ARM64_OBJECT_OWNER_PROFILE,
                        "proof_profile": proof_profile, "status": "STARTED",
                        "scope": {"output_kind": "object", "codegen": "canonical",
                            "host_components": "explicit Linux x86-64 HIA lowering and container",
                            "target_native_calls": 0, "target_hardware_observed": False,
                            "target_linked_or_loaded": False, "global_safety_proved": False,
                            "execution_authority_granted": False, "activation_attempted": False}}
                    owner_scenes.append(scene)
                    save()
                    installation_argv = [sys.executable, "-B", "-E", "-s", "-m",
                        "hepta.hia_agent_worker", "--installation-manifest",
                        "--hosted-scalar-object-profile", selection["profile"],
                        *native_arm64_owner_worker_argv(owner_preparation)]
                    if proof_profile is not None:
                        installation_argv += ["--hosted-scalar-object-proof-profile", proof_profile]
                    installation = retained_selfhost_command(installation_argv,
                        directory=directory, label="installation", environment=env, timeout=30,
                        working_directory=installed_root)
                    require(type(installation.stdout) is bytes and type(installation.stderr) is bytes
                            and installation.returncode == 0 and installation.stderr == b"",
                            "installed worker refused its exact two-owner ARM selection")
                    owner_pins = json.loads(installation.stdout)
                    require(set(owner_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                            and owner_pins["worker_sha256"] == pins["worker_sha256"]
                            and owner_pins["catalog_sha256"] == pins["catalog_sha256"]
                            and owner_pins["backend_sha256"] not in observed_hosted_backends,
                            "selected native ARM owner lost its distinct complete installation identity")
                    observed_hosted_backends.add(owner_pins["backend_sha256"])
                    owner_config = copy.deepcopy(config)
                    owner_config["state_dir"] = str(private / (label + "-controller-state"))
                    owner_config["hosts"]["loopback"]["remote_state_dir"] = str(private / (label + "-owner-state"))
                    owner_config["hia_worker"].pop("native_helpers_manifest")
                    owner_config["hia_worker"].pop("native_helpers_sha256")
                    owner_config["hia_worker"].update(owner_pins, **operator_fields,
                        working_directory=str(installed_root),
                        state_root=str(private / (label + "-worker-state")),
                        hosted_scalar_object_profile=selection["profile"])
                    if proof_profile is not None:
                        owner_config["hia_worker"]["hosted_scalar_object_proof_profile"] = proof_profile
                    owner_config_path = output / (label + "-runtime-config.json")
                    write_json(owner_config_path, owner_config)
                    transport = open_transport(owner_config_path)
                    listing = transport.list_tools()
                    verify_native(listing)
                    owner_client = ToolClient(checked_call, catalog_path=catalog_path,
                        journal=lambda event: record(journal, event))
                    hosted_clients.append(owner_client)
                    scene.update(installation=owner_pins, tools_list=listing, calls=owner_client.records)
                    owner_session = Session(owner_client, prefix=campaign["request_prefix"] + "-" + label)
                    require(owner_session.manifest["installation"] == owner_pins,
                            "native ARM discovery changed the administrator-selected installation")
                    backend = owner_session.read_json(owner_session.manifest["profile_manifests"]["backend"])
                    target = owner_session.read_json(owner_session.manifest["profile_manifests"]["target"])
                    lowering = owner_session.read_json(owner_session.manifest["profile_manifests"]["lowering"])
                    validation = owner_session.read_json(owner_session.manifest["profile_manifests"]["validation"])
                    refinement = validation.get("independent_native_refinement", {})
                    require(backend["profile"] == selection["profile"]
                            and backend["target"] == target["triple"] == selection["target"]
                            and backend["object_format"] == selection["format"]
                            and backend["hosted_scalar_object_owner_profile"] == NATIVE_ARM64_OBJECT_OWNER_PROFILE
                            and backend["host_native_owners"] is True
                            and backend["native_owner_host"] == "linux-x86_64-lp64"
                            and lowering["owner_selection_implies_execution_or_proof"] is False
                            and backend["output_kinds"] == ["object"] and backend["codegen_kinds"] == ["canonical"]
                            and backend["core_schemas"] == ["hepta.hia.program.v8"]
                            and backend["runtime_imports"] == []
                            and all(backend[key] is False for key in ("machine_plans", "evaluate_supported",
                                "adopt_supported", "rollback_supported", "object_emission_external_tool"))
                            and target["target_hardware_observed"] is False
                            and validation["hosted_scalar_object_owner_profile"] == NATIVE_ARM64_OBJECT_OWNER_PROFILE
                            and validation["selected_owner_is_machine_proof"] is False,
                            "native ARM discovery broadened target authority or confused owner selection with proof")
                    expected_claims = ["core_admission"] if proof_profile is None else ["core_admission", "lowering_refinement"]
                    expected_subjects = ["core"] if proof_profile is None else ["core", "native_artifact"]
                    require(validation["supported_claims"] == expected_claims
                            and validation["supported_subjects"] == expected_subjects
                            and refinement.get("available") is (proof_profile is not None),
                            "native ARM owner changed the independently selected proof profile")
                    if proof_profile is None:
                        require("hosted_scalar_object_proof_profile" not in validation
                                and "hosted_scalar_object_proof_profile" not in backend["producer"],
                                "Core-only native owner introduced an unselected proof marker")
                    else:
                        require(validation["hosted_scalar_object_proof_profile"] == proof_profile
                                and refinement.get("method") == HOSTED_ARM64_OBJECT_PROOF_METHOD
                                and refinement.get("artifact_profile") == proof_profile
                                and refinement.get("target") == selection["target"]
                                and refinement.get("object_format") == selection["format"]
                                and refinement.get("claims_per_native_request") == ["lowering_refinement"]
                                and refinement.get("maximum_owned_cli_timeout_ms") == 15000
                                and refinement.get("raw_owner_and_queries_retained") is True
                                and all(refinement.get(key) is False for key in ("producer_reemission_used",
                                    "target_execution_observed", "execution_authority_granted")),
                                "native ARM proof discovery changed the original finite owned-CLI contract")
                    owner_guide = owner_session.read(owner_session.manifest["resources"]["native_arm64_owner_guide"])
                    require(bool(owner_guide), "selected native ARM owner guide is missing")
                    example = owner_session.read_json(owner_session.manifest["resources"]["examples"])
                    selfhost_identity_expected(example["core"])
                    require(example["objective"]["required_claims"] == ["core_admission"],
                            "native ARM example requests an unsupported target execution objective")
                    frozen = owner_session.freeze(example["workload"], objective=example["objective"],
                        budget={"max_total_wall_ms": 60000})
                    candidate = owner_session.import_program(example["core"])
                    admitted = owner_session.verify(candidate)
                    marker_fields = {"hosted_scalar_object_owner_profile": NATIVE_ARM64_OBJECT_OWNER_PROFILE,
                        "target_triple": selection["target"], "object_format": selection["format"]}
                    if proof_profile is not None:
                        marker_fields["hosted_scalar_object_proof_profile"] = proof_profile
                    require(all(admitted.get(key) == value for key, value in marker_fields.items())
                            and (proof_profile is not None or "hosted_scalar_object_proof_profile" not in admitted)
                            and len(admitted["checks"]) == 1
                            and admitted["checks"][0]["claim"] == "core_admission"
                            and admitted["checks"][0]["status"] == "proved",
                            "Core admission changed its selected owner marker or claimed machine refinement")
                    emitted = owner_session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
                    emission_call = copy.deepcopy(owner_client.records[-1])
                    emission_jobs_before = job_ids(transport, journal)
                    emission_replay = owner_client.call("hia_emit", emission_call["arguments"])
                    emission_jobs_after = job_ids(transport, journal)
                    require(emission_replay == emission_call["response"]
                            and emission_jobs_before == emission_jobs_after,
                            "completed native ARM emit replay changed artifacts or launched another worker")
                    emission_worker = retain_selected_worker_report(transport, owner_config, emission_call,
                        owner_pins, output, journal, directory_name=label + "-emission-worker")
                    build_receipt = owner_session.read_json(emitted["build_receipt"])
                    data = owner_session.read(emitted["native_artifact"])
                    core_bytes = owner_session.read(candidate)
                    require(owner_session.read(build_receipt["object_artifact"]) == data,
                            "native ARM actual MCP object differs from its retained build artifact")
                    bound_object = bind_arm64_scalar_object(data, "identity", selection["target"])
                    program = verify_program(example["core"])
                    inventory = inspect_object_symbols(data, selection["format"], selection["machine"])
                    validate_native_arm64_owner_object_capture(emitted, build_receipt, data,
                        selection=selection, pins=owner_pins, producer=backend["producer"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        source_snapshot_sha256=_source_snapshot(), inventory=inventory,
                        context=frozen["context"], verification_receipt=admitted["verification_receipt"],
                        preparation=owner_preparation, text_bytes=bound_object.text, proof_profile=proof_profile)
                    subject = {"kind": "native_artifact", "backend_profile": owner_session.backend,
                        "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
                    denied = owner_client.call("hia_verify", owner_session.arguments(candidate=candidate,
                        base_program=None, validation_profile=owner_session.profiles["validation"],
                        subject=subject, claims=["encoding_check"]), expected_status="rejected")
                    validate_hosted_arm64_proof_rejection(denied)
                    scene.update(discovery=owner_session.discovery, backend=backend, target=target,
                        validation_profile=validation, example=example, context=frozen, candidate=candidate,
                        core_admission=admitted, emission=emitted, emission_replay=emission_replay,
                        emission_replay_owner_inventory_before=emission_jobs_before,
                        emission_replay_owner_inventory_after=emission_jobs_after,
                        emission_worker=emission_worker, build_receipt=build_receipt,
                        unsupported_encoding_response=denied, object_sha256=sha256(data).hexdigest(),
                        object_bytes=len(data), object_text_sha256=sha256(bound_object.text).hexdigest(),
                        actual_inventory={"defined": sorted(inventory["defined"]),
                            "undefined": sorted(inventory["undefined"])})
                    (directory / "object.o").write_bytes(data)
                    (directory / "object.text").write_bytes(bound_object.text)
                    (directory / "candidate.core").write_bytes(core_bytes)
                    write_json(directory / "build-receipt.json", build_receipt)
                    save()
                    arguments = owner_session.arguments(candidate=candidate, base_program=None,
                        validation_profile=owner_session.profiles["validation"], subject=subject,
                        claims=["lowering_refinement"])
                    if proof_profile is None:
                        refused = owner_client.call("hia_verify", arguments, expected_status="rejected")
                        validate_hosted_arm64_proof_rejection(refused)
                        scene["unsupported_unselected_refinement_response"] = refused
                    else:
                        response = owner_client.call("hia_verify", arguments, expected_status=None)
                        proof_call = copy.deepcopy(owner_client.records[-1])
                        scene["fresh_refinement_response"] = response
                        save()
                        if response.get("status") != "completed":
                            diagnostic_ref = response.get("error", {}).get("details_artifact")
                            if isinstance(diagnostic_ref, dict):
                                diagnostic = owner_session.read_json(diagnostic_ref)
                                write_json(directory / "original-failure-diagnostic.json", diagnostic)
                                if isinstance(diagnostic.get("evidence", {}).get("raw_artifacts"), list):
                                    retain_hosted_arm64_raw_proof(owner_session, diagnostic["evidence"], directory)
                            require(False, "original native-owner ARM proof did not complete; no replacement key is issued")
                        proved = response["result"]
                        checks = proved.get("checks")
                        require(type(checks) is list and len(checks) == 1,
                                "native-owner ARM proof returned a different finite obligation claim count")
                        if checks[0].get("status") != "proved":
                            incomplete = owner_session.read_json(checks[0]["evidence_artifact"])
                            write_json(directory / "original-incomplete-evidence.json", incomplete)
                            if incomplete.get("raw_artifacts"):
                                retain_hosted_arm64_raw_proof(owner_session, incomplete, directory)
                            require(False, "original native-owner ARM model did not prove refinement; it is not retried")
                        jobs_before = job_ids(transport, journal)
                        replay = owner_client.call("hia_verify", arguments)
                        jobs_after = job_ids(transport, journal)
                        require(replay == response and jobs_before == jobs_after,
                                "completed native-owner ARM proof replay changed evidence or launched another owner")
                        proof_worker = retain_selected_worker_report(transport, owner_config, proof_call,
                            owner_pins, output, journal, directory_name=label + "-proof-worker")
                        verification_receipt = owner_session.read_json(proved["verification_receipt"])
                        proof_evidence = owner_session.read_json(checks[0]["evidence_artifact"])
                        raw = retain_hosted_arm64_raw_proof(owner_session, proof_evidence, directory)
                        captured = validate_hosted_arm64_proof_capture(emitted, build_receipt, proved,
                            verification_receipt, proof_evidence, raw, core_bytes, data, selection=selection,
                            pins=owner_pins, context=frozen["context"], installed=installed_root,
                            installed_inventory=package["installed_before"], checker_sources=CHECKER_SOURCE_FILES,
                            assumptions=ASSUMPTIONS, solver_identity=solver_before,
                            object_binding=bound_object.binding, native_owner=owner_preparation)
                        write_json(directory / "verification-receipt.json", verification_receipt)
                        write_json(directory / "verification-evidence.json", proof_evidence)
                        scene.update(proof=proved, replay=replay,
                            replay_owner_inventory_before=jobs_before, replay_owner_inventory_after=jobs_after,
                            proof_worker=proof_worker, capture=captured,
                            raw_evidence_directory=str((directory / "raw").relative_to(output)))
                    check_import_sources()
                    owner_after = inspect_native_arm64_owner_components(owner_directory,
                        compiler_sha256=owner_preparation["compiler_sha256"],
                        cold_report_sha256=owner_preparation["cold_report_sha256"],
                        cold_profile=owner_preparation["cold_profile"],
                        source_manifest=owner_preparation["source_manifest"],
                        source_inputs=owner_preparation["source_inputs"])
                    require(owner_after == owner_before
                            and hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                            "selected native ARM inputs or complete installed package changed during the actual route")
                    scene.update(status="PASS", owner_inputs_before=owner_before, owner_inputs_after=owner_after)
                    report["checks"][label + "_actual_installed_MCP_SSH_two_owner_object"] = True
                    report["checks"][label + "_selected_identity_original_receipt_and_replay"] = True
                    report["checks"][label + ("_Core_only_refinement_refused" if proof_profile is None
                        else "_fresh_owned_supplied_object_proof_and_raw_queries")] = True
                    save()
            require(_solver_identity(z3, Budget()) == solver_before,
                    "solver implementation changed across the new native-owner supplied-object scenes")
            package["native_owner_campaign_installed_after"] = hosted_arm64_installed_inventory(installed_root)
            require(package["native_owner_campaign_installed_after"] == package["installed_before"],
                    "installed package changed after the new native ARM owner scenes")
            write_json(output / "hosted-arm64-proof-install/package.json", package)

        if args.hosted_arm64_native_core_owners:
            close_transport()
            check_import_sources()
            core_owner_directory, core_owner_preparation = prepare_native_core_arm64_owner_components(
                hepta, output, compiler, args.cold_report.resolve(), env,
                base_directory=owner_directory, base_preparation=owner_preparation)
            report["native_core_arm64_owner_preparation"] = core_owner_preparation
            report["checks"]["native_core_arm64_three_actual_matching_cold_components"] = True
            owner_scenes = []
            report["native_core_arm64_owner_objects"] = owner_scenes
            operator_fields = native_core_arm64_owner_operator_fields(core_owner_preparation)
            for proof_profile in (None, HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                for selection in HOSTED_ARM64_OBJECTS:
                    close_transport()
                    check_import_sources()
                    require(hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                            "installed source changed before native ARM owner selection")
                    owner_before = inspect_native_core_arm64_owner_components(core_owner_directory,
                        base_directory=owner_directory,
                        compiler_sha256=core_owner_preparation["compiler_sha256"],
                        cold_report_sha256=core_owner_preparation["cold_report_sha256"],
                        cold_profile=core_owner_preparation["cold_profile"],
                        source_manifest=core_owner_preparation["source_manifest"],
                        source_inputs=core_owner_preparation["source_inputs"])
                    require(all(owner_before[key] == core_owner_preparation[key] for key in owner_before),
                            "native ARM component inputs changed before the actual route")
                    label = "native-core-arm64-owner-" + ("core-" if proof_profile is None else "proof-") + selection["label"]
                    directory = output / label
                    directory.mkdir(mode=0o700)
                    scene = {"selection": selection, "owner_profile": NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
                        "proof_profile": proof_profile, "status": "STARTED",
                        "scope": {"output_kind": "object", "codegen": "canonical",
                            "host_components": "explicit Linux x86-64 HIA Core admission, lowering and container",
                            "target_native_calls": 0, "target_hardware_observed": False,
                            "target_linked_or_loaded": False, "global_safety_proved": False,
                            "execution_authority_granted": False, "activation_attempted": False}}
                    owner_scenes.append(scene)
                    save()
                    installation_argv = [sys.executable, "-B", "-E", "-s", "-m",
                        "hepta.hia_agent_worker", "--installation-manifest",
                        "--hosted-scalar-object-profile", selection["profile"],
                        *native_core_arm64_owner_worker_argv(core_owner_preparation)]
                    if proof_profile is not None:
                        installation_argv += ["--hosted-scalar-object-proof-profile", proof_profile]
                    installation = retained_selfhost_command(installation_argv,
                        directory=directory, label="installation", environment=env, timeout=30,
                        working_directory=installed_root)
                    require(type(installation.stdout) is bytes and type(installation.stderr) is bytes
                            and installation.returncode == 0 and installation.stderr == b"",
                            "installed worker refused its exact three-owner ARM selection")
                    owner_pins = json.loads(installation.stdout)
                    require(set(owner_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                            and owner_pins["worker_sha256"] == pins["worker_sha256"]
                            and owner_pins["catalog_sha256"] == pins["catalog_sha256"]
                            and owner_pins["backend_sha256"] not in observed_hosted_backends,
                            "selected native ARM owner lost its distinct complete installation identity")
                    observed_hosted_backends.add(owner_pins["backend_sha256"])
                    owner_config = copy.deepcopy(config)
                    owner_config["state_dir"] = str(private / (label + "-controller-state"))
                    owner_config["hosts"]["loopback"]["remote_state_dir"] = str(private / (label + "-owner-state"))
                    owner_config["hia_worker"].pop("native_helpers_manifest")
                    owner_config["hia_worker"].pop("native_helpers_sha256")
                    owner_config["hia_worker"].update(owner_pins, **operator_fields,
                        working_directory=str(installed_root),
                        state_root=str(private / (label + "-worker-state")),
                        hosted_scalar_object_profile=selection["profile"])
                    if proof_profile is not None:
                        owner_config["hia_worker"]["hosted_scalar_object_proof_profile"] = proof_profile
                    owner_config_path = output / (label + "-runtime-config.json")
                    write_json(owner_config_path, owner_config)
                    transport = open_transport(owner_config_path)
                    listing = transport.list_tools()
                    verify_native(listing)
                    owner_client = ToolClient(checked_call, catalog_path=catalog_path,
                        journal=lambda event: record(journal, event))
                    hosted_clients.append(owner_client)
                    scene.update(installation=owner_pins, tools_list=listing, calls=owner_client.records)
                    owner_session = Session(owner_client, prefix=campaign["request_prefix"] + "-" + label)
                    require(owner_session.manifest["installation"] == owner_pins,
                            "native ARM discovery changed the administrator-selected installation")
                    backend = owner_session.read_json(owner_session.manifest["profile_manifests"]["backend"])
                    target = owner_session.read_json(owner_session.manifest["profile_manifests"]["target"])
                    lowering = owner_session.read_json(owner_session.manifest["profile_manifests"]["lowering"])
                    validation = owner_session.read_json(owner_session.manifest["profile_manifests"]["validation"])
                    refinement = validation.get("independent_native_refinement", {})
                    require(backend["profile"] == selection["profile"]
                            and backend["target"] == target["triple"] == selection["target"]
                            and backend["object_format"] == selection["format"]
                            and backend["hosted_scalar_object_owner_profile"] == NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
                            and backend["host_native_owners"] is True
                            and backend["native_owner_host"] == "linux-x86_64-lp64"
                            and lowering["owner_selection_implies_execution_or_proof"] is False
                            and backend["output_kinds"] == ["object"] and backend["codegen_kinds"] == ["canonical"]
                            and backend["core_schemas"] == ["hepta.hia.program.v8"]
                            and backend["runtime_imports"] == []
                            and all(backend[key] is False for key in ("machine_plans", "evaluate_supported",
                                "adopt_supported", "rollback_supported", "object_emission_external_tool"))
                            and target["target_hardware_observed"] is False
                            and validation["hosted_scalar_object_owner_profile"] == NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE
                            and validation["selected_owner_is_machine_proof"] is False,
                            "native ARM discovery broadened target authority or confused owner selection with proof")
                    require(backend["hosted_admission_and_publication"] is False
                            and backend["native_core_admission"] is True
                            and backend["hosted_decoding_marshalling_target_checks_and_publication"] is True
                            and lowering["owner_selection_implies_admission_execution"] is False
                            and validation["core_admission_is_machine_refinement"] is False
                            and backend["producer"]["core_admission_owner"] == "HIA"
                            and backend["producer"]["native_owner_count"] == 3
                            and backend["producer"]["selection_implies_admission_execution"] is False,
                            "Core composition discovery confused selection with an actual admission or machine proof")
                    expected_claims = ["core_admission"] if proof_profile is None else ["core_admission", "lowering_refinement"]
                    expected_subjects = ["core"] if proof_profile is None else ["core", "native_artifact"]
                    require(validation["supported_claims"] == expected_claims
                            and validation["supported_subjects"] == expected_subjects
                            and refinement.get("available") is (proof_profile is not None),
                            "native ARM owner changed the independently selected proof profile")
                    if proof_profile is None:
                        require("hosted_scalar_object_proof_profile" not in validation
                                and "hosted_scalar_object_proof_profile" not in backend["producer"],
                                "Core-only native owner introduced an unselected proof marker")
                    else:
                        require(validation["hosted_scalar_object_proof_profile"] == proof_profile
                                and refinement.get("method") == HOSTED_ARM64_OBJECT_PROOF_METHOD
                                and refinement.get("artifact_profile") == proof_profile
                                and refinement.get("target") == selection["target"]
                                and refinement.get("object_format") == selection["format"]
                                and refinement.get("claims_per_native_request") == ["lowering_refinement"]
                                and refinement.get("maximum_owned_cli_timeout_ms") == 15000
                                and refinement.get("raw_owner_and_queries_retained") is True
                                and all(refinement.get(key) is False for key in ("producer_reemission_used",
                                    "target_execution_observed", "execution_authority_granted")),
                                "native ARM proof discovery changed the original finite owned-CLI contract")
                    owner_guide = owner_session.read(owner_session.manifest["resources"]["native_arm64_owner_guide"])
                    require(bool(owner_guide), "selected native ARM owner guide is missing")
                    example = owner_session.read_json(owner_session.manifest["resources"]["examples"])
                    selfhost_identity_expected(example["core"])
                    require(example["objective"]["required_claims"] == ["core_admission"],
                            "native ARM example requests an unsupported target execution objective")
                    frozen = owner_session.freeze(example["workload"], objective=example["objective"],
                        budget={"max_total_wall_ms": 60000})
                    candidate = owner_session.import_program(example["core"])
                    core_stage_start = len(owner_client.records)
                    core_request_inventory_before = job_ids(transport, journal)
                    admitted = owner_session.verify(candidate)
                    admission_call = copy.deepcopy(owner_client.records[-1])
                    core_request_inventory_after = job_ids(transport, journal)
                    marker_fields = {"hosted_scalar_object_owner_profile": NATIVE_CORE_ARM64_OBJECT_OWNER_PROFILE,
                        "target_triple": selection["target"], "object_format": selection["format"]}
                    if proof_profile is not None:
                        marker_fields["hosted_scalar_object_proof_profile"] = proof_profile
                    require(all(admitted.get(key) == value for key, value in marker_fields.items())
                            and (proof_profile is not None or "hosted_scalar_object_proof_profile" not in admitted)
                            and len(admitted["checks"]) == 1
                            and admitted["checks"][0]["claim"] == "core_admission"
                            and admitted["checks"][0]["status"] == "proved",
                            "Core admission changed its selected owner marker or claimed machine refinement")
                    program = verify_program(example["core"])
                    canonical_core_bytes = program.canonical_bytes
                    admission_receipt = owner_session.read_json(admitted["verification_receipt"])
                    admission_evidence = owner_session.read_json(admitted["checks"][0]["evidence_artifact"])
                    admission_capture = validate_native_core_arm64_admission_capture(
                        admitted, admission_receipt, admission_evidence, selection=selection, pins=owner_pins,
                        context=frozen["context"], candidate=candidate,
                        validation_profile=owner_session.profiles["validation"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        canonical_core_bytes=canonical_core_bytes, preparation=core_owner_preparation,
                        proof_profile=proof_profile)
                    core_jobs_before = job_ids(transport, journal)
                    admission_replay = owner_client.call("hia_verify", admission_call["arguments"])
                    core_jobs_after = job_ids(transport, journal)
                    require(admission_replay == admission_call["response"] and core_jobs_before == core_jobs_after,
                            "same Runtime Core request changed its original observation or owner inventory")
                    admission_worker = retain_selected_worker_report(transport, owner_config, admission_call,
                        owner_pins, output, journal, directory_name=label + "-core-worker")
                    fresh_core_request_inventory_before = job_ids(transport, journal)
                    fresh_admitted = owner_session.verify(candidate)
                    fresh_admission_call = copy.deepcopy(owner_client.records[-1])
                    fresh_core_request_inventory_after = job_ids(transport, journal)
                    require(fresh_admission_call["arguments"]["request_key"]
                            != admission_call["arguments"]["request_key"],
                            "fresh Core admission reused the original request key")
                    fresh_admission_receipt = owner_session.read_json(fresh_admitted["verification_receipt"])
                    fresh_admission_evidence = owner_session.read_json(fresh_admitted["checks"][0]["evidence_artifact"])
                    fresh_admission_capture = validate_native_core_arm64_admission_capture(
                        fresh_admitted, fresh_admission_receipt, fresh_admission_evidence,
                        selection=selection, pins=owner_pins, context=frozen["context"], candidate=candidate,
                        validation_profile=owner_session.profiles["validation"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        canonical_core_bytes=canonical_core_bytes, preparation=core_owner_preparation,
                        proof_profile=proof_profile)
                    fresh_admission_worker = retain_selected_worker_report(
                        transport, owner_config, fresh_admission_call, owner_pins, output, journal,
                        directory_name=label + "-fresh-core-worker")
                    require(set(core_request_inventory_after) - set(core_request_inventory_before)
                            == {admission_worker["owner"]["id"]}
                            and set(fresh_core_request_inventory_after) - set(fresh_core_request_inventory_before)
                            == {fresh_admission_worker["owner"]["id"]},
                            "Core request boundaries do not identify exactly one new original Runtime worker each")
                    require(fresh_admission_capture["observation_scope"] != admission_capture["observation_scope"]
                            and fresh_admission_worker["owner"]["id"] != admission_worker["owner"]["id"]
                            and owner_session.read_json(admitted["verification_receipt"]) == admission_receipt
                            and owner_session.read_json(admitted["checks"][0]["evidence_artifact"]) == admission_evidence,
                            "fresh Core verification relabeled or replaced an earlier successful observation")
                    core_stage_calls = copy.deepcopy(owner_client.records[core_stage_start:])
                    require(all(row["tool"] not in {"hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback"}
                                and (row["tool"] != "hia_verify" or
                                    row["arguments"]["subject"] == {"kind": "core"}
                                    and row["arguments"]["claims"] == ["core_admission"])
                                for row in core_stage_calls),
                            "Core-only stage requested object generation, machine proof or execution")
                    scene.update(
                        core_request_inventory_before=core_request_inventory_before,
                        core_request_inventory_after=core_request_inventory_after,
                        fresh_core_request_inventory_before=fresh_core_request_inventory_before,
                        fresh_core_request_inventory_after=fresh_core_request_inventory_after,
                        core_admission_receipt=admission_receipt,
                        core_admission_evidence=admission_evidence, core_admission_capture=admission_capture,
                        core_admission_worker=admission_worker, core_admission_replay=admission_replay,
                        core_replay_owner_inventory_before=core_jobs_before,
                        core_replay_owner_inventory_after=core_jobs_after,
                        fresh_core_admission=fresh_admitted, fresh_core_admission_receipt=fresh_admission_receipt,
                        fresh_core_admission_evidence=fresh_admission_evidence,
                        fresh_core_admission_capture=fresh_admission_capture,
                        fresh_core_admission_worker=fresh_admission_worker,
                        core_stage_calls=core_stage_calls,
                        replay_scope="same Runtime owner reuses its terminal; independent worker/service replay may revalidate Core and retains the original admission observation",
                        total_native_entry_count_claimed=False)
                    write_json(directory / "core-admission-receipt.json", admission_receipt)
                    write_json(directory / "core-admission-evidence.json", admission_evidence)
                    write_json(directory / "fresh-core-admission-receipt.json", fresh_admission_receipt)
                    write_json(directory / "fresh-core-admission-evidence.json", fresh_admission_evidence)
                    (directory / "canonical.core").write_bytes(canonical_core_bytes)
                    save()
                    emitted = owner_session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
                    emission_call = copy.deepcopy(owner_client.records[-1])
                    emission_jobs_before = job_ids(transport, journal)
                    emission_replay = owner_client.call("hia_emit", emission_call["arguments"])
                    emission_jobs_after = job_ids(transport, journal)
                    require(emission_replay == emission_call["response"]
                            and emission_jobs_before == emission_jobs_after,
                            "completed native ARM emit replay changed artifacts or launched another worker")
                    emission_worker = retain_selected_worker_report(transport, owner_config, emission_call,
                        owner_pins, output, journal, directory_name=label + "-emission-worker")
                    build_receipt = owner_session.read_json(emitted["build_receipt"])
                    data = owner_session.read(emitted["native_artifact"])
                    core_bytes = owner_session.read(candidate)
                    require(owner_session.read(build_receipt["object_artifact"]) == data,
                            "native ARM actual MCP object differs from its retained build artifact")
                    bound_object = bind_arm64_scalar_object(data, "identity", selection["target"])
                    program = verify_program(example["core"])
                    inventory = inspect_object_symbols(data, selection["format"], selection["machine"])
                    validate_native_core_arm64_owner_object_capture(emitted, build_receipt, data,
                        selection=selection, pins=owner_pins, producer=backend["producer"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        source_snapshot_sha256=_source_snapshot(), inventory=inventory,
                        context=frozen["context"], verification_receipt=admitted["verification_receipt"],
                        preparation=core_owner_preparation, text_bytes=bound_object.text,
                        canonical_core_bytes=canonical_core_bytes, proof_profile=proof_profile)
                    raw_admission = build_receipt["native_build"]["producer_receipt"]["core_admission_observation"]
                    require(raw_admission["observation_scope"] not in {
                                admission_capture["observation_scope"], fresh_admission_capture["observation_scope"]}
                            and emission_worker["owner"]["id"] not in {
                                admission_worker["owner"]["id"], fresh_admission_worker["owner"]["id"]},
                            "fresh object builder reused a different worker's old admission observation")
                    subject = {"kind": "native_artifact", "backend_profile": owner_session.backend,
                        "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
                    denied = owner_client.call("hia_verify", owner_session.arguments(candidate=candidate,
                        base_program=None, validation_profile=owner_session.profiles["validation"],
                        subject=subject, claims=["encoding_check"]), expected_status="rejected")
                    validate_hosted_arm64_proof_rejection(denied)
                    scene.update(discovery=owner_session.discovery, backend=backend, target=target,
                        validation_profile=validation, example=example, context=frozen, candidate=candidate,
                        core_admission=admitted, emission=emitted, emission_replay=emission_replay,
                        emission_replay_owner_inventory_before=emission_jobs_before,
                        emission_replay_owner_inventory_after=emission_jobs_after,
                        emission_worker=emission_worker, build_receipt=build_receipt,
                        unsupported_encoding_response=denied, object_sha256=sha256(data).hexdigest(),
                        object_bytes=len(data), object_text_sha256=sha256(bound_object.text).hexdigest(),
                        actual_inventory={"defined": sorted(inventory["defined"]),
                            "undefined": sorted(inventory["undefined"])})
                    (directory / "object.o").write_bytes(data)
                    (directory / "object.text").write_bytes(bound_object.text)
                    (directory / "candidate.core").write_bytes(core_bytes)
                    write_json(directory / "build-receipt.json", build_receipt)
                    save()
                    arguments = owner_session.arguments(candidate=candidate, base_program=None,
                        validation_profile=owner_session.profiles["validation"], subject=subject,
                        claims=["lowering_refinement"])
                    if proof_profile is None:
                        refused = owner_client.call("hia_verify", arguments, expected_status="rejected")
                        validate_hosted_arm64_proof_rejection(refused)
                        scene["unsupported_unselected_refinement_response"] = refused
                    else:
                        response = owner_client.call("hia_verify", arguments, expected_status=None)
                        proof_call = copy.deepcopy(owner_client.records[-1])
                        scene["fresh_refinement_response"] = response
                        save()
                        if response.get("status") != "completed":
                            diagnostic_ref = response.get("error", {}).get("details_artifact")
                            if isinstance(diagnostic_ref, dict):
                                diagnostic = owner_session.read_json(diagnostic_ref)
                                write_json(directory / "original-failure-diagnostic.json", diagnostic)
                                if isinstance(diagnostic.get("evidence", {}).get("raw_artifacts"), list):
                                    retain_hosted_arm64_raw_proof(owner_session, diagnostic["evidence"], directory)
                            require(False, "original native-owner ARM proof did not complete; no replacement key is issued")
                        proved = response["result"]
                        checks = proved.get("checks")
                        require(type(checks) is list and len(checks) == 1,
                                "native-owner ARM proof returned a different finite obligation claim count")
                        if checks[0].get("status") != "proved":
                            incomplete = owner_session.read_json(checks[0]["evidence_artifact"])
                            write_json(directory / "original-incomplete-evidence.json", incomplete)
                            if incomplete.get("raw_artifacts"):
                                retain_hosted_arm64_raw_proof(owner_session, incomplete, directory)
                            require(False, "original native-owner ARM model did not prove refinement; it is not retried")
                        jobs_before = job_ids(transport, journal)
                        replay = owner_client.call("hia_verify", arguments)
                        jobs_after = job_ids(transport, journal)
                        require(replay == response and jobs_before == jobs_after,
                                "completed native-owner ARM proof replay changed evidence or launched another owner")
                        proof_worker = retain_selected_worker_report(transport, owner_config, proof_call,
                            owner_pins, output, journal, directory_name=label + "-proof-worker")
                        verification_receipt = owner_session.read_json(proved["verification_receipt"])
                        proof_evidence = owner_session.read_json(checks[0]["evidence_artifact"])
                        raw = retain_hosted_arm64_raw_proof(owner_session, proof_evidence, directory)
                        captured = validate_hosted_arm64_proof_capture(emitted, build_receipt, proved,
                            verification_receipt, proof_evidence, raw, core_bytes, data, selection=selection,
                            pins=owner_pins, context=frozen["context"], installed=installed_root,
                            installed_inventory=package["installed_before"], checker_sources=CHECKER_SOURCE_FILES,
                            assumptions=ASSUMPTIONS, solver_identity=solver_before,
                            object_binding=bound_object.binding, native_core_owner=core_owner_preparation,
                            canonical_core_bytes=canonical_core_bytes)
                        write_json(directory / "verification-receipt.json", verification_receipt)
                        write_json(directory / "verification-evidence.json", proof_evidence)
                        scene.update(proof=proved, replay=replay,
                            replay_owner_inventory_before=jobs_before, replay_owner_inventory_after=jobs_after,
                            proof_worker=proof_worker, capture=captured,
                            raw_evidence_directory=str((directory / "raw").relative_to(output)))
                    check_import_sources()
                    owner_after = inspect_native_core_arm64_owner_components(core_owner_directory,
                        base_directory=owner_directory,
                        compiler_sha256=core_owner_preparation["compiler_sha256"],
                        cold_report_sha256=core_owner_preparation["cold_report_sha256"],
                        cold_profile=core_owner_preparation["cold_profile"],
                        source_manifest=core_owner_preparation["source_manifest"],
                        source_inputs=core_owner_preparation["source_inputs"])
                    require(owner_after == owner_before
                            and hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                            "selected native ARM inputs or complete installed package changed during the actual route")
                    scene.update(status="PASS", owner_inputs_before=owner_before, owner_inputs_after=owner_after)
                    report["checks"][label + "_actual_installed_MCP_SSH_three_owner_object"] = True
                    report["checks"][label + "_selected_identity_original_receipt_and_replay"] = True
                    report["checks"][label + "_actual_current_Core_entry_and_original_replay"] = True
                    report["checks"][label + "_fresh_Core_worker_does_not_relabel_prior_observation"] = True
                    report["checks"][label + ("_Core_only_refinement_refused" if proof_profile is None
                        else "_fresh_owned_supplied_object_proof_and_raw_queries")] = True
                    save()
            require(_solver_identity(z3, Budget()) == solver_before,
                    "solver implementation changed across the new native-owner supplied-object scenes")
            package["native_core_owner_campaign_installed_after"] = hosted_arm64_installed_inventory(installed_root)
            require(package["native_core_owner_campaign_installed_after"] == package["installed_before"],
                    "installed package changed after the new native ARM owner scenes")
            write_json(output / "hosted-arm64-proof-install/package.json", package)

        if args.hosted_arm64_native_json_core_owners:
            close_transport()
            check_import_sources()
            json_core_owner_directory, json_core_owner_preparation = prepare_native_json_core_arm64_owner_components(
                hepta, output, compiler, args.cold_report.resolve(), env,
                core_directory=core_owner_directory, base_directory=owner_directory,
                core_preparation=core_owner_preparation)
            report["native_json_core_arm64_owner_preparation"] = json_core_owner_preparation
            report["checks"]["native_json_core_arm64_six_actual_matching_cold_components"] = True
            owner_scenes = []
            report["native_json_core_arm64_owner_objects"] = owner_scenes
            operator_fields = native_json_core_arm64_owner_operator_fields(json_core_owner_preparation)
            for proof_profile in (None, HOSTED_ARM64_OBJECT_PROOF_PROFILE):
                for selection in HOSTED_ARM64_OBJECTS:
                    close_transport()
                    check_import_sources()
                    require(hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                            "installed source changed before native ARM owner selection")
                    owner_before = inspect_native_json_core_arm64_owner_components(json_core_owner_directory,
                        core_directory=core_owner_directory, base_directory=owner_directory,
                        compiler_sha256=json_core_owner_preparation["compiler_sha256"],
                        cold_report_sha256=json_core_owner_preparation["cold_report_sha256"],
                        cold_profile=json_core_owner_preparation["cold_profile"],
                        source_manifest=json_core_owner_preparation["source_manifest"],
                        source_inputs=json_core_owner_preparation["source_inputs"])
                    require(all(owner_before[key] == json_core_owner_preparation[key] for key in owner_before),
                            "native ARM component inputs changed before the actual route")
                    label = "native-json-core-arm64-owner-" + ("core-" if proof_profile is None else "proof-") + selection["label"]
                    directory = output / label
                    directory.mkdir(mode=0o700)
                    scene = {"selection": selection, "owner_profile": NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE,
                        "proof_profile": proof_profile, "status": "STARTED",
                        "scope": {"output_kind": "object", "codegen": "canonical",
                            "host_components": "explicit Linux x86-64 HIA raw JSON decode/canonicalize, Core, packet, lowering and container",
                            "target_native_calls": 0, "target_hardware_observed": False,
                            "target_linked_or_loaded": False, "global_safety_proved": False,
                            "execution_authority_granted": False, "activation_attempted": False}}
                    owner_scenes.append(scene)
                    save()
                    installation_argv = [sys.executable, "-B", "-E", "-s", "-m",
                        "hepta.hia_agent_worker", "--installation-manifest",
                        "--hosted-scalar-object-profile", selection["profile"],
                        *native_json_core_arm64_owner_worker_argv(json_core_owner_preparation)]
                    if proof_profile is not None:
                        installation_argv += ["--hosted-scalar-object-proof-profile", proof_profile]
                    installation = retained_selfhost_command(installation_argv,
                        directory=directory, label="installation", environment=env, timeout=30,
                        working_directory=installed_root)
                    require(type(installation.stdout) is bytes and type(installation.stderr) is bytes
                            and installation.returncode == 0 and installation.stderr == b"",
                            "installed worker refused its exact six-owner ARM selection")
                    owner_pins = json.loads(installation.stdout)
                    require(set(owner_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                            and owner_pins["worker_sha256"] == pins["worker_sha256"]
                            and owner_pins["catalog_sha256"] == pins["catalog_sha256"]
                            and owner_pins["backend_sha256"] not in observed_hosted_backends,
                            "selected native ARM owner lost its distinct complete installation identity")
                    observed_hosted_backends.add(owner_pins["backend_sha256"])
                    owner_config = copy.deepcopy(config)
                    owner_config["state_dir"] = str(private / (label + "-controller-state"))
                    owner_config["hosts"]["loopback"]["remote_state_dir"] = str(private / (label + "-owner-state"))
                    owner_config["hia_worker"].pop("native_helpers_manifest")
                    owner_config["hia_worker"].pop("native_helpers_sha256")
                    owner_config["hia_worker"].update(owner_pins, **operator_fields,
                        working_directory=str(installed_root),
                        state_root=str(private / (label + "-worker-state")),
                        hosted_scalar_object_profile=selection["profile"])
                    if proof_profile is not None:
                        owner_config["hia_worker"]["hosted_scalar_object_proof_profile"] = proof_profile
                    owner_config_path = output / (label + "-runtime-config.json")
                    write_json(owner_config_path, owner_config)
                    transport = open_transport(owner_config_path)
                    listing = transport.list_tools()
                    verify_native(listing)
                    owner_client = ToolClient(checked_call, catalog_path=catalog_path,
                        journal=lambda event: record(journal, event))
                    hosted_clients.append(owner_client)
                    scene.update(installation=owner_pins, tools_list=listing, calls=owner_client.records)
                    owner_session = Session(owner_client, prefix=campaign["request_prefix"] + "-" + label)
                    require(owner_session.manifest["installation"] == owner_pins,
                            "native ARM discovery changed the administrator-selected installation")
                    backend = owner_session.read_json(owner_session.manifest["profile_manifests"]["backend"])
                    target = owner_session.read_json(owner_session.manifest["profile_manifests"]["target"])
                    lowering = owner_session.read_json(owner_session.manifest["profile_manifests"]["lowering"])
                    validation = owner_session.read_json(owner_session.manifest["profile_manifests"]["validation"])
                    refinement = validation.get("independent_native_refinement", {})
                    require(backend["profile"] == selection["profile"]
                            and backend["target"] == target["triple"] == selection["target"]
                            and backend["object_format"] == selection["format"]
                            and backend["hosted_scalar_object_owner_profile"] == NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
                            and backend["host_native_owners"] is True
                            and backend["native_owner_host"] == "linux-x86_64-lp64"
                            and lowering["owner_selection_implies_execution_or_proof"] is False
                            and backend["output_kinds"] == ["object"] and backend["codegen_kinds"] == ["canonical"]
                            and backend["core_schemas"] == ["hepta.hia.program.v8"]
                            and backend["runtime_imports"] == []
                            and all(backend[key] is False for key in ("machine_plans", "evaluate_supported",
                                "adopt_supported", "rollback_supported", "object_emission_external_tool"))
                            and target["target_hardware_observed"] is False
                            and validation["hosted_scalar_object_owner_profile"] == NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE
                            and validation["selected_owner_is_machine_proof"] is False,
                            "native ARM discovery broadened target authority or confused owner selection with proof")
                    require(backend["hosted_admission_and_publication"] is False
                            and backend["native_core_admission"] is True
                            and backend["native_raw_core_json_intake"] is True
                            and backend["native_scalar_packet_from_canonical_core"] is True
                            and backend["hosted_envelopes_dict_snapshots_ffi_target_checks_and_publication"] is True
                            and lowering["raw_core_intake_callers"] == ["agent_program", "agent_candidate_import"]
                            and lowering["raw_core_intake_limits"] == {"bytes": 8388608, "nodes": 262144,
                                "edit_depth": 128, "core_depth": 64}
                            and lowering["raw_intake_does_not_inherit_public_dict_history"] is True
                            and validation["retained_raw_intake_is_not_parser_refinement_proof"] is True
                            and lowering["owner_selection_implies_admission_execution"] is False
                            and validation["core_admission_is_machine_refinement"] is False
                            and backend["producer"]["core_admission_owner"] == "HIA"
                            and backend["producer"]["native_owner_count"] == 6
                            and backend["producer"]["selection_implies_admission_execution"] is False,
                            "Core composition discovery confused selection with an actual admission or machine proof")
                    expected_claims = ["core_admission"] if proof_profile is None else ["core_admission", "lowering_refinement"]
                    expected_subjects = ["core"] if proof_profile is None else ["core", "native_artifact"]
                    require(validation["supported_claims"] == expected_claims
                            and validation["supported_subjects"] == expected_subjects
                            and refinement.get("available") is (proof_profile is not None),
                            "native ARM owner changed the independently selected proof profile")
                    if proof_profile is None:
                        require("hosted_scalar_object_proof_profile" not in validation
                                and "hosted_scalar_object_proof_profile" not in backend["producer"],
                                "Core-only native owner introduced an unselected proof marker")
                    else:
                        require(validation["hosted_scalar_object_proof_profile"] == proof_profile
                                and refinement.get("method") == HOSTED_ARM64_OBJECT_PROOF_METHOD
                                and refinement.get("artifact_profile") == proof_profile
                                and refinement.get("target") == selection["target"]
                                and refinement.get("object_format") == selection["format"]
                                and refinement.get("claims_per_native_request") == ["lowering_refinement"]
                                and refinement.get("maximum_owned_cli_timeout_ms") == 15000
                                and refinement.get("raw_owner_and_queries_retained") is True
                                and all(refinement.get(key) is False for key in ("producer_reemission_used",
                                    "target_execution_observed", "execution_authority_granted")),
                                "native ARM proof discovery changed the original finite owned-CLI contract")
                    owner_guide = owner_session.read(owner_session.manifest["resources"]["native_arm64_owner_guide"])
                    require(bool(owner_guide), "selected native ARM owner guide is missing")
                    example = owner_session.read_json(owner_session.manifest["resources"]["examples"])
                    selfhost_identity_expected(example["core"])
                    require(example["objective"]["required_claims"] == ["core_admission"],
                            "native ARM example requests an unsupported target execution objective")
                    # Finish the original context's requests before exporting their immutable evidence.
                    # Readback remains mandatory before PASS; it cannot consume a later request's budget.
                    frozen, budget_observation = freeze_observed_context(owner_session, example["workload"],
                        state_root=owner_config["hia_worker"]["state_root"], label=label,
                        objective=example["objective"], budget={"max_total_wall_ms": 60000})
                    scene["context_budget_observation"] = budget_observation
                    candidate = owner_session.import_program(example["core"])
                    import_call = copy.deepcopy(owner_client.records[-1])
                    import_jobs_before = job_ids(transport, journal)
                    import_replay = owner_client.call("hia_candidate", import_call["arguments"])
                    import_jobs_after = job_ids(transport, journal)
                    require(import_replay == import_call["response"] and import_jobs_before == import_jobs_after,
                            "same-key raw import changed the original diagnostic or launched another worker")
                    core_stage_start = len(owner_client.records)
                    core_request_inventory_before = job_ids(transport, journal)
                    admitted = owner_session.verify(candidate)
                    admission_call = copy.deepcopy(owner_client.records[-1])
                    core_request_inventory_after = job_ids(transport, journal)
                    marker_fields = {"hosted_scalar_object_owner_profile": NATIVE_JSON_CORE_ARM64_OBJECT_OWNER_PROFILE,
                        "target_triple": selection["target"], "object_format": selection["format"]}
                    if proof_profile is not None:
                        marker_fields["hosted_scalar_object_proof_profile"] = proof_profile
                    require(all(admitted.get(key) == value for key, value in marker_fields.items())
                            and (proof_profile is not None or "hosted_scalar_object_proof_profile" not in admitted)
                            and len(admitted["checks"]) == 1
                            and admitted["checks"][0]["claim"] == "core_admission"
                            and admitted["checks"][0]["status"] == "proved",
                            "Core admission changed its selected owner marker or claimed machine refinement")
                    core_jobs_before = job_ids(transport, journal)
                    admission_replay = owner_client.call("hia_verify", admission_call["arguments"])
                    core_jobs_after = job_ids(transport, journal)
                    require(admission_replay == admission_call["response"] and core_jobs_before == core_jobs_after,
                            "same Runtime Core request changed its original observation or owner inventory")
                    fresh_core_request_inventory_before = job_ids(transport, journal)
                    fresh_admitted = owner_session.verify(candidate)
                    fresh_admission_call = copy.deepcopy(owner_client.records[-1])
                    fresh_core_request_inventory_after = job_ids(transport, journal)
                    require(fresh_admission_call["arguments"]["request_key"]
                            != admission_call["arguments"]["request_key"],
                            "fresh Core admission reused the original request key")
                    core_stage_calls = copy.deepcopy(owner_client.records[core_stage_start:])
                    require(all(row["tool"] not in {"hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback"}
                                and (row["tool"] != "hia_verify" or
                                    row["arguments"]["subject"] == {"kind": "core"}
                                    and row["arguments"]["claims"] == ["core_admission"])
                                for row in core_stage_calls),
                            "Core-only stage requested object generation, machine proof or execution")
                    emitted = owner_session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
                    emission_call = copy.deepcopy(owner_client.records[-1])
                    emission_jobs_before = job_ids(transport, journal)
                    emission_replay = owner_client.call("hia_emit", emission_call["arguments"])
                    emission_jobs_after = job_ids(transport, journal)
                    require(emission_replay == emission_call["response"]
                            and emission_jobs_before == emission_jobs_after,
                            "completed native ARM emit replay changed artifacts or launched another worker")
                    budget_observation["emission_observed_unix_ns"] = str(time.time_ns())
                    subject = {"kind": "native_artifact", "backend_profile": owner_session.backend,
                        "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
                    denied = owner_client.call("hia_verify", owner_session.arguments(candidate=candidate,
                        base_program=None, validation_profile=owner_session.profiles["validation"],
                        subject=subject, claims=["encoding_check"]), expected_status="rejected")
                    validate_hosted_arm64_proof_rejection(denied)
                    arguments = owner_session.arguments(candidate=candidate, base_program=None,
                        validation_profile=owner_session.profiles["validation"], subject=subject,
                        claims=["lowering_refinement"])
                    if proof_profile is None:
                        refused = owner_client.call("hia_verify", arguments, expected_status="rejected")
                        validate_hosted_arm64_proof_rejection(refused)
                        scene["unsupported_unselected_refinement_response"] = refused
                    else:
                        response = owner_client.call("hia_verify", arguments, expected_status=None)
                        proof_call = copy.deepcopy(owner_client.records[-1])
                        scene["fresh_refinement_response"] = response
                        if response.get("status") != "completed":
                            diagnostic_ref = response.get("error", {}).get("details_artifact")
                            if isinstance(diagnostic_ref, dict):
                                diagnostic = owner_session.read_json(diagnostic_ref)
                                write_json(directory / "original-failure-diagnostic.json", diagnostic)
                                if isinstance(diagnostic.get("evidence", {}).get("raw_artifacts"), list):
                                    retain_hosted_arm64_raw_proof(owner_session, diagnostic["evidence"], directory)
                            require(False, "original native-owner ARM proof did not complete; no replacement key is issued")
                        proved = response["result"]
                        checks = proved.get("checks")
                        require(type(checks) is list and len(checks) == 1,
                                "native-owner ARM proof returned a different finite obligation claim count")
                        if checks[0].get("status") != "proved":
                            incomplete = owner_session.read_json(checks[0]["evidence_artifact"])
                            write_json(directory / "original-incomplete-evidence.json", incomplete)
                            if incomplete.get("raw_artifacts"):
                                retain_hosted_arm64_raw_proof(owner_session, incomplete, directory)
                            require(False, "original native-owner ARM model did not prove refinement; it is not retried")
                        jobs_before = job_ids(transport, journal)
                        replay = owner_client.call("hia_verify", arguments)
                        jobs_after = job_ids(transport, journal)
                        require(replay == response and jobs_before == jobs_after,
                                "completed native-owner ARM proof replay changed evidence or launched another owner")
                    budget_observation["requests_complete_unix_ns"] = str(time.time_ns())
                    budget_observation["requests_elapsed_from_context_ns"] = str(
                        int(budget_observation["requests_complete_unix_ns"])
                        - int(budget_observation["context_created_unix_ns"]))

                    # These observers read the original artifacts and owners; no new request is substituted.
                    import_worker = retain_selected_worker_report(transport, owner_config, import_call,
                        owner_pins, output, journal, directory_name=label + "-import-worker")
                    original_import_bytes = owner_session.read(import_call["arguments"]["change"]["source"])
                    import_diagnostics = owner_session.read_json(import_call["response"]["result"]["diagnostics"])
                    candidate_raw_bytes = owner_session.read(candidate)
                    program = verify_program(example["core"])
                    canonical_core_bytes = program.canonical_bytes
                    require(candidate_raw_bytes == canonical_core_bytes,
                            "actual imported candidate differs from the retained canonical example")
                    import_capture = validate_native_json_core_import_capture(
                        import_call, import_diagnostics, original_import_bytes, canonical_core_bytes,
                        json_core_owner_preparation, candidate=candidate, context=frozen["context"])
                    scene.update(original_import_call=import_call, import_worker=import_worker,
                        original_import_diagnostics=import_diagnostics, raw_import_capture=import_capture,
                        raw_import_replay=import_replay, import_replay_owner_inventory_before=import_jobs_before,
                        import_replay_owner_inventory_after=import_jobs_after,
                        original_import_sha256=sha256(original_import_bytes).hexdigest(),
                        candidate_raw_sha256=sha256(candidate_raw_bytes).hexdigest(),
                        raw_intake_scope="only the current issued raw artifact and native stage completions",
                        public_dict_input_has_inherited_raw_history=False)
                    (directory / "original-import.core").write_bytes(original_import_bytes)
                    write_json(directory / "raw-import-diagnostics.json", import_diagnostics)
                    save()
                    program = verify_program(example["core"])
                    canonical_core_bytes = program.canonical_bytes
                    admission_receipt = owner_session.read_json(admitted["verification_receipt"])
                    admission_evidence = owner_session.read_json(admitted["checks"][0]["evidence_artifact"])
                    admission_capture = validate_native_json_core_arm64_admission_capture(
                        admitted, admission_receipt, admission_evidence, selection=selection, pins=owner_pins,
                        context=frozen["context"], candidate=candidate,
                        validation_profile=owner_session.profiles["validation"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        canonical_core_bytes=canonical_core_bytes, preparation=json_core_owner_preparation,
                        raw_core_bytes=candidate_raw_bytes, proof_profile=proof_profile)
                    admission_worker = retain_selected_worker_report(transport, owner_config, admission_call,
                        owner_pins, output, journal, directory_name=label + "-core-worker")
                    fresh_admission_receipt = owner_session.read_json(fresh_admitted["verification_receipt"])
                    fresh_admission_evidence = owner_session.read_json(fresh_admitted["checks"][0]["evidence_artifact"])
                    fresh_admission_capture = validate_native_json_core_arm64_admission_capture(
                        fresh_admitted, fresh_admission_receipt, fresh_admission_evidence,
                        selection=selection, pins=owner_pins, context=frozen["context"], candidate=candidate,
                        validation_profile=owner_session.profiles["validation"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        canonical_core_bytes=canonical_core_bytes, preparation=json_core_owner_preparation,
                        raw_core_bytes=candidate_raw_bytes, proof_profile=proof_profile)
                    fresh_admission_worker = retain_selected_worker_report(
                        transport, owner_config, fresh_admission_call, owner_pins, output, journal,
                        directory_name=label + "-fresh-core-worker")
                    require(set(core_request_inventory_after) - set(core_request_inventory_before)
                            == {admission_worker["owner"]["id"]}
                            and set(fresh_core_request_inventory_after) - set(fresh_core_request_inventory_before)
                            == {fresh_admission_worker["owner"]["id"]},
                            "Core request boundaries do not identify exactly one new original Runtime worker each")
                    require(fresh_admission_capture["observation_scope"] != admission_capture["observation_scope"]
                            and fresh_admission_worker["owner"]["id"] != admission_worker["owner"]["id"]
                            and owner_session.read_json(admitted["verification_receipt"]) == admission_receipt
                            and owner_session.read_json(admitted["checks"][0]["evidence_artifact"]) == admission_evidence,
                            "fresh Core verification relabeled or replaced an earlier successful observation")
                    scene.update(
                        core_request_inventory_before=core_request_inventory_before,
                        core_request_inventory_after=core_request_inventory_after,
                        fresh_core_request_inventory_before=fresh_core_request_inventory_before,
                        fresh_core_request_inventory_after=fresh_core_request_inventory_after,
                        core_admission_receipt=admission_receipt,
                        core_admission_evidence=admission_evidence, core_admission_capture=admission_capture,
                        core_admission_worker=admission_worker, core_admission_replay=admission_replay,
                        core_replay_owner_inventory_before=core_jobs_before,
                        core_replay_owner_inventory_after=core_jobs_after,
                        fresh_core_admission=fresh_admitted, fresh_core_admission_receipt=fresh_admission_receipt,
                        fresh_core_admission_evidence=fresh_admission_evidence,
                        fresh_core_admission_capture=fresh_admission_capture,
                        fresh_core_admission_worker=fresh_admission_worker,
                        core_stage_calls=core_stage_calls,
                        replay_scope="same Runtime owner reuses its terminal; independent worker/service replay may revalidate Core and retains the original admission observation",
                        total_native_entry_count_claimed=False)
                    write_json(directory / "core-admission-receipt.json", admission_receipt)
                    write_json(directory / "core-admission-evidence.json", admission_evidence)
                    write_json(directory / "fresh-core-admission-receipt.json", fresh_admission_receipt)
                    write_json(directory / "fresh-core-admission-evidence.json", fresh_admission_evidence)
                    (directory / "canonical.core").write_bytes(canonical_core_bytes)
                    save()
                    emission_worker = retain_selected_worker_report(transport, owner_config, emission_call,
                        owner_pins, output, journal, directory_name=label + "-emission-worker")
                    build_receipt = owner_session.read_json(emitted["build_receipt"])
                    data = owner_session.read(emitted["native_artifact"])
                    core_bytes = owner_session.read(candidate)
                    require(owner_session.read(build_receipt["object_artifact"]) == data,
                            "native ARM actual MCP object differs from its retained build artifact")
                    bound_object = bind_arm64_scalar_object(data, "identity", selection["target"])
                    program = verify_program(example["core"])
                    inventory = inspect_object_symbols(data, selection["format"], selection["machine"])
                    object_capture = validate_native_json_core_arm64_owner_object_capture(emitted, build_receipt, data,
                        selection=selection, pins=owner_pins, producer=backend["producer"],
                        core_sha256=program.sha256, input_sha256=program.input_sha256,
                        source_snapshot_sha256=_source_snapshot(), inventory=inventory,
                        context=frozen["context"], verification_receipt=admitted["verification_receipt"],
                        preparation=json_core_owner_preparation, text_bytes=bound_object.text,
                        canonical_core_bytes=canonical_core_bytes, raw_core_bytes=candidate_raw_bytes,
                        proof_profile=proof_profile)
                    raw_admission = build_receipt["native_build"]["producer_receipt"]["core_admission_observation"]
                    require(raw_admission["observation_scope"] not in {
                                admission_capture["observation_scope"], fresh_admission_capture["observation_scope"]}
                            and emission_worker["owner"]["id"] not in {
                                admission_worker["owner"]["id"], fresh_admission_worker["owner"]["id"]},
                            "fresh object builder reused a different worker's old admission observation")
                    scene.update(discovery=owner_session.discovery, backend=backend, target=target,
                        validation_profile=validation, example=example, context=frozen, candidate=candidate,
                        core_admission=admitted, emission=emitted, emission_replay=emission_replay,
                        emission_replay_owner_inventory_before=emission_jobs_before,
                        emission_replay_owner_inventory_after=emission_jobs_after,
                        emission_worker=emission_worker, build_receipt=build_receipt,
                        object_capture=object_capture,
                        packet_digest_scope="original producer observation protected by the complete issued build receipt",
                        independent_packet_bytes_or_refinement_proof=False,
                        unsupported_encoding_response=denied, object_sha256=sha256(data).hexdigest(),
                        object_bytes=len(data), object_text_sha256=sha256(bound_object.text).hexdigest(),
                        actual_inventory={"defined": sorted(inventory["defined"]),
                            "undefined": sorted(inventory["undefined"])})
                    (directory / "object.o").write_bytes(data)
                    (directory / "object.text").write_bytes(bound_object.text)
                    (directory / "candidate.core").write_bytes(core_bytes)
                    write_json(directory / "build-receipt.json", build_receipt)
                    save()
                    if proof_profile is not None:
                        save()
                        proof_worker = retain_selected_worker_report(transport, owner_config, proof_call,
                            owner_pins, output, journal, directory_name=label + "-proof-worker")
                        verification_receipt = owner_session.read_json(proved["verification_receipt"])
                        proof_evidence = owner_session.read_json(checks[0]["evidence_artifact"])
                        raw = retain_hosted_arm64_raw_proof(owner_session, proof_evidence, directory)
                        captured = validate_hosted_arm64_proof_capture(emitted, build_receipt, proved,
                            verification_receipt, proof_evidence, raw, core_bytes, data, selection=selection,
                            pins=owner_pins, context=frozen["context"], installed=installed_root,
                            installed_inventory=package["installed_before"], checker_sources=CHECKER_SOURCE_FILES,
                            assumptions=ASSUMPTIONS, solver_identity=solver_before,
                            object_binding=bound_object.binding, native_json_core_owner=json_core_owner_preparation,
                            canonical_core_bytes=canonical_core_bytes)
                        write_json(directory / "verification-receipt.json", verification_receipt)
                        write_json(directory / "verification-evidence.json", proof_evidence)
                        scene.update(proof=proved, replay=replay,
                            replay_owner_inventory_before=jobs_before, replay_owner_inventory_after=jobs_after,
                            proof_worker=proof_worker, capture=captured,
                            raw_evidence_directory=str((directory / "raw").relative_to(output)))
                    check_import_sources()
                    owner_after = inspect_native_json_core_arm64_owner_components(json_core_owner_directory,
                        core_directory=core_owner_directory, base_directory=owner_directory,
                        compiler_sha256=json_core_owner_preparation["compiler_sha256"],
                        cold_report_sha256=json_core_owner_preparation["cold_report_sha256"],
                        cold_profile=json_core_owner_preparation["cold_profile"],
                        source_manifest=json_core_owner_preparation["source_manifest"],
                        source_inputs=json_core_owner_preparation["source_inputs"])
                    require(owner_after == owner_before
                            and hosted_arm64_installed_inventory(installed_root) == package["installed_before"],
                            "selected native ARM inputs or complete installed package changed during the actual route")
                    scene.update(status="PASS", owner_inputs_before=owner_before, owner_inputs_after=owner_after)
                    report["checks"][label + "_actual_installed_MCP_SSH_six_owner_object"] = True
                    report["checks"][label + "_selected_identity_original_receipt_and_replay"] = True
                    report["checks"][label + "_actual_current_Core_entry_and_original_replay"] = True
                    report["checks"][label + "_raw_import_and_program_two_original_caller_chains"] = True
                    report["checks"][label + "_raw_intake_has_zero_packet_lowering_container_entries"] = True
                    report["checks"][label + "_packet_receipt_bound_without_independent_packet_proof"] = True
                    report["checks"][label + "_fresh_Core_worker_does_not_relabel_prior_observation"] = True
                    report["checks"][label + ("_Core_only_refinement_refused" if proof_profile is None
                        else "_fresh_owned_supplied_object_proof_and_raw_queries")] = True
                    save()
            require(_solver_identity(z3, Budget()) == solver_before,
                    "solver implementation changed across the new native-owner supplied-object scenes")
            package["native_json_core_owner_campaign_installed_after"] = hosted_arm64_installed_inventory(installed_root)
            require(package["native_json_core_owner_campaign_installed_after"] == package["installed_before"],
                    "installed package changed after the new native ARM owner scenes")
            write_json(output / "hosted-arm64-proof-install/package.json", package)


        if typed_selection is not None:
            close_transport()
            check_import_sources()
            typed_output = output / "typed-workspace"
            typed_output.mkdir(mode=0o700)
            typed = {"status": "STARTED", "operator_selection": typed_selection,
                "scope": {"profile": TYPED_WORKSPACE_PROFILE, "owners": ["graph", "object", "linker"],
                    "selected_worker_source": "exact admitted Hepta checkout",
                    "installed_wheel_tested": False, "target_executed": False,
                    "borrowed_resource_profile_selected": False,
                    "independent_machine_proof_executed": False}}
            report["typed_workspace"] = typed
            save()
            typed_before = typed_workspace_manifest_snapshot(typed_selection)
            typed["owner_manifests_before"] = typed_before
            write_json(typed_output / "owner-manifests-before.json", typed_before)
            typed_command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                "--installation-manifest"]
            for field in TYPED_WORKSPACE_FIELDS:
                typed_command.extend(["--" + field.replace("_", "-"), typed_selection[field]])
            typed_pins = typed_workspace_installation(typed_command, hepta=hepta,
                environment=env, directory=typed_output)
            require(type(typed_pins) is dict
                    and set(typed_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                            for value in typed_pins.values())
                    and typed_pins["worker_sha256"] == pins["worker_sha256"]
                    and typed_pins["catalog_sha256"] == pins["catalog_sha256"]
                    and typed_pins["backend_sha256"] != pins["backend_sha256"],
                    "Typed selection lost its actual source/catalog pins or separate backend")
            typed_config = copy.deepcopy(config)
            typed_controller = private / "typed-workspace-controller-state"
            typed_config["state_dir"] = str(typed_controller)
            typed_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "typed-workspace-owner-state")
            additional_reads = set()
            for snapshot in typed_before.values():
                additional_reads.add(str(Path(snapshot["path"])))
                additional_reads.add(os.path.normpath(os.path.join(
                    str(Path(snapshot["path"]).parent), snapshot["manifest"]["image_path"])))
            typed_config["hosts"]["loopback"]["allowed_read_path_prefixes"].extend(sorted(additional_reads))
            typed_config["hia_worker"].pop("native_helpers_manifest")
            typed_config["hia_worker"].pop("native_helpers_sha256")
            typed_config["hia_worker"].update(typed_pins, **typed_selection,
                state_root=str(private / "typed-workspace-worker-state"))
            typed_config_path = output / "typed-workspace-runtime-config.json"
            write_json(typed_config_path, typed_config)
            typed.update(installation=typed_pins, runtime_config=typed_config)
            save()
            transport = open_transport(typed_config_path)
            typed_listing = transport.list_tools()
            verify_native(typed_listing)
            typed_workspace_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            typed["calls"] = typed_workspace_client.records
            typed_session = Session(typed_workspace_client,
                prefix=campaign["request_prefix"] + "-typed-workspace")
            observed = typed_workspace_mcp_scene(typed_session, selection=typed_selection,
                snapshots=typed_before, pins=typed_pins,
                compiler_sha256=report["cold_source_binding"]["compiler_sha256"], directory=typed_output,
                target_slot=campaign["target_slot"] + "-typed-disabled")
            typed.update(observation=observed, tools_list=typed_listing)
            save()
            emit_arguments = observed["emission_arguments"]
            emit_response = observed["emission_response"]
            key = "hia-agent-" + sha256(encoded(
                {"tool": "hia_emit", "key": emit_arguments["request_key"]})).hexdigest()
            original_records = [json.loads(path.read_bytes())
                for path in (typed_controller / "jobs").glob("*.json")]
            matching = [row for row in original_records if row.get("idempotency_key") == key]
            require(len(matching) == 1, "Typed emission must retain one original owner record")
            original_owner = matching[0]
            before_ids = job_ids(transport, journal)
            require(original_owner["id"] in before_ids, "Typed owner inventory omitted its original emission")
            owner_status = generic_call(transport, "process_status",
                {"host": "loopback", "job_id": original_owner["id"]}, journal)
            require(owner_status.get("job_id") == original_owner["id"]
                    and owner_status.get("state") == "succeeded"
                    and owner_status.get("exit_code") == 0
                    and owner_status.get("terminal_publication_confirmed") is True,
                    "Typed emission lacks its actual original owner terminal result")
            owner_read = generic_call(transport, "process_read",
                {"host": "loopback", "job_id": original_owner["id"], "limit": 16384}, journal)
            require(owner_read.get("job_id") == original_owner["id"],
                    "Typed retained report belongs to a different original owner")
            worker_streams = {}
            for stream_name in ("stdout", "stderr"):
                row = owner_read.get(stream_name, {})
                require(type(row.get("bytes_hex")) is str and len(row["bytes_hex"]) <= 32768
                        and row.get("offset") == 0 and row.get("eof") is True,
                        "Typed original worker stream is incomplete")
                raw = bytes.fromhex(row["bytes_hex"])
                require(row.get("size") == row.get("next_offset") == len(raw),
                        "Typed original worker stream cursor differs")
                with (typed_output / ("original-worker." + stream_name)).open("xb") as stream:
                    stream.write(raw)
                worker_streams[stream_name] = raw
            worker_report = json.loads(worker_streams["stdout"])
            validate_typed_worker_report(worker_report, profile=typed_config["hia_worker"],
                tool="hia_emit", arguments=emit_arguments, response=emit_response, pins=typed_pins)
            typed.update(original_owner=original_owner, original_owner_terminal=owner_status,
                original_owner_read=owner_read, original_worker_report=worker_report)
            close_transport()
            transport = open_transport(typed_config_path)
            replay = typed_workspace_client.call("hia_emit", emit_arguments)
            require(replay == emit_response and job_ids(transport, journal) == before_ids,
                    "Typed completed replay changed its result or launched another owner")
            after_status = generic_call(transport, "process_status",
                {"host": "loopback", "job_id": original_owner["id"]}, journal)
            require(after_status.get("job_id") == original_owner["id"]
                    and after_status.get("state") == "succeeded" and after_status.get("exit_code") == 0
                    and after_status.get("terminal_publication_confirmed") is True,
                    "Typed replay lost the original successful owner terminal result")
            typed_after = typed_workspace_manifest_snapshot(typed_selection)
            write_json(typed_output / "owner-manifests-after.json", typed_after)
            require(typed_after == typed_before, "Typed supplied manifest bytes or identities changed")
            check_import_sources()
            typed.update(status="PASS", replay=replay, owner_after_replay=after_status,
                owner_manifests_after=typed_after)
            report["checks"]["typed_workspace_actual_MCP_SSH_compile_only"] = True
            report["checks"]["typed_workspace_original_raw_module_Core_ELF_binding"] = True
            report["checks"]["typed_workspace_machine_proof_and_execution_routes_refused"] = True
            report["checks"]["typed_workspace_restart_replay_keeps_original_owner"] = True
            save()

        report["sources_after"] = {
            "runtime": source_identity(runtime_source, args.expected_runtime_source),
            "hepta": source_identity(hepta, args.expected_hepta_source)}
        require(report["sources_after"] == report["sources"], "candidate source identity drifted")
        report["checks"]["fixed_candidate_source_preserved"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()}
    finally:
        # On an interrupted scenario, reconcile only this fresh controller's
        # original job IDs. Cancellation observations never turn HOLD into PASS.
        if report["status"] != "PASS" and transport is not None:
            try:
                cleanup_jobs = job_ids(transport, journal)
                for job_id in cleanup_jobs:
                    status = generic_call(transport, "process_status",
                        {"host": "loopback", "job_id": job_id}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        generic_call(transport, "process_cancel",
                            {"host": "loopback", "job_id": job_id}, journal)
                        observed = generic_call(transport, "process_wait",
                            {"host": "loopback", "job_id": job_id, "timeout_seconds": 30}, journal)
                        if observed.get("terminal_publication_confirmed") is not True:
                            cleanup_errors.append("original job termination unconfirmed: " + job_id)
                report["cleanup_original_job_ids"] = cleanup_jobs

                failed_jobs = {
                    row["response"]["operation"]["job_id"]
                    for row in ((client.records if client is not None else [])
                                + (selfhost_client.records if selfhost_client is not None else [])
                                + (selfhost_shared_client.records if selfhost_shared_client is not None else [])
                                + (selfhost_execution_client.records if selfhost_execution_client is not None else [])
                                + (selfhost_leaf_client.records if selfhost_leaf_client is not None else [])
                                + (selfhost_leaf_execution_client.records if selfhost_leaf_execution_client is not None else [])
                                + [row for selected_client in hosted_clients for row in selected_client.records]
                                + (typed_workspace_client.records if typed_workspace_client is not None else []))
                    if row.get("response", {}).get("status") == "unknown"
                    and isinstance(row.get("response", {}).get("operation"), dict)
                    and row["response"]["operation"].get("host") == "loopback"
                    and isinstance(row["response"]["operation"].get("job_id"), str)
                }
                report["failed_worker_outputs"] = []
                for job_id in sorted(failed_jobs):
                    require(job_id in cleanup_jobs, "failed report named a foreign owner operation")
                    report["failed_worker_outputs"].append(
                        retain_failed_worker_output(transport, job_id, output, journal))
            except Exception as exc:
                cleanup_errors.append("original job reconciliation: " + str(exc))
        for label, active_consumer in (("consumer", consumer), ("execution_consumer", execution_consumer),
                                      ("leaf_execution_consumer", leaf_execution_consumer)):
            if active_consumer is not None:
                try:
                    active_consumer.close()
                except Exception as exc:
                    cleanup_errors.append(label + ": " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP: " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except Exception as exc:
                cleanup_errors.append("SSH: " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["status"] = "HOLD"
        save()
        journal.close()
    print(json.dumps({"status": report["status"], "output": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--consumer":
        consumer_main(sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] == "--selfhost-cli":
        raise SystemExit(selfhost_cli_main(sys.argv[2:]))
    else:
        raise SystemExit(main())
