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
An independent nine-field resource workspace selection builds an unexecuted ELF
through four pinned owners. It accepts no live resources and enables no execution.
"""
from __future__ import annotations

import argparse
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


def retain_failed_worker_output(transport, job_id, output, journal):
    """Read the existing operation only; retain binary bytes and original cursors."""
    require(type(job_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job_id),
            "failed worker has an invalid original job identity")
    directory = output / "failed-worker-output"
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
                              stdout_limit=1024 * 1024):
    """Retain this single command's result; an incomplete command is never retried."""
    from hepta import clang_capture
    event = {"argv": [str(part) for part in argv], "wall_limit_seconds": timeout,
        "stdout_limit_bytes": stdout_limit, "stderr_limit_bytes": 65536,
        "capture_source_sha256": digest(clang_capture.__file__),
        "capture_implementation": "hepta.clang_capture.run_bounded",
        "capture_scope": "owned_process_group_and_direct_leader",
        "detached_descendant_containment": False,
        "status": "STARTED", "returncode": None}
    write_json(directory / (label + ".json"), event)
    started = time.monotonic()
    stdout = stderr = b""
    try:
        remaining = timeout - (time.monotonic() - started)
        require(remaining > 0, "command exhausted its original observation budget before launch")
        result = clang_capture.run_bounded(event["argv"], cwd=directory, env=environment,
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
    require(sha256(catalog).hexdigest() == pins["catalog_sha256"]
            and len(json.loads(catalog)["tools"]) == 11,
            "Typed discovery changed the exact eleven-tool catalog")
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


RESOURCE_WORKSPACE_PROFILE = "hepta.hia.agent.resource-workspace-elf.v1"
RESOURCE_WORKSPACE_FIELDS = (
    "resource_workspace_profile",
    "resource_workspace_graph_manifest", "resource_workspace_graph_manifest_sha256",
    "resource_workspace_object_manifest", "resource_workspace_object_manifest_sha256",
    "resource_workspace_linker_manifest", "resource_workspace_linker_manifest_sha256",
    "resource_workspace_frontend_manifest", "resource_workspace_frontend_manifest_sha256",
)
RESOURCE_WORKSPACE_ROLES = ("graph", "object", "linker", "frontend")
RESOURCE_WORKSPACE_IMAGE_ROLES = ("graph", "resource-object", "resource-linker", "resource-module-frontend")
RESOURCE_WORKSPACE_MEMORY_REQUIREMENT = "owned-disjoint-resource-slots.v1"
RESOURCE_WORKSPACE_IMAGE_SCHEMAS = (
    "hepta.hia.core-module-graph-native.v1",
    "hepta.hia.resource-module-object-native.v1",
    "hepta.hia.resource-module-linker-native.v1",
    "hepta.hia.resource-module-frontend-native.v1",
)


def resource_workspace_selection(args):
    """Nine explicit operator values; absence leaves every original scenario unchanged."""
    values = {field: getattr(args, field, None) for field in RESOURCE_WORKSPACE_FIELDS}
    if all(value is None for value in values.values()):
        return None
    require(all(type(value) is str and value for value in values.values()),
            "Resource workspace qualification requires all nine operator fields")
    require(values["resource_workspace_profile"] == RESOURCE_WORKSPACE_PROFILE,
            "Resource workspace qualification requires its exact four-owner profile")
    for role in RESOURCE_WORKSPACE_ROLES:
        path = values["resource_workspace_" + role + "_manifest"]
        pin = values["resource_workspace_" + role + "_manifest_sha256"]
        require(not any(ord(char) < 32 or ord(char) == 127 for char in path)
                and Path(path).is_absolute() and ".." not in Path(path).parts
                and Path(path).as_posix() == path,
                "Resource manifest must be explicit canonical absolute path text")
        require(re.fullmatch(r"[0-9a-f]{64}", pin) is not None,
                "Resource manifest requires its exact lowercase SHA256")
    require(all(getattr(args, field, None) is None for field in TYPED_WORKSPACE_FIELDS),
            "Resource and Typed workspace selections are mutually exclusive")
    require(len({values["resource_workspace_" + role + "_manifest"]
                 for role in RESOURCE_WORKSPACE_ROLES}) == 4,
            "Resource workspace requires four distinct owner manifests")
    return values


def resource_workspace_manifest_snapshot(selection):
    """Read the four supplied manifests, without entering a native image or inventing pins."""
    snapshots = {}
    for role, schema in zip(RESOURCE_WORKSPACE_ROLES, RESOURCE_WORKSPACE_IMAGE_SCHEMAS):
        path = Path(selection["resource_workspace_" + role + "_manifest"])
        pin = selection["resource_workspace_" + role + "_manifest_sha256"]
        require(path.resolve(strict=True) == path, "Resource manifest path traverses a symbolic link")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 16384,
                    "Resource manifest is not a bounded ordinary file")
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
                    "Resource manifest changed or differs from its supplied pin")
            value = json.loads(bytes(raw).decode("utf-8"))
            require(type(value) is dict and set(value) == {
                        "schema", "source_sha256", "image_path", "image_sha256", "compiler_sha256"}
                    and value["schema"] == schema and type(value["image_path"]) is str
                    and bool(value["image_path"])
                    and all(type(value[key]) is str and re.fullmatch(r"[0-9a-f]{64}", value[key])
                            for key in ("source_sha256", "image_sha256", "compiler_sha256")),
                    "Resource manifest changed its fixed graph/resource-object/resource-linker/resource-frontend schema")
            snapshots[role] = {"path": str(path), "bytes": len(raw), "sha256": pin,
                "stat": [str(part) for part in identity(before)],
                "raw_utf8": bytes(raw).decode("utf-8"), "manifest": value}
        finally:
            os.close(fd)
    return snapshots


def validate_resource_workspace_discovery(backend, *, selection, snapshots, pins, compiler_sha256):
    """Bind public discovery to the actual selected installation and all four supplied images."""
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                    for value in pins.values()),
            "Resource installation must contain exactly its actual worker/backend/catalog digests")
    require(backend.get("profile") == RESOURCE_WORKSPACE_PROFILE
            and backend.get("candidate_import_format") == "core-workspace-json.v1"
            and backend.get("workspace_schema") == "hepta.hia.core-workspace.v1"
            and backend.get("workload_schema") == "hepta.hia.agent.compile-only-workload.v1"
            and backend.get("target") == "x86_64-unknown-linux-gnu"
            and backend.get("object_format") == "elf"
            and backend.get("output_kinds") == ["executable"]
            and backend.get("codegen_kinds") == ["canonical"]
            and backend.get("runtime_imports") == []
            and backend.get("parameter_types") == ["u64", "readbuf", "mutbuf"]
            and backend.get("returns") == ["u64"]
            and backend.get("max_modules") == 64 and backend.get("max_parameter_slots") == 16
            and backend.get("kernel_policy") == "borrowed-u64-original-cfg-origin-checks.v1"
            and backend.get("memory_authority_required") == RESOURCE_WORKSPACE_MEMORY_REQUIREMENT
            and all(backend.get(field) is False for field in (
                "foreign_buffer_exports", "machine_plans", "external_assembler_used",
                "evaluate_supported", "adopt_supported", "rollback_supported",
                "slot_invocation_supported", "selection_implies_native_entry",
                "whole_worker_self_hosted", "whole_native_delivery_qualified",
                "universal_backend_refinement_proved", "object_emission_external_tool",
                "memory_authority_established", "live_resource_inputs_accepted")),
            "Resource discovery changed its four-owner compile-only scope")
    producer = backend.get("producer")
    require(type(producer) is dict
            and producer.get("schema") == "hepta.hia.agent.resource-workspace-producer.v1"
            and producer.get("profile") == selection["resource_workspace_profile"]
            and producer.get("kind") == "resource-workspace-elf"
            and producer.get("codegen_backend") == "hia-native-resource-modules"
            and producer.get("source_scope") == "installed-worker-and-four-resource-module-owners.v1"
            and producer.get("module_object_profile") == "hia.resource-module-kernel.v1-linux-x86_64"
            and producer.get("build_profile") == "hia.resource-module-native.v1-linux-x86_64"
            and producer.get("kernel_policy") == backend["kernel_policy"]
            and producer.get("memory_authority_required") == RESOURCE_WORKSPACE_MEMORY_REQUIREMENT
            and producer.get("os_entry_action") == "trap"
            and producer.get("compiler_sha256") == backend.get("compiler_sha256") == compiler_sha256
            and producer.get("verification_claims") == ["core_admission"]
            and all(producer.get(field) is False for field in (
                "encoding_check_supported", "behavior_equivalence_supported",
                "lowering_refinement_supported", "evaluate_supported", "adopt_supported",
                "rollback_supported", "slot_invocation_supported", "generated_program_executed",
                "whole_worker_native", "selection_implies_native_entry", "selection_is_correctness_proof",
                "resource_execution_supported", "resource_pointer_ownership_established",
                "memory_authority_established_by_build", "live_resource_inputs_accepted"))
            and sha256(encoded({"producer": producer,
                "worker_source_sha256": pins["worker_sha256"]})).hexdigest() == pins["backend_sha256"],
            "Resource discovery differs from its installed producer identity")
    images = producer.get("native_images")
    require(type(images) is list and len(images) == 4 and images == backend.get("native_images"),
            "Resource discovery must retain exactly four ordered owners")
    for role, image_role, schema, image in zip(RESOURCE_WORKSPACE_ROLES,
            RESOURCE_WORKSPACE_IMAGE_ROLES, RESOURCE_WORKSPACE_IMAGE_SCHEMAS, images):
        manifest = snapshots[role]["manifest"]
        require(type(image) is dict and image.get("role") == image_role and image.get("schema") == schema
                and image.get("host") == "linux-x86_64-lp64"
                and image.get("manifest_path") == selection["resource_workspace_" + role + "_manifest"]
                and image.get("manifest_sha256") == selection["resource_workspace_" + role + "_manifest_sha256"]
                and image.get("source_sha256") == manifest["source_sha256"]
                and image.get("image_sha256") == manifest["image_sha256"]
                and image.get("image_path") == os.path.normpath(os.path.join(
                    str(Path(snapshots[role]["path"]).parent), manifest["image_path"]))
                and image.get("compiler_sha256") == manifest["compiler_sha256"] == compiler_sha256,
                "Resource discovery changed a supplied owner, source, image or cold compiler")
    return {"schema": "hepta.hia.resource-workspace-installed-source.v1",
        "source_scope": "installed-worker-and-four-resource-module-owners.v1",
        "producer_profile": RESOURCE_WORKSPACE_PROFILE,
        "module_object_profile": "hia.resource-module-kernel.v1-linux-x86_64",
        "build_profile": "hia.resource-module-native.v1-linux-x86_64",
        "kernel_policy": "borrowed-u64-original-cfg-origin-checks.v1",
        "memory_authority_required": RESOURCE_WORKSPACE_MEMORY_REQUIREMENT,
        "target_triple": "x86_64-unknown-linux-gnu", "object_format": "elf",
        "installation": pins, "native_images": images, "compiler_sha256": compiler_sha256}


def resource_workspace_member_names(module_count):
    require(type(module_count) is int and 1 <= module_count <= 64,
            "Resource raw inventory requires a bounded actual module count")
    names = {"workspace.json", "linked-core.json", "build.json", "linked.elf",
             "linked.resource.bin", "entry-abi.bin"}
    names.update("module-" + str(index) + suffix for index in range(module_count)
                 for suffix in (".hepta", ".packet.bin", ".packet.json", ".o"))
    require(len(names) == 4 * module_count + 6, "Resource raw inventory count differs")
    return names


def validate_resource_workspace_capture(build, receipt, inventory, files, *, pins, binding,
                                     context, candidate, workspace, workspace_bytes,
                                     canonical, verification, entry, modules, graph, workspace_binding):
    """Validate retained data only. No ELF loading, invocation or proof is performed."""
    require(type(modules) is list and len(modules) == 2,
            "this Resource MCP scenario uses the issued two-module resource example")
    expected_names = resource_workspace_member_names(len(modules))
    require(type(inventory) is dict
            and inventory.get("schema") == "hepta.hia.agent.resource-workspace-build-files.v1"
            and inventory.get("installation") == pins
            and type(inventory.get("files")) is dict
            and set(inventory["files"]) == set(files) == expected_names,
            "Resource build omitted or changed its complete original file inventory")
    require(all(type(raw) is bytes and len(raw) <= 8 * 1024 * 1024 for raw in files.values())
            and sum(map(len, files.values())) <= 64 * 1024 * 1024,
            "Resource retained bytes exceed the original bounds")
    for name, raw in files.items():
        row = inventory["files"][name]
        require(type(raw) is bytes and type(row) is dict
                and row.get("byte_length") == str(len(raw))
                and row.get("sha256") == row.get("artifact", {}).get("sha256") == sha256(raw).hexdigest(),
                "Resource retained raw file differs from its original digest or length")
    require(files["workspace.json"] == workspace_bytes
            and files["linked-core.json"] == canonical
            and sha256(workspace_bytes).hexdigest() == workspace["sha256"]
            and sha256(canonical).hexdigest() == candidate["sha256"]
            and files["linked.elf"].startswith(b"\x7fELF"),
            "Resource original workspace, canonical Core or unexecuted ELF differs")
    require(build.get("candidate") == candidate
            and build.get("codegen_backend") == "hia-native-resource-modules"
            and build.get("resource_workspace_profile") == RESOURCE_WORKSPACE_PROFILE
            and build.get("target_triple") == "x86_64-unknown-linux-gnu"
            and build.get("object_format") == "elf" and build.get("linker_used") is True
            and build.get("native_artifact", {}).get("sha256") == sha256(files["linked.elf"]).hexdigest()
            and all(build.get(field) is False for field in (
                "llvm_codegen_used", "external_assembler_used", "native_execution_observed", "adopted")),
            "Resource emission changed its selected unexecuted ELF scope")
    actual_build = json.loads(files["build.json"])
    require(receipt.get("schema") == "hepta.hia.agent.build.resource-workspace-elf.v1"
            and receipt.get("installation") == pins and receipt.get("context") == context
            and receipt.get("candidate") == candidate and receipt.get("workspace") == workspace
            and receipt.get("entry") == entry and receipt.get("core_sha256") == candidate["sha256"]
            and receipt.get("workspace_binding") == workspace_binding
            and receipt.get("native_artifact") == build["native_artifact"]
            and receipt.get("backend_profile") == build["backend_profile"]
            and receipt.get("output_kind") == "executable"
            and receipt.get("resource_workspace_profile") == RESOURCE_WORKSPACE_PROFILE
            and receipt.get("target_triple") == "x86_64-unknown-linux-gnu"
            and receipt.get("object_format") == "elf"
            and receipt.get("codegen_backend") == "hia-native-resource-modules"
            and receipt.get("codegen", {}).get("kind") == "canonical"
            and receipt.get("verification_receipts") == [verification]
            and receipt.get("producer_receipt") == actual_build
            and receipt.get("producer_receipt_artifact") == inventory["files"]["build.json"]["artifact"]
            and receipt.get("memory_authority_required") == RESOURCE_WORKSPACE_MEMORY_REQUIREMENT
            and receipt.get("resource_pointer_ownership_established") is False
            and receipt.get("target_executed") is False
            and receipt.get("machine_refinement_proved") is False
            and receipt.get("native_execution_observed") is False and receipt.get("adopted") is False,
            "Resource service receipt lost its original request, installation or raw producer receipt")
    require(actual_build.get("schema") == "hepta.hia.resource-module-installed-build.v1"
            and actual_build.get("status") == "NATIVE_RESOURCE_MODULES_LINKED_UNEXECUTED"
            and actual_build.get("profile") == binding["build_profile"]
            and actual_build.get("module_object_profile") == binding["module_object_profile"]
            and actual_build.get("kernel_policy") == binding["kernel_policy"]
            and actual_build.get("producer_profile") == RESOURCE_WORKSPACE_PROFILE
            and actual_build.get("installed_binding") == binding
            and actual_build.get("native_images") == binding["native_images"]
            and actual_build.get("compiler_sha256") == binding["compiler_sha256"]
            and actual_build.get("workspace_sha256") == workspace["sha256"]
            and actual_build.get("core_sha256") == candidate["sha256"]
            and actual_build.get("executable_sha256") == build["native_artifact"]["sha256"]
            and actual_build.get("logical_entry_source_name") == entry
            and actual_build.get("core_scope") == "complete-internal-resource-core-without-scalar-exports"
            and actual_build.get("logical_entry_export_names") == graph["logical_entry_export_names"]
            and actual_build.get("memory_authority_requested") == RESOURCE_WORKSPACE_MEMORY_REQUIREMENT
            and actual_build.get("mutation_semantics") == "ordered-byte-stores-prefix-visible-on-trap"
            and actual_build.get("os_entry_action") == "trap"
            and actual_build.get("native_graph_receipt") == graph
            and actual_build.get("ordinary_mcp_producer_selected") is True
            and actual_build.get("native_entries") == {"graph": 1, "module_frontend": 2, "module_object": 2, "resource_linker": 1}
            and all(type(value) is int for value in actual_build["native_entries"].values())
            and "source_manifest" not in actual_build
            and all(actual_build.get(field) is False for field in (
                "target_executed", "all_input_refinement_proved", "resource_pointer_ownership_established",
                "memory_authority_established_by_build", "host_assembly_or_packet_rendering",
                "host_instruction_or_relocation_emission", "frontend_grants_semantic_admission",
                "os_entry_is_borrowed_C_ABI", "call_recursion_admitted",
                "allocation_or_returned_loan_admitted", "general_Core_or_selfhost_compiler_closed",
                "ordinary_SysV_ELF_object_compatibility", "default_MCP_or_compiler_activated")),
            "Resource installed build changed its four owners, bytes or limited claims")
    # Pure consumers from the already inventoried exact Hepta checkout. No
    # native owner is constructed, ELF mapped, or mutable storage established.
    from hepta.hia_program import verify_program
    from hepta.hia_resource_modules import _resource_frame_inputs, _resource_entry
    from hepta.hia_resource_module_native import packet_assembly, unpack_linked
    checked = verify_program(canonical)
    require(checked.canonical_bytes == canonical and not json.loads(canonical).get("exports"),
            "Resource retained private Core differs or claims scalar exports")
    linked, prepared = _resource_frame_inputs(workspace_bytes, checked, graph)
    linked_entry, parameters, effect_mask, entry_symbol = _resource_entry(linked, graph, entry)
    require(tuple(parameters) == ("readbuf", "mutbuf") and effect_mask == 14
            and actual_build.get("entry") == linked_entry
            and actual_build.get("entry_symbol") == entry_symbol.decode("ascii"),
            "Resource actual entry differs from the issued logical two-resource signature")
    rows = actual_build.get("modules")
    require(type(rows) is list and len(rows) == len(modules) == len(prepared), "Resource module receipt inventory differs")
    objects = []
    for index, (row, module, source) in enumerate(zip(rows, modules, prepared)):
        prefix = "module-" + str(index)
        require(type(row) is dict and type(row.get("module_index")) is int
                and row["module_index"] == index and row.get("module") == module["core"]["module"]
                and row.get("module") == source["module"]
                and row.get("imports") == source["imports"] and row.get("exports") == source["exports"]
                and row.get("object_path") == prefix + ".o"
                and type(row.get("object_bytes")) is int and row["object_bytes"] == len(files[prefix + ".o"]),
                "Resource module row is not its original workspace position")
        for suffix, field in ((".hepta", "source_sha256"), (".packet.bin", "packet_sha256"),
                              (".o", "object_sha256")):
            require(row.get(field) == sha256(files[prefix + suffix]).hexdigest(),
                    "Resource module source/packet/object byte lineage differs")
        packet, assembly = files[prefix + ".packet.bin"], files[prefix + ".hepta"]
        raw_input = files[prefix + ".packet.json"]
        require(raw_input == source["packet_json"] and packet_assembly(packet) == assembly
                and row.get("native_module_frontend_input") == {
                    "path": prefix + ".packet.json", "bytes": len(raw_input),
                    "sha256": sha256(raw_input).hexdigest(), "output_profile": source["output_profile"],
                    "output_assembly_sha256": sha256(assembly).hexdigest(),
                    "output_packet_sha256": sha256(packet).hexdigest()},
                "Resource frontend input/packet/assembly relation differs")
        objects.append(files[prefix + ".o"])
    for field, name in (("linked_payload", "linked.resource.bin"), ("entry_descriptor", "entry-abi.bin")):
        require(actual_build.get(field) == {"path": name, "bytes": len(files[name]),
                                           "sha256": sha256(files[name]).hexdigest()},
                "Resource linked payload or descriptor digest differs")
    image, descriptor, abi = unpack_linked(
        files["linked.resource.bin"], tuple(objects), entry_symbol, parameters, effect_mask)
    require(image == files["linked.elf"] and descriptor == files["entry-abi.bin"]
            and abi == actual_build.get("entry_abi")
            and abi.get("object_index") == graph["entry_module_index"]
            and abi.get("parameters") == ["readbuf", "mutbuf"]
            and abi.get("pointer_ownership_established") is False,
            "Resource complete original objects/ELF/descriptor/ABI join differs")
    return actual_build


def validate_resource_worker_report(worker_report, *, profile, tool, arguments, response, pins):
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
            "Resource retained worker report changed its original nine-field request or installation")



def resource_workspace_installation(command, *, hepta, environment, directory):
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
                "actual worker rejected the supplied Resource installation or exceeded its deadline")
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


def resource_workspace_mcp_scene(session, *, selection, snapshots, pins, compiler_sha256, directory, target_slot):
    """Use issued data and actual MCP calls; retain the linked ELF without loading it."""
    client = session.client
    retained, total = [], 0

    def read(ref, label):
        nonlocal total
        raw = session.read(ref, max_bytes=16384)
        require(len(raw) <= 8 * 1024 * 1024, "Resource retained artifact exceeded the existing read bound")
        total += len(raw)
        require(total <= 64 * 1024 * 1024, "Resource scenario retained bytes exceeded its declared bound")
        name = "read-%03d-%s.bin" % (len(retained) + 1, label)
        require(Path(name).name == name, "Resource capture name is not a single local filename")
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
            "Resource actual MCP discovery changed its installation")
    backend = read_json(manifest["profile_manifests"]["backend"], "backend")
    binding = validate_resource_workspace_discovery(backend, selection=selection,
        snapshots=snapshots, pins=pins, compiler_sha256=compiler_sha256)
    catalog = read(manifest["resources"]["tool_catalog"], "catalog")
    require(sha256(catalog).hexdigest() == pins["catalog_sha256"]
            and len(json.loads(catalog)["tools"]) == 11,
            "Resource discovery changed the exact eleven-tool catalog")
    guide = read(manifest["resources"]["resource_workspace_elf_guide"], "guide")
    require(b"core-workspace-json.v1" in guide, "Resource discovery omitted its workspace guide")
    examples = read_json(manifest["resources"]["examples"], "examples")
    require(examples.get("schema") == "hepta.hia.agent.resource-workspace-examples.v1"
            and examples.get("workload") == {
                "schema": "hepta.hia.agent.compile-only-workload.v1", "entry": "entry"}
            and examples.get("change_format") == "core-workspace-json.v1"
            and examples.get("output_kind") == "executable"
            and examples.get("codegen_kind") == "canonical"
            and examples.get("examples_admitted_or_executed") is False
            and examples["workspace"]["schema"] == "hepta.hia.core-workspace.v1"
            and len(examples["workspace"]["modules"]) == 2
            and examples.get("live_buffers_or_pointers_accepted") is False
            and examples.get("memory_authority_established") is False
            and examples.get("evaluate_adopt_rollback_or_slot_execution_supported") is False
            and examples["objective"]["required_claims"] == ["core_admission"]
            and examples["objective"]["require_net_benefit"] is False,
            "Resource scenario requires the issued finite two-module compile-only example")
    context_result = session.freeze(examples["workload"], objective=examples["objective"],
        budget={"max_candidates": 16, "max_model_tokens": 0, "max_total_wall_ms": 60000,
                "max_native_wall_ms": 10000, "max_memory_bytes": str(256 << 20)})
    context = read_json(context_result["manifest"], "context")
    require(context.get("installation") == pins
            and context.get("resource_workspace_profile") == RESOURCE_WORKSPACE_PROFILE
            and context.get("resource_workspace_entry") == "entry"
            and context.get("compile_only") is True and context.get("execution_workload") is False
            and context.get("baseline_program") is None and context.get("foreign_buffer_exports") == []
            and context_result.get("context_is_execution_authority") is False,
            "Resource context gained execution authority or a different installation")
    costs = read_json(context["budget"]["cost_policy"], "cost-policy")
    require(costs.get("external_costs_complete") is False and costs.get("expected_invocations") == "0"
            and costs.get("external_costs") == {
                "model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
            "Resource context invented a measured cost or future execution")
    workspace_bytes = encoded(examples["workspace"])
    workspace = session.artifact(workspace_bytes.decode("utf-8"))
    candidate_args = session.arguments(change={"kind": "import",
        "format": "core-workspace-json.v1", "source": workspace})
    admitted = client.result("hia_candidate", candidate_args)
    require(admitted.get("core_admitted") is True
            and admitted.get("behavior_equivalence_proved") is False
            and admitted.get("adopted") is False, "Resource candidate overstated its admission")
    candidate = admitted["candidate"]
    canonical = read(candidate, "canonical-core")
    require(json.loads(canonical)["schema"] == "hepta.hia.program.v8"
            and read(workspace, "original-workspace") == workspace_bytes,
            "Resource candidate lost its canonical Core or original workspace")
    diagnostic = read_json(admitted["diagnostics"], "candidate-diagnostic")
    issued = read_json(diagnostic["resource_workspace_binding"], "workspace-binding")
    graph = read_json(issued["graph_receipt"], "graph-receipt")
    require(diagnostic.get("frontend_object_or_linker_called") is False
            and issued.get("schema") == "hepta.hia.agent.resource-workspace-binding.v1"
            and issued.get("context") == session.context and issued.get("entry") == "entry"
            and issued.get("installation") == pins
            and issued.get("producer_profile") == RESOURCE_WORKSPACE_PROFILE
            and issued.get("workspace") == workspace
            and issued.get("workspace_sha256") == workspace["sha256"]
            and issued.get("canonical_core_sha256") == candidate["sha256"]
            and issued.get("installed_binding") == binding
            and issued.get("target_executed") is False
            and issued.get("independent_refinement_proved") is False
            and graph.get("schema") == "hepta.hia.borrowed-workspace-internal-core.v1"
            and graph.get("status") == "VERIFIED_INTERNAL_UNPUBLISHED"
            and graph.get("workspace_sha256") == workspace["sha256"]
            and graph.get("linked_core_sha256") == candidate["sha256"]
            and graph.get("native_image_sha256") == binding["native_images"][0]["image_sha256"]
            and graph.get("core_scalar_exports") == []
            and graph.get("core_scalar_export_eligibility_claimed") is False
            and graph.get("external_borrowed_ABI_issued") is False
            and graph.get("original_logical_entry_names_preserved") is True
            and graph.get("whole_native_workspace_qualified") is False
            and graph.get("production_activated") is False,
            "Resource candidate's original graph or installed binding differs")
    verified = session.verify(candidate, subject={"kind": "core"}, claims=["core_admission"])
    checks = verified.get("checks")
    require(type(checks) is list and len(checks) == 1
            and checks[0].get("claim") == "core_admission" and checks[0].get("status") == "proved"
            and checks[0].get("checker", {}).get("method") == "core_admission"
            and checks[0].get("subject", {}).get("kind") == "core"
            and checks[0].get("checker", {}).get("installation") == pins
            and verified.get("resource_workspace_profile") == RESOURCE_WORKSPACE_PROFILE,
            "Resource MCP verification must remain its single Core-admission observation")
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
            and evidence["resource_workspace_admission"]["workspace"] == workspace
            and evidence["resource_workspace_admission"]["installed_binding"] == binding
            and evidence["resource_workspace_admission"]["original_graph_receipt"] == issued["graph_receipt"]
            and evidence["resource_workspace_admission"]["completed_graph_receipt"] == graph,
            "Resource Core verification lost its original workspace or installation")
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
            reason="Resource ELF remains unexecuted")),
    ]
    for tool, arguments in requests:
        response = client.call(tool, arguments, expected_status="rejected")
        require(response.get("error", {}).get("code") == "E_HIA_RESOURCE_WORKSPACE_PROFILE"
                and "result" not in response,
                "Resource profile refusal differs: " + json.dumps({
                    "tool": tool, "expected_status": "rejected", "actual_status": response.get("status"),
                    "expected_code": "E_HIA_RESOURCE_WORKSPACE_PROFILE",
                    "actual_code": response.get("error", {}).get("code"),
                    "result_present": "result" in response}, sort_keys=True))
        refusals.append({"tool": tool, "arguments": arguments, "response": response})
    receipt = read_json(emitted["build_receipt"], "build-receipt")
    inventory = read_json(receipt["raw_build_files"], "raw-build-inventory")
    expected_names = resource_workspace_member_names(2)
    require(set(inventory.get("files", {})) == expected_names,
            "Resource publication omitted or added an original build member")
    files = {name: read(row["artifact"], "raw-" + name)
             for name, row in sorted(inventory["files"].items())}
    actual_build = validate_resource_workspace_capture(emitted, receipt, inventory, files,
        pins=pins, binding=binding, context=session.context, candidate=candidate, workspace=workspace,
        workspace_bytes=workspace_bytes, canonical=canonical, verification=verification,
        entry="entry", modules=examples["workspace"]["modules"], graph=graph,
        workspace_binding=diagnostic["resource_workspace_binding"])
    require(read(emitted["native_artifact"], "native-artifact") == files["linked.elf"],
            "Resource MCP native artifact differs from the retained unexecuted ELF")
    return {"schema": "hepta.runtime.resource-workspace-mcp-observation.v1",
        "installation": pins, "operator_selection": selection, "discovery": session.discovery,
        "manifest": manifest, "backend": backend, "context": session.context,
        "workspace": workspace, "candidate": candidate, "candidate_result": admitted,
        "workspace_binding": issued, "core_admission": verified, "verification_receipt": verified_raw,
        "emission": emitted, "emission_arguments": emit_args, "emission_response": emitted_response,
        "build_receipt": receipt, "original_build": actual_build, "raw_build_inventory": inventory,
        "refusals": refusals, "readback": retained,
        "scope": {"target_executed": False, "independent_machine_proof_executed": False,
                  "resource_module_kernel_selected": True,
                  "resource_pointer_ownership_established": False,
                  "overall_native_entry_counts_independently_measured": False,
                  "builder_receipt_entry_count_scope": "builder only; excludes prior graph admissions",
                  "model_learning_or_net_benefit_measured": False}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--runtime-source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--expected-hepta-source", required=True)
    parser.add_argument("--cold-report", type=Path, required=True)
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
    for field in TYPED_WORKSPACE_FIELDS:
        parser.add_argument("--" + field.replace("_", "-"),
            help="Explicit three-owner Typed compile-only selection; all seven fields are required")
    for field in RESOURCE_WORKSPACE_FIELDS:
        parser.add_argument("--" + field.replace("_", "-"),
            help="Explicit four-owner resource compile-only selection; all nine fields are required")
    args = parser.parse_args(argv)
    typed_selection = typed_workspace_selection(args)
    resource_selection = resource_workspace_selection(args)
    require(not args.selfhost_scalar_leaf_execution or args.selfhost_scalar_shared_execution,
            "native leaf qualification retains every original object/shared/execution control")
    require(not args.selfhost_scalar_shared_execution or args.selfhost_scalar_shared_producer,
            "execution qualification retains the original compile/prove-only shared control")
    require(not args.selfhost_scalar_shared_producer or args.selfhost_object_producer,
            "shared qualification retains the original object-only control scenario")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "joint qualification requires Python -I -B")
    require(args.allow_disposable_sshd and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "this test requires an explicitly authorized disposable GitHub-hosted runner")
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
            "the selected image contract is Linux x86_64 LP64")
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
    resource_workspace_client = None
    execution_consumer = None
    selfhost_leaf_client = None
    selfhost_leaf_execution_client = None
    leaf_execution_consumer = None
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

        if resource_selection is not None:
            close_transport()
            check_import_sources()
            resource_output = output / "resource-workspace"
            resource_output.mkdir(mode=0o700)
            resource = {"status": "STARTED", "operator_selection": resource_selection,
                "scope": {"profile": RESOURCE_WORKSPACE_PROFILE, "owners": ["graph", "resource-object", "resource-linker", "resource-module-frontend"],
                    "selected_worker_source": "exact admitted Hepta checkout",
                    "installed_wheel_tested": False, "target_executed": False,
                    "resource_module_kernel_selected": True,
                     "resource_pointer_ownership_established": False,
                    "independent_machine_proof_executed": False}}
            report["resource_workspace"] = resource
            save()
            resource_before = resource_workspace_manifest_snapshot(resource_selection)
            resource["owner_manifests_before"] = resource_before
            write_json(resource_output / "owner-manifests-before.json", resource_before)
            resource_command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                "--installation-manifest"]
            for field in RESOURCE_WORKSPACE_FIELDS:
                resource_command.extend(["--" + field.replace("_", "-"), resource_selection[field]])
            resource_pins = resource_workspace_installation(resource_command, hepta=hepta,
                environment=env, directory=resource_output)
            require(type(resource_pins) is dict
                    and set(resource_pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
                            for value in resource_pins.values())
                    and resource_pins["worker_sha256"] == pins["worker_sha256"]
                    and resource_pins["catalog_sha256"] == pins["catalog_sha256"]
                    and resource_pins["backend_sha256"] != pins["backend_sha256"],
                    "Resource selection lost its actual source/catalog pins or separate backend")
            resource_config = copy.deepcopy(config)
            resource_controller = private / "resource-workspace-controller-state"
            resource_config["state_dir"] = str(resource_controller)
            resource_config["hosts"]["loopback"]["remote_state_dir"] = str(private / "resource-workspace-owner-state")
            additional_reads = set()
            for snapshot in resource_before.values():
                additional_reads.add(str(Path(snapshot["path"])))
                additional_reads.add(os.path.normpath(os.path.join(
                    str(Path(snapshot["path"]).parent), snapshot["manifest"]["image_path"])))
            resource_config["hosts"]["loopback"]["allowed_read_path_prefixes"].extend(sorted(additional_reads))
            resource_config["hia_worker"].pop("native_helpers_manifest")
            resource_config["hia_worker"].pop("native_helpers_sha256")
            resource_config["hia_worker"].update(resource_pins, **resource_selection,
                state_root=str(private / "resource-workspace-worker-state"))
            resource_config_path = output / "resource-workspace-runtime-config.json"
            write_json(resource_config_path, resource_config)
            resource.update(installation=resource_pins, runtime_config=resource_config)
            save()
            transport = open_transport(resource_config_path)
            resource_listing = transport.list_tools()
            verify_native(resource_listing)
            resource_workspace_client = ToolClient(checked_call, catalog_path=catalog_path,
                journal=lambda event: record(journal, event))
            resource["calls"] = resource_workspace_client.records
            resource_session = Session(resource_workspace_client,
                prefix=campaign["request_prefix"] + "-resource-workspace")
            observed = resource_workspace_mcp_scene(resource_session, selection=resource_selection,
                snapshots=resource_before, pins=resource_pins,
                compiler_sha256=report["cold_source_binding"]["compiler_sha256"], directory=resource_output,
                target_slot=campaign["target_slot"] + "-resource-disabled")
            resource.update(observation=observed, tools_list=resource_listing)
            save()
            emit_arguments = observed["emission_arguments"]
            emit_response = observed["emission_response"]
            key = "hia-agent-" + sha256(encoded(
                {"tool": "hia_emit", "key": emit_arguments["request_key"]})).hexdigest()
            original_records = [json.loads(path.read_bytes())
                for path in (resource_controller / "jobs").glob("*.json")]
            matching = [row for row in original_records if row.get("idempotency_key") == key]
            require(len(matching) == 1, "Resource emission must retain one original owner record")
            original_owner = matching[0]
            before_ids = job_ids(transport, journal)
            require(original_owner["id"] in before_ids, "Resource owner inventory omitted its original emission")
            owner_status = generic_call(transport, "process_status",
                {"host": "loopback", "job_id": original_owner["id"]}, journal)
            require(owner_status.get("job_id") == original_owner["id"]
                    and owner_status.get("state") == "succeeded"
                    and owner_status.get("exit_code") == 0
                    and owner_status.get("terminal_publication_confirmed") is True,
                    "Resource emission lacks its actual original owner terminal result")
            owner_read = generic_call(transport, "process_read",
                {"host": "loopback", "job_id": original_owner["id"], "limit": 16384}, journal)
            require(owner_read.get("job_id") == original_owner["id"],
                    "Resource retained report belongs to a different original owner")
            worker_streams = {}
            for stream_name in ("stdout", "stderr"):
                row = owner_read.get(stream_name, {})
                require(type(row.get("bytes_hex")) is str and len(row["bytes_hex"]) <= 32768
                        and row.get("offset") == 0 and row.get("eof") is True,
                        "Resource original worker stream is incomplete")
                raw = bytes.fromhex(row["bytes_hex"])
                require(row.get("size") == row.get("next_offset") == len(raw),
                        "Resource original worker stream cursor differs")
                with (resource_output / ("original-worker." + stream_name)).open("xb") as stream:
                    stream.write(raw)
                worker_streams[stream_name] = raw
            worker_report = json.loads(worker_streams["stdout"])
            validate_resource_worker_report(worker_report, profile=resource_config["hia_worker"],
                tool="hia_emit", arguments=emit_arguments, response=emit_response, pins=resource_pins)
            resource.update(original_owner=original_owner, original_owner_terminal=owner_status,
                original_owner_read=owner_read, original_worker_report=worker_report)
            close_transport()
            transport = open_transport(resource_config_path)
            replay = resource_workspace_client.call("hia_emit", emit_arguments)
            require(replay == emit_response and job_ids(transport, journal) == before_ids,
                    "Resource completed replay changed its result or launched another owner")
            after_status = generic_call(transport, "process_status",
                {"host": "loopback", "job_id": original_owner["id"]}, journal)
            require(after_status.get("job_id") == original_owner["id"]
                    and after_status.get("state") == "succeeded" and after_status.get("exit_code") == 0
                    and after_status.get("terminal_publication_confirmed") is True,
                    "Resource replay lost the original successful owner terminal result")
            resource_after = resource_workspace_manifest_snapshot(resource_selection)
            write_json(resource_output / "owner-manifests-after.json", resource_after)
            require(resource_after == resource_before, "Resource supplied manifest bytes or identities changed")
            check_import_sources()
            resource.update(status="PASS", replay=replay, owner_after_replay=after_status,
                owner_manifests_after=resource_after)
            report["checks"]["resource_workspace_actual_MCP_SSH_compile_only"] = True
            report["checks"]["resource_workspace_original_raw_module_Core_ELF_binding"] = True
            report["checks"]["resource_workspace_machine_proof_and_execution_routes_refused"] = True
            report["checks"]["resource_workspace_restart_replay_keeps_original_owner"] = True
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
                                + (typed_workspace_client.records if typed_workspace_client is not None else [])
                                + (resource_workspace_client.records if resource_workspace_client is not None else []))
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
