#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify a fixed Runtime/Hepta candidate through real stdio MCP and loopback SSH.

This is an explicitly disposable GitHub-hosted-runner integration. The worker
journal and JSON adapter remain hosted Python; the scalar identity helper and
emitted workload images execute actual HIA machine code. It does not establish
production deployment, unfamiliar-model learning, or net optimization benefit.
"""
from __future__ import annotations

import argparse
import copy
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
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--bundle-sha256", required=True)
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--import-cache", type=Path, required=True)
    args = parser.parse_args(argv)
    prepare_source_imports([args.hepta], args.import_cache)
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_native_helpers import native_helpers_scope
    from hepta.hia_agent_service import HIAAgentService
    with native_helpers_scope(str(args.bundle), args.bundle_sha256):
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
                    elif action == "acquire":
                        result = service.acquire_slot(request["slot"])
                    elif action == "invoke":
                        result = service.invoke_lease(request["lease"], "transform", [9])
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


def selfhost_shared_scenario(session, output, linker_sha256):
    """Exercise the selected producer through tools, then call its exact ELF."""
    from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
    delivery = "hepta.hia.agent.selfhost-shared-scalar.v1"
    backend = session.read_json(session.manifest["profile_manifests"]["backend"])
    require(backend.get("profile") == delivery
            and backend.get("output_kinds") == ["object", "shared"]
            and backend.get("evaluation_enabled") is False
            and backend.get("adoption_enabled") is False,
            "MCP discovery did not identify the selected bounded shared producer")
    session.freeze(exhaustive_u8_workload())
    document = add_program()
    document["schema"] = "hepta.hia.program.v8"
    candidate = session.import_program(document)
    admitted = session.verify(candidate)
    require(admitted["checks"][0]["status"] == "proved", "scalar Core was not admitted")
    emitted = session.emit(candidate, receipts=[admitted["verification_receipt"]])
    require(emitted["codegen_backend"] == "hia-selfhost"
            and emitted.get("delivery_profile") == delivery
            and emitted["linker_used"] is True
            and emitted["native_execution_observed"] is False,
            "Rust MCP result lost the selected producer or delivery boundary")
    checked = session.encoding(candidate, emitted)
    require(checked["checks"][0]["status"] == "proved", "shared encoding replay was not proved")
    evidence = session.read_json(checked["checks"][0]["evidence_artifact"])
    require(evidence.get("bytes_equal") is True and evidence.get("object_bytes_equal") is True,
            "MCP encoding replay did not compare both original object and shared ELF")
    build = session.read_json(emitted["build_receipt"])
    require(build.get("schema") == "hepta.hia.agent.build.v3", "linked build receipt version changed")
    native = build["native_build"]
    require(native.get("schema") == "hepta.hia.agent.selfhost-linked-build.v1",
            "shared result omitted the linked producer receipt")
    original_object = session.read(native["object_artifact"])
    image = session.read(emitted["native_artifact"])
    producer, link = native["producer_receipt"], native["link_receipt"]
    require(producer["artifact_sha256"] == sha256(original_object).hexdigest()
            and link["object_sha256"] == producer["artifact_sha256"]
            and link["artifact_sha256"] == sha256(image).hexdigest()
            and link["linker"]["sha256"] == linker_sha256
            and producer["capture"]["execution"] == "sealed-memfd-exec"
            and link["commands"][0]["executable_image"]["execution"] == "sealed-parent-memfd-exec-v1",
            "shared receipt did not bind the executed compiler, linker, object and ELF")
    validation_profile = session.read_json(session.manifest["profile_manifests"]["validation"])
    discovered = validation_profile["independent_native_refinement"]
    method = "independent_selfhost_scalar_machine_validation"
    service_profile = "hia.agent.selfhost-scalar.no-import-elf.x86_64.v1"
    artifact_profile = "hia.safe-core.unsigned-acyclic-selfhost-scalar.no-import-elf.x86_64.v1"
    require(discovered.get("available") is True and discovered.get("method") == method
            and discovered.get("profile") == service_profile
            and discovered.get("artifact_profile") == artifact_profile
            and discovered.get("execution_authority_granted") is False
            and discovered.get("limits", {}).get("abi_argument_words") == 6,
            "MCP discovery omitted the separate bounded selfhost machine proof")
    proof_subject = {"kind": "native_artifact", "backend_profile": session.backend,
                     "native_artifact": emitted["native_artifact"],
                     "build_receipt": emitted["build_receipt"]}
    machine = session.verify(candidate, subject=proof_subject, claims=["lowering_refinement"])
    require(len(machine["checks"]) == 1 and machine["subject"] == proof_subject,
            "MCP machine proof changed the requested claim or native subject")
    check = machine["checks"][0]
    require(check["status"] == "proved" and check["claim"] == "lowering_refinement"
            and check["checker"]["method"] == method
            and check["checker"]["name"] == "hepta.hia_safe_core.validate_selfhost_scalar_artifact"
            and check["global_safety_proved"] is False
            and check["execution_authority_granted"] is False
            and check["assumptions"] and check["unproved_obligations"]
            and check["subject"]["candidate"] == candidate
            and all(check["subject"][key] == value for key, value in proof_subject.items()),
            "MCP machine proof lost its exact checker, subject or limited authority")
    proof_evidence = session.read_json(check["evidence_artifact"])
    raw_proof = proof_evidence["validation"]
    object_sha = sha256(original_object).hexdigest()
    image_sha = sha256(image).hexdigest()
    binding = proof_evidence["artifact_binding"]
    require(proof_evidence.get("method") == method
            and proof_evidence.get("profile") == artifact_profile
            and proof_evidence.get("service_profile") == service_profile
            and proof_evidence.get("outcome") == "proved"
            and proof_evidence.get("deadline_met") is True
            and binding["native_artifact"] == emitted["native_artifact"]
            and binding["build_receipt"] == emitted["build_receipt"]
            and binding["object_artifact"] == native["object_artifact"]
            and binding["object_sha256"] == object_sha
            and binding["final_image_sha256"] == image_sha
            and binding["candidate_core_sha256"] == check["subject"]["candidate_core_sha256"],
            "independent proof evidence does not bind the MCP object's exact final image")
    require(raw_proof.get("status") == "smt_validated" and raw_proof.get("ok") is True
            and raw_proof.get("complete") is True and raw_proof.get("profile") == artifact_profile
            and raw_proof.get("validation_mode") == "independent_supplied_bytes"
            and raw_proof.get("core_schema") == "hepta.hia.program.v8"
            and raw_proof["subject"]["object_sha256"] == object_sha
            and raw_proof["subject"]["final_image_sha256"] == image_sha
            and raw_proof["image_binding"]["imports"] == []
            and raw_proof["checker"]["producer_reemission_used"] is False
            and raw_proof["claims"]["all_input_refinement_in_independent_model"] is True
            and raw_proof["claims"]["serialized_receipt_authorizes_execution"] is False
            and raw_proof["claims"]["service_evaluation_or_slot_lifecycle_qualified"] is False
            and "hia_safe_core_selfhost_elf.py" in proof_evidence["source_identity"],
            "machine result is not the completed independent no-import ELF validation")
    obligations = [("caller_contract_nonvacuous", "sat"),
                   ("machine_memory_access_bounds", "unsat"),
                   ("sysv_stack_alignment_and_preservation", "unsat"),
                   ("all_inputs_reach_a_terminal_model_outcome", "unsat"),
                   ("core_to_final_image_return_abort_and_caller_bytes", "unsat")]
    rows, queries = raw_proof["obligations"], proof_evidence["queries"]
    require([(row["name"], row["expected"]) for row in rows] == obligations
            and [(row["name"], row["result"]) for row in rows] == obligations
            and len(queries) == len(obligations),
            "machine proof omitted or changed an original solver obligation")
    query_output = output / "selfhost-machine-proof-queries"
    query_output.mkdir()
    for index, (row, query) in enumerate(zip(rows, queries)):
        expected_name = f"{index:02d}-{row['name']}.smt2"
        require(query["name"] == row["query_file"] == expected_name
                and query["sha256"] == row["query_sha256"],
                "machine proof query identity differs from its solver obligation")
        raw_query = session.read(query["artifact"])
        require(sha256(raw_query).hexdigest() == query["sha256"],
                "machine proof query does not match the bytes read through MCP")
        (query_output / expected_name).write_bytes(raw_query)
    write_json(output / "selfhost-machine-proof-evidence.json", proof_evidence)
    object_only = session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
    require(object_only["codegen_backend"] == "hia-selfhost"
            and object_only["linker_used"] is False and "delivery_profile" not in object_only
            and session.read(object_only["native_artifact"]) == original_object,
            "selecting shared delivery changed the standalone object result")
    refused = session.client.call("hia_evaluate", session.arguments(
        baseline_artifact=emitted["native_artifact"], candidate_artifact=emitted["native_artifact"],
        build_receipt=emitted["build_receipt"], verification_receipts=[
            checked["verification_receipt"], machine["verification_receipt"]]),
        expected_status="rejected")
    require(refused["error"]["code"] == "E_HIA_SELFHOST_LIFECYCLE",
            "shared emission silently enabled unqualified service evaluation")

    # The qualification caller is separate from the service's unsupported
    # evaluation route. It observes the exact artifact returned over MCP.
    library, source, caller = (output / name for name in ("mcp-shared.so", "shared-caller.c", "shared-caller"))
    library.write_bytes(image)
    source.write_text('#include <stdint.h>\n#include <dlfcn.h>\n'
        'int main(int argc, char **argv) { if(argc!=2) return 2; '
        'void *library=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL); if(!library) return 3; '
        'uint8_t (*transform)(uint8_t)=dlsym(library,"transform"); if(!transform) return 4; '
        'for(unsigned x=0; x<256; ++x) if(transform((uint8_t)x)!=(uint8_t)(x+7)) return 5; '
        'return dlclose(library)!=0; }\n')
    compile_argv = ["cc", "-std=c11", "-Werror", str(source), "-ldl", "-o", str(caller)]
    compiled = subprocess.run(compile_argv, capture_output=True, timeout=30)
    (output / "shared-caller-build.stdout").write_bytes(compiled.stdout)
    (output / "shared-caller-build.stderr").write_bytes(compiled.stderr)
    require(compiled.returncode == 0, "independent shared-image caller did not build")
    executed = subprocess.run([str(caller), str(library)], capture_output=True, timeout=5)
    (output / "shared-caller.stdout").write_bytes(executed.stdout)
    (output / "shared-caller.stderr").write_bytes(executed.stderr)
    require((executed.returncode, executed.stdout, executed.stderr) == (0, b"", b"")
            and library.read_bytes() == image,
            "independent native shared-image calls failed or the artifact changed")
    return {"producer": "hia-selfhost", "delivery_profile": delivery,
            "candidate": candidate, "emitted": emitted, "encoding": checked,
            "independent_machine_refinement": machine,
            "independent_machine_evidence_sha256": digest(output / "selfhost-machine-proof-evidence.json"),
            "object_only": object_only, "evaluation_refusal": refused,
            "shared_sha256": digest(library), "object_sha256": sha256(original_object).hexdigest(),
            "independent_native_calls": {"cases": 256, "function": "transform", "domain": "u8",
                "expected": "(x + 7) mod 256", "returncode": executed.returncode,
                "caller_sha256": digest(caller), "caller_source_sha256": digest(source),
                "compile_argv": compile_argv, "service_evaluation_qualified": False}}


NARROW_SELFHOST_DELIVERY = "selfhost-scalar-shared-v1"
NARROW_SELFHOST_METHOD = "independent_selfhost_scalar_shared_validation"
NARROW_SERVICE_PROFILE = "hia.agent.selfhost-pure-u8-scalar-shared.x86_64.v1"
NARROW_ARTIFACT_PROFILE = "hia.safe-core.pure-u8-selfhost-scalar.supplied-elf.x86_64.v1"
NARROW_ARTIFACT_LAYOUT = "hia.safe-core.pure-u8-selfhost-scalar.elf.x86_64.v1"
NARROW_PROOF_OBLIGATIONS = (
    ("caller_contract_nonvacuous", "sat"),
    ("machine_memory_access_bounds", "unsat"),
    ("sysv_stack_alignment_and_preservation", "unsat"),
    ("all_inputs_reach_a_terminal_model_outcome", "unsat"),
    ("core_to_final_image_return_abort_and_caller_bytes", "unsat"),
)


def validate_selfhost_narrow_proof_capture(check, evidence, *, candidate, subject,
                                         object_artifact, object_bytes, image_bytes):
    """Check bound wire evidence; this is not a substitute for the worker's SMT proof."""
    object_sha, image_sha = sha256(object_bytes).hexdigest(), sha256(image_bytes).hexdigest()
    require(check.get("status") == "proved" and check.get("claim") == "lowering_refinement"
            and check.get("checker", {}).get("method") == NARROW_SELFHOST_METHOD
            and check["checker"].get("name") == "hepta.hia_safe_core.validate_safe_core_artifact"
            and check.get("global_safety_proved") is False
            and check.get("execution_authority_granted") is False
            and check.get("assumptions") and check.get("unproved_obligations")
            and check.get("subject", {}).get("candidate") == candidate
            and all(encoded(check["subject"].get(key)) == encoded(value) for key, value in subject.items()),
            "narrow MCP proof changed its selected checker, subject or limited authority")
    binding, raw = evidence.get("artifact_binding", {}), evidence.get("validation", {})
    require(evidence.get("method") == NARROW_SELFHOST_METHOD
            and evidence.get("profile") == NARROW_ARTIFACT_PROFILE
            and evidence.get("service_profile") == NARROW_SERVICE_PROFILE
            and evidence.get("delivery_profile") == NARROW_SELFHOST_DELIVERY
            and evidence.get("outcome") == "proved" and evidence.get("deadline_met") is True
            and binding.get("native_artifact") == subject["native_artifact"]
            and binding.get("build_receipt") == subject["build_receipt"]
            and binding.get("object_artifact") == object_artifact
            and binding.get("object_sha256") == object_artifact["sha256"] == object_sha
            and binding.get("final_image_sha256") == subject["native_artifact"]["sha256"] == image_sha
            and binding.get("candidate_core_sha256") == check["subject"]["candidate_core_sha256"]
            and binding.get("delivery_profile") == NARROW_SELFHOST_DELIVERY
            and binding.get("artifact_layout") == NARROW_ARTIFACT_LAYOUT
            and binding.get("output_kind") == "shared" and binding.get("foreign_buffer_exports") == []
            and binding.get("entry_symbols") == ["transform"],
            "narrow MCP proof evidence changed the exact Core/object/final delivery binding")
    require(raw.get("status") == "smt_validated" and raw.get("ok") is True
            and raw.get("complete") is True and raw.get("profile") == NARROW_ARTIFACT_PROFILE
            and raw.get("artifact_input_profile") == NARROW_ARTIFACT_PROFILE
            and raw.get("validation_mode") == "independent_supplied_bytes"
            and raw.get("core_schema") == "hepta.hia.program.v8"
            and raw.get("subject") == {"core_sha256": binding["candidate_core_sha256"],
                "input_sha256": binding["input_sha256"], "object_sha256": object_sha,
                "final_image_sha256": image_sha, "entry_symbol": "transform",
                "foreign_buffer_exports": [], "artifact_layout": NARROW_ARTIFACT_LAYOUT}
            and raw.get("checker", {}).get("producer_reemission_used") is False
            and raw.get("claims", {}).get("all_input_refinement_in_independent_model") is True
            and raw["claims"].get("full_rax_result_normalized_for_arbitrary_argument_high_bits") is True
            and raw["claims"].get("serialized_receipt_authorizes_execution") is False
            and raw.get("image_binding", {}).get("object_sha256") == object_sha
            and raw["image_binding"].get("final_image_sha256") == image_sha
            and raw["image_binding"].get("entry_symbol") == "transform"
            and raw["image_binding"].get("layout") == NARROW_ARTIFACT_LAYOUT
            and raw["image_binding"].get("dynamic_imports") == []
            and raw["image_binding"].get("relocations") == []
            and "hia_safe_core_selfhost_leaf_elf.py" in evidence.get("source_identity", {}),
            "narrow MCP result is not the completed independent supplied-byte proof")
    rows, queries = raw.get("obligations", []), evidence.get("queries", [])
    require([(row.get("name"), row.get("expected")) for row in rows] == list(NARROW_PROOF_OBLIGATIONS)
            and [(row.get("name"), row.get("result")) for row in rows] == list(NARROW_PROOF_OBLIGATIONS)
            and len(queries) == len(NARROW_PROOF_OBLIGATIONS),
            "narrow MCP proof omitted or changed a required solver obligation")
    for index, (row, query) in enumerate(zip(rows, queries)):
        require(row.get("query_file") == query.get("name") == f"{index:02d}-{row['name']}.smt2"
                and query.get("sha256") == row.get("query_sha256") == query.get("artifact", {}).get("sha256"),
                "narrow MCP query identity differs from the original obligation")


def retain_narrow_queries(session, validation, records, directory):
    require([(row.get("name"), row.get("result")) for row in validation["obligations"]]
            == list(NARROW_PROOF_OBLIGATIONS) and len(records) == len(NARROW_PROOF_OBLIGATIONS),
            "narrow retained query inventory differs from the completed proof")
    directory.mkdir()
    for index, (row, record) in enumerate(zip(validation["obligations"], records)):
        name = f"{index:02d}-{row['name']}.smt2"
        require(record["name"] == row["query_file"] == name
                and record["sha256"] == row["query_sha256"],
                "narrow query changed its original name or digest")
        data = session.read(record["artifact"])
        require(sha256(data).hexdigest() == record["sha256"],
                "narrow query bytes read through MCP differ from the original digest")
        (directory / name).write_bytes(data)


def selfhost_narrow_shared_scenario(session, output, producer_selection, compiler_manifest):
    """Real MCP narrow delivery and fresh proof; no loading or lifecycle admission."""
    from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
    require(set(producer_selection) == {"selfhost_compiler_manifest", "selfhost_compiler_sha256",
            "selfhost_delivery_profile"} and producer_selection["selfhost_delivery_profile"] == NARROW_SELFHOST_DELIVERY,
            "narrow hosted selection gained linker or caller authority")
    backend = session.read_json(session.manifest["profile_manifests"]["backend"])
    require(backend.get("delivery_profile") == NARROW_SELFHOST_DELIVERY
            and backend.get("output_kinds") == ["shared"] and backend.get("codegen_kinds") == ["canonical"]
            and backend.get("runtime_imports") == [] and backend.get("max_exports") == 1
            and backend.get("evaluate_supported") is False and backend.get("adopt_supported") is False
            and backend.get("fresh_independent_proof_before_publication") is True,
            "MCP discovery did not retain the narrow canonical shared-only scope")
    validation = session.read_json(session.manifest["profile_manifests"]["validation"])["independent_native_refinement"]
    require(validation.get("available") is True and validation.get("method") == NARROW_SELFHOST_METHOD
            and validation.get("profile") == NARROW_SERVICE_PROFILE
            and validation.get("artifact_profile") == NARROW_ARTIFACT_PROFILE
            and validation.get("evaluation_or_adoption_enabled") is False,
            "MCP discovery omitted the separate narrow proof profile")
    session.freeze(exhaustive_u8_workload())
    document = add_program()
    document["schema"] = "hepta.hia.program.v8"
    candidate = session.import_program(document)
    admitted = session.verify(candidate)
    require(len(admitted["checks"]) == 1 and admitted["checks"][0]["status"] == "proved",
            "narrow Core was not admitted")
    emitted = session.emit(candidate, receipts=[admitted["verification_receipt"]])
    require(emitted.get("codegen_backend") == "hia-selfhost"
            and emitted.get("selfhost_delivery_profile") == NARROW_SELFHOST_DELIVERY
            and "delivery_profile" not in emitted and emitted.get("linker_used") is True
            and emitted.get("native_execution_observed") is False and emitted.get("adopted") is False,
            "Rust MCP narrow emission changed its marker or authority")
    build = session.read_json(emitted["build_receipt"])
    native = build["native_build"]
    require(build.get("schema") == "hepta.hia.agent.build.v3" and build.get("output_kind") == "shared"
            and build.get("codegen", {}).get("kind") == "canonical"
            and native.get("schema") == "hepta.hia.agent.selfhost-shared-build.v1"
            and native.get("delivery_profile") == NARROW_SELFHOST_DELIVERY
            and native.get("build_deadline_met") is True,
            "narrow shared build receipt lost its actual canonical delivery")
    linked = session.read_json(native["linked_receipt"])
    original_object, image = session.read(native["object_artifact"]), session.read(emitted["native_artifact"])
    raw_producer = native["producer_receipt"]
    require(raw_producer.get("compiler_manifest_sha256") == producer_selection["selfhost_compiler_sha256"]
            and raw_producer.get("compiler_executable_sha256") == compiler_manifest["executable_sha256"]
            and raw_producer.get("compiler_cold_report_sha256") == compiler_manifest["cold_report_sha256"]
            and raw_producer.get("artifact_sha256") == sha256(original_object).hexdigest()
            and linked.get("producer_receipt") == raw_producer
            and linked.get("object_bytes_hex") == original_object.hex()
            and linked.get("artifact_sha256") == sha256(image).hexdigest()
            and linked.get("claims", {}).get("fresh_independent_actual_byte_validation") is True
            and linked["claims"].get("generated_program_executed") is False
            and linked["claims"].get("serialized_receipt_authorizes_execution") is False
            and linked["claims"].get("mcp_profile_enabled") is True,
            "narrow emission did not retain its exact cold producer/object/image evidence")
    encoding = session.encoding(candidate, emitted)
    require(encoding["checks"][0]["status"] == "proved"
            and encoding["checks"][0]["checker"]["method"] == "complete_native_rederivation",
            "narrow encoding replay changed into a semantic proof")
    encoded_evidence = session.read_json(encoding["checks"][0]["evidence_artifact"])
    require(encoded_evidence.get("bytes_equal") is True and encoded_evidence.get("object_bytes_equal") is True,
            "narrow encoding replay did not preserve both actual byte sequences")
    subject = {"kind": "native_artifact", "backend_profile": session.backend,
               "native_artifact": emitted["native_artifact"], "build_receipt": emitted["build_receipt"]}
    machine = session.verify(candidate, subject=subject, claims=["lowering_refinement"])
    require(len(machine["checks"]) == 1 and machine.get("subject") == subject,
            "narrow requested machine proof changed its claim or subject")
    check = machine["checks"][0]
    evidence = session.read_json(check["evidence_artifact"])
    validate_selfhost_narrow_proof_capture(check, evidence, candidate=candidate, subject=subject,
        object_artifact=native["object_artifact"], object_bytes=original_object, image_bytes=image)
    require(encoded(linked["validation"]["subject"]) == encoded(evidence["validation"]["subject"]),
            "publication proof and fresh requested proof inspected different byte subjects")
    retain_narrow_queries(session, linked["validation"], native["linked_validation_queries"], output / "narrow-publication-queries")
    retain_narrow_queries(session, evidence["validation"], evidence["queries"], output / "narrow-requested-proof-queries")
    (output / "mcp-narrow.o").write_bytes(original_object)
    (output / "mcp-narrow.so").write_bytes(image)
    write_json(output / "narrow-linked-receipt.json", linked)
    write_json(output / "narrow-requested-proof-evidence.json", evidence)
    refused = {}
    canonical = {"kind": "canonical", "lowering_profile": session.profiles["lowering"]}
    plan = {"kind": "agent_plan", "plan_profile": session.profiles["plan"],
            "plan": candidate, "verification_receipt": admitted["verification_receipt"]}
    for label, output_kind, codegen in (("object", "object", canonical), ("agent_plan", "shared", plan)):
        response = session.client.call("hia_emit", session.arguments(candidate=candidate,
            backend_profile=session.backend, output_kind=output_kind, codegen=codegen,
            verification_receipts=[admitted["verification_receipt"]]), expected_status="rejected")
        require(response["error"]["code"] == "E_HIA_SELFHOST_PROFILE",
                "narrow MCP allowed a foreign output or lowering selection")
        refused[label] = response
    receipts = [encoding["verification_receipt"], machine["verification_receipt"]]
    lifecycle = {
        "hia_evaluate": dict(baseline_artifact=emitted["native_artifact"], candidate_artifact=emitted["native_artifact"],
            build_receipt=emitted["build_receipt"], verification_receipts=receipts),
        "hia_adopt": dict(target_slot="narrow-disabled", expected_current={"generation": "0", "epoch": "0"},
            candidate_artifact=emitted["native_artifact"], evaluation_receipt=machine["verification_receipt"], verification_receipts=receipts),
        "hia_rollback": dict(target_slot="narrow-disabled", expected_current={"generation": "0", "epoch": "0"},
            retained_generation="0", reason="narrow lifecycle qualification remains closed"),
    }
    for tool, arguments in lifecycle.items():
        response = session.client.call(tool, session.arguments(**arguments), expected_status="rejected")
        require(response["error"]["code"] == "E_HIA_EXECUTION_PROFILE",
                "narrow proof enabled an unqualified lifecycle operation")
        refused[tool] = response
    return {"producer": "hia-selfhost", "selfhost_delivery_profile": NARROW_SELFHOST_DELIVERY,
            "candidate": candidate, "emitted": emitted, "encoding": encoding,
            "independent_machine_refinement": machine, "refusals": refused,
            "object_sha256": sha256(original_object).hexdigest(), "shared_sha256": sha256(image).hexdigest(),
            "publication_query_count": 5, "requested_proof_query_count": 5,
            "independent_machine_evidence_sha256": digest(output / "narrow-requested-proof-evidence.json"),
            "generated_program_executed": False, "service_evaluation_qualified": False,
            "service_slot_lifecycle_qualified": False}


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
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--selfhost-shared", action="store_true",
                           help="Qualify the explicitly pinned scalar selfhost shared delivery")
    selection.add_argument("--selfhost-object-producer", action="store_true",
                           help="Also qualify the pinned selfhost object producer and its independent consumer")
    selection.add_argument("--selfhost-narrow-shared", action="store_true",
                           help="Qualify the separate pure-u8 shared delivery and fresh proof without loading it")
    parser.add_argument("--selfhost-scalar-shared-producer", action="store_true",
                        help="Also qualify explicit pure-u8 scalar shared delivery and independent proof")
    args = parser.parse_args(argv)
    require(not args.selfhost_scalar_shared_producer or args.selfhost_object_producer,
            "shared qualification retains the original object-only control scenario")
    shared_mode = args.selfhost_shared or args.selfhost_narrow_shared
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
    if args.selfhost_shared:
        report["schema"] = "hepta.runtime.hia-selfhost-shared-integration.v1"
        report["scope"].update(producer="hia-selfhost",
            delivery_profile="hepta.hia.agent.selfhost-shared-scalar.v1",
            native_calls="independent qualification caller over the exact MCP artifact",
            service_evaluation_qualified=False, service_slot_lifecycle_qualified=False)
    elif args.selfhost_narrow_shared:
        report["schema"] = "hepta.runtime.hia-selfhost-narrow-shared-integration.v1"
        report["scope"].update(producer="hia-selfhost",
            selfhost_delivery_profile=NARROW_SELFHOST_DELIVERY,
            generated_program_executed=False,
            service_evaluation_qualified=False, service_slot_lifecycle_qualified=False)
    journal = (output / "calls.jsonl").open("xb")
    ssh = transport = consumer = client = selfhost_client = None
    selfhost_shared_client = None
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
        producer_selection = {}
        if args.selfhost_shared:
            from tools.build_hia_core_json_cli import build as build_compiler
            executable = build_compiler(output / "selfhost-compiler", compiler,
                                        args.cold_report.resolve(), output_profile="elf")
            compiler_manifest = executable.parent / "compiler-manifest.json"
            linker = shutil.which("ld")
            require(linker is not None, "the selected shared delivery requires GNU ld")
            linker = Path(linker).resolve(strict=True)
            producer_selection = {
                "selfhost_compiler_manifest": str(compiler_manifest),
                "selfhost_compiler_sha256": digest(compiler_manifest),
                "selfhost_delivery_profile": "hepta.hia.agent.selfhost-shared-scalar.v1",
                "selfhost_linker": str(linker), "selfhost_linker_sha256": digest(linker)}
            for field, value in producer_selection.items():
                worker_command.extend(["--" + field.replace("_", "-"), value])
            report["selfhost_compiler_build"] = json.loads((executable.parent / "build.json").read_bytes())
            report["producer_selection"] = producer_selection
        elif args.selfhost_narrow_shared:
            from tools.build_hia_core_json_cli import build as build_compiler
            executable = build_compiler(output / "selfhost-compiler", compiler,
                                        args.cold_report.resolve(), output_profile="elf")
            compiler_manifest_path = executable.parent / "compiler-manifest.json"
            narrow_compiler_manifest = json.loads(compiler_manifest_path.read_bytes())
            require(narrow_compiler_manifest["cold_report_sha256"] == sha256(cold_bytes).hexdigest()
                    and narrow_compiler_manifest["compiler_sha256"] == report["cold_source_binding"]["compiler_sha256"]
                    and narrow_compiler_manifest["executable_sha256"] == digest(executable),
                    "narrow compiler was not built from this admitted cold B3")
            producer_selection = {
                "selfhost_compiler_manifest": str(compiler_manifest_path),
                "selfhost_compiler_sha256": digest(compiler_manifest_path),
                "selfhost_delivery_profile": NARROW_SELFHOST_DELIVERY}
            for field, value in producer_selection.items():
                worker_command.extend(["--" + field.replace("_", "-"), value])
            report["selfhost_compiler_build"] = json.loads((executable.parent / "build.json").read_bytes())
            report["producer_selection"] = producer_selection
            report["selfhost_compiler_manifest"] = narrow_compiler_manifest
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
                "native_helpers_manifest": str(bundle), **producer_selection,
                "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        config_path = output / "runtime-config.json"
        write_json(config_path, config)
        if not shared_mode:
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

        client = ToolClient(checked_call if shared_mode else qualified_call, catalog_path=catalog_path,
                            journal=lambda event: record(journal, event))
        campaign = campaign_binding("native-helper-" + args.expected_runtime_source[:12]
                                    + "-" + args.expected_hepta_source[:12])
        report["campaign"] = campaign
        session = Session(client, prefix=campaign["request_prefix"])
        if args.selfhost_shared:
            report["scenario"] = selfhost_shared_scenario(
                session, output, producer_selection["selfhost_linker_sha256"])
            report["checks"]["selfhost_shared_emit_replay_and_object_preservation"] = True
            report["checks"]["selfhost_shared_independent_machine_refinement"] = True
            report["checks"]["selfhost_shared_five_exact_solver_queries_retained"] = True
            report["checks"]["exact_mcp_shared_artifact_executes_all_u8_inputs"] = True
            report["checks"]["selfhost_service_evaluation_remains_rejected"] = True
        elif args.selfhost_narrow_shared:
            report["scenario"] = selfhost_narrow_shared_scenario(
                session, output, producer_selection, narrow_compiler_manifest)
            report["checks"]["narrow_profile_only_discovery_and_marker"] = True
            report["checks"]["narrow_canonical_shared_only_admission"] = True
            report["checks"]["narrow_fresh_independent_machine_refinement"] = True
            report["checks"]["narrow_both_five_query_sets_retained"] = True
            report["checks"]["narrow_all_service_lifecycle_operations_remain_rejected"] = True
        else:
            report["scenario"] = scripted_loop(session, target_slot=campaign["target_slot"])
            require(len(lease_evidence) > 0, "scripted qualification did not exercise a consumer lease")
            report["checks"]["eleven_tool_scripted_loop"] = True
            report["checks"]["native_lease_survives_rollback_and_release_refuses"] = True
        save()

        replay_tool = "hia_emit" if shared_mode else "hia_artifact"
        original = next(row for row in client.records if row["tool"] == replay_tool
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
        pin_field = "selfhost_linker_sha256" if args.selfhost_shared else "native_helpers_sha256"
        if args.selfhost_narrow_shared:
            pin_field = "selfhost_compiler_sha256"
        selected_pin = wrong["hia_worker"][pin_field]
        wrong["hia_worker"][pin_field] = "0" * 64 if selected_pin != "0" * 64 else "1" * 64
        wrong_path = output / "wrong-native-pin-config.json"
        write_json(wrong_path, wrong)
        transport = open_transport(wrong_path)
        wrong_arguments = {"section": "manifest"}
        unknown = checked_call("hia_describe", wrong_arguments)
        require(unknown.get("status") == "unknown"
                and unknown.get("error", {}).get("retry_action") == "observe_original"
                and isinstance(unknown.get("operation", {}).get("job_id"), str),
                "wrong selected pin must retain an UNKNOWN original operation")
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
                                + (selfhost_shared_client.records if selfhost_shared_client is not None else []))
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
        if consumer is not None:
            try:
                consumer.close()
            except Exception as exc:
                cleanup_errors.append("consumer: " + str(exc))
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
