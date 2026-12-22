#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare a private, explicitly selected disposable-SSH observation profile.

This qualifier adapter never starts SSH or adopts a control socket. Runtime's
existing observation owner still checks the agent, effective SSH destination,
every original response and its own process/socket custody. Launch and cancel
operations retain the ordinary configured transport. No file pool is selected.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import stat
import tempfile
import time


SOURCE = "tests/hia_ssh_observation_profile.py"
SCHEMA = "hepta.qualification.disposable-observation-selection.v1"
GITHUB_ENVIRONMENT = "github-disposable-ssh-v1"
FILE_LIMIT = 256 << 10
BINDING_FIELDS = {"schema", "target", "directory", "source_sha256", "files",
                  "agent_socket", "socket_parent", "preparation_elapsed_ns"}
FILES = ("ssh_config", "known_hosts", "profile.json")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def selected(enabled, environment_profile, allow_disposable_sshd):
    require(type(enabled) is bool, "observation selection must be explicit")
    require(not enabled or environment_profile == GITHUB_ENVIRONMENT and allow_disposable_sshd is True,
            "observation profile requires the explicitly allowed disposable SSH route")
    return enabled


def canonical_target(target):
    require(type(target) is str, "original loopback target must be a string")
    match = re.fullmatch(r"ssh://([A-Za-z0-9_-]{1,64})@127\.0\.0\.1:([1-9][0-9]{0,4})", target)
    require(match is not None, "canonical explicit loopback URI required")
    user, port = match.groups()
    require(user != "root" and 1024 <= int(port) <= 65535,
            "observation URI requires a non-root user and high port")
    return user, int(port)


def absolute(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) is not None,
            "canonical unquoted private profile path required")
    return path


def identity(value):
    return [value.st_dev, value.st_ino, value.st_uid, value.st_gid, value.st_mode]


def signature(value):
    return identity(value) + [value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]


def directory_record(path):
    path = absolute(path)
    value = path.lstat()
    require(stat.S_ISDIR(value.st_mode) and value.st_uid == os.geteuid()
            and stat.S_IMODE(value.st_mode) == 0o700,
            "observation directory must be private and account-owned")
    return {"path": str(path), "identity": identity(value)}


def read_file(path, *, private=True):
    path = absolute(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and 0 < before.st_size <= FILE_LIMIT
            and (stat.S_IMODE(before.st_mode) == 0o600 if private else not before.st_mode & 0o022),
            "observation input must be a bounded owned ordinary file")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(signature(os.fstat(descriptor)) == signature(before), "observation input changed before read")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(FILE_LIMIT + 1)
        require(len(raw) == before.st_size and signature(os.fstat(descriptor)) == signature(before)
                and signature(path.lstat()) == signature(before), "observation input changed during read")
        return raw, {"path": str(path), "identity": signature(before),
                     "bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    finally:
        os.close(descriptor)


def create_file(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)


def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate observation JSON field")
            result[key] = value
        return result

    def constant(_value):
        raise RuntimeError("nonfinite observation JSON")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def socket_record(path):
    path = absolute(path)
    parent = directory_record(path.parent)
    value = path.lstat()
    require(stat.S_ISSOCK(value.st_mode) and value.st_uid == os.geteuid(),
            "original account-owned agent socket required")
    return {"path": str(path), "identity": signature(value), "parent": parent}


def fixed_program_digest(path):
    # Rust separately admits each complete fixed system-program path, inode,
    # mode and byte pin before any connection. This adapter supplies no code.
    path = Path(path)
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == 0
            and not before.st_mode & 0o022 and before.st_mode & 0o111
            and 0 < before.st_size <= 16 << 20, "fixed system program required")
    raw = path.read_bytes()
    require(len(raw) == before.st_size and signature(path.stat()) == signature(before),
            "fixed system program changed during hashing")
    return sha256(raw).hexdigest()


def prepare(ssh, output):
    """Use only this qualifier's already running disposable agent and host key."""
    started = time.monotonic_ns()
    user, port = canonical_target(ssh.target)
    account = pwd.getpwuid(os.geteuid())
    require(account.pw_uid != 0 and user == account.pw_name and port == ssh.port,
            "disposable observation user/port differs from the original owner")
    require(ssh.agent is not None and ssh.agent.poll() is None,
            "the original disposable agent must still be running")
    private = absolute(ssh.private)
    directory_record(private)
    agent = str(private / "agent.sock")
    require(ssh.env.get("SSH_AUTH_SOCK") == agent, "disposable agent selection changed")
    agent_record = socket_record(agent)
    host_raw, _ = read_file(private / "host_key.pub", private=False)
    host_fields = host_raw.decode("ascii").split()
    require(len(host_fields) >= 2 and host_fields[0] == "ssh-ed25519"
            and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", host_fields[1]) is not None,
            "original disposable public host key required")
    program_pins = {"ssh_sha256": fixed_program_digest("/usr/bin/ssh"),
                    "false_sha256": fixed_program_digest("/usr/bin/false"),
                    "shell_sha256": fixed_program_digest("/bin/sh")}
    output = absolute(output)
    directory = output / "observation-ssh"
    directory.mkdir(mode=0o700)
    directory_record(directory)
    known_hosts = directory / "known_hosts"
    create_file(known_hosts, ("[127.0.0.1]:%d %s %s\n" % (port, *host_fields[:2])).encode("ascii"))
    config = directory / "ssh_config"
    create_file(config, ("Host *\n  UserKnownHostsFile " + str(known_hosts)
        + "\n  GlobalKnownHostsFile /dev/null\n  StrictHostKeyChecking yes\n"
          "  BatchMode yes\n  ForwardAgent no\n  ConnectTimeout 8\n").encode("ascii"))
    # A short, new parent avoids OpenSSH's publication suffix limit. Each
    # Runtime owner creates its own private root below it, including restarts.
    socket_parent = Path(tempfile.mkdtemp(prefix="hio-", dir="/tmp"))
    parent_record = directory_record(socket_parent)
    try:
        specification = {"schema": "hepta-observation-ssh-pool/v1",
            "allow_bounded_cached_authentication": True,
            "ssh_config": str(config), "ssh_config_sha256": read_file(config)[1]["sha256"],
            "known_hosts": str(known_hosts), "known_hosts_sha256": read_file(known_hosts)[1]["sha256"],
            **program_pins, "agent_socket": agent, "socket_parent": str(socket_parent)}
        create_file(directory / "profile.json", (json.dumps(specification, sort_keys=True) + "\n").encode())
        binding = {"schema": SCHEMA, "target": ssh.target, "directory": directory_record(directory),
            "source_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
            "files": {name: read_file(directory / name)[1] for name in FILES},
            "agent_socket": agent_record, "socket_parent": parent_record,
            "preparation_elapsed_ns": str(time.monotonic_ns() - started)}
        check(binding, ssh.env)
        return binding
    except BaseException:
        if directory_record(socket_parent) == parent_record:
            socket_parent.rmdir()  # Never recursively remove unknown entries.
        raise


def check(binding, environment):
    require(type(binding) is dict and set(binding) == BINDING_FIELDS and binding["schema"] == SCHEMA,
            "closed original observation selection required")
    canonical_target(binding["target"])
    require(binding["source_sha256"] == sha256(Path(__file__).read_bytes()).hexdigest(),
            "observation selection source changed")
    require(type(binding["preparation_elapsed_ns"]) is str
            and re.fullmatch(r"[0-9]+", binding["preparation_elapsed_ns"]),
            "original preparation duration required")
    directory = Path(binding["directory"]["path"])
    require(directory_record(directory) == binding["directory"]
            and directory_record(binding["socket_parent"]["path"]) == binding["socket_parent"],
            "original observation directory changed")
    require(environment.get("SSH_AUTH_SOCK") == binding["agent_socket"]["path"]
            and socket_record(binding["agent_socket"]["path"]) == binding["agent_socket"],
            "original observation agent changed")
    require(type(binding["files"]) is dict and set(binding["files"]) == set(FILES),
            "complete original profile inputs required")
    raw_files = {}
    for name in FILES:
        raw, observed = read_file(directory / name)
        require(observed == binding["files"][name], "original observation profile input changed")
        raw_files[name] = raw
    spec = document(raw_files["profile.json"])
    expected = {"schema": "hepta-observation-ssh-pool/v1", "allow_bounded_cached_authentication": True,
        "ssh_config": str(directory / "ssh_config"), "ssh_config_sha256": binding["files"]["ssh_config"]["sha256"],
        "known_hosts": str(directory / "known_hosts"), "known_hosts_sha256": binding["files"]["known_hosts"]["sha256"],
        "agent_socket": binding["agent_socket"]["path"], "socket_parent": binding["socket_parent"]["path"]}
    require(type(spec) is dict and set(spec) == set(expected) | {"ssh_sha256", "false_sha256", "shell_sha256"}
            and all(spec.get(key) == value for key, value in expected.items())
            and all(type(spec[key]) is str and re.fullmatch("[0-9a-f]{64}", spec[key])
                    for key in ("ssh_sha256", "false_sha256", "shell_sha256")),
            "original observation specification differs from selected inputs")
    return str(directory / "profile.json")


def arguments(binding, runtime_config, environment):
    """Re-admit the original selection at every new or restarted MCP process."""
    profile = check(binding, environment)
    raw, _ = read_file(runtime_config)
    config = document(raw)
    hosts = config.get("hosts") if type(config) is dict else None
    require(type(hosts) is dict and set(hosts) == {"loopback"}
            and type(hosts["loopback"]) is dict
            and hosts["loopback"].get("ssh_target") == binding["target"]
            and hosts["loopback"].get("execution_mode") == "operator"
            and "ssh_config_file" not in hosts["loopback"],
            "observation selection differs from the original Runtime host")
    return ["--runtime-observation-pool-profile", profile]


def close(binding, environment):
    """Remove only an empty, unchanged task parent after all owners closed."""
    check(binding, environment)
    parent = Path(binding["socket_parent"]["path"])
    parent.rmdir()  # Any unknown child or failed Runtime cleanup remains evidence.
    return {"status": "EMPTY_ORIGINAL_PARENT_REMOVED", "original": binding["socket_parent"]}
