#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit operator-host transport for the installed HIA integration client.

This owns only a new private loopback sshd and its files. It requires an existing
user manager and never modifies SSH configuration, known_hosts, linger, or a
global service. A successful run remains operator evidence, not GitHub CI.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import time


RUNTIME_SSH_PREFIX = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                      "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no"]
SYSTEM_PYTHON = "/usr/bin/python3.12"
FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size",
          "st_mtime_ns", "st_ctime_ns")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def private_directory(path, uid):
    path = Path(path)
    require(path.is_absolute() and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) is not None
            and all(part not in {".", ".."} for part in path.parts),
            "operator namespace must be a normalized absolute path")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        observed = os.fstat(descriptor)
        named = os.stat(path, follow_symlinks=False)
        require(observed.st_uid == uid and stat.S_IMODE(observed.st_mode) == 0o700
                and (observed.st_dev, observed.st_ino, observed.st_mode, observed.st_uid)
                == (named.st_dev, named.st_ino, named.st_mode, named.st_uid),
                "operator namespace must be an unchanged private directory owned by this user")
        return {"path": str(path), "device": observed.st_dev, "inode": observed.st_ino,
                "mode": stat.S_IMODE(observed.st_mode), "uid": observed.st_uid}
    finally:
        os.close(descriptor)


def admit(root, output, expected_machine_sha256, expected_uid, environment, reader):
    require(not any(k.startswith("GITHUB_") or k == "RUNNER_ENVIRONMENT" for k in environment),
            "operator qualification must not inherit or invent GitHub runner identity")
    neutral_git = {"GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_TERMINAL_PROMPT": "0"}
    require(not any(k.startswith(("LD_", "DYLD_"))
                    or k in {"PYTHONPATH", "PYTHONHOME", "PYTHONPYCACHEPREFIX", "BASH_ENV", "ENV"}
                    or (k.startswith("GIT_") and neutral_git.get(k) != v)
                    for k, v in environment.items()),
            "operator environment contains an ambient executable, import or Git override")
    require(type(expected_uid) is int and expected_uid > 0 and os.getuid() == expected_uid,
            "explicit non-root operator uid required")
    require(type(expected_machine_sha256) is str
            and re.fullmatch("[0-9a-f]{64}", expected_machine_sha256) is not None,
            "explicit operator machine-id SHA-256 required")
    require(root is not None and output is not None, "explicit operator namespace required")
    root, output = Path(root), Path(output)
    identity = private_directory(root, expected_uid)
    require(output.parent == root and re.fullmatch(r"[A-Za-z0-9_-]+", output.name) is not None
            and not os.path.lexists(output) and not os.path.lexists(output.with_name(output.name + ".private")),
            "operator output and sibling private directory must be fresh direct namespace children")
    machine = reader(Path("/etc/machine-id"), 128)
    require(sha256(machine).hexdigest() == expected_machine_sha256,
            "selected physical operator host differs from the pinned machine identity")
    user = pwd.getpwuid(expected_uid)
    require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", user.pw_name) is not None,
            "operator login name is outside the fixed target grammar")
    return {"schema": "hepta.runtime.hia-operator-host.v1", "namespace": identity,
            "machine_id_sha256": expected_machine_sha256, "uid": expected_uid,
            "user": user.pw_name, "github_actions_qualification": False}


# This exact reader and argv admission code runs in each generated ssh adapter.
# The adapter has no shell interpolation and cannot forward alternate options.
ADAPTER_SOURCE = r'''
import hashlib,os,stat,sys
sys.dont_write_bytecode=True
def capture(path, expected):
 parts=path.split('/')
 if not path.startswith('/') or any(p in ('.','..') for p in parts):raise RuntimeError('invalid pinned path')
 parent=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 descriptor=None
 chain=[]
 try:
  for part in parts[1:-1]:
   child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent);os.close(parent);parent=child
   s=os.fstat(parent);chain.append((s.st_dev,s.st_ino,s.st_mode))
  descriptor=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
  before=os.fstat(descriptor)
  fields=('st_dev','st_ino','st_mode','st_uid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
  identity=tuple(getattr(before,k) for k in fields)
  if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_size!=expected['bytes'] or before.st_size>16777216:raise RuntimeError('pinned SSH input extent changed')
  if before.st_uid!=expected['uid'] or stat.S_IMODE(before.st_mode)!=expected['mode']:raise RuntimeError('pinned SSH input ownership or mode changed')
  raw=bytearray()
  while len(raw)<before.st_size:
   b=os.read(descriptor,min(65536,before.st_size-len(raw)))
   if not b:raise RuntimeError('pinned SSH input truncated')
   raw.extend(b)
  if os.read(descriptor,1) or hashlib.sha256(raw).hexdigest()!=expected['sha256']:raise RuntimeError('pinned SSH input bytes changed')
  if any(tuple(getattr(s,k) for k in fields)!=identity for s in (os.fstat(descriptor),os.stat(parts[-1],dir_fd=parent,follow_symlinks=False))):raise RuntimeError('pinned SSH input changed during read')
  fresh=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
   for i,part in enumerate(parts[1:-1]):
    child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fresh);os.close(fresh);fresh=child
    s=os.fstat(fresh)
    if (s.st_dev,s.st_ino,s.st_mode)!=chain[i]:raise RuntimeError('pinned SSH parent binding changed')
   if tuple(getattr(os.stat(parts[-1],dir_fd=fresh,follow_symlinks=False),k)for k in fields)!=identity:raise RuntimeError('pinned SSH absolute leaf changed')
  finally:os.close(fresh)
 finally:
  if descriptor is not None:os.close(descriptor)
  os.close(parent)
def checked_argv(arguments):
 if len(arguments)!=len(PREFIX)+2 or arguments[:len(PREFIX)]!=PREFIX or arguments[-2]!=TARGET:raise RuntimeError('SSH adapter requires the exact fixed runtime options and loopback target')
 command=arguments[-1]
 if not command or command.lstrip().startswith('-') or '\0' in command or len(command.encode())>1048576:raise RuntimeError('invalid bounded remote command')
 return ['/usr/bin/ssh','-F',CONFIG,*PREFIX,TARGET,command]
def main():
 argv=checked_argv(sys.argv[1:])
 for path,pin in PINS.items():capture(path,pin)
 os.execve('/usr/bin/ssh',argv,dict(os.environ,SSH_AUTH_SOCK=''))
if __name__=='__main__':main()
'''


def adapter_source(target, config, pins):
    require(re.fullmatch(r"ssh://[A-Za-z_][A-Za-z0-9_-]*@127\.0\.0\.1:[0-9]{1,5}", target) is not None
            and 0 < int(target.rsplit(":", 1)[1]) < 65536, "fixed loopback SSH target required")
    config = Path(config)
    required = {"/usr/bin/ssh", SYSTEM_PYTHON, str(config),
                str(config.with_name("known_hosts")), str(config.with_name("client_key"))}
    require(type(pins) is dict and set(pins) == required,
            "complete fixed adapter interpreter/configuration/executable pins required")
    require(config.is_absolute() and config.name == "ssh_config"
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(config)) is not None
            and all(part not in {".", ".."} for part in config.parts),
            "adapter configuration must be the selected private absolute file")
    for pin in pins.values():
        require(type(pin) is dict and set(pin) == {"bytes", "sha256", "uid", "mode"}
                and type(pin["bytes"]) is int and 0 < pin["bytes"] <= 16 << 20
                and type(pin["uid"]) is int and pin["uid"] >= 0
                and type(pin["mode"]) is int and 0 <= pin["mode"] <= 0o777
                and not pin["mode"] & 0o022
                and type(pin["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]) is not None,
                "invalid fixed SSH input pin")
    prefix = ("#!" + SYSTEM_PYTHON + " -I\n" + "PREFIX=" + repr(RUNTIME_SSH_PREFIX)
              + "\nTARGET=" + repr(target) + "\nCONFIG=" + repr(str(config))
              + "\nPINS=" + repr(pins) + "\n")
    return (prefix + ADAPTER_SOURCE).encode()


class OperatorLoopbackSSH:
    """Own a fixed-target private transport; existing host services are prerequisites."""

    def __init__(self, private, output, environment, *, identity, reader):
        self.private, self.output = Path(private), Path(output)
        self.identity, self.reader = identity, reader
        self.env = dict(environment)
        for key in list(self.env):
            if key.startswith("SSH_") or key in {"BASH_ENV", "ENV", "PYTHONPATH", "PYTHONHOME"}:
                del self.env[key]
        self.env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
        self.env["XDG_RUNTIME_DIR"] = "/run/user/" + str(identity["uid"])
        self.env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + self.env["XDG_RUNTIME_DIR"] + "/bus"
        self.daemon = None
        self.pidfd = None
        self.streams = []
        self.inputs = {}
        self.commands = []
        self.daemon_cleanup = {"started": False, "leader_reaped": False,
                               "group_absent": False, "outer_owner_required": True}
        self.namespace = private_directory(self.private, identity["uid"])

    def save(self):
        data = {"schema": "hepta.runtime.hia-operator-ssh.v1", "identity": self.identity,
                "commands": self.commands, "inputs": self.inputs,
                "daemon_cleanup": self.daemon_cleanup,
                "global_ssh_or_service_changes": False}
        path = self.output / "operator-ssh-setup.json"
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    def capture(self, path, *, system=False):
        path = Path(path)
        raw = self.reader(path, 64 << 20)
        observed = path.stat(follow_symlinks=False)
        require(observed.st_nlink == 1 and observed.st_uid == (0 if system else self.identity["uid"])
                and not observed.st_mode & 0o022, "SSH input ownership or writable mode is outside the selected scope")
        record = {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                  "uid": observed.st_uid, "mode": stat.S_IMODE(observed.st_mode)}
        # A second complete capture binds metadata and the named physical bytes.
        require(self.reader(path, 64 << 20, expected_mode=observed.st_mode) == raw,
                "SSH input changed while binding its identity")
        final = path.stat(follow_symlinks=False)
        require(all(getattr(observed, field) == getattr(final, field) for field in FIELDS),
                "SSH input metadata changed while binding its identity")
        self.inputs[str(path)] = record
        return raw

    def unchanged(self):
        require(private_directory(self.private, self.identity["uid"]) == self.namespace,
                "operator private namespace changed")
        for path, expected in self.inputs.items():
            raw = self.reader(Path(path), 64 << 20, expected_mode=stat.S_IFREG | expected["mode"])
            observed = os.stat(path, follow_symlinks=False)
            require(observed.st_nlink == 1 and observed.st_uid == expected["uid"]
                    and stat.S_IMODE(observed.st_mode) == expected["mode"]
                    and len(raw) == observed.st_size == expected["bytes"]
                    and sha256(raw).hexdigest() == expected["sha256"],
                    "operator SSH source, executable or private input changed")

    def run(self, argv, timeout=30):
        self.unchanged()
        try:
            result = subprocess.run([str(x) for x in argv], env=self.env, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            self.commands.append({"argv": [str(x) for x in argv], "returncode": None,
                "timeout_seconds": timeout, "status": "timed_out",
                "stdout": (exc.stdout or b"").decode("utf-8", "replace"),
                "stderr": (exc.stderr or b"").decode("utf-8", "replace"),
                "outer_owner_cleanup_required": True})
            self.save()
            raise
        self.commands.append({"argv": [str(x) for x in argv], "returncode": result.returncode,
                              "stdout": result.stdout.decode("utf-8", "replace"),
                              "stderr": result.stderr.decode("utf-8", "replace")})
        self.save()
        self.unchanged()
        require(result.returncode == 0, "operator prerequisite/transport command failed")
        return result

    def publish(self, path, raw, mode):
        with Path(path).open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        Path(path).chmod(mode)
        self.capture(path)

    def start(self):
        require(hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD") and hasattr(os, "WNOWAIT"),
                "operator daemon requires pidfd and unreaped-leader ownership")
        require(hasattr(signal, "pidfd_send_signal"), "operator daemon requires pidfd signals")
        for path in ("/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/ssh-keygen",
                     "/usr/bin/systemctl", "/usr/bin/systemd-run", SYSTEM_PYTHON):
            self.capture(Path(path), system=True)
        # No start/enable/linger command is permitted: this must already exist.
        manager = self.run(["/usr/bin/systemctl", "--user", "is-active", "default.target"])
        require(manager.stdout.strip() == b"active", "existing operator user manager is not active")
        for name in ("client_key", "host_key"):
            self.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.private / name])
            self.capture(self.private / name)
            self.capture(self.private / (name + ".pub"))
        self.publish(self.private / "authorized_keys", self.reader(self.private / "client_key.pub", 4096), 0o400)
        with socket.socket() as bound:
            bound.bind(("127.0.0.1", 0))
            self.port = bound.getsockname()[1]
        self.target = "ssh://" + self.identity["user"] + "@127.0.0.1:" + str(self.port)
        key = self.reader(self.private / "host_key.pub", 4096).decode("ascii").split()
        require(len(key) >= 2 and key[0] == "ssh-ed25519", "unexpected private host key format")
        known = ("[127.0.0.1]:" + str(self.port) + " " + " ".join(key[:2]) + "\n").encode()
        self.publish(self.private / "known_hosts", known, 0o400)
        config = ("Host *\n HostName 127.0.0.1\n User " + self.identity["user"] + "\n Port " + str(self.port)
                  + "\n UserKnownHostsFile " + str(self.private / "known_hosts")
                  + "\n GlobalKnownHostsFile /dev/null\n IdentityFile " + str(self.private / "client_key")
                  + "\n IdentityAgent none\n IdentitiesOnly yes\n StrictHostKeyChecking yes\n CheckHostIP yes"
                  + "\n UpdateHostKeys no\n VerifyHostKeyDNS no\n ProxyCommand none\n ProxyJump none"
                  + "\n ControlMaster no\n ControlPath none\n PermitLocalCommand no\n ClearAllForwardings yes"
                  + "\n ForwardAgent no\n BatchMode yes\n ConnectTimeout 8\n").encode()
        self.publish(self.private / "ssh_config", config, 0o400)
        server = ("ListenAddress 127.0.0.1\nPort " + str(self.port)
                  + "\nHostKey " + str(self.private / "host_key")
                  + "\nAuthorizedKeysFile " + str(self.private / "authorized_keys")
                  + "\nPidFile " + str(self.private / "sshd.pid")
                  + "\nAllowUsers " + self.identity["user"]
                  + "\nPermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no"
                  + "\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nUsePAM no\nStrictModes yes"
                  + "\nPermitUserRC no\nPermitUserEnvironment no"
                  + "\nAllowTcpForwarding no\nAllowAgentForwarding no\nX11Forwarding no\nPermitTunnel no"
                  + "\nLogLevel VERBOSE\nPrintMotd no\nPrintLastLog no\nUseDNS no\n").encode()
        self.publish(self.private / "sshd_config", server, 0o400)
        binary_dir = self.private / "bin"
        binary_dir.mkdir(mode=0o700)
        adapter_pins = {p: v for p, v in self.inputs.items() if p in {
            "/usr/bin/ssh", SYSTEM_PYTHON, str(self.private / "ssh_config"), str(self.private / "known_hosts"),
            str(self.private / "client_key")}}
        self.publish(binary_dir / "ssh", adapter_source(self.target, self.private / "ssh_config", adapter_pins), 0o500)
        self.env["PATH"] = str(binary_dir) + ":/usr/bin:/bin:/usr/sbin:/sbin"
        self.run(["/usr/sbin/sshd", "-t", "-f", self.private / "sshd_config"])
        log = (self.output / "operator-sshd.log").open("xb")
        self.streams.append(log)
        self.daemon = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(self.private / "sshd_config")],
            env=self.env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        self.daemon_cleanup["started"] = True
        self.pidfd = os.pidfd_open(self.daemon.pid)
        deadline = time.monotonic() + 10
        while True:
            ended = os.waitid(os.P_PIDFD, self.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            require(ended is None and time.monotonic() < deadline, "private unprivileged sshd did not become ready")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        self.run([str(binary_dir / "ssh"), *RUNTIME_SSH_PREFIX, self.target, "/usr/bin/true"])
        unit = "hia-operator-probe-" + str(self.identity["uid"]) + "-" + str(self.port)
        command = ("env XDG_RUNTIME_DIR=" + self.env["XDG_RUNTIME_DIR"]
                   + " DBUS_SESSION_BUS_ADDRESS=" + self.env["DBUS_SESSION_BUS_ADDRESS"]
                   + " /usr/bin/systemd-run --user --quiet --collect --wait --unit=" + unit
                   + " --property=CPUQuota=100% --property=MemoryMax=67108864 /usr/bin/true")
        self.run([str(binary_dir / "ssh"), *RUNTIME_SSH_PREFIX, self.target, command])
        self.unchanged()
        self.save()
        return self

    def close(self):
        errors = []
        try:
            self.unchanged()
        except Exception as exc:
            errors.append("operator input readback: " + str(exc))
        if self.daemon is not None:
            try:
                # WNOWAIT keeps the owned leader/PID alive until group signalling
                # is finished. Never signal a possibly recycled PGID after wait.
                # If pidfd_open failed immediately after Popen, the original
                # direct child is still unreaped; P_PID/WNOWAIT can own cleanup.
                kind, identifier = ((os.P_PIDFD, self.pidfd) if self.pidfd is not None
                                    else (os.P_PID, self.daemon.pid))
                os.waitid(kind, identifier, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                try:
                    os.killpg(self.daemon.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + 10
                while os.waitid(kind, identifier, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None and time.monotonic() < deadline:
                    time.sleep(0.025)
                try:
                    os.killpg(self.daemon.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.daemon.wait(timeout=3)
                self.daemon_cleanup["leader_reaped"] = True
                self.daemon_cleanup["returncode"] = self.daemon.returncode
                # No signals are sent after reaping. This is only a bounded
                # absence observation; descendants remain the outer owner's
                # responsibility and may never be silently counted as cleaned.
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    try:
                        os.killpg(self.daemon.pid, 0)
                    except ProcessLookupError:
                        self.daemon_cleanup["group_absent"] = True
                        break
                    time.sleep(0.025)
                if not self.daemon_cleanup["group_absent"]:
                    errors.append("operator daemon group absence was not confirmed")
            except Exception as exc:
                errors.append("operator daemon cleanup: " + str(exc))
            finally:
                if self.pidfd is not None:
                    os.close(self.pidfd)
                    self.pidfd = None
        for stream in self.streams:
            stream.close()
        self.daemon_cleanup["errors"] = list(errors)
        self.save()
        return errors
