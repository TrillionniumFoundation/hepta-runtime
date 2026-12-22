#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit private, rootless loopback SSH qualification; no ambient auth edits."""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time

PROFILE = "private-local-ssh-v1"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def write_json(path, value):
    with path.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def workspace(root):
    require(isinstance(root, Path), "private local root is required")
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(),
            "private local root must be an existing canonical directory")
    require(not any(value.isspace() or ord(value) < 32 or value in "%~$'\"\\#" or ord(value) == 96
                    for value in str(root)), "private local root has unsupported SSH config characters")
    info = root.stat()
    require(os.getuid() != 0 and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) & 0o022 == 0,
            "private local root must belong to the current non-root user without other writers")
    return root


def client_config(directory, user, port):
    fields = [
        ("Host", "*"), ("HostName", "127.0.0.1"), ("User", user), ("Port", str(port)),
        ("IdentityFile", str(directory / "client_key")), ("IdentitiesOnly", "yes"),
        ("IdentityAgent", "none"), ("BatchMode", "yes"), ("StrictHostKeyChecking", "yes"),
        ("UserKnownHostsFile", str(directory / "known_hosts")), ("GlobalKnownHostsFile", "/dev/null"),
        ("UpdateHostKeys", "no"), ("CheckHostIP", "no"), ("ControlMaster", "no"),
        ("ControlPath", "none"), ("CanonicalizeHostname", "no"), ("PermitLocalCommand", "no"),
        ("RemoteCommand", "none"), ("ForwardAgent", "no"), ("ForwardX11", "no"),
        ("AddKeysToAgent", "no"), ("Tunnel", "no"), ("PasswordAuthentication", "no"),
        ("KbdInteractiveAuthentication", "no"), ("ConnectTimeout", "8"),
        ("RequestTTY", "no"), ("ClearAllForwardings", "yes")]
    return "".join(name + " " + value + "\n" for name, value in fields)


def keygen_argv(path):
    # clang_capture intentionally rejects empty argv elements. A fixed execv
    # adapter passes the empty passphrase without changing its owned PID/group.
    script = ("import os,sys; os.execv('/usr/bin/ssh-keygen', "
              "['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',sys.argv[1]])")
    return [sys.executable, "-I", "-B", "-c", script, str(path)]


def file_identity(path, *, private=False):
    require(not path.is_symlink(), "SSH input symlink refused")
    if not path.exists():
        require(not private, "private SSH input disappeared")
        return None
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= 8 << 20,
                "SSH input must be a bounded regular file")
        if private:
            require(before.st_uid == os.getuid() and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) == 0o600, "private SSH input ownership differs")
        chunks, length = [], 0
        while True:
            block = os.read(descriptor, 16384)
            if not block:
                break
            chunks.append(block)
            length += len(block)
            require(length <= 8 << 20, "SSH input grew beyond its bound")
        stamp = lambda value: (value.st_dev, value.st_ino, value.st_uid, value.st_gid,
            value.st_mode, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(stamp(before) == stamp(os.fstat(descriptor)) == stamp(path.lstat())
                and length == before.st_size, "SSH input changed during the original read")
        return stamp(before), sha256(b"".join(chunks)).hexdigest()
    finally:
        os.close(descriptor)


class PrivateLocalSSH:
    """One owned daemon, its private fixed policy and original retained probes."""

    def __init__(self, private, output, environment, *, run_command, validate_policy):
        self.private, self.output = Path(private), Path(output)
        workspace(self.private)
        require(stat.S_IMODE(self.private.stat().st_mode) == 0o700,
                "private SSH owner root must have mode 0700")
        require(sys.platform == "linux" and os.uname().machine == "x86_64",
                "private local SSH qualification requires Linux x86_64")
        self.user = pwd.getpwuid(os.getuid())
        require(self.user.pw_name != "root" and self.user.pw_name
                and all(value.isascii() and (value.isalnum() or value in "_-") for value in self.user.pw_name),
                "private local SSH needs an ordinary explicit non-root account")
        self.env = {"PATH": "/usr/bin:/bin", "HOME": self.user.pw_dir,
            "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
            "XDG_RUNTIME_DIR": "/run/user/" + str(self.user.pw_uid),
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/" + str(self.user.pw_uid) + "/bus"}
        self.run_command, self.validate_policy = run_command, validate_policy
        self.directory = self.private / "ssh"
        self.directory.mkdir(mode=0o700)
        self.directory_identity = (self.directory.stat().st_dev, self.directory.stat().st_ino)
        self.ssh_config_file = self.directory / "ssh_config"
        self.target, self.port, self.child, self.log = None, None, None, None
        self.commands, self.files, self.system_files, self.created_files = [], {}, {}, {}
        self.policy_raw, self.child_identity, self.started = None, None, False
        self.closed, self.cleanup_errors, self.previous_sigterm = False, [], None

    def record_created(self, path):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid(),
                "private SSH creation has an unexpected owner or inode")
        path.chmod(0o600)
        self.created_files[path] = (info.st_dev, info.st_ino)

    def write(self, path, raw):
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        self.record_created(path)

    def run(self, argv, *, label):
        event = {"argv": [str(value) for value in argv], "label": label, "status": "STARTED"}
        self.commands.append(event)
        prefix = "private-ssh-%03d-%s" % (len(self.commands), label)
        event["capture_prefix"] = prefix
        try:
            result = self.run_command(argv, directory=self.output, label=prefix,
                environment=self.env, timeout=30, stdout_limit=131072)
            event.update(status="COMPLETED", returncode=result.returncode,
                stdout_sha256=sha256(result.stdout).hexdigest(),
                stderr_sha256=sha256(result.stderr).hexdigest())
            require(result.returncode == 0, "private local SSH prerequisite failed: " + label
                    + "; original streams are retained")
            return result
        except BaseException as exc:
            event.update(status="HOLD", error={"type": type(exc).__name__, "message": str(exc)})
            raise
        finally:
            write_json(self.output / "private-local-ssh-commands.json", self.commands)

    def argv(self, *, describe=False):
        return ["/usr/bin/ssh", *(["-G"] if describe else []), "-F", str(self.ssh_config_file),
            "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=yes",
            "-o", "ForwardAgent=no", "-o", "UpdateHostKeys=no", self.target]

    @staticmethod
    def process_identity(pid):
        fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(") ", 1)[1].split()
        return (int(fields[2]), int(fields[3]), int(fields[19]))

    def check_selection(self, *, observe_policy=True):
        info = self.directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == self.directory_identity
                and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "private SSH directory identity changed")
        for path, original in self.system_files.items():
            require(file_identity(path) == original, "existing system or user SSH input changed")
        for path, original in self.files.items():
            require(file_identity(path, private=True) == original, "selected private SSH input changed")
        if self.child is not None:
            require(self.process_identity(self.child.pid) == self.child_identity,
                    "private SSH daemon identity changed")
            require(os.waitid(os.P_PID, self.child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None,
                    "private SSH daemon terminated before qualification ended")
        if observe_policy and self.policy_raw is not None:
            observed = self.run(self.argv(describe=True), label="policy-recheck").stdout
            require(observed == self.policy_raw, "private effective SSH policy changed")

    def start(self):
        bus = Path("/run/user") / str(self.user.pw_uid) / "bus"
        require(bus.exists() and stat.S_ISSOCK(bus.stat().st_mode),
                "existing user-systemd bus is unavailable; services and linger are not changed")
        existing = [Path("/usr/bin/ssh"), Path("/usr/sbin/sshd"),
            Path("/etc/ssh/ssh_config"), Path("/etc/ssh/sshd_config")]
        existing += [Path(self.user.pw_dir) / ".ssh" / name
                     for name in ("config", "known_hosts", "authorized_keys")]
        self.system_files = {path: file_identity(path) for path in existing}
        for name in ("client_key", "host_key"):
            try:
                self.run(keygen_argv(self.directory / name), label="create-" + name)
            finally:
                for suffix in ("", ".pub"):
                    path = self.directory / (name + suffix)
                    if path.exists() or path.is_symlink():
                        self.record_created(path)
        self.write(self.directory / "authorized_keys",
                   b"restrict " + (self.directory / "client_key.pub").read_bytes())
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            self.port = reservation.getsockname()[1]
        require(self.port > 1023, "private SSH requires an unprivileged port")
        self.target = "ssh://" + self.user.pw_name + "@127.0.0.1:" + str(self.port)
        host_key = (self.directory / "host_key.pub").read_text().split()
        require(len(host_key) >= 2 and host_key[0] == "ssh-ed25519", "unexpected local host key kind")
        self.write(self.directory / "known_hosts",
            ("[127.0.0.1]:" + str(self.port) + " " + " ".join(host_key[:2]) + "\n").encode())
        self.write(self.ssh_config_file, client_config(self.directory, self.user.pw_name, self.port).encode())
        server = "\n".join([
            "Port " + str(self.port), "ListenAddress 127.0.0.1", "HostKey " + str(self.directory / "host_key"),
            "AuthorizedKeysFile " + str(self.directory / "authorized_keys"),
            "PidFile " + str(self.directory / "sshd.pid"), "AllowUsers " + self.user.pw_name,
            "PermitRootLogin no", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "PubkeyAuthentication yes", "AuthenticationMethods publickey", "UsePAM no", "StrictModes yes",
            "AllowTcpForwarding no", "AllowAgentForwarding no", "X11Forwarding no", "PermitTunnel no",
            "PermitTTY no", "PermitUserEnvironment no", "PermitUserRC no", "LogLevel VERBOSE",
            "PrintMotd no", "PrintLastLog no", "UseDNS no", ""])
        server_path = self.directory / "sshd_config"
        self.write(server_path, server.encode())
        self.files = {path: file_identity(path, private=True) for path in self.created_files}
        self.run(["/usr/sbin/sshd", "-t", "-f", str(server_path)], label="validate-daemon-config")
        self.log = (self.output / "private-local-sshd.stderr").open("xb")
        self.child = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(server_path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=self.log,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, start_new_session=True)
        self.child_identity = self.process_identity(self.child.pid)
        require(self.child_identity[:2] == (self.child.pid, self.child.pid),
                "private SSH daemon does not own its original process group and session")
        self.previous_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, lambda signum, frame: (_ for _ in ()).throw(
            KeyboardInterrupt("private local SSH owner interrupted")))
        deadline = time.monotonic() + 10
        while True:
            self.check_selection(observe_policy=False)
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                require(time.monotonic() < deadline, "owned private SSH listener did not become ready")
                time.sleep(0.025)
        observed = self.run(self.argv(describe=True), label="effective-policy").stdout
        self.validate_policy(observed, user=self.user.pw_name, port=self.port)
        self.policy_raw = observed
        self.observe_same_host()
        self.check_selection()
        self.started = True
        return self

    def observe_same_host(self):
        marker = self.directory / "original-inode"
        self.write(marker, os.urandom(32))
        self.files[marker] = file_identity(marker, private=True)
        info = marker.stat()
        expected = {"uid": os.getuid(), "platform": sys.platform, "machine": os.uname().machine,
            "python": sys.executable, "version": sys.version,
            "boot_sha256": sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest(),
            "original_sha256": sha256(marker.read_bytes()).hexdigest(),
            "original_dev": info.st_dev, "original_ino": info.st_ino, "original_bytes": info.st_size}
        script = ("import hashlib,json,os,pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.stat(); "
            "print(json.dumps({'uid':os.getuid(),'platform':sys.platform,'machine':os.uname().machine,"
            "'python':sys.executable,'version':sys.version,"
            "'boot_sha256':hashlib.sha256(pathlib.Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest(),"
            "'original_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),"
            "'original_dev':s.st_dev,'original_ino':s.st_ino,'original_bytes':s.st_size},sort_keys=True))")
        result = self.run([*self.argv(), shlex.join([sys.executable, "-I", "-B", "-c", script, str(marker)])],
                          label="same-host-original")
        require(json.loads(result.stdout) == expected, "private SSH observed a different user, host or original inode")
        unit = "hia-private-local-probe-" + sha256(str(self.directory).encode()).hexdigest()[:24]
        probe = ["/usr/bin/env", "XDG_RUNTIME_DIR=/run/user/" + str(os.getuid()),
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + str(os.getuid()) + "/bus",
            "/usr/bin/systemd-run", "--user", "--quiet", "--collect", "--wait", "--unit=" + unit,
            "--property=CPUQuota=100%", "--property=MemoryMax=67108864", "/usr/bin/true"]
        self.run([*self.argv(), shlex.join(probe)], label="existing-user-resource-controls")
        write_json(self.output / "private-local-ssh-identity.json", {
            "schema": "hepta.runtime.private-local-ssh.v1", "profile": PROFILE,
            "observed": expected, "ssh_target": self.target, "systemd_unit": unit,
            "rootless_daemon": True, "private_authentication_created": True,
            "existing_system_or_user_ssh_configuration_changed": False,
            "existing_authentication_changed": False, "github_qualification_inherited": False,
            "scope": "same-host observation and accepted resource properties; not enforcement or HIA execution proof"})

    def close(self):
        if self.closed:
            return list(self.cleanup_errors)
        self.closed = True
        errors = self.cleanup_errors
        try:
            self.check_selection(observe_policy=False)
        except Exception as exc:
            errors.append("private SSH original inputs: " + str(exc))
        if self.child is not None:
            try:
                require(self.process_identity(self.child.pid) == self.child_identity,
                        "refusing to signal a different daemon identity")
                os.killpg(self.child.pid, signal.SIGTERM)
                try:
                    self.child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    require(self.process_identity(self.child.pid) == self.child_identity,
                            "refusing to kill a different daemon identity")
                    os.killpg(self.child.pid, signal.SIGKILL)
                    self.child.wait(timeout=5)
            except Exception as exc:
                errors.append("private SSH original daemon: " + str(exc))
        if self.log is not None:
            self.log.close()
        if self.previous_sigterm is not None:
            signal.signal(signal.SIGTERM, self.previous_sigterm)
        if self.port is not None:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    errors.append("private SSH port remains open after original daemon cleanup")
            except OSError:
                pass
        removed = []
        for name in ("client_key", "host_key", "authorized_keys"):
            path = self.directory / name
            if path not in self.created_files:
                continue
            try:
                info = path.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                        and (info.st_dev, info.st_ino) == self.created_files[path],
                        "refusing to remove a different credential inode")
                path.unlink()
                removed.append(name)
            except Exception as exc:
                errors.append("private SSH credential cleanup: " + str(exc))
        write_json(self.output / "private-local-ssh-cleanup.json", {
            "schema": "hepta.runtime.private-local-ssh-cleanup.v1",
            "original_daemon_pid": None if self.child is None else self.child.pid,
            "original_daemon_returncode": None if self.child is None else self.child.returncode,
            "removed_private_credentials": removed, "errors": errors,
            "existing_ssh_configuration_restored_or_modified": False})
        return list(errors)
