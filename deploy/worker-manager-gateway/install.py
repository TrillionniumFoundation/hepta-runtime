# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit root installation of one closed, operator-bound Worker gateway.

Use plan without privilege. Install/remove require an administrator and an
immutable, root-owned copy of this reviewed package. No host policy is changed
by importing this module, and no AppArmor or system-wide setting is changed.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import time

BASE = Path("/usr/local/libexec/hepta-worker-manager")
SUDOERS = Path("/etc/sudoers.d")
STATE = Path("/var/lib/hepta-worker-manager-gateway")
RECEIPT_SCHEMA = "hepta.hia.worker-manager-installation-receipt.v1"

# The installer compiles only this template in a private root-owned directory.
# The path literals are derived from a root-allocated installation locator and
# a root-owned pinned interpreter. No operator supplied C or executable is run.
TRAMPOLINE = r'''#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

static int original_id(const char *name, char *out, size_t capacity) {
    const char *value = getenv(name);
    if (!value || value[0] < '1' || value[0] > '9' || strlen(value) > 10) return 0;
    for (const char *p = value; *p; ++p) if (*p < '0' || *p > '9') return 0;
    errno = 0;
    char *end = NULL;
    unsigned long id = strtoul(value, &end, 10);
    if (errno || !end || *end || id > 2147483647UL) return 0;
    int size = snprintf(out, capacity, "%s=%s", name, value);
    return size > 0 && (size_t)size < capacity;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || getuid() || geteuid() || getgid() || getegid()) return 64;
    char uid[32], gid[32];
    if (!original_id("SUDO_UID", uid, sizeof uid) || !original_id("SUDO_GID", gid, sizeof gid)) return 65;
    struct rlimit core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &core) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 66;
    if (syscall(SYS_close_range, 3U, ~0U, 0U)) return 67;
    char *const args[] = {PYTHON_PATH, "-I", "-S", "-B", POLICY_PATH, NULL};
    char *const env[] = {"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", uid, gid, NULL};
    execve(PYTHON_PATH, args, env);
    return 68;
}
'''


def require(value, message):
    if not value: raise ValueError("Worker manager installation: " + message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()


def capture(path, maximum=32 << 20, *, private_root=False):
    path = Path(path)
    require(path.is_absolute() and path == Path(os.path.realpath(path)), "canonical path required")
    if private_root:
        for directory in (Path("/"), *list(path.parents)[::-1][1:]):
            info = os.lstat(directory)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022, "root-owned package ancestry required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= maximum,
            "bounded regular package file required")
        if private_root:
            require(before.st_uid == before.st_gid == 0 and not before.st_mode & 0o022,
                "root-owned package file required")
        raw = bytearray()
        while True:
            data = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not data: break
            raw.extend(data); require(len(raw) <= maximum, "package file exceeds bound")
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(len(raw) == before.st_size and all(all(getattr(value, key) == getattr(before, key) for key in fields)
            for value in (os.fstat(fd), os.lstat(path))), "package file changed during capture")
        return bytes(raw), {key: getattr(before, key) for key in fields}
    finally:
        os.close(fd)


def load_policy(*, privileged=False, expected_installer=None, expected_policy=None):
    own = Path(__file__).absolute()
    own_raw, _ = capture(own, 1 << 20, private_root=privileged)
    policy = own.with_name("gateway.py")
    raw, _ = capture(policy, 1 << 20, private_root=privileged)
    if privileged:
        require(digest(own_raw) == expected_installer and digest(raw) == expected_policy,
            "reviewed installation package SHA256 differs")
    # Compile the already captured exact policy bytes. There is no second import
    # lookup from an operator-writable directory or Python search path.
    spec = importlib.util.spec_from_loader("installed_worker_policy", loader=None)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(policy), "exec", dont_inherit=True), module.__dict__)
    return module, raw, own_raw


def root_required():
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0,
        "explicit administrator installation is required")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "run the reviewed installer with python -I -S -B")
    require(sys.platform == "linux" and os.uname().machine == "x86_64",
        "this explicit development profile requires Linux x86-64")
    os.umask(0o077)


def root_directory(path, mode=0o755):
    path = Path(path)
    require(path.is_absolute() and path != Path("/"), "fixed absolute installation directory required")
    for item in [*list(path.parents)[::-1], path]:
        try:
            info = os.lstat(item)
        except FileNotFoundError:
            selected_mode = mode if item == path else 0o755
            os.mkdir(item, selected_mode)
            created = os.open(item, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            try: os.fchmod(created, selected_mode)
            finally: os.close(created)
            info = os.lstat(item)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and not info.st_mode & 0o022 and os.path.realpath(item) == str(item),
            "installation directory ownership or path changed")
    require(stat.S_IMODE(os.lstat(path).st_mode) == mode, "existing installation directory mode differs")


def publish_new(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        offset = 0
        while offset < len(raw):
            count = os.write(fd, raw[offset:]); require(count > 0, "installation write made no progress")
            offset += count
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def tool_pin(path):
    raw, info = capture(path, private_root=True)
    require(stat.S_IMODE(info["st_mode"]) & 0o111, "installed tool is not executable")
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}



class OwnedCommandFailure(ValueError):
    """Retain bounded original bytes without converting a failed command to success."""
    def __init__(self, argv, returncode, out, err, elapsed, timeout):
        self.receipt = {"schema": "hepta.hia.worker-installer-command-failure.v1",
            "argv": list(argv), "returncode": returncode, "elapsed_seconds": elapsed,
            "original_limit_seconds": timeout, "repeated": False, "execution_qualified": False,
            "streams": {name: {"bytes": len(raw), "sha256": digest(raw),
                "retained_hex": raw[:16384].hex(), "retained_bytes": min(len(raw), 16384),
                "complete": len(raw) <= 16384} for name, raw in (("stdout", out), ("stderr", err))}}
        super().__init__("Worker manager installation: owned installer command failed or exceeded output bound: "
            + canonical(self.receipt).decode().rstrip("\n"))


def run_owned(argv, timeout=10):
    """One bounded installer-owned process group; never a detached host service."""
    start = time.monotonic()
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, close_fds=True, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
    failure = None
    try:
        out, err = child.communicate(timeout=timeout)
    except BaseException as error:
        failure = error
    finally:
        # communicate may reap on success. Only an unreaped live/unknown leader
        # authorizes signalling its original group on the exceptional path.
        if failure is not None and child.returncode is None:
            try: os.killpg(child.pid, 9)
            except ProcessLookupError: pass
            out, err = child.communicate(timeout=3)
        if child.stdout: child.stdout.close()
        if child.stderr: child.stderr.close()
    if failure is not None: raise failure
    if child.returncode != 0 or len(out) > 16384 or len(err) > 16384:
        raise OwnedCommandFailure(argv, child.returncode, out, err, time.monotonic() - start, timeout)
    return {"argv": argv, "returncode": child.returncode, "stdout_sha256": digest(out),
        "stderr_sha256": digest(err), "stdout_bytes": len(out), "stderr_bytes": len(err),
        "elapsed_seconds": time.monotonic() - start}


def sudoers_name(config):
    return "hepta-worker-u" + str(config["operator_uid"]) + "-" + config["installation_id"]


def installation_path(config):
    return BASE / ("u" + str(config["operator_uid"])) / config["installation_id"]


def sudoers_rule(config):
    # In sudoers an explicit empty argument string means zero arguments. Omitting
    # it would authorize arbitrary argv. NOSETENV is explicit, including if an
    # administrator's other policy uses a different default.
    return ("# Hepta explicit installed Worker profile; generated exact command only.\n"
        + "#" + str(config["operator_uid"]) + " ALL=(root:root) NOPASSWD: NOSETENV: sha256:"
        + config["gateway"]["sha256"] + " " + str(installation_path(config) / "gateway") + ' ""\n').encode()


def trampoline_source(interpreter, policy):
    for path in (interpreter, policy):
        require(re.fullmatch(r"/[A-Za-z0-9_/.-]+", str(path)) and ".." not in Path(path).parts,
            "fixed C path literal differs")
    return ("#define PYTHON_PATH " + json.dumps(str(interpreter)) + "\n#define POLICY_PATH "
        + json.dumps(str(policy)) + "\n" + TRAMPOLINE).encode()


def selected_config(args, g, policy, *, installation_id):
    account = pwd.getpwuid(args.operator_uid)
    require(account.pw_gid == args.operator_gid and args.operator_uid > 0 and args.operator_gid > 0,
        "original non-root operator primary UID/GID differs")
    interpreter = str(Path(args.python).resolve(strict=True))
    config = {"schema": g.SCHEMA, "profile": g.PROFILE, "installation_id": installation_id,
        "operator_uid": args.operator_uid, "operator_gid": args.operator_gid,
        "runtime_commit": args.runtime_commit, "runtime_tree": args.runtime_tree, "core_commit": args.core_commit,
        "policy": {"bytes": len(policy), "sha256": digest(policy)},
        "gateway": {"bytes": 1, "sha256": "0" * 64}, "state_root": str(STATE),
        "executables": {name: tool_pin(path) for name, path in (("python", interpreter),
            ("systemctl", "/usr/bin/systemctl"), ("systemd_run", "/usr/bin/systemd-run"))},
        "limits": {"active_jobs": args.active_jobs, "cpu_quota_percent": args.cpu_quota_percent,
            "memory_max_bytes": args.memory_max_bytes, "minimum_nice": args.minimum_nice}}
    g.validate_installation(config)
    return config


def initialize_state():
    root_directory(STATE, 0o700)
    for name in ("active", "completed"): root_directory(STATE / name, 0o700)
    try: publish_new(STATE / ".registry.lock", b"", 0o600)
    except FileExistsError: pass
    fsync_directory(STATE)


def install(args):
    root_required()
    g, policy, own_raw = load_policy(privileged=True, expected_installer=args.installer_sha256,
        expected_policy=args.policy_sha256)
    config = selected_config(args, g, policy, installation_id=os.urandom(32).hex())
    final = installation_path(config)
    root_directory(final.parent)
    root_directory(SUDOERS, stat.S_IMODE(os.lstat(SUDOERS).st_mode))
    require(not final.exists(), "installation locator already exists")
    staging = final.parent / (".building-" + config["installation_id"])
    os.mkdir(staging, 0o700)
    build_source = trampoline_source(config["executables"]["python"]["path"], final / "policy.py")
    publish_new(staging / "gateway.c", build_source, 0o600)
    compiler = str(Path("/usr/bin/cc").resolve(strict=True))
    compiler_pin = tool_pin(compiler)
    build = run_owned([compiler, "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie",
        "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-Wl,-z,relro,-z,now", "-o",
        str(staging / "gateway"), str(staging / "gateway.c")], 60)
    os.chmod(staging / "gateway", 0o755)
    gateway, _ = capture(staging / "gateway", private_root=True)
    config["gateway"] = {"bytes": len(gateway), "sha256": digest(gateway)}
    g.validate_installation(config)
    raw = canonical(config); rule = sudoers_rule(config)
    publish_new(staging / "policy.py", policy, 0o644)
    publish_new(staging / "INSTALLATION.json", raw, 0o644)
    receipt = {"schema": RECEIPT_SCHEMA, "installation_sha256": digest(raw),
        "installation": str(final / "INSTALLATION.json"), "installer_sha256": digest(own_raw),
        "policy_sha256": digest(policy), "trampoline_source_sha256": digest(build_source),
        "compiler": compiler_pin, "build": build, "sudoers_path": str(SUDOERS / sudoers_name(config)),
        "sudoers_sha256": digest(rule), "original_worker_execution_qualified": False,
        "default_route_enabled": False, "apparmor_policy_changed": False, "global_sysctl_changed": False}
    publish_new(staging / "INSTALLER_RECEIPT.json", canonical(receipt), 0o644)
    os.unlink(staging / "gateway.c")
    os.chmod(staging, 0o755)
    fsync_directory(staging)
    initialize_state()
    with g.RootStore(config):
        visudo = str(Path("/usr/sbin/visudo").resolve(strict=True)); tool_pin(visudo)
        run_owned([visudo, "-c"])
        temporary = SUDOERS / (".hepta-stage-" + config["installation_id"])
        publish_new(temporary, rule, 0o440)
        run_owned([visudo, "-c", "-f", str(temporary)])
        require(not (SUDOERS / sudoers_name(config)).exists(), "sudoers destination already exists")
        os.rename(staging, final); fsync_directory(final.parent)
        os.rename(temporary, SUDOERS / sudoers_name(config)); fsync_directory(SUDOERS)
        try:
            run_owned([visudo, "-c"])
        except BaseException:
            current, _ = capture(SUDOERS / sudoers_name(config), private_root=True)
            require(current == rule, "new sudoers rule changed; no replacement removal")
            os.unlink(SUDOERS / sudoers_name(config)); fsync_directory(SUDOERS)
            raise
        for path, expected in ((final / "policy.py", policy), (final / "gateway", gateway),
            (final / "INSTALLATION.json", raw), (SUDOERS / sudoers_name(config), rule)):
            actual, _ = capture(path, private_root=True); require(actual == expected, "published installation bytes changed")
    return {"schema": "hepta.hia.worker-manager-install-result.v1", "status": "INSTALLED",
        "installation": str(final / "INSTALLATION.json"), "installation_sha256": digest(raw),
        "gateway": str(final / "gateway"), "receipt": receipt}


def remove(args):
    root_required()
    g, _, _ = load_policy(privileged=True, expected_installer=args.installer_sha256,
        expected_policy=args.policy_sha256)
    raw, _ = capture(Path(args.installation), 16384, private_root=True)
    require(digest(raw) == args.installation_sha256, "original installation selection differs")
    config = g.decode(raw); g.validate_installation(config)
    require(canonical(config) == raw and Path(args.installation) == installation_path(config) / "INSTALLATION.json",
        "canonical original installed location differs")
    directory = installation_path(config)
    with g.RootStore(config):
        active = list((STATE / "active").iterdir())
        require(len(active) <= 256, "root active inventory exceeds fixed bound")
        for path in active:
            record = g.decode(g.trusted_read(path, 64 << 10, mode=0o600))
            require(record.get("schema") == g.STATE_SCHEMA, "unresolved root record differs")
            require(record.get("installation_sha256") != args.installation_sha256,
                "original active or unknown operations still own this installation")
        expected = {"gateway", "policy.py", "INSTALLATION.json", "INSTALLER_RECEIPT.json"}
        require({p.name for p in directory.iterdir()} == expected, "installed member inventory differs")
        g.verify_pin(directory / "gateway", config["gateway"], mode=0o755)
        g.verify_pin(directory / "policy.py", config["policy"], mode=0o644)
        receipt_raw = g.trusted_read(directory / "INSTALLER_RECEIPT.json", 32768, mode=0o644)
        receipt = g.decode(receipt_raw)
        require(receipt.get("schema") == RECEIPT_SCHEMA and receipt.get("installation_sha256") == args.installation_sha256,
            "original installation receipt differs")
        grant = SUDOERS / sudoers_name(config)
        rule = g.trusted_read(grant, 4096, mode=0o440)
        require(rule == sudoers_rule(config) and digest(rule) == receipt.get("sudoers_sha256"),
            "original exact sudoers rule differs")
        # Revoke the one exact grant before removing only its captured members.
        # The global lock plus gateway's under-lock fresh load excludes an
        # already preloaded request acquiring authority after uninstallation.
        os.unlink(grant); fsync_directory(SUDOERS)
        for name in sorted(expected): os.unlink(directory / name)
        os.rmdir(directory); fsync_directory(directory.parent)
        visudo = str(Path("/usr/sbin/visudo").resolve(strict=True)); tool_pin(visudo)
        check = run_owned([visudo, "-c"])
    return {"schema": "hepta.hia.worker-manager-uninstall-result.v1", "status": "REMOVED",
        "installation_sha256": args.installation_sha256, "sudoers_check": check,
        "completed_original_records_retained": True, "apparmor_policy_changed": False,
        "global_sysctl_changed": False, "other_installations_changed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    sub.add_parser("plan")
    create = sub.add_parser("install")
    for name in ("operator-uid", "operator-gid"):
        create.add_argument("--" + name, type=int, required=True)
    for name in ("runtime-commit", "runtime-tree", "core-commit"):
        create.add_argument("--" + name, required=True)
    create.add_argument("--python", default="/usr/bin/python3")
    create.add_argument("--active-jobs", type=int, default=3)
    create.add_argument("--cpu-quota-percent", type=int, default=100)
    create.add_argument("--memory-max-bytes", type=int, default=256 << 20)
    create.add_argument("--minimum-nice", type=int, default=10)
    delete = sub.add_parser("remove")
    delete.add_argument("--installation", required=True)
    delete.add_argument("--installation-sha256", required=True)
    for command in (create, delete):
        command.add_argument("--installer-sha256", required=True)
        command.add_argument("--policy-sha256", required=True)
    args = parser.parse_args()
    if args.operation == "plan":
        _, policy, own_raw = load_policy()
        result = {"schema": "hepta.hia.worker-manager-install-plan.v1", "status": "PLAN_ONLY",
            "installer_sha256": digest(own_raw), "policy_sha256": digest(policy),
            "requires_administrator_installation": True, "operator_uses_exact_zero_argument_sudo": True,
            "root_owned_installation_base": str(BASE), "root_owned_state": str(STATE),
            "sudoers_one_exact_gateway": True, "default_route_changed": False,
            "apparmor_policy_changed": False, "global_sysctl_changed": False}
    elif args.operation == "install": result = install(args)
    else: result = remove(args)
    sys.stdout.buffer.write(canonical(result)); sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
