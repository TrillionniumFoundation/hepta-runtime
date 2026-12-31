# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit ephemeral-CI installation and the unchanged eight Worker cases.

Creates its own non-admin account. An explicit hosted-runner preparation can
only remove permissions from the original runner sudoers file. Its contents,
AppArmor and global sysctls are unchanged. The production installer is install.py.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import selectors
import shutil
import stat
import subprocess
import sys
import time


def require(value, message):
    if not value: raise ValueError("installed Worker CI: " + message)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode()


def publish(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        cursor = 0
        while cursor < len(raw):
            count = os.write(fd, raw[cursor:]); require(count > 0, "evidence write made no progress"); cursor += count
        os.fsync(fd)
    finally: os.close(fd)


def command(argv, directory, label, *, timeout=60, input_bytes=None):
    """One command and its original streams, without automatic retries."""
    started = time.monotonic(); output = {"stdout": bytearray(), "stderr": bytearray()}
    child = subprocess.Popen(argv, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"})
    error = None
    try:
        if input_bytes is not None:
            require(len(input_bytes) <= 4096, "small negative-control stdin exceeds bound")
            child.stdin.write(input_bytes); child.stdin.close()
        with selectors.DefaultSelector() as selector:
            for name in output:
                stream = getattr(child, name); os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                left = started + timeout - time.monotonic()
                require(left > 0, "original bounded fixture command expired")
                for key, _ in selector.select(min(left, 1)):
                    raw = os.read(key.fd, 65536)
                    if not raw: selector.unregister(key.fileobj)
                    else:
                        output[key.data].extend(raw)
                        require(len(output[key.data]) <= 8 << 20, "original fixture output exceeds 8 MiB bound")
        child.wait(timeout=max(0.001, started + timeout - time.monotonic()))
    except BaseException as failure: error = failure
    finally:
        if child.returncode is None:
            try: os.killpg(child.pid, 9)
            except ProcessLookupError: pass
            try: child.wait(timeout=3)
            except BaseException as failure:
                if error is None: error = failure
                else: error.add_note("original fixture reap: " + repr(failure))
        for stream in (child.stdout, child.stderr, child.stdin):
            if stream is not None: stream.close()
        streams = {}
        for name, raw in output.items():
            publish(directory / (label + "." + name), bytes(raw))
            streams[name] = {"bytes": len(raw), "sha256": sha(raw), "complete": error is None}
        receipt = {"argv": argv, "pid": child.pid, "returncode": child.returncode,
            "original_limit_seconds": timeout, "elapsed_seconds": time.monotonic() - started,
            "error": None if error is None else type(error).__name__ + ": " + str(error), "streams": streams,
            "repeated": False, "execution_qualified": False}
        publish(directory / (label + ".json"), receipt)
    if error is not None: raise error
    return receipt, bytes(output["stdout"]), bytes(output["stderr"])


def expect_success(argv, directory, label, **kwargs):
    receipt, stdout, stderr = command(argv, directory, label, **kwargs)
    require(receipt["returncode"] == 0, label + " failed: " + stderr[-2000:].decode(errors="replace"))
    return receipt, stdout


def hosted_runner_identity(args, receiver, environment):
    """Scope an administrator-selected fixture action; environment is not authority."""
    require(args.ephemeral_ci_fixture and args.tighten_hosted_runner_sudoers_mode,
        "hosted-runner preparation requires both explicit fixture selections")
    require(environment.get("GITHUB_ACTIONS") == "true"
        and environment.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and environment.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime",
        "hosted-runner preparation is limited to the selected repository's hosted CI")
    run, attempt = environment.get("GITHUB_RUN_ID", ""), environment.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch(r"[0-9]{1,15}", run) and re.fullmatch(r"[0-9]{1,3}", attempt)
        and args.token == run + "-" + attempt, "hosted-runner run/attempt binding differs")
    require(receiver.pw_name == "runner" and receiver.pw_uid > 0 and receiver.pw_gid > 0
        and environment.get("SUDO_UID") == str(receiver.pw_uid)
        and environment.get("SUDO_GID") == str(receiver.pw_gid), "original hosted runner administrator differs")
    return {key: environment[key] for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "GITHUB_REPOSITORY",
        "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "SUDO_UID", "SUDO_GID")}


def tighten_original_runner_rule(output, record, *, fs=os):
    """Only fchmod the captured /etc/sudoers.d/runner; no caller-selected path.

    The filesystem parameter is for unprivileged controls over private fixtures.
    Production calls always use the real descriptor-relative operating system API.
    """
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    directory_fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")
    descriptors, directories = [], []
    def values(info): return {key: getattr(info, key) for key in fields}
    def same(left, right, keys=fields): return all(getattr(left, key) == getattr(right, key) for key in keys)
    def check_directories():
        for fd, parent, name, before in directories:
            current = fs.fstat(fd)
            named = fs.stat(name, dir_fd=parent, follow_symlinks=False)
            require(same(current, before, directory_fields) and same(named, before, directory_fields),
                "original runner sudoers directory identity changed")
    def read_original(fd, parent, expected):
        require(same(fs.fstat(fd), expected)
            and same(fs.stat("runner", dir_fd=parent, follow_symlinks=False), expected),
            "original runner sudoers file identity changed")
        fs.lseek(fd, 0, os.SEEK_SET); raw = bytearray()
        while len(raw) <= expected.st_size:
            part = fs.read(fd, min(65536, expected.st_size + 1 - len(raw)))
            if not part: break
            raw.extend(part)
        require(len(raw) == expected.st_size and same(fs.fstat(fd), expected)
            and same(fs.stat("runner", dir_fd=parent, follow_symlinks=False), expected),
            "original runner sudoers bytes or identity changed")
        return bytes(raw)
    record.update({"path": "/etc/sudoers.d/runner", "target_mode": "0440",
        "mode_change_attempted": False, "mode_change_confirmed": False, "contents_unchanged": False})
    try:
        parent = None
        for name in ("/", "etc", "sudoers.d"):
            fd = fs.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            descriptors.append(fd); info = fs.fstat(fd)
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) & 0o022 == 0, "runner sudoers directory ownership or permissions differ")
            directories.append((fd, parent, name, info)); parent = fd
        check_directories()
        fd = fs.open("runner", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        descriptors.append(fd); before = fs.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
            and before.st_nlink == 1 and 0 < before.st_size <= 65536,
            "runner sudoers must be one bounded original root-owned regular file")
        original_mode = stat.S_IMODE(before.st_mode)
        record["before"] = values(before)
        require(original_mode in (0o440, 0o444, 0o640, 0o644),
            "runner sudoers mode cannot be tightened to 0440 without adding rights or accepting writable authority")
        original = read_original(fd, parent, before)
        record["original_bytes"] = len(original); record["original_sha256"] = sha(original)
        publish(output / "hosted-runner-sudoers.original", original)
        publish(output / "hosted-runner-sudoers.before.json", record)
        # Evidence writes and every directory check precede a fresh exact-byte check.
        check_directories()
        require(read_original(fd, parent, before) == original, "runner sudoers changed before tightening")
        if original_mode != 0o440:
            record["mode_change_attempted"] = True
            fs.fchmod(fd, 0o440)
        after = fs.fstat(fd)
        require(stat.S_IMODE(after.st_mode) == 0o440
            and same(after, before, tuple(key for key in fields if key not in ("st_mode", "st_ctime_ns"))),
            "original runner sudoers identity or final mode differs")
        check_directories()
        require(read_original(fd, parent, after) == original, "runner sudoers contents changed while tightening")
        record.update({"after": values(after), "mode_change_confirmed": original_mode != 0o440,
            "contents_unchanged": True, "named_identity_confirmed": True,
            "permission_bits_added": False, "old_mode_restored": False})
        publish(output / "hosted-runner-sudoers.after.json", record)
    finally:
        for fd in reversed(descriptors): fs.close(fd)


def prepare_hosted_runner_sudoers(args, receiver, output, report):
    record = {"schema": "hepta.runtime.hosted-runner-sudoers-preparation.v1", "status": "RUNNING",
        "authorization_contents_changed": False, "worker_execution_qualified": False}
    report["hosted_runner_sudoers_preparation"] = record
    try:
        record["selected_ci_identity"] = hosted_runner_identity(args, receiver, os.environ)
        tighten_original_runner_rule(output, record)
        receipt, _ = expect_success(["/usr/sbin/visudo", "-c"], output,
            "hosted-runner-original-global-visudo", timeout=10)
        record["global_visudo"] = receipt
        record["status"] = "PREPARED"
    except BaseException as error:
        record["status"] = "REFUSED"; record["error"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        publish(output / "hosted-runner-sudoers-preparation.json", record)


def as_operator(account, argv):
    # No login/PAM session or user-manager bootstrap is needed for this lane.
    return ["/usr/bin/setpriv", "--reuid", str(account.pw_uid), "--regid", str(account.pw_gid),
        "--init-groups", "--", "/usr/bin/env", "-i",
        "HOME=" + account.pw_dir, "USER=" + account.pw_name, "LOGNAME=" + account.pw_name,
        "PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "PYTHONDONTWRITEBYTECODE=1", *argv]


def chown_private_tree(root, uid, gid):
    for directory, names, files in os.walk(root, followlinks=False):
        os.chown(directory, uid, gid, follow_symlinks=False)
        for name in (*names, *files): os.chown(Path(directory) / name, uid, gid, follow_symlinks=False)


def retain_regular_tree(source, destination, expected_uid):
    """Do not follow links or open devices/sockets while retaining user output."""
    destination.mkdir(mode=0o700)
    rows, special, total = [], [], 0
    def walk(fd, out, prefix):
        nonlocal total
        for name in sorted(os.listdir(fd)):
            require(name not in (".", "..") and "/" not in name, "noncanonical evidence member")
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            relative = str(prefix / name)
            require(info.st_uid == expected_uid, "qualification evidence ownership changed")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try:
                    current = os.fstat(child)
                    require((current.st_dev, current.st_ino) == (info.st_dev, info.st_ino), "evidence directory changed")
                    (out / name).mkdir(mode=0o700)
                    walk(child, out / name, prefix / name)
                finally: os.close(child)
            elif stat.S_ISREG(info.st_mode):
                require(info.st_nlink == 1 and 0 <= info.st_size <= 128 << 20, "evidence member bound differs")
                total += info.st_size; require(total <= 256 << 20, "complete qualification evidence exceeds bound")
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
                try:
                    before = os.fstat(child); raw = bytearray()
                    while len(raw) <= info.st_size:
                        part = os.read(child, min(65536, info.st_size + 1 - len(raw)))
                        if not part: break
                        raw.extend(part)
                    after = os.fstat(child); named = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
                    require(len(raw) == info.st_size and all(all(getattr(value, key) == getattr(info, key) for key in fields)
                        for value in (before, after, named)), "original evidence bytes or identity changed")
                    publish(out / name, bytes(raw))
                    rows.append({"path": relative, "bytes": len(raw), "sha256": sha(raw), "source_mode": stat.S_IMODE(info.st_mode)})
                finally: os.close(child)
            else:
                special.append({"path": relative, "mode": info.st_mode, "device": info.st_dev,
                    "inode": info.st_ino, "uid": info.st_uid, "gid": info.st_gid, "read_or_followed": False})
    fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try: walk(fd, destination, Path())
    finally: os.close(fd)
    report = {"regular_files": rows, "regular_bytes": total, "non_regular_objects": special}
    publish(destination / "RETAINED_ORIGINAL_FILES.json", report)
    return report


def kernel_policy():
    value = {}
    for name, path in (("apparmor_enabled", "/sys/module/apparmor/parameters/enabled"),
        ("restricted_userns", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        ("memfd_noexec", "/proc/sys/vm/memfd_noexec"), ("boot_id", "/proc/sys/kernel/random/boot_id")):
        raw = Path(path).read_bytes(); require(len(raw) <= 4096, "kernel policy input exceeds bound")
        value[name] = {"text": raw.decode(), "sha256": sha(raw)}
    return value


def retain_root_records(installation, directory):
    records, active = [], []
    state = Path("/var/lib/hepta-worker-manager-gateway")
    for kind in ("active", "completed"):
        for path in sorted((state / kind).iterdir()):
            require(re.fullmatch(r"[0-9a-f]{64}\.json", path.name), "incomplete root registry publication")
            raw = path.read_bytes(); require(len(raw) <= 65536, "root record exceeds bound")
            row = json.loads(raw)
            if row.get("installation_sha256") != installation["installation_sha256"]: continue
            require(canonical(row) == raw, "root record is noncanonical")
            publish(directory / (kind + "-" + path.name), raw)
            records.append({"state": kind, "path": str(path), "bytes": len(raw), "sha256": sha(raw),
                "bindings": row["bindings"], "parent_state": row["parent_state"], "worker_state": row["worker_state"]})
            if kind == "active": active.append(row)
    return {"records": records, "active_count": len(active), "completed_count": sum(row["state"] == "completed" for row in records)}


def wait_existing_system_manager(output, report):
    """Wait for the existing manager; this grants no execution authority."""
    record = {"schema": "hepta.runtime.installed-worker-manager-readiness.v1",
        "status": "WAITING", "observation_limit_seconds": 60, "automatic_retry": False,
        "manager_started": False, "security_policy_changed": False,
        "worker_execution_qualified": False}
    report["system_manager_readiness"] = record
    try:
        receipt, stdout, stderr = command(
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "is-system-running", "--wait"],
            output, "existing-system-manager-readiness", timeout=60)
        record["command"] = receipt
        require(len(stdout) <= 16384 and len(stderr) <= 4096,
            "existing manager readiness observation exceeds its bound")
        record["stdout_hex"] = stdout.hex()
        record["stderr_hex"] = stderr.hex()
        code = receipt["returncode"]
        require(type(code) is int and not stderr
            and ((code == 0 and stdout == b"running\n")
                 or (0 < code < 256 and stdout == b"degraded\n")),
            "existing system manager did not reach an original ready state")
        record["observed_state"] = stdout.decode("ascii").strip()
        record["status"] = "READY_FOR_ORIGINAL_QUALIFICATION"
    except BaseException as error:
        record["status"] = "UNAVAILABLE"
        record["error"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        publish(output / "existing-system-manager-readiness-summary.json", record)


def prepare_and_qualify(args, runtime, hepta, home, stage, flags, username, output, report):
    wait_existing_system_manager(output, report)
    expect_success(["/usr/sbin/useradd", "--system", "--user-group", "--create-home",
        "--home-dir", str(home), "--shell", "/bin/bash", username], output, "create-original-operator")
    account = pwd.getpwnam(username)
    require(account.pw_uid > 0 and account.pw_gid > 0 and account.pw_dir == str(home), "new operator identity differs")
    report["new_operator"] = {"name": username, "uid": account.pw_uid, "gid": account.pw_gid, "home": str(home)}
    for source, name in ((runtime, "Runtime"), (hepta, "Core")):
        destination = home / name
        shutil.copytree(source, destination, symlinks=True)
        chown_private_tree(destination, account.pw_uid, account.pw_gid)
    owned_runtime, owned_core = home / "Runtime", home / "Core"
    _, tree_raw = expect_success(as_operator(account, ["/usr/bin/git", "--no-replace-objects", "-C",
        str(owned_runtime), "rev-parse", "HEAD", "HEAD^{tree}"]), output, "original-runtime-tuple")
    head, tree = tree_raw.decode().splitlines()
    require(head == args.expected_runtime and re.fullmatch(r"[0-9a-f]{40}", tree), "original Runtime tuple differs")
    report["installation_attempted"] = True
    _, install_raw = expect_success(["/usr/bin/python3", "-I", "-S", "-B", str(stage / "install.py"), "install",
        "--operator-uid", str(account.pw_uid), "--operator-gid", str(account.pw_gid),
        "--runtime-commit", head, "--runtime-tree", tree, "--core-commit", args.expected_core, *flags],
        output, "install-exact-gateway", timeout=90)
    installation = json.loads(install_raw)
    require(installation["status"] == "INSTALLED", "installed authority result differs")
    report["installation"] = installation
    execute_original_controls(args, account, installation, owned_runtime, owned_core, home, output, report)


def execute_original_controls(args, account, installation, runtime, core, home, output, report):
    grant = ["/usr/bin/sudo", "-n", "-u", "root", "-g", "root", "--", installation["gateway"]]
    negative = [("broad-sudo-denied", ["/usr/bin/sudo", "-n", "--", "/usr/bin/true"], None, 1),
        ("direct-manager-sudo-denied", ["/usr/bin/sudo", "-n", "--", "/usr/bin/systemctl", "--system",
            "--no-ask-password", "show", "--property=Version"], None, 1),
        ("extra-argument-denied", grant + ["extra"], None, 1),
        ("direct-root-entry-refused", [installation["gateway"]], None, 64),
        ("closed-input-refused", grant, b"{}\n", 1)]
    for label, argv, raw, expected in negative:
        receipt, stdout, _ = command(as_operator(account, argv), output, label, input_bytes=raw)
        require(receipt["returncode"] == expected, "original least-authority refusal boundary differs")
        if label == "closed-input-refused":
            reply = json.loads(stdout)
            require(reply["status"] == "REFUSED" and reply["automatic_retry"] is False
                and reply["lease_release_authorized"] is False, "original closed-input refusal differs")
        report["controls"].append({"name": label, "status": "PASS", "returncode": receipt["returncode"]})
    expect_success(as_operator(account, ["/usr/bin/python3", "-B",
        str(runtime / "hia/authoring/worker_terminal_failure_v1/qualify_ci.py"),
        "--runtime", str(runtime), "--hepta", str(core), "--expected-runtime", args.expected_runtime,
        "--source-profile", "current-system-manager-installed-gateway",
        "--manager-installation", installation["installation"],
        "--manager-installation-sha256", installation["installation_sha256"],
        "--output", str(home / "original-qualification")]), output, "original-eight-worker-cases", timeout=1200)
    result = json.loads((home / "original-qualification/REPORT.json").read_bytes())
    require(result["status"] == "PASS" and result["qualification"]["actual_sealed_fixture_worker_exec_cases"] == 8,
        "all original eight Worker cases did not qualify")
    report["original_qualification"] = result
    report["status"] = "PASS"


def finish_fixture(report, stage, flags, home, output, receiver):
    owner = report.get("new_operator")
    installation = report.get("installation")
    removed = False
    try:
        if owner is not None and (home / "original-qualification").exists():
            report["retained_original"] = retain_regular_tree(home / "original-qualification",
                output / "original-qualification", owner["uid"])
        if installation is not None:
            records = retain_root_records(installation, output)
            report["original_root_records"] = records
            require(records["active_count"] == 0, "original active or unknown root ownership remains; no uninstall")
            if report["status"] == "PASS":
                require(records["completed_count"] == 8 and len(records["records"]) == 8
                    and all(row["parent_state"] == "stopped" for row in records["records"]),
                    "all eight original installed parent removals are not retained")
                formal_raw = (output / "original-qualification/formal/REPORT.json").read_bytes()
                require(sha(formal_raw) == report["original_qualification"]["formal_report_sha256"],
                    "retained original eight-case report differs")
                cases = {row["unit"]: row for row in json.loads(formal_raw)["cases"]}
                require(len(cases) == 8 and {row["bindings"]["unit"] + ".service" for row in records["records"]} == set(cases),
                    "root owner records are not the original eight services")
                for row in records["records"]:
                    case = cases[row["bindings"]["unit"] + ".service"]
                    require(row["bindings"]["request_digest"] == case["entry"]["request_digest"]
                        and (row["bindings"]["uid"], row["bindings"]["gid"]) == (owner["uid"], owner["gid"]),
                        "root owner and original sealed capture differ")
            _, raw = expect_success(["/usr/bin/python3", "-I", "-S", "-B", str(stage / "install.py"), "remove",
                "--installation", installation["installation"], "--installation-sha256", installation["installation_sha256"],
                *flags], output, "uninstall-original-gateway")
            report["uninstallation"] = json.loads(raw)
            require(report["uninstallation"]["status"] == "REMOVED", "original exact grant removal is unconfirmed")
            removed = True
        elif report.get("installation_attempted"):
            raise ValueError("installation result is unknown; account and private state retained")
        else:
            removed = True
        if owner is not None and removed:
            current = pwd.getpwnam(owner["name"])
            require((current.pw_uid, current.pw_gid, current.pw_dir) == (owner["uid"], owner["gid"], owner["home"]),
                "original fixture account identity changed; no deletion")
            expect_success(["/usr/sbin/userdel", "--remove", owner["name"]], output, "remove-original-fixture-account")
            report["fixture_account_removed"] = True
    except BaseException as error:
        report["cleanup_errors"].append(type(error).__name__ + ": " + str(error))
        report["status"] = "FAILED"
    try:
        report["kernel_policy_after"] = kernel_policy()
        require(report["kernel_policy_before"] == report["kernel_policy_after"], "original global kernel policy changed")
        report["kernel_policy_unchanged"] = True
    except BaseException as error:
        report["cleanup_errors"].append(type(error).__name__ + ": " + str(error)); report["status"] = "FAILED"
    publish(output / "REPORT.json", report)
    chown_private_tree(output, receiver.pw_uid, receiver.pw_gid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ephemeral-ci-fixture", action="store_true", required=True)
    parser.add_argument("--tighten-hosted-runner-sudoers-mode", action="store_true")
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime", "expected-core", "token"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0
        and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "explicit isolated administrator fixture invocation required")
    require(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 fixture required")
    require(re.fullmatch(r"[0-9]{1,15}-[0-9]{1,3}", args.token), "unique CI run/attempt token required")
    require(all(re.fullmatch(r"[0-9a-f]{40}", x) for x in (args.expected_runtime, args.expected_core)), "complete source pair required")
    require(re.fullmatch(r"[1-9][0-9]{0,9}", os.environ.get("SUDO_UID", "")), "original administrator caller unavailable")
    receiver = pwd.getpwuid(int(os.environ["SUDO_UID"]))
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    output = args.output.absolute()
    require(output == Path(os.path.realpath(output)) and not output.exists(), "fresh canonical evidence root required")
    os.umask(0o077); output.mkdir(mode=0o700)
    base = Path("/var/lib/hepta-worker-installed-ci-" + args.token)
    base.mkdir(mode=0o700); os.chmod(base, 0o755)
    username = "hiawg" + args.token.replace("-", "a")
    home = base / "operator"
    stage = base / "administrator-package"; stage.mkdir(mode=0o700)
    original = runtime / "deploy/worker-manager-gateway"
    package = {}
    for name, mode in (("install.py", 0o500), ("gateway.py", 0o644)):
        raw = (original / name).read_bytes(); publish(stage / name, raw); os.chmod(stage / name, mode)
        package[name] = sha(raw)
    flags = ["--installer-sha256", package["install.py"], "--policy-sha256", package["gateway.py"]]
    report = {"schema": "hepta.runtime.installed-worker-ci.v1", "status": "RUNNING",
        "expected_runtime": args.expected_runtime, "expected_core": args.expected_core,
        "new_operator": None, "installation": None, "source_package": package,
        "controls": [], "cleanup_errors": [], "full_hia_business_worker_qualified": False,
        "default_route_enabled": False, "cold_qualified": False, "whole_stack_closure": False,
        "apparmor_policy_changed": False, "global_sysctl_changed": False}
    try:
        report["kernel_policy_before"] = kernel_policy()
        require(report["kernel_policy_before"]["apparmor_enabled"]["text"].strip() in ("Y", "1")
            and report["kernel_policy_before"]["restricted_userns"]["text"].strip() == "1",
            "the original enabled AppArmor restricted-userns environment is required")
        if args.tighten_hosted_runner_sudoers_mode:
            prepare_hosted_runner_sudoers(args, receiver, output, report)
        try: pwd.getpwnam(username)
        except KeyError: pass
        else: raise ValueError("fresh fixture user already exists; no adoption")
        prepare_and_qualify(args, runtime, hepta, home, stage, flags, username, output, report)
    except BaseException as error:
        report["status"] = "FAILED"; report["error"] = type(error).__name__ + ": " + str(error)
    finally:
        finish_fixture(report, stage, flags, home, output, receiver)
    print(json.dumps({"status": report["status"], "report": str(output / "REPORT.json")}), flush=True)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
