"""Prepare and restore only the isolated CI trace reader's memory-read capability.

The traced HIA entry remains the ordinary runner process. This helper never
changes dumpability, traced argv, source admission, or trace parsing.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

TRACER = Path("/usr/bin/strace")
TRACER_PIN = {"bytes": 2087432, "sha256": "28f957c227012de0b18d1bd7fff2d396cb693ea60ed8013be68de071e84b5001"}
CAPABILITY = b"/usr/bin/strace cap_sys_ptrace=ep\n"
FIELDS = ("CapInh", "CapPrm", "CapEff", "CapAmb")

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def ordinary(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "an input path contains an alias")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "an input is not one ordinary file")
        chunks = []
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            chunks.append(block)
        after = os.fstat(fd)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
            value.st_gid, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(identity(before) == identity(after) == identity(path.lstat()), "input changed during its full read")
        return b"".join(chunks), before
    finally:
        os.close(fd)

def write(directory, name, value):
    raw = encoded(value)
    path = directory / name
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(ordinary(path)[0] == raw, "full capability receipt readback differs")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)

def context(commit):
    require(sys.platform == "linux" and sys.flags.isolated and sys.dont_write_bytecode,
            "isolated Linux Python -I -B required")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "Linux"
            and os.environ.get("RUNNER_ARCH") == "X64"
            and os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime",
            "only the isolated GitHub-hosted Runtime Linux runner may prepare this observer")
    uid, euid, suid = os.getresuid()
    gid, egid, sgid = os.getresgid()
    require(uid != 0 and uid == euid == suid and gid != 0 and gid == egid == sgid,
            "the caller and traced entry must remain an ordinary runner")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    caps = {name: status[name].strip() for name in FIELDS}
    require(all(int(value, 16) == 0 for value in caps.values()), "the ordinary caller gained capabilities")
    require(re.fullmatch("[0-9a-f]{40}", commit) is not None, "exact Runtime source commit required")
    return {"uid": uid, "gid": gid, "capabilities": caps, "source_commit": commit,
            "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "job": os.environ["GITHUB_JOB"], "runner_environment": os.environ["RUNNER_ENVIRONMENT"]}

def binary():
    raw, st = ordinary(TRACER)
    require(pin(raw) == TRACER_PIN and st.st_uid == 0 and st.st_gid == 0
            and stat.S_IMODE(st.st_mode) == 0o755, "exact previously measured root-owned strace 6.8 binary required")
    return {"pin": pin(raw), "device": st.st_dev, "inode": st.st_ino, "mode": st.st_mode,
            "uid": st.st_uid, "gid": st.st_gid, "links": st.st_nlink, "mtime_ns": str(st.st_mtime_ns)}

def command(argv, commands):
    started = time.monotonic()
    completed = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=10, check=False)
    commands.append({"argv": argv, "returncode": completed.returncode,
        "stdout": completed.stdout.decode("utf-8", "strict"), "stderr": completed.stderr.decode("utf-8", "strict"),
        "elapsed_seconds": time.monotonic() - started})
    require(completed.returncode == 0, "external capability inspection or update failed")
    return completed.stdout

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("prepare", "restore"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    started = time.monotonic()
    caller = context(args.source_commit)
    output = args.output.absolute()
    temporary = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(output != temporary and temporary in output.parents
            and output.parent.resolve(strict=True) == output.parent, "private evidence must be below the actual runner temporary directory")
    self_before = ordinary(Path(__file__).absolute())[0]
    commands = []
    report = {"schema": "hepta.runtime.external-trace-capability.v1", "operation": args.operation,
              "status": "HOLD", "caller": caller, "helper": pin(self_before), "commands": commands,
              "tracee_privilege_changed": False, "dumpability_changed": False, "parser_changed": False}
    if args.operation == "prepare":
        output.mkdir(mode=0o700)
    else:
        require(output.is_dir() and not output.is_symlink() and output.resolve(strict=True) == output,
                "original private capability evidence directory required")
    require(output.stat().st_uid == caller["uid"] and stat.S_IMODE(output.stat().st_mode) == 0o700,
            "capability evidence owner and mode differ")
    try:
        before = binary()
        report["tracer_before"] = before
        initial = command(["/usr/sbin/getcap", "-n", str(TRACER)], commands)
        if args.operation == "prepare":
            require(initial == b"", "existing external tracer capabilities must not be overwritten")
            intent = {"schema": "hepta.runtime.external-trace-capability-intent.v1",
                      "caller": caller, "helper": pin(self_before), "binary": before,
                      "initial_capabilities": "", "requested_capabilities": CAPABILITY.decode()}
            report["intent"] = write(output, "intent.json", intent)
            command(["/usr/bin/sudo", "-n", "/usr/sbin/setcap", "cap_sys_ptrace=ep", str(TRACER)], commands)
            require(command(["/usr/sbin/getcap", "-n", str(TRACER)], commands) == CAPABILITY,
                    "only the exact external reader capability must be present")
            report["status"] = "EXTERNAL_TRACER_PREPARED"
        else:
            intent_raw = ordinary(output / "intent.json")[0]
            intent = json.loads(intent_raw)
            require(intent == {"schema": "hepta.runtime.external-trace-capability-intent.v1",
                    "caller": caller, "helper": pin(self_before), "binary": before,
                    "initial_capabilities": "", "requested_capabilities": CAPABILITY.decode()},
                    "restore requires this same run's complete original intent and binary")
            require(initial in (b"", CAPABILITY), "unexpected capability state must not be overwritten")
            if initial:
                command(["/usr/bin/sudo", "-n", "/usr/sbin/setcap", "-r", str(TRACER)], commands)
            require(command(["/usr/sbin/getcap", "-n", str(TRACER)], commands) == b"",
                    "external reader capability restoration is incomplete")
            report["status"] = "EXTERNAL_TRACER_RESTORED"
            report["intent"] = pin(intent_raw)
        require(binary() == before and context(args.source_commit) == caller,
                "tracer bytes/owner/mode or ordinary caller identity changed")
        require(ordinary(Path(__file__).absolute())[0] == self_before, "helper source changed")
        report["tracer_after"] = binary()
    except BaseException as error:
        report["status"] = "HOLD"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        receipt = write(output, args.operation + ".json", report)
        print("HIA_EXTERNAL_TRACER_ENVIRONMENT " + json.dumps({"status": report["status"], "receipt": receipt,
              "operation": args.operation, "tracer": TRACER_PIN, "source_commit": args.source_commit}, sort_keys=True), flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
