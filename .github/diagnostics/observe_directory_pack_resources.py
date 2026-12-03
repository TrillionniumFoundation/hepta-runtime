"""Finite observations of one retained directory packer, never qualification.

Replay its exact failed-invocation input and mapped image under the original
10 CPU second / 20 wall second limits.  Collect wait4 accounting and cgroup
observations; retain every failed sample rather than retrying or selecting it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
import time
import zipfile

ARCHIVE_BYTES = 190404034
ARCHIVE_SHA = "a466b15ee76e4dacd048f4d0dfb4d8800e6d44f4f5570eac280c5f23eb4840d2"
PREFIX = "build/directory-service/abce42040b5926013f9b04df7fba45925a2b2e1920418c5abfe9a7ae7c989850/"
FILES = {
    "packer/manifest.json": (769, "5820b1738f496216f2b7a930ec76ea88902568f22748f2988abc51911991292e"),
    "packer/directory-f64ae07954fa2f278c65b005dd60-0.hepta": (110297, "f64ae07954fa2f278c65b005dd600232683a3f8b1ec7f1dcb92b23c6af2a8664"),
    "packer/module.image.bin": (143685, "913e812902b4f051f0ac25553733cbb5759a5b70285be1c9a7faf1393ecc1b59"),
    "service-pack.input.bin": (5945836, "4c3f4515dc5011fb5d8326452510eaf921d77216bc3b2106683fbcf7645d77d4"),
    "service-pack.request.json": (939, "642ea041fc588a3b6bc02257335387e49c87f9fb0842b4567ba55238adae2b6a"),
    "profile.json": (11876, "a943d765d9083e216f2b3de79aab7e43e39550a9ed85d8819d2f21d52738e635"),
}
SOURCES = {
    "scripts/hia_native_directory_pack_child.py": (5005, "e694305860116990be986b9ac54964c2021ce02a3abbc1b598744f34d1124eb3"),
    "scripts/hia_native_loader.py": (12787, "58e2fe0492379340d7471a7857e1aa5de1a9a5d1e37a118852278b131bb1fe06"),
    "native/directory_service_packer.hepta": (110297, "f64ae07954fa2f278c65b005dd600232683a3f8b1ec7f1dcb92b23c6af2a8664"),
}
SOURCE_ORIGINS = {
    "scripts/hia_native_loader.py":
        "runtime_support/bellman_port/worker-source/scripts/hia_native_loader.py",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def identity(path):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "ordinary observed file required")
        digest = hashlib.sha256()
        count = 0
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
            count += len(chunk)
        after = os.fstat(stream.fileno())
    stamp = lambda info: [info.st_dev, info.st_ino, info.st_mode, info.st_uid,
        info.st_gid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    require(count == before.st_size and stamp(before) == stamp(after)
            and stamp(before) == stamp(path.lstat()), "observed file changed during full read")
    return {"bytes": count, "sha256": digest.hexdigest(), "physical": stamp(before)}


def put(path, raw, mode=0o400):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def host_observation():
    result = {"monotonic_ns": time.monotonic_ns(), "platform": platform.platform(),
              "affinity": sorted(os.sched_getaffinity(0))}
    for name in ("/proc/meminfo", "/proc/pressure/cpu", "/proc/pressure/memory",
                 "/proc/self/cgroup", "/sys/fs/cgroup/memory.events",
                 "/sys/fs/cgroup/memory.events.local", "/sys/fs/cgroup/memory.current",
                 "/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/memory.max",
                 "/sys/fs/cgroup/cpu.stat", "/sys/fs/cgroup/cpu.max"):
        try:
            result[name] = Path(name).read_text()
        except OSError as exc:
            result[name] = {"unavailable": type(exc).__name__, "errno": exc.errno}
    result["cpu_identity"] = [row for row in Path("/proc/cpuinfo").read_text().splitlines()
                              if row.split(":", 1)[0].strip() in
                              ("vendor_id", "model name", "cpu MHz", "stepping", "microcode")]
    return result


def samples(names, source, inputs, output, original):
    before = host_observation()
    children = []
    rows = []
    try:
        for name in names:
            folder = output / name
            folder.mkdir(mode=0o700)
            request = dict(original, manifest=str(inputs / "packer/manifest.json"),
                source=str(inputs / "service-pack.input.bin"), output=str(folder / "output.bin"))
            put(folder / "request.json", json_bytes(request))
            stdout = (folder / "stdout.log").open("xb")
            stderr = (folder / "stderr.log").open("xb")
            command = [sys.executable, "-I", "-B", str(source / "scripts/hia_native_directory_pack_child.py"),
                       str(folder / "request.json")]
            started = time.monotonic()
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                cwd=source, start_new_session=True, close_fds=True)
            stdout.close()
            stderr.close()
            children.append({"name": name, "folder": folder, "process": child,
                             "command": command, "started": started, "timed_out": False})
        while children:
            for item in list(children):
                child = item["process"]
                pid, status, usage = os.wait4(child.pid, os.WNOHANG)
                if pid == 0:
                    if time.monotonic() - item["started"] >= 20 and not item["timed_out"]:
                        os.killpg(child.pid, signal.SIGKILL)
                        item["timed_out"] = True
                    continue
                child.returncode = os.waitstatus_to_exitcode(status)
                folder = item["folder"]
                row = {"sample": item["name"], "pid": pid, "command": item["command"],
                    "wait_status": status, "exit_code": child.returncode,
                    "wall_seconds": time.monotonic() - item["started"], "timed_out": item["timed_out"],
                    "original_cpu_seconds": 10, "original_wall_seconds": 20,
                    "reaped": True, "rusage": {key: getattr(usage, key) for key in
                        ("ru_utime", "ru_stime", "ru_maxrss", "ru_minflt", "ru_majflt", "ru_inblock",
                         "ru_oublock", "ru_nvcsw", "ru_nivcsw")},
                    "request": identity(folder / "request.json"),
                    "stdout": identity(folder / "stdout.log"), "stderr": identity(folder / "stderr.log")}
                if (folder / "output.bin").exists():
                    row["output"] = identity(folder / "output.bin")
                try:
                    row["child_report"] = json.loads((folder / "stdout.log").read_bytes())
                except (ValueError, UnicodeError) as exc:
                    row["child_report_unavailable"] = type(exc).__name__
                put(folder / "observation.json", json_bytes(row))
                rows.append(row)
                children.remove(item)
            if children:
                time.sleep(0.01)
    finally:
        deadline = time.monotonic() + 3
        for item in children:
            try:
                os.killpg(item["process"].pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        while children and time.monotonic() < deadline:
            for item in list(children):
                pid, status, usage = os.wait4(item["process"].pid, os.WNOHANG)
                if pid:
                    item["process"].returncode = os.waitstatus_to_exitcode(status)
                    children.remove(item)
            if children:
                time.sleep(0.01)
        require(not children, "diagnostic direct child not reaped within original three second cleanup")
    return {"names": list(names), "before": before, "after": host_observation(), "samples": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "isolated interpreter with original enabled assertions required")
    source, archive, output = [path.absolute() for path in (args.source, args.archive, args.output)]
    require(source.resolve(strict=True) == source and archive.resolve(strict=True) == archive,
            "canonical source and original artifact paths required")
    require(not output.exists(), "diagnostic output must be unused")
    require(not any(path.name == "__pycache__" or path.suffix == ".pyc"
                    for path in (source / "scripts").rglob("*")), "cached execution bytes refused")
    source_initial = {name: identity(source / SOURCE_ORIGINS.get(name, name)) for name in SOURCES}
    require(all((source_initial[name]["bytes"], source_initial[name]["sha256"]) == pin
                for name, pin in SOURCES.items()), "exact original execution sources differ")
    archive_initial = identity(archive)
    require((archive_initial["bytes"], archive_initial["sha256"]) == (ARCHIVE_BYTES, ARCHIVE_SHA),
            "complete original failed invocation artifact differs")
    output.mkdir(mode=0o700)
    execution_source = output / "execution-source"
    for name in SOURCES:
        raw = (source / SOURCE_ORIGINS.get(name, name)).read_bytes()
        require((len(raw), hashlib.sha256(raw).hexdigest()) == SOURCES[name],
                "exact original execution source changed before copying")
        put(execution_source / name, raw)
    execution_initial = {name: identity(execution_source / name) for name in SOURCES}
    inputs = output / "inputs"
    with zipfile.ZipFile(archive) as bundle:
        require(len(bundle.infolist()) == 5979 and len(set(bundle.namelist())) == 5979,
                "original artifact inventory differs")
        require(bundle.testzip() is None, "original artifact member CRC failed")
        for name, pin in FILES.items():
            raw = bundle.read(PREFIX + name)
            require((len(raw), hashlib.sha256(raw).hexdigest()) == pin, "retained pack input differs: " + name)
            put(inputs / name, raw)
    input_initial = {name: identity(inputs / name) for name in FILES}
    original = json.loads((inputs / "service-pack.request.json").read_bytes())
    observations = []
    for names in (("serial-a",), ("parallel-b0", "parallel-b1"), ("serial-c",)):
        observations.append(samples(names, execution_source, inputs, output, original))
    source_terminal = {name: identity(source / SOURCE_ORIGINS.get(name, name)) for name in SOURCES}
    execution_terminal = {name: identity(execution_source / name) for name in SOURCES}
    input_terminal = {name: identity(inputs / name) for name in FILES}
    archive_terminal = identity(archive)
    require(source_initial == source_terminal and execution_initial == execution_terminal
            and input_initial == input_terminal
            and archive_initial == archive_terminal, "complete input or source changed during observations")
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        echild = True
    else:
        echild = False
    require(echild, "diagnostic observer still owns a child")
    report = {"schema": "hepta.runtime.directory-pack-resource-observation.v1",
        "source_initial": source_initial, "source_terminal": source_terminal,
        "source_origins": SOURCE_ORIGINS,
        "execution_initial": execution_initial, "execution_terminal": execution_terminal,
        "input_initial": input_initial, "input_terminal": input_terminal,
        "archive_initial": archive_initial, "archive_terminal": archive_terminal,
        "observations": observations, "observed_echild": echild,
        "original_failed_run": 47159594977, "original_failed_artifact": 15755115388,
        "all_observations_retained": True, "automatic_retries": 0,
        "workflow_budget_minutes": 5, "product_qualified": False,
        "original_failure_relabelled": False, "full_native_gate_passed": False}
    put(output / "resource-observation.json", json_bytes(report))
    print(json.dumps({"observation_complete": True, "product_qualified": False,
        "samples": [{"sample": row["sample"], "exit_code": row["exit_code"],
            "wall_seconds": row["wall_seconds"], "rusage": row["rusage"]}
            for phase in observations for row in phase["samples"]]}, sort_keys=True))


if __name__ == "__main__":
    main()
