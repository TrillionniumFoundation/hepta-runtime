#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Force actual submission/freeze orderings without modifying the native actor."""
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    old = json.loads((build / "BUILD.json").read_bytes())
    assert PIN(build / "ssh-passenger.o") == old["object"] and PIN(build / "ssh-passenger.elf") == old["elf"]
    sources = {"authoring/ssh_passenger/" + name: PIN(root / "authoring/ssh_passenger" / name)
        for name in ("actor_fixture.c", "freeze_fixture.c", "qualify_freeze.py", "qualify_actor.py")}
    assert sources["authoring/ssh_passenger/actor_fixture.c"] == old["inputs"]["authoring/ssh_passenger/actor_fixture.c"]
    for name in ("actor_fixture.c", "freeze_fixture.c"):
        shutil.copyfile(root / "authoring/ssh_passenger" / name, out / name)
    command = ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector", "-no-pie", "-pthread",
               "-Wl,-z,noexecstack", "-o", "freeze-fixture", "freeze_fixture.c", str(build / "ssh-passenger.o")]
    made = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
    (out / "build.stdout").write_bytes(made.stdout); (out / "build.stderr").write_bytes(made.stderr)
    assert made.returncode == 0, made.stderr
    spec = importlib.util.spec_from_file_location("passenger_freeze_observer", root / "authoring/ssh_passenger/qualify_actor.py")
    observer = importlib.util.module_from_spec(spec); spec.loader.exec_module(observer)
    cases = []
    for mode, name in ((1, "admitted-before-queue-owner-joins-before-submit-resumes"),
                        (2, "dequeued-before-commit-freeze-refuses-original-entry"),
                        (3, "committed-before-freeze-retains-original-spawn-and-cleanup")):
        folder = out / name; folder.mkdir()
        trace, journal = folder / "native.trace", folder / "native-calls.bin"
        argv = ["/usr/bin/strace", "-f", "-qq", "-s", "256", "-e", "trace=" + observer.TRACE,
                "-o", str(trace), str(out / "freeze-fixture"), str(journal), str(mode)]
        result = subprocess.run(argv, capture_output=True, timeout=60)
        (folder / "stdout.json").write_bytes(result.stdout); (folder / "stderr").write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr, (name, result.returncode, result.stderr)
        value = json.loads(result.stdout)
        assert value["ordering"] == mode and value["caller_kind"] == 1 and value["owner_clear_tid"] == 0
        assert value["allocated"] == value["freed"] and value["spawned"] == value["reaped"] == int(mode == 3)
        assert value["owner_join_before_unblock"] == (mode == 1)
        rows = observer.trace_lines(trace)
        if mode == 3:
            kernel = observer.validate_trace(rows, dict(pid=value["original_pid"]), True)
        else:
            assert not any(body.startswith("fork()") for _, body in rows)
            kernel = dict(actual_forks=0, terminal_reply_after_freeze=True)
        files = {}
        for path in (trace, journal):
            compressed = path.with_name(path.name + ".gz")
            compressed.write_bytes(gzip.compress(path.read_bytes(), compresslevel=9, mtime=0))
            files[path.name] = dict(raw=PIN(path), gzip=PIN(compressed))
        cases.append(dict(name=name, status="PASS", observed=value, actual_kernel=kernel, files=files,
                          stdout=PIN(folder / "stdout.json"), stderr=PIN(folder / "stderr")))
        print(json.dumps(dict(name=name, status="PASS")), flush=True)
    assert all(PIN(root / path) == identity for path, identity in sources.items())
    report = dict(schema="hepta.runtime.ssh-passenger.freeze-orderings.v1", status="NATIVE_PASSENGER_FREEZE_PASS",
        sources=sources, original_build=PIN(build / "BUILD.json"), original_object=old["object"],
        original_library=old["elf"], fixture=PIN(out / "freeze-fixture"), cases=cases,
        actual_scheduling_barriers_only=True, original_actor_bytes_unchanged=True,
        no_caller_left_without_terminal=True, complete_master_passenger_composition=False,
        public_async_integrated=False, public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], applications=len(cases))))


if __name__ == "__main__":
    main()
