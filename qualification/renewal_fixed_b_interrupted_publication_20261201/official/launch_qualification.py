# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One build/control owner and cumulative final budget, including package costs."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import sys
import time
import traceback
import zipfile

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent
ROOT = STUDY.parents[1]


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def pin(path):
    if path.is_symlink():
        raise ValueError("regular complete owned file")
    with path.open("rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= 512 << 20:
            raise ValueError("individual build evidence bound")
        sha = hashlib.file_digest(source, "sha256").hexdigest()
        after = os.fstat(source.fileno())
    stamp = lambda v: (v.st_dev, v.st_ino, v.st_size, v.st_mtime_ns, v.st_ctime_ns)
    if stamp(before) != stamp(after):
        raise ValueError("build evidence changed during whole readback")
    return dict(bytes=before.st_size, sha256=sha)


def put(path, raw):
    with path.open("xb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def main(output):
    start = time.monotonic()
    output = Path(output)
    if not output.is_absolute() or ROOT == output or ROOT in output.parents:
        raise ValueError("fresh absolute output outside checkout")
    output.mkdir(mode=0o700, exist_ok=False)
    delivery = output / "delivery"
    delivery.mkdir(mode=0o700)
    record = dict(schema="hepta.research.publication-barrier.official-qualification-owner.v1",
        complete=False, cleanup_certain=False, commands_retried=0, root_service_executions=0,
        private_inputs=0, original_transactions=0, source_commit=os.environ.get("EXPECTED_SOURCE"),
        official_run_id=os.environ.get("GITHUB_RUN_ID"), official_attempt=os.environ.get("GITHUB_RUN_ATTEMPT"))
    try:
        raw = (STUDY / "CONTROL_PLAN.json").read_bytes()
        plan = json.loads(raw)
        if plan["status"] != "FROZEN_FOR_ONE_OFFICIAL_BUILD_AND_THREE_CONTROLS":
            raise ValueError("DRAFT cannot launch the qualification")
        if os.environ.get("GITHUB_RUN_ATTEMPT") != "1" or not record["source_commit"]:
            raise ValueError("one frozen official identity, no rerun")
        expected = plan["source_files"]
        for name in ("official/launch_qualification.py", "official/qualification_worker.py", "official/owned_build_process.py"):
            path = STUDY / name
            if pin(path) != expected[str(path.relative_to(ROOT))]:
                raise ValueError("exact owner/worker source pin")
        put(delivery / "CONTROL_PLAN.json", raw)
        record["control_plan"] = pin(delivery / "CONTROL_PLAN.json")
        resource.setrlimit(resource.RLIMIT_CPU, (2400, 2405))
        resource.setrlimit(resource.RLIMIT_FSIZE, (768 << 20, 768 << 20))
        module_path = HERE / "owned_build_process.py"
        spec = importlib.util.spec_from_file_location("_build_only_owned_group", module_path)
        owner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(owner)
        # The fixed checkout action persisted no API credentials. Curate again so
        # Cargo/compiler/tests cannot inherit the Actions API credential surface.
        allowed = ("PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME", "TMPDIR", "LANG", "LC_ALL")
        environment = {name: os.environ[name] for name in allowed if name in os.environ}
        environment.update(EXPECTED_SOURCE=record["source_commit"], CARGO_BUILD_JOBS="1",
            CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never", RAYON_NUM_THREADS="1",
            RUST_TEST_THREADS="1", PYTHONDONTWRITEBYTECODE="1")
        argv = [str(Path(sys.executable).resolve()), "-B", str(HERE / "qualification_worker.py"), str(output / "work")]
        record["child_argv"] = argv
        launch, process = owner.supervise(argv, output / "owner", dict(
            source_commit=record["source_commit"], control_plan=record["control_plan"],
            scope="new build and three public controls, no science", cumulative_budget=True),
            environment=environment, run_wall=3000, cleanup_wall=30)
        record["process"] = process
        record["cleanup_certain"] = process.get("cleanup_certain") is True and owner.no_children()
        if not record["cleanup_certain"]:
            raise RuntimeError("unknown writer: no traversal, copy or package of worker outputs")
        result = {}
        if (output / "work/RESULT.json").is_file():
            record["worker_result"] = pin(output / "work/RESULT.json")
            result = json.loads((output / "work/RESULT.json").read_bytes())
        else:
            record["worker_result_missing"] = True
        if process.get("terminal") != "SUCCEEDED" or result.get("complete") is not True:
            record["qualification_failed"] = True
        else:
            if (result.get("public_controls_attempted") != 3 or result.get("public_controls_completed") != 3
                    or result.get("release_build_attempts") != 1 or result.get("test_build_attempts") != 1
                    or result.get("feature_off_checks_attempted") != 1):
                raise ValueError("complete fixed qualification scope differs")
        inventory, total = {}, 0
        for base in (output / "owner", output / "work"):
            for path in sorted(base.rglob("*")):
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode) or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise ValueError("closed archive accepts only ordinary files/directories")
                if path.is_file():
                    item = pin(path)
                    total += item["bytes"]
                    if len(inventory) >= 256 or total > 768 << 20:
                        raise ValueError("whole qualification archive cap")
                    inventory[str(path.relative_to(output))] = item
        put(delivery / "MANIFEST.json", encode(inventory))
        archive = delivery / "QUALIFICATION.zip"
        with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=False) as pack:
            for name, expected in inventory.items():
                path = output / name
                if pin(path) != expected:
                    raise ValueError("closed artifact changed before packaging")
                pack.write(path, name)
                if time.monotonic() - start > 3250:
                    raise TimeoutError("single cumulative owner packaging deadline")
        record["archive"] = pin(archive)
        if record["archive"]["bytes"] > 768 << 20:
            raise ValueError("closed archive cap")
        # Complete CRC and whole member hashes, not only the ZIP directory/API digest.
        with zipfile.ZipFile(archive) as pack:
            if pack.namelist() != list(inventory) or pack.testzip() is not None:
                raise ValueError("complete archive member/CRC identity")
            for name, expected in inventory.items():
                with pack.open(name) as stream:
                    sha, count = hashlib.sha256(), 0
                    while chunk := stream.read(1 << 20):
                        sha.update(chunk)
                        count += len(chunk)
                if dict(bytes=count, sha256=sha.hexdigest()) != expected:
                    raise ValueError("complete archive member bytes differ")
        record["archive_members"] = len(inventory)
        record["member_bytes"] = total
        record["archive_readback_complete"] = True
        record["complete"] = record.get("qualification_failed") is not True
    except BaseException as error:
        record["error"] = dict(type=type(error).__name__, message=str(error))
        put(delivery / "OWNER_FAILURE.txt", traceback.format_exc().encode())
    finally:
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        total_cpu = own.ru_utime + own.ru_stime + child.ru_utime + child.ru_stime
        wall = time.monotonic() - start
        record.update(outer_self_cpu_seconds=own.ru_utime + own.ru_stime,
            all_waited_descendants_cpu_seconds=child.ru_utime + child.ru_stime,
            total_inclusive_cpu_seconds_before_final_receipt=total_cpu,
            total_wall_seconds_before_final_receipt=wall,
            cumulative_limits=dict(cpu_seconds=2400, wall_seconds=3300),
            cost_scope="One owner: setup, release, test compilation, exactly three controls, feature-off check, cleanup and archive/readback. Nested command costs are not additive.",
            unmeasured_tail="Final receipt fsync, interpreter exit, official artifact upload and runner cleanup; independently retained as unknown tail.")
        if total_cpu > 2400 or wall > 3300 or not record["cleanup_certain"]:
            record["complete"] = False
        put(delivery / "FINAL.json", encode(record))
        print("PUBLICATION_BARRIER_QUALIFICATION " + json.dumps(record, sort_keys=True), flush=True)
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
