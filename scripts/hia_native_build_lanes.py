"""Schedule nine fixed native builds after the unchanged full cold owner.

The original builders keep their paths, sources, full checks and child limits.
Two clean interpreters own disjoint outputs; the main qualifier consumes their
results in its original MODULES order. This file supplies no qualification PASS.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SELF = "scripts/hia_native_build_lanes.py"
OWNER_SOURCE = ".github/scripts/hia_native_prepare.py"
LANES = (
    ("runtime_mcp", "view_call", "view_read", "batch_edit_params", "batch_diff"),
    ("runtime_config_span", "directory_service", "workdir_service", "batch_plan_input"),
)
TASKS = frozenset(key for lane in LANES for key in lane)
NESTED = {
    "runtime_mcp": "build/runtime_mcp-bundle",
    "view_call": "build/view_call-bundle",
    "view_read": "build/view_read-bundle",
    "runtime_config_span": "build/config-span-bundle/build",
    "batch_edit_params": "batch-edit-params/build",
    "batch_plan_input": "batch-plan-input/build",
}
MANIFESTS = {
    "runtime_mcp": "build/runtime_mcp-bundle/runtime-mcp/manifest.json",
    "view_call": "build/view_call-bundle/view-call/manifest.json",
    "view_read": "build/view_read-bundle/view-read/manifest.json",
    "runtime_config_span": "build/config-span-bundle/result.json",
    "batch_edit_params": "batch-edit-params/build/batch-edit-params.json",
    "batch_plan_input": "batch-plan-input/build/members.json",
    "batch_diff": "batch-diff/build/batch-diff.json",
}
OUTPUT_ROOTS = (
    "build/runtime_mcp-bundle", "build/view_call-bundle", "build/view_read-bundle",
    "build/config-span-bundle", "batch-edit-params", "batch-plan-input", "batch-diff",
    "build/directory-service", "build/workdir-service",
)
BIND_FILES = (
    SELF, OWNER_SOURCE, "scripts/hia_native_build_source.py",
    "scripts/hia_native_pipeline.py", "scripts/qualify_hia_runtime_native.py",
    "scripts/hia_native_build.py", "scripts/hia_native_loader.py",
    "scripts/hia_native_runtime_mcp_build.py", "scripts/hia_native_runtime_mcp_adapter.py",
    "scripts/hia_native_runtime_mcp_pack.py", "scripts/hia_native_view_call_build.py",
    "scripts/hia_native_view_read_build.py", "scripts/hia_native_config_span_build.py",
    "scripts/hia_native_batch_edit_params_build.py", "scripts/hia_native_batch_plan_input_build.py",
    "scripts/hia_native_batch_diff_pipeline.py", "scripts/hia_native_batch_diff_build.py",
    "scripts/hia_native_directory_service_build.py", "scripts/hia_native_directory_pack_child.py",
    "scripts/hia_native_workdir_service_build.py", "scripts/hia_native_workdir_pack_child.py",
    "scripts/hia_native_effect_fence_build.py",
)
SCHEMA = "hepta.runtime.native-build-lanes.v1"
FOLDER = "current-native-build-lanes"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(root, name, *, mutable_root=False, mutable_build=False, capture_directories=False):
    root = Path(root).absolute()
    parts = name.split("/")
    require(name and all(part not in ("", ".", "..") for part in parts)
            and "\\" not in name and "\0" not in name, "ordinary lane file path required")
    require(root.resolve(strict=True) == root, "lane root crosses a symbolic link")
    opened = []
    def directory_stamp(info, path):
        if (mutable_root and path == root) or (mutable_build and path in (root, root / "build")):
            return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode),
                    info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        return _stamp(info)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(root, flags | os.O_DIRECTORY)
        opened.append((fd, root, directory_stamp(os.fstat(fd), root)))
        path = root
        for part in parts[:-1]:
            fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            path /= part
            opened.append((fd, path, directory_stamp(os.fstat(fd), path)))
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "lane input must be a regular file")
            raw = stream.read()
            require(len(raw) == before.st_size
                    and _stamp(os.fstat(stream.fileno())) == _stamp(before)
                    and _stamp((path / parts[-1]).lstat()) == _stamp(before),
                    "lane file changed during complete read")
        require((root / name).resolve(strict=True) == root / name, "lane path was redirected")
        for fd, path, before_dir in opened:
            require(directory_stamp(os.fstat(fd), path) == before_dir
                    and directory_stamp(path.lstat(), path) == before_dir,
                    "lane directory changed during complete read")
    finally:
        for fd, _, _ in reversed(opened):
            os.close(fd)
    identity = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
        "mode": stat.S_IMODE(before.st_mode), "physical": list(_stamp(before))}
    if capture_directories:
        identity["directories"] = [[path.relative_to(root).as_posix(), list(stamp)]
                                   for _, path, stamp in opened]
    return raw, identity


def _put(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _bindings(source):
    return {name: _read(source, name, capture_directories=True)[1] for name in BIND_FILES}


def _bootstrap(output):
    root = output / "build/bootstrap"
    require(root.resolve(strict=True) == root, "bootstrap root redirected")
    names = sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if not path.is_dir())
    require(names and all(not path.is_symlink() for path in root.rglob("*")),
            "bootstrap inventory must be ordinary")
    values = {name: _read(root, name, capture_directories=True)[1] for name in names}
    require(sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if not path.is_dir()) == names,
            "bootstrap inventory changed")
    return values


def _owner_module(source):
    raw, _ = _read(source, OWNER_SOURCE)
    module = type(sys)("_native_build_lane_owner")
    module.__file__ = str(source / OWNER_SOURCE)
    exec(compile(raw, module.__file__, "exec"), module.__dict__)
    return module


def _allowed_manifest(key, name):
    if key in MANIFESTS:
        return name == MANIFESTS[key]
    folder = "directory-service" if key == "directory_service" else "workdir-service"
    return re.fullmatch("build/" + folder + "/[0-9a-f]{64}/manifest.json", name) is not None


def _build_one(key, source, hepta, output):
    require(key in TASKS, "unknown fixed native lane recipe")
    if key in NESTED:
        shutil.copytree(output / "build/bootstrap", output / NESTED[key] / "bootstrap")
    if key == "runtime_config_span":
        from hia_native_config_span_build import build_config_span
        return build_config_span(hepta, output / "build/config-span-bundle", source_root=source)
    if key in ("view_read", "view_call", "runtime_mcp"):
        nested = output / "build" / (key + "-bundle")
        if key == "view_read":
            from hia_native_view_read_build import build_view_read
            return build_view_read(hepta, nested, source_root=source)
        if key == "view_call":
            from hia_native_view_call_build import build_view_call
            return build_view_call(hepta, nested, source_root=source)
        from hia_native_runtime_mcp_build import build_runtime_mcp
        return build_runtime_mcp(hepta, nested, source_root=source)
    if key == "batch_edit_params":
        from hia_native_batch_edit_params_build import build_batch_edit_params
        return build_batch_edit_params(hepta, output / "batch-edit-params/build", source_root=source)
    if key == "batch_plan_input":
        from hia_native_batch_plan_input_build import build_batch_plan_input
        return build_batch_plan_input(hepta, output / "batch-plan-input/build", source_root=source)
    if key == "batch_diff":
        from hia_native_batch_diff_pipeline import build
        return build(hepta, output, source_root=source)
    if key == "directory_service":
        from hia_native_directory_service_build import build_directory_service
        return build_directory_service(hepta, output / "build", source_root=source)
    from hia_native_workdir_service_build import build_workdir_service
    return build_workdir_service(hepta, output / "build", source_root=source)


def _worker(plan_path, expected, lane):
    raw, _ = _read(plan_path.parent, plan_path.name, mutable_root=True)
    require(hashlib.sha256(raw).hexdigest() == expected, "complete lane plan changed")
    plan = json.loads(raw)
    source, hepta, output = (Path(plan[key]) for key in ("source", "hepta", "output"))
    require(plan["schema"] == SCHEMA and plan["lanes"] == [list(row) for row in LANES]
            and type(lane) is int and lane in range(len(LANES))
            and source == ROOT and _bindings(source) == plan["source_files"]
            and _bootstrap(output) == plan["bootstrap_files"],
            "lane source or original bootstrap input changed")
    sys.path.insert(0, str(source / "scripts"))
    records = []
    for key in LANES[lane]:
        began = time.monotonic_ns()
        manifest = _build_one(key, source, hepta, output)
        name = manifest.relative_to(output).as_posix()
        require(_allowed_manifest(key, name), "original builder returned a different namespace")
        _, identity = _read(output, name, mutable_build=True)
        records.append({"key": key, "manifest": name, "identity": identity,
                        "started_ns": began, "finished_ns": time.monotonic_ns()})
    require(_bindings(source) == plan["source_files"]
            and _bootstrap(output) == plan["bootstrap_files"],
            "lane inputs changed at terminal readback")
    _put(plan_path.parent / ("lane-" + str(lane) + ".result.json"),
         {"schema": SCHEMA, "plan_sha256": expected, "lane": lane, "pid": os.getpid(),
          "records": records, "source_files": plan["source_files"],
          "bootstrap_files": plan["bootstrap_files"]})


class Builds:
    """Own fixed workers; collect their original manifests in qualifier order."""

    def __init__(self, source, hepta, output):
        self.source, self.hepta, self.output = (Path(path).absolute() for path in (source, hepta, output))
        self.folder = self.output / FOLDER
        self.owner = None
        self.started = False
        self.finished = False
        self.children = {}
        self.results = {}
        self.collected = set()
        self.collection_order = []
        self.items = {}
        self.report = None
        self.plan_pin = None
        self.source_files = None
        self.bootstrap_files = None

    def __enter__(self):
        return self

    def start(self, report, declarations):
        require(not self.started, "native lane schedule already started")
        require(report.get("compiler_cold_status") == "PASS"
                and report.get("matching_source_full_cold_qualified") is True,
                "original full cold admission must precede native lanes")
        prep = _owner_module(self.source)
        barrier = prep.cold_owner_ready(self.output)
        require(barrier is not None, "original 180+3 cold owner has not reached ECHILD")
        require(self.source == ROOT and self.hepta.resolve(strict=True) == self.hepta,
                "native lane source or compiler root differs")
        self.source_files = _bindings(self.source)
        require(all(report["source_sha256"].get(name) == value["sha256"]
                    for name, value in self.source_files.items()),
                "lane execution source is outside the original complete source closure")
        require(len(TASKS) == 9 and len(LANES) == 2 and len(set(key for row in LANES for key in row)) == 9,
                "fixed two-lane schedule differs")
        selected = [item for item in declarations if item["key"] in TASKS]
        require(len(selected) == 9 and {item["key"] for item in selected} == TASKS
                and all(item.get("builder") == item["key"] for item in selected),
                "complete original native lane declarations differ")
        self.items = {item["key"]: json.loads(json.dumps(item)) for item in selected}
        for name in OUTPUT_ROOTS:
            require(not os.path.lexists(self.output / name), "lane output namespace was already used: " + name)
        modules = self.output / "build/modules"
        if modules.exists():
            require(modules.resolve(strict=True) == modules, "shared module parent was redirected")
            require(not any(path.name.startswith(("directory-", "workdir-")) for path in modules.iterdir()),
                    "lane module namespace was already used")
        self.bootstrap_files = _bootstrap(self.output)
        self.folder.mkdir(mode=0o700)
        plan = {"schema": SCHEMA, "source": str(self.source), "hepta": str(self.hepta),
                "output": str(self.output), "lanes": [list(row) for row in LANES],
                "source_files": self.source_files, "bootstrap_files": self.bootstrap_files,
                "compiler_image_sha256": report["compiler_image_sha256"],
                "derived_qualifier_source": report.get("derived_qualifier_source"),
                "cold_barrier": barrier, "maximum_additional_workers": 2,
                "cold_seconds": 180, "cold_cleanup_seconds": 3, "original_job_minutes": 15}
        _put(self.folder / "plan.json", plan)
        self.plan_pin = _read(self.folder, "plan.json")[1]
        self.report = report
        self.owner = prep.Owner()
        self.started = True
        for lane in range(len(LANES)):
            command = [sys.executable, "-I", "-B", str(self.source / SELF), "--worker",
                       "--plan", str(self.folder / "plan.json"), "--plan-sha256",
                       self.plan_pin["sha256"], "--lane", str(lane)]
            child = self.owner.launch("lane-" + str(lane), command, self.folder, cwd=self.source)
            self.children[lane] = child

    def contains(self, item):
        if item["key"] not in TASKS:
            return False
        require(self.started and json.loads(json.dumps(item)) == self.items[item["key"]],
                "native lane declaration changed after launch")
        return True

    def _wait(self, lane):
        if lane in self.results:
            return
        child = self.children[lane]
        while child.returncode is None:
            self.owner.tick()
            if self.owner.interrupted:
                raise InterruptedError("native lane schedule interrupted")
            time.sleep(0.02)
        require(child.returncode == 0, "original native lane builder failed: " + str(lane))
        name = "lane-" + str(lane) + ".result.json"
        raw, identity = _read(self.folder, name, mutable_root=True)
        value = json.loads(raw)
        require(value["schema"] == SCHEMA and value["plan_sha256"] == self.plan_pin["sha256"]
                and value["lane"] == lane and value["pid"] == child.pid
                and [row["key"] for row in value["records"]] == list(LANES[lane])
                and value["source_files"] == self.source_files
                and value["bootstrap_files"] == self.bootstrap_files,
                "native lane result is not bound to its actual process and plan")
        for row in value["records"]:
            require(_allowed_manifest(row["key"], row["manifest"])
                    and _read(self.output, row["manifest"], mutable_build=True)[1] == row["identity"]
                    and type(row["started_ns"]) is int and type(row["finished_ns"]) is int
                    and row["finished_ns"] >= row["started_ns"] >= 0,
                    "native lane result differs from complete original manifest bytes or mode")
        self.results[lane] = {"file": name, "identity": identity, "value": value}

    def collect(self, key):
        require(self.started and key in TASKS and key not in self.collected,
                "unknown or duplicate native build collection")
        require(key == list(self.items)[len(self.collected)], "native build collection order changed")
        lane = next(index for index, names in enumerate(LANES) if key in names)
        self._wait(lane)
        record = next(row for row in self.results[lane]["value"]["records"] if row["key"] == key)
        require(_read(self.output, record["manifest"], mutable_build=True)[1] == record["identity"],
                "native manifest changed before source-ordered collection")
        self.collected.add(key)
        self.collection_order.append(key)
        return self.output / record["manifest"]

    def __exit__(self, kind, error, traceback):
        if not self.started:
            return False
        failure = error
        normal_echild = False
        try:
            if failure is None:
                require(self.collected == TASKS, "not every original native lane recipe was collected")
                for lane in range(len(LANES)):
                    self._wait(lane)
                self.owner.tick()
                normal_echild = self.owner.observed_echild
                require(normal_echild, "native lane builder left a live or unreaped descendant")
                require(_read(self.folder, "plan.json")[1] == self.plan_pin
                        and _bindings(self.source) == self.source_files
                        and _bootstrap(self.output) == self.bootstrap_files,
                        "native lane plan or input changed at final readback")
                for item in self.results.values():
                    require(_read(self.folder, item["file"])[1] == item["identity"],
                            "native lane process result changed at final readback")
                    for row in item["value"]["records"]:
                        require(_read(self.output, row["manifest"], mutable_build=True)[1] == row["identity"],
                                "native lane manifest changed at final readback")
        except BaseException as caught:
            failure = caught
        finally:
            try:
                cleanup = self.owner.cleanup()
                if not cleanup["complete"] and failure is None:
                    failure = RuntimeError("native lane cleanup did not confirm ECHILD")
                receipt = {"schema": SCHEMA, "status": "COMPLETE" if failure is None else "FAIL",
                    "plan": self.plan_pin, "cold_seconds": 180, "cold_cleanup_seconds": 3,
                    "derived_qualifier_source": self.report.get("derived_qualifier_source"),
                    "maximum_additional_workers": 2, "original_job_minutes": 15,
                    "source_ordered_collection": list(self.collection_order),
                    "normal_echild_before_cleanup": normal_echild, "cleanup": cleanup,
                    "events": self.owner.events,
                    "results": {str(lane): {"file": value["file"], "identity": value["identity"]}
                                for lane, value in self.results.items()},
                    "error": None if failure is None else type(failure).__name__ + ": " + str(failure),
                    "historical_pass_relabelled": False, "current_workflow_qualified": False}
                _put(self.folder / "owner.json", receipt)
                if failure is None:
                    self.report["native_build_lanes"] = {
                        "owner": FOLDER + "/owner.json",
                        "identity": _read(self.folder, "owner.json")[1],
                        "source_ordered_collection": receipt["source_ordered_collection"],
                        "maximum_additional_workers": 2, "whole_runtime_replaced": False}
            finally:
                self.owner.close()
                self.finished = True
        if failure is not None and failure is not error:
            raise failure
        return False


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "native lane worker requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true", required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--lane", type=int, required=True)
    args = parser.parse_args()
    require(re.fullmatch("[0-9a-f]{64}", args.plan_sha256) is not None,
            "complete native lane plan digest required")
    _worker(args.plan.absolute(), args.plan_sha256, args.lane)


if __name__ == "__main__":
    main()
