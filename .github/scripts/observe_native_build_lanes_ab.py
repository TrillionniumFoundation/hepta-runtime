"""Compare fixed native builders on one machine using admitted retained compiler bytes.

This diagnostic reuses an explicitly recorded earlier cold input. It performs
fresh native builds and immutable RX readback, never a fresh cold qualification
or a substitute for the complete current 15 minute preparation owner.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import time

sys.dont_write_bytecode = True
OLD_RUN = 47109617197
OLD_SOURCE = "79a07e678453a5168da44636e6ec4b9fa91e9d8c"
OLD_SEAL = "6779e094f0d541c78457a7cf093296a2eac8d822983156ddcf1da17ab082370f"
SOURCE_SEAL = "1193a2fbc0239131d4a692b6e944224c2333d731905c3d75c293907c5b3a98ea"
CANDIDATE = "6f722754dbf1303b4b638ec4b82723e3fd7fc0c6"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def put(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    path.chmod(0o600)


def load(path, name):
    raw = path.read_bytes()
    module = type(sys)(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    require(path.read_bytes() == raw, "diagnostic import source changed")
    return module


def machine():
    return {"uname": list(os.uname()), "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "cpu_affinity": sorted(os.sched_getaffinity(0)), "python": sys.executable,
            "python_version": sys.version, "machine": os.uname().machine}


def selected_names(output, helper):
    roots = [output / name for name in helper.OUTPUT_ROOTS]
    modules = output / "build/modules"
    if modules.exists():
        roots.extend(path for path in modules.iterdir() if path.name.startswith(("directory-", "workdir-")))
    files = {}
    for root in roots:
        require(root.is_dir() and not root.is_symlink(), "original native output namespace is missing")
        for path in root.rglob("*"):
            info = path.lstat()
            require(not stat.S_ISLNK(info.st_mode), "native output namespace contains a link")
            if stat.S_ISREG(info.st_mode):
                files[path.relative_to(output).as_posix()] = path
            else:
                require(stat.S_ISDIR(info.st_mode), "native output namespace contains a special file")
    return files


def image_inventory(output, helper):
    images, modules = {}, {}
    for name, path in sorted(selected_names(output, helper).items()):
        raw = path.read_bytes()
        mode = path.stat().st_mode & 0o777
        if raw.startswith(b"\x7fELF") or name.endswith(".image.bin"):
            images[name] = {**pin(raw), "mode": mode, "kind": "ELF" if raw.startswith(b"\x7fELF") else "HIA-image"}
        if name.endswith(".json"):
            value = json.loads(raw)
            if type(value) is dict and value.get("schema") == "hepta.runtime.native-module.v1":
                modules[name] = {**pin(raw), "mode": mode}
    require(images and modules and any(row["kind"] == "ELF" for row in images.values()),
            "actual native image, ELF or module domain is empty")
    return images, modules


def arm(args):
    arm_started = time.monotonic_ns()
    source, compiler, retained, output = args.source, args.compiler, args.retained_build, args.output
    require(not output.exists() and args.mode in ("serial", "parallel"), "fresh fixed comparison arm required")
    output.mkdir(mode=0o700)
    (output / "build").mkdir()
    shutil.copytree(retained / "build/bootstrap", output / "build/bootstrap", copy_function=shutil.copy2)
    shutil.copytree(retained / "compiler-cold.cold", output / "compiler-cold.cold", copy_function=shutil.copy2)
    shutil.copy2(retained / "compiler-cold.json", output / "compiler-cold.json")
    sys.path.insert(0, str(source / "scripts"))
    import hia_native_build_source as derivation
    q = derivation.load_qualifier(source)
    helper = q.build_lanes
    selected = [item for item in q.MODULES if item["key"] in helper.TASKS]
    require(len(selected) == 9, "complete original nine recipes differ")
    before = q.sources()
    require(set(helper.BIND_FILES) <= set(before), "actual helper source is outside complete current closure")
    report = {"schema": "hepta.runtime.native-build-ab-arm.v1", "status": "STARTED", "mode": args.mode,
        "diagnostic_only": True, "fresh_cold_executed": False, "full_native_gate_pass": False,
        "original_cancelled_job_replayed": False, "historical_pass_relabelled": False,
        "original_cold_run": OLD_RUN, "original_cold_build_seal": OLD_SEAL,
        "compiler_cold_status": "PASS", "matching_source_full_cold_qualified": True,
        "source_sha256": before, "derived_qualifier_source": derivation.identity(q),
        "compiler_image_sha256": hashlib.sha256((output / "build/bootstrap/B3.image.bin").read_bytes()).hexdigest(),
        "modules": {}, "machine": machine(), "driver": pin(Path(__file__).read_bytes())}
    began = time.monotonic_ns()
    rows = []
    def collect(item, path, started):
        name = path.relative_to(output).as_posix()
        require(helper._allowed_manifest(item["key"], name), "actual native builder namespace differs")
        report["modules"][item["key"]] = {"manifest": name, "sha256": pin(path.read_bytes())["sha256"],
                                           "builder": item["key"], "source": item["source"]}
        rows.append({"key": item["key"], "started_ns": started, "finished_ns": time.monotonic_ns(), "manifest": name})
    if args.mode == "serial":
        for item in selected:
            started = time.monotonic_ns()
            collect(item, helper._build_one(item["key"], source, compiler, output), started)
    else:
        with helper.Builds(source, compiler, output) as owned:
            owned.start(report, q.MODULES)
            for item in selected:
                started = time.monotonic_ns()
                require(owned.contains(item), "original current qualifier lost a selected recipe")
                collect(item, owned.collect(item["key"]), started)
        report["current_owner_readback"] = derivation.verify_owner(output, compiler, q, report)
    built = time.monotonic_ns()
    images, modules = image_inventory(output, helper)
    from hia_native_loader import NativeModule
    mapped = {}
    for name, expected in modules.items():
        path = output / name
        with NativeModule(path, manifest_sha256=expected["sha256"]) as module:
            raw = ctypes.string_at(module._address, module._size)
            file_raw = (path.parent / module.metadata["image"]).read_bytes()
            require(raw == file_raw and pin(raw)["sha256"] == module.metadata["image_sha256"],
                    "actual sealed RX bytes differ from the original admitted image")
            mapped[name] = pin(raw)
    from hia_native_directory_service_build import verify_bundle as directory_reader
    from hia_native_workdir_service_build import verify_bundle as workdir_reader
    directory_reader(output / report["modules"]["directory_service"]["manifest"], compiler, output / "build", source_root=source)
    workdir_reader(output / report["modules"]["workdir_service"]["manifest"], compiler, output / "build", source_root=source)
    require(image_inventory(output, helper) == (images, modules), "native images changed during independent readers")
    require(q.sources() == before and derivation.identity(q) == report["derived_qualifier_source"],
            "complete current source changed after actual native builds")
    report.update(status="COMPLETED", source_ordered_collection=[row["key"] for row in rows],
        collection=rows, native_build_elapsed_ns=built-began, prebuild_elapsed_ns=began-arm_started,
        full_arm_elapsed_ns=time.monotonic_ns()-arm_started,
        images=images, module_manifests=modules, actual_sealed_rx_readback=mapped)
    put(output / "ab-arm.json", report)
    print(json.dumps({key: report[key] for key in ("mode", "status", "native_build_elapsed_ns", "full_arm_elapsed_ns")}, sort_keys=True))


def observe(args):
    observer_started = time.monotonic()
    output = args.output
    require(not output.exists(), "fresh independent native AB output required")
    output.mkdir(mode=0o700)
    evidence = output / "evidence"
    evidence.mkdir(mode=0o700)
    owner_module = load(args.source / ".github/scripts/hia_native_prepare.py", "_build_ab_owner")
    helper = load(args.source / "scripts/hia_native_build_lanes.py", "_build_ab_helper")
    transport = load(args.candidate / ".github/scripts/hia_native_prepare_transport.py", "_build_ab_source_transport")
    source_before = transport.tree_inventory(args.source)
    original_images, _ = image_inventory(args.retained_build, helper)
    source_text = Path(__file__).read_bytes()
    frozen_machine = machine()
    started = time.monotonic()
    owner = owner_module.Owner()
    result = {"schema": "hepta.runtime.native-build-fixed-lanes-ab.v1", "status": "STARTED",
        "candidate_source": CANDIDATE, "retained_source": OLD_SOURCE,
        "retained_run": OLD_RUN, "retained_build_seal": OLD_SEAL, "retained_source_seal": SOURCE_SEAL,
        "same_machine": frozen_machine, "driver": pin(source_text), "arms": {},
        "shared_arm_limit_seconds": 600, "original_job_limit_minutes": 15,
        "input_admission_seconds": started-observer_started,
        "diagnostic_only": True, "fresh_cold_executed": False, "full_native_gate_pass": False,
        "original_cancelled_job_replayed": False, "historical_pass_relabelled": False}
    error = None
    try:
        for mode in ("serial", "parallel"):
            arm_output = output / mode
            command = [sys.executable, "-I", "-B", str(Path(__file__).absolute()), "--mode", mode,
                "--source", str(args.source), "--compiler", str(args.compiler),
                "--retained-build", str(args.retained_build), "--output", str(arm_output),
                "--candidate", str(args.candidate)]
            child = owner.launch(mode, command, evidence, cwd=args.source)
            while child.returncode is None:
                owner.tick()
                require(not owner.interrupted, "native AB observer interrupted")
                require(time.monotonic()-started <= 600, "shared native AB arm budget expired")
                time.sleep(0.02)
            require(child.returncode == 0, "native AB arm failed: " + mode)
            owner.tick()
            require(owner.observed_echild, "native AB arm left an owned descendant")
            raw = (arm_output / "ab-arm.json").read_bytes()
            value = json.loads(raw)
            require(value["status"] == "COMPLETED" and value["mode"] == mode and value["machine"] == frozen_machine
                    and value["driver"] == pin(source_text), "native AB arm lost same-machine or exact-driver binding")
            images, modules = image_inventory(arm_output, helper)
            require(images == value["images"] == original_images and modules == value["module_manifests"],
                    "fresh native images or ELF bytes/modes differ from the retained original complete build")
            result["arms"][mode] = {"report": str(arm_output / "ab-arm.json"), **pin(raw),
                "native_build_elapsed_ns": value["native_build_elapsed_ns"], "full_arm_elapsed_ns": value["full_arm_elapsed_ns"],
                "source_ordered_collection": value["source_ordered_collection"],
                "derived_qualifier_source": value["derived_qualifier_source"],
                "images": len(images), "modules_actually_mapped_and_read": len(value["actual_sealed_rx_readback"])}
        require(result["arms"]["serial"]["source_ordered_collection"] == result["arms"]["parallel"]["source_ordered_collection"]
                and result["arms"]["serial"]["derived_qualifier_source"] == result["arms"]["parallel"]["derived_qualifier_source"],
                "native AB arms changed original recipe order or execution source")
        require(transport.tree_inventory(args.source) == source_before and machine() == frozen_machine
                and Path(__file__).read_bytes() == source_text,
                "complete AB source, machine or exact driver changed at terminal readback")
        result.update(status="COMPLETE_COMPARISON", image_domain=original_images,
                      source_inventory_sha256=pin(json.dumps(source_before,sort_keys=True).encode())["sha256"])
    except BaseException as caught:
        error = caught
        result.update(status="FAIL", error=type(caught).__name__ + ": " + str(caught))
    finally:
        try:
            cleanup = owner.cleanup()
            result.update(cleanup=cleanup, events=owner.events, elapsed_seconds=time.monotonic()-started,
                          total_observer_seconds=time.monotonic()-observer_started)
            if not cleanup["complete"]:
                result["status"] = "FAIL"
            put(evidence / "ab-observer.json", result)
        finally:
            owner.close()
    require(error is None and result["status"] == "COMPLETE_COMPARISON", "native AB did not complete: " + str(error))
    print(json.dumps({key: value for key,value in result.items() if key not in ("events","image_domain")}, sort_keys=True))


def main():
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "native AB observer requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("observe", "serial", "parallel"), default="observe")
    for name in ("source", "compiler", "retained-build", "output", "candidate"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("source", "compiler", "retained_build", "candidate"):
        path = getattr(args, name).absolute()
        require(path.resolve(strict=True) == path, "AB input path is not canonical")
        setattr(args, name, path)
    args.output = args.output.absolute()
    require(args.output.parent.resolve(strict=True) == args.output.parent, "AB output parent is not canonical")
    arm(args) if args.mode in ("serial", "parallel") else observe(args)


if __name__ == "__main__":
    main()
