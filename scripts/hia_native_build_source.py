"""Derive one explicit current scheduling qualifier from retained physical source.

The two admitted physical qualifiers remain unchanged for their original readers.
The complete derived source has separate fixed identities, reversible edits and
execution receipts. No historical input or retained PASS qualifies these bytes.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types


SELF = "scripts/hia_native_build_source.py"
QUALIFIER = "scripts/qualify_hia_runtime_native.py"
HELPER = "scripts/hia_native_build_lanes.py"
OWNER = ".github/scripts/hia_native_prepare.py"
SOURCE_PROFILES = {'current_repository': {'input': {'bytes': 250887,
                                  'sha256': 'dec35bfe235c355cd4e6888f5e14c63a5219eccda964d943404345869bf1ec9c',
                                  'git_blob': '33650a39d63c2ee68124be08f4680d9e7f011041'},
                        'executed': {'bytes': 251239,
                                     'sha256': '6a7bc7cc93537af4fd7b955730398d6e5d290bdbb2a04622797aea653ec3f326',
                                     'git_blob': 'a103e302cdd6b9b634849eb4c5e4d1bcdc3b81f0'}},
 'historical_public58': {'input': {'bytes': 250617,
                                   'sha256': '12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f',
                                   'git_blob': '5a5a1ec9e479a125c55df99abfb7e08cc267cf4d'},
                         'executed': {'bytes': 250969,
                                      'sha256': '51f096b37299edc4a81201f39953837ab6075e02b9633fcb1cd906e33d37c133',
                                      'git_blob': '44f89ec94c3a75b5adbf8dbc235f995e7cd1c071'}}}
HELPER_PIN = {'bytes': 21592, 'sha256': '6386184f37a642818ad0def5efe03c53ab9f00c5963b31ddac2d5045d262dc9c', 'git_blob': 'a73a5520d67f5e7b49ba8101d326c0b5813d3118'}
OWNER_PIN = {'bytes': 74280, 'sha256': 'a6365543ad9f5438b6994a1c001f54f8dea2aeec8fdc92d04df549b93f475ec8', 'git_blob': '35f5d9f815967e82068a080f4dabc14c31f61153'}
EDITS = (('import hia_native_write_chain_pipeline as write_chain_pipeline\n',
  'import hia_native_write_chain_pipeline as write_chain_pipeline\n'
  'import hia_native_build_lanes as build_lanes\n'),
 ('    paths.update(ROOT / name for name in ORIGINAL_RUNTIME_BLOBS)\n',
  '    paths.update(ROOT / name for name in ORIGINAL_RUNTIME_BLOBS)\n'
  '    paths.update(ROOT / name for name in build_lanes.BIND_FILES)\n'),
 ('def prepare_native(output: Path, hepta: Path, report: dict) -> NativeBuild:\n',
  'def prepare_native(output: Path, hepta: Path, report: dict, *, parallel_builds=None) -> '
  'NativeBuild:\n'),
 ('    for item in MODULES:\n        if item.get("builder") == "result_storage":\n',
  '    if parallel_builds is not None:\n'
  '        parallel_builds.start(report, MODULES)\n'
  '    for item in MODULES:\n'
  '        if parallel_builds is not None and parallel_builds.contains(item):\n'
  '            built = parallel_builds.collect(item["key"])\n'
  '        elif item.get("builder") == "result_storage":\n'))
_LOADED = {}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read(root, name):
    root = Path(root).absolute()
    parts = name.split("/")
    require(name and all(part not in ("", ".", "..") for part in parts)
            and "\\" not in name and "\0" not in name, "ordinary derived-source path required")
    require(root.resolve(strict=True) == root, "derived-source root was redirected")
    opened = []
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(root, flags | os.O_DIRECTORY)
        path = root
        opened.append((descriptor, path, _stamp(os.fstat(descriptor))))
        for part in parts[:-1]:
            descriptor = os.open(part, flags | os.O_DIRECTORY, dir_fd=descriptor)
            path /= part
            opened.append((descriptor, path, _stamp(os.fstat(descriptor))))
        descriptor = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "derived source must be a regular file")
            raw = stream.read()
            require(len(raw) == before.st_size
                    and _stamp(os.fstat(stream.fileno())) == _stamp(before)
                    and _stamp((root / name).lstat()) == _stamp(before),
                    "derived source changed during complete read")
        require((root / name).resolve(strict=True) == root / name,
                "derived-source path was redirected")
        for descriptor, directory, original in opened:
            require(_stamp(os.fstat(descriptor)) == original and _stamp(directory.lstat()) == original,
                    "derived-source directory changed during complete read")
    finally:
        for descriptor, _, _ in reversed(opened):
            os.close(descriptor)
    custody = (_stamp(before), tuple((str(path), stamp) for _, path, stamp in opened))
    return raw, {**pin(raw), "mode": stat.S_IMODE(before.st_mode)}, custody


def relation():
    return {"schema": "hepta.runtime.native-build-qualifier-derivation.v1",
            "profiles": SOURCE_PROFILES, "helper": HELPER_PIN, "owner": OWNER_PIN,
            "edits": [{"historical": before, "current": after, "count": 1}
                      for before, after in EDITS],
            "physical_qualifiers_changed": False, "historical_pass_relabelled": False,
            "current_qualifier_qualified": False, "current_workflow_qualified": False}


def derive(source):
    source = Path(source).absolute()
    files = {name: _read(source, name) for name in (QUALIFIER, HELPER, OWNER, SELF)}
    require(pin(files[HELPER][0]) == HELPER_PIN and pin(files[OWNER][0]) == OWNER_PIN,
            "complete derived-qualifier execution helper or owner changed")
    matching = [name for name, row in SOURCE_PROFILES.items() if pin(files[QUALIFIER][0]) == row["input"]]
    require(len(matching) == 1, "physical qualifier differs from both complete admitted inputs")
    profile = matching[0]
    raw = files[QUALIFIER][0]
    generated = raw
    for before, after in EDITS:
        require(before and generated.count(before.encode()) == 1,
                "complete derived-qualifier forward occurrence differs")
        generated = generated.replace(before.encode(), after.encode())
    require(pin(generated) == SOURCE_PROFILES[profile]["executed"],
            "complete derived-qualifier execution bytes differ")
    replay = generated
    for before, after in reversed(EDITS):
        require(after and replay.count(after.encode()) == 1,
                "complete derived-qualifier inverse occurrence differs")
        replay = replay.replace(after.encode(), before.encode())
    require(replay == raw and pin(replay) == SOURCE_PROFILES[profile]["input"],
            "complete retained qualifier did not survive inverse reconstruction")
    require({name: _read(source, name) for name in files} == files,
            "derived-qualifier physical inputs changed at terminal readback")
    mapping = (json.dumps(relation(), sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    descriptor = {"schema": "hepta.runtime.native-build-qualifier-source.v1",
        "profile": profile, "source": str(source), "input": files[QUALIFIER][1],
        "executed": pin(generated), "loader": files[SELF][1], "helper": files[HELPER][1],
        "owner": files[OWNER][1], "complete_relation": pin(mapping),
        "physical_qualifiers_changed": False, "historical_pass_relabelled": False,
        "current_qualifier_qualified": False, "current_workflow_qualified": False}
    return generated, files, descriptor


def load_qualifier(source):
    source = Path(source).absolute()
    generated, files, descriptor = derive(source)
    helper = types.ModuleType("hia_native_build_lanes")
    helper.__file__ = str(source / HELPER)
    exec(compile(files[HELPER][0], helper.__file__, "exec"), helper.__dict__)
    existing = sys.modules.get(helper.__name__)
    require(existing is None or getattr(existing, "__file__", None) == helper.__file__,
            "derived-qualifier helper module belongs to another source root")
    sys.modules[helper.__name__] = helper
    module = types.ModuleType("hia_current_native_derived_qualifier")
    module.__file__ = str(source / QUALIFIER)
    exec(compile(generated, str(source / SELF) + "::<complete-derived-qualifier>", "exec"), module.__dict__)
    _LOADED[id(module)] = (module, source, generated, files, descriptor)
    require(identity(module) == descriptor, "derived qualifier changed while loading")
    return module


def identity(module):
    require(id(module) in _LOADED and _LOADED[id(module)][0] is module,
            "qualifier was not loaded through the complete current source relation")
    _, source, executed, original, expected = _LOADED[id(module)]
    generated, actual, descriptor = derive(source)
    require(actual == original and generated == executed and descriptor == expected,
            "derived qualifier changed after its actual execution source was captured")
    return json.loads(json.dumps(descriptor))


def verify_owner(output, hepta, module, report):
    """Recompute current execution/worker custody after ordinary artifact admission.

    Inodes in producer records describe that invocation only. Transported files
    must match every complete byte identity and permission mode; each read still
    proves stable physical identity locally, without borrowing old inode numbers.
    """
    output, hepta = Path(output).absolute(), Path(hepta).absolute()
    helper = module.build_lanes
    descriptor = identity(module)
    require(report.get("derived_qualifier_source") == descriptor,
            "prepared report names another derived execution source")
    captured = {}
    def capture(name):
        value = _read(output, name)
        require(name not in captured or captured[name] == value,
                "native lane owner input changed between captures")
        captured[name] = value
        return value[0], value[1]
    def portable(value):
        return {key: value[key] for key in ("bytes", "sha256", "git_blob", "mode")}
    folder = helper.FOLDER
    raw, owner_pin = capture(folder + "/owner.json")
    owner = json.loads(raw)
    selected = [item for item in module.MODULES if item["key"] in helper.TASKS]
    order = [item["key"] for item in selected]
    require(len(order) == 9 and set(order) == helper.TASKS
            and all(item.get("builder") == item["key"] for item in selected),
            "current lane reader lost an original native recipe")
    declared = report.get("native_build_lanes", {})
    require(declared.get("owner") == folder + "/owner.json"
            and portable(declared["identity"]) == owner_pin
            and declared.get("source_ordered_collection") == order
            and declared.get("maximum_additional_workers") == 2
            and declared.get("whole_runtime_replaced") is False,
            "current native lane owner is not bound to the prepared report")
    cleanup = owner.get("cleanup", {})
    require(owner.get("schema") == helper.SCHEMA and owner.get("status") == "COMPLETE"
            and owner.get("derived_qualifier_source") == descriptor
            and owner.get("source_ordered_collection") == order
            and owner.get("normal_echild_before_cleanup") is True and owner.get("error") is None
            and owner.get("historical_pass_relabelled") is False
            and owner.get("current_workflow_qualified") is False
            and cleanup.get("complete") is True and cleanup.get("observed_echild") is True
            and cleanup.get("cleanup_seconds") == 3 and cleanup.get("remaining_children") == []
            and cleanup.get("errors") == [] and type(cleanup.get("elapsed_seconds")) in (int, float)
            and 0 <= cleanup["elapsed_seconds"] < 3,
            "current native lanes lack complete normal ownership and original cleanup")
    raw, plan_pin = capture(folder + "/plan.json")
    plan = json.loads(raw)
    require(portable(owner["plan"]) == plan_pin and plan.get("schema") == helper.SCHEMA
            and plan.get("source") == str(module.ROOT) and plan.get("hepta") == str(hepta)
            and plan.get("output") == str(output) and plan.get("lanes") == [list(row) for row in helper.LANES]
            and plan.get("derived_qualifier_source") == descriptor
            and plan.get("compiler_image_sha256") == report.get("compiler_image_sha256"),
            "current native lane plan changed its execution source or compiler")
    for record in (plan, owner):
        require(record.get("maximum_additional_workers") == 2 and record.get("original_job_minutes") == 15
                and record.get("cold_seconds") == 180 and record.get("cold_cleanup_seconds") == 3,
                "current native lane count or original budget changed")
    source_files = helper._bindings(module.ROOT)
    bootstrap_files = helper._bootstrap(output)
    require({name: portable(row) for name, row in plan["source_files"].items()}
            == {name: portable(row) for name, row in source_files.items()}
            and {name: portable(row) for name, row in plan["bootstrap_files"].items()}
            == {name: portable(row) for name, row in bootstrap_files.items()},
            "current native lane inputs differ from complete source or bootstrap bytes and modes")
    cold = helper._owner_module(module.ROOT).cold_owner_ready(output)
    require(cold is not None and plan["cold_barrier"]["report"] == cold["report"]
            and plan["cold_barrier"]["owner"] == cold["owner"],
            "current native lanes lost the original full cold ownership barrier")
    events = owner.get("events", [])
    started = [row for row in events if row.get("kind") == "started"]
    require(len(started) == 2 and {row.get("name") for row in started} == {"lane-0", "lane-1"}
            and len({row.get("pid") for row in started}) == 2
            and not any(row.get("kind") in ("interrupted", "cleanup_signal") for row in events)
            and set(owner.get("results", {})) == {"0", "1"},
            "current native lanes lack their two actual normal worker identities")
    for lane, tasks in enumerate(helper.LANES):
        launch = next(row for row in started if row["name"] == "lane-" + str(lane))
        expected = [sys.executable, "-I", "-B", str(module.ROOT / helper.SELF), "--worker",
                    "--plan", str(output / folder / "plan.json"), "--plan-sha256", plan_pin["sha256"],
                    "--lane", str(lane)]
        reaped = [row for row in events if row.get("kind") == "reaped" and row.get("pid") == launch["pid"]]
        require(launch.get("command") == expected and type(launch.get("pid")) is int and launch["pid"] > 0
                and len(reaped) == 1 and reaped[0].get("returncode") == 0,
                "current native lane launch or terminal differs from its original process")
        result_name = "lane-" + str(lane) + ".result.json"
        raw, result_pin = capture(folder + "/" + result_name)
        result = json.loads(raw)
        recorded = owner["results"][str(lane)]
        require(recorded["file"] == result_name and portable(recorded["identity"]) == result_pin
                and result.get("schema") == helper.SCHEMA and result.get("lane") == lane
                and result.get("pid") == launch["pid"] and result.get("plan_sha256") == plan_pin["sha256"]
                and [row["key"] for row in result["records"]] == list(tasks)
                and result.get("source_files") == plan["source_files"]
                and result.get("bootstrap_files") == plan["bootstrap_files"],
                "current native result differs from its exact worker and complete plan")
        # Popen may schedule the child before the parent records its started
        # event. Only the worker's own sequence and the later reap bound apply.
        previous = 0
        for row in result["records"]:
            require(helper._allowed_manifest(row["key"], row["manifest"])
                    and type(row["started_ns"]) is int and type(row["finished_ns"]) is int
                    and reaped[0]["at_ns"] >= row["finished_ns"] >= row["started_ns"] >= previous,
                    "current native lane manifest domain or execution order differs")
            previous = row["finished_ns"]
            _, manifest_pin = capture(row["manifest"])
            item = report["modules"][row["key"]]
            require(portable(row["identity"]) == manifest_pin and item["manifest"] == row["manifest"]
                    and item["sha256"] == manifest_pin["sha256"] and item["builder"] == row["key"],
                    "prepared module is not the original complete lane output")
        for stream in ("stdout", "stderr"):
            capture(folder + "/lane-" + str(lane) + "." + stream)
    require({name: _read(output, name) for name in captured} == captured
            and helper._bindings(module.ROOT) == source_files and helper._bootstrap(output) == bootstrap_files
            and identity(module) == descriptor,
            "current native lane custody changed at terminal readback")
    return {"schema": "hepta.runtime.native-build-lanes-readback.v1", "owner": owner_pin,
            "derived_qualifier_source": descriptor, "source_ordered_collection": order,
            "original_processes": [row["pid"] for row in started], "historical_pass_relabelled": False}
