"""Current two-lane scheduling for two complete, frozen native partitions.

The historical producer/reader bytes, test commands, 180 second process limits,
source-ordered report and final artifact admission remain unchanged. This
launcher has separate source, scheduling and OS ownership receipts. A successful
historical shard alone does not qualify this current orchestration.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
import stat
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
_preparation_path = Path(__file__).absolute().with_name("hia_native_prepare.py")
PREPARATION_SOURCE_PINS = {
    "current-coordinator": {'bytes': 85364, 'sha256': '6344e939ff3ba41a908983fc2e318ce928b1e7b89de4c108b925fef222236423', 'git_blob': '6f31e598a68c709a0b9c97f9e23cc62c017984ac'},
    "retained-historical-owner": {"bytes": 57999,
        "sha256": "386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f",
        "git_blob": "715ad252483b51612305d061a29d38859f2538f1"},
}
_preparation_info = _preparation_path.lstat()
if (not stat.S_ISREG(_preparation_info.st_mode)
        or _preparation_info.st_nlink != 1 or _preparation_info.st_uid != os.geteuid()
        or stat.S_IMODE(_preparation_info.st_mode) != 0o644
        or _preparation_path.resolve(strict=True) != _preparation_path):
    raise ValueError("partition preparation must be an owned single-link ordinary source")
_preparation_raw = _preparation_path.read_bytes()
_preparation_pin = {"bytes": len(_preparation_raw),
    "sha256": hashlib.sha256(_preparation_raw).hexdigest(),
    "git_blob": hashlib.sha1(b"blob " + str(len(_preparation_raw)).encode("ascii")
                             + b"\0" + _preparation_raw).hexdigest()}
_preparation_profiles = [name for name, expected in PREPARATION_SOURCE_PINS.items()
                         if expected == _preparation_pin]
if len(_preparation_profiles) != 1:
    raise ValueError("partition requires a complete fixed preparation source profile")
PREPARATION_SOURCE_PROFILE = _preparation_profiles[0]
_preparation_after = _preparation_path.lstat()
_preparation_fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                       "st_size", "st_mtime_ns", "st_ctime_ns")
if (any(getattr(_preparation_info, field) != getattr(_preparation_after, field)
        for field in _preparation_fields)
        or _preparation_path.read_bytes() != _preparation_raw):
    raise ValueError("partition preparation changed during complete source readback")
preparation = type(sys)("_partition_actual_preparation")
preparation.__file__ = str(_preparation_path)
exec(compile(_preparation_raw, str(_preparation_path), "exec"), preparation.__dict__)

GROUPS = ("view", "system")
HISTORICAL_PINS = {
    "scripts/hia_native_pipeline.py": "2b1ad75b1c7e3f60d4cca8a0c80e77e2cf3e8e21806800af2e1abbbdb9dc7665",
    "scripts/qualify_hia_runtime_native.py": "12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f",
}
EARLY = {
    "view": ("test_runtime_mcp.py", "test_filesystem_public.py"),
    "system": ("test_local_create_segments.py", "test_local_create_async_held.py"),
}
VIEW_TESTS = (
    "test_view_call_read.py", "test_view_call_params.py", "test_text_editor_params.py",
    "test_text_editor_params_evidence.py", "test_view_call_sync.py", "test_view_call_wide.py",
    "test_view_call_resources.py", "test_view_call_evidence.py", "test_view_search.py",
    "test_view_search_native_evidence.py", "test_view_regex_search.py",
    "test_view_regex_search_native_evidence.py", "test_runtime_mcp.py", "test_runtime_mcp_evidence.py",
    "test_view_search_public.py", "test_view_regex_search_public.py",
    "test_view_regex_search_public_evidence.py", "test_runtime_mcp_raw_value.py",
    "test_runtime_mcp_raw_value_evidence.py", "test_filesystem_public.py",
)
SYSTEM_TESTS = (
    "test_filesystem_parity_state.py", "test_filesystem_parity_build.py", "test_filesystem_parity_kernel.py",
    "test_binary_codec.py", "test_operation_kdf.py", "test_operation_aead.py", "test_operation_nonce.py",
    "test_operation_record.py", "test_entropy_backend.py", "test_entropy_packer.py", "test_entropy_kernel_backend.py",
    "test_entropy_transport.py", "test_operation_scope.py", "test_scope_os.py", "test_scope_os_packer.py",
    "test_scope_os_evidence.py", "test_caller_authority.py", "test_authority_loader_kernel.py",
    "test_authority_transport.py", "test_authority_packer.py", "test_authority_evidence.py", "test_policy.py",
    "test_stat_version.py", "test_native_io.py", "test_native_full_io.py", "test_multi_read_controller.py",
    "test_file_info_controller.py", "test_local_service.py", "test_multi_service.py", "test_info_service.py",
    "test_file_info_io_state.py", "test_file_info_deadline_state.py", "test_file_info_io_faults.py",
    "test_file_info_guard.py", "test_native_deadline_probe.py", "test_finite_binary64.py", "test_bellman_core.py",
    "test_bellman_signed_zero.py", "test_bellman_commitment.py", "test_local_create.py", "test_local_create_build.py",
    "test_local_create_evidence.py", "test_local_create_segments.py", "test_local_create_segments_evidence.py",
    "test_local_create_async_held.py", "test_local_create_async_held_evidence.py", "test_local_create_spec_build.py",
    "test_local_create_spec_state.py", "test_local_create_spec_semantics.py", "test_local_create_spec_held.py",
    "test_local_create_spec_evidence.py", "test_directory_service.py", "directory_service_faults.py",
    "test_directory_service_transport.py", "test_directory_service_build.py", "test_directory_service_regex.py",
)


def pin(path):
    raw = Path(path).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def identity(source):
    source = Path(source).absolute()
    preparation.require(source.resolve(strict=True) == source, "ordinary historical source required")
    fixed = {name: pin(source / name) for name in HISTORICAL_PINS}
    if not all(fixed[name]["sha256"] == value for name, value in HISTORICAL_PINS.items()):
        if fixed["scripts/hia_native_pipeline.py"]["sha256"] == BUILD_PIPELINE_SHA256:
            return _build_source_identity(source)
        return _current_source_identity(source)
    return {"current": {name: pin(Path(__file__).parent / name) for name in
                        ("hia_native_partition.py", "hia_native_prepare.py")},
            "historical": fixed, "qualification_source": str(source)}


PIPELINE_RELATION = "hia_native_partition_pipeline_compat_source.json"
PIPELINE_RELATION_PIN = {"bytes": 20297,
    "sha256": "59eb326702da634f95630c78acd71eed50d6c464c31529c1b857dd8ca56080e6",
    "git_blob": "2a40d40990e89f14117433d7dde8f332f927be45"}

BUILD_RELATION = "hia_native_partition_build_source.json"
BUILD_RELATION_PIN = {"bytes": 64438,
    "sha256": "b422b4539964f6927ee821b8ec5e2571b16ff5d6d01baddc1fa46078442a71d1",
    "git_blob": "a2521cc4073db27dca441e225cd02ee1e3127d5d"}
BUILD_PIPELINE_SHA256 = "e59fe9480b8dec64b1499223e04c3067efe80afcd083e84d5f9b0047b24ecef1"
BUILD_EXECUTION_FILES = ("scripts/hia_native_build_source.py", "scripts/hia_native_build_lanes.py",
                         ".github/scripts/hia_native_prepare.py", "scripts/hia_native_original_current.py",
                         "scripts/hia_native_rust_pipeline.py", "scripts/compare_hia_runtime_rust.py",
                         ".github/scripts/hia_runtime_main_source_relation.json")


def _source_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _source_content(root, name):
    """Read actual bytes and physical mode, without changing transport custody."""
    root = Path(root).absolute()
    relative = Path(name)
    preparation.require(not relative.is_absolute() and relative.parts
                        and ".." not in relative.parts, "ordinary partition source path required")
    preparation.require(root.resolve(strict=True) == root and root.is_dir(),
                        "ordinary partition source root required")
    opened = []
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(root, flags | os.O_DIRECTORY)
        path = root
        opened.append((descriptor, path, _source_stamp(os.fstat(descriptor))))
        for component in relative.parts[:-1]:
            descriptor = os.open(component, flags | os.O_DIRECTORY, dir_fd=descriptor)
            path = path / component
            opened.append((descriptor, path, _source_stamp(os.fstat(descriptor))))
        path = root / relative
        descriptor = os.open(relative.parts[-1], flags | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            preparation.require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) <= 0o777,
                                "ordinary partition source file required: " + name)
            raw = stream.read()
            preparation.require(_source_stamp(os.fstat(stream.fileno())) == _source_stamp(before)
                and _source_stamp(path.lstat()) == _source_stamp(before) and len(raw) == before.st_size,
                "partition source changed during complete read: " + name)
        preparation.require(path.resolve(strict=True) == path,
                            "partition source path redirected during read: " + name)
        for descriptor, directory, before_directory in opened:
            preparation.require(_source_stamp(os.fstat(descriptor)) == before_directory
                and _source_stamp(directory.lstat()) == before_directory,
                "partition source directory changed during read: " + name)
        return raw, {**preparation.pin(raw), "mode": stat.S_IMODE(before.st_mode)}, _source_stamp(before)
    except OSError as error:
        raise ValueError("partition source is missing or crosses a symbolic link: " + name) from error
    finally:
        for descriptor, _, _ in reversed(opened):
            os.close(descriptor)


def _current_source_identity(source):
    """Admit exactly the reviewed current pipeline; never relabel an old PASS."""
    coordinator = Path(__file__).absolute().parent
    names = ("hia_native_partition.py", "hia_native_prepare.py", PIPELINE_RELATION)
    current = {name: _source_content(coordinator, name) for name in names}
    relation_raw = current[PIPELINE_RELATION][0]
    preparation.require(preparation.pin(relation_raw) == PIPELINE_RELATION_PIN,
                        "complete partition pipeline source relation changed")
    relation = json.loads(relation_raw)
    preparation.require(relation["schema"] == "hepta.runtime.native-partition-pipeline-source-relation.v1"
        and relation["historical_pipeline_source_commit"] == "f737e28f5dafa862b5993f246074e224c87b61d1"
        and relation["current_pipeline_source_commit"] == "cf5a1bfa5b047d6aa5373b97f8065ff45ddc8a80"
        and relation["source_identity_only"] is True
        and all(relation[name] is False for name in ("current_pipeline_qualified", "current_workflow_qualified",
                                                    "historical_pass_relabelled", "whole_runtime_replaced"))
        and set(relation["files"]) == set(HISTORICAL_PINS)
        and all(row["historical_input"]["sha256"] == HISTORICAL_PINS[name]
                for name, row in relation["files"].items()),
        "partition pipeline source relation scope differs")
    actual = {name: _source_content(source, name) for name in HISTORICAL_PINS}
    preparation.require(all(preparation.pin(actual[name][0]) == row["current"]
                            for name, row in relation["files"].items()),
                        "historical pipeline or qualification source differs from both complete tuples")
    historical = {}
    for name, row in relation["files"].items():
        previous = actual[name][0]
        for edit in reversed(row["edits"]):
            before, after = edit["historical"].encode(), edit["current"].encode()
            preparation.require(after and type(edit["count"]) is int and edit["count"] > 0
                                and previous.count(after) == edit["count"],
                                "complete partition pipeline inverse differs: " + name)
            previous = previous.replace(after, before)
        preparation.require(preparation.pin(previous) == row["historical_input"],
                            "complete historical partition pipeline input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            preparation.require(before and replay.count(before) == edit["count"],
                                "complete partition pipeline forward relation differs: " + name)
            replay = replay.replace(before, after)
        preparation.require(replay == actual[name][0] and preparation.pin(replay) == row["current"],
                            "complete current partition pipeline replay differs: " + name)
        historical[name] = {"bytes": len(previous), "sha256": hashlib.sha256(previous).hexdigest()}
    preparation.require({name: _source_content(source, name) for name in HISTORICAL_PINS} == actual,
                        "partition execution source changed at terminal readback")
    preparation.require({name: _source_content(coordinator, name) for name in names} == current,
                        "partition coordinator or source relation changed at terminal readback")
    return {"schema": "hepta.runtime.native-partition-source-identity.v2",
            "current": {name: value[1] for name, value in current.items()},
            "historical": historical, "executed": {name: value[1] for name, value in actual.items()},
            "qualification_source": str(source),
            "source_profile": {"name": "current-file-custody-cf5a1bf",
                "pipeline_source_commit": relation["current_pipeline_source_commit"],
                "source_identity_only": True, "current_pipeline_qualified": False,
                "current_workflow_qualified": False, "historical_pass_relabelled": False}}


def _build_relation(raw):
    preparation.require(preparation.pin(raw) == BUILD_RELATION_PIN,
                        "complete current build source relation changed")
    value = json.loads(raw)
    preparation.require(value["schema"] == "hepta.runtime.native-partition-build-source-relation.v2"
        and value["historical_pipeline_source_commit"] == "f737e28f5dafa862b5993f246074e224c87b61d1"
        and value["previous_pipeline_source_commit"] == "cf5a1bfa5b047d6aa5373b97f8065ff45ddc8a80"
        and value["current_pipeline_source_commit"] == "07fd25b654df0534d3a132de80f54bf7a49dd47a"
        and value["source_identity_only"] is True and value["derived_qualifier_profile"] == "historical_public58"
        and value["main_composition_input_profile"] == "main-proof-selection-b304384-historical-inputs-v1"
        and value["main_composition_input_relation"] == {"path": preparation.MAIN_PRODUCT_MAP,
            **{key: preparation.MAIN_PRODUCT_MAP_PIN[key] for key in ("bytes", "sha256", "git_blob")}}
        and value["previous_execution_source_commit"] == "b304384adc70cfd61b542732d1d5f886f573deef"
        and set(value["execution_source_relations"]) == {
            ".github/scripts/hia_native_prepare.py", "scripts/hia_native_build_source.py",
            "scripts/hia_native_original_current.py"}
        and all(row["current"] == value["execution_files"][name]
                for name, row in value["execution_source_relations"].items())
        and value["original_reader_bodies_modified"] is False
        and value["current_original_reader_entry"] == "scripts/hia_native_original_current.py"
        and value["current_original_reader_profile"] == "explicit-derived-qualifier-import-before-original-readers-v1"
        and all(value[name] is False for name in ("current_pipeline_qualified", "current_workflow_qualified",
                                                 "historical_pass_relabelled", "whole_runtime_replaced"))
        and set(value["files"]) == set(HISTORICAL_PINS)
        and set(value["execution_files"]) == set(BUILD_EXECUTION_FILES)
        and all(row["historical_input"]["sha256"] == HISTORICAL_PINS[name]
                for name, row in value["files"].items()),
        "current build source relation scope differs")
    return value


def _build_inverse(raw, row, name):
    preparation.require(preparation.pin(raw) == row["current"],
                        "current build execution input differs: " + name)
    previous = raw
    for edit in reversed(row["edits"]):
        before, after = edit["historical"].encode(), edit["current"].encode()
        preparation.require(before and after and type(edit["count"]) is int and edit["count"] > 0
                            and previous.count(after) == edit["count"],
                            "complete current build inverse differs: " + name)
        previous = previous.replace(after, before)
    preparation.require(preparation.pin(previous) == row["historical_input"],
                        "complete retained current build input differs: " + name)
    replay = previous
    for edit in row["edits"]:
        before, after = edit["historical"].encode(), edit["current"].encode()
        preparation.require(replay.count(before) == edit["count"],
                            "complete current build forward occurrence differs: " + name)
        replay = replay.replace(before, after)
    preparation.require(replay == raw and preparation.pin(replay) == row["current"],
                        "complete current build forward bytes differ: " + name)
    return previous


def _build_directories(root, names):
    """Capture every selected path's parent again from its original pathname."""
    parents = {Path(".")}
    for name in names:
        parents.update(Path(name).parents)
    values = {}
    for name in sorted(parents, key=str):
        path = root / name
        before = path.lstat()
        preparation.require(stat.S_ISDIR(before.st_mode) and path.resolve(strict=True) == path,
                            "current build source parent is not an ordinary directory")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            preparation.require(_source_stamp(os.fstat(descriptor)) == _source_stamp(before)
                and _source_stamp(path.lstat()) == _source_stamp(before),
                "current build source parent changed during capture")
        finally:
            os.close(descriptor)
        values[name.as_posix()] = _source_stamp(before)
    return values


def import_custody(source, coordinator):
    """Capture the current reachable source directories and refuse bytecode.

    The external complete source transport is the bootstrap authority. This
    fresh pathname walk covers both qualification and coordinator import roots;
    terminal calls repeat it, including names and every directory identity.
    """
    source, coordinator = Path(source).absolute(), Path(coordinator).absolute()
    preparation.require(coordinator.name == "scripts" and coordinator.parent.name == ".github",
            "current coordinator requires its ordinary import directory")
    projects = sorted({source, coordinator.parents[1]}, key=str)
    result = {}
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    def directory(path, descend):
        original = path.lstat()
        preparation.require(stat.S_ISDIR(original.st_mode) and path.resolve(strict=True) == path,
                "current import source directory is redirected")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            preparation.require(stamp(os.fstat(descriptor)) == stamp(original),
                    "current import directory changed while opening")
            names = sorted(os.listdir(descriptor))
            preparation.require(not any(name == "__pycache__" or name.endswith(".pyc") for name in names),
                    "current import source contains bytecode cache")
            if descend:
                for name in names:
                    info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                    preparation.require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                            "current import source contains redirected or special entry")
                    if stat.S_ISDIR(info.st_mode):
                        directory(path / name, True)
                        preparation.require(stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) == stamp(info),
                                "current import child directory changed during capture")
            preparation.require(sorted(os.listdir(descriptor)) == names
                and stamp(os.fstat(descriptor)) == stamp(original)
                and stamp(path.lstat()) == stamp(original),
                "current import directory changed during complete capture")
            result[str(path)] = {"physical": list(stamp(original)), "names": names}
        finally:
            os.close(descriptor)
    for project in projects:
        directory(project, False)
        directory(project / ".github", False)
        directory(project / "scripts", True)
        directory(project / ".github/scripts", True)
    return result


def _build_source_identity(source):
    """Bind actual derived execution in addition to the intact historical q."""
    coordinator = Path(__file__).absolute().parent
    names = ("hia_native_partition.py", "hia_native_prepare.py", BUILD_RELATION)
    coordinator_directories = _build_directories(coordinator, names)
    current = {name: _source_content(coordinator, name) for name in names}
    relation = _build_relation(current[BUILD_RELATION][0])
    imports = import_custody(source, coordinator)
    actual_names = (*HISTORICAL_PINS, *BUILD_EXECUTION_FILES)
    source_directories = _build_directories(source, actual_names)
    actual = {name: _source_content(source, name) for name in actual_names}
    historical = {name: _build_inverse(actual[name][0], row, name)
                  for name, row in relation["files"].items()}
    preparation.require(all(preparation.pin(actual[name][0]) == expected
                            for name, expected in relation["execution_files"].items()),
                        "complete current build execution helper differs")
    retained_execution = {name: _build_inverse(actual[name][0], row, name)
                          for name, row in relation["execution_source_relations"].items()}
    loader_name = "scripts/hia_native_build_source.py"
    loader = type(sys)("_current_native_build_source_identity")
    loader.__file__ = str(source / loader_name)
    exec(compile(actual[loader_name][0], loader.__file__, "exec"), loader.__dict__)
    generated, captured, derived = loader.derive(source)
    preparation.require(derived["profile"] == relation["derived_qualifier_profile"]
        and preparation.pin(generated) == relation["derived_qualifier_execution"]
        and derived["executed"] == relation["derived_qualifier_execution"]
        and derived["input"] == actual["scripts/qualify_hia_runtime_native.py"][1]
        and derived["loader"] == actual[loader_name][1]
        and derived["helper"] == actual["scripts/hia_native_build_lanes.py"][1]
        and derived["owner"] == actual[".github/scripts/hia_native_prepare.py"][1],
        "actual derived qualifier differs from the complete current execution profile")
    preparation.require(loader.derive(source) == (generated, captured, derived)
        and {name: _source_content(source, name) for name in actual_names} == actual
        and _build_directories(source, actual_names) == source_directories,
        "current build execution input changed at terminal readback")
    preparation.require({name: _source_content(coordinator, name) for name in names} == current
                        and _build_directories(coordinator, names) == coordinator_directories,
                        "current build coordinator or source relation changed at terminal readback")
    preparation.require(import_custody(source, coordinator) == imports,
                        "current build import directory changed at terminal readback")
    return {"schema": "hepta.runtime.native-partition-source-identity.v5",
            "current": {name: value[1] for name, value in current.items()},
            "historical": {name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                           for name, raw in historical.items()},
            "executed": {name: value[1] for name, value in actual.items()},
            "retained_execution_sources": {name: preparation.pin(raw)
                                           for name, raw in retained_execution.items()},
            "derived_qualifier_source": derived, "qualification_source": str(source),
            "execution_import_custody": imports,
            "source_profile": {"name": "current-fixed-build-lanes-07fd25b",
                "pipeline_source_commit": relation["current_pipeline_source_commit"],
                "current_original_reader_entry": relation["current_original_reader_entry"],
                "current_original_reader_profile": relation["current_original_reader_profile"],
                "current_import_policy": "no-bytecode-complete-directories-v1",
                "main_composition_input_profile": relation["main_composition_input_profile"],
                "original_reader_bodies_modified": False,
                "source_identity_only": True, "current_pipeline_qualified": False,
                "current_workflow_qualified": False, "historical_pass_relabelled": False}}


def retained_pipeline_for_controls(source):
    """Supply the same previous complete pipeline to its unchanged controls."""
    coordinator = Path(__file__).absolute().parent
    capture = _source_content(coordinator, BUILD_RELATION)
    relation = _build_relation(capture[0])
    name = "scripts/hia_native_pipeline.py"
    physical = _source_content(source, name)
    previous = _build_inverse(physical[0], relation["files"][name], name)
    old_map = _source_content(coordinator, PIPELINE_RELATION)
    preparation.require(preparation.pin(old_map[0]) == PIPELINE_RELATION_PIN,
                        "retained controls source relation changed")
    row = json.loads(old_map[0])["files"][name]
    for edit in row["edits"]:
        preparation.require(previous.count(edit["historical"].encode()) == edit["count"],
                            "retained controls forward occurrence differs")
        previous = previous.replace(edit["historical"].encode(), edit["current"].encode())
    preparation.require(preparation.pin(previous) == row["current"] == relation["previous_current_pipeline"],
                        "retained controls pipeline bytes differ")
    preparation.require(_source_content(source, name) == physical
        and _source_content(coordinator, BUILD_RELATION) == capture
        and _source_content(coordinator, PIPELINE_RELATION) == old_map,
        "retained controls source changed at terminal readback")
    return previous

def plan(group, tests):
    expected = VIEW_TESTS if group == "view" else SYSTEM_TESTS if group == "system" else None
    preparation.require(expected is not None and tuple(tests) == expected,
                        "complete partition declaration or source order changed")
    return {"group": group, "tests": list(expected), "early": list(EARLY[group]),
            "process_timeout_seconds": 180, "maximum_additional_lanes": 1,
            "old_system_parallel_prefix_preserved": group == "system",
            "source_ordered_collection": True}


def progress(event, name, **values):
    print("HIA_NATIVE_SCHEDULE " + json.dumps({"event": event, "name": name, **values},
          sort_keys=True, allow_nan=False), file=sys.stderr, flush=True)


class Checks:
    """Single private writer per early process; coordinator alone writes result."""

    def __init__(self, output, report, group, commands, env, record, save):
        self.output, self.report = Path(output), report
        self.commands, self.env, self.record, self.save = commands, dict(env), record, save
        self.folder = self.output / ("current-native-schedule-" + group)
        self.folder.mkdir(mode=0o700)
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="hia-native-owned-lane")
        self.pending, self.collected, self.registered, self.pins = {}, set(), set(), {}

    def execute(self, name, report, path):
        progress("started", name, timeout_seconds=180)
        try:
            return self.record(self.output, report, name=name, command=self.commands[name],
                timeout=180, env=self.env, report_path=path,
                record_identity=name in ("test_text_editor_params.py", "test_bellman_commitment.py"))
        finally:
            rows = [row for row in report["checks"] if row["name"] == name]
            progress("finished", name, **({key: rows[0][key] for key in
                ("exit_code", "timed_out", "elapsed_seconds")} if len(rows) == 1 else {"receipt_complete": False}))

    def register(self, name):
        preparation.require(name in self.commands and name not in self.registered,
                            "unknown or duplicate current native check: " + name)
        self.registered.add(name)

    def run(self, name):
        self.register(name)
        return self.execute(name, self.report, self.output / "result.json")

    def submit(self, name):
        self.register(name)
        private = {"phase": "native_components", "checks": []}
        path = self.folder / (name + ".execution.json")
        self.pending[name] = (self.pool.submit(self.execute, name, private, path), private, path)

    def collect(self, name):
        preparation.require(name in self.pending and name not in self.collected, "missing or duplicate collection")
        future, private, path = self.pending[name]
        error = None
        try:
            future.result()
        except BaseException as caught:
            error = caught
        raw = path.read_bytes()
        preparation.require(len(private["checks"]) == 1 and json.loads(raw) == private
            and not any(row["name"] == name for row in self.report["checks"]),
            "early native process receipt is incomplete or duplicated: " + name)
        row = private["checks"][0]
        preparation.require(row["name"] == name and row["phase"] == "native_components"
            and row["command"] == self.commands[name] and type(row["timeout_seconds"]) is int
            and row["timeout_seconds"] == 180, "early process command or budget changed")
        self.report["checks"].append(row)
        self.collected.add(name)
        self.pins[name] = pin(path)
        self.save(self.output / "result.json", self.report)
        if error is not None:
            raise error

    def close(self):
        errors = []
        try:
            for name in self.pending:
                if name not in self.collected:
                    try:
                        self.collect(name)
                    except BaseException as error:
                        errors.append(type(error).__name__ + ": " + str(error))
        finally:
            self.pool.shutdown(wait=True)
        preparation.require(not errors, "early native process failed during drain: " + "; ".join(errors))


def info_fixture_environment(pipeline, output, env):
    """Use the original ACL fixture override outside immutable current source.

    The unchanged test creates and removes its own 0700 TemporaryDirectory.
    Keep that real ACL operation on the source filesystem, inside this admitted
    invocation's mutable output, without relaxing source directory custody.
    Historical pipeline APIs retain their original environment contract.
    """
    if getattr(pipeline, "_CURRENT_BUILD_SOURCE", None) is None:
        return env
    source, output = Path(pipeline.q.ROOT).absolute(), Path(output).absolute()
    preparation.require(source.resolve(strict=True) == source and output.resolve(strict=True) == output
        and not output.is_relative_to(source) and not source.is_relative_to(output),
        "current ACL fixture requires independent canonical source and output directories")
    source_info, output_info = source.lstat(), output.lstat()
    preparation.require(stat.S_ISDIR(source_info.st_mode) and stat.S_ISDIR(output_info.st_mode)
        and output_info.st_uid == os.geteuid() and not stat.S_IMODE(output_info.st_mode) & 0o022
        and output_info.st_dev == source_info.st_dev,
        "current ACL fixture requires the owned output on the original source filesystem")
    selected = dict(env)
    selected["HIA_INFO_FIXTURE_ROOT"] = str(output)
    return selected


def scheduled_checks(pipeline, output, report, group, tests, env):
    q = pipeline.q
    selection = plan(group, tests)
    overrides = q.native_commands(output, report, tests)
    commands = {name: overrides.get(name, [sys.executable, "-I", "-B", str(q.ROOT / "tests/hia_native" / name)])
                for name in tests}
    remaining = tests
    if group == "system":
        env = info_fixture_environment(pipeline, output, env)
        boundary = tests.index("test_file_info_guard.py") + 1
        prefix, remaining = tests[:boundary], tests[boundary:]
        # Original function owns all three original independent OS workers and
        # their private receipts. It has fully drained before our lane starts.
        q.run_native_checks(output, report, prefix, env, timeout=180,
                            commands={name: overrides[name] for name in prefix if name in overrides})
    else:
        report["native_parallel_receipts"] = {}
    checks = Checks(output, report, group, commands, env, q.record_check, q.save_report)
    try:
        if group == "view":
            checks.submit("test_runtime_mcp.py")
        else:
            for name in EARLY[group]:
                checks.submit(name)
        for name in remaining:
            if name in checks.pending:
                checks.collect(name)
            else:
                checks.run(name)
            if group == "view" and name == "test_runtime_mcp_evidence.py":
                # The complete public MCP evidence reader finishes before any
                # public search additions or the separate filesystem corpus.
                checks.submit("test_filesystem_public.py")
    finally:
        checks.close()
    preparation.require([row["name"] for row in report["checks"][1:]] == list(tests)
        and checks.collected == set(EARLY[group]), "complete native process order or early domain differs")
    return {"schema": "hepta.runtime.native-partition-schedule.v1", "status": "COMPLETE",
            "plan": selection, "receipts": checks.pins, "historical_test_source_modified": False,
            "historical_pass_relabelled": False, "whole_runtime_replaced": False}


def load_pipeline(source):
    before = identity(source)
    sys.path.insert(0, str(source / "scripts"))
    path = source / "scripts/hia_native_pipeline.py"
    if before.get("schema") == "hepta.runtime.native-partition-source-identity.v5":
        captured = _source_content(source, "scripts/hia_native_pipeline.py")
        preparation.require(captured[1] == before["executed"]["scripts/hia_native_pipeline.py"],
                            "current pipeline source changed before execution")
        module = type(sys)("_frozen_native_pipeline")
        module.__file__ = str(path)
        exec(compile(captured[0], str(path), "exec"), module.__dict__)
        preparation.require(module.enable_current_native_builds() == before["derived_qualifier_source"],
                            "pipeline executed a different derived qualifier")
        preparation.require(_source_content(source, "scripts/hia_native_pipeline.py") == captured,
                            "current pipeline source changed after execution")
    else:
        spec = importlib.util.spec_from_file_location("_frozen_native_pipeline", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    preparation.require(module.q.ROOT == source, "historical pipeline loaded another source root")
    preparation.require(identity(source) == before, "partition source changed while loading pipeline")
    return module


def worker(args):
    source, output, hepta = args.source.absolute(), args.output.absolute(), args.hepta.absolute()
    before = identity(source)
    p = load_pipeline(source)
    q = p.q
    seal, prepared, _ = p.admit_prepared(output, hepta, args.prepared_sha256, args.invocation)
    tests = p.partition_tests()[args.group]
    plan(args.group, tests)
    report, started = copy.deepcopy(prepared), time.monotonic()
    report.update(status="RUNNING", phase="native_components", native_components_status="RUNNING",
        qualification_shard={"group": args.group, "invocation": args.invocation,
                             "prepared_sha256": args.prepared_sha256, "tests": list(tests)})
    q.save_report(output / "result.json", report)
    try:
        schedule = scheduled_checks(p, output, report, args.group, tests, q.native_environment(output, hepta, report))
        p.admit_prepared(output, hepta, args.prepared_sha256, args.invocation, exact=False)
        preparation.require(identity(source) == before, "current or historical schedule source changed")
        preparation.write_json(args.evidence / "schedule.json", schedule)
        report.update(status="NATIVE_SHARD_PASS", phase="native_shard_complete", native_components_status="PARTIAL",
                      shard_elapsed_seconds=time.monotonic() - started,
                      shard_finished_at=datetime.now(timezone.utc).isoformat())
        q.save_report(output / "result.json", report)
        p.export_shard(output, args.export.absolute(), seal, report)
        preparation.require(identity(source) == before, "source changed during original shard export")
        print(json.dumps({"status": report["status"], "group": args.group, "checks": len(tests),
                          "shard_sha256": p.digest(args.export / "shard.json")}, sort_keys=True), flush=True)
    except BaseException as error:
        p.fail(output, report, error, "native_shard")
        raise


def worker_command(source, hepta, output, destination, evidence, group, invocation, prepared_sha256, python=None):
    return [python or sys.executable, "-I", "-B", str(Path(__file__).resolve()), "worker",
            "--source", str(Path(source).absolute()), "--hepta", str(Path(hepta).absolute()),
            "--output", str(Path(output).absolute()), "--export", str(Path(destination).absolute()),
            "--evidence", str(Path(evidence).absolute()), "--group", group,
            "--invocation", invocation, "--prepared-sha256", prepared_sha256]


def supervise(command, evidence, binding, identity_reader):
    """Separate OS owner: it alone uses waitpid, never a worker's Popen thread."""
    evidence = Path(evidence).absolute()
    preparation.require(evidence.parent.resolve(strict=True) == evidence.parent
                        and not evidence.exists() and not evidence.is_symlink(), "fresh ownership evidence required")
    evidence.mkdir(mode=0o700)
    initial = identity_reader()
    result = {"schema": "hepta.runtime.native-partition-owner.v1", "status": "RUNNING",
              "command": list(command), "binding": binding, "identity": initial,
              "job_timeout_minutes": 15, "additional_qualification_seconds": 0,
              "child_returncode": None, "interrupted_signal": None, "error": None,
              "cleanup": None, "events": [], "whole_runtime_replaced": False, "production_activated": False}
    preparation.write_json(evidence / "initial.json", result)
    owner, child, cursor = None, None, 0
    def progress_output():
        nonlocal cursor
        path = evidence / "worker.stderr"
        if path.is_file():
            with path.open("rb") as stream:
                stream.seek(cursor)
                raw = stream.read(65536)
            if raw:
                cursor += len(raw)
                print(raw.decode("utf-8", "backslashreplace"), end="", flush=True)
    try:
        owner = preparation.Owner()
        child = owner.launch("worker", command, evidence)
        while child.returncode is None and owner.interrupted is None:
            owner.tick()
            progress_output()
            time.sleep(0.02)
        owner.tick()
        result["quiescent_before_cleanup"] = owner.observed_echild
    except BaseException as error:
        result["error"] = type(error).__name__ + ": " + str(error)
    finally:
        if owner is not None:
            try:
                result["cleanup"] = owner.cleanup()
            except BaseException as error:
                result["cleanup"] = {"complete": False, "error": type(error).__name__ + ": " + str(error)}
            finally:
                result["child_returncode"] = child.returncode if child is not None else None
                result["interrupted_signal"] = owner.interrupted
                result["events"] = owner.events
                owner.close()
        progress_output()
    try:
        result["terminal_identity"] = identity_reader()
        preparation.require(result["terminal_identity"] == initial, "partition owner source changed")
    except BaseException as error:
        result["error"] = type(error).__name__ + ": " + str(error)
    result["streams"] = {path.name: pin(path) for path in
                         (evidence / "worker.stdout", evidence / "worker.stderr") if path.is_file()}
    if (result["error"] is None and result["interrupted_signal"] is None
            and type(result["child_returncode"]) is int and result["child_returncode"] == 0
            and result.get("quiescent_before_cleanup") is True
            and result["cleanup"] is not None and result["cleanup"].get("complete") is True):
        result["status"] = "OWNED_PARTITION_COMPLETED"
    else:
        result["status"] = "FAIL"
    preparation.write_json(evidence / "process-owner.json", result)
    print("HIA_NATIVE_PARTITION_OWNER " + json.dumps({k: result[k] for k in
          ("status", "child_returncode", "interrupted_signal", "cleanup", "error")}, sort_keys=True), flush=True)
    return result


def owner_identity_matches(initial, terminal, expected):
    """Transport v5 directory custody without pretending two hosts share inodes.

    The producing owner must retain every physical field exactly from initial
    capture through terminal capture. The independent receiver reopens its own
    complete source and compares every logical identity, directory name and
    permission. Old identity domains retain their original exact comparison.
    """
    if expected.get("schema") != "hepta.runtime.native-partition-source-identity.v5":
        return initial == expected and terminal == expected
    preparation.require(initial == terminal, "current owner physical import custody changed")
    def portable(value):
        result = copy.deepcopy(value)
        directories = result.get("execution_import_custody")
        preparation.require(type(directories) is dict and directories,
                            "current owner import custody is missing")
        for path, row in directories.items():
            preparation.require(type(path) is str and type(row) is dict
                and set(row) == {"physical", "names"}, "current owner import custody shape differs")
            physical, names = row["physical"], row["names"]
            preparation.require(type(physical) is list and len(physical) == 9
                and all(type(value) is int for value in physical)
                and physical[0] >= 0 and physical[1] > 0 and stat.S_ISDIR(physical[2])
                and physical[3] >= 0 and physical[4] >= 0 and physical[5] > 0 and physical[6] >= 0
                and type(names) is list and all(type(name) is str and name not in ("", ".", "..")
                    and "/" not in name and "\0" not in name and name != "__pycache__"
                    and not name.endswith(".pyc") for name in names)
                and names == sorted(set(names)), "current owner import custody values differ")
            directories[path] = {"mode": stat.S_IMODE(physical[2]), "names": names}
        return result
    return portable(initial) == portable(expected)


def verify_owners(source, owners, shards, invocation, prepared_sha256):
    """Admit current ownership and schedule before the unchanged full collector."""
    expected_identity = identity(source)
    folders = list(owners.iterdir())
    preparation.require(len(folders) == 2 and all(p.is_dir() and not p.is_symlink() for p in folders),
                        "exactly two current partition owner artifacts required")
    parts = {}
    for folder in shards.iterdir():
        receipt = json.loads((folder / "shard.json").read_bytes())
        group = receipt["binding"]["group"]
        preparation.require(group not in parts, "duplicate native shard")
        parts[group] = (folder, receipt)
    admitted = {}
    for folder in folders:
        preparation.require({p.name for p in folder.iterdir()} == {
            "initial.json", "process-owner.json", "schedule.json", "worker.stdout", "worker.stderr"}
            and all(not p.is_symlink() and p.is_file() and p.resolve(strict=True) == p.absolute()
                    for p in folder.iterdir()), "current owner artifact file domain differs")
        owner = json.loads((folder / "process-owner.json").read_bytes())
        binding = owner["binding"]
        group = binding.get("group")
        preparation.require(group in GROUPS and group not in admitted and binding == {
            "group": group, "invocation": invocation, "prepared_sha256": prepared_sha256}, "current owner binding differs")
        preparation.require(owner["schema"] == "hepta.runtime.native-partition-owner.v1"
            and owner["status"] == "OWNED_PARTITION_COMPLETED"
            and owner_identity_matches(owner["identity"], owner["terminal_identity"], expected_identity)
            and owner["error"] is None
            and owner["interrupted_signal"] is None and type(owner["child_returncode"]) is int
            and owner["child_returncode"] == 0 and owner["quiescent_before_cleanup"] is True
            and owner["cleanup"]["complete"] is True and owner["cleanup"]["observed_echild"] is True
            and owner["cleanup"]["remaining_children"] == [] and owner["cleanup"]["errors"] == []
            and type(owner["job_timeout_minutes"]) is int and owner["job_timeout_minutes"] == 15
            and type(owner["additional_qualification_seconds"]) is int and owner["additional_qualification_seconds"] == 0
            and owner["whole_runtime_replaced"] is False and owner["production_activated"] is False,
            "current partition lacks actual quiescent successful ownership")
        preparation.require(owner["streams"] == {name: pin(folder / name) for name in ("worker.stdout", "worker.stderr")},
                            "current worker output bytes changed")
        initial = {key: owner[key] for key in ("schema", "command", "binding", "identity",
            "job_timeout_minutes", "additional_qualification_seconds", "whole_runtime_replaced", "production_activated")}
        initial.update(status="RUNNING", child_returncode=None, interrupted_signal=None,
                       error=None, cleanup=None, events=[])
        preparation.require(json.dumps(json.loads((folder / "initial.json").read_bytes()), sort_keys=True,
                            allow_nan=False) == json.dumps(initial, sort_keys=True, allow_nan=False),
                            "current owner initial receipt differs from its terminal binding")
        part, seal = parts[group]
        report = json.loads((part / "shard-report.json").read_bytes())
        output = Path(report["checks"][0]["command"][-1]).parent
        command = worker_command(source, report["compiler_checkout"], output,
            output.parent / "hia-native-shard", output.parent / "hia-native-partition-owner", group,
            invocation, prepared_sha256, python=report["checks"][0]["command"][0])
        started = [event for event in owner["events"] if event["kind"] == "started"]
        preparation.require(owner["command"] == command and len(started) == 1
            and started[0]["name"] == "worker" and started[0]["command"] == command
            and type(started[0]["pid"]) is int and started[0]["pid"] > 0
            and type(started[0]["at_ns"]) is int and started[0]["at_ns"] > 0,
            "current owner did not launch the exact source-bound worker")
        reaped = [event for event in owner["events"] if event["kind"] == "reaped"
                  and event["pid"] == started[0]["pid"]]
        preparation.require(len(reaped) == 1 and type(reaped[0]["returncode"]) is int
            and reaped[0]["returncode"] == 0 and type(reaped[0]["at_ns"]) is int
            and reaped[0]["at_ns"] >= started[0]["at_ns"]
            and not any(event["kind"] in ("interrupted", "cleanup_signal") for event in owner["events"]),
            "current worker has no successful actual wait or required cleanup signals")
        result = json.loads((folder / "worker.stdout").read_bytes())
        tests = VIEW_TESTS if group == "view" else SYSTEM_TESTS
        preparation.require(result == {"status": "NATIVE_SHARD_PASS", "group": group, "checks": len(tests),
            "shard_sha256": pin(part / "shard.json")["sha256"]}, "owner worker output names another shard")
        schedule = json.loads((folder / "schedule.json").read_bytes())
        preparation.require(schedule["schema"] == "hepta.runtime.native-partition-schedule.v1"
            and schedule["status"] == "COMPLETE" and schedule["plan"] == plan(group, tests)
            and set(schedule["receipts"]) == set(EARLY[group])
            and all(schedule[k] is False for k in
                    ("historical_test_source_modified", "historical_pass_relabelled", "whole_runtime_replaced")),
            "current native schedule is incomplete or changes its scope")
        rows = {row["name"]: row for row in report["checks"][1:]}
        for name, expected in schedule["receipts"].items():
            relative = "current-native-schedule-" + group + "/" + name + ".execution.json"
            path = part / "data" / relative
            raw = path.read_bytes()
            preparation.require(pin(path) == expected and seal["files"][relative]["sha256"] == expected["sha256"]
                and json.loads(raw) == {"phase": "native_components", "checks": [rows[name]]},
                "current early receipt differs from complete original shard")
        admitted[group] = pin(folder / "process-owner.json")
    preparation.require(set(admitted) == set(GROUPS), "one current partition owner is missing")
    preparation.require(identity(source) == expected_identity, "partition source changed during owner admission")
    return {"status": "CURRENT_PARTITION_OWNERS_ADMITTED", "owners": admitted,
            "historical_full_collector_still_required": True, "whole_runtime_replaced": False}


def main():
    preparation.require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
                        "current native scheduling requires -I -B and assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "worker", "verify"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--invocation", required=True)
    parser.add_argument("--prepared-sha256", required=True)
    for name in ("hepta", "output", "export", "evidence", "owners", "shards"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--group", choices=GROUPS)
    args = parser.parse_args()
    if args.action == "verify":
        preparation.require(args.owners is not None and args.shards is not None, "owner and shard roots required")
        print(json.dumps(verify_owners(args.source.absolute(), args.owners, args.shards,
                                      args.invocation, args.prepared_sha256), sort_keys=True))
        return 0
    preparation.require(args.group in GROUPS and all(getattr(args, name) is not None for name in
                        ("hepta", "output", "export", "evidence")), "complete current partition arguments required")
    if args.action == "worker":
        worker(args)
        return 0
    command = worker_command(args.source, args.hepta, args.output, args.export, args.evidence,
                             args.group, args.invocation, args.prepared_sha256)
    binding = {"group": args.group, "invocation": args.invocation, "prepared_sha256": args.prepared_sha256}
    report = supervise(command, args.evidence, binding, lambda: identity(args.source))
    return 0 if report["status"] == "OWNED_PARTITION_COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())

