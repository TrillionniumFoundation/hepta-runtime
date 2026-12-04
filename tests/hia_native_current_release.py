#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit current post-cold and release-set custody for the common campaign.

The historical eight-tool/single-volume reader is unchanged. This observer is
selected only by the separate current13 profile. Native construction remains
the authority; neither manifests nor this observer select replacement inputs.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import time
import types


SPEC = importlib.util.spec_from_file_location(
    "current_release_original_custody", Path(__file__).with_name("hia_native_helper_mcp_integration.py"))
custody = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(custody)
require = custody.require
ordinary_bytes = custody.ordinary_bytes
native_json = custody.native_json
native_file_manifest = custody.native_file_manifest
admit_hepta_source_contract = custody.admit_hepta_source_contract
encoded = custody.encoded
NATIVE_INSTALLED_TOOL_CAPTURE_BYTES = custody.NATIVE_INSTALLED_TOOL_CAPTURE_BYTES
# This new profile captures up to 512 MiB as one collection. The selected F's
# unchanged collection_members additionally enforces its native domain: up to
# four 256 MiB volumes, a 128 KiB manifest, 384 members and 1,073,872,896 total
# bytes. The current two-volume package fits this stricter observer cap; the
# historical reader's independent 256 MiB/single-volume domain is unchanged.
CURRENT_PACKAGE_LIMIT = 512 << 20
ROOT_NAMES = ("hia-seed-assembly", "hia-seed-projector", "hia-seed-backend",
              "hia-seed-filter-pack", "hia-cold-qualification-driver",
              "hia-independent-subprocess", "hia-cold-process-owner")


def admit_current_native_cold_compiler(hepta, cold_report, source_bootstrap):
    """Read back the actual source-bound native post-cold admission outputs.

    The workflow executes hia-source-bootstrap before this observer. Its HIA
    recipe owns the strict sixty-phase report admission and compiler use. These
    retained files bind that operation to this source, report, B3 and installer;
    synthetic unit fixtures exercise only this external custody reader.
    """
    contract, sources = admit_hepta_source_contract(hepta)
    native = contract.get("native_cold_qualification")
    require(type(native) is dict and native.get("schema") == "hepta.hia.selfhost-cold-replay.v2",
            "native integration requires the selected native-v2 source contract")
    cold_bytes = ordinary_bytes(cold_report, 64 * 1024 * 1024)
    cold = native_json(cold_bytes)
    require(cold_report.name == "final-cold.json" and type(cold) is dict
            and cold.get("schema") == "hepta.hia.selfhost-cold-replay.v2"
            and cold.get("status") == "NATIVE_COLD_SELFHOST_REPLAY_PASS"
            and type(cold.get("returncode")) is int and cold["returncode"] == 0
            and type(cold.get("qualification_wall_limit_seconds")) is int
            and cold["qualification_wall_limit_seconds"] == 180
            and type(cold.get("cleanup_wall_limit_seconds")) is int
            and cold["cleanup_wall_limit_seconds"] == 3
            and type(cold.get("checks")) is dict and len(cold["checks"]) == 14
            and set(cold["checks"]) == set(native.get("checks", []))
            and all(value is True for value in cold["checks"].values()),
            "unchanged-budget native cold qualification is incomplete; integration remains HOLD")
    require(cold.get("profile") == contract["profile"] and cold.get("source_manifest") == sources,
            "native cold qualification belongs to different Hepta source or support profile")
    compiler = cold_report.parent / "qualification/base/B3.flat"
    compiler_sha = sha256(ordinary_bytes(compiler, 1024 * 1024)).hexdigest()
    require(cold.get("generation_sha256") == [compiler_sha] * 3,
            "native compiler differs from the retained cold fixed-point chain")
    receipt = ordinary_bytes(source_bootstrap / "build.receipt", 128)
    require(len(receipt) == 128 and receipt[:8] == b"HIASBOK1",
            "native post-cold public receipt is absent or belongs to another domain")
    version, stages, source_count, tool_count, source_size, tool_size, reserved = struct.unpack_from(
        "<7Q", receipt, 8)
    require(version == 1 and 1 <= stages <= 64 and reserved == 0
            and source_count == len(sources) and 1 <= tool_count <= 4096,
            "native post-cold receipt counts or version differ")
    source_raw = ordinary_bytes(source_bootstrap / "source.manifest.hiasxm", 1024 * 1024)
    tool_raw = ordinary_bytes(source_bootstrap / "toolchain.manifest.hiasxm", 1024 * 1024)
    require((len(source_raw), len(tool_raw)) == (source_size, tool_size)
            and sha256(source_raw).digest() == receipt[64:96]
            and sha256(tool_raw).digest() == receipt[96:128],
            "native post-cold receipt does not bind its retained manifests")
    source_rows, tool_rows = native_file_manifest(source_raw), native_file_manifest(tool_raw)
    require(source_rows == {name: {"bytes": (hepta / name).stat().st_size, "sha256": pin}
                            for name, pin in sources.items()},
            "native post-cold source manifest differs from the selected Git source")
    expected_tools = {"cold-inputs.receipt", "hia-source-build", "hia-release-owner",
                      "hia-subprocess", "hia-source-capture", "hia-release-build",
                      "hia-source-bootstrap", "hia-release", "hia-release-set"}
    require(set(tool_rows) == expected_tools and len(tool_rows) == tool_count,
            "native post-cold installed tool inventory differs")
    for name, row in tool_rows.items():
        raw = ordinary_bytes(source_bootstrap / name, NATIVE_INSTALLED_TOOL_CAPTURE_BYTES)
        require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"],
                "native post-cold installed tool differs from its receipt: " + name)
    inputs = ordinary_bytes(source_bootstrap / "cold-inputs.receipt", 120)
    expected = (b"HIASBIN1" + bytes.fromhex(compiler_sha) + sha256(cold_bytes).digest()
                + b"HIAADC01" + bytes.fromhex(compiler_sha) + struct.pack("<Q", len(sources)))
    require(inputs == expected,
            "native post-cold admission does not bind this report, B3 and source count")
    binding = {"profile": contract["profile"], "compiler_sha256": compiler_sha,
               "source_manifest_sha256": sha256(encoded(sources)).hexdigest(),
               "support_contract_sha256": sources["docs/HIA_SELFHOST_CORE_SUPPORT.json"],
               "cold_report_sha256": sha256(cold_bytes).hexdigest(),
               "admission_domain": "native-v2-post-cold-HIAADC01",
               "post_cold_build_receipt_sha256": sha256(receipt).hexdigest(),
               "post_cold_source_manifest_sha256": sha256(source_raw).hexdigest(),
               "post_cold_tool_manifest_sha256": sha256(tool_raw).hexdigest(),
               "post_cold_inputs_receipt_sha256": sha256(inputs).hexdigest(),
               "native_installer_sha256": tool_rows["hia-release"]["sha256"],
               "native_set_installer_sha256": tool_rows["hia-release-set"]["sha256"]}
    return compiler, cold_bytes, binding


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def _absolute(path):
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "current release path must be absolute and ordinary")
    return path


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _directory(path):
    """Retain the complete named directory chain, including the target."""
    path = _absolute(path)
    descriptors, names = [], []
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    try:
        descriptors.append(os.open("/", flags))
        for name in path.parts[1:]:
            parent = descriptors[-1]
            child = os.open(name, flags, dir_fd=parent)
            descriptors.append(child)
            names.append((parent, name, child))
        yield descriptors[-1]
        for parent, name, child in reversed(names):
            opened, named = os.fstat(child), os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(named.st_mode)
                    and (opened.st_dev, opened.st_ino, opened.st_mode, opened.st_uid, opened.st_gid)
                    == (named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid),
                    "current release parent name was rebound")
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _owned_bytes(path, maximum, *, mode=None, single_link=True, allow_empty=False):
    path = _absolute(path)
    with _directory(path.parent) as parent:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                    and (not single_link or before.st_nlink == 1)
                    and (0 if allow_empty else 1) <= before.st_size <= maximum
                    and (mode is None or stat.S_IMODE(before.st_mode) == mode),
                    "current release owned file has the wrong type, mode, links or extent")
            chunks, remaining = [], before.st_size + 1
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            require(len(raw) == before.st_size and _stamp(before) == _stamp(os.fstat(descriptor))
                    == _stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "current release same-FD bytes or named identity changed")
            return raw
        finally:
            os.close(descriptor)


def _strict_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return left.keys() == right.keys() and all(_strict_equal(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(_strict_equal(x, y) for x, y in zip(left, right))
    return left == right


def _identity(value):
    require(type(value) is dict and set(value) == {"commit", "tree"}
            and all(type(x) is str and re.fullmatch(r"[0-9a-f]{40}", x) and set(x) != {"0"}
                    for x in value.values()), "current release source identity is incomplete")
    return value


def _chain_context(hepta, source_bootstrap, package, finalize_raw, binding, chain):
    """Use the caller's already-admitted chain, not path claims in a receipt."""
    require(type(chain) is dict and set(chain) == {
        "distribution", "prebuild", "prebuild_products", "cold", "post", "post_products", "release"},
        "current release requires the complete already-admitted execution chain")
    distribution = chain["distribution"]
    source_identity = _identity(distribution["source"])
    derived_identity = _identity(distribution["distribution"])
    current_custody = distribution.get("current_custody")
    require(distribution.get("admission_profile") == "current-pinned13-v1"
            and type(current_custody) is dict and type(current_custody.get("tuple")) is dict,
            "current release requires the explicit current thirteen-input admission")
    selected = current_custody["tuple"]
    require({"commit": selected.get("hepta_source"), "tree": selected.get("hepta_source_tree")}
                == source_identity
            and {"commit": selected.get("hepta_distribution"), "tree": selected.get("hepta_distribution_tree")}
                == derived_identity,
            "current release F/D differs from its admitted Runtime tuple")
    for name, expected in (("source_complete", source_identity), ("distribution_complete", derived_identity)):
        complete = current_custody.get(name)
        require(type(complete) is dict and {key: complete.get(key) for key in ("commit", "tree")} == expected
                and complete.get("full_gitblob_sha256_mode_readback") is True,
                "current release requires complete F/D source custody")
    require(source_identity != derived_identity
            and custody.source_identity(hepta, source_identity["commit"]) == source_identity,
            "current release F/D source binding differs")
    staged = distribution["staged"]
    require(type(staged) is dict and set(staged) == {"source", "bootstrap", "entry"},
            "current release requires the original admitted staged paths")
    source = _absolute(staged["source"])
    roots, entry = _absolute(staged["bootstrap"]), _absolute(staged["entry"])
    require(source.name == "source" and roots == source.parent / "bootstrap"
            and entry == source.parent / "hia-cold-build", "current release staging relation differs")
    source_bootstrap, package = _absolute(source_bootstrap), _absolute(package)
    pre_argv = chain["prebuild"].get("argv")
    require(type(pre_argv) is list and len(pre_argv) == 7, "prebuild invocation is incomplete")
    toolchain = _absolute(pre_argv[-1])
    cold_argv = chain["cold"].get("argv")
    require(type(cold_argv) is list and len(cold_argv) == 9, "cold invocation is incomplete")
    cold = _absolute(cold_argv[4])
    cold_report, compiler = cold / "final-cold.json", cold / "qualification/base/B3.flat"
    expected = {
        "prebuild": [str(entry), "--source", str(source), "--bootstrap", str(roots), "--output", str(toolchain)],
        "cold": [str(toolchain / "hia-cold"), "--source", str(source), "--output", str(cold),
                 "--toolchain", str(toolchain), "--bundle", str(toolchain / "cold-bundle.hiadat")],
        "post": [str(toolchain / "hia-source-bootstrap"), "--source", str(source), "--cold", str(cold),
                 "--bootstrap", str(roots), "--output", str(source_bootstrap)],
        "release": [str(source_bootstrap / "hia-release-build"), "--output", str(package.parent),
                    "--compiler", str(compiler), "--cold-report", str(cold_report), "--source", str(source),
                    "--timeout-seconds", "1800"],
    }
    initial = distribution["executables"]
    require(set(initial) == {*ROOT_NAMES, "hia-cold-build"}, "current bootstrap entry set differs")
    pre_tools, post_tools = chain["prebuild_products"]["tools"], chain["post_products"]["tools"]
    entries = {"prebuild": {k: initial["hia-cold-build"][k] for k in ("bytes", "sha256")},
               "cold": pre_tools["hia-cold"], "post": pre_tools["hia-source-bootstrap"],
               "release": post_tools["hia-release-build"]}
    outputs = {"prebuild": _owned_bytes(toolchain / "build.receipt", 128),
               "cold": _owned_bytes(cold_report, 64 << 20),
               "post": _owned_bytes(source_bootstrap / "build.receipt", 128), "release": finalize_raw}
    for stage, argv in expected.items():
        observed = chain[stage]
        require(observed.get("stage") == stage and observed.get("source_commit") == source_identity["commit"]
                and observed.get("argv") == argv and _strict_equal(observed.get("entry"), entries[stage])
                and _strict_equal(observed.get("entry"), pin(_owned_bytes(Path(argv[0]), 64 << 20, mode=0o500)))
                and _strict_equal(observed.get("stdout"), pin(outputs[stage]))
                and observed.get("whole_stack_native") is False,
                "current release input differs from its admitted " + stage + " invocation")
    actual_compiler, cold_raw, current = admit_current_native_cold_compiler(hepta, cold_report, source_bootstrap)
    require(_strict_equal(current, binding) and actual_compiler == compiler,
            "current post-cold binding changed after execution admission")
    tools = native_file_manifest(_owned_bytes(source_bootstrap / "toolchain.manifest.hiasxm", 1 << 20))
    require(_strict_equal(post_tools, tools) and _strict_equal(chain["post_products"]["receipt"], pin(outputs["post"]))
            and _strict_equal(chain["post_products"]["source_manifest"],
                pin(_owned_bytes(source_bootstrap / "source.manifest.hiasxm", 1 << 20)))
            and _strict_equal(chain["post_products"]["tool_manifest"],
                pin(_owned_bytes(source_bootstrap / "toolchain.manifest.hiasxm", 1 << 20))),
            "current post-cold products differ from the independently admitted chain")
    contract, sources = admit_hepta_source_contract(hepta)
    require(type(distribution["native_source_count"]) is int
            and distribution["native_source_count"] == len(sources)
            and distribution["source_manifest_sha256"] == sha256(encoded(sources)).hexdigest(),
            "current staged source count or complete source digest differs")
    _staged_sources(source, sources)
    return {"source": source, "compiler": compiler, "cold_report": cold_report, "cold_raw": cold_raw,
            "sources": sources, "source_identity": source_identity, "distribution_identity": derived_identity}


def _staged_sources(source, sources):
    expected = set(sources)
    files, directories = set(), set()
    for path in source.rglob("*"):
        info = path.stat(follow_symlinks=False)
        require(not stat.S_ISLNK(info.st_mode), "current staged source cannot contain links")
        name = path.relative_to(source).as_posix()
        if stat.S_ISDIR(info.st_mode):
            directories.add(name)
        else:
            files.add(name)
    wanted_directories = {p.as_posix() for name in expected for p in Path(name).parents if p != Path(".")}
    require(files == expected and directories == wanted_directories,
            "current staged source has missing or undeclared paths")
    for name, digest in sources.items():
        require(sha256(_owned_bytes(source / name, 64 << 20, mode=0o400, allow_empty=True)).hexdigest() == digest,
                "current staged source changed: " + name)


def _collection_reader(hepta):
    name = "tools/hia_native_cold_chain.py"
    path = hepta / name
    raw = _owned_bytes(path, 1 << 20)
    tracked = subprocess.check_output(["git", "--no-replace-objects", "-C", str(hepta), "show", "HEAD:" + name], timeout=30)
    require(raw == tracked, "current collection reader differs from the selected F Git source")
    module = types.ModuleType("selected_current_collection_reader")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.collection_members, path, raw


def _collection_receipt(raw, package_pin, members, collection, *, operation=None):
    value = native_json(raw)
    expected = {"schema": "hepta.hia.release-set-finalize.v1" if operation is None
                          else "hepta.hia.release-set-install.v1",
                **package_pin, "files": len(members), "volumes": collection["volumes"],
                "published": operation is None or operation == "install"}
    if operation is None:
        expected["source_attested"] = True
    require(_strict_equal(value, expected), "current release-set receipt differs from the complete collection")
    return value


@contextmanager
def _held_native_input(path, expected, maximum, mode):
    """Keep the exact selected inode open across exec/input consumption."""
    path = _absolute(path)
    require(type(expected) is dict and set(expected) == {"bytes", "sha256"}
            and type(expected["bytes"]) is int, "native input requires an independently selected complete pin")
    with _directory(path.parent) as parent:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
                    and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode
                    and before.st_size == expected["bytes"] <= maximum,
                    "selected native input type, mode, links or extent differs")
            digest, extent = sha256(), 0
            while chunk := os.read(descriptor, 1 << 20):
                digest.update(chunk)
                extent += len(chunk)
                require(extent <= maximum, "native input grew beyond its capture bound")
            require({"bytes": extent, "sha256": digest.hexdigest()} == expected
                    and _stamp(before) == _stamp(os.fstat(descriptor))
                    == _stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "selected native input bytes or identity differ")
            os.lseek(descriptor, 0, os.SEEK_SET)
            yield descriptor
            require(_stamp(before) == _stamp(os.fstat(descriptor))
                    == _stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "selected native input changed during execution")
        finally:
            os.close(descriptor)


def _native_call(argv, output, label, timeout, *, expected_entry, packet=None, packet_pin=None):
    """One private invocation, fixed work budget, and at most three cleanup seconds."""
    started = time.monotonic()
    deadline = started + timeout
    row = {"argv": [str(x) for x in argv], "timeout_seconds": timeout,
           "cleanup_seconds": 3, "automatic_retry": False, "timed_out": False}
    child = None
    caught = None
    stdout_path, stderr_path = output / (label + ".stdout"), output / (label + ".stderr")
    raw_stdout = None
    try:
        with ExitStack() as held:
            image = held.enter_context(_held_native_input(Path(row["argv"][0]), expected_entry, 64 << 20, 0o500))
            source = (held.enter_context(_held_native_input(packet, packet_pin, CURRENT_PACKAGE_LIMIT, 0o400))
                      if packet is not None else subprocess.DEVNULL)
            row["entry"] = dict(expected_entry)
            row["entry_execution"] = "held_regular_fd_preserving_original_argv_zero"
            if packet is not None:
                row["stdin"] = dict(packet_pin)
            remaining = deadline - time.monotonic()
            require(remaining > 0, "current native call deadline expired before spawn")
            with stdout_path.open("xb") as stdout, stderr_path.open("xb") as stderr:
                child = subprocess.Popen(row["argv"], executable="/proc/self/fd/" + str(image),
                    pass_fds=(image,), stdin=source, stdout=stdout, stderr=stderr,
                    env={"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}, start_new_session=True)
                row["pid"] = child.pid
                remaining = deadline - time.monotonic()
                require(remaining > 0, "current native call deadline expired after spawn")
                child.wait(timeout=remaining)
        require(time.monotonic() < deadline, "current native call returned after its original deadline")
    except BaseException as error:
        caught = error
        row["error"] = {"type": type(error).__name__, "message": str(error)}
        row["timed_out"] = isinstance(error, subprocess.TimeoutExpired) or time.monotonic() >= deadline
    finally:
        if child is not None:
            if child.poll() is None:
                cleanup_deadline = time.monotonic() + 3
                try:
                    require(os.getpgid(child.pid) == child.pid, "private native child lost its owned process group")
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=max(0, cleanup_deadline - time.monotonic()))
                    require(time.monotonic() <= cleanup_deadline, "native child cleanup exceeded three seconds")
                except BaseException as cleanup_error:
                    row["cleanup_error"] = {"type": type(cleanup_error).__name__, "message": str(cleanup_error)}
                    caught = caught or cleanup_error
            row["returncode"] = child.poll()
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            if path.exists():
                try:
                    raw = _owned_bytes(path, 1 << 20, allow_empty=True)
                    row[name] = pin(raw)
                    if name == "stdout":
                        raw_stdout = raw
                except BaseException as capture_error:
                    row[name + "_error"] = {"type": type(capture_error).__name__, "message": str(capture_error)}
                    caught = caught or capture_error
        row["seconds"] = time.monotonic() - started
        custody.write_json(output / (label + ".command.json"), row)
    if caught is not None:
        raise caught
    require(time.monotonic() < deadline, "current native receipt finalization exceeded its original deadline")
    require(child is not None and row["returncode"] == 0 and row["stderr"]["bytes"] == 0,
            "current native call failed; original output is retained")
    require(raw_stdout is not None, "current native call omitted its original stdout")
    return raw_stdout, row


def _installed_members(root, raw, members):
    with _directory(root) as descriptor:
        before = os.fstat(descriptor)
        require(before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o500
                and set(os.listdir(descriptor)) == set(members), "current installed complete member inventory differs")
        for name, row in members.items():
            data = _owned_bytes(root / name, CURRENT_PACKAGE_LIMIT, mode=row["mode"], allow_empty=True)
            require(data == raw[row["offset"]:row["offset"] + row["bytes"]]
                    and pin(data) == {key: row[key] for key in ("bytes", "sha256")},
                    "current installed member differs from its original collection: " + name)
        require(_stamp(os.fstat(descriptor)) == _stamp(before)
                and set(os.listdir(descriptor)) == set(members), "current installation changed during full member readback")


def native_release_set_identity(hepta, source_bootstrap, package, finalize_receipt, output, binding, *, execution_chain):
    """Admit the exact current collection, install, verify, and rebuild it natively."""
    hepta, source_bootstrap, package, finalize_receipt, output = (
        _absolute(value) for value in (hepta, source_bootstrap, package, finalize_receipt, output))
    require(package.name == "store.hiapack", "current release does not select the original Store package")
    package_raw = _owned_bytes(package, CURRENT_PACKAGE_LIMIT, mode=0o400, single_link=False)
    package_pin = pin(package_raw)
    finalize_raw = _owned_bytes(finalize_receipt, 4096)
    context = _chain_context(hepta, source_bootstrap, package, finalize_raw, binding, execution_chain)
    read_collection, reader_path, reader_raw = _collection_reader(hepta)
    members, collection = read_collection(package_raw, package_pin["sha256"])
    finalize = _collection_receipt(finalize_raw, package_pin, members, collection)
    required = {"hia-release-set", "hia-release-build", "agent-identity-manifest.json", "agent-identity.image.bin"}
    require(required <= set(members) and members["hia-release-set"]["mode"] == members["hia-release-build"]["mode"] == 0o500,
            "current collection omits its actual install/rebuild entries or identity helper")
    installer = source_bootstrap / "hia-release-set"
    installer_raw = _owned_bytes(installer, 64 << 20, mode=0o500)
    require(sha256(installer_raw).hexdigest() == binding["native_set_installer_sha256"],
            "current set installer differs from its post-cold binding")
    evidence = output / "current-release-set"
    evidence.mkdir(mode=0o700)
    snapshot = evidence / "complete-input.hiaset"
    with snapshot.open("xb") as stream:
        stream.write(package_raw); stream.flush(); os.fsync(stream.fileno())
    snapshot.chmod(0o400)
    require(_owned_bytes(snapshot, CURRENT_PACKAGE_LIMIT, mode=0o400) == package_raw,
            "current private package snapshot differs")
    depot = evidence / "installed-release"
    depot.mkdir(mode=0o700)
    installed = depot / package_pin["sha256"]
    receipts, calls = {}, {}
    for operation in ("install", "verify"):
        entry = installer if operation == "install" else installed / "hia-release-set"
        if operation == "verify":
            require(pin(_owned_bytes(entry, 64 << 20, mode=0o500))
                    == {key: members["hia-release-set"][key] for key in ("bytes", "sha256")},
                    "current installed verifier differs from its collection member")
        entry_pin = (pin(installer_raw) if operation == "install"
                     else {key: members["hia-release-set"][key] for key in ("bytes", "sha256")})
        stdout, call = _native_call([entry, operation, depot, package_pin["sha256"]], evidence,
                                    "release-" + operation, 180, expected_entry=entry_pin,
                                    packet=snapshot, packet_pin=package_pin)
        receipts[operation] = _collection_receipt(stdout, package_pin, members, collection, operation=operation)
        calls[operation] = call
    _installed_members(installed, package_raw, members)
    manifest = installed / "agent-identity-manifest.json"
    manifest_raw = _owned_bytes(manifest, 4096, mode=members[manifest.name]["mode"])
    image = _owned_bytes(installed / "agent-identity.image.bin", 1 << 20, mode=members["agent-identity.image.bin"]["mode"])
    value = native_json(manifest_raw)
    require(_strict_equal(value, {"schema": "hepta.hia.agent-identity-native.v1",
            "source_sha256": context["sources"]["examples/hia_bootstrap/agent_identity.hepta"],
            "image_path": "agent-identity.image.bin", "image_sha256": sha256(image).hexdigest(),
            "compiler_sha256": binding["compiler_sha256"]}),
            "current installed identity helper differs from its source, image or admitted B3")
    rebuild = evidence / "installed-rebuild"
    require(not os.path.lexists(rebuild), "current installed rebuild output must not exist")
    rebuild_entry = installed / "hia-release-build"
    require(pin(_owned_bytes(rebuild_entry, 64 << 20, mode=0o500))
            == {key: members["hia-release-build"][key] for key in ("bytes", "sha256")},
            "current installed rebuild entry differs from its original package")
    rebuilt_stdout, calls["installed_source_rebuild"] = _native_call([
        rebuild_entry, "--output", rebuild, "--compiler", context["compiler"],
        "--cold-report", context["cold_report"], "--source", context["source"],
        "--timeout-seconds", "1800"], evidence, "installed-source-rebuild", 1830,
        expected_entry={key: members["hia-release-build"][key] for key in ("bytes", "sha256")})
    require(rebuilt_stdout == finalize_raw
            and _owned_bytes(rebuild / "store.hiapack", CURRENT_PACKAGE_LIMIT, mode=0o400, single_link=False) == package_raw,
            "current installed-source rebuild differs from the complete original package or finalizer")
    _installed_members(installed, package_raw, members)
    require(_owned_bytes(package, CURRENT_PACKAGE_LIMIT, mode=0o400, single_link=False) == package_raw
            and _owned_bytes(finalize_receipt, 4096) == finalize_raw
            and _owned_bytes(snapshot, CURRENT_PACKAGE_LIMIT, mode=0o400) == package_raw
            and _owned_bytes(reader_path, 1 << 20) == reader_raw
            and _owned_bytes(installer, 64 << 20, mode=0o500) == installer_raw,
            "current release inputs changed during installation or rebuild")
    require(_chain_context(hepta, source_bootstrap, package, finalize_raw, binding, execution_chain) == context,
            "current source/cold/post/execution chain changed after installation")
    record = {"schema": "hepta.runtime.current-native-release-set-readback.v1",
        "status": "CURRENT_NATIVE_RELEASE_SET_READBACK_PASS", "package_sha256": package_pin["sha256"],
        "package_bytes": package_pin["bytes"], "finalize_receipt_sha256": sha256(finalize_raw).hexdigest(),
        "finalize": finalize, "collection": collection, "native_set_installer_sha256": binding["native_set_installer_sha256"],
        "source": context["source_identity"], "distribution": context["distribution_identity"],
        "collection_reader": {**pin(reader_raw), "git_blob": sha1(b"blob " + str(len(reader_raw)).encode() + b"\0" + reader_raw).hexdigest()},
        "installation": receipts, "calls": calls, "manifest": value, "manifest_sha256": sha256(manifest_raw).hexdigest(),
        "all_installed_members_read_back": True, "installed_source_rebuild_equal": True,
        "current_package_capture_limit_bytes": CURRENT_PACKAGE_LIMIT,
        "installed_rebuild_source": {"origin": "already_admitted_staged_F", "path": str(context["source"]),
            "source": context["source_identity"], "native_source_count": len(context["sources"]),
            "source_manifest_sha256": sha256(encoded(context["sources"])).hexdigest(),
            "extracted_from_installed_package": False},
        "requires_admitted_staged_F_for_rebuild": True, "self_contained_installed_source_rebuild": False,
        "original_install_verify_seconds": 180, "new_profile_rebuild_internal_seconds": 1800,
        "new_profile_rebuild_observer_seconds": 1830, "new_profile_cleanup_seconds": 3,
        "production_activated": False, "whole_agent_protocol_and_persistence_replaced": False,
        "whole_stack_rewritten_in_hia": False, "whole_native_worker_qualified": False}
    custody.write_json(evidence / "readback.json", record)
    return manifest, record
