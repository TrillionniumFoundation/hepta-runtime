#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe a real complete installation into an operator-pinned Worker subject.

No installation, repair, Worker request or release selection is performed.
Native observations only read identity and verify the complete collection.
MCP, restart, leases and production activation require separate gates.
"""
from __future__ import annotations
import argparse
import ast
from contextlib import ExitStack
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
import types

MAX_COLLECTION = 512 << 20
MAX_COLLECTION_MEMBERS = 400
MAX_COLLECTION_VOLUME_MEMBERS = 384
MAX_COLLECTION_VOLUME_BYTES = 256 << 20
MAX_SUBJECT = 1 << 20
PROBE_SECONDS = 120
KINDS = ("read", "readonly", "native", "evaluate-replay", "evaluate-intake", "evaluate-full")
PINS = ("worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def wire(value, lf=False):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"), allow_nan=False).encode()
    return raw + b"\n" if lf else raw


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def is_pin(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def exact(value, wanted):
    return type(value) is type(wanted) and value == wanted


def document(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    def invalid(value):
        raise ValueError("non-JSON numeric token: " + value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def git(root, *args):
    return subprocess.check_output(["/usr/bin/git", "-C", str(root), *args], timeout=30)


def source_identity(root, head, tree):
    require(re.fullmatch(r"[0-9a-f]{40}", head) and re.fullmatch(r"[0-9a-f]{40}", tree),
            "exact Git source commit/tree required")
    require(git(root, "rev-parse", "HEAD").decode().strip() == head
            and git(root, "rev-parse", "HEAD^{tree}").decode().strip() == tree
            and not git(root, "status", "--porcelain", "--untracked-files=all"),
            "source is not the exact clean selected Git checkout")
    return {"root": str(root), "commit": head, "tree": tree}


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def source_bytes(root, head, name):
    path = root / name
    require(path.is_absolute() and all(part not in (".", "..") for part in path.parts),
            "canonical source component path required")
    flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent, fd = os.open("/", flags), None
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=parent)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.geteuid())
                and before.st_nlink == 1 and not before.st_mode & 0o022
                and before.st_size <= 4 << 20, "source component metadata differs")
        chunks, offset = [], 0
        while offset < before.st_size:
            chunk = os.pread(fd, min(1 << 20, before.st_size - offset), offset)
            require(chunk, "source truncated during capture")
            chunks.append(chunk)
            offset += len(chunk)
        raw = b"".join(chunks)
        require(not os.pread(fd, 1, offset)
                and stamp(before) == stamp(os.fstat(fd))
                == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                "source changed or was replaced during capture")
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
    rows = git(root, "ls-tree", "-z", head, "--", name).split(b"\0")
    require(len(rows) == 2 and not rows[1], "one original source blob required")
    metadata, actual_name = rows[0].split(b"\t", 1)
    mode, kind, blob = metadata.decode().split()
    require(actual_name.decode() == name and kind == "blob" and mode in ("100644", "100755")
            and bool(before.st_mode & 0o111) == (mode == "100755")
            and sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob,
            "source component differs from its exact Git blob/mode")
    return raw


def module(raw, path, name):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), value.__dict__)
    return value


def capture(runtime, path, bound, *, expected=None, single=False, empty=False):
    runtime._hr_absolute(str(path))
    with runtime._hr_root(str(path.parent)) as parent:
        fd = runtime._hr_open(parent, path.name)
        try:
            before = os.fstat(fd)
            require(not single or before.st_nlink == 1, "single-link original input required")
            require(empty or before.st_size > 0, "nonempty original input required")
            row, raw = runtime._hr_capture(fd, bound, time.monotonic() + PROBE_SECONDS, True)
            require(stamp(before) == stamp(os.fstat(fd))
                    == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "original input changed or was replaced")
        finally:
            os.close(fd)
    if expected is not None:
        require(is_pin(expected) and row["sha256"] == expected, "input differs from explicit SHA256")
    return raw, {"path": str(path), **row, "physical": list(stamp(before))}


def recheck(runtime, evidence):
    path = Path(evidence["path"])
    with runtime._hr_root(str(path.parent)) as parent:
        fd = runtime._hr_open(parent, path.name)
        try:
            row, _ = runtime._hr_capture(fd, evidence["bytes"], time.monotonic() + PROBE_SECONDS)
            require(all(row[key] == evidence[key] for key in ("bytes", "mode", "sha256"))
                    and list(stamp(os.fstat(fd))) == evidence["physical"]
                    and list(stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False))) == evidence["physical"],
                    "original physical input changed")
        finally:
            os.close(fd)


def readers(collection_source, lifetime_source):
    namespace = {"sha256": sha256, "struct": struct, "re": re, "os": os,
                 "time": time, "signal": signal, "subprocess": subprocess}
    definitions, found = [], set()
    required = {"collection_members", "_process_group_absent", "_wait_process_group", "_cleanup_process_group"}
    constants = {"COLLECTION_LIMIT", "COLLECTION_MANIFEST_LIMIT", "COLLECTION_VOLUME_LIMIT"}
    for raw in (collection_source, lifetime_source):
        for node in ast.parse(raw).body:
            if isinstance(node, ast.FunctionDef) and node.name in required:
                require(node.name not in found, "duplicate original reader")
                found.add(node.name)
                definitions.append(node)
            elif (isinstance(node, ast.Assign) and len(node.targets) == 1
                  and isinstance(node.targets[0], ast.Name) and node.targets[0].id in constants):
                namespace[node.targets[0].id] = ast.literal_eval(node.value)
    require(found == required and constants <= namespace.keys(), "original readback closure differs")
    tree = ast.Module(body=definitions, type_ignores=[])
    exec(compile(ast.fix_missing_locations(tree), "<original native readback>", "exec"), namespace)
    return types.SimpleNamespace(**namespace)



def install_result(raw, install, collection_sha, table):
    result = document(raw)
    names = {"schema", "installed", "source_attested", "production_activated", "package_sha256",
             "native_helpers_manifest", "native_helpers_sha256", "python_executable",
             "native_worker_executable_sha256", "hia_controller_manifest", "hia_controller_sha256"}
    for kind in KINDS:
        prefix = "native_" + kind.replace("-", "_") + "_worker"
        names.update((prefix + "_manifest", prefix + "_sha256"))
    require(type(result) is dict and set(result) == names, "original unconfigured installation fields differ")
    for key, value in (("schema", "hepta.hia.native-worker-install.v1"), ("installed", True),
                       ("source_attested", True), ("production_activated", False),
                       ("package_sha256", collection_sha)):
        require(exact(result[key], value), "original installation value differs: " + key)
    def member(locator, digest, relative):
        require(result[locator] == str(install / relative) and is_pin(result[digest])
                and relative in table and table[relative]["sha256"] == result[digest],
                "original installation file/pin differs: " + locator)
    member("native_helpers_manifest", "native_helpers_sha256", "worker.json")
    member("python_executable", "native_worker_executable_sha256", "hia-agent-worker")
    for kind in KINDS:
        prefix = "native_" + kind.replace("-", "_") + "_worker"
        member(prefix + "_manifest", prefix + "_sha256", kind + "-worker.json")
    controller = result["hia_controller_manifest"]
    require(type(controller) is str and controller.startswith(str(install) + "/"),
            "controller outside the actual installation")
    relative = controller[len(str(install)) + 1:]
    require(re.fullmatch(r"controller/[0-9a-f]{64}/hia-controller\.json", relative),
            "original controller locator differs")
    member("hia_controller_manifest", "hia_controller_sha256", relative)
    return result


def store_members(inventory, members, collection_sha):
    prefix = "store/" + collection_sha + "/"
    actual = {row["path"][len(prefix):]: row for row in inventory["files"]
              if row["path"].startswith(prefix)}
    require(set(actual) == set(members), "complete installed collection has missing or extra members")
    for name, member in members.items():
        row = actual[name]
        require(all(exact(row[key], member[key]) for key in ("bytes", "sha256", "mode")),
                "installed collection member differs: " + name)
    require(not any(row["path"].startswith(prefix) for row in inventory["directories"]),
            "unexpected directory inside the native flat collection")


def collection(raw, expected, original):
    require(64 <= len(raw) <= MAX_COLLECTION and raw[:8] == b"HIASET01"
            and is_pin(expected) and sha256(raw).hexdigest() == expected,
            "complete collection exceeds Runtime bounds or differs from its pin")
    # The HIASET01 total is 400; each legacy volume separately holds at most 384.
    # Preflight only its bounded partition, then let the original reader verify
    # every member, canonical legacy header, payload and digest without trimming.
    version, volumes, count, manifest, size, payload, reserved = struct.unpack_from("<7Q", raw, 8)
    require(version == 1 and reserved == 0 and size == len(raw)
            and 1 <= volumes <= 4 and volumes <= count <= MAX_COLLECTION_MEMBERS
            and count <= volumes * MAX_COLLECTION_VOLUME_MEMBERS,
            "collection header exceeds the Runtime total or legacy-volume admission profile")
    require(64 + volumes * 64 + count * 73 <= manifest <= min(131072, len(raw)),
            "collection manifest exceeds the unchanged Runtime admission profile")
    volume_rows, first, offset = [], 0, manifest
    for number in range(volumes):
        at = 64 + number * 64
        start, size, declared_first, files = struct.unpack_from("<4Q", raw, at)
        require(start == offset and declared_first == first
                and 1 <= files <= MAX_COLLECTION_VOLUME_MEMBERS and files <= count - first
                and 24 <= size <= MAX_COLLECTION_VOLUME_BYTES and size <= len(raw) - start,
                "collection legacy-volume count or complete partition differs")
        volume_rows.append({"offset": start, "bytes": size, "first_member": first,
                            "files": files, "sha256": raw[at + 32:at + 64].hex()})
        first, offset = first + files, start + size
    require(first == count and offset == len(raw), "collection volumes omit members or bytes")
    members, review = original.collection_members(raw, expected)
    expected_review = {"volumes": volumes, "members": count, "manifest_bytes": manifest,
                       "payload_bytes": payload, "volume_rows": volume_rows}
    require(type(members) is dict and len(members) == count and type(review) is dict
            and wire(review) == wire(expected_review),
            "original collection reader disagrees with the complete bounded partition")
    return members, {"format": "HIASET01", "sha256": expected, "bytes": len(raw),
                     "volumes": volumes, "members": count, "manifest_bytes": manifest,
                     "manifest_sha256": sha256(raw[:manifest]).hexdigest()}


def physical_inventory(runtime, root):
    files, directories = [], []
    def visit(fd, prefix):
        before = os.fstat(fd)
        runtime._hr_owned(before, directory=True)
        names = sorted(os.listdir(fd), key=os.fsencode)
        require(len(names) <= 768 and len(directories) < 768, "directory bound exceeded")
        directories.append({"path": prefix, "physical": list(stamp(before))})
        for name in names:
            relative = name if not prefix else prefix + "/" + name
            runtime._hr_relative(relative)
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=fd)
                try:
                    require(stamp(info) == stamp(os.fstat(child)), "directory replaced")
                    visit(child, relative)
                finally:
                    os.close(child)
            else:
                runtime._hr_owned(info)
                require(len(files) < 768, "file bound exceeded")
                files.append({"path": relative, "physical": list(stamp(info))})
        require(stamp(before) == stamp(os.fstat(fd))
                and names == sorted(os.listdir(fd), key=os.fsencode), "inventory changed")
    visit(root, "")
    return {"files": sorted(files, key=lambda row: row["path"]),
            "directories": sorted(directories, key=lambda row: row["path"])}


def inventory(runtime, root):
    before = physical_inventory(runtime, root)
    value = runtime._hr_inventory(root, time.monotonic() + PROBE_SECONDS)
    require(before == physical_inventory(runtime, root), "installation changed during full inventory")
    for kind in ("files", "directories"):
        require([row["path"] for row in value[kind]] == [row["path"] for row in before[kind]],
                "physical and content inventories differ")
    return value, before


def entry_closure(runtime, raw, rows, collection_sha, catalog_sha, roots):
    config, sections = runtime._hr_entry_sections(raw["entry"])
    release = "store/" + collection_sha
    identity = document(sections[5])
    require(type(identity) is dict and set(identity) == set(PINS)
            and all(is_pin(identity[key]) for key in PINS)
            and wire(identity, True) == sections[5], "native identity is not its closed canonical frame")
    require(sections[0] == b"worker.json\0" and sections[1] == raw["profile"]
            and sections[2] == release.encode() + b"\0"
            and sections[3] == b"evaluate-full-worker-capsule.bin\0"
                + rows["capsule"]["sha256"].encode() + b"\0"
            and sections[4] == raw["launcher"]
            and runtime._hr_capsule_roots(raw["capsule"]) == roots,
            "entry configuration differs from its complete installation closure")
    require(identity["catalog_sha256"] == catalog_sha
            and identity["native_helpers_sha256"] == rows["profile"]["sha256"],
            "native entry identity differs from explicit catalog/profile")
    expected = {"schema": "hepta.hia.evaluate-full-worker.v1",
                "launcher": release + "/hia-agent-evaluate-full-launcher",
                "launcher_sha256": rows["launcher"]["sha256"], "release": release,
                "capsule": "evaluate-full-worker-capsule.bin",
                "capsule_sha256": rows["capsule"]["sha256"]}
    require(document(raw["descriptor"]) == expected, "evaluate-full descriptor closure differs")
    return identity, sha256(config).hexdigest(), sections[5]


def byte_pin(value, raw):
    return (type(value) is dict and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and value["bytes"] >= 0
            and is_pin(value["sha256"]) and value == pin(raw))


def install_process(raw, result_raw, package, package_sha, source, install, roots):
    value = document(raw)
    fields = {"schema", "command", "entry_sha256", "work_timeout_seconds", "observer_timeout_seconds",
              "cleanup_limit_seconds", "started_ns", "production_activated", "executable_memfd_seals",
              "pid", "returncode", "leader_terminal", "process_group_terminal", "terminal",
              "elapsed_ns", "stdout", "stderr"}
    require(type(value) is dict and set(value) == fields, "original successful process fields differ")
    fixed = {"schema": "hepta.hia.typed-current-native-install-observation.v1",
             "work_timeout_seconds": 3600, "observer_timeout_seconds": 3603,
             "cleanup_limit_seconds": 3, "production_activated": False,
             "executable_memfd_seals": 15, "returncode": 0, "leader_terminal": True,
             "process_group_terminal": True, "terminal": True}
    require(all(exact(value[key], item) for key, item in fixed.items()),
            "original process is not a successful complete installation under its original budget")
    require(type(value["pid"]) is int and value["pid"] > 0
            and type(value["started_ns"]) is int and value["started_ns"] > 0
            and type(value["elapsed_ns"]) is int and 0 < value["elapsed_ns"] <= 3603 * 10**9
            and byte_pin(value["stdout"], result_raw) and byte_pin(value["stderr"], b""),
            "original process lifetime or full stream pins differ")
    command = value["command"]
    require(type(command) is list and len(command) == 15 + 2 * len(roots)
            and all(type(word) is str for word in command), "original installation argv shape differs")
    installer, compiler, cold = map(Path, (command[0], command[4], command[6]))
    expected = [str(installer), "--output", str(install), "--compiler", str(compiler),
                "--cold-report", str(cold), "--package", str(package),
                "--package-sha256", package_sha, "--source", str(source),
                "--timeout-seconds", "3600"]
    for root in roots:
        expected.extend(("--readonly-artifact-root", root))
    require(command == expected and installer.name == "hia-worker-install"
            and is_pin(value["entry_sha256"]), "original installation command or entry pin differs")
    return value, installer, compiler, cold


def native_probe(runtime, original, output, command, image, *, stdin=None, anchor=None):
    require(type(command) is list and command and image[:7] == b"\x7fELF\x02\x01\x01",
            "actual held native ELF and original argv required")
    output.mkdir(mode=0o700)
    record = {"schema": "hepta.runtime.worker-snapshot-native-observation.v1",
              "command": command, "entry_sha256": sha256(image).hexdigest(),
              "read_only": True, "worker_dispatched": False, "production_activated": False,
              "work_timeout_seconds": PROBE_SECONDS, "cleanup_limit_seconds": 3}
    child, terminal, primary = None, False, None
    started = time.monotonic_ns()
    record["started_ns"] = started
    try:
        with ExitStack() as stack:
            executable = runtime._hr_seal(image, "hepta-worker-snapshot-read-only", 0o500)
            stack.callback(os.close, executable)
            inherited = [executable]
            environment = {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
            if anchor is not None:
                inherited.append(anchor)
                environment["HEPTA_RUNTIME_WORKER_ENTRY_FD"] = str(anchor)
            source = subprocess.DEVNULL
            if stdin is not None:
                source = runtime._hr_seal(stdin, "hepta-worker-snapshot-collection", 0o400)
                stack.callback(os.close, source)
                record["stdin"] = pin(stdin)
            streams = []
            for name in ("stdout.bin", "stderr.bin"):
                fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                streams.append(stack.enter_context(os.fdopen(fd, "wb")))
            record["executable_memfd_seals"] = 15
            child = subprocess.Popen(command, executable="/proc/self/fd/" + str(executable),
                stdin=source, stdout=streams[0], stderr=streams[1], env=environment,
                close_fds=True, pass_fds=tuple(inherited), start_new_session=True)
            record["pid"] = child.pid
            original._wait_process_group(child, command, started + PROBE_SECONDS * 10**9, PROBE_SECONDS)
            terminal = True
    except BaseException as error:
        primary = error
        record["error"] = type(error).__name__ + ": " + str(error)
        if child is not None and not terminal:
            terminal = original._cleanup_process_group(child, record)
        raise
    finally:
        record.update(returncode=None if child is None else child.returncode,
                      leader_terminal=child is not None and child.returncode is not None,
                      process_group_terminal=terminal,
                      terminal=terminal and child is not None and child.returncode is not None,
                      elapsed_ns=time.monotonic_ns() - started)
        try:
            stream_error = None
            if record["terminal"]:
                for name in ("stdout", "stderr"):
                    try:
                        raw, _ = capture(runtime, output / (name + ".bin"), 4096, single=True, empty=True)
                        record[name] = pin(raw)
                    except BaseException as error:
                        stream_error = error
                        record[name + "_capture_error"] = type(error).__name__ + ": " + str(error)
            write_new(output / "process.json", wire(record, True))
            if stream_error is not None:
                raise stream_error
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("retaining native observation failed: " + repr(error))
    require(record["terminal"] and exact(record["returncode"], 0), "native read-only observation failed")
    stdout, stdout_pin = capture(runtime, output / "stdout.bin", 4096, single=True)
    stderr, _ = capture(runtime, output / "stderr.bin", 4096, single=True, empty=True)
    require(not stderr and byte_pin(record["stdout"], stdout), "native read-only output differs")
    return stdout, record, stdout_pin


def observe(args, report):
    runtime_source, hepta_source = args.runtime_source, args.hepta_source
    install, output, roots = args.installation, args.output, args.artifact_root
    report["sources"] = {
        "runtime": source_identity(runtime_source, args.runtime_revision, args.runtime_tree),
        "hepta": source_identity(hepta_source, args.hepta_revision, args.hepta_tree)}
    component = "src/mcp/runtime/hia_worker_entry.py"
    runtime_raw = source_bytes(runtime_source, args.runtime_revision, component)
    runtime = module(runtime_raw, runtime_source / component, "_snapshot_original_worker_entry")
    paths = [runtime_source, hepta_source, install, output, args.collection,
             args.installation_result, args.installation_process]
    for path in paths:
        runtime._hr_absolute(str(path))
    require(len(roots) <= 32 and len(set(roots)) == len(roots), "artifact root bound or uniqueness differs")
    for root in roots:
        runtime._hr_absolute(root)
        path = Path(root)
        require(path.resolve(strict=True) == path and path.is_dir(), "artifact root is not an ordinary directory")
    evidence_root = install.with_name(install.name + ".native-install-evidence")
    require(args.installation_result == evidence_root / "stdout.bin"
            and args.installation_process == evidence_root / "process.json",
            "use the original installer's unchanged evidence paths")
    protected = [runtime_source, hepta_source, install, evidence_root, *map(Path, roots)]
    require(not any(output.is_relative_to(path) or path.is_relative_to(output) for path in protected)
            and not any(path.is_relative_to(output) for path in (args.collection,)),
            "snapshot output overlaps original inputs or admitted artifact roots")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink(), "fresh canonical output is required; never retry uncertain execution")
    with runtime._hr_root(str(output.parent)) as parent:
        os.mkdir(output.name, 0o700, dir_fd=parent)
    report["output_created"] = True
    report["inputs"], components = [], {}
    def take(path, bound, expected=None, *, single=False, empty=False):
        raw, row = capture(runtime, path, bound, expected=expected, single=single, empty=empty)
        report["inputs"].append(row)
        return raw
    take(Path(__file__).absolute(), 1 << 20, args.observer_sha256, single=True)
    require(take(runtime_source / component, 4 << 20, sha256(runtime_raw).hexdigest(), single=True)
            == runtime_raw, "runtime readback source changed")
    names = ("tools/hia_native_cold_chain.py", "tools/build_hia_native_distribution.py",
             "tools/hia_typed_current_native_install.py", "tools/generate_hia_worker_install_bind.py",
             "tools/build_hia_installed_worker_entry.py", "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    for name in names:
        raw = source_bytes(hepta_source, args.hepta_revision, name)
        components[name] = take(hepta_source / name, 4 << 20, sha256(raw).hexdigest(), single=True)
        require(components[name] == raw, "original native source changed")
    catalog = components["docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"]
    require(is_pin(args.catalog_sha256) and sha256(catalog).hexdigest() == args.catalog_sha256,
            "full source catalog differs from explicit operator pin")
    original = readers(components[names[0]], components[names[1]])
    package = take(args.collection, MAX_COLLECTION, args.collection_sha256, single=True)
    members, package_description = collection(package, args.collection_sha256, original)
    result_raw = take(args.installation_result, 65536, args.installation_result_sha256, single=True)
    process_raw = take(args.installation_process, 1 << 20, args.installation_process_sha256, single=True)
    require(not take(evidence_root / "stderr.bin", 65536, single=True, empty=True),
            "original installation stderr is not empty")
    process, installer, compiler, cold = install_process(process_raw, result_raw, args.collection,
        args.collection_sha256, hepta_source, install, roots)
    for path in (installer, compiler, cold):
        runtime._hr_absolute(str(path))
        require(not path.is_relative_to(output), "snapshot output contains an original build input")
    installer_raw = take(installer, 2 << 20, process["entry_sha256"], single=True)
    member = members.get("hia-worker-install")
    require(member is not None and pin(installer_raw) == {key: member[key] for key in ("bytes", "sha256")}
            and installer_raw[:7] == b"\x7fELF\x02\x01\x01"
            and report["inputs"][-1]["mode"] in (0o500, 0o555, 0o700, 0o755),
            "actual installer is not the original complete collection member")
    take(compiler, 64 << 20, args.compiler_sha256, single=True)
    take(cold, 64 << 20, args.cold_report_sha256, single=True)
    report["installation_process"] = process
    report["collection"] = package_description

    with ExitStack() as stack:
        root = stack.enter_context(runtime._hr_root(str(install)))
        installed, physical = inventory(runtime, root)
        table = {row["path"]: row for row in installed["files"]}
        install_result(result_raw, install, args.collection_sha256, table)
        store_members(installed, members, args.collection_sha256)
        critical = (
            ("entry", "hia-agent-worker", 1 << 20),
            ("profile", "worker.json", 1 << 20),
            ("descriptor", "evaluate-full-worker.json", 1 << 20),
            ("capsule", "evaluate-full-worker-capsule.bin", 2 << 20),
            ("launcher", "store/" + args.collection_sha256 + "/hia-agent-evaluate-full-launcher", 1 << 20))
        rows, held, anchor = {}, {}, None
        for key, name, maximum in critical:
            require(name in table, "critical installed member is absent: " + name)
            fd = runtime._hr_open(root, name)
            stack.callback(os.close, fd)
            before = os.fstat(fd)
            require(key != "entry" or before.st_nlink == 1, "entry anchor must have one link")
            row, raw = runtime._hr_capture(fd, maximum, time.monotonic() + PROBE_SECONDS, True)
            rows[key], held[key] = {"path": name, **row}, raw
            require(raw and rows[key] == table[name], "critical capture differs from full inventory")
            if key in ("entry", "launcher"):
                require(row["mode"] & 0o111, "critical native member is not executable")
            if key == "entry":
                anchor = fd
        identity, configuration_sha, identity_expected = entry_closure(
            runtime, held, rows, args.collection_sha256, args.catalog_sha256, roots)
        verifier_name = "store/" + args.collection_sha256 + "/hia-release-set"
        require(verifier_name in table, "actual complete collection verifier is absent")
        verifier_fd = runtime._hr_open(root, verifier_name)
        stack.callback(os.close, verifier_fd)
        verifier, verifier_raw = runtime._hr_capture(verifier_fd, 2 << 20,
            time.monotonic() + PROBE_SECONDS, True)
        verifier = {"path": verifier_name, **verifier}
        require(verifier == table[verifier_name] and verifier["mode"] & 0o111,
                "actual collection verifier differs from full inventory")
        report["native_observations"] = {}
        identity_raw, observation, _ = native_probe(runtime, original, output / "worker-identity",
            [str(install / "hia-agent-worker"), "--installation-manifest"], held["entry"], anchor=anchor)
        report["native_observations"]["worker_identity"] = observation
        require(identity_raw == identity_expected, "actual native identity differs from captured configuration")
        collection_raw, observation, _ = native_probe(runtime, original, output / "collection-verifier",
            [str(install / verifier_name), "verify", str(install / "store"), args.collection_sha256],
            verifier_raw, stdin=package)
        report["native_observations"]["collection_verifier"] = observation
        receipt = document(collection_raw)
        expected = {"schema": "hepta.hia.release-set-install.v1", **pin(package),
                    "files": len(members), "volumes": package_description["volumes"], "published": False}
        require(type(receipt) is dict and set(receipt) == set(expected)
                and all(exact(receipt[key], value) for key, value in expected.items()),
                "actual complete collection verification receipt differs")
        after, physical_after = inventory(runtime, root)
        require(after == installed and physical_after == physical,
                "actual installation changed across native read-only observations")
        with runtime._hr_root(str(install)) as reopened:
            require(stamp(os.fstat(reopened)) == stamp(os.fstat(root)),
                    "original installation namespace was replaced")
        report["physical_inventory"] = physical
    for item in report["inputs"]:
        recheck(runtime, item)
    source_identity(runtime_source, args.runtime_revision, args.runtime_tree)
    source_identity(hepta_source, args.hepta_revision, args.hepta_tree)
    subject = {"schema": "hepta.hia.worker-release-subject.v1",
        "profile": "linux-x86_64-native-worker-operator-snapshot-v1",
        "selection_kind": "operator-pinned-manifest-v1", "collection": package_description,
        "worker": {"installation_root": str(install), **rows,
                   "entry_configuration_sha256": configuration_sha, "inventory": installed,
                   "inventory_sha256": sha256(wire(installed, True)).hexdigest()},
        "identity": identity, "artifact_roots": roots,
        "profile_overrides": {**identity, "python_executable": str(install / "hia-agent-worker"),
                              "native_helpers_manifest": str(install / "worker.json")},
        "installation_receipt": {"schema": "hepta.hia.native-worker-install.v1", **pin(result_raw)},
        "native_read_only_observations": {"worker_identity": pin(identity_raw),
            "collection_verifier": verifier, "collection_receipt": pin(collection_raw)}}
    subject_raw = wire(subject, True)
    require(0 < len(subject_raw) <= MAX_SUBJECT, "complete subject exceeds the original 1 MiB bound")
    write_new(output / "worker-release-subject.json", subject_raw)
    report.update(status="SNAPSHOT_COMPLETE_NOT_MCP_QUALIFICATION", subject=pin(subject_raw),
                  subject_path=str(output / "worker-release-subject.json"),
                  actual_source_attestation_consumed=True, installation_identity=identity,
                  inventory_files=len(installed["files"]), inventory_directories=len(installed["directories"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta-source", "installation", "collection",
                 "installation-result", "installation-process", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-revision", "runtime-tree", "hepta-revision", "hepta-tree",
                 "collection-sha256", "catalog-sha256", "installation-result-sha256",
                 "installation-process-sha256", "compiler-sha256", "cold-report-sha256",
                 "observer-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--artifact-root", action="append", default=[])
    args = parser.parse_args(argv)
    require(sys.platform == "linux" and os.uname().machine == "x86_64"
            and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "run on the actual Linux x86_64 Worker host with Python -I -S -B")
    for name, value in vars(args).items():
        if name.endswith("_sha256"):
            require(is_pin(value), "an explicit full SHA256 is required: " + name)
    report = {"schema": "hepta.runtime.worker-release-snapshot-observation.v1", "status": "INCOMPLETE",
              "worker_dispatched": False, "worker_lifecycle_qualified": False,
              "production_activated": False, "installation_execution_reperformed": False,
              "source_relation": "explicit_source_identity_and_original_installation_receipt",
              "observer_sha256": args.observer_sha256, "output_created": False,
              "python": list(sys.version_info[:3]), "started_monotonic_ns": time.monotonic_ns()}
    def terminated(signum, frame):
        raise InterruptedError("snapshot observer received signal " + str(signum))
    previous = signal.signal(signal.SIGTERM, terminated)
    try:
        observe(args, report)
    except BaseException as error:
        report["error"] = type(error).__name__ + ": " + str(error)
        report["traceback"] = traceback.format_exc()
    finally:
        signal.signal(signal.SIGTERM, previous)
        report["elapsed_ns"] = time.monotonic_ns() - report["started_monotonic_ns"]
        if report["output_created"]:
            write_new(args.output / "snapshot-observation.json", wire(report, True))
    print(json.dumps({"status": report["status"], "output": str(args.output),
                      "subject": report.get("subject"), "error": report.get("error")}, sort_keys=True))
    return 0 if report["status"] == "SNAPSHOT_COMPLETE_NOT_MCP_QUALIFICATION" else 1


if __name__ == "__main__":
    raise SystemExit(main())

