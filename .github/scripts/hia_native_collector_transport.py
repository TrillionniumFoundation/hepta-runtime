"""Carry complete native evidence by retaining its already uploaded inputs.

This is a transport protocol, not a qualification reader. The original build and
all eleven native shard artifacts remain mandatory. A collector uploads only
its changed/new files and an exact reconstruction map. Receivers read every raw
backing member, reconstruct every original output byte and ordinary mode, and
then run the unchanged original evidence admission and original recipes.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time

SCHEMA = "hepta.runtime.native-complete-transport.v1"
NATIVE = "original-native.json"
BUILD = "native-build.json"
RESULT = "result.json"
TRANSPORT = "transport.json"
GROUPS = {"storage", "batch_planning", "batch_effects", "text", "shell", "view_components",
          "view", "json", "execution", "config", "system"}
MAX_FILES = 1_000_000
MAX_BYTES = 16 << 30
MAX_JSON = 128 << 20
SHA = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def relative(name):
    require(type(name) is str and name and "\\" not in name and "\0" not in name
            and not PurePosixPath(name).is_absolute()
            and all(part not in {"", ".", ".."} for part in name.split("/")), "unsafe relative evidence path")
    return name


def file_identity(value):
    require(type(value) is dict and set(value) == {"bytes", "sha256", "mode"}
            and type(value["bytes"]) is int and 0 <= value["bytes"] <= MAX_BYTES
            and type(value["sha256"]) is str and SHA.fullmatch(value["sha256"])
            and type(value["mode"]) is int and 0 <= value["mode"] <= 0o777,
            "invalid complete-file identity")
    return value


def file_map(value):
    require(type(value) is dict and 0 < len(value) <= MAX_FILES, "invalid complete-file map")
    total = 0
    for name, identity in value.items():
        relative(name); file_identity(identity); total += identity["bytes"]
        require(total <= MAX_BYTES, "complete evidence byte bound exceeded")
    return value


def directory_list(value):
    require(type(value) is list and len(value) <= MAX_FILES and len(value) == len(set(value)),
            "invalid directory inventory")
    for name in value:
        relative(name)
    return set(value)


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Tree:
    """An owned root with held parent bindings and no-follow member reads."""
    def __init__(self, root):
        self.root = Path(root)
        require(self.root.is_absolute() and ".." not in self.root.parts, "absolute owned root required")
        self.fds, self.bindings = [], []
        try:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_DIRECTORY
            self.fds.append(os.open("/", flags))
            for name in self.root.parts[1:]:
                fd = os.open(name, flags, dir_fd=self.fds[-1]); info = os.fstat(fd)
                self.bindings.append((self.fds[-1], name, fd, (info.st_dev, info.st_ino, info.st_mode)))
                self.fds.append(fd)
            self.fd = self.fds[-1]
            require(os.fstat(self.fd).st_uid == os.getuid(), "evidence root is not owned")
            self.check()
        except BaseException:
            self.close(); raise

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()

    def close(self):
        for fd in reversed(self.fds):
            os.close(fd)
        self.fds = []

    def check(self):
        for parent, name, fd, expected in self.bindings:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False); held = os.fstat(fd)
            require((named.st_dev, named.st_ino, named.st_mode) == expected
                    == (held.st_dev, held.st_ino, held.st_mode), "evidence root/ancestor replaced")

    def scan(self):
        self.check(); files, directories = {}, {}; total = 0
        def refuse_walk(error):
            raise error
        for base, dirs, names, directory in os.fwalk(".", topdown=True, onerror=refuse_walk, follow_symlinks=False, dir_fd=self.fd):
            dirs.sort(); names.sort()
            for name in dirs:
                full = (Path(base) / name).as_posix(); relative(full)
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
                        and stat.S_IMODE(info.st_mode) <= 0o777, "nonordinary evidence directory")
                directories[full] = stamp(info)
            for name in names:
                full = (Path(base) / name).as_posix(); relative(full)
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                # The historical ZIP contract transports all ordinary hardlink
                # names as independent complete files. Keep that original scope.
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                        and info.st_nlink >= 1 and stat.S_IMODE(info.st_mode) <= 0o777,
                        "nonordinary evidence member")
                files[full] = stamp(info); total += info.st_size
                require(len(files) + len(directories) <= MAX_FILES and total <= MAX_BYTES,
                        "complete evidence inventory bound exceeded")
        self.check()
        return {"files": files, "directories": directories, "root": stamp(os.fstat(self.fd))}

    @contextmanager
    def parent(self, name, *, create=False):
        parts = relative(name).split("/"); parents, bindings = [], []
        try:
            directory = self.fd
            for part in parts[:-1]:
                if create:
                    try:
                        os.mkdir(part,0o700,dir_fd=directory)
                    except FileExistsError:
                        pass
                child = os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
                info = os.fstat(child)
                require(info.st_uid == os.getuid(), "output parent is not owned")
                bindings.append((directory,part,child,(info.st_dev,info.st_ino,info.st_mode)))
                parents.append(child); directory = child
            yield directory, parts[-1]
            for parent,name,fd,expected in bindings:
                named = os.stat(name,dir_fd=parent,follow_symlinks=False); held = os.fstat(fd)
                require((named.st_dev,named.st_ino,named.st_mode) == expected
                        == (held.st_dev,held.st_ino,held.st_mode), "output parent replaced during publication")
            self.check()
        finally:
            for fd in reversed(parents):
                os.close(fd)

    @contextmanager
    def create_file(self, name):
        with self.parent(name,create=True) as (directory,leaf):
            fd = os.open(leaf,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=directory)
            with os.fdopen(fd,"wb") as stream:
                yield stream
                stream.flush()
                actual = os.fstat(stream.fileno())
                require(stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1 and actual.st_uid == os.getuid()
                        and stamp(actual) == stamp(os.stat(leaf,dir_fd=directory,follow_symlinks=False)),
                        "published output member changed identity")

    def mkdir(self, name):
        with self.parent(name) as (directory,leaf):
            os.mkdir(leaf,0o700,dir_fd=directory)

    def directory_mode(self, name, mode):
        with self.parent(name) as (directory,leaf):
            fd = os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directory)
            try:
                before = os.fstat(fd); os.fchmod(fd,mode); after = os.fstat(fd)
                require((before.st_dev,before.st_ino,before.st_uid) == (after.st_dev,after.st_ino,after.st_uid)
                        and stat.S_IMODE(after.st_mode) == mode
                        and stamp(after) == stamp(os.stat(leaf,dir_fd=directory,follow_symlinks=False)),
                        "restored directory mode or identity differs")
            finally:
                os.close(fd)

    def root_mode(self, mode):
        before = os.fstat(self.fd); os.fchmod(self.fd,mode); after = os.fstat(self.fd)
        require((before.st_dev,before.st_ino,before.st_uid) == (after.st_dev,after.st_ino,after.st_uid)
                and stat.S_IMODE(after.st_mode) == mode, "restored root mode differs")
        parent,name,fd,_ = self.bindings[-1]
        self.bindings[-1] = (parent,name,fd,(after.st_dev,after.st_ino,after.st_mode))
        self.check()

    def read(self, name, *, keep=False, maximum=MAX_BYTES, sink=None, captured=None):
        parts = relative(name).split("/"); parents, bindings = [], []; leaf = None
        try:
            directory = self.fd
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
                info = os.fstat(child)
                require(info.st_uid == os.getuid(), "evidence parent is not owned")
                bindings.append((directory, part, child, (info.st_dev, info.st_ino, info.st_mode)))
                parents.append(child); directory = child
            leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            before = os.fstat(leaf)
            require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid() and before.st_nlink >= 1
                    and stat.S_IMODE(before.st_mode) <= 0o777 and 0 <= before.st_size <= maximum,
                    "complete evidence file kind, owner, mode or size refused")
            require(captured is None or stamp(before) == captured, "captured evidence member replaced")
            digest = hashlib.sha256(); count = 0; blocks = []
            while block := os.read(leaf, 262144):
                count += len(block); require(count <= maximum, "evidence member exceeded complete-byte bound")
                digest.update(block)
                if sink is not None:
                    sink.write(block)
                if keep:
                    blocks.append(block)
            require(count == before.st_size and stamp(os.fstat(leaf)) == stamp(before)
                    == stamp(os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)),
                    "evidence bytes or named file changed during complete FD read")
            for parent, component, fd, expected in bindings:
                named = os.stat(component, dir_fd=parent, follow_symlinks=False); held = os.fstat(fd)
                require((named.st_dev, named.st_ino, named.st_mode) == expected
                        == (held.st_dev, held.st_ino, held.st_mode), "evidence member parent replaced")
            self.check()
            return {"bytes":count, "sha256":digest.hexdigest(), "mode":stat.S_IMODE(before.st_mode)}, b"".join(blocks) if keep else None
        finally:
            if leaf is not None:
                os.close(leaf)
            for fd in reversed(parents):
                os.close(fd)


def write_new(path, raw):
    path = Path(path)
    with Tree(path.parent) as parent:
        with parent.create_file(path.name) as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        os.fsync(parent.fd)


def create_root(path):
    path = Path(path)
    require(path.is_absolute() and path.name not in {"", ".", ".."}, "absolute new owned root required")
    with Tree(path.parent) as parent:
        parent.mkdir(path.name); os.fsync(parent.fd)


def read_json(tree, name):
    identity, raw = tree.read(name, keep=True, maximum=MAX_JSON)
    return identity, strict_json(raw)


def bind(runtime, invocation, prepared, native):
    require(type(runtime) is str and re.fullmatch(r"[0-9a-f]{40}", runtime)
            and type(invocation) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", invocation)
            and type(prepared) is str and SHA.fullmatch(prepared)
            and type(native) is str and SHA.fullmatch(native), "invalid workflow transport binding")
    return {"runtime_source":runtime, "invocation":invocation,
            "prepared_sha256":prepared, "native_sha256":native}


def build_seal(value, binding):
    require(type(value) is dict and set(value) == {"schema","context","files","directories","partitions"}
            and value["schema"] == "hepta.runtime.native-build.v1"
            and type(value["context"]) is dict and value["context"].get("invocation") == binding["invocation"]
            and type(value["partitions"]) is dict and set(value["partitions"]) == GROUPS,
            "original prepared seal binding differs")
    file_map(value["files"]); directory_list(value["directories"])
    require("prepared-report.json" in value["files"] and BUILD not in value["files"]
            and RESULT not in value["files"], "prepared seal member set differs")
    return value


def shard_seal(value, group, binding):
    require(type(value) is dict and set(value) == {"schema","binding","files","directories","report_sha256"}
            and value["schema"] == "hepta.runtime.native-shard.v2"
            and type(value["binding"]) is dict and set(value["binding"]) == {"group","invocation","prepared_sha256","tests"}
            and value["binding"]["group"] == group and value["binding"]["invocation"] == binding["invocation"]
            and value["binding"]["prepared_sha256"] == binding["prepared_sha256"]
            and type(value["binding"]["tests"]) is list and value["binding"]["tests"]
            and type(value["report_sha256"]) is str and SHA.fullmatch(value["report_sha256"]),
            "original shard seal binding differs")
    file_map(value["files"]); directory_list(value["directories"])
    return value


def native_seal(value, binding):
    require(type(value) is dict and set(value) == {"schema","context","files","directories","groups"}
            and value["schema"] == "hepta.runtime.original-native.v1"
            and type(value["context"]) is dict and value["context"].get("invocation") == binding["invocation"]
            and type(value["groups"]) is dict and len(value["groups"]) == 8,
            "original native seal binding differs")
    file_map(value["files"]); directory_list(value["directories"])
    require(NATIVE not in value["files"] and RESULT not in value["files"]
            and "original-native-report.json" in value["files"], "native seal member set differs")
    return value


def retained_inputs(tree, binding):
    """Read the actual retained producer seals; never infer content from a name."""
    build_pin, value = read_json(tree, BUILD); build = build_seal(value, binding)
    require(build_pin["sha256"] == binding["prepared_sha256"], "original prepared seal SHA differs")
    prefix = binding["runtime_source"] + "-" + binding["invocation"]
    backings = {"build": {"artifact_name":"hia-native-build-" + prefix,
                           "seal_identity":build_pin, "report_identity":build["files"]["prepared-report.json"]}}
    available = {name:("build",name,identity) for name,identity in build["files"].items()}
    available[BUILD] = ("build",BUILD,build_pin)
    for group in sorted(GROUPS):
        folder = "qualification-shards/" + group + "/"
        seal_pin, value = read_json(tree, folder + "shard.json"); seal = shard_seal(value, group, binding)
        report_pin, _ = tree.read(folder + "shard-report.json")
        require(report_pin["sha256"] == seal["report_sha256"], "retained native shard report differs")
        backings[group] = {"artifact_name":"hia-native-shard-" + prefix + "-" + group,
                           "seal_identity":seal_pin, "report_identity":report_pin}
        for name, identity in seal["files"].items():
            if name in available:
                require(available[name][2] == identity, "original backing members conflict")
            else:
                available[name] = (group, "data/" + name, identity)
        available[folder + "shard.json"] = (group,"shard.json",seal_pin)
        available[folder + "shard-report.json"] = (group,"shard-report.json",report_pin)
    return backings, available


def pack(source, destination, binding):
    started = time.monotonic(); source, destination = Path(source), Path(destination)
    require(source.is_absolute() and destination.is_absolute()
            and not destination.is_relative_to(source), "transport output may not change its source tree")
    create_root(destination)
    with Tree(source) as tree, Tree(destination) as payload:
        seal_pin, value = read_json(tree, NATIVE); seal = native_seal(value, binding)
        require(seal_pin["sha256"] == binding["native_sha256"], "original native seal SHA differs")
        result_pin, _ = tree.read(RESULT)
        expected = {**seal["files"], NATIVE:seal_pin, RESULT:result_pin}
        file_map(expected)
        captured = tree.scan()
        require(set(captured["files"]) == set(expected)
                and set(captured["directories"]) == directory_list(seal["directories"]),
                "collector has extra or missing original members")
        backings, available = retained_inputs(tree, binding)
        references = {}; payload_bytes = 0; payload_count = 0; reused_bytes = 0
        for name, wanted in sorted(expected.items()):
            reusable = available.get(name)
            if reusable is not None and reusable[2] == wanted:
                actual, _ = tree.read(name, captured=captured["files"][name])
                references[name] = [reusable[0], reusable[1]]; reused_bytes += actual["bytes"]
            else:
                with payload.create_file("payload/"+name) as stream:
                    actual, _ = tree.read(name, sink=stream, captured=captured["files"][name])
                    stream.flush(); os.fsync(stream.fileno())
                references[name] = ["payload", name]
                payload_count += 1; payload_bytes += actual["bytes"]
            require(actual == wanted, "collector complete file bytes or mode changed: " + name)
        require(tree.scan() == captured, "collector membership or metadata changed during transport")
        manifest = {"schema":SCHEMA, "binding":binding, "native_seal_identity":seal_pin,
                    "result_identity":result_pin, "backings":backings, "references":references,
                    "directory_modes":{name:stat.S_IMODE(row[3]) for name,row in captured["directories"].items()},
                    "root_mode":stat.S_IMODE(captured["root"][3]),
                    "complete_files":len(expected), "complete_bytes":sum(row["bytes"] for row in expected.values())}
        raw = encoded(manifest); require(len(raw) <= MAX_JSON, "transport manifest exceeds complete-byte bound")
        write_new(destination / TRANSPORT, raw)
        with Tree(destination) as carried:
            transport_pin, readback = carried.read(TRANSPORT, keep=True, maximum=MAX_JSON)
            require(readback == raw, "complete transport manifest readback differs")
            for name, reference in references.items():
                if reference[0] == "payload":
                    actual, _ = carried.read("payload/" + name)
                    require((actual["bytes"],actual["sha256"]) == (expected[name]["bytes"],expected[name]["sha256"]),
                            "complete delta payload readback differs")
        require(tree.scan() == captured, "collector source changed before successful transport publication")
    return {"status":"TRANSPORT_PACK_COMPLETE", "transport_sha256":transport_pin["sha256"],
            "complete_files":len(expected), "complete_bytes":manifest["complete_bytes"],
            "payload_files":payload_count, "payload_bytes":payload_bytes, "reused_files":len(expected)-payload_count,
            "reused_bytes":reused_bytes, "required_backing_artifacts":len(backings),
            "all_original_bytes_retained":True, "whole_runtime_qualified":False,
            "seconds":time.monotonic()-started}


def require_bytes(actual, expected):
    require((actual["bytes"], actual["sha256"]) == (expected["bytes"],expected["sha256"]),
            "complete backing file bytes differ")


def backing_plan(tree, key, descriptor, binding):
    require(type(descriptor) is dict and set(descriptor) == {"artifact_name","seal_identity","report_identity"},
            "backing descriptor differs")
    file_identity(descriptor["seal_identity"]); file_identity(descriptor["report_identity"])
    prefix = binding["runtime_source"] + "-" + binding["invocation"]
    if key == "build":
        require(descriptor["artifact_name"] == "hia-native-build-" + prefix, "wrong original build artifact")
        actual, value = read_json(tree, BUILD); require_bytes(actual, descriptor["seal_identity"])
        require(actual["sha256"] == binding["prepared_sha256"], "original prepared seal identity differs")
        seal = build_seal(value,binding)
        require(descriptor["report_identity"] == seal["files"]["prepared-report.json"], "original prepared report identity differs")
        files = {**seal["files"], BUILD:descriptor["seal_identity"], RESULT:descriptor["report_identity"]}
        directories = directory_list(seal["directories"])
    else:
        require(key in GROUPS and descriptor["artifact_name"] == "hia-native-shard-" + prefix + "-" + key,
                "wrong original shard artifact")
        actual, value = read_json(tree, "shard.json"); require_bytes(actual, descriptor["seal_identity"])
        seal = shard_seal(value,key,binding)
        require(descriptor["report_identity"]["sha256"] == seal["report_sha256"], "original shard report identity differs")
        files = {"data/"+name:identity for name,identity in seal["files"].items()}
        files.update({"shard.json":descriptor["seal_identity"], "shard-report.json":descriptor["report_identity"]})
        directories = {"data", *("data/"+name for name in directory_list(seal["directories"]))}
    file_map(files)
    return files, directories


def restore(carried, backings_root, destination, binding, expected_sha):
    started = time.monotonic(); destination, backings_root = Path(destination), Path(backings_root)
    require(destination.is_absolute() and not destination.is_relative_to(Path(carried))
            and not destination.is_relative_to(backings_root), "restoration may not modify a transport input tree")
    require(type(expected_sha) is str and SHA.fullmatch(expected_sha), "explicit original transport SHA required")
    with Tree(carried) as delta, Tree(backings_root) as inputs:
        require(set(os.listdir(inputs.fd)) == {"build","shards"}, "original artifact roots are missing or unexpected")
        prefix = binding["runtime_source"] + "-" + binding["invocation"]
        with Tree(backings_root/"shards") as shard_roots:
            require(set(os.listdir(shard_roots.fd)) == {"hia-native-shard-"+prefix+"-"+group for group in GROUPS},
                    "native artifact collection is missing or duplicated")
            shard_roots.check()
        backing_snapshot = inputs.scan()
        manifest_pin, manifest = read_json(delta, TRANSPORT)
        require(manifest_pin["sha256"] == expected_sha, "workflow-pinned transport manifest differs")
        require(type(manifest) is dict and set(manifest) == {"schema","binding","native_seal_identity","result_identity",
                "backings","references","directory_modes","root_mode","complete_files","complete_bytes"}
                and manifest["schema"] == SCHEMA and manifest["binding"] == binding,
                "complete transport schema or workflow binding differs")
        file_identity(manifest["native_seal_identity"]); file_identity(manifest["result_identity"])
        require(type(manifest["backings"]) is dict and set(manifest["backings"]) == {"build",*GROUPS},
                "transport omitted an original backing artifact")
        seal_pin, value = read_json(delta,"payload/"+NATIVE); require_bytes(seal_pin,manifest["native_seal_identity"])
        require(seal_pin["sha256"] == binding["native_sha256"], "original native seal differs after transport")
        seal = native_seal(value,binding)
        expected = {**seal["files"], NATIVE:manifest["native_seal_identity"], RESULT:manifest["result_identity"]}
        file_map(expected)
        require(type(manifest["complete_files"]) is int and manifest["complete_files"] == len(expected)
                and type(manifest["complete_bytes"]) is int
                and manifest["complete_bytes"] == sum(row["bytes"] for row in expected.values()), "complete transport totals differ")
        references = manifest["references"]
        require(type(references) is dict and set(references) == set(expected), "transport omits or adds a sealed member")
        reverse = {}; payload_files = {TRANSPORT:manifest_pin}
        for name, reference in references.items():
            relative(name)
            require(type(reference) is list and len(reference) == 2 and type(reference[0]) is str
                    and reference[0] in {"payload","build",*GROUPS}, "invalid complete-member reference")
            relative(reference[1]); key = tuple(reference)
            require(key not in reverse, "multiple output names alias one backing member")
            reverse[key] = name
            if reference[0] == "payload":
                require(reference[1] == name, "delta payload name is not its original member")
                payload_files["payload/"+name] = expected[name]
        require(references[NATIVE] == ["payload",NATIVE] and references[RESULT] == ["payload",RESULT],
                "collector seal and result must be actual complete retained payloads")
        directories = manifest["directory_modes"]
        require(type(directories) is dict and set(directories) == directory_list(seal["directories"])
                and all(type(mode) is int and 0 <= mode <= 0o777 for mode in directories.values())
                and type(manifest["root_mode"]) is int and 0 <= manifest["root_mode"] <= 0o777,
                "complete output directory modes differ")
        delta_snapshot = delta.scan()
        payload_dirs = {"payload"}
        for name in payload_files:
            parent = PurePosixPath(name).parent
            while str(parent) != ".":
                payload_dirs.add(str(parent)); parent = parent.parent
        require(set(delta_snapshot["files"]) == set(payload_files)
                and set(delta_snapshot["directories"]) <= payload_dirs, "delta transport has extra or missing members")
        create_root(destination)
        with Tree(destination) as created:
            for name in sorted(directories, key=lambda name:(name.count("/"),name)):
                created.mkdir(name)
        written = set(); backing_counts = {}

        def consume(tree, snapshot, source_key, files, allowed_dirs):
            require(set(snapshot["files"]) == set(files) and set(snapshot["directories"]) <= allowed_dirs,
                    "original backing artifact has omitted or undeclared members")
            for member, wanted in sorted(files.items()):
                target_name = reverse.get((source_key,member))
                if target_name is None:
                    actual, _ = tree.read(member,captured=snapshot["files"][member])
                else:
                    require(target_name not in written, "output member would be overwritten")
                    with Tree(destination) as target, target.create_file(target_name) as stream:
                        actual, _ = tree.read(member,sink=stream,captured=snapshot["files"][member])
                        stream.flush()
                        require_bytes(actual,expected[target_name])
                        os.fchmod(stream.fileno(),expected[target_name]["mode"])
                    written.add(target_name)
                require_bytes(actual,wanted)
            require(tree.scan() == snapshot, "backing artifact membership or metadata changed during full read")
            backing_counts[source_key] = {"files":len(files),"bytes":sum(row["bytes"] for row in files.values())}

        for key, descriptor in sorted(manifest["backings"].items()):
            require(type(descriptor) is dict and type(descriptor.get("artifact_name")) is str,
                    "invalid artifact selection")
            relative(descriptor["artifact_name"])
            require("/" not in descriptor["artifact_name"], "artifact name crossed a directory boundary")
            root = backings_root/"build" if key == "build" else backings_root/"shards"/descriptor["artifact_name"]
            with Tree(root) as tree:
                files, allowed_dirs = backing_plan(tree,key,descriptor,binding)
                snapshot = tree.scan(); consume(tree,snapshot,key,files,allowed_dirs)
        # Payload references are rooted below payload/, whereas the transport
        # manifest is independently consumed and never installed in the corpus.
        for member, wanted in sorted(payload_files.items()):
            if member == TRANSPORT:
                actual, _ = delta.read(member,captured=delta_snapshot["files"][member]); require_bytes(actual,wanted)
                continue
            name = member.removeprefix("payload/")
            require(name not in written, "payload would replace an existing output member")
            with Tree(destination) as target, target.create_file(name) as stream:
                actual, _ = delta.read(member,sink=stream,captured=delta_snapshot["files"][member])
                stream.flush(); require_bytes(actual,wanted); os.fchmod(stream.fileno(),wanted["mode"])
            written.add(name)
        require(delta.scan() == delta_snapshot and written == set(expected), "delta or restored membership changed")
        # Read every reconstructed physical file again. Original qualified
        # readers still run after this transport gate and are not replaced here.
        with Tree(destination) as reconstructed:
            captured = reconstructed.scan()
            require(set(captured["files"]) == set(expected) and set(captured["directories"]) == set(directories),
                    "restored original directory has extra or missing members")
            for name,wanted in sorted(expected.items()):
                actual, _ = reconstructed.read(name,captured=captured["files"][name])
                require(actual == wanted, "reconstructed complete bytes or mode differ")
            require(reconstructed.scan() == captured, "reconstructed corpus changed during full readback")
        with Tree(destination) as modes:
            for name in sorted(directories,key=lambda name:(name.count("/"),name),reverse=True):
                modes.directory_mode(name,directories[name])
            modes.root_mode(manifest["root_mode"])
        require(inputs.scan() == backing_snapshot, "original backing collection changed during restoration")
    return {"status":"TRANSPORT_RESTORED_COMPLETE", "transport_sha256":expected_sha,
            "complete_files":len(expected), "complete_bytes":manifest["complete_bytes"],
            "backings_fully_read":backing_counts, "all_original_bytes_restored":True,
            "original_readers_still_required":True, "whole_runtime_qualified":False,
            "seconds":time.monotonic()-started}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=("pack","restore"))
    parser.add_argument("--runtime-source",required=True); parser.add_argument("--invocation",required=True)
    parser.add_argument("--prepared-sha256",required=True); parser.add_argument("--native-sha256",required=True)
    parser.add_argument("--source",type=Path,required=True); parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--backings",type=Path); parser.add_argument("--expected-sha256")
    parser.add_argument("--github-output",type=Path); parser.add_argument("--report",type=Path,required=True)
    args = parser.parse_args(); result = {"status":"HOLD", "whole_runtime_qualified":False}
    try:
        binding = bind(args.runtime_source,args.invocation,args.prepared_sha256,args.native_sha256)
        if args.phase == "pack":
            result = pack(args.source,args.output,binding)
        else:
            require(args.backings is not None and args.expected_sha256 is not None, "restore requires all original backings and exact manifest SHA")
            result = restore(args.source,args.backings,args.output,binding,args.expected_sha256)
        if args.github_output:
            with args.github_output.open("a") as stream:
                stream.write("transport_sha256=" + result["transport_sha256"] + "\n")
    except BaseException as error:
        result["status"] = "HOLD"
        result["error"] = {"type":type(error).__name__,"message":str(error)}
    write_new(args.report,encoded(result))
    print(json.dumps(result,sort_keys=True))
    return 0 if result["status"] != "HOLD" else 1


if __name__ == "__main__":
    raise SystemExit(main())
