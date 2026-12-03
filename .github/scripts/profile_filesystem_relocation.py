"""Profile the archived original relocation child in a new private directory.

This is an independent diagnostic. It does not rerun the 42 refusals or the
two-child qualification, change their 180-second budget, or reclassify their
failed original invocation. All restored bytes come from the fixed original
artifact, never from a guessed historical checkout.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import cProfile
import gzip
import hashlib
import io
import json
import marshal
import os
from pathlib import Path
import pstats
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
from unittest import mock

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
ORIGINAL_RUN = 47030073133
ORIGINAL_JOB = 144010113543
ORIGINAL_HEAD = "48324186091367f444ad9a88691bbe179b6ddee3"
ARTIFACT_ID = 15687181188
ARTIFACT_SIZE = 1193222764
ARTIFACT_SHA256 = "8d4247862957e7709dcc13e139532f21b2ec569dd1b106e408a68a08f652c831"
CHILD_SECONDS = 180
CLEANUP_SECONDS = 3
OBSERVER_SECONDS = 1200
PREFIX = "filesystem-public/original-controls/relocated-two"
BASELINE_PREFIX = "filesystem-public/original-controls/relocation-1/"
SUBTREE = {"members": 2608, "regular_files": 1811, "regular_bytes": 571441377,
           "directories": 797,
           "sha256": "91f58cfe49738d125c2eb08fb61daeff1f9db84bb792e740cb3475298ac5a48a"}
INVENTORY = {"rows": 110289, "bytes": 59521652,
             "sha256": "3ca5df3604bce30f8a99fb2f840cd3073a5ebc905ae7f817b0f6a5d3d13fa9dd"}
MAPPING = {"bytes": 595096,
           "sha256": "1c2129dd499cf50b6e86c721329ecaec68c291b44387e92ac0e25281532600d8"}
HELPER = {"bytes": 51406,
          "sha256": "1df3f15e71d7d5289b16ed4c924eb2fdfdcad0f2884d67d6e9bf81f64a079674",
          "git_blob": "57c889e6cd9b1980248c48ba1d3d93e0a1c727b7"}
READER = {"bytes": 28599,
          "sha256": "92507df915f6da06e689c2f2a9e35ab887fb58ef3f756a49ad047853d15c25ce",
          "git_blob": "d670afc6342f91af1d4a0fe4b7c55e8ee232c257"}
BINDINGS = {"bytes":10337,"sha256":"91c145b5849958ba65f21cacae7de746bf160b9baf1c55478d92360bed050e50","git_blob":"54594ee6fc12671dcf0e24d5155e374fbc48e76f"}
ADMISSION = [{"name":"strict_transport.py","path":"tests/hia_native/filesystem_public/strict_transport.py","bytes":12728,"sha256":"59e116742d70b64180d37010de717fef17257fd8908d734e38e44d9e53e7c8c7","git_blob":"b365f9d1b6dffd9659a37408530a76a28c620256"},{"name":"test_native_evidence.py","path":"tests/hia_native/filesystem_public/test_native_evidence.py","bytes":33908,"sha256":"48cf4f1cd230d7a3662d9e0d60dad8013efefbc67f77fff2dab718de3afdd7e3","git_blob":"b3912e08c5471fdd81cb55e137a192121b1b280a"},{"name":"strict_observations.py","path":"tests/hia_native/filesystem_public/strict_observations.py","bytes":25695,"sha256":"e9fa3f1914a45adddc30477eec97117cc400d2c5b4bbec025621284d54cc1a11","git_blob":"f066e8d91c2ad196454cb12ddba42158102342ce"},{"name":"strict_native.py","path":"tests/hia_native/filesystem_public/strict_native.py","bytes":9282,"sha256":"402d1f76c81d52471b972e9862db8ae807720c69d9bc3377fe65ee36628d6884","git_blob":"ee522549da23c4d80d4b419b59da7143ec5ef2c1"},{"name":"strict_original.py","path":"tests/hia_native/filesystem_public/strict_original.py","bytes":28638,"sha256":"f82764284e8f5be04e1ee84696198ffb957741ef540717d33dd75139b09f4f9c","git_blob":"2243edbb5bc8c3e29dd5d421c3e0ea07ededba37"},{"name":"strict_native_provenance.py","path":"tests/hia_native/filesystem_public/strict_native_provenance.py","bytes":9330,"sha256":"c261512ef165797a383155a002718a92e22cd12ff4254a9019cc6ccd871db1e5","git_blob":"4fbc2017b3e2262331dba06302532d53461bbed5"},{"name":"strict_trace.py","path":"tests/hia_native/filesystem_public/strict_trace.py","bytes":39514,"sha256":"e297acaeba3e6eb95cfbdae35dfbe13e25f31a439326edd050c354bb6080e03a","git_blob":"ab295ef8b41d20b87672a9147af022a649dd9bc3"},{"name":"strict_fixture.py","path":"tests/hia_native/filesystem_public/strict_fixture.py","bytes":12567,"sha256":"252dfe38fe6f02ab23aebd921f18634171f01226ddb98f10867da8d22e751a3e","git_blob":"bf4a19143d0906c853009801bc83bb79e03c0a06"}]
BASELINES = {
    "EVIDENCE.json": {"bytes": 11940869,
        "sha256": "52abcefc3e1214671538323d0c015c06774dddf49a51ec20d74637012c67559a"},
    "NATIVE-EVIDENCE.json": {"bytes": 2347429,
        "sha256": "0206c8765ab5e05d30c2d62d083359a89f9da35de36962bcd13b16e7150473f7"},
    "stdout.bin": {"bytes": 181,
        "sha256": "9d51f16f6179fa0b6fdf9ed7d5742573230b72064b974a8d33d3f39ccb30c84d"},
    "stderr.bin": {"bytes": 0,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
}
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def remaining(deadline):
    value = deadline - time.monotonic()
    require(value > 0, "same diagnostic deadline exhausted")
    return value


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       allow_nan=False, separators=(",", ":")) + "\n").encode()


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def exact(raw, expected, label):
    require(digest(raw) == {"bytes": expected["bytes"], "sha256": expected["sha256"]},
            label + " complete bytes differ")
    if "git_blob" in expected:
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                == expected["git_blob"], label + " Git object differs")
    return raw


def strict_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def safe_relative(relative, *, root=False):
    require(type(relative) is str and "\0" not in relative and not relative.startswith("/"),
            "invalid restored relative name")
    if root and relative == "":
        return ()
    parts = tuple(relative.split("/"))
    require(bool(parts) and all(part not in ("", ".", "..") for part in parts),
            "restored path escape")
    return parts


@contextmanager
def held_file(path, *, maximum=None):
    """Hold every ancestor descriptor and use the same regular leaf for all reads."""
    path = Path(path).absolute()
    require(path.is_absolute() and all(p not in (".", "..") for p in path.parts[1:]),
            "noncanonical held path")
    dirs, links = [], []
    leaf = None
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        dirs.append(fd)
        for name in path.parts[1:-1]:
            named = os.stat(name, dir_fd=dirs[-1], follow_symlinks=False)
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=dirs[-1])
            require((named.st_dev, named.st_ino) ==
                    (os.fstat(child).st_dev, os.fstat(child).st_ino),
                    "held parent changed before admission")
            links.append((dirs[-1], name, child))
            dirs.append(child)
        named = os.stat(path.name, dir_fd=dirs[-1], follow_symlinks=False)
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                       dir_fd=dirs[-1])
        before = os.fstat(leaf)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.geteuid() and stamp(named) == stamp(before),
                "held file must be owned, regular, and single-link")
        if maximum is not None:
            require(before.st_size <= maximum, "held file exceeds exact bound")
        with os.fdopen(leaf, "rb", closefd=False) as stream:
            yield stream, before
            require(stamp(os.fstat(leaf)) == stamp(before)
                    and stamp(os.stat(path.name, dir_fd=dirs[-1], follow_symlinks=False)) == stamp(before),
                    "held file changed during observation")
            for parent, name, child in reversed(links):
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                require(stat.S_ISDIR(current.st_mode)
                        and (current.st_dev, current.st_ino) ==
                        (os.fstat(child).st_dev, os.fstat(child).st_ino),
                        "held ancestor was renamed or replaced")
    finally:
        if leaf is not None:
            os.close(leaf)
        for fd in reversed(dirs):
            os.close(fd)


def read_raw(path, expected=None, *, maximum=64 << 20):
    with held_file(path, maximum=maximum) as (stream, before):
        raw = stream.read(maximum + 1)
        require(len(raw) == before.st_size and len(raw) <= maximum, "held read extent differs")
    return exact(raw, expected, str(path)) if expected is not None else raw


def pin_file(path, deadline=None):
    with held_file(path) as (stream, before):
        count, hashed = 0, hashlib.sha256()
        while True:
            if deadline is not None:
                remaining(deadline)
            raw = stream.read(1 << 20)
            if not raw:
                break
            count += len(raw)
            hashed.update(raw)
        require(count == before.st_size, "full file extent changed")
        value = {"bytes": count, "sha256": hashed.hexdigest()}
    return value


def new_bytes(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)
    try:
        view = memoryview(raw)
        while view:
            size = os.write(fd, view)
            require(size > 0, "short durable write")
            view = view[size:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    with held_file(path) as (stream, unused):
        require(stream.read() == raw, "durable bytes changed")
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return digest(raw)


def save(path, value):
    return new_bytes(path, canonical(value))


def load_dependencies():
    here = Path(__file__).absolute().parent
    helper_raw = read_raw(here / "read_filesystem_failure.py", HELPER)
    read_raw(here / "read_hia_native_artifact.py", READER)
    bindings_raw = read_raw(here / "original-bindings.json", BINDINGS)
    bindings = strict_json(bindings_raw)
    require(bindings["pins"] == ADMISSION
            and bindings["bundle"]["complete_inventory_jsonl_sha256"] == SUBTREE["sha256"],
            "fixed original source bindings changed")
    helper = types.ModuleType("fixed_failure_reader")
    helper.__file__ = str(here / "read_filesystem_failure.py")
    exec(compile(helper_raw, helper.__file__, "exec", dont_inherit=True), helper.__dict__)
    reader = helper.load_original()
    require(reader.PARSER_VERSION == "3.6.0" and reader.PARSER_BACKEND == "python",
            "original full reader parser differs")
    restore, inverse = derive_scanner(helper, helper_raw.decode())
    return helper, reader, restore, inverse


class PrivateTree:
    """Only create ordinary files under an owned, new, held-directory tree."""
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.root_id = (os.fstat(self.fd).st_dev, os.fstat(self.fd).st_ino)
        self.directories = {""}
        self.files = {}
        self.modes = {}

    def parent(self, parts):
        current = os.dup(self.fd)
        prefix = []
        try:
            for part in parts:
                prefix.append(part)
                relative = "/".join(prefix)
                try:
                    os.mkdir(part, 0o700, dir_fd=current)
                    self.directories.add(relative)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=current)
                require(os.fstat(child).st_uid == os.geteuid(), "restored directory owner differs")
                os.close(current)
                current = child
            return current
        except BaseException:
            os.close(current)
            raise

    def directory(self, relative, mode):
        parts = safe_relative(relative, root=True)
        fd = self.parent(parts)
        os.close(fd)
        self.modes[relative] = mode

    def open_writer(self, relative, mode, size):
        parts = safe_relative(relative)
        require(relative not in self.files, "duplicate private restored file")
        parent = self.parent(parts[:-1])
        try:
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=parent)
        finally:
            os.close(parent)
        return RawWriter(self, relative, fd, mode, size)

    def check_root(self):
        named = self.root.lstat()
        require(stat.S_ISDIR(named.st_mode) and named.st_uid == os.geteuid()
                and (named.st_dev, named.st_ino) == self.root_id,
                "private copied root replaced")

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def finish_modes(self):
        for relative in sorted(self.modes, key=lambda name: -len(name.split("/"))):
            fd = self.parent(safe_relative(relative, root=True))
            try:
                os.fchmod(fd, self.modes[relative])
                os.fsync(fd)
            finally:
                os.close(fd)
        self.check_root()


class RawWriter:
    def __init__(self, tree, relative, fd, mode, size):
        self.tree, self.relative, self.fd = tree, relative, fd
        self.mode, self.size = mode, size
        self.actual, self.hashed, self.closed = 0, hashlib.sha256(), False

    def write(self, raw):
        self.actual += len(raw)
        require(self.actual <= self.size, "restored payload exceeds declared size")
        self.hashed.update(raw)
        view = memoryview(raw)
        while view:
            count = os.write(self.fd, view)
            require(count > 0, "restored payload short write")
            view = view[count:]

    def close(self):
        if self.closed:
            return
        try:
            os.fchmod(self.fd, self.mode)
            os.fsync(self.fd)
        finally:
            os.close(self.fd)
            self.closed = True
        require(self.actual == self.size, "restored payload was truncated")
        self.tree.files[self.relative] = {
            "bytes": self.actual, "sha256": self.hashed.hexdigest(), "mode": self.mode}


class CopySink:
    def __init__(self, root, deadline):
        self.root, self.deadline = Path(root), deadline
        self.bundle = PrivateTree(self.root / "relocated-two")
        self.baseline = PrivateTree(self.root / "baseline")
        self.rows, self.subhash = [], hashlib.sha256()
        self.original_root = None
        self.actual = {"members": 0, "regular_files": 0, "regular_bytes": 0, "directories": 0}
        self.baseline_rows = {}

    def selected(self, name):
        return name.startswith(PREFIX + "/")

    def begin(self, name, regular, directory, size, mode, linkname):
        remaining(self.deadline)
        if name == PREFIX:
            require(directory and not regular and size == 0 and not linkname
                    and mode == mode & 0o777, "original relocation root type differs")
            self.bundle.directory("", mode)
            return None
        selected = self.selected(name)
        baseline = name.startswith(BASELINE_PREFIX) and name[len(BASELINE_PREFIX):] in BASELINES
        if not selected and not baseline:
            return None
        require(not linkname and mode == mode & 0o777, "selected member has special authority")
        require(regular or directory, "selected subtree contains a link or special file")
        tree = self.bundle if selected else self.baseline
        relative = name[len(PREFIX):].lstrip("/") if selected else name[len(BASELINE_PREFIX):]
        if directory:
            require(selected and size == 0, "baseline or directory type differs")
            tree.directory(relative, mode)
            return None
        require(size >= 0 and size <= SUBTREE["regular_bytes"], "selected ordinary file exceeds closed copy bound")
        return tree.open_writer(relative, mode, size)

    def finish(self, row):
        remaining(self.deadline)
        name = row["member"]
        if name == PREFIX:
            require(self.original_root is None and row["directory"] and not row["regular"],
                    "original relocation root is missing, duplicated, or not a directory")
            self.original_root = row
        elif self.selected(name):
            self.rows.append(row)
            self.subhash.update(canonical(row))
            self.actual["members"] += 1
            self.actual["regular_files"] += int(row["regular"])
            self.actual["directories"] += int(row["directory"])
            self.actual["regular_bytes"] += row["size"] if row["regular"] else 0
        elif name.startswith(BASELINE_PREFIX) and name[len(BASELINE_PREFIX):] in BASELINES:
            relative = name[len(BASELINE_PREFIX):]
            require(row["regular"] and row["full_content_read"]
                    and {"bytes": row["size"], "sha256": row["sha256"]} == BASELINES[relative],
                    "original relocation baseline differs")
            self.baseline_rows[relative] = row

    def validate(self, full_inventory):
        require(full_inventory["rows"] == INVENTORY["rows"]
                and full_inventory["raw"] == {k: INVENTORY[k] for k in ("bytes", "sha256")},
                "complete original Unix inventory differs")
        require(self.actual == {k: SUBTREE[k] for k in self.actual}
                and self.subhash.hexdigest() == SUBTREE["sha256"],
                "complete original relocation subtree inventory differs")
        require(set(self.baseline.files) == set(BASELINES)
                and set(self.baseline_rows) == set(BASELINES),
                "complete original baseline set differs")
        require(set(self.bundle.files) == {row["member"][len(PREFIX) + 1:]
                    for row in self.rows if row["regular"]},
                "restored regular file set differs from entire original subtree")
        expected_dirs = {row["member"][len(PREFIX):].lstrip("/")
                         for row in self.rows if row["directory"]}
        require(self.original_root is not None, "original relocation root was not read")
        require(self.bundle.directories == expected_dirs | {""},
                "restored directory set differs from entire original subtree")
        self.bundle.finish_modes()
        self.baseline.finish_modes()
        return {**self.actual, "sha256": self.subhash.hexdigest(),
                "original_special_members": 0, "links_followed": False,
                "inventory_scope": "original descendants only; original root separately retained",
                "original_root": self.original_root}

    def verify_physical(self):
        actual = {}
        for tree in (self.bundle, self.baseline):
            tree.check_root()
            for relative, expected in sorted(tree.files.items()):
                remaining(self.deadline)
                path = tree.root / relative
                with held_file(path, maximum=expected["bytes"]) as (stream, before):
                    hashed, count = hashlib.sha256(), 0
                    for raw in iter(lambda: stream.read(1 << 20), b""):
                        remaining(self.deadline)
                        hashed.update(raw)
                        count += len(raw)
                    require({"bytes": count, "sha256": hashed.hexdigest()} ==
                            {k: expected[k] for k in ("bytes", "sha256")}
                            and stat.S_IMODE(before.st_mode) == expected["mode"],
                            "restored full physical bytes or mode differ")
                actual[tree.root.name + "/" + relative] = expected
            tree.check_root()
        remaining(self.deadline)
        return digest(canonical(actual))

    def close(self):
        self.bundle.close()
        self.baseline.close()


def derive_scanner(helper, raw):
    start = raw.index("def scan_tar(")
    end = raw.index("\ndef reap_owned_decoder(", start)
    original = raw[start:end]
    changes = [
        ("def scan_tar(reader, source, output, retained, deadline, *,",
         "def scan_tar_with_copy(reader, source, output, retained, deadline, copy, *,"),
        ("            writer = encoder = destination = None\n",
         "            copied = copy.begin(name, regular, directory, size, info.mode, linkname)\n"
         "            writer = encoder = destination = None\n"),
        ("                    digest.update(data)\n",
         "                    digest.update(data)\n"
         "                    if copied is not None:\n"
         "                        copied.write(data)\n"),
        ("            finally:\n                if writer is not None:\n"
         "                    try:\n                        encoder.close()\n"
         "                    finally:\n                        writer.close()\n",
         "            finally:\n                try:\n                    if copied is not None:\n"
         "                        copied.close()\n                finally:\n"
         "                    if writer is not None:\n                        try:\n"
         "                            encoder.close()\n                        finally:\n"
         "                            writer.close()\n"),
        ("            member_log.add(row)\n",
         "            member_log.add(row)\n            copy.finish(row)\n"),
    ]
    candidate = original
    for before, after in changes:
        require(candidate.count(before) == 1, "copy-sink source anchor changed")
        candidate = candidate.replace(before, after, 1)
    restored = candidate
    for before, after in reversed(changes):
        require(restored.count(after) == 1, "copy-sink inverse anchor differs")
        restored = restored.replace(after, before, 1)
    require(restored == original, "copy sink changed original full parser")
    namespace = dict(helper.__dict__)
    exec(compile(candidate, "<fixed-tar-reader-with-private-copy-sink>", "exec",
                 dont_inherit=True), namespace)
    return namespace["scan_tar_with_copy"], {
        "original_scan_source": digest(original.encode()),
        "derived_scan_source": digest(candidate.encode()),
        "exact_inverse_equal": True, "edits": len(changes),
        "original_header_payload_pax_hash_eof_predicates_unchanged": True}


def restore_payload(helper, reader, scanner, payload, expected, reports, sink, retained,
                    expected_counts, deadline):
    process, cleanup = None, {"deadline": None}
    receipt = {"owned_pid": None, "owned_child_killed": False,
               "owned_child_reaped": False, "status": "HOLD"}
    stderr_path = reports / "restore-zstd.stderr"
    tool_before = reader.pin_file(helper.ZSTD)
    try:
        with reader.pinned_file(payload, expected, "full original Unix payload") as admitted, \
                stderr_path.open("xb") as stderr:
            process = subprocess.Popen([str(helper.ZSTD), "--quiet", "--decompress", "--stdout"],
                                       stdin=admitted, stdout=subprocess.PIPE, stderr=stderr,
                                       close_fds=True, start_new_session=True,
                                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"})
            receipt["owned_pid"] = process.pid
            try:
                receipt["readback"] = scanner(reader, helper.PipeInput(process.stdout, deadline),
                                              reports, retained, deadline, sink)
                process.wait(timeout=remaining(deadline))
            finally:
                helper.reap_owned_decoder(process, receipt, cleanup)
            stderr.flush()
            os.fsync(stderr.fileno())
        receipt["stderr"] = pin_file(stderr_path, deadline)
        require(process.returncode == 0 and receipt["owned_child_reaped"]
                and not receipt["owned_child_killed"]
                and receipt["stderr"] == {"bytes": 0, "sha256": EMPTY_SHA256},
                "owned original payload decoder did not complete")
        require(reader.pin_file(helper.ZSTD) == tool_before, "decoder image changed")
        require(receipt["readback"]["counts"] == expected_counts,
                "all original Unix members changed")
        receipt["subtree"] = sink.validate(receipt["readback"]["member_inventory"])
        receipt["physical"] = sink.verify_physical()
        remaining(deadline)
        receipt["status"] = "EXACT_ORIGINAL_RELOCATION_RESTORED"
    finally:
        helper.reap_owned_decoder(process, receipt, cleanup)
        receipt["exit_code"] = process.returncode if process is not None else None
        save(reports / "restore-process.json", receipt)
    remaining(deadline)
    return receipt


def verify_control_copy(sink, metadata):
    """Bind both retained scratch files created by the unchanged refusal suite."""
    name, state_name = "owned-copy-of-stdout.gz", "actual-observer.bin"
    originals = set(metadata["copy_pins"])
    retained = {"mapping.json", name, state_name}
    expected = originals | retained
    actual = set(sink.bundle.files)
    require(not originals & retained and actual == expected,
            "original input and retained refusal-copy file set differs: " +
            json.dumps({"missing": sorted(expected - actual),
                        "unexpected": sorted(actual - expected),
                        "overlap": sorted(originals & retained)}, sort_keys=True))
    root = sink.bundle.root
    corpus = strict_json(read_raw(root / "native/INPUTS.json"))
    scenes = [scene for group in corpus["groups"] for scene in group["scenarios"]]
    require(bool(scenes) and type(scenes[0]["scenario_id"]) is int
            and scenes[0]["scenario_id"] >= 0, "original first refusal scene differs")
    source = "native/observed/scenario-%03d/process/stdout.bin.gz" % scenes[0]["scenario_id"]
    require(source in originals, "original refusal-copy source is not mapped")
    before, copied = sink.bundle.files[source], sink.bundle.files[name]
    require(before == copied, "retained refusal copy differs from its original source")
    identity = {key: before[key] for key in ("bytes", "sha256")}
    equality = compare_bytes(root / name, root / source, identity, sink.deadline)
    state = verify_observer_copy(sink, originals, scenes, state_name)
    return {"relative_path": name, "copied_from": source, "mode": before["mode"],
            **equality, "original_refusal_suite_copy": True, "observer_state_copy": state}


def verify_observer_copy(sink, originals, scenes, state_name):
    """Bind retained state bytes to the original first initialized stdout span.

    The full unchanged state semantics remain in the original admission child.
    This restoration check only identifies its original scratch-file source.
    """
    root = sink.bundle.root
    state_pin = sink.bundle.files[state_name]
    require(state_pin["mode"] == 0o600, "original observer scratch-file mode differs")
    copied = read_raw(root / state_name, state_pin)
    for scene in scenes:
        remaining(sink.deadline)
        identifier = scene["scenario_id"]
        require(type(identifier) is int and identifier >= 0, "original state scene differs")
        folder = "native/observed/scenario-%03d/process/" % identifier
        exchanges, stdout_name = folder + "exchanges.json", folder + "stdout.bin.gz"
        require(exchanges in originals and stdout_name in originals,
                "original observer-copy sources are not mapped")
        rows = strict_json(read_raw(root / exchanges, sink.bundle.files[exchanges]))
        require(type(rows) is list, "original exchanges type differs")
        selected = [row for row in rows if row["slot"] == 33]
        if not selected:
            continue
        compressed = read_raw(root / stdout_name, sink.bundle.files[stdout_name])
        stdout = gzip.decompress(compressed)
        for row in selected:
            remaining(sink.deadline)
            area = row["body"]
            offset, size = area["offset"], area["bytes"]
            require(type(offset) is int and type(size) is int and offset >= 0
                    and size >= 64 and offset <= len(stdout)
                    and size <= len(stdout) - offset, "original observer body extent differs")
            raw = stdout[offset:offset + size]
            require(raw[:8] == b"HFSOBS02", "original observer header differs")
            n, m, context, scope, lease, z0, z1 = struct.unpack_from("<7Q", raw, 8)
            require((context, scope, lease, z0, z1) == (64, 256, 256, 0, 0)
                    and n >= 64 and m >= 64 and len(raw) == 640 + n + m,
                    "original observer span layout differs")
            scope_at, lease_at = 128 + n + m, 384 + n + m
            if raw[scope_at:scope_at + 8] != b"HRSCST01" or raw[lease_at:lease_at + 8] != b"HRCLST01":
                continue
            require(raw == copied, "retained observer state differs from original stdout body")
            return {"relative_path": state_name, "copied_from": stdout_name,
                    "exchanges": exchanges, "scenario_id": identifier,
                    "body_span": area, **digest(raw), "mode": state_pin["mode"],
                    "whole_bytes_equal": True, "first_initialized_observer": True,
                    "new_state_semantics_claimed": False}
    raise ValueError("original first initialized observer source missing")


def verify_blocked_origins(metadata, baseline):
    """Preserve original absolute forbidden paths and normalized build keys."""
    paths = metadata["blocked_original_paths"]
    require(type(paths) is list and all(type(value) is str for value in paths)
            and paths == sorted(set(paths)), "original blocked origin inventory differs")
    artifacts = baseline["build"]["artifacts"]
    require(type(artifacts) is dict and bool(artifacts)
            and set(artifacts).issubset(paths), "original blocked build artifacts omitted")
    logical = {value for value in paths if not Path(value).is_absolute()}
    expected = {value for value in artifacts if not Path(value).is_absolute()}
    require(logical == expected, "original normalized build-origin keys differ")
    for name in logical:
        safe_relative(name)
    absolute = [value for value in paths if Path(value).is_absolute()]
    require(bool(absolute), "original absolute forbidden origins missing")
    return {"absolute_forbidden_paths": len(absolute),
            "normalized_build_keys": sorted(logical),
            "complete_original_blocked_inventory_preserved": True,
            "original_child_filters_absolute_paths_unchanged": True}


def verify_mapping(sink):
    root = sink.bundle.root
    metadata = strict_json(read_raw(root / "mapping.json", MAPPING))
    require(type(metadata) is dict and set(metadata) ==
            {"files", "arguments", "blocked_original_paths", "copy_pins"},
            "original mapping schema differs")
    control_copy = verify_control_copy(sink, metadata)
    files = set(sink.bundle.files) - {"mapping.json", "owned-copy-of-stdout.gz", "actual-observer.bin"}
    require(set(metadata["copy_pins"]) == files, "original complete copy pin set differs")
    for name, expected in metadata["copy_pins"].items():
        safe_relative(name)
        actual = sink.bundle.files[name]
        require(expected["bytes"] == actual["bytes"] and expected["sha256"] == actual["sha256"],
                "original copy pin bytes differ")
        if "mode" in expected:
            require(expected["mode"] == actual["mode"], "original copy pin mode differs")
    require(type(metadata["files"]) is dict and
            all(type(key) is str and Path(key).is_absolute()
                and type(value) is str and value in files
                for key, value in metadata["files"].items()), "original origin mapping differs")
    baseline = strict_json(read_raw(sink.baseline.root / "EVIDENCE.json",
                                    BASELINES["EVIDENCE.json"]))
    blocked = verify_blocked_origins(metadata, baseline)
    for name, relative in metadata["arguments"].items():
        require(type(name) is str, "original argument key type differs")
        safe_relative(relative)
        require(relative in sink.bundle.directories or relative in files,
                "original argument lacks complete private input")
    for row in ADMISSION:
        read_raw(root / "admission" / row["name"], row)
    return {"mapping": MAPPING, "copy_pin_files": len(files),
            "origin_mappings": len(metadata["files"]), "arguments": metadata["arguments"],
            "eight_original_admission_sources_full_bytes_equal": True,
            "retained_original_refusal_copy": control_copy,
            "original_blocked_origins": blocked}


def child_profile(script, bundle, output, stats, audit_output):
    """The original script bytes and argv are executed without source rewriting."""
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
            "profile child isolation differs")
    expected = next(row for row in ADMISSION if row["name"] == "test_native_evidence.py")
    source = read_raw(script, expected)
    denied = []
    def audit(event, args):
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
                     "os.exec", "os.spawn") or event.startswith(("os.exec", "os.spawn")):
            denied.append(event)
            raise RuntimeError("native/Rust/new-process execution is outside this Python diagnostic")
    sys.addaudithook(audit)
    sys.argv = [str(script), "--relocation-child", str(bundle), "--output", str(output)]
    namespace = {"__name__": "__main__", "__file__": str(script), "__package__": None,
                 "__cached__": None, "__builtins__": __builtins__}
    profile = cProfile.Profile()
    started = time.monotonic()
    try:
        profile.enable()
        exec(compile(source, str(script), "exec", dont_inherit=True), namespace)
    finally:
        profile.disable()
        profile.dump_stats(str(stats))
        save(audit_output, {"schema": "hepta.runtime.original-relocation-profile-child.v1",
             "original_source": expected, "original_source_rewritten": False,
             "new_process_attempts": denied, "native_processes": 0, "rust_processes": 0,
             "elapsed_seconds": time.monotonic() - started, "python": sys.version,
             "python_executable": sys.executable, "profile_scope": "diagnostic_only"})
    require(not denied, "original child attempted an external process")


def reap_child(process, receipt, cleanup):
    if process is None or receipt.get("leader_reaped"):
        return
    if cleanup["deadline"] is None:
        cleanup["deadline"] = time.monotonic() + CLEANUP_SECONDS
    if process.poll() is None and not receipt["killed"]:
        try:
            process.kill()
            receipt["killed"] = True
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=max(0, cleanup["deadline"] - time.monotonic()))
    except subprocess.TimeoutExpired:
        pass
    receipt["leader_reaped"] = process.returncode is not None
    receipt["exit_code"] = process.returncode
    receipt["cleanup_deadline"] = cleanup["deadline"]
    receipt["cleanup_within_three_seconds"] = (
        receipt["leader_reaped"] and time.monotonic() <= cleanup["deadline"])


def compare_bytes(actual, baseline, expected, deadline):
    with held_file(actual, maximum=expected["bytes"]) as (left, left_st), \
            held_file(baseline, maximum=expected["bytes"]) as (right, right_st):
        require(left_st.st_size == right_st.st_size == expected["bytes"],
                "profile output extent differs from original")
        hashed, total = hashlib.sha256(), 0
        while True:
            remaining(deadline)
            a, b = left.read(1 << 20), right.read(1 << 20)
            require(a == b, "profile output bytes differ from original baseline")
            if not a:
                break
            hashed.update(a)
            total += len(a)
        require({"bytes": total, "sha256": hashed.hexdigest()} == expected,
                "profile output complete SHA differs from original")
    remaining(deadline)
    return {**expected, "whole_bytes_equal": True}


def profile_stats(path, reports):
    with held_file(path) as (stream, unused):
        raw = stream.read(32 << 20)
        require(stream.read(1) == b"", "profile statistics exceed bound")
    # The marshal input is created by this just-completed owned Python process.
    # It is not taken from the original artifact or another external source.
    class OwnedProfile:
        def create_stats(self):
            self.stats = marshal.loads(raw)
    stats = pstats.Stats(OwnedProfile())
    require(pin_file(path) == digest(raw), "owned profile changed while decoded")
    rows = []
    for (filename, line, function), (primitive, calls, self_time, cumulative, callers) in stats.stats.items():
        rows.append({"file": filename, "line": line, "function": function,
                     "primitive_calls": primitive, "calls": calls,
                     "self_seconds": self_time, "cumulative_seconds": cumulative,
                     "callers": [{"file": k[0], "line": k[1], "function": k[2], "stats": list(v)}
                                 for k, v in sorted(callers.items())]})
    rows.sort(key=lambda row: (-row["cumulative_seconds"], row["file"], row["line"], row["function"]))
    save(reports / "profile-functions.json", {"rows": rows, "total_calls": stats.total_calls,
         "primitive_calls": stats.prim_calls, "total_self_seconds": stats.total_tt,
         "stats_file": digest(raw)})
    selected = [row for row in rows if any(word in row["file"] for word in
                ("strict_native", "strict_trace", "strict_observations", "strict_original",
                 "json/", "decoder.py", "encoder.py")) or row["function"] in
                ("_bound", "native_evidence", "trace_evidence", "quoted", "loads", "dumps")]
    # Caller detail is kept in the complete JSON above, while the final receipt is small.
    return {"total_calls": stats.total_calls, "primitive_calls": stats.prim_calls,
            "total_self_seconds": stats.total_tt,
            "top_cumulative": [{k: v for k, v in row.items() if k != "callers"} for row in rows[:40]],
            "target_functions": [{k: v for k, v in row.items() if k != "callers"} for row in selected],
            "stats_file": digest(raw)}


def run_original_child(sink, reports, outer_deadline):
    result = reports / "profile-child"
    result.mkdir(mode=0o700)
    process, cleanup = None, {"deadline": None}
    started = time.monotonic()
    deadline = min(outer_deadline, started + CHILD_SECONDS)
    argv = [sys.executable, "-I", "-B", str(Path(__file__).absolute()),
            "--child", str(sink.bundle.root / "admission/test_native_evidence.py"),
            "--bundle", str(sink.bundle.root), "--evidence", str(result / "EVIDENCE.json"),
            "--stats", str(result / "profile.pstats"), "--audit", str(result / "profile-audit.json")]
    receipt = {"status": "HOLD", "argv": argv, "cwd": str(sink.bundle.root),
               "work_budget_seconds": CHILD_SECONDS, "cleanup_budget_seconds": CLEANUP_SECONDS,
               "work_deadline": deadline, "owned_pid": None, "killed": False,
               "leader_reaped": False, "original_qualification_pass": False}
    try:
        with (result / "stdout.bin").open("xb") as stdout, (result / "stderr.bin").open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=sink.bundle.root, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, close_fds=True, start_new_session=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C",
                     "PYTHONDONTWRITEBYTECODE": "1"})
            receipt["owned_pid"] = process.pid
            try:
                process.wait(timeout=remaining(deadline))
                require(time.monotonic() < deadline, "profile child returned after original 180 seconds")
            finally:
                reap_child(process, receipt, cleanup)
                stdout.flush()
                stderr.flush()
                os.fsync(stdout.fileno())
                os.fsync(stderr.fileno())
        receipt["child_elapsed_seconds"] = time.monotonic() - started
        require(process.returncode == 0 and not receipt["killed"]
                and receipt["leader_reaped"] and receipt["cleanup_within_three_seconds"],
                "owned profile child did not complete within original 180+3")
        receipt["outputs"] = {name: compare_bytes(result / name, sink.baseline.root / name, pin,
                                                   outer_deadline)
                              for name, pin in BASELINES.items()}
        audit = strict_json(read_raw(result / "profile-audit.json"))
        require(audit["new_process_attempts"] == [] and audit["original_source_rewritten"] is False,
                "profile scope or original child source changed")
        receipt["audit"] = audit
        receipt["profile"] = profile_stats(result / "profile.pstats", reports)
        remaining(outer_deadline)
        receipt["status"] = "ORIGINAL_CHILD_PROFILE_OUTPUTS_EQUAL"
    except BaseException as error:
        receipt["error"] = {"type": type(error).__name__, "reason": str(error)}
        raise
    finally:
        reap_child(process, receipt, cleanup)
        for name in ("stdout.bin", "stderr.bin", "profile.pstats", "profile-audit.json",
                     "EVIDENCE.json", "NATIVE-EVIDENCE.json"):
            path = result / name
            if path.exists():
                receipt.setdefault("retained", {})[name] = pin_file(path)
        receipt["elapsed_seconds"] = time.monotonic() - started
        save(reports / "profile-process.json", receipt)
    return receipt


def run_observer(output, expected_self):
    helper, reader, scanner, inverse = load_dependencies()
    reader.fresh_directory(output)
    reports = output / "reports"
    work = output / "work"
    reports.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    started, phase = time.monotonic(), "self source and API"
    deadline = started + OBSERVER_SECONDS
    sink = None
    self_pin = pin_file(Path(__file__).absolute())
    require(self_pin["sha256"] == expected_self, "observer source differs from frozen workflow")
    receipt = {"schema": "hepta.runtime.original-filesystem-relocation-profile.v1", "status": "HOLD",
        "source": self_pin, "original_head": ORIGINAL_HEAD, "original_run": ORIGINAL_RUN,
        "original_job": ORIGINAL_JOB, "original_artifact_id": ARTIFACT_ID,
        "artifact": {"bytes": ARTIFACT_SIZE, "sha256": ARTIFACT_SHA256},
        "original_subtree": SUBTREE, "full_original_inventory": INVENTORY,
        "original_180_second_failure_reclassified": False, "original_qualification_rerun": False,
        "original_42_refusals_rerun": False, "original_two_child_gate_pass": False,
        "production_activated": False, "native_or_rust_executed": False,
        "profile_diagnostic_only": True, "copy_sink_inverse": inverse,
        "python": sys.version, "ubuntu_runner_contract": "ubuntu-24.04 system python3 private venv",
        "observer_budget_seconds": OBSERVER_SECONDS}
    try:
        with helper.whole_observer_deadline(deadline):
            checkout = Path(__file__).absolute().parents[2]
            command = ["git", "--no-replace-objects"]
            head = subprocess.check_output(command + ["rev-parse", "HEAD"], cwd=checkout,
                timeout=min(30, remaining(deadline))).decode().strip()
            tree = subprocess.check_output(command + ["rev-parse", "HEAD^{tree}"], cwd=checkout,
                timeout=min(30, remaining(deadline))).decode().strip()
            require(head == os.environ["GITHUB_SHA"]
                    and os.environ["GITHUB_REPOSITORY"] == REPOSITORY,
                    "actual independent observer checkout differs")
            require(not subprocess.check_output(command + ["status", "--porcelain=v1",
                    "--untracked-files=no"], cwd=checkout,
                    timeout=min(30, remaining(deadline))), "independent observer checkout is dirty")
            receipt["observer_git"] = {"head": head, "tree": tree,
                "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
            token = os.environ["GITHUB_TOKEN"]
            artifact = reader.api_json(f"/actions/artifacts/{ARTIFACT_ID}", token)
            run = reader.api_json(f"/actions/runs/{ORIGINAL_RUN}", token)
            job = reader.api_json(f"/actions/jobs/{ORIGINAL_JOB}", token)
            helper.verify_api(artifact, run, job)
            for name, value in (("artifact", artifact), ("run", run), ("job", job)):
                save(reports / ("original-" + name + "-api.json"), value)
            phase = "complete fixed original ZIP"
            archive = output / "original.zip"
            receipt["download"] = reader.download_archive(archive, token)
            remaining(deadline)
            receipt["original_zip"] = helper.original_reports(reader, archive, reports,
                                                               receipt["download"])
            phase = "complete fixed Unix payload"
            payload = output / reader.PAYLOAD
            expected = helper.copy_complete_payload(reader, archive, receipt["download"], payload,
                                                     receipt["original_zip"]["payload"], deadline)
            phase = "full original Unix inventory and private regular copies"
            sink = CopySink(work, deadline)
            receipt["restoration"] = restore_payload(helper, reader, scanner, payload, expected,
                reports, sink, [receipt["original_zip"]["retained_encoded_bytes"]],
                receipt["original_zip"]["archive_counts"], deadline)
            receipt["mapping"] = verify_mapping(sink)
            save(reports / "restored-source-plan.json", {
                "complete_original_subtree": receipt["restoration"]["subtree"],
                "mapping": receipt["mapping"], "original_qualification_pass": False,
                "selected_regular_members": sink.bundle.files,
                "original_admission_sources": ADMISSION})
            phase = "original unchanged relocation child with cProfile"
            receipt["profiled_child"] = run_original_child(sink, reports, deadline)
            phase = "complete after-source and original source bindings"
            receipt["physical_after"] = sink.verify_physical()
            require(receipt["physical_after"] == receipt["restoration"]["physical"],
                    "restored original inputs changed during profiling")
            read_raw(Path(__file__).absolute().parent / "read_filesystem_failure.py", HELPER)
            read_raw(Path(__file__).absolute().parent / "read_hia_native_artifact.py", READER)
            read_raw(Path(__file__).absolute().parent / "original-bindings.json", BINDINGS)
            require(pin_file(Path(__file__).absolute(), deadline) == self_pin,
                    "diagnostic observer source changed")
            remaining(deadline)
            receipt["status"] = "COMPLETE_ORIGINAL_CHILD_PROFILE"
    except BaseException as error:
        receipt["error"] = {"phase": phase, "type": type(error).__name__, "reason": str(error)}
    finally:
        if sink is not None:
            sink.close()
    receipt["elapsed_seconds"] = time.monotonic() - started
    result = save(reports / "profile-result.json", receipt)
    if time.monotonic() >= deadline:
        receipt["status"] = "HOLD"
        receipt["error"] = {"phase": "final durable report", "type": "DeadlineExceeded",
                            "reason": "same observer deadline exhausted"}
        receipt["prior_durable_report"] = result
        result = save(reports / "profile-late-result.json", receipt)
    print(json.dumps({"status": receipt["status"], "phase": phase, "report": result,
                      "original_qualification_pass": False}, sort_keys=True))
    compact = {key: value for key, value in receipt.items()
               if key not in ("restoration", "original_zip")}
    packet = canonical(compact)
    require(len(packet) < 1 << 20, "diagnostic summary exceeds packet bound")
    for offset in range(0, len(packet), 24000):
        print("HIA_RELOCATION_PROFILE_PACKET " + str(offset) + " " +
              base64.b64encode(packet[offset:offset + 24000]).decode())
    return 0 if receipt["status"] == "COMPLETE_ORIGINAL_CHILD_PROFILE" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--expected-self-sha256")
    parser.add_argument("--controls", action="store_true")
    parser.add_argument("--child", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--stats", type=Path)
    parser.add_argument("--audit", type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
            "isolated unoptimized Python with no bytecode writes required")
    if args.child is not None:
        require(all(value is not None for value in
                    (args.bundle, args.evidence, args.stats, args.audit)), "incomplete child arguments")
        child_profile(args.child, args.bundle, args.evidence, args.stats, args.audit)
        return 0
    if args.controls:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SourceControls)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    require(args.output is not None and args.expected_self_sha256 is not None,
            "fixed observer output and source identity required")
    return run_observer(args.output, args.expected_self_sha256)



class SourceControls(unittest.TestCase):
    def temporary(self):
        directory = tempfile.TemporaryDirectory(prefix="relocation-profile-controls-")
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    def test_fixed_dependency_full_bytes_and_parser_inverse(self):
        helper, reader, scanner, inverse = load_dependencies()
        self.assertTrue(inverse["exact_inverse_equal"])
        self.assertEqual(inverse["edits"], 5)
        self.assertEqual(reader.REPORT_LIMIT, 64 << 20)
        self.assertEqual(reader.BUNDLE_LIMIT, 128 << 20)

    def test_relative_names_refuse_escape_and_noncanonical_components(self):
        for bad in ("../x", "/x", "x/../y", "x//y", ".", "x/.", "", "x\0y"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                safe_relative(bad)

    def test_owned_copy_preserves_all_bytes_and_mode(self):
        tree = PrivateTree(self.temporary() / "tree")
        self.addCleanup(tree.close)
        writer = tree.open_writer("a/b", 0o400, 3)
        writer.write(b"abc")
        writer.close()
        self.assertEqual(read_raw(tree.root / "a/b"), b"abc")
        self.assertEqual(stat.S_IMODE((tree.root / "a/b").stat().st_mode), 0o400)

    def test_copy_refuses_existing_leaf_symlink(self):
        directory = self.temporary()
        tree = PrivateTree(directory / "tree")
        self.addCleanup(tree.close)
        (directory / "outside").write_bytes(b"immutable")
        (tree.root / "leaf").symlink_to(directory / "outside")
        with self.assertRaises(FileExistsError):
            tree.open_writer("leaf", 0o600, 1)
        self.assertEqual((directory / "outside").read_bytes(), b"immutable")

    def test_copy_refuses_parent_symlink(self):
        directory = self.temporary()
        (directory / "outside").mkdir()
        tree = PrivateTree(directory / "tree")
        self.addCleanup(tree.close)
        (tree.root / "parent").symlink_to(directory / "outside", target_is_directory=True)
        with self.assertRaises(OSError):
            tree.open_writer("parent/leaf", 0o600, 1)
        self.assertFalse((directory / "outside/leaf").exists())

    def test_held_read_refuses_fifo_without_waiting(self):
        path = self.temporary() / "fifo"
        os.mkfifo(path)
        started = time.monotonic()
        with self.assertRaises(ValueError):
            read_raw(path)
        self.assertLess(time.monotonic() - started, 1)

    def test_held_read_refuses_hardlink(self):
        directory = self.temporary()
        (directory / "a").write_bytes(b"a")
        os.link(directory / "a", directory / "b")
        with self.assertRaises(ValueError):
            read_raw(directory / "a")

    def test_held_ancestor_swap_refused_even_if_old_fd_read_is_valid(self):
        directory = self.temporary()
        (directory / "parent").mkdir()
        (directory / "parent/file").write_bytes(b"original")
        with self.assertRaisesRegex(ValueError, "ancestor"):
            with held_file(directory / "parent/file") as (stream, unused):
                os.rename(directory / "parent", directory / "old")
                (directory / "parent").mkdir()
                (directory / "parent/file").write_bytes(b"replacement")
                self.assertEqual(stream.read(), b"original")

    def test_truncated_copy_closes_owned_fd_and_refuses(self):
        tree = PrivateTree(self.temporary() / "tree")
        self.addCleanup(tree.close)
        writer = tree.open_writer("file", 0o600, 10)
        writer.write(b"short")
        with self.assertRaisesRegex(ValueError, "truncated"):
            writer.close()
        self.assertTrue(writer.closed)
        self.assertNotIn("file", tree.files)

    def test_selected_special_and_privileged_modes_refused(self):
        directory = self.temporary()
        sink = CopySink(directory, time.monotonic() + 30)
        self.addCleanup(sink.close)
        for regular, isdir, mode, link in (
                (False, False, 0o644, ""), (False, False, 0o644, "../../outside"),
                (True, False, 0o4644, "")):
            with self.subTest(mode=mode, link=link), self.assertRaises(ValueError):
                sink.begin(PREFIX + "/bad", regular, isdir, 0, mode, link)

    def test_private_root_replacement_refused(self):
        directory = self.temporary()
        tree = PrivateTree(directory / "tree")
        self.addCleanup(tree.close)
        os.rename(directory / "tree", directory / "old")
        (directory / "tree").mkdir()
        with self.assertRaises(ValueError):
            tree.check_root()

    def small_tar(self, *, special=False):
        memory = io.BytesIO()
        with tarfile.open(fileobj=memory, mode="w", format=tarfile.PAX_FORMAT) as archive:
            root = tarfile.TarInfo(PREFIX)
            root.type, root.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(root)
            info = tarfile.TarInfo(PREFIX + "/fixture")
            info.mode = 0o400
            if special:
                info.type, info.linkname = tarfile.SYMTYPE, "../../escape"
                archive.addfile(info)
            else:
                info.size = 4
                archive.addfile(info, io.BytesIO(b"data"))
        return memory.getvalue()

    def test_derived_parser_full_inventory_equals_original_with_private_copy(self):
        helper, reader, scanner, unused = load_dependencies()
        directory = self.temporary()
        original, derived, work = (directory / "original", directory / "derived", directory / "work")
        for path in (original, derived, work):
            path.mkdir()
        deadline = time.monotonic() + 30
        raw = self.small_tar()
        old = helper.scan_tar(reader, io.BytesIO(raw), original, [0], deadline)
        sink = CopySink(work, deadline)
        self.addCleanup(sink.close)
        new = scanner(reader, io.BytesIO(raw), derived, [0], deadline, sink)
        self.assertEqual(old["member_inventory"]["raw"], new["member_inventory"]["raw"])
        self.assertEqual(old["decoded_tar"], new["decoded_tar"])
        self.assertEqual(old["counts"], new["counts"])
        self.assertEqual(read_raw(sink.bundle.root / "fixture"), b"data")
        self.assertEqual(len(sink.rows), 1)
        self.assertEqual(sink.original_root["member"], PREFIX)
        self.assertEqual(sink.actual["members"], 1)
        self.assertEqual(sink.subhash.hexdigest(), hashlib.sha256(canonical(sink.rows[0])).hexdigest())

    def test_derived_parser_selected_symlink_cannot_be_restored(self):
        helper, reader, scanner, unused = load_dependencies()
        directory = self.temporary()
        (directory / "reports").mkdir()
        (directory / "work").mkdir()
        sink = CopySink(directory / "work", time.monotonic() + 30)
        self.addCleanup(sink.close)
        with self.assertRaisesRegex(ValueError, "special authority"):
            scanner(reader, io.BytesIO(self.small_tar(special=True)), directory / "reports",
                    [0], time.monotonic() + 30, sink)
        self.assertFalse((sink.bundle.root / "fixture").exists())

    def test_full_middle_byte_comparison_refuses_changes(self):
        directory = self.temporary()
        (directory / "a").write_bytes(b"abcXdef")
        (directory / "b").write_bytes(b"abcYdef")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            compare_bytes(directory / "a", directory / "b", digest(b"abcYdef"),
                          time.monotonic() + 5)

    def test_complete_byte_comparison_accepts_exact_output(self):
        directory = self.temporary()
        for name in ("a", "b"):
            (directory / name).write_bytes(b"original complete output")
        result = compare_bytes(directory / "a", directory / "b",
                               digest(b"original complete output"), time.monotonic() + 5)
        self.assertTrue(result["whole_bytes_equal"])

    def test_shared_cleanup_deadline_and_single_kill(self):
        class Process:
            returncode = None
            def __init__(self):
                self.waits, self.kills = [], 0
            def poll(self):
                return None
            def kill(self):
                self.kills += 1
            def wait(self, timeout):
                self.waits.append(timeout)
                raise subprocess.TimeoutExpired(["owned"], timeout)
        process = Process()
        receipt, cleanup = {"killed": False, "leader_reaped": False}, {"deadline": None}
        with mock.patch.object(time, "monotonic", side_effect=[100, 100, 104, 104]):
            reap_child(process, receipt, cleanup)
            reap_child(process, receipt, cleanup)
        self.assertEqual(process.waits, [3, 0])
        self.assertEqual(process.kills, 1)
        self.assertEqual(cleanup["deadline"], 103)
        self.assertFalse(receipt["leader_reaped"])

    def test_reaped_child_cleanup_is_not_retimed_by_later_readback(self):
        class Process:
            returncode = 0
            def poll(self):
                return 0
            def wait(self, timeout):
                return 0
        process = Process()
        receipt, cleanup = {"killed": False, "leader_reaped": False}, {"deadline": None}
        with mock.patch.object(time, "monotonic", side_effect=[100, 100, 100]):
            reap_child(process, receipt, cleanup)
        before = dict(receipt)
        with mock.patch.object(time, "monotonic", side_effect=AssertionError("new deadline read")):
            reap_child(process, receipt, cleanup)
        self.assertEqual(receipt, before)
        self.assertTrue(receipt["cleanup_within_three_seconds"])

    def test_owned_profile_can_be_decoded_from_held_raw_bytes(self):
        directory = self.temporary()
        profile = cProfile.Profile()
        profile.enable()
        sum(range(20))
        profile.disable()
        profile.dump_stats(str(directory / "owned.pstats"))
        result = profile_stats(directory / "owned.pstats", directory)
        self.assertGreater(result["total_calls"], 0)
        self.assertTrue((directory / "profile-functions.json").is_file())


    def test_child_returning_after_same_180_deadline_is_refused(self):
        directory = self.temporary()
        reports = directory / "reports"
        reports.mkdir()
        bundle = directory / "bundle"
        bundle.mkdir()
        clock = [100.0]
        class Process:
            pid = 424242
            returncode = 0
            def wait(self, timeout):
                clock[0] = 280.001
                return 0
            def poll(self):
                return 0
        sink = types.SimpleNamespace(bundle=types.SimpleNamespace(root=bundle))
        with mock.patch.object(time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(subprocess, "Popen", return_value=Process()):
            with self.assertRaisesRegex(ValueError, "after original 180"):
                run_original_child(sink, reports, 1300.0)
        receipt = strict_json((reports / "profile-process.json").read_bytes())
        self.assertEqual(receipt["status"], "HOLD")
        self.assertFalse(receipt["original_qualification_pass"])
        self.assertEqual(receipt["work_deadline"], 280.0)


    def test_root_is_retained_outside_original_descendant_hash(self):
        sink = CopySink(self.temporary(), time.monotonic() + 30)
        self.addCleanup(sink.close)
        root = {"member": PREFIX, "directory": True, "regular": False, "mode": 0o700, "size": 0}
        leaf = {"member": PREFIX + "/file", "directory": False, "regular": True,
                "mode": 0o400, "size": 4, "sha256": hashlib.sha256(b"data").hexdigest()}
        sink.finish(root)
        sink.finish(leaf)
        self.assertEqual(sink.original_root, root)
        self.assertEqual(sink.rows, [leaf])
        self.assertEqual(sink.actual, {"members": 1, "directories": 0,
                                      "regular_files": 1, "regular_bytes": 4})
        self.assertEqual(sink.subhash.hexdigest(), hashlib.sha256(canonical(leaf)).hexdigest())
        self.assertNotEqual(sink.subhash.hexdigest(),
                            hashlib.sha256(canonical(root) + canonical(leaf)).hexdigest())

    def test_duplicate_json_key_refused(self):
        with self.assertRaises(ValueError):
            strict_json(b'{"bytes":1,"bytes":2}')


    def control_copy_fixture(self, *, copy_body=b"original stdout", extra=True,
                             changed_state=False, bad_span=False, initialized=True):
        tree = PrivateTree(self.temporary() / "tree")
        self.addCleanup(tree.close)
        corpus = canonical({"groups": [{"scenarios": [{"scenario_id": 0}, {"scenario_id": 1}]}]})
        original = "native/observed/scenario-000/process/stdout.bin.gz"
        state = (b"HFSOBS02" + struct.pack("<7Q", 64, 64, 64, 256, 256, 0, 0)
                 + bytes(192) + (b"HRSCST01" if initialized else bytes(8)) + bytes(248)
                 + (b"HRCLST01" if initialized else bytes(8)) + bytes(248))
        area = {"offset": -1 if bad_span else 6, "bytes": len(state)}
        rows = canonical([{"slot": 33, "body": area}])
        compressed = gzip.compress(b"prefix" + state + b"suffix", mtime=0)
        for name, body in (("mapping.json", b"{}"), ("native/INPUTS.json", corpus),
                           (original, b"original stdout"),
                           ("native/observed/scenario-000/process/exchanges.json", b"[]"),
                           ("native/observed/scenario-001/process/stdout.bin.gz", compressed),
                           ("native/observed/scenario-001/process/exchanges.json", rows)):
            writer = tree.open_writer(name, 0o600, len(body))
            writer.write(body)
            writer.close()
        metadata = {"copy_pins": {name: pin for name, pin in tree.files.items()
                                  if name != "mapping.json"}}
        copied_state = state[:-1] + bytes([state[-1] ^ 1]) if changed_state else state
        writer = tree.open_writer("actual-observer.bin", 0o600, len(copied_state))
        writer.write(copied_state)
        writer.close()
        if extra:
            writer = tree.open_writer("owned-copy-of-stdout.gz", 0o600, len(copy_body))
            writer.write(copy_body)
            writer.close()
        return types.SimpleNamespace(bundle=tree, deadline=time.monotonic() + 5), metadata

    def test_original_refusal_copy_is_bound_to_complete_first_scene_stdout(self):
        sink, metadata = self.control_copy_fixture()
        result = verify_control_copy(sink, metadata)
        self.assertTrue(result["whole_bytes_equal"])
        self.assertTrue(result["original_refusal_suite_copy"])
        self.assertEqual(result["copied_from"],
                         "native/observed/scenario-000/process/stdout.bin.gz")
        self.assertEqual(result["sha256"], hashlib.sha256(b"original stdout").hexdigest())

    def test_original_refusal_copy_domain_refuses_missing_or_unexpected_files(self):
        sink, metadata = self.control_copy_fixture(extra=False)
        with self.assertRaisesRegex(ValueError, "file set differs"):
            verify_control_copy(sink, metadata)
        sink, metadata = self.control_copy_fixture()
        writer = sink.bundle.open_writer("unreviewed-extra", 0o600, 1)
        writer.write(b"x")
        writer.close()
        with self.assertRaisesRegex(ValueError, "file set differs"):
            verify_control_copy(sink, metadata)

    def test_original_refusal_copy_content_change_is_refused(self):
        sink, metadata = self.control_copy_fixture(copy_body=b"modified stdout")
        with self.assertRaisesRegex(ValueError, "differs from its original source"):
            verify_control_copy(sink, metadata)


    def test_original_state_copy_is_bound_to_complete_stdout_span(self):
        sink, metadata = self.control_copy_fixture()
        result = verify_control_copy(sink, metadata)["observer_state_copy"]
        self.assertTrue(result["whole_bytes_equal"])
        self.assertTrue(result["first_initialized_observer"])
        self.assertFalse(result["new_state_semantics_claimed"])
        self.assertEqual(result["scenario_id"], 1)
        self.assertEqual(result["body_span"], {"offset": 6, "bytes": 768})

    def test_original_state_copy_content_change_is_refused(self):
        sink, metadata = self.control_copy_fixture(changed_state=True)
        with self.assertRaisesRegex(ValueError, "differs from original stdout body"):
            verify_control_copy(sink, metadata)

    def test_original_state_copy_body_extent_change_is_refused(self):
        sink, metadata = self.control_copy_fixture(bad_span=True)
        with self.assertRaisesRegex(ValueError, "body extent differs"):
            verify_control_copy(sink, metadata)

    def test_original_state_copy_requires_initialized_spans(self):
        sink, metadata = self.control_copy_fixture(initialized=False)
        with self.assertRaisesRegex(ValueError, "first initialized observer source missing"):
            verify_control_copy(sink, metadata)


    def blocked_origins_fixture(self):
        artifacts = {"/original/build/member.elf": {"bytes": 1},
                     "build-reader/dual_build_evidence.py": {"bytes": 2},
                     "build-reader/qualification-reader-v1.py": {"bytes": 3}}
        paths = sorted(["/original/native", *artifacts])
        return {"blocked_original_paths": paths}, {"build": {"artifacts": artifacts}}

    def test_original_blocked_origins_preserve_normalized_build_keys(self):
        metadata, baseline = self.blocked_origins_fixture()
        result = verify_blocked_origins(metadata, baseline)
        self.assertEqual(result["absolute_forbidden_paths"], 2)
        self.assertEqual(result["normalized_build_keys"],
                         ["build-reader/dual_build_evidence.py",
                          "build-reader/qualification-reader-v1.py"])
        self.assertTrue(result["original_child_filters_absolute_paths_unchanged"])

    def test_original_blocked_origins_refuse_unbound_relative_name(self):
        metadata, baseline = self.blocked_origins_fixture()
        metadata["blocked_original_paths"] = sorted(metadata["blocked_original_paths"] + ["other"])
        with self.assertRaisesRegex(ValueError, "normalized build-origin keys differ"):
            verify_blocked_origins(metadata, baseline)

    def test_original_blocked_origins_refuse_omitted_build_path(self):
        metadata, baseline = self.blocked_origins_fixture()
        metadata["blocked_original_paths"].remove("/original/build/member.elf")
        with self.assertRaisesRegex(ValueError, "blocked build artifacts omitted"):
            verify_blocked_origins(metadata, baseline)

    def test_original_blocked_origins_refuse_duplicate_or_wrong_types(self):
        metadata, baseline = self.blocked_origins_fixture()
        original = metadata["blocked_original_paths"]
        for changed in (original + original[:1], list(reversed(original)), [None], {}):
            metadata["blocked_original_paths"] = changed
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "inventory differs"):
                verify_blocked_origins(metadata, baseline)


if __name__ == "__main__":
    raise SystemExit(main())
