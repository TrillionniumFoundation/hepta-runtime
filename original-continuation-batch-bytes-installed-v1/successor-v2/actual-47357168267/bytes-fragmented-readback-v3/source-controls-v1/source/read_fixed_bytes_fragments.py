# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fully read one fixed original bytes ZIP with explicit lossless fragment transport."""
from __future__ import annotations
import argparse
import datetime
import hashlib
import gzip
import io
import json
import math
import os
from pathlib import Path
import signal
import stat
import sys
import time
import types
import zipfile
import zlib

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
RUN = 47357168267
HEAD = "68c938c834a7d88be8a902d6039ec9de0e5da9ce"
TREE = "d1edeb2e5371cb38dd0e9734499c7377b8970583"
JOB = 145138295484
JOB_NAME = "Complete original bytes group with explicit continuation"
ARTIFACT = {"id": 15856709000,
 "name": "hia-original-shard-6f91f697f1025281f428267b1a871d46bc71fdec-47239181793-1-bytes",
 "bytes": 686980631, "sha256": "8ee37b0580b38acffe20d2d969486d4814afb34bd0897e05d7da429bb94d83a6"}
NATIVE_INVOCATION = "47239181793-1"
NATIVE_SHA256 = "8874e133ecdfaa1fa6a49d6c64a0c8f21dc2cf37aba52df1261d039a5cbfb0c0"
SEAL_SHA256 = "5e48d6e06ed2ac66379d3d8c89f3efb1dc06f67a9bdb3703167b40e60792ed67"
RECIPES = ("runtime_bytes", "text_budget", "line_verify", "editable_content", "view_render",
 "view_render_growth", "view_read", "view_params", "view_call", "runtime_mcp", "line_endpoint",
 "delta", "binary_codec", "policy", "filesystem_public", "text_editor_params")
SEAL = "original-shard.json"
RESULT = "original-shard-report.json"
LIMIT, CLEANUP = 300, 3
MAX_LOGICAL, MAX_MEMBER, MAX_RETAINED_ENCODED = 16 << 30, 64 << 20, 128 << 20
RAW_FRAGMENT = 32 << 20
ROOT_PINS = {
    SEAL: {"bytes": 1653506, "sha256": "5e48d6e06ed2ac66379d3d8c89f3efb1dc06f67a9bdb3703167b40e60792ed67",
           "git_blob": "70861a2b32772d5180e5feee4b7d13cde98237e8"},
    RESULT: {"bytes": 74295073, "sha256": "10ac9655ab233d9246754ef265ee51765394f2fc069ebf0860f0f40c1467fbdb",
             "git_blob": "e5db5d9d312053d29a760745e57106d54f944270"}}
HELPER = {"bytes": 24884, "sha256": "c4763fbe6e8c3aecf807c719690412bc5f24183e37ffbc1bead3dc1fc9b85e0d",
          "git_blob": "710432967953ad93d58dc91cf33997474515ef0c"}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read_source(path):
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        pbefore = os.fstat(parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size < 1 << 20, "ordinary bounded observer source required")
            raw = stream.read((1 << 20) + 1)
            require(len(raw) == before.st_size and stamp(before) == stamp(os.fstat(stream.fileno()))
                    == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "observer source changed while read")
        require(stamp(pbefore) == stamp(os.fstat(parent))
                == stamp(path.parent.lstat()), "observer source directory identity changed")
        return raw, stamp(before)
    finally:
        os.close(parent)

def load_helper(path):
    raw, identity = read_source(path)
    require(pin(raw) == HELPER, "complete original transport helper differs")
    module = types.ModuleType("fixed_original_artifact_transport")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module, raw, identity

class Budget:
    def __init__(self, start, clock=time.monotonic_ns):
        self.started, self.clock = start, clock
        self.deadline = start + LIMIT * 1000000000
    def remaining(self):
        left = (self.deadline - self.clock()) / 1000000000
        if left <= 0:
            raise TimeoutError("fixed original bytes ZIP 300-second readback deadline")
        return left

def full_hash(stream, budget):
    stream.seek(0)
    digest, size = hashlib.sha256(), 0
    while True:
        budget.remaining()
        raw = stream.read(1 << 20)
        if not raw:
            break
        size += len(raw)
        digest.update(raw)
    return {"bytes": size, "sha256": digest.hexdigest()}

def read_member(zipped, entry, budget):
    require(entry.file_size <= MAX_MEMBER, "selected original report exceeds 64 MiB")
    chunks, size = [], 0
    with zipped.open(entry) as stream:
        while True:
            budget.remaining()
            raw = stream.read(1 << 20)
            if not raw:
                break
            size += len(raw)
            require(size <= entry.file_size, "original report exceeds declared ZIP size")
            chunks.append(raw)
    require(size == entry.file_size, "short original report")
    return b"".join(chunks)

def verify_api(run, jobs, artifact, commit):
    require(run["id"] == RUN and run["run_attempt"] == 1 and run["head_sha"] == HEAD
            and run["status"] == "completed" and run["conclusion"] == "failure"
            and run["repository"]["full_name"] == REPOSITORY,
            "completed original run identity differs")
    require(commit["sha"] == HEAD and commit["tree"]["sha"] == TREE,
            "original continuation tree differs")
    require(type(jobs["total_count"]) is int and jobs["total_count"] <= 100
            and jobs["total_count"] == len(jobs["jobs"]), "complete original jobs page required")
    found = [x for x in jobs["jobs"] if x["id"] == JOB]
    require(len(found) == 1, "original bytes job is missing or duplicated")
    job = found[0]
    require(job["run_id"] == RUN and job["run_attempt"] == 1 and job["head_sha"] == HEAD
            and job["name"] == JOB_NAME and job["status"] == "completed"
            and job["conclusion"] == "success", "original bytes job terminal differs")
    for name in ("Execute every complete original recipe in this group",
                 "Retain complete successful original process and corpus evidence",
                 "Retain complete explicit continuation implementation and deployment receipt"):
        rows = [x for x in job["steps"] if x["name"] == name]
        require(len(rows) == 1 and rows[0]["status"] == "completed"
                and rows[0]["conclusion"] == "success", "original required step differs: " + name)
    started = datetime.datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))
    completed = datetime.datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
    elapsed = (completed - started).total_seconds()
    require(0 < elapsed <= 2700, "original 45-minute job interval differs")
    require(artifact["id"] == ARTIFACT["id"] and artifact["name"] == ARTIFACT["name"]
            and artifact["size_in_bytes"] == ARTIFACT["bytes"]
            and artifact["digest"] == "sha256:" + ARTIFACT["sha256"]
            and artifact["expired"] is False and artifact["workflow_run"]["id"] == RUN
            and artifact["workflow_run"]["head_sha"] == HEAD, "fixed original artifact differs")
    return {"job": JOB, "name": JOB_NAME, "started_at": job["started_at"],
            "completed_at": job["completed_at"], "whole_job_seconds": elapsed,
            "whole_job_budget_seconds": 2700, "conclusion": "success",
            "parent_run_conclusion": "failure", "parent_failure_preserved": True}

def report_domain(helper, seal, result, result_raw, seal_raw):
    require(hashlib.sha256(seal_raw).hexdigest() == SEAL_SHA256, "original stdout-bound shard seal differs")
    require(type(seal) is dict and set(seal) == {"schema", "binding", "files", "directories", "report_sha256"}
            and seal["schema"] == "hepta.runtime.original-shard.v1"
            and seal["report_sha256"] == hashlib.sha256(result_raw).hexdigest(),
            "complete original shard seal/report binding differs")
    binding = {"group": "bytes", "invocation": NATIVE_INVOCATION,
               "native_sha256": NATIVE_SHA256, "recipes": list(RECIPES)}
    require(seal["binding"] == binding and result["original_shard"] == binding,
            "original producer invocation or complete recipe domain differs")
    require(result["status"] == "ORIGINAL_SHARD_PASS" and result["phase"] == "original_shard_complete"
            and result["rust_comparison_status"] == "PARTIAL"
            and type(result["original_rust_comparisons"]) is dict
            and set(result["original_rust_comparisons"]) == set(RECIPES),
            "original complete group result differs")
    for name in RECIPES:
        require(type(result["original_rust_comparisons"][name]) is dict
                and result["original_rust_comparisons"][name].get("status") == "PASS",
                "original recipe result is not PASS: " + name)
    require(all(result.get(name) is False for name in
                ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified")),
            "original report promoted its scope")
    files, directories = seal["files"], seal["directories"]
    require(type(files) is dict and files and type(directories) is list
            and len(directories) == len(set(directories)), "original payload namespace type differs")
    dirs = set(directories)
    for name in directories:
        helper.member_parts(name)
    for name, row in files.items():
        parts = helper.member_parts(name)
        require(type(row) is dict and set(row) == {"bytes", "sha256", "mode"}
                and type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
                and type(row["sha256"]) is str and len(row["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in row["sha256"]),
                "original payload leaf pin differs")
        for index in range(1, len(parts)):
            require("/".join(parts[:index]) in dirs, "original payload parent omitted")
    require(not (set(files) & dirs), "original payload file/directory collision")
    process_map = result["rust_recipe_processes"]
    require(type(process_map) is dict and set(process_map) == set(RECIPES),
            "original recipe process map differs")
    names = set()
    for recipe, values in process_map.items():
        require(type(values) is list and all(type(x) is str and x and "/" not in x and "\\" not in x
                for x in values), "original process names differ")
        names.update(values)
    require(names, "original recipe process records are absent")
    checks = []
    for name in sorted(names):
        rows = [x for x in result["checks"] if x.get("name") == name]
        require(len(rows) == 1, "original process check missing or duplicate: " + name)
        row = rows[0]
        require(row["exit_code"] == 0 and row["timed_out"] is False
                and type(row["timeout_seconds"]) is int and row["timeout_seconds"] > 0,
                "original process did not complete under its declared bound")
        checks.append(row)
    selected = {SEAL, RESULT}
    for name in names:
        for suffix in (".stdout", ".stderr"):
            path = name + suffix
            require(path in files, "original full process stream is absent: " + path)
            selected.add("data/" + path)
    selected.update("data/" + name for name in files if name.startswith("original-continuation/")
                    and name.endswith(".json"))
    return files, selected, checks

class DecodedBudget:
    """Count every ZIP and retained-fragment decode, including repeated reads."""
    def __init__(self, budget):
        self.budget, self.bytes = budget, 0

    def add(self, size):
        self.budget.remaining()
        require(type(size) is int and size >= 0, "invalid decoded byte increment")
        self.bytes += size
        require(self.bytes <= MAX_LOGICAL, "all decode passes exceed original 16 GiB bound")


class MemberDigest:
    def __init__(self, size):
        require(type(size) is int and size >= 0, "invalid declared member length")
        self.declared, self.size, self.crc = size, 0, 0
        self.sha = hashlib.sha256()
        self.git = hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0")

    def add(self, raw):
        self.size += len(raw)
        require(self.size <= self.declared, "decoded bytes exceed declared complete length")
        self.sha.update(raw)
        self.git.update(raw)
        self.crc = zlib.crc32(raw, self.crc)

    def finish(self, crc=None):
        require(self.size == self.declared, "short complete member or fragment")
        require(crc is None or self.crc & 0xffffffff == crc,
                "complete original member CRC differs")
        return {"bytes": self.size, "sha256": self.sha.hexdigest(),
                "git_blob": self.git.hexdigest(), "crc32": "%08x" % (self.crc & 0xffffffff)}


def hash_member(source, entry, budget, decoded):
    digest = MemberDigest(entry.file_size)
    while True:
        budget.remaining()
        raw = source.read(1 << 20)
        if not raw:
            break
        decoded.add(len(raw))
        digest.add(raw)
    return digest.finish(entry.CRC)


def decode_fragment(source, row, budget, decoded, accept):
    """One bounded gzip frame; no trailing or concatenated member is accepted."""
    require(type(row["raw"]["bytes"]) is int and 0 <= row["raw"]["bytes"] <= RAW_FRAGMENT,
            "fragment raw length differs")
    require(type(row["encoded"]["bytes"]) is int
            and 0 < row["encoded"]["bytes"] <= MAX_MEMBER,
            "fragment encoded length exceeds original 64 MiB bound")
    compressed = MemberDigest(row["encoded"]["bytes"])
    expanded = MemberDigest(row["raw"]["bytes"])
    decoder = zlib.decompressobj(31)
    first = True
    while True:
        budget.remaining()
        block = source.read(1 << 20)
        if not block:
            break
        if first:
            require(len(block) >= 10 and block[:4] == b"\x1f\x8b\x08\x00"
                    and block[4:8] == b"\0\0\0\0",
                    "fragment must use one anonymous gzip frame with mtime zero")
            first = False
        compressed.add(block)
        pending = block
        while pending:
            budget.remaining()
            raw = decoder.decompress(pending, 1 << 20)
            pending = decoder.unconsumed_tail
            require(not decoder.unused_data, "trailing or concatenated gzip fragment")
            decoded.add(len(raw))
            expanded.add(raw)
            if raw:
                accept(raw)
            require(not decoder.eof or not pending, "gzip stream ended before input exhausted")
    require(not first and decoder.eof and not decoder.unused_data
            and not decoder.unconsumed_tail, "incomplete gzip fragment")
    require(compressed.finish() == row["encoded"], "retained compressed fragment pin differs")
    require(expanded.finish() == row["raw"], "complete decoded fragment pin differs")


class Fragments:
    """Independent frames in a held, exact, fixed-index output namespace."""
    def __init__(self, helper, destination, budget, decoded):
        self.helper, self.destination = helper, destination
        self.budget, self.decoded = budget, decoded
        self.anchor = helper.AnchoredDirectory(destination, create=True)
        self.payload = helper.Payload(self.anchor, budget)
        self.members, self.encoded = {}, 0
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, kind, first, traceback):
        errors = []
        try:
            self.anchor.fence()
        except BaseException as error:
            errors.append(error)
        try:
            self.anchor.close()
        except BaseException as error:
            errors.append(error)
        self.closed = True
        if first is not None:
            for error in errors:
                BaseException.add_note(first, "Fragment output cleanup: " + repr(error))
            return False
        if errors:
            for error in errors[1:]:
                BaseException.add_note(errors[0], "Additional fragment output cleanup: " + repr(error))
            raise errors[0]
        return False

    def write_member(self, name, member_index, entry, source):
        require(not self.closed and name not in self.members, "duplicate or closed selected member")
        require(type(member_index) is int and 0 <= member_index < 1000000,
                "selected member index differs")
        digest = MemberDigest(entry.file_size)
        fragments, offset = [], 0
        while offset < entry.file_size or not fragments:
            target = min(RAW_FRAGMENT, entry.file_size - offset)
            chunks, size = [], 0
            while size < target:
                self.budget.remaining()
                raw = source.read(min(1 << 20, target - size))
                require(raw, "short original selected member")
                self.decoded.add(len(raw))
                digest.add(raw)
                chunks.append(raw)
                size += len(raw)
            raw = b"".join(chunks)
            self.budget.remaining()
            encoded = gzip.compress(raw, compresslevel=1, mtime=0)
            self.budget.remaining()
            require(len(encoded) <= MAX_MEMBER, "gzip fragment exceeds original 64 MiB bound")
            self.encoded += 4 * ((len(encoded) + 2) // 3)
            require(self.encoded <= MAX_RETAINED_ENCODED,
                    "retained fragments exceed original 128 MiB encoded bound")
            parts = ("%06d" % member_index, "%06d.gz" % len(fragments))
            encoded_digest = MemberDigest(len(encoded))
            encoded_digest.add(encoded)
            encoded_pin = encoded_digest.finish()
            raw_digest = MemberDigest(len(raw))
            raw_digest.add(raw)
            row = {"index": len(fragments), "path": "/".join(parts),
                   "raw_offset": offset, "raw": raw_digest.finish(), "encoded": encoded_pin}
            actual = self.payload.write(parts, io.BytesIO(encoded), len(encoded),
                                        int(encoded_pin["crc32"], 16))
            require(actual == {key: encoded_pin[key] for key in ("bytes", "sha256", "crc32")},
                    "compressed fragment writer identity differs")
            fragments.append(row)
            offset += len(raw)
        self.budget.remaining()
        extra = source.read(1)
        self.decoded.add(len(extra))
        require(not extra, "selected original member exceeds declared length")
        identity = digest.finish(entry.CRC)
        value = {"name": name, "member_index": member_index, **identity, "fragments": fragments}
        self.members[name] = value
        return identity

    def reconstruct(self, name, accept=lambda raw: None):
        require(not self.closed and name in self.members, "unknown or closed selected member")
        member = self.members[name]
        require(type(member["fragments"]) is list and member["fragments"],
                "selected member has no complete fragment")
        expected_count = max(1, (member["bytes"] + RAW_FRAGMENT - 1) // RAW_FRAGMENT)
        require(len(member["fragments"]) == expected_count, "selected fragment count differs")
        whole = MemberDigest(member["bytes"])
        offset = 0
        for index, row in enumerate(member["fragments"]):
            require(row["index"] == index and row["raw_offset"] == offset,
                    "fragment order or contiguous offset differs")
            require(row["path"] == "%06d/%06d.gz" % (member["member_index"], index),
                    "fixed selected fragment path differs")
            require(row["raw"]["bytes"] == min(RAW_FRAGMENT, member["bytes"] - offset),
                    "fragment raw boundary differs")
            parts = self.helper.member_parts(row["path"])
            require(parts in self.payload.files, "fragment was not written by this owner")
            expected = self.payload.files[parts]
            with self.payload.parent(parts[:-1]) as parent:
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
                with os.fdopen(fd, "rb") as source:
                    before = os.fstat(source.fileno())
                    require(self.helper.stamp(before) == expected["stamp"]
                            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                            and stat.S_IMODE(before.st_mode) == 0o644,
                            "retained fragment identity changed before decode")
                    def consume(raw):
                        whole.add(raw)
                        accept(raw)
                    decode_fragment(source, row, self.budget, self.decoded, consume)
                    require(self.helper.stamp(before) == self.helper.stamp(os.fstat(source.fileno()))
                            == self.helper.stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)),
                            "retained fragment changed during independent decode")
            offset += row["raw"]["bytes"]
        identity = whole.finish()
        require(identity == {key: member[key] for key in identity},
                "reconstructed complete selected member differs")
        self.budget.remaining()
        return identity

    def raw_json(self, name, fixed):
        chunks = []
        actual = self.reconstruct(name, chunks.append)
        require({key: actual[key] for key in ("bytes", "sha256", "git_blob")} == fixed,
                "fixed complete original root report pin differs")
        raw = b"".join(chunks)
        self.budget.remaining()
        require(pin(raw) == fixed, "reconstructed root report byte buffer differs")
        return raw, self.helper.strict_json(raw)

    def verify_all(self, selected):
        require(set(self.members) == set(selected), "selected fragment member namespace differs")
        observed = {name: self.reconstruct(name) for name in sorted(selected)}
        complete = self.payload.verify()
        require(complete["files"] == sum(len(x["fragments"]) for x in self.members.values()),
                "fragment file inventory differs")
        self.anchor.fence()
        return {"members": observed, "encoded_files": complete,
                "all_selected_raw_bytes_reconstructed": True}

    def final_physical_verify(self):
        require(self.closed, "final transport guard must independently reopen all output")
        with self.helper.AnchoredDirectory(self.destination) as anchor:
            payload = self.helper.Payload(anchor, self.budget)
            payload.directories = dict(self.payload.directories)
            payload.files = dict(self.payload.files)
            return payload.verify()


def scan_zip(helper, archive, expected, destination, budget, report):
    """Original semantic checks, all raw ZIP bytes, explicit lossless transport v2."""
    inventory = []
    decoded = DecodedBudget(budget)
    report["completed_member_count"] = 0
    report["complete_original_semantics_verified"] = False
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as held:
        before = os.fstat(held.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "original ZIP must be an ordinary held file")
        require(full_hash(held, budget) == expected, "complete original ZIP pin differs")
        held.seek(0)
        with zipfile.ZipFile(held) as zipped:
            entries = zipped.infolist()
            require(0 < len(entries) <= 1000000
                    and len({x.filename for x in entries}) == len(entries),
                    "original ZIP member set is empty, duplicate or oversized")
            require(sum(x.file_size for x in entries) <= MAX_LOGICAL,
                    "original ZIP logical domain exceeds 16 GiB")
            for entry in entries:
                helper.member_parts(entry.filename)
                require(not entry.is_dir() and not entry.flag_bits & 1
                        and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                        "special, encrypted or directory ZIP member")
            by_name = {x.filename: x for x in entries}
            positions = {x.filename: i for i, x in enumerate(entries)}
            require(SEAL in by_name and RESULT in by_name, "two original root reports are missing")
            with Fragments(helper, destination, budget, decoded) as fragments:
                for name in (SEAL, RESULT):
                    with zipped.open(by_name[name]) as source:
                        fragments.write_member(name, positions[name], by_name[name], source)
                seal_raw, seal = fragments.raw_json(SEAL, ROOT_PINS[SEAL])
                result_raw, result = fragments.raw_json(RESULT, ROOT_PINS[RESULT])
                files, selected, checks = report_domain(helper, seal, result, result_raw, seal_raw)
                require(set(by_name) == {SEAL, RESULT, *("data/" + name for name in files)},
                        "original ZIP omits or adds a declared shard member")
                report["central_directory_count"] = len(entries)
                for entry in entries:
                    budget.remaining()
                    report["active_member"] = entry.filename
                    with zipped.open(entry) as source:
                        if entry.filename in selected and entry.filename not in fragments.members:
                            identity = fragments.write_member(entry.filename, positions[entry.filename],
                                                              entry, source)
                        else:
                            identity = hash_member(source, entry, budget, decoded)
                            if entry.filename in fragments.members:
                                require(identity == {key: fragments.members[entry.filename][key]
                                                     for key in identity},
                                        "root report differs on second complete ZIP read")
                    if entry.filename.startswith("data/"):
                        expected_leaf = files[entry.filename[5:]]
                        require(identity["bytes"] == expected_leaf["bytes"]
                                and identity["sha256"] == expected_leaf["sha256"],
                                "complete original shard payload pin differs: " + entry.filename)
                    inventory.append({"name": entry.filename, **identity,
                        "compressed_bytes": entry.compress_size, "compression_method": entry.compress_type,
                        "local_header_offset": entry.header_offset,
                        "original_external_attr": entry.external_attr, "fully_streamed": True,
                        "raw_bytes_retained_as_fragments": entry.filename in selected})
                    report["completed_member_count"] = len(inventory)
                report["active_member"] = None
                report["selected_readback"] = fragments.verify_all(selected)
                report["selected_member_count"] = len(selected)
                report["retained_fragment_base64_bytes"] = fragments.encoded
                report["original_reports"] = {SEAL: pin(seal_raw), RESULT: pin(result_raw)}
                report["original_binding"] = seal["binding"]
                report["original_recipe_process_checks"] = checks
                report["original_recipe_statuses"] = {
                    key: result["original_rust_comparisons"][key]["status"] for key in RECIPES}
                report["original_elapsed_seconds"] = result.get("original_shard_elapsed_seconds")
                report["original_process_map"] = result["rust_recipe_processes"]
                report["declared_directories"] = seal["directories"]
                report["original_scope_flags"] = {key: result.get(key) for key in
                    ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified")}
                report["declared_permission_bits_verified_as_metadata_not_restored"] = True
        require(full_hash(held, budget) == expected, "original ZIP changed after complete scan")
        require(stamp(before) == stamp(os.fstat(held.fileno())) == stamp(archive.lstat()),
                "original ZIP identity changed while scanning")
    require(len(inventory) == len(entries), "incomplete original member inventory")
    report["original_zip_identity"] = stamp(before)
    document = {"schema": "hepta.runtime.fixed-bytes-original-zip-stream-inventory.v2",
                "original_zip": expected, "member_count": len(inventory),
                "logical_bytes": sum(x["bytes"] for x in inventory), "members": inventory}
    index = {"schema": "hepta.runtime.lossless-gzip-fragments.v2", "original_zip": expected,
             "member_count": len(fragments.members), "raw_fragment_target_bytes": RAW_FRAGMENT,
             "encoded_fragment_limit_bytes": MAX_MEMBER, "base64_total_limit_bytes": MAX_RETAINED_ENCODED,
             "all_decoded_passes_limit_bytes": MAX_LOGICAL,
             "members": [fragments.members[name] for name in sorted(fragments.members)]}
    metadata_encoded = 0
    for name, value, field in (("complete-member-inventory.json", document, "inventory_report"),
                               ("fragment-index.json", index, "fragment_index")):
        raw = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
        require(len(raw) <= MAX_MEMBER, "complete transport metadata exceeds original 64 MiB bound")
        metadata_encoded += 4 * ((len(raw) + 2) // 3)
        require(fragments.encoded + metadata_encoded <= MAX_RETAINED_ENCODED,
                "fragments plus metadata exceed original 128 MiB encoded bound")
        budget.remaining()
        observed = helper.durable_json(destination.parent / name, value)
        require(observed == {key: pin(raw)[key] for key in ("bytes", "sha256")},
                "transport metadata persistence differs")
        report[field] = pin(raw)
    report["all_zip_members_crc_sha_git_and_namespace_checked"] = True
    report["logical_bytes"] = document["logical_bytes"]
    report["member_count"] = document["member_count"]
    report["all_decoded_passes_bytes"] = decoded.bytes
    report["complete_original_semantics_verified"] = True
    report["legacy_plain_reader_pass_claimed"] = False
    report["fragment_transport_schema"] = index["schema"]
    report["old_plain_reader_hold_preserved"] = True
    budget.remaining()
    return fragments



def bound_api(helper, path, out, budget, commands):
    """Bind the semantic API object to its complete original transport stdout."""
    count = len(commands)
    value = helper.api(path, out, budget, commands)
    require(len(commands) == count + 1, "API transport command count differs")
    budget.remaining()
    raw = helper.read_regular(out, helper.MAX_API)
    require({key: pin(raw)[key] for key in ("bytes", "sha256")} == commands[-1]["stdout"],
            "semantic API raw bytes differ from original command stdout")
    require(helper.strict_json(raw) == value, "semantic API object differs from retained raw bytes")
    budget.remaining()
    return value

def metadata_expectations(report, saved_report=None):
    """Use already observed identities, never new identities from the final reread."""
    paths = (("original-run.json", "actions/runs/" + str(RUN)),
             ("original-jobs.json", "actions/runs/" + str(RUN) + "/jobs?per_page=100&filter=latest"),
             ("original-artifact.json", "actions/artifacts/" + str(ARTIFACT["id"])),
             ("original-commit.json", "git/commits/" + HEAD),
             ("original.zip", "actions/artifacts/" + str(ARTIFACT["id"]) + "/zip"))
    rows = report.get("commands")
    require(type(rows) is list and len(rows) == len(paths),
            "complete original metadata command inventory required")
    expected = {}
    def checked(value, keys, label):
        require(type(value) is dict and set(value) == set(keys)
                and type(value["bytes"]) is int and value["bytes"] >= 0
                and type(value["sha256"]) is str and len(value["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in value["sha256"]),
                "invalid original metadata pin: " + label)
        if "git_blob" in keys:
            require(type(value["git_blob"]) is str and len(value["git_blob"]) == 40
                    and all(c in "0123456789abcdef" for c in value["git_blob"]),
                    "invalid original metadata Git pin: " + label)
        return dict(value)
    for (name, path), row in zip(paths, rows):
        require(type(row) is dict and row.get("argv") == ["gh", "api", "repos/" + REPOSITORY + "/" + path]
                and type(row.get("returncode")) is int and row["returncode"] == 0
                and row.get("reaped") is True,
                "original metadata command identity or terminal differs")
        stdout = checked(row.get("stdout"), ("bytes", "sha256"), name)
        stderr = checked(row.get("stderr"), ("bytes", "sha256"), name + ".stderr")
        if name == "original.zip":
            require(stdout == {key: ARTIFACT[key] for key in ("bytes", "sha256")},
                    "original ZIP download command pin differs")
        else:
            expected[name] = stdout
        expected[name + ".stderr"] = stderr
    for name, field in (("complete-member-inventory.json", "inventory_report"),
                        ("fragment-index.json", "fragment_index")):
        expected[name] = checked(report.get(field), ("bytes", "sha256", "git_blob"), name)
    report_pin = pin((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
    if saved_report is not None:
        require(checked(saved_report, ("bytes", "sha256"), "saved report")
                == {key: report_pin[key] for key in ("bytes", "sha256")},
                "saved report pin differs from the complete semantic report")
    expected["report.json"] = report_pin
    return expected

def final_retention_bound(helper, root, report, budget, fragments, saved_report=None):
    """Count all actually retained data and metadata after the final report exists."""
    require(fragments is not None, "complete fragment transport is absent")
    physical = fragments.final_physical_verify()
    metadata = {"original-run.json", "original-run.json.stderr", "original-jobs.json",
                "original-jobs.json.stderr", "original-artifact.json", "original-artifact.json.stderr",
                "original-commit.json", "original-commit.json.stderr", "original.zip.stderr",
                "complete-member-inventory.json", "fragment-index.json", "report.json"}
    expected = metadata_expectations(report, saved_report)
    require(set(expected) == metadata, "complete bound metadata namespace differs")
    encoded = fragments.encoded
    members = []
    with helper.AnchoredDirectory(root) as anchor:
        require(set(os.listdir(anchor.root)) == metadata | {"original.zip", "selected"},
                "final retained output namespace differs")
        require(stamp(os.stat("original.zip", dir_fd=anchor.root, follow_symlinks=False))
                == tuple(report["original_zip_identity"]), "original ZIP changed before final publication")
        for name in sorted(metadata):
            budget.remaining()
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=anchor.root)
            with os.fdopen(fd, "rb") as source:
                before = os.fstat(source.fileno())
                require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                        and before.st_size <= MAX_MEMBER, "retained metadata is not a bounded regular file")
                digest = MemberDigest(before.st_size)
                while True:
                    budget.remaining()
                    raw = source.read(1 << 20)
                    if not raw:
                        break
                    digest.add(raw)
                identity = digest.finish()
                require(stamp(before) == stamp(os.fstat(source.fileno()))
                        == stamp(os.stat(name, dir_fd=anchor.root, follow_symlinks=False)),
                        "retained metadata changed while fully reread")
            require(all(identity[key] == value for key, value in expected[name].items()),
                    "retained metadata differs from original bound pin: " + name)
            encoded += 4 * ((identity["bytes"] + 2) // 3)
            require(encoded <= MAX_RETAINED_ENCODED,
                    "all retained fragments and metadata exceed original 128 MiB encoded bound")
            members.append({"name": name, **identity})
        anchor.fence()
    budget.remaining()
    return {"all_actual_retained_base64_bytes": encoded, "metadata": members,
            "final_complete_fragment_readback": physical}

def final_receipt(helper, root, report, budget, fragments=None):
    saved = None
    try:
        budget.remaining()
        raw_report = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        require(len(raw_report) <= MAX_MEMBER, "final complete report exceeds original 64 MiB bound")
        saved = helper.durable_json(root / "report.json", report)
        retention = None
        if report["status"] == "COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK":
            retention = final_retention_bound(helper, root, report, budget, fragments, saved)
        print(json.dumps({"status": report["status"], "report": saved,
                          "elapsed_ns": budget.clock() - budget.started,
                          "original_run": RUN, "original_job": JOB,
                          "native_or_installed_qualification": False,
                          "final_retention": retention}, sort_keys=True), flush=True)
        budget.remaining()
        return report["status"] == "COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK"
    except BaseException as error:
        helper.durable_json(root / "terminal-hold.json",
            {"status": "HOLD", "first_report": saved, "first_error": report.get("error"),
             "terminal_error": {"type": type(error).__name__, "message": str(error)},
             "same_deadline_ns": budget.deadline, "completed_within_budget": False})
        return False

def main():
    started = time.monotonic_ns()
    budget = Budget(started)
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "reader requires Python -I -B and no optimization")
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY,
            "fixed repository execution required")
    root = Path(args.output).absolute()
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    source = Path(__file__).absolute()
    helper_path = source.with_name("transport_original_artifact.py")
    report = {"schema": "hepta.runtime.r8-fixed-bytes-fragmented-readback.v2", "status": "HOLD",
              "original_run": RUN, "original_job": JOB, "original_artifact": ARTIFACT,
              "original_native_invocation": NATIVE_INVOCATION,
              "historical_compiler": "d3e2c90173cf733e42b299d0c4274df4b593a12f",
              "frozen_runtime": "6f91f697f1025281f428267b1a871d46bc71fdec",
              "observer_wall_seconds": LIMIT, "cleanup_seconds": CLEANUP,
              "logical_limit_all_decode_passes": MAX_LOGICAL,
              "encoded_fragment_limit": MAX_MEMBER, "raw_fragment_target": RAW_FRAGMENT,
              "legacy_plain_member_limit_unchanged": MAX_MEMBER,
              "retained_encoded_limit": MAX_RETAINED_ENCODED,
              "new_run": os.environ.get("GITHUB_RUN_ID"),
              "new_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
              "artifact_programs_executed": False, "new_native_calls": 0,
              "new_runtime_qualification": False, "installed_qualification": False,
              "old_failures_reclassified": False, "commands": [], "error": None}
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), "an existing watchdog may not be replaced")
    def alarm(*_):
        raise TimeoutError("fixed original bytes ZIP 300-second readback deadline")
    previous = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, budget.remaining())
    helper = None
    fragments = None
    try:
        helper, helper_raw, helper_stamp = load_helper(helper_path)
        self_raw, self_stamp = read_source(source)
        report["observer_sources"] = {source.name: pin(self_raw), helper_path.name: pin(helper_raw)}
        run = bound_api(helper, "actions/runs/" + str(RUN), root / "original-run.json", budget, report["commands"])
        jobs = bound_api(helper, "actions/runs/" + str(RUN) + "/jobs?per_page=100&filter=latest",
                          root / "original-jobs.json", budget, report["commands"])
        artifact = bound_api(helper, "actions/artifacts/" + str(ARTIFACT["id"]),
                              root / "original-artifact.json", budget, report["commands"])
        commit = bound_api(helper, "git/commits/" + HEAD, root / "original-commit.json", budget, report["commands"])
        report["original_job_terminal"] = verify_api(run, jobs, artifact, commit)
        archive = root / "original.zip"
        expected = {k: ARTIFACT[k] for k in ("bytes", "sha256")}
        actual = helper.command_to_file(["gh", "api", "repos/" + REPOSITORY +
            "/actions/artifacts/" + str(ARTIFACT["id"]) + "/zip"], archive, ARTIFACT["bytes"],
            budget, report["commands"])
        require(actual == expected, "whole official ZIP download differs")
        fragments = scan_zip(helper, archive, expected, root / "selected", budget, report)
        require(read_source(source) == (self_raw, self_stamp)
                and read_source(helper_path) == (helper_raw, helper_stamp),
                "complete observer source changed during readback")
        report["status"] = "COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK"
        report["elapsed_ns"] = budget.clock() - budget.started
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        report["elapsed_ns"] = budget.clock() - budget.started
    try:
        if helper is None:
            with (root / "early-hold.json").open("x", encoding="utf-8") as stream:
                json.dump(report, stream, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            return 1
        return 0 if final_receipt(helper, root, report, budget, fragments) else 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)

if __name__ == "__main__":
    raise SystemExit(main())
