# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read one fixed failed batch artifact as data; never execute an archive member."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback
import types

START = time.monotonic_ns()
LIMIT = 300
CLEANUP = 3
MAX_LOGICAL = 16 << 30
MAX_SELECTED = 64 << 20
MAX_RETAINED = 128 << 20
RUN = 47357168267
JOB = 145138295283
HEAD = "68c938c834a7d88be8a902d6039ec9de0e5da9ce"
ARTIFACT = {
    "id": 15854499611,
    "name": "hia-original-diagnostics-6f91f697f1025281f428267b1a871d46bc71fdec-47239181793-1-batch-attempt-1",
    "bytes": 1093679272,
    "sha256": "ea66d01a737963cfb430325ee7db9127c42ca45fb960a4709d9af3f124c85917",
}
HELPER = {"bytes": 24884, "sha256": "c4763fbe6e8c3aecf807c719690412bc5f24183e37ffbc1bead3dc1fc9b85e0d"}
# The new child stderr is observed from the fixed, whole-ZIP-hashed artifact.
# Its bytes are not the previously failed child stderr from the older run.

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def stamp(value):
    return tuple(getattr(value, key) for key in (
        "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_mtime_ns", "st_ctime_ns"))

def load_helper(path):
    path = path.absolute()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "helper kind or links")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(HELPER["bytes"] + 1)
        require(pin(raw) == HELPER, "complete frozen transport helper differs")
        require(stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat()), "helper changed")
        module = types.ModuleType("_fixed_original_batch_transport")
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        return module, raw
    finally:
        os.close(fd)

def verify_api(run, job, artifact):
    require(run["id"] == RUN and run["head_sha"] == HEAD and run["run_attempt"] == 1
            and run["repository"]["full_name"] == "TrillionniumFoundation/hepta-runtime",
            "exact original run/head/attempt/repository")
    require(job["id"] == JOB and job["run_id"] == RUN and job["head_sha"] == HEAD
            and job["name"] == "Complete original batch group with explicit continuation"
            and job["status"] == "completed" and job["conclusion"] == "failure",
            "fixed original failed batch job")
    failure = [s for s in job["steps"] if s["conclusion"] == "failure"]
    require(len(failure) == 1 and failure[0]["name"] == "Execute every complete original recipe in this group",
            "original failing step differs")
    require(artifact["id"] == ARTIFACT["id"] and artifact["name"] == ARTIFACT["name"]
            and artifact["size_in_bytes"] == ARTIFACT["bytes"]
            and artifact["digest"] == "sha256:" + ARTIFACT["sha256"]
            and artifact["expired"] is False and artifact["workflow_run"]["id"] == RUN
            and artifact["workflow_run"]["head_sha"] == HEAD, "fixed original artifact differs")

def selected_outer(name):
    return (name == "manifest.json"
            or name.endswith("/batch-write-rust-compare.stderr")
            or name.endswith("/batch-write-rust-compare.stdout")
            or PurePosixPath(name).name in {"result.json.gz", "original.json.gz"})

def suffix(name, expected):
    return name == expected or name.endswith("/" + expected)

def selected_tar(name):
    # These paths are labels only. All retained members use independent flat names.
    parts = PurePosixPath(name).parts
    if "batch-continuation-v1" in parts:
        return name.endswith(".json")
    if "batch-write-original" in parts:
        tail = parts[parts.index("batch-write-original") + 1:]
        if len(tail) == 1:
            return tail[0].endswith((".json", ".stderr", ".txt")) or tail[0] == "wide.stdout"
        return name.endswith((".json", ".receipt", ".stderr", ".txt"))
    return name.endswith("/batch-write-rust-compare.stderr") or name.endswith("/batch-write-rust-compare.stdout")

class Retained:
    def __init__(self, root, budget):
        self.root, self.budget = root, budget
        self.rows, self.total = [], 0
        root.mkdir(mode=0o700)

    def save(self, domain, name, raw):
        self.budget.remaining()
        require(len(raw) <= MAX_SELECTED and self.total + len(raw) <= MAX_RETAINED,
                "unchanged 64/128 MiB selected data bounds")
        destination = self.root / ("%05d.bin" % len(self.rows))
        with destination.open("xb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        require(destination.read_bytes() == raw, "selected full write readback differs")
        self.rows.append({"domain": domain, "original_name": name,
                          "retained_name": "selected/" + destination.name, **pin(raw)})
        self.total += len(raw)

class CompleteStream:
    def __init__(self, raw, budget):
        self.raw, self.budget = raw, budget
        self.total = 0
        self.digest = hashlib.sha256()

    def read(self, size=-1):
        self.budget.remaining()
        require(size >= 0, "unbounded decoder read")
        result = self.raw.read(size)
        self.total += len(result)
        require(self.total <= MAX_LOGICAL, "decoded Unix physical bytes exceed 16 GiB")
        self.digest.update(result)
        return result

def process_start(pid):
    raw = Path("/proc/%d/stat" % pid).read_bytes()
    fields = raw[raw.rfind(b")") + 2:].split()
    require(len(fields) >= 20, "decoder identity stat truncated")
    return {"pid": pid, "start_ticks": int(fields[19]), "stat_raw": raw.decode()}

def scan_tar(helper, payload, expected, root, budget, retained, report):
    decoder = {"argv": ["/usr/bin/zstd", "--decompress", "--stdout", "--quiet"],
               "pid": None, "start_identity": None, "returncode": None,
               "reaped": False, "cleanup_seconds": CLEANUP, "first_error": None}
    report["decoder"] = decoder
    process = None
    first = None
    cleanup_deadline = None
    names = set()
    members = logical = regulars = symlinks = hardlinks = fifos = 0
    with helper.AnchoredDirectory(payload.parent) as parent:
        fd = os.open(payload.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=parent.root)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size == expected["bytes"], "held compressed payload identity")
            def full_payload_hash():
                os.lseek(fd, 0, os.SEEK_SET)
                digest = hashlib.sha256()
                while True:
                    budget.remaining()
                    raw = os.read(fd, 1 << 20)
                    if not raw:
                        break
                    digest.update(raw)
                require(digest.hexdigest() == expected["sha256"], "full compressed payload SHA")
                os.lseek(fd, 0, os.SEEK_SET)
            full_payload_hash()
            stderr_path = root / "decoder.stderr"
            with stderr_path.open("xb") as stderr, (root / "tar-inventory.jsonl").open("x") as inventory:
                try:
                    budget.remaining()
                    process = subprocess.Popen(decoder["argv"], stdin=fd,
                        stdout=subprocess.PIPE, stderr=stderr, start_new_session=True, close_fds=True)
                    decoder["pid"] = process.pid
                    decoder["start_identity"] = process_start(process.pid)
                    stream = CompleteStream(process.stdout, budget)
                    with tarfile.open(fileobj=stream, mode="r|") as archive:
                        for member in archive:
                            budget.remaining()
                            require(member.name not in names, "duplicate Unix member")
                            names.add(member.name)
                            members += 1
                            require(members <= 1000000 and member.size >= 0, "Unix member bound")
                            row = {"name": member.name, "type": member.type.decode("ascii", "backslashreplace"),
                                   "mode": member.mode, "uid": member.uid, "gid": member.gid,
                                   "linkname": member.linkname, "bytes": member.size}
                            symlinks += member.issym()
                            hardlinks += member.islnk()
                            fifos += member.isfifo()
                            if member.isfile():
                                regulars += 1
                                logical += member.size
                                require(logical <= MAX_LOGICAL, "Unix logical regular bytes exceed 16 GiB")
                                keep = selected_tar(member.name)
                                require(not keep or member.size <= MAX_SELECTED, "selected Unix member exceeds 64 MiB")
                                digest, count, chunks = hashlib.sha256(), 0, []
                                source = archive.extractfile(member)
                                require(source is not None, "regular Unix payload is missing")
                                with source:
                                    while True:
                                        budget.remaining()
                                        raw = source.read(1 << 20)
                                        if not raw:
                                            break
                                        count += len(raw); digest.update(raw)
                                        if keep:
                                            chunks.append(raw)
                                require(count == member.size, "short Unix regular payload")
                                row["sha256"] = digest.hexdigest()
                                if keep:
                                    retained.save("unix", member.name, b"".join(chunks))
                            inventory.write(json.dumps(row, sort_keys=True) + "\n")
                    # Consume through actual decoder EOF, including tar padding/trailer.
                    while stream.read(1 << 20):
                        pass
                    decoder["returncode"] = process.wait(timeout=budget.remaining())
                    decoder["reaped"] = process.returncode is not None
                    require(process.returncode == 0, "owned zstd decoder nonzero")
                    report["tar"] = {"member_count": members, "regular_logical_bytes": logical,
                                     "regular_members": regulars, "symlink_members": symlinks,
                                     "hardlink_members": hardlinks, "fifo_members": fifos,
                                     "complete_physical_bytes": stream.total,
                                     "complete_physical_sha256": stream.digest.hexdigest(),
                                     "all_regular_payloads_fully_hashed": True,
                                     "archive_members_executed": False, "symlinks_followed": False}
                    inventory.flush(); os.fsync(inventory.fileno())
                except BaseException as error:
                    first = error
                    decoder["first_error"] = {"type": type(error).__name__, "message": str(error)}
                    raise
                finally:
                    if process is not None:
                        try:
                            if process.poll() is None:
                                cleanup_deadline = time.monotonic_ns() + CLEANUP * 1000000000
                                try:
                                    os.killpg(process.pid, signal.SIGKILL)
                                except ProcessLookupError:
                                    pass
                                process.wait(timeout=max(0.001, (cleanup_deadline - time.monotonic_ns()) / 1e9))
                        except BaseException as error:
                            decoder["cleanup_error"] = {"type": type(error).__name__, "message": str(error)}
                            if first is None:
                                raise
                            BaseException.add_note(first, "Decoder cleanup: " + repr(error))
                        finally:
                            decoder["returncode"] = process.returncode
                            decoder["reaped"] = process.returncode is not None
                            if process.stdout is not None:
                                try:
                                    process.stdout.close()
                                except BaseException as error:
                                    decoder["stdout_close_error"] = repr(error)
                                    if first is None:
                                        raise
                                    BaseException.add_note(first, "Decoder stdout close: " + repr(error))
                    try:
                        stderr.flush(); os.fsync(stderr.fileno())
                    except BaseException as error:
                        decoder["stderr_save_error"] = repr(error)
                        if first is None:
                            raise
                        BaseException.add_note(first, "Decoder stderr save: " + repr(error))
            decoder["stderr"] = pin(helper.read_regular(stderr_path, 1 << 20))
            full_payload_hash()
            require(stamp(before) == stamp(os.fstat(fd)) == stamp(
                os.stat(payload.name, dir_fd=parent.root, follow_symlinks=False)), "held compressed payload changed")
            parent.fence()
        finally:
            os.close(fd)
    budget.remaining()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport-source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    helper, helper_raw = load_helper(args.transport_source)
    budget = helper.Budget()
    budget.started, budget.deadline = START, START + LIMIT * 1000000000
    root = args.output.absolute()
    root.mkdir(mode=0o700)
    retained = Retained(root / "selected", budget)
    report = {"schema": "hepta.runtime.fixed-original-batch-failure-readback.v2", "status": "HOLD",
              "original": ARTIFACT, "original_run": RUN, "original_job": JOB, "original_head": HEAD,
              "helper": HELPER, "commands": [], "selected": retained.rows,
              "observer_seconds": LIMIT, "cleanup_seconds": CLEANUP,
              "old_batch_status": "FAIL", "batch_rerun": False, "archive_programs_executed": False,
              "native_qualification_promoted": False, "first_error": None}
    def expired(*_):
        raise TimeoutError("single fixed batch artifact readback absolute 300-second deadline")
    old_handler = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, budget.remaining())
    primary = None
    success = False
    try:
        run = helper.api("actions/runs/" + str(RUN), root / "run.json", budget, report["commands"])
        job = helper.api("actions/jobs/" + str(JOB), root / "job.json", budget, report["commands"])
        artifact = helper.api("actions/artifacts/" + str(ARTIFACT["id"]),
                              root / "artifact.json", budget, report["commands"])
        verify_api(run, job, artifact)
        archive = root / "original.zip"
        got = helper.command_to_file(["gh", "api", "repos/TrillionniumFoundation/hepta-runtime/actions/artifacts/"
                                     + str(ARTIFACT["id"]) + "/zip"],
                                    archive, ARTIFACT["bytes"], budget, report["commands"])
        require(got == {k: ARTIFACT[k] for k in ("bytes", "sha256")}, "full official ZIP pin differs")
        inventory, readback = helper.extract_payload(archive, ARTIFACT, root / "payload", budget)
        helper.durable_json(root / "zip-inventory.json", inventory)
        report["whole_zip"] = got
        report["zip_members"] = len(inventory)
        report["zip_postwrite_readback"] = readback
        payloads = [x for x in inventory if x["name"] == "failure-evidence.tar.zst"]
        require(len(payloads) == 1, "unique fixed compressed Unix payload missing")
        manifest = helper.strict_json(helper.read_regular(root / "payload" / "manifest.json", MAX_SELECTED))
        require(manifest["schema"] == "hepta.runtime.native-failure-evidence.v1"
                and manifest["status"] == "COMPLETE" and manifest["diagnostics_complete"] is True
                and manifest["original_failure_reclassified_as_pass"] is False
                and manifest["source_links_dereferenced"] is False
                and manifest["fixture_permissions_changed"] is False,
                "fixed original complete failure archive profile differs")
        original_archive = manifest["archive"]
        require(original_archive["complete"] is True and original_archive["timed_out"] is False
                and original_archive["exit_code"] == original_archive["compressor_exit_code"]
                == original_archive["stream_copy_exit_code"] == 0
                and original_archive["retained_archive_matches_decoded_stream"] is True
                and {k: original_archive["archive"][k] for k in ("bytes", "sha256")}
                == {k: payloads[0][k] for k in ("bytes", "sha256")},
                "complete original archive owner or full compressed payload pin differs")
        report["original_archive_owner"] = original_archive
        for row in inventory:
            if selected_outer(row["name"]):
                raw = helper.read_regular(root / "payload" / row["name"], MAX_SELECTED)
                require(pin(raw) == {k: row[k] for k in ("bytes", "sha256")}, "selected outer full pin")
                retained.save("zip", row["name"], raw)
        found = [x for x in retained.rows if x["original_name"].endswith("/batch-write-rust-compare.stderr")]
        require(len(found) == 1, "one actual original batch child stderr is required")
        report["actual_original_batch_child_stderr"] = dict(found[0])
        report["previous_failure_stderr_pin_reused"] = False
        scan_tar(helper, root / "payload" / payloads[0]["name"], payloads[0],
                 root, budget, retained, report)
        require(report["tar"]["member_count"] == original_archive["tar_members"]
                and all(report["tar"][key] == original_archive[key] for key in (
                    "regular_logical_bytes", "regular_members", "symlink_members", "hardlink_members", "fifo_members")),
                "complete independent Unix inventory differs from original full stream readback")
        require(any(x["domain"] == "unix" and suffix(x["original_name"], "batch-write-original/wide.stderr")
                    for x in retained.rows), "actual nested wide stderr was not retained")
        require(any(x["domain"] == "unix" and suffix(x["original_name"], "batch-write-original/result.json")
                    for x in retained.rows), "actual nested original command/owner report was not retained")
        require(helper.read_regular(args.transport_source, HELPER["bytes"]) == helper_raw, "helper changed after full readback")
        report["retained_bytes"] = retained.total
        report["elapsed_ns"] = time.monotonic_ns() - START
        report["status"] = "COMPLETE_FIXED_FAILURE_READBACK"
        budget.remaining()
        helper.durable_json(root / "selected-index.json", retained.rows)
        helper.durable_json(root / "report.json", report)
        print(json.dumps({"status": report["status"], "report": pin((root / "report.json").read_bytes()),
                          "zip_members": report["zip_members"], "tar": report["tar"],
                          "selected_files": len(retained.rows), "retained_bytes": retained.total}), flush=True)
        budget.remaining()
        success = True
    except BaseException as error:
        primary = error
        report["status"] = "HOLD"
        report["first_error"] = {"type": type(error).__name__, "message": str(error),
                                 "traceback": traceback.format_exc()}
    finally:
        try:
            if not success:
                # Keep any first durable report/index intact on a late failure.
                for path, value in (
                    (root / ("terminal-hold.json" if (root / "report.json").exists() else "report.json"), report),
                    (root / ("selected-index-hold.json" if (root / "selected-index.json").exists()
                             else "selected-index.json"), retained.rows),
                ):
                    try:
                        helper.durable_json(path, value)
                    except BaseException as save_error:
                        if primary is not None:
                            BaseException.add_note(primary, "Failure evidence save: " + repr(save_error))
                        print(json.dumps({"status": "HOLD", "save_error": repr(save_error),
                                          "first_error": report["first_error"]}), file=sys.stderr, flush=True)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old_handler)
    if primary is not None:
        print(json.dumps({"status": "HOLD", "first_error": report["first_error"], "original_batch_still_failed": True}), flush=True)
    return 0 if success else 1

if __name__ == "__main__":
    raise SystemExit(main())
