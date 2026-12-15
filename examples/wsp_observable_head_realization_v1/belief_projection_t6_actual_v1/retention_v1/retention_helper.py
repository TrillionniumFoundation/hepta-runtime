"""Frozen byte-only retention; no producer import or scientific payload decode."""
import binascii
import hashlib
import json
import os
import resource
import signal
import stat
import sys
import time
import zipfile

MIB = 1024 * 1024
CHUNK = 65536
ROOT_FD = None
LEDGER = None
LEDGER_BYTES = 0
START = time.monotonic()
PROGRESS = {"original_files_verified": 0, "original_bytes_verified": 0,
            "archive_members_written": 0, "archive_members_verified": 0,
            "archive_uncompressed_bytes_verified": 0}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def encoded(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True,
                       allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")

def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out

def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(
                          RuntimeError("non-finite JSON token")))

def rel_parts(name):
    require(isinstance(name, str) and 0 < len(name) <= 240, "invalid path length")
    require(name.isascii() and "\\" not in name and "\x00" not in name,
            "non-portable path")
    parts = name.split("/")
    require(all(p not in ("", ".", "..") and
                all(c.isalnum() or c in "._-" for c in p) for p in parts),
            "unsafe relative path")
    return parts

def file_identity(st):
    return {"device": st.st_dev, "inode": st.st_ino, "mode": st.st_mode,
            "uid": st.st_uid, "gid": st.st_gid, "bytes": st.st_size,
            "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns}

def dir_identity(st):
    return {k: v for k, v in file_identity(st).items()
            if k in ("device", "inode", "mode", "uid", "gid")}

def open_abs_dir(path):
    require(isinstance(path, str) and path.startswith("/") and path != "/",
            "absolute directory required")
    parts = rel_parts(path[1:])
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in parts:
            nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
        require(stat.S_ISDIR(os.fstat(fd).st_mode), "directory type")
        return fd
    except BaseException:
        os.close(fd)
        raise

def check_dir_path(path, saved):
    fd = open_abs_dir(path)
    try:
        require(dir_identity(os.fstat(fd)) == saved, "directory identity changed")
    finally:
        os.close(fd)

def open_relative(root, name):
    parts = rel_parts(name)
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return os.open(parts[-1], FILE_FLAGS, dir_fd=fd)
    finally:
        os.close(fd)

def check_pin(pin):
    require(type(pin) is dict and set(pin) == {"bytes", "sha256"}, "pin schema")
    require(type(pin["bytes"]) is int and pin["bytes"] >= 0, "pin bytes")
    h = pin["sha256"]
    require(isinstance(h, str) and len(h) == 64 and
            all(c in "0123456789abcdef" for c in h), "pin SHA")

def read_pinned(root, name, pin, cap):
    check_pin(pin)
    require(pin["bytes"] <= cap, "source file cap")
    fd = open_relative(root, name)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "non-regular source")
        require(before.st_size == pin["bytes"], "source length mismatch")
        chunks, h, total = [], hashlib.sha256(), 0
        while True:
            block = os.read(fd, min(CHUNK, cap + 1 - total))
            if not block:
                break
            total += len(block)
            require(total <= cap and total <= pin["bytes"], "source read overrun")
            chunks.append(block)
            h.update(block)
        after = os.fstat(fd)
        require(file_identity(before) == file_identity(after), "source changed during read")
        require(total == pin["bytes"] and h.hexdigest() == pin["sha256"],
                "source SHA mismatch")
        return b"".join(chunks), file_identity(before)
    finally:
        os.close(fd)

def write_new(name, raw, cap=2*MIB):
    require(ROOT_FD is not None and len(raw) <= cap, "new output cap/root")
    require(len(rel_parts(name)) == 1, "output must be immediate child")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=ROOT_FD)
    try:
        view = memoryview(raw)
        while view:
            wrote = os.write(fd, view)
            require(wrote > 0, "short output write")
            view = view[wrote:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(ROOT_FD)
    return digest(raw)

def note(obj, sync=False):
    global LEDGER_BYTES
    if LEDGER is not None:
        raw = encoded(obj)
        require(LEDGER_BYTES + len(raw) <= 2*MIB, "ledger byte cap")
        LEDGER.write(raw)
        LEDGER_BYTES += len(raw)
        LEDGER.flush()
        if sync:
            os.fsync(LEDGER.fileno())

def timeout(signum, frame):
    raise TimeoutError("retention internal alarm")

def within_acceptance(limits):
    require(time.monotonic() - START <= limits["acceptance_seconds"],
            "metadata verification acceptance deadline")

def bounded_limit(kind, soft, hard):
    inherited = resource.getrlimit(kind)
    require(inherited[1] == resource.RLIM_INFINITY or inherited[1] >= hard,
            "inherited hard resource limit below frozen requirement")
    resource.setrlimit(kind, (soft, hard))

def runtime_admit(protocol):
    limits = protocol["limits"]
    bounded_limit(resource.RLIMIT_CPU,
                  limits["cpu_soft_seconds"], limits["cpu_hard_seconds"])
    bounded_limit(resource.RLIMIT_AS,
                  limits["address_space_bytes"], limits["address_space_bytes"])
    bounded_limit(resource.RLIMIT_FSIZE,
                  limits["process_fsize_bytes"], limits["process_fsize_bytes"])
    bounded_limit(resource.RLIMIT_NOFILE, 128, 128)
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(limits["alarm_seconds"])
    require(sys.platform == "linux" and sys.version_info[:3] == (3, 12, 16),
            "fixed Python/Linux")
    require(0 in os.sched_getaffinity(0), "CPU0 unavailable")
    os.sched_setaffinity(0, {0})
    require(os.sched_getaffinity(0) == {0}, "single CPU affinity")
    expected = protocol["python"]
    require(os.path.realpath(sys.executable) == expected["realpath"], "Python path")
    h, count = hashlib.sha256(), 0
    with open("/proc/self/exe", "rb", buffering=0) as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            count += len(block)
            require(count <= 32*MIB, "Python ELF read cap")
            h.update(block)
    require({"bytes": count, "sha256": h.hexdigest()} == expected["identity"],
            "loaded Python ELF identity")
    return {"python_version": sys.version, "python_executable": sys.executable,
            "loaded_executable_identity": expected["identity"],
            "affinity": [0], "pid": os.getpid(), "ppid": os.getppid(),
            "zlib_version": zipfile.zlib.ZLIB_VERSION,
            "zlib_runtime_version": zipfile.zlib.ZLIB_RUNTIME_VERSION}

def create_root(path):
    global ROOT_FD
    parent, leaf = path.rsplit("/", 1)
    require(parent == "/home/qian-qi", "fixed output parent")
    rel_parts(leaf)
    parent_fd = open_abs_dir(parent)
    try:
        before = dir_identity(os.fstat(parent_fd))
        require(before["uid"] == os.getuid(), "output parent owner")
        os.mkdir(leaf, 0o700, dir_fd=parent_fd)
        os.fsync(parent_fd)
        ROOT_FD = os.open(leaf, DIR_FLAGS, dir_fd=parent_fd)
        current = dir_identity(os.fstat(ROOT_FD))
        require(current["uid"] == os.getuid() and
                stat.S_IMODE(current["mode"]) == 0o700, "output mode/owner")
        require(dir_identity(os.stat(leaf, dir_fd=parent_fd,
                                    follow_symlinks=False)) == current,
                "output path/FD identity")
        return {"path": path, "identity": current,
                "parent_path": parent, "parent_identity": before}
    finally:
        os.close(parent_fd)

def archive_add(archive, member, raw, pin, expected, source, source_stat):
    rel_parts(member)
    require(member not in expected and digest(raw) == pin, "archive input/name")
    info = zipfile.ZipInfo(member, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o600) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    archive.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=1)
    expected[member] = pin
    PROGRESS["archive_members_written"] += 1
    note({"event": "ORIGINAL_MEMBER_VERIFIED_AND_WRITTEN", "archive_member": member,
          "source": source, "identity": pin, "source_stat": source_stat},
         sync=(PROGRESS["archive_members_written"] % 64 == 0))

def verify_archive(name, expected, limits):
    fd = open_relative(ROOT_FD, name)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_size <= limits["archive_bytes"],
                "archive file cap")
        with os.fdopen(os.dup(fd), "rb") as handle:
            with zipfile.ZipFile(handle, "r") as archive:
                infos = archive.infolist()
                require(len(infos) == len(expected) and
                        len({i.filename for i in infos}) == len(expected),
                        "archive count/duplicate")
                require({i.filename for i in infos} == set(expected), "archive exact set")
                for info in infos:
                    rel_parts(info.filename)
                    pin = expected[info.filename]
                    require(not info.is_dir() and not (info.flag_bits & 1) and
                            info.compress_type == zipfile.ZIP_DEFLATED and
                            stat.S_ISREG(info.external_attr >> 16) and
                            info.file_size == pin["bytes"], "archive member metadata")
                    h, crc, count = hashlib.sha256(), 0, 0
                    with archive.open(info, "r") as member:
                        while True:
                            block = member.read(CHUNK)
                            if not block:
                                break
                            count += len(block)
                            require(count <= pin["bytes"], "archive member overrun")
                            h.update(block)
                            crc = binascii.crc32(block, crc)
                    require(count == pin["bytes"] and h.hexdigest() == pin["sha256"] and
                            (crc & 0xffffffff) == info.CRC, "archive CRC/SHA")
                    PROGRESS["archive_members_verified"] += 1
                    PROGRESS["archive_uncompressed_bytes_verified"] += count
                    within_acceptance(limits)
        require(file_identity(os.fstat(fd)) == file_identity(st),
                "archive changed during verification")
        os.lseek(fd, 0, os.SEEK_SET)
        h, count = hashlib.sha256(), 0
        while True:
            block = os.read(fd, CHUNK)
            if not block:
                break
            count += len(block)
            require(count <= limits["archive_bytes"], "archive hash cap")
            h.update(block)
        require(count == st.st_size and file_identity(os.fstat(fd)) == file_identity(st),
                "archive changed during whole SHA")
        return {"bytes": count, "sha256": h.hexdigest()}
    finally:
        os.close(fd)

def main():
    global LEDGER
    packet = parse(FROZEN_PACKET_RAW)
    require(packet["schema"] == "hepta-frozen-retention-source-packet-v1" and
            set(packet["files"]) == {"retention_helper.py", "PROTOCOL.json", "SOURCE_SEAL.json"},
            "source packet")
    files = packet["files"]
    seal = parse(files["SOURCE_SEAL.json"].encode("utf-8"))
    for name in ("retention_helper.py", "PROTOCOL.json"):
        require(digest(files[name].encode("utf-8")) == seal["files"][name],
                "frozen source seal")
    protocol = parse(files["PROTOCOL.json"].encode("utf-8"))
    require(CASE_ID in protocol["cases"], "case")
    case, limits = protocol["cases"][CASE_ID], protocol["limits"]
    require(case["archive_member_count"] <= limits["maximum_archive_members"] and
            case["archive_logical_bytes"] <= limits["maximum_logical_archive_bytes"],
            "frozen archive count/logical cap")
    runtime = runtime_admit(protocol)
    require(digest(files["retention_helper.py"].encode("utf-8")) == protocol["helper"],
            "helper/protocol identity")
    claim = create_root(case["output_root"])
    write_new("SOURCE_PACKET.json", FROZEN_PACKET_RAW, limits["source_packet_bytes"])
    write_new("PROTOCOL.json", files["PROTOCOL.json"].encode("utf-8"))
    write_new("retention_helper.py", files["retention_helper.py"].encode("utf-8"))
    write_new("SOURCE_SEAL.json", files["SOURCE_SEAL.json"].encode("utf-8"))
    write_new("STARTED.json", encoded({"case": CASE_ID, "request_id": case["request_id"],
        "scope": "byte-only retention; no new original experiment",
        "claim": claim, "runtime": runtime, "source_packet": digest(FROZEN_PACKET_RAW)}))
    ledger_fd = os.open("VERIFIED_MEMBERS.jsonl", os.O_WRONLY | os.O_CREAT |
                        os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=ROOT_FD)
    LEDGER = os.fdopen(ledger_fd, "wb")
    free = os.fstatvfs(ROOT_FD)
    require(free.f_bavail * free.f_frsize >= limits["minimum_free_bytes"],
            "insufficient free space")
    evidence_fd = open_abs_dir(case["evidence_root"])
    owner_parent, owner_leaf = case["owner_path"].rsplit("/", 1)
    owner_fd = open_abs_dir(owner_parent)
    original_dirs = {case["evidence_root"]: dir_identity(os.fstat(evidence_fd)),
                     owner_parent: dir_identity(os.fstat(owner_fd))}
    try:
        manifest_raw, manifest_stat = read_pinned(
            evidence_fd, "MANIFEST.json", case["manifest"], limits["metadata_file_bytes"])
        complete_raw, complete_stat = read_pinned(
            evidence_fd, "COMPLETE.json", case["complete"], limits["metadata_file_bytes"])
        owner_raw, owner_stat = read_pinned(
            owner_fd, owner_leaf, case["owner"], limits["metadata_file_bytes"])
        manifest, complete, owner = parse(manifest_raw), parse(complete_raw), parse(owner_raw)
        require(set(manifest) == {"files", "stored_bytes"} and
                type(manifest["files"]) is dict, "original manifest schema")
        entries = manifest["files"]
        require(len(entries) == case["manifest_file_count"] and
                manifest["stored_bytes"] == case["manifest_file_bytes"],
                "original manifest count/total")
        total = 0
        for rel, pin in entries.items():
            rel_parts(rel)
            check_pin(pin)
            require(rel not in ("MANIFEST.json", "COMPLETE.json") and
                    pin["bytes"] <= limits["original_file_bytes"], "manifest self/cap")
            total += pin["bytes"]
        require(total == case["manifest_file_bytes"], "original manifest summed bytes")
        require(complete["manifest"] == case["manifest"] and
                complete[case["complete_result_key"]] == entries["RESULTS.json"] and
                entries["RESULTS.json"] == case["result"], "original COMPLETE crosslinks")
        require(complete["status"] == case["original_complete_status"] and
                owner["status"] == case["original_owner_status"] and
                owner["exit_code" if CASE_ID == "cb85" else "child_exit_code"] == 0 and
                owner["reaped" if CASE_ID == "cb85" else "child_reaped"] is True,
                "original completion/owner state")
        if CASE_ID == "cb85":
            require(owner["child_evidence_directory"] == case["evidence_root"],
                    "CB85 owner/evidence binding")
        status_raw = case["original_H_status"]["content"].encode("utf-8")
        require(digest(status_raw) == case["original_H_status"]["identity"],
                "bound original H status")
        status = parse(status_raw)
        require(status["job_id"] == case["original_H_status"]["job_id"] and
                status["state"] == "succeeded" and status["exit_code"] == 0 and
                status["terminal_publication_confirmed"] is True,
                "recorded original H completion")
        write_new("ORIGINAL_PATHS.json", encoded({
            "case": CASE_ID, "evidence_root": case["evidence_root"],
            "owner_path": case["owner_path"], "directory_identities": original_dirs,
            "metadata_git_commit": protocol["metadata_git_commit"],
            "metadata_git_prefix": case["metadata_git_prefix"],
            "embedded_H_status_is_published_original_not_new_live_poll": True,
            "archive_prefixes": {"evidence": case["evidence_root"], "owner": owner_parent}}))
        expected = {}
        require(len(rel_parts(case["archive_name"])) == 1, "archive leaf required")
        zip_fd = os.open(case["archive_name"], os.O_RDWR | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=ROOT_FD)
        with os.fdopen(zip_fd, "w+b") as handle:
            with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED,
                                 compresslevel=1, allowZip64=False) as archive:
                for rel in sorted(entries):
                    within_acceptance(limits)
                    raw, source_stat = read_pinned(evidence_fd, rel, entries[rel],
                                                  limits["original_file_bytes"])
                    PROGRESS["original_files_verified"] += 1
                    PROGRESS["original_bytes_verified"] += len(raw)
                    archive_add(archive, "evidence/" + rel, raw, entries[rel],
                                expected, case["evidence_root"] + "/" + rel, source_stat)
                    require(handle.tell() <= limits["archive_bytes"], "ZIP write cap")
                for member, raw, pin, path, st in (
                    ("evidence/MANIFEST.json", manifest_raw, case["manifest"],
                     case["evidence_root"] + "/MANIFEST.json", manifest_stat),
                    ("evidence/COMPLETE.json", complete_raw, case["complete"],
                     case["evidence_root"] + "/COMPLETE.json", complete_stat),
                    ("owner/" + owner_leaf, owner_raw, case["owner"],
                     case["owner_path"], owner_stat),
                    ("provenance/H_STATUS.json", status_raw,
                     case["original_H_status"]["identity"],
                     case["original_H_status"]["git_url"], None)):
                    archive_add(archive, member, raw, pin, expected, path, st)
            handle.flush()
            os.fsync(handle.fileno())
            require(os.fstat(handle.fileno()).st_size <= limits["archive_bytes"],
                    "closed ZIP cap")
        os.fsync(ROOT_FD)
        note({"event": "ARCHIVE_CLOSED", "members": len(expected)}, sync=True)
        require(len(expected) == case["archive_member_count"] and
                sum(pin["bytes"] for pin in expected.values()) == case["archive_logical_bytes"],
                "fixed archive count/bytes")
        archive_pin = verify_archive(case["archive_name"], expected, limits)
        for path, identity in original_dirs.items():
            check_dir_path(path, identity)
        check_dir_path(claim["path"], claim["identity"])
        check_dir_path(claim["parent_path"], claim["parent_identity"])
        within_acceptance(limits)
        accepted_at = time.monotonic() - START
        note({"event": "ALL_ORIGINAL_BYTES_AND_ARCHIVE_VERIFIED",
              "archive": archive_pin, "counts": PROGRESS}, sync=True)
        receipt = {
            "schema": "hepta-original-evidence-zip-retention-v1",
            "status": "COMPLETE_BYTE_RETENTION_ONLY", "case": CASE_ID,
            "request_id": case["request_id"], "archive_name": case["archive_name"],
            "archive": archive_pin, "archive_members": len(expected),
            "archive_logical_bytes": case["archive_logical_bytes"],
            "compression": {"method": "ZIP_DEFLATED", "level": 1},
            "manifest": case["manifest"], "complete": case["complete"],
            "owner": case["owner"], "original_evidence_root": case["evidence_root"],
            "original_owner_path": case["owner_path"],
            "original_H_status": case["original_H_status"]["identity"],
            "source_packet": digest(FROZEN_PACKET_RAW),
            "counts": dict(PROGRESS), "metadata_acceptance_seconds": accepted_at,
            "process_CPU_seconds": time.process_time(),
            "ru_maxrss_KiB": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "new_model_DP_solver_native_or_training_calls": 0,
            "original_remote_file_reads": case["original_remote_file_reads"],
            "original_remote_bytes_read": case["original_remote_bytes_read"],
            "producer_imports": 0, "original_data_modifications": 0,
            "retries": 0, "new_experiment_or_quality_revalidation": False,
            "finalization_separate_from_acceptance_deadline": True,
            "trust": "original bytes/SHA plus recorded manifest/complete/owner/H metadata; no producer re-execution",
        }
        receipt_pin = write_new("RECEIPT.json", encoded(receipt), 16384)
        complete_pin = write_new("COMPLETE.json", encoded({
            "status": "COMPLETE_BYTE_RETENTION_ONLY", "receipt": receipt_pin,
            "archive": archive_pin, "archive_members": len(expected),
            "archive_logical_bytes": case["archive_logical_bytes"],
            "metadata_acceptance_seconds": accepted_at,
            "finalization_end_seconds": time.monotonic() - START}))
        print(json.dumps({"case": CASE_ID, "status": "COMPLETE_BYTE_RETENTION_ONLY",
                          "output_root": case["output_root"], "archive": archive_pin,
                          "receipt": receipt_pin, "complete": complete_pin}, sort_keys=True),
              flush=True)
    finally:
        os.close(owner_fd)
        os.close(evidence_fd)
        if LEDGER is not None:
            LEDGER.close()

if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        signal.alarm(0)
        failure = {"status": "FAILED_OR_INCOMPLETE_BYTE_RETENTION",
                   "case": globals().get("CASE_ID"), "error_type": type(exc).__name__,
                   "error": str(exc)[:2000], "progress": dict(PROGRESS),
                   "wall_seconds": time.monotonic() - START,
                   "partial_files_retained": True, "no_retry": True,
                   "no_original_data_write": True, "no_scientific_execution": True}
        try:
            if ROOT_FD is not None:
                write_new("FAILURE.json", encoded(failure), 16384)
        except BaseException as write_exc:
            failure["failure_persistence_error"] = type(write_exc).__name__
        print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        raise
    finally:
        if ROOT_FD is not None:
            os.close(ROOT_FD)
