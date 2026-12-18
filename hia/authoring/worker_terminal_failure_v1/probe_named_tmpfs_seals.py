#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Probe sealing of one new linked tmpfs file; never execute its bytes."""
import argparse, errno, fcntl, hashlib, json, os, stat, tempfile
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if os.uname().sysname != "Linux": raise ValueError("Linux is required")
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {"schema": "hepta.runtime.a205.named-tmpfs-seals.v1", "status": "RUNNING",
        "kernel": os.uname().release, "host_security_policy_changed": False,
        "business_exec_attempted": False, "immutable_exec_qualified": False,
        "default_route_enabled": False}
    directory, path, fd = None, None, None
    raw = b"hia-a205-linked-tmpfs-seal-probe-v1\n"
    try:
        report["security_context"] = Path("/proc/self/attr/current").read_text().strip()
        report["mount_flags"] = os.statvfs("/dev/shm").f_flag
        report["mount_noexec"] = bool(report["mount_flags"] & os.ST_NOEXEC)
        report["mountinfo"] = [line for line in Path("/proc/self/mountinfo").read_text().splitlines()
            if line.split(" ")[4] == "/dev/shm"]
        directory = Path(tempfile.mkdtemp(prefix="hia-a205-linked-seal-", dir="/dev/shm"))
        path = directory / "non-executable-fixture"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        if os.write(fd, raw) != len(raw): raise ValueError("short fixture write")
        os.fsync(fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1: raise ValueError("original fixture differs")
        report["original_identity"] = [st.st_dev, st.st_ino]
        report["original_path"] = str(path)
        report["sha256"] = hashlib.sha256(raw).hexdigest()
        report["requested_seals"] = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        try:
            report["initial_seals"] = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, report["requested_seals"])
        except OSError as error:
            report["sealing_errno"], report["sealing_error"] = error.errno, str(error)
            if error.errno not in (errno.EPERM, errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTTY): raise
            if os.pread(fd, 4096, 0) != raw: raise ValueError("refusal changed original bytes")
            report["status"] = "NAMED_FILE_SEALING_UNAVAILABLE"
            return
        report["final_seals"] = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        if report["final_seals"] & report["requested_seals"] != report["requested_seals"]:
            raise ValueError("original inode lacks all required irreversible seals")
        denied = {}
        for name, operation in (("write", lambda: os.pwrite(fd, b"x", 0)),
            ("shrink", lambda: os.ftruncate(fd, len(raw) - 1)),
            ("grow", lambda: os.ftruncate(fd, len(raw) + 1))):
            try: operation()
            except OSError as error:
                if error.errno != errno.EPERM: raise
                denied[name] = error.errno
            else: raise ValueError("sealed original inode allowed " + name)
        if os.pread(fd, 4096, 0) != raw: raise ValueError("sealed original bytes changed")
        report["denied_mutations"] = denied
        report["status"] = "IMMUTABLE_BYTES_ONLY"
    except BaseException as error:
        report.update(status="FAIL", error=type(error).__name__ + ": " + str(error))
        raise
    finally:
        if fd is not None:
            report["final_identity"] = [os.fstat(fd).st_dev, os.fstat(fd).st_ino]
            os.close(fd)
        if path is not None: path.unlink()
        if directory is not None: directory.rmdir()
        report["owned_fixture_removed"] = True
        with (args.output / "REPORT.json").open("x") as file:
            json.dump(report, file, sort_keys=True); file.write("\n"); file.flush(); os.fsync(file.fileno())
        print(json.dumps(report, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
