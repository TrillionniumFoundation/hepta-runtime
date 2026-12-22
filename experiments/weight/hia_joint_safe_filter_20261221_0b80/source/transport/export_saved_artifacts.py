"""Transport only: hash/copy saved artifacts into one bounded immutable ZIP."""
import time
START = time.monotonic()
from pathlib import Path
import hashlib
import json
import os
import resource
import signal
import stat
import sys
import zipfile

ROOT = Path("/home/qian-qi/wsp0b80-hia-joint-safe-filter-v1")
OUT = ROOT/"archive_once"
KEY = "wsp0b80-joint-safe-filter-saved-export-once-v1"
PINS = {
    "NATIVE_PROTOCOL_FROZEN.json": (36776, "72a24ad645a8e293e2509902be39e37d11eab776813f7605c94f60877f801405"),
    "native_once/OUTPUT_MANIFEST.json": (46116, "a74311a64ba2ede90ce0109fb854d1601cbe17739c5f842559ccd1244f8600d5"),
    "native_once/TERMINAL_RESOURCE_CHECK.json": (820, "a9538691003a6f4f833d57149e1ee8dc02c3d37352861c390bec555ce7a70fea"),
    "native_once/RESULT.json": (25800, "fe6f5935fbb40ce1cc23290068164e03c7353d4038fffbfc848a9af69f22201a"),
    "NATIVE_CLAIM.json": (226, "74ecc9087525c48a602737f9d3dfcc21dc943a671e7729c210afcebacd4928dc")}
READ_BYTES = 0


def need(x, m):
    if not x:
        raise ValueError(m)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def enc(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def check():
    need(time.monotonic()-START <= 30, "archive wall")


def read(path, size, digest):
    global READ_BYTES
    check()
    need(type(size) is int and 0 <= size <= 4 << 20 and READ_BYTES+size+1 <= 64 << 20, "read cap")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        identity = lambda a: (a.st_dev, a.st_ino, a.st_size, a.st_mode, a.st_nlink, a.st_mtime_ns, a.st_ctime_ns)
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size == size, "regular exact extent")
        pieces, left = [], size+1
        while left:
            check()
            b = os.read(fd, min(left, 65536))
            READ_BYTES += len(b)
            if not b:
                break
            pieces.append(b)
            left -= len(b)
        b = b"".join(pieces)
        need(identity(s) == identity(os.fstat(fd)) == identity(Path(path).lstat()), "stable source")
        need(len(b) == size and sha(b) == digest, "complete source SHA")
        return b
    finally:
        os.close(fd)


def main(source_sha):
    resource.setrlimit(resource.RLIMIT_CPU, (15, 18))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, {0})
    signal.alarm(30)
    own_size = Path(__file__).stat().st_size
    need(own_size <= 16384, "bounded exporter source")
    own = read(Path(__file__), own_size, source_sha)
    OUT.mkdir(mode=0o700)  # One attempt only, even if transport later fails.
    fixed = {k: read(ROOT/k, *v) for k, v in PINS.items()}
    p = json.loads(fixed["NATIVE_PROTOCOL_FROZEN.json"])
    mf = json.loads(fixed["native_once/OUTPUT_MANIFEST.json"])
    result = json.loads(fixed["native_once/RESULT.json"])
    terminal = json.loads(fixed["native_once/TERMINAL_RESOURCE_CHECK.json"])
    need(result["functional_pass"] and terminal["resource_pass"], "saved completed qualification")
    members = {}
    def add(name, size, digest):
        need(not name.startswith("/") and ".." not in Path(name).parts, "safe archive member")
        v = {"name": name, "bytes": size, "sha256": digest}
        need(name not in members or members[name] == v, "consistent duplicate pin")
        members[name] = v
        need(len(members) <= 700 and sum(x["bytes"] for x in members.values()) <= 32 << 20, "member cap")
    for name, (size, digest) in PINS.items():
        add(name, size, digest)
    for x in mf["files"]:
        add("native_once/"+x["name"], x["bytes"], x["sha256"])
    for x in p["runner_sources"]+p["compiler_sources"]+p["prepared_pins"]:
        add(str(Path(x["path"]).relative_to(ROOT)), x["bytes"], x["sha256"])
    for role in ("parent_authorization",):
        x = p[role]
        add(x["name"], x["bytes"], x["sha256"])
    x = p["output_accounting_amendment"]["note"]
    add(x["name"], x["bytes"], x["sha256"])
    prep_raw = read(ROOT/"PREPARATION_PROTOCOL_FROZEN.json", 15749, p["preparation_protocol_sha256"])
    add("PREPARATION_PROTOCOL_FROZEN.json", len(prep_raw), sha(prep_raw))
    prep = json.loads(prep_raw)
    for x in [prep["driver"], *prep["sources"].values()]:
        add(str(Path(x["path"]).relative_to(ROOT)), x["bytes"], x["sha256"])
    add("export_saved_artifacts.py", len(own), source_sha)
    inner = enc({"schema": "hepta.joint-safe-filter.saved-artifact-export.v1", "key": KEY,
                 "files": [members[k] for k in sorted(members)], "new_native_model_DP_PMF_calls": 0})
    need(len(inner) <= 256 << 10, "inner manifest size")
    target = OUT/"Hepta_HIA_Joint_Safe_Filter_Full_Evidence_20261221_0b80.private.zip"
    with target.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for name in sorted(members):
                x = members[name]
                b = read(ROOT/name, x["bytes"], x["sha256"])
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.external_attr = 0o600 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, b, compresslevel=6)
                need(stream.tell() <= 16 << 20, "archive write cap")
            z.writestr("EXPORT_MEMBER_MANIFEST.json", inner)
        stream.flush()
        os.fsync(stream.fileno())
    size = target.stat().st_size
    need(size <= 16 << 20, "closed archive cap")
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        while True:
            check()
            b = stream.read(65536)
            if not b:
                break
            digest.update(b)
    receipt = {"schema": "hepta.joint-safe-filter.saved-export-receipt.v1", "key": KEY,
               "artifact": {"path": str(target), "bytes": size, "sha256": digest.hexdigest()},
               "members": len(members)+1, "payload_bytes": sum(x["bytes"] for x in members.values()),
               "inner_manifest_bytes": len(inner), "inner_manifest_sha256": sha(inner),
               "source_read_bytes_meter": READ_BYTES, "new_native_model_DP_PMF_calls": 0}
    with (OUT/"EXPORT_RECEIPT.json").open("xb") as stream:
        stream.write(enc(receipt));stream.flush();os.fsync(stream.fileno())
    for path in (OUT, ROOT):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(json.dumps(receipt, sort_keys=True), flush=True)
    u = resource.getrusage(resource.RUSAGE_SELF)
    print(json.dumps({"post_fsync_post_summary_flush": True,
        "own_CPU_seconds": u.ru_utime+u.ru_stime, "wall_seconds": time.monotonic()-START,
        "peak_RSS_KiB": u.ru_maxrss}, sort_keys=True), flush=True)
    check()
    need(u.ru_utime+u.ru_stime <= 15, "archive completed CPU budget")
    signal.alarm(0)


if __name__ == "__main__":
    main(sys.argv[1])
