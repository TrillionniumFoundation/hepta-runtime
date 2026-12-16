# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only original-byte custody. No model/gzip decode or native execution."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import resource
import signal
import stat
import sys
import time
import zipfile

ROOT = Path("/Users/qianqi/wsp_f64_native_chain_bridge_axis1_actual_20261215_5177_v1")
INPUT_ROOT = Path("/Users/qianqi/wsp_f64_native_chain_mac_axis1_inputs_20261215_5177_v1")
PYTHON = "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9"
PYTHON_PIN = {"bytes":102352,"sha256":"4922e7e2cd78a2e2d1637b24f22e72f6ce9611fa41f2b37d09e73f51427f4e3a"}
KEY = "wsp-f64-mac-axis1-original37-stage-20261215-5177-v1"
ARCHIVE_VERSION = "16777233:714298745:457026:1797429156172564737:1797429156172973990"
INPUT_PINS = {
    "INPUTS.original.zip":{"bytes":457026,"sha256":"c80c68730aa05cfa29c4cdfcf854d53fff9d71a48ebe7ce044e900d04cd5a21d"},
    "RESULTS.json":{"bytes":15307,"sha256":"2423bc400195c171f88a51b9fcb0700f31e86be1d3dd6f68fc26cfa12e463bdf"},
    "COMPLETE.json":{"bytes":218,"sha256":"1446295883506c2120035b2ca8eed7ea7c940c829576869b715b5dff206aa548"},
    "ROOT_CUSTODY_REVIEW.json":{"bytes":1337,"sha256":"8bee1129fa739294d415f12c8d5dab75f531351ab5876a22524619151ec756d8"},
}

def need(ok, code):
    if not ok:
        raise ValueError(code)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
        separators=(",", ":"), allow_nan=False) + "\n").encode()

def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "DUPLICATE_JSON_KEY")
        out[key] = value
    return out

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))

def version(st):
    return ":".join(str(x) for x in
        (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))

def signature(st):
    return version(st) + ":" + ":".join(str(x) for x in
        (st.st_mode, st.st_uid, st.st_gid, st.st_nlink))

def read(path, cap, wanted=None, single=True):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "REAL_EXACT_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    blocks = []
    count = 0
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and 0 <= first.st_size <= cap and
            (not single or first.st_nlink == 1), "BOUNDED_REGULAR")
        while True:
            block = os.read(fd, min(65536, cap + 1 - count))
            if not block:
                break
            count += len(block)
            need(count <= cap, "READ_CAP")
            blocks.append(block)
        need(count == first.st_size and signature(first) == signature(os.fstat(fd)),
            "READ_CHANGED")
    finally:
        os.close(fd)
    need(signature(first) == signature(os.lstat(path)), "NAME_CHANGED")
    raw = b"".join(blocks)
    if wanted is not None:
        need(pin(raw) == wanted, "WHOLE_PIN:" + str(path))
    return raw, {"path":str(path), **pin(raw), "version":version(first),
                 "metadata":signature(first)}

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def private_dir(path):
    need(path.parent.resolve(strict=True) == path.parent, "REAL_NEW_PARENT")
    os.mkdir(path, 0o700)
    syncdir(path.parent)
    st = os.lstat(path)
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and
        stat.S_IMODE(st.st_mode) == 0o700, "PRIVATE_DIRECTORY")

def save(path, raw, cap=2097152):
    need(type(raw) is bytes and len(raw) <= cap, "WRITE_CAP")
    need(path.parent.resolve(strict=True) == path.parent, "REAL_WRITE_PARENT")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            need(n > 0, "WRITE_PROGRESS")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    syncdir(path.parent)
    read(path, cap, pin(raw))
    return {"path":str(path), **pin(raw)}

def safe_name(name):
    need(type(name) is str and name and not name.startswith("/") and "\\" not in name and
        "\x00" not in name and all(x not in ("", ".", "..") for x in name.split("/")),
        "MEMBER_PATH")
    return name

def verified_members(raw, expected, max_member=1048576, max_total=1048576):
    need(type(expected) is dict and len(expected) <= 64, "CLOSED_MEMBER_TABLE")
    for name in expected:
        safe_name(name)
    need(sum(x["bytes"] for x in expected.values()) <= max_total, "DECLARED_TOTAL")
    out = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        info = archive.infolist()
        need(len(info) == len(expected) and len({x.filename for x in info}) == len(info),
            "MEMBER_COUNT_OR_DUPLICATE")
        need({x.filename for x in info} == set(expected), "EXACT_MEMBER_SET")
        for item in info:
            safe_name(item.filename)
            mode = item.external_attr >> 16
            need(not item.is_dir() and not item.flag_bits & 1 and
                stat.S_IFMT(mode) in (0, stat.S_IFREG) and
                item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                "REGULAR_SUPPORTED_MEMBER")
            want = expected[item.filename]
            need(type(item.file_size) is int and item.file_size == want["bytes"] and
                0 <= item.file_size <= max_member and item.compress_size <= len(raw),
                "MEMBER_SIZE")
            with archive.open(item) as stream:
                value = stream.read(max_member + 1)
                need(len(value) <= max_member and stream.read(1) == b"", "BOUNDED_MEMBER_EOF")
            need(pin(value) == want, "MEMBER_PIN:" + item.filename)
            out[item.filename] = value
    need(sum(map(len, out.values())) <= max_total, "ACTUAL_TOTAL")
    return out

def identity_check(cfg):
    need(type(cfg) is dict and cfg.get("schema") == "wsp-f64-mac-original37-stage-config.v1" and
        cfg.get("root") == str(ROOT) and cfg.get("input_root") == str(INPUT_ROOT) and
        cfg.get("key") == KEY and cfg.get("host") == "mac", "EXACT_CONFIG")
    need(cfg.get("python") == {"path":PYTHON, **PYTHON_PIN} and
        cfg.get("inputs") == INPUT_PINS and cfg.get("archive_version") == ARCHIVE_VERSION,
        "FROZEN_INPUT_IDENTITIES")
    rows = cfg.get("members")
    need(type(rows) is list and len(rows) == 37 and
        all(type(r) is dict and set(r) == {"path","bytes","sha256"} for r in rows) and
        len({r["path"] for r in rows}) == 37, "EXACT37_ROWS")
    expected = {safe_name(r["path"]):{k:r[k] for k in ("bytes","sha256")} for r in rows}
    need(sum(x["bytes"] for x in expected.values()) == cfg.get("logical_bytes") == 844991,
        "FIXED_LOGICAL_BYTES")
    return expected

def alarm_handler(signum, frame):
    raise TimeoutError("BYTE_STAGE_DEADLINE")

def main():
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, "CONFIG_DIGEST_ARGUMENT")
    cfg_raw = sys.stdin.buffer.read(65537)
    need(len(cfg_raw) <= 65536 and hashlib.sha256(cfg_raw).hexdigest() == sys.argv[1],
        "FULL_CONFIG_SHA")
    cfg = parse(cfg_raw)
    expected = identity_check(cfg)
    need(platform.system() == "Darwin" and platform.machine() == "arm64" and
        sys.version_info[:3] == (3,9,6) and sys.flags.isolated and sys.dont_write_bytecode and
        os.geteuid() == 501 and os.environ.get("HOME") == "/Users/qianqi", "ACTUAL_MAC_PROFILE")
    read(Path(sys.executable).resolve(), 1048576, PYTHON_PIN, False)
    need(Path(sys.executable).resolve() == Path(PYTHON), "EXACT_PYTHON_ENTRY")
    inherited_as = list(resource.getrlimit(resource.RLIMIT_AS))
    resource.setrlimit(resource.RLIMIT_CPU, (10,12))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2097152,2097152))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(20)
    os.umask(0o077)
    private_dir(ROOT)
    started = time.monotonic()
    before = {}
    copied = []
    failure = None
    old_unchanged = False
    try:
        save(ROOT / "INPUT_STAGE_INTENT.json", canonical({
            "schema":"wsp-f64-mac-original37-stage-intent.v1",
            "config":pin(cfg_raw), "original_producer":cfg["original_producer"],
            "future_native_calls":0, "create_only":True}))
        save(ROOT / "INPUT_CONFIG.original.json", cfg_raw)
        raws = {}
        for name, want in INPUT_PINS.items():
            raw, meta = read(INPUT_ROOT / name, 2097152, want)
            raws[name], before[name] = raw, meta
        need(before["INPUTS.original.zip"]["version"] == ARCHIVE_VERSION, "PINNED_MAC_ARCHIVE_VERSION")
        result = parse(raws["RESULTS.json"])
        complete = parse(raws["COMPLETE.json"])
        need(result.get("schema") == "wsp-f64-original37-byte-archive.v1" and
            result.get("status") == "ORIGINAL37_ARCHIVED" and result.get("failure") is None and
            result.get("original_member_bytes") == 844991, "ACTUAL_ARCHIVE_RESULT")
        need({k:result["archive"][k] for k in ("bytes","sha256")} == INPUT_PINS["INPUTS.original.zip"] and
            result.get("members") == cfg["members"], "ACTUAL_ARCHIVE_MEMBERS")
        need(complete.get("status") == result["status"] and
            {k:complete["RESULTS"][k] for k in ("bytes","sha256")} == INPUT_PINS["RESULTS.json"],
            "ORIGINAL_COMPLETE_CHAIN")
        need(all(type(result.get(k)) is int and result[k] == 0 for k in
            ("DP","models","native","checkpoint_decode")), "BYTE_ONLY_PRODUCER")
        # This is a fixed root-reviewed prior receipt, not a fabricated native
        # witness. Its exact 1337 bytes are retained; no guessed schema is used.
        members = verified_members(raws["INPUTS.original.zip"], expected)
        need(len(members) == 37 and sum(map(len, members.values())) == 844991, "ALL37_VALIDATED")
        private_dir(ROOT / "originals")
        created = {ROOT / "originals"}
        for name in sorted(members):
            dest = ROOT / "originals" / name
            for parent in reversed(list(dest.parents)):
                if parent == ROOT or parent == ROOT.parent or parent == Path("/"):
                    continue
                if parent == ROOT / "originals" or ROOT / "originals" in parent.parents:
                    if parent not in created:
                        private_dir(parent)
                        created.add(parent)
            copied.append(save(dest, members[name], 1048576))
        for name in ("RESULTS.json","COMPLETE.json","ROOT_CUSTODY_REVIEW.json"):
            save(ROOT / ("ARCHIVE_" + name), raws[name])
        projection = dict(cfg["source_projection"])
        projection["schema"] = "wsp-f64-axis1-source-binding-pending.v1"
        projection["originals_directory"] = str(ROOT / "originals")
        projection["actual_native_calls"] = 0
        projection["actual_model_calls"] = 0
        save(ROOT / "SOURCE_BINDING_PENDING.json", canonical(projection))
        for name, want in INPUT_PINS.items():
            _, after = read(INPUT_ROOT / name, 2097152, want)
            need(after["metadata"] == before[name]["metadata"], "OLD_INPUT_CHANGED")
        for item in copied:
            read(item["path"], 1048576, {k:item[k] for k in ("bytes","sha256")})
        old_unchanged = True
    except BaseException as exc:
        failure = {"type":type(exc).__name__, "message":str(exc)[:2000]}
    finally:
        signal.alarm(0)
        signal.alarm(5)
        result = {
            "schema":"wsp-f64-mac-original37-stage-result.v1",
            "status":"ORIGINAL37_STAGED_NO_NATIVE" if failure is None else "FAILED_OR_PARTIAL",
            "failure":failure, "root":str(ROOT), "config":pin(cfg_raw),
            "source_inputs":before, "copies":copied, "copied_files":len(copied),
            "copied_bytes":sum(x["bytes"] for x in copied),
            "old_inputs_unchanged":old_unchanged,
            "inherited_AS":inherited_as,
            "AS_unchanged":list(resource.getrlimit(resource.RLIMIT_AS)) == inherited_as,
            "wall_seconds":time.monotonic()-started,
            "checkpoint_decode":0, "model":0, "DP":0, "native":0, "provider":0, "refs":0,
            "future_operator_qualification":"NOT_YET_BOUND",
            "production_adoption":False,
        }
        rp = save(ROOT / "INPUT_STAGE_RESULT.json", canonical(result))
        save(ROOT / "INPUT_STAGE_COMPLETE.json", canonical({"RESULTS":rp,"status":result["status"]}))
        print(canonical({"status":result["status"],"RESULTS":rp,"native":0}).decode(), end="")
        signal.alarm(0)
    return 0 if failure is None else 1

if __name__ == "__main__":
    raise SystemExit(main())
