# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Bounded synthetic byte-custody controls; no private/model/native inputs."""
import ast
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import tempfile
import warnings
import zipfile

ROOT = Path("/dev/shm/wsp_f64_axis1_mac37_stage_source_5177_v1")
checks = []
def check(ok, name):
    if not ok:
        raise AssertionError(name)
    checks.append(name)
def refused(fn, name):
    try:
        fn()
    except (ValueError, FileExistsError, zipfile.BadZipFile):
        checks.append(name)
        return
    raise AssertionError(name)
source = (ROOT / "stage_original37.py").read_bytes()
check(hashlib.sha256(source).hexdigest() == "09adf657865e81f4d93fd253ecb9f2b53a9de2eb31e6ec284b33f53f1ffd120d", "exact source pin")
ast.parse(source)
checks.append("AST Python source")
spec = importlib.util.spec_from_file_location("byte_control", ROOT / "stage_original37.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
cfg = json.loads((ROOT / "CONFIG.json").read_bytes())
table = m.identity_check(cfg)
check(len(table) == 37 and sum(x["bytes"] for x in table.values()) == 844991, "actual pinned37 identity only")
def make(items):
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as z:
            for name, raw, mode in items:
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = mode << 16
                z.writestr(info, raw)
    return buffer.getvalue()
items = [("a.bin",b"one",stat.S_IFREG|0o600),("sub/b.bin",b"two",stat.S_IFREG|0o600)]
expected = {name:m.pin(raw) for name,raw,_ in items}
raw = make(items)
check(m.verified_members(raw,expected) == {"a.bin":b"one","sub/b.bin":b"two"}, "complete synthetic ZIP CRC and SHA")
refused(lambda:m.verified_members(make(items+[items[0]]),expected), "duplicate member refused")
refused(lambda:m.verified_members(make(items[:1]),expected), "omitted member refused")
refused(lambda:m.verified_members(make(items+[("extra",b"x",stat.S_IFREG|0o600)]),expected), "extra member refused")
refused(lambda:m.verified_members(make([("a.bin",b"bad",stat.S_IFREG|0o600),items[1]]),expected), "wrong original SHA refused")
refused(lambda:m.verified_members(make([("a.bin",b"one",stat.S_IFLNK|0o777),items[1]]),expected), "symlink member refused")
refused(lambda:m.verified_members(raw,expected,max_member=2), "member cap refused")
refused(lambda:m.verified_members(raw,expected,max_total=5), "total cap refused")
refused(lambda:m.verified_members(make([("../x",b"x",stat.S_IFREG|0o600)]),{"../x":m.pin(b"x")}), "parent traversal refused")
for bad in ("/x","a//x","a/./x","a\\x"):
    refused(lambda bad=bad:m.safe_name(bad), "closed path refused:"+bad)
bad = bytearray(raw)
at = bad.index(b"one")
bad[at] ^= 1
refused(lambda:m.verified_members(bytes(bad),expected), "CRC corruption refused")
with tempfile.TemporaryDirectory(prefix="wsp-mac37-control-",dir="/dev/shm") as td:
    out = Path(td)/"x"
    m.save(out,b"retained",100)
    refused(lambda:m.save(out,b"replaced",100), "create-only collision refused")
    check(out.read_bytes() == b"retained", "original collision bytes unchanged")
request = json.loads((ROOT/"UNEXECUTED_REQUEST.json").read_bytes())
check(request["args"][:4] == ["-I","-B","-u","-c"] and request["host"] == "mac" and
      request["args"][4] == source.decode() and request["stdin"] == (ROOT/"CONFIG.json").read_text() and
      "cpu_quota_percent" not in request and "memory_max_bytes" not in request, "exact bounded Mac request")
check("resource.setrlimit(resource.RLIMIT_AS" not in source.decode() and
      all(x not in source.decode() for x in ("subprocess.","ctypes.","urlopen","extractall(")),
      "no child network native or unsupported AS call")
result={"schema":"wsp-f64-original37-source-controls.v1","status":"PASS","checks":checks,
        "count":len(checks),"H":0,"native":0,"model":0,"private_checkpoint_decode":0,"subprocess":0}
raw=json.dumps(result,sort_keys=True,separators=(",",":")).encode()+b"\n"
with (ROOT/"LOCAL_CONTROLS_RESULT.json").open("xb") as out:
    out.write(raw)
print(raw.decode(),end="")
