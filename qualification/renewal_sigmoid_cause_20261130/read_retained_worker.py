# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read the existing public CI artifact exactly; never rebuild or execute it."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import resource
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ARTIFACT = dict(id=15348863313, bytes=204685,
    sha256="07ce1120ee626a9f66d1430e16f3e46233b9993a1166e5cfb16b39cf2c274fb4")
WORKER = dict(bytes=465232,
    sha256="6171e2036f7fb9133499e8d2c2ced2e03e5c4fc7aaa9764d5d63234bce4d9193")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    output = Path(sys.argv[1]); output.mkdir()
    started = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_SELF)
    record = dict(schema="hepta.sigmoid.retained-worker-byte-readback.v1", artifact=ARTIFACT,
                  complete=False, executed_native_children=0, primitive_exp_calls=0)
    try:
        endpoint = "https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/actions/artifacts/15348863313/zip"
        request = urllib.request.Request(endpoint, headers=dict(
            Authorization="Bearer " + os.environ["GH_READ_TOKEN"],
            Accept="application/vnd.github+json", **{"X-GitHub-Api-Version":"2022-11-28"}))
        try:
            response = urllib.request.build_opener(NoRedirect).open(request, timeout=15)
        except urllib.error.HTTPError as exc:
            if exc.code not in (301, 302, 303, 307, 308):
                raise
            location = exc.headers["Location"]
            parsed = urllib.parse.urlparse(location)
            allowed = (parsed.hostname or "").endswith((".blob.core.windows.net", ".githubusercontent.com", ".s3.amazonaws.com"))
            if parsed.scheme != "https" or not allowed or parsed.username or parsed.password:
                raise ValueError("approved HTTPS artifact redirect")
            # Construct a fresh request: the GitHub token never follows a redirect.
            response = urllib.request.urlopen(urllib.request.Request(location), timeout=15)
        with response:
            raw = response.read(ARTIFACT["bytes"] + 1)
        if dict(bytes=len(raw), sha256=sha(raw)) != {key:ARTIFACT[key] for key in ("bytes","sha256")}:
            raise ValueError("complete retained ZIP bytes")
        (output/"ORIGINAL_WORKER_ARTIFACT.zip").write_bytes(raw)
        pins, selected, total = {}, {}, 0
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if not 1 <= len(names) <= 32 or len(names) != len(set(names)):
                raise ValueError("complete unique retained ZIP inventory")
            for info in infos:
                name = PurePosixPath(info.filename)
                mode = info.external_attr >> 16
                if (name.is_absolute() or ".." in name.parts or chr(92) in info.filename
                    or ":" in info.filename or info.is_dir() or stat.S_ISLNK(mode)
                    or info.flag_bits & 1 or info.file_size > 4 << 20):
                    raise ValueError("bounded regular retained member")
                total += info.file_size
                if total > 16 << 20 or time.monotonic()-started > 45:
                    raise ValueError("complete byte readback budget")
                body = archive.read(info)
                pins[info.filename] = dict(bytes=len(body), sha256=sha(body))
                if info.filename in ("hepta-renewal-sigmoid-trace","NATIVE_DYNSYM.txt","NATIVE_DYNAMIC.txt","SOURCE.json","TESTS.json"):
                    selected[info.filename] = body
        if set(selected) != {"hepta-renewal-sigmoid-trace","NATIVE_DYNSYM.txt","NATIVE_DYNAMIC.txt","SOURCE.json","TESTS.json"}:
            raise ValueError("complete existing artifact source and executable closure")
        if pins["hepta-renewal-sigmoid-trace"] != WORKER:
            raise ValueError("qualified original worker ELF")
        source, tests = json.loads(selected["SOURCE.json"]), json.loads(selected["TESTS.json"])
        if source["source_commit"] != "5b640ebe3d4d977ba8f28ebbba255923530fda3c" or tests["passed"] != 5 or tests["native_elf"] != WORKER:
            raise ValueError("original source and five-control evidence")
        if b" exp@" not in selected["NATIVE_DYNSYM.txt"] or b"libm.so" not in selected["NATIVE_DYNAMIC.txt"]:
            raise ValueError("retained dynamic exp/libm binding")
        for name, body in selected.items():
            (output/name).write_bytes(body)
        (output/"hepta-renewal-sigmoid-trace").chmod(0o700)
        record.update(complete=True, complete_members=pins, total_decoded_bytes=total,
                      original_source_commit=source["source_commit"], native_elf=WORKER)
    except BaseException as exc:
        record["error"] = dict(type=type(exc).__name__, message_sha256=sha(str(exc).encode()))
    after = resource.getrusage(resource.RUSAGE_SELF)
    record["cpu_seconds"] = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    record["wall_seconds"] = time.monotonic()-started
    body = json.dumps(record,sort_keys=True,separators=(",",":")).encode()+b"\n"
    (output/"READBACK.json").write_bytes(body)
    print("SIGMOID_RETAINED_WORKER_READBACK "+body.decode().strip())
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
