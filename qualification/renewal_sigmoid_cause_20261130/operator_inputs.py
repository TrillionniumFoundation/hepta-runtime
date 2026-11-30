# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only original-byte and mapped-library admission for one operator study."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import zipfile
import zlib


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate source JSON field")
            out[key] = value
        return out
    def constant(_):
        raise ValueError("nonfinite source JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def read(path, pin, cap, work):
    work["input_reads_attempted"] = work.get("input_reads_attempted", 0) + 1
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded regular complete input")
        raw = stream.read(cap + 1)
        work["input_bytes_read"] = work.get("input_bytes_read", 0) + len(raw)
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after):
        raise ValueError("source changed while reading")
    if pin is not None and (len(raw) != pin["bytes"] or sha(raw) != pin["sha256"]):
        raise ValueError("complete source pin differs")
    work["input_reads_completed"] = work.get("input_reads_completed", 0) + 1
    return raw


def graph_source(root, spec, work):
    root = Path(root)
    protocol_raw = read(root / "ORIGINAL_PROTOCOL.json", spec["original_protocol"], 1 << 20, work)
    protocol = decode(protocol_raw)
    if protocol["fit_ids"] != [11, 23, 37, 53, 71]:
        raise ValueError("original five-parent protocol")
    fit = protocol["fits"]["11"]
    if len(fit["graphs"]) != 32:
        raise ValueError("original ordered GEN cohort")
    selected = fit["graphs"][0]
    relative = Path(selected["graph"]["path"])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("original relative graph member")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("symlinked original graph member")
    raw = read(path, None, 131072, work)
    if sha(raw) != selected["graph"]["sha256"]:
        raise ValueError("original GEN0 graph identity")
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    body = inflater.decompress(raw, (4 << 20) + 1)
    if len(body) > 4 << 20 or not inflater.eof or inflater.unused_data or inflater.unconsumed_tail:
        raise ValueError("one bounded complete graph gzip")
    graph = decode(body)
    if graph["state_order_sha256"] != selected["state_order_sha256"]:
        raise ValueError("original graph state order")
    return graph, selected, dict(bytes=len(raw), sha256=sha(raw))


def original_archive(path, spec, work):
    raw = read(path, spec["fma_archive"], 3 << 20, work)
    work["original_archive_opens"] = work.get("original_archive_opens", 0) + 1
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        names = [i.filename for i in infos]
        if len(names) != 38 or len(set(names)) != len(names):
            raise ValueError("original complete unique archive extent")
        if any(i.is_dir() or i.flag_bits & 1 or i.file_size > 32 << 20 for i in infos):
            raise ValueError("original archive member kind")
        if sum(i.file_size for i in infos) > 64 << 20:
            raise ValueError("original uncompressed archive cap")
        manifest_info = archive.getinfo("ARTIFACT_MEMBERS.json")
        if manifest_info.file_size != spec["manifest"]["bytes"]:
            raise ValueError("original complete manifest extent")
        manifest_raw = archive.read(manifest_info)
        work["original_member_bytes_read"] = work.get("original_member_bytes_read", 0) + len(manifest_raw)
        if sha(manifest_raw) != spec["manifest"]["sha256"]:
            raise ValueError("original complete manifest SHA")
        manifest = decode(manifest_raw)
        if type(manifest) is not list or names != [r["path"] for r in manifest] + ["ARTIFACT_MEMBERS.json"]:
            raise ValueError("original manifest exact ordering")
        table = {r["path"]: r for r in manifest}
        result = {}
        for name, expected in (
            ("11/NATIVE.json", spec["native_member"]),
            ("11/COMPARISON.json", spec["comparison_member"]),
            ("RESULT.json", spec["original_result"]),
        ):
            pin = dict(bytes=expected["bytes"], sha256=expected["sha256"])
            if {key: table[name][key] for key in ("bytes", "sha256")} != pin:
                raise ValueError("selected original member commitment")
            info = archive.getinfo(name)
            if info.file_size != pin["bytes"]:
                raise ValueError("selected original member size")
            body = archive.read(info)
            work["original_member_bytes_read"] += len(body)
            if len(body) != pin["bytes"] or sha(body) != pin["sha256"]:
                raise ValueError("selected member complete CRC/SHA")
            result[name] = decode(body)
    native, comparison, original = result["11/NATIVE.json"], result["11/COMPARISON.json"], result["RESULT.json"]
    if original.get("complete") is not True or original.get("cleanup_certain") is not True:
        raise ValueError("original completed diagnostic required")
    rows = [row for row in original["records"] if row["fit"] == 11]
    if len(rows) != 1 or rows[0] != comparison:
        raise ValueError("original comparison and full-result record binding")
    if comparison["native_output_sha256"] != spec["native_member"]["sha256"]:
        raise ValueError("original native output commitment")
    if comparison["score_sha256"] != spec["original_python_six_sha256"] or comparison["bank_score_sha256"] != spec["bank_six_sha256"]:
        raise ValueError("original Python and Bank score commitments")
    if comparison["parity"]["six_scores"]["first_mismatch"]["state_sha256"] != spec["first_state_sha256"]:
        raise ValueError("original first difference is fixed")
    return native, comparison


def libraries(mapping_bytes, work):
    text = mapping_bytes.decode("utf-8", errors="strict")
    found = {"libm": [], "libc": []}
    for line in text.splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6:
            continue
        path = fields[5]
        basename = Path(path).name
        key = ("libm" if re.fullmatch(r"libm(?:-[0-9.]+)?[.]so(?:[.][0-9]+)*", basename) else
               "libc" if re.fullmatch(r"libc(?:-[0-9.]+)?[.]so(?:[.][0-9]+)*", basename) else None)
        if key is not None:
            if not Path(path).is_absolute() or path.endswith(" (deleted)"):
                raise ValueError("loaded library path is not immutable")
            found[key].append((path, fields[3], int(fields[4])))
    answer = {}
    for key, candidates in found.items():
        unique = set(candidates)
        if len(unique) != 1:
            raise ValueError("one actual loaded " + key + " file required")
        path, device, inode = next(iter(unique))
        raw = read(path, None, 16 << 20, work)
        st = os.stat(path)
        major, minor = map(lambda value: int(value, 16), device.split(":"))
        if (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino) != (major, minor, inode):
            raise ValueError("loaded mapping and complete file identity differ")
        answer[key] = dict(bytes=len(raw), sha256=sha(raw), device=device, inode=inode,
            path=path, actual_mapping_observed=True)
    return answer
