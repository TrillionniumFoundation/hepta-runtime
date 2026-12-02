# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded fixed-source bytes for the one-fit Renewal artifact trial; no model execution."""
import copy
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import zipfile
import zlib
from fractions import Fraction

PROTOCOL_PIN = (412929, "adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10")
PARENT_PIN = (172526, "fd4e8104066879320811d8276eb96ff524fcb224f80aab4dd20dacb4a9d628e9")
ARCHIVE_PIN = (723238, "285c15756af6ac016aeaac43b218f99316672cfacad66d3229c5be1db46ac88a")
MANIFEST_PIN = (16180, "0039ae8d676e79b05c2ff4737727ac7cb7b6139e28b1b2e0a99f4ba4d36a9785")
CANDIDATE_SHA = "240f97e37fb40903e2b5a28b95a63fbb4b330ec901b42356c4ab46398dfed0b4"
HEAD_SHA = "9b3adfba574d4bda41522cef1c4a83a2ab473f6a01d175914b3db6236b06c6ab"
CANDIDATE_MEMBER = "11/CANDIDATE.model.json.gz"
GZIP_CAP, JSON_CAP, CAPSULE_CAP = 262144, 1048576, 1048576

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def count(work, key, amount=1):
    work[key] = work.get(key, 0) + amount

def unique(pairs):
    answer = {}
    for key, value in pairs:
        if key in answer:
            raise ValueError("duplicate JSON field")
        answer[key] = value
    return answer

def parsed(raw):
    def reject(value):
        raise ValueError("nonfinite JSON token")
    if type(raw) is not bytes or len(raw) > JSON_CAP:
        raise ValueError("bounded complete JSON bytes")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject)

def decoded(raw, work):
    count(work, "model_gzip_decodes_attempted")
    if type(raw) is not bytes or not 0 < len(raw) <= GZIP_CAP:
        raise ValueError("bounded complete model gzip")
    stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
    body = stream.decompress(raw, JSON_CAP + 1)
    if (len(body) > JSON_CAP or not stream.eof or stream.unused_data
            or stream.unconsumed_tail):
        raise ValueError("single complete bounded model gzip with CRC")
    model = parsed(body)
    count(work, "model_gzip_decodes_completed")
    return body, model

def words(model):
    if (model.get("schema") != "joint-policy-v1" or model.get("family") != "renewal"
            or model.get("fit") != 11 or model.get("head_dimensions") != [85, 48, 4]):
        raise ValueError("fixed original model profile")
    network = model["network"]
    rows, biases = network["w2"], network["b2"]
    if len(rows) != 4 or len(biases) != 4 or any(len(row) != 48 for row in rows):
        raise ValueError("fixed complete 196-word head")
    values = [value for row, bias in zip(rows, biases) for value in [*row, bias]]
    if any(type(value) not in (float, int) or not math.isfinite(value)
           or abs(value) > 1000000 for value in values):
        raise ValueError("finite bounded represented head")
    return struct.pack("<196d", *values)

def tagged(value, depth=0):
    if depth > 64:
        raise ValueError("bounded model JSON depth")
    if value is None or type(value) in (str, bool, int):
        return [type(value).__name__, value]
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("finite protected model number")
        return ["f64", struct.pack("<d", value).hex()]
    if type(value) is list:
        return ["list", [tagged(x, depth + 1) for x in value]]
    if type(value) is dict:
        return ["dict", [[k, tagged(value[k], depth + 1)] for k in sorted(value)]]
    raise TypeError("JSON value required")

def protected(model):
    value = copy.deepcopy(model)
    value["network"]["w2"][:3] = ["mutable-Q-row"] * 3
    value["network"]["b2"][:3] = ["mutable-Q-bias"] * 3
    return json.dumps(tagged(value), separators=(",", ":"), ensure_ascii=True).encode()

def exact_radius(parent, candidate, work):
    if len(parent) != 1568 or len(candidate) != 1568:
        raise ValueError("complete original and candidate196 required")
    count(work, "exact_radius_attempts")
    old = [Fraction(x) for x in struct.unpack("<147d", parent[:1176])]
    new = [Fraction(x) for x in struct.unpack("<147d", candidate[:1176])]
    left = 4 * sum(((b - a) ** 2 for a, b in zip(old, new)), Fraction())
    right = sum((a * a for a in old), Fraction())
    count(work, "exact_radius_words", 147)
    count(work, "exact_radius_completed")
    return left <= right

def checked_file(path, expected, cap, work):
    count(work, "input_file_reads_attempted")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded regular input file")
        raw = stream.read(cap + 1)
        count(work, "input_bytes_read", len(raw))
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or len(raw) != before.st_size:
        raise ValueError("input changed while reading")
    size, digest = expected
    if (size is not None and len(raw) != size) or sha(raw) != digest:
        raise ValueError("complete original input identity differs")
    count(work, "input_file_reads_completed")
    return raw

def relative(root, name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise ValueError("fixed input relative path")
    target = root.joinpath(*path.parts)
    target.resolve().relative_to(root.resolve())
    return target

def original_inputs(root, archive_path, work):
    root = Path(root)
    protocol_raw = checked_file(root / "ORIGINAL_PROTOCOL.json", PROTOCOL_PIN, JSON_CAP, work)
    protocol = parsed(protocol_raw)
    if protocol["fit_ids"] != [11, 23, 37, 53, 71]:
        raise ValueError("frozen original parent list")
    fit = protocol["fits"]["11"]
    if fit["model"]["sha256"] != PARENT_PIN[1] or len(fit["graphs"]) != 32:
        raise ValueError("original model or GEN list")
    selected = fit["graphs"][0]
    parent = checked_file(relative(root, fit["model"]["path"]), PARENT_PIN, GZIP_CAP, work)
    graph = checked_file(relative(root, selected["graph"]["path"]),
                         (None, selected["graph"]["sha256"]), 131072, work)
    archive = checked_file(archive_path, ARCHIVE_PIN, ARCHIVE_PIN[0], work)
    count(work, "original_result_archives_opened")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        names = bundle.namelist()
        if len(names) != 136 or len(set(names)) != len(names):
            raise ValueError("original complete archive directory differs")
        manifest_info = bundle.getinfo("ARTIFACT_MEMBERS.json")
        if manifest_info.file_size != MANIFEST_PIN[0]:
            raise ValueError("original archive manifest length")
        count(work, "zip_member_reads_attempted")
        manifest_raw = bundle.read(manifest_info)
        count(work, "zip_member_reads_completed")
        count(work, "zip_member_bytes_read", len(manifest_raw))
        if sha(manifest_raw) != MANIFEST_PIN[1]:
            raise ValueError("original archive manifest SHA")
        manifest = parsed(manifest_raw)
        matches = [x for x in manifest["members"] if x["path"] == CANDIDATE_MEMBER]
        if len(matches) != 1 or matches[0]["sha256"] != CANDIDATE_SHA:
            raise ValueError("one original sealed candidate entry required")
        info = bundle.getinfo(CANDIDATE_MEMBER)
        if info.is_dir() or info.flag_bits & 1 or not 0 < info.file_size <= GZIP_CAP:
            raise ValueError("bounded unencrypted candidate member")
        count(work, "zip_member_reads_attempted")
        candidate = bundle.read(info)
        count(work, "zip_member_reads_completed")
        count(work, "zip_member_bytes_read", len(candidate))
        if len(candidate) != matches[0]["bytes"] or sha(candidate) != CANDIDATE_SHA:
            raise ValueError("complete frozen candidate gzip identity")
    parent_json, parent_model = decoded(parent, work)
    candidate_json, candidate_model = decoded(candidate, work)
    original_head, candidate_head = words(parent_model), words(candidate_model)
    if sha(candidate_head) != HEAD_SHA or original_head[1176:] != candidate_head[1176:]:
        raise ValueError("frozen candidate196 or protected B49 differs")
    if protected(parent_model) != protected(candidate_model):
        raise ValueError("frozen candidate changed protected model fields")
    if candidate_head[:1176] == original_head[:1176] or not exact_radius(original_head, candidate_head, work):
        raise ValueError("one non-KEEP admitted original candidate required")
    return dict(protocol=protocol_raw, parent=parent, graph=graph, frozen_candidate=candidate,
        original_head=original_head, candidate_head=candidate_head, parent_model=parent_model,
        parent_json_sha256=sha(parent_json), candidate_json_sha256=sha(candidate_json),
        selected_gen_identity=dict(gen_list_index=0, world_index=selected["world_index"],
            graph_sha256=selected["graph"]["sha256"], state_order_sha256=selected["state_order_sha256"]),
        original_member=dict(path=CANDIDATE_MEMBER, bytes=len(candidate), sha256=sha(candidate)),
        input_pins=[(root / "ORIGINAL_PROTOCOL.json", PROTOCOL_PIN, JSON_CAP),
            (relative(root, fit["model"]["path"]), PARENT_PIN, GZIP_CAP),
            (relative(root, selected["graph"]["path"]), (len(graph), sha(graph)), 131072),
            (Path(archive_path), ARCHIVE_PIN, ARCHIVE_PIN[0])])

def capsule(parts):
    header, body = {}, bytearray()
    for name, raw, dtype, shape in [
        ("original_protocol_json", parts["protocol"], "U8", [len(parts["protocol"])]),
        ("checkpoint_gz", parts["parent"], "U8", [len(parts["parent"])]),
        ("selected_graph_gz", parts["graph"], "U8", [len(parts["graph"])]),
        ("candidate_q147", parts["candidate_head"][:1176], "F64", [3, 49])]:
        start = len(body)
        body.extend(raw)
        header[name] = dict(dtype=dtype, shape=shape, data_offsets=[start, len(body)])
    encoded = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    encoded += b" " * (-len(encoded) % 8)
    raw = len(encoded).to_bytes(8, "little") + encoded + body
    if len(encoded) > 16384 or len(raw) > CAPSULE_CAP:
        raise ValueError("original fixed capsule cap")
    return raw
